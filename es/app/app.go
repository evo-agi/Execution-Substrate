package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"

	"execution-substrate/es/admission"
	"execution-substrate/es/api"
	"execution-substrate/es/config"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/pathtrust"
)

type App struct {
	cfg        config.Config
	service    *admission.Service
	httpServer *http.Server

	mu       sync.RWMutex
	started  bool
	listener net.Listener
}

func New(cfg config.Config) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	// Before the first of them is opened (internal/pathtrust).
	if err := pathtrust.Service("ES").Check(cfg.TrustedPaths()...); err != nil {
		return nil, err
	}

	service, err := admission.NewService(cfg)
	if err != nil {
		return nil, err
	}

	app := &App{
		cfg:     cfg,
		service: service,
	}

	namespaceIssuers, err := cfg.Security.ParsedNamespaceIssuers()
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	server := api.NewServer(service, cfg.Security.BootstrapIssuerCommonName, cfg.Authorization.AllowedSPIFFEPathPrefixes, app.Started, namespaceIssuers...)
	addons := make([]api.Addon, len(cfg.Addons))
	for i, addon := range cfg.Addons {
		addons[i] = api.Addon{Name: addon.Name, SPIFFEID: addon.SPIFFEID}
	}
	server.WithAddons(service, addons...)
	// ConnContext keeps each connection the server accepts through
	// callerauth.NewListener (Start) with that connection's requests, where
	// the API's AuthenticateConnection reads the caller from it: ES never
	// reads its caller from the request.
	app.httpServer = &http.Server{
		Addr:         net.JoinHostPort(cfg.HTTP.BindAddress, strconv.Itoa(cfg.HTTP.Port)),
		Handler:      server.Handler(),
		ConnContext:  callerauth.ConnContext,
		ReadTimeout:  cfg.ReadTimeout(),
		WriteTimeout: cfg.WriteTimeout(),
		ErrorLog:     observability.NewServerErrorLog("es-http: "),
	}
	// Shutdown waits for every answer that is under way, and some are held
	// back for seconds.
	app.httpServer.RegisterOnShutdown(service.StopRunLookups)

	return app, nil
}

func (a *App) Started() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.started
}

func (a *App) Addr() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.listener == nil {
		return ""
	}
	return a.listener.Addr().String()
}

func (a *App) Start(ctx context.Context) (string, error) {
	if err := a.service.Initialize(ctx); err != nil {
		return "", err
	}

	tlsConfig, err := a.loadTLSConfig()
	if err != nil {
		return "", err
	}

	listener, err := net.Listen("tcp", a.httpServer.Addr)
	if err != nil {
		return "", fmt.Errorf("listen: %w", err)
	}

	// Caller authentication's listener does each connection's TLS handshake
	// and hands the connection's TLS state to no other code, so a request
	// carries none (r.TLS is nil) and the certificates its caller is read
	// from cannot be changed outside internal/callerauth. It resumes no TLS
	// session. Given the server, it bounds each handshake by the server's
	// timeouts and logs a refused one to the server's error log, as Go's HTTP
	// server does for the handshakes it runs itself.
	tlsListener, err := callerauth.NewListener(listener, tlsConfig, a.httpServer)
	if err != nil {
		listener.Close()
		return "", fmt.Errorf("listen: %w", err)
	}

	a.mu.Lock()
	a.listener = listener
	a.started = true
	a.mu.Unlock()

	go func() {
		err := a.httpServer.Serve(tlsListener)
		if err != nil && err != http.ErrServerClosed {
			log.Printf("es serve error: %v", err)
		}
	}()

	return listener.Addr().String(), nil
}

// Shutdown stops the HTTP server and then releases the installation
// database, so that another ES process can open it.
func (a *App) Shutdown(ctx context.Context) error {
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
	shutdownErr := a.httpServer.Shutdown(ctx)
	closeErr := a.service.Close()
	if shutdownErr != nil {
		return shutdownErr
	}
	return closeErr
}

// Close releases the installation database of an App that was built but
// never started, or whose Start failed.
func (a *App) Close() error {
	return a.service.Close()
}

func (a *App) loadTLSConfig() (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load tls key pair: %w", err)
	}

	caPEM, err := os.ReadFile(a.cfg.TLS.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client ca file: %w", err)
	}

	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("append client ca file: no valid certificates found")
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}
