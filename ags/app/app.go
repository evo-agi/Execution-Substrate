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

	"execution-substrate/ags/api"
	"execution-substrate/ags/config"
	"execution-substrate/ags/publish"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/pathtrust"
)

type App struct {
	cfg        config.Config
	service    *publish.Service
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
	if err := pathtrust.Service("AGS").Check(cfg.TrustedPaths()...); err != nil {
		return nil, err
	}

	service, err := publish.NewService(cfg)
	if err != nil {
		return nil, err
	}

	app := &App{
		cfg:     cfg,
		service: service,
	}

	namespaceIssuers, err := cfg.Security.ParsedNamespaceIssuers()
	if err != nil {
		return nil, err
	}
	server := api.NewServer(service, cfg.Security.BootstrapIssuerCommonName, cfg.Authorization.AllowedSPIFFEPathPrefixes, app.Started, namespaceIssuers...)
	app.httpServer = &http.Server{
		Addr:         net.JoinHostPort(cfg.HTTP.BindAddress, strconv.Itoa(cfg.HTTP.Port)),
		Handler:      server.Handler(),
		ReadTimeout:  cfg.ReadTimeout(),
		WriteTimeout: cfg.WriteTimeout(),
		ErrorLog:     observability.NewServerErrorLog("ags-http: "),
	}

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

// prepare does everything that a start needs before it listens. What a start
// comes to need later belongs here too, where `ags diagnose` runs it
// (.docs/system_overview/configuration.md, "Ask a service before it starts").
func (a *App) prepare(ctx context.Context) (*tls.Config, error) {
	tlsConfig, err := a.loadTLSConfig()
	if err != nil {
		return nil, err
	}
	if err := a.service.CheckSigner(ctx); err != nil {
		return nil, fmt.Errorf("check the signing key: %w", err)
	}
	return tlsConfig, nil
}

// Diagnose says whether Start can listen, as far as that shows without the
// configured port: it listens for a moment on the configured address, with a
// port that the host picks, so it can run beside AGS.
func (a *App) Diagnose(ctx context.Context) error {
	if _, err := a.prepare(ctx); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(a.cfg.HTTP.BindAddress, "0"))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	_ = listener.Close()
	return nil
}

func (a *App) Start(ctx context.Context) (string, error) {
	tlsConfig, err := a.prepare(ctx)
	if err != nil {
		return "", err
	}

	listener, err := net.Listen("tcp", a.httpServer.Addr)
	if err != nil {
		return "", fmt.Errorf("listen: %w", err)
	}

	tlsListener := tls.NewListener(listener, tlsConfig)

	a.mu.Lock()
	a.listener = listener
	a.started = true
	a.mu.Unlock()

	go func() {
		err := a.httpServer.Serve(tlsListener)
		if err != nil && err != http.ErrServerClosed {
			log.Printf("ags serve error: %v", err)
		}
	}()

	return listener.Addr().String(), nil
}

func (a *App) Shutdown(ctx context.Context) error {
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
	return a.httpServer.Shutdown(ctx)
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
