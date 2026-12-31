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
	"strings"
	"sync"

	"execution-substrate/egs/api"
	"execution-substrate/egs/config"
	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/pathtrust"
)

type App struct {
	cfg          config.Config
	runtimeTrust contract.RuntimeTrustPolicy
	publication  contract.PublicationMetadata
	signer       sign.Signer
	httpServer   *http.Server

	mu       sync.RWMutex
	started  bool
	listener net.Listener
}

func New(cfg config.Config) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	// Before the first of them is opened (internal/pathtrust).
	if err := pathtrust.Service("EGS").Check(cfg.TrustedPaths()...); err != nil {
		return nil, err
	}

	runtimeTrust := cfg.RuntimeTrust.Normalized()
	publication := cfg.Publication.Normalized()
	publicKey, err := cfg.Signer.PublicKey()
	if err != nil {
		return nil, err
	}
	store, err := cfg.SecretStore.Open(api.ServiceName)
	if err != nil {
		return nil, err
	}
	signer, err := sign.NewStoreSigner(store, strings.TrimSpace(cfg.Signer.KeyID), cfg.Signer.KeyName, publicKey)
	if err != nil {
		return nil, err
	}

	app := &App{
		cfg:          cfg,
		runtimeTrust: runtimeTrust,
		publication:  publication,
		signer:       signer,
	}

	server := api.NewServer(
		runtimeTrust,
		publication,
		signer,
		cfg.Security.BootstrapIssuerCommonName,
		app.Started,
	)
	app.httpServer = &http.Server{
		Addr:         net.JoinHostPort(cfg.HTTP.BindAddress, strconv.Itoa(cfg.HTTP.Port)),
		Handler:      server.Handler(),
		ReadTimeout:  cfg.ReadTimeout(),
		WriteTimeout: cfg.WriteTimeout(),
		ErrorLog:     observability.NewServerErrorLog("egs-http: "),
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

func (a *App) Start(ctx context.Context) (string, error) {
	tlsConfig, err := a.loadTLSConfig()
	if err != nil {
		return "", err
	}
	if err := a.signer.Check(ctx); err != nil {
		return "", fmt.Errorf("check the signing key: %w", err)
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
	a.warnIfTrustModelNearTheLimit()

	go func() {
		err := a.httpServer.Serve(tlsListener)
		if err != nil && err != http.ErrServerClosed {
			log.Printf("egs serve error: %v", err)
		}
	}()

	return listener.Addr().String(), nil
}

func (a *App) warnIfTrustModelNearTheLimit() {
	v1Bytes, v2Bytes := contract.TrustModelResponseLengths(a.runtimeTrust, a.publication, a.cfg.Signer.KeyID)
	length := max(v1Bytes, v2Bytes)
	if length <= contract.MaxTrustModelResponseBytes*3/4 {
		return
	}
	log.Printf("trust model warning: the answer would be %d bytes, more than three quarters of the %d-byte limit; "+
		"%d revoked artifacts among the entries",
		length, contract.MaxTrustModelResponseBytes, len(a.runtimeTrust.ArtifactPolicy.RevokedArtifacts))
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
