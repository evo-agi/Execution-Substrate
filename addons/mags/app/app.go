package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"execution-substrate/addons/mags/api"
	"execution-substrate/addons/mags/config"
	"execution-substrate/addons/mags/door"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorkeys"
)

// App is MAGS: one server for ES, and one for each lane.
type App struct {
	cfg     config.Config
	store   *spend.Store
	doors   *door.Doors
	control *http.Server
	lanes   []*http.Server // in the order of cfg.Lanes
	started atomic.Bool
	listen  func(network, address string) (net.Listener, error)
}

// Addresses are where a started App listens.
type Addresses struct {
	Control string
	Lanes   []string // in the order of the config
}

func New(cfg config.Config) (*App, error) {
	client, err := vendorclient.New()
	if err != nil {
		return nil, err
	}
	return newApp(cfg, client, time.Now)
}

func newApp(cfg config.Config, client *vendorclient.Client, now func() time.Time) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	// Before the first of them is opened (internal/pathtrust).
	if err := config.Service.Check(cfg.TrustedPaths()...); err != nil {
		return nil, err
	}
	store, err := spend.Open(cfg.State.Dir, cfg.State.MaxBytes, now)
	if err != nil {
		return nil, fmt.Errorf("open state.dir: %w", err)
	}
	keys := vendorkeys.New(cfg.VendorKeys.Dir)
	app := &App{cfg: cfg, listen: net.Listen, store: store, doors: door.New(store, keys, client, now)}
	var lanes []api.Lane
	for _, lane := range cfg.Lanes {
		laneDoor := app.doors.Lane(lane.Name)
		server := door.NewServer(laneDoor)
		server.ErrorLog = log.New(os.Stderr, "mags-lane-"+lane.Name+": ", log.LstdFlags)
		app.lanes = append(app.lanes, server)
		lanes = append(lanes, api.Lane{Name: lane.Name, RefusedTokens: laneDoor.RefusedTokens})
	}
	app.control = &http.Server{
		Handler:      api.NewServer(store, keys, lanes, now, cfg.Security.BootstrapIssuerCommonName, app.started.Load).Handler(),
		ReadTimeout:  cfg.ReadTimeout(),
		WriteTimeout: cfg.WriteTimeout(),
		ErrorLog:     log.New(os.Stderr, "mags-http: ", log.LstdFlags),
	}
	return app, nil
}

// Start listens for ES and for every lane, or for nobody.
func (a *App) Start() (addresses Addresses, err error) {
	tlsConfig, err := a.loadTLSConfig()
	if err != nil {
		return Addresses{}, err
	}
	var listeners []net.Listener
	defer func() {
		if err != nil {
			for _, listener := range listeners {
				listener.Close()
			}
		}
	}()
	listen := func(name, address string, port int) (net.Listener, error) {
		listener, err := a.listen("tcp", net.JoinHostPort(address, strconv.Itoa(port)))
		if err != nil {
			return nil, fmt.Errorf("listen for %s: %w", name, err)
		}
		listeners = append(listeners, listener)
		return listener, nil
	}
	control, err := listen("http", a.cfg.HTTP.BindAddress, a.cfg.HTTP.Port)
	if err != nil {
		return Addresses{}, err
	}
	addresses.Control = control.Addr().String()
	var doors []net.Listener
	for _, lane := range a.cfg.Lanes {
		clients, _ := lane.Clients() // newApp has validated it. An invalid one holds no address.
		listener, err := listen("lane "+lane.Name, lane.BindAddress, lane.Port)
		if err != nil {
			return Addresses{}, err
		}
		addresses.Lanes = append(addresses.Lanes, listener.Addr().String())
		doors = append(doors, door.Limit(listener, clients))
	}
	go serve(a.control, tls.NewListener(control, tlsConfig))
	for i, listener := range doors {
		go serve(a.lanes[i], listener)
	}
	a.started.Store(true)
	return addresses, nil
}

func serve(server *http.Server, listener net.Listener) {
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("mags serve error: %v", err)
	}
}

// Shutdown lets requests in progress end until ctx is done, then cuts them
// off. It returns after all of them are settled in their ledgers.
func (a *App) Shutdown(ctx context.Context) error {
	a.started.Store(false)
	servers := append([]*http.Server{a.control}, a.lanes...)
	errs := make([]error, len(servers)+1)
	var wait sync.WaitGroup
	for i, server := range servers {
		wait.Go(func() {
			if err := server.Shutdown(ctx); err != nil {
				// The time is up. A request that is cut off here is
				// charged in full.
				errs[i] = server.Close()
			}
		})
	}
	wait.Wait()
	a.doors.Close()
	errs[len(servers)] = a.store.Close()
	return errors.Join(errs...)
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
