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
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"execution-substrate/addons/mags/activeruns"
	"execution-substrate/addons/mags/anthropicmessages"
	"execution-substrate/addons/mags/api"
	"execution-substrate/addons/mags/config"
	"execution-substrate/addons/mags/door"
	"execution-substrate/addons/mags/modelapi"
	"execution-substrate/addons/mags/money"
	"execution-substrate/addons/mags/runlookup"
	"execution-substrate/addons/mags/spend"
	"execution-substrate/addons/mags/vendorclient"
	"execution-substrate/addons/mags/vendorkeys"
	"execution-substrate/internal/observability"
)

// modelAPIs are the model APIs that MAGS knows.
var modelAPIs = []modelapi.API{anthropicmessages.API{}}

// App is MAGS: one server that says whether it is ready, and one for each
// scope.
type App struct {
	cfg     config.Config
	store   *spend.Store
	runs    *activeruns.Runs
	doors   *door.Doors
	control *http.Server
	scopes  []*http.Server // in the order of cfg.Scopes
	started atomic.Bool
	listen  func(network, address string) (net.Listener, error)
}

// Addresses are where a started App listens.
type Addresses struct {
	Control string
	Scopes  []string // in the order of the config
}

// outside is what MAGS takes from outside its own code and config.
type outside struct {
	vendor    *vendorclient.Client
	modelAPIs []modelapi.API
	now       func() time.Time
}

// New reads everything that cfg names, the vendor keys included. An error says
// what MAGS cannot start with. now is time.Now but in a test, because the prices
// of the models end on a day.
func New(cfg config.Config, now func() time.Time) (*App, error) {
	client, err := vendorclient.New()
	if err != nil {
		return nil, err
	}
	return newApp(cfg, outside{vendor: client, modelAPIs: modelAPIs, now: now})
}

func newApp(cfg config.Config, from outside) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	scopes, err := scopesOf(cfg, from.modelAPIs, from.now())
	if err != nil {
		return nil, err
	}
	// Before the first of them is opened (internal/pathtrust).
	if err := config.Service.Check(cfg.TrustedPaths()...); err != nil {
		return nil, err
	}
	lookup, err := runlookup.New(api.ServiceName, runlookup.Settings{
		URL: cfg.RunLookup.URL, ServerName: cfg.RunLookup.ServerName,
		ClientCertFile: cfg.RunLookup.ClientCertFile, ClientKeyFile: cfg.RunLookup.ClientKeyFile, RootCAFile: cfg.RunLookup.RootCAFile,
		Timeout: cfg.RunLookup.Timeout(),
	})
	if err != nil {
		return nil, err
	}
	keys, err := readKeys(cfg, scopes)
	if err != nil {
		return nil, err
	}
	store, err := spend.Open(cfg.State.Dir, cfg.State.MaxBytes, from.now)
	if err != nil {
		return nil, fmt.Errorf("open state.dir: %w", err)
	}
	runs := activeruns.New(lookup, from.now)
	app := &App{
		cfg: cfg, listen: net.Listen, store: store, runs: runs,
		doors: door.New(door.Parts{Runs: runs, Store: store, Keys: keys, Vendor: from.vendor, Now: from.now}),
	}
	var health []api.Scope
	for _, scope := range scopes {
		scopeDoor := app.doors.Door(scope)
		server := door.NewServer(scopeDoor)
		server.ErrorLog = observability.NewServerErrorLog("mags-scope-" + scope.Name + ": ")
		app.scopes = append(app.scopes, server)
		health = append(health, api.Scope{Name: scope.Name, RefusedRunIdentities: scopeDoor.RefusedRunIdentities})
	}
	app.control = &http.Server{
		Handler: api.NewServer(health, api.Checks{
			IsStarted: app.started.Load, HasKeys: keys.Ready, HasRoom: store.HasRoom,
			HasPrices: func() bool { return havePrices(scopes, from.now()) },
		}).Handler(),
		ReadTimeout:  cfg.ReadTimeout(),
		WriteTimeout: cfg.WriteTimeout(),
		ErrorLog:     observability.NewServerErrorLog("mags-http: "),
	}
	return app, nil
}

// scopesOf brings the scopes of the config together with the model APIs that
// MAGS knows. A model without a price at now is refused here, and not only when
// a run asks for it.
func scopesOf(cfg config.Config, known []modelapi.API, now time.Time) ([]door.Scope, error) {
	var names []string
	for _, api := range known {
		names = append(names, api.Name())
	}
	var scopes []door.Scope
	for i, from := range cfg.Scopes {
		at := fmt.Sprintf("scopes[%d]", i)
		most, err := money.ParseSpendCap(from.MaxRunSpendUSD)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		scope := door.Scope{Name: from.Name, MaxRunSpend: most, MaxAnswerAge: from.MaxAnswerAge()}
		for j, access := range from.ModelAPIs {
			at := fmt.Sprintf("%s.model_apis[%d]", at, j)
			which := slices.Index(names, access.API)
			if which < 0 {
				return nil, fmt.Errorf("%s.api %q is not known: use one of %q", at, access.API, names)
			}
			for _, model := range access.Models {
				if _, err := known[which].PriceOf(model, now); err != nil {
					return nil, fmt.Errorf("%s.models: %w", at, err)
				}
			}
			scope.ModelAPIs = append(scope.ModelAPIs, door.Access{API: known[which], KeyName: access.KeyName, Models: access.Models})
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

// havePrices reports whether every scope has a model with a price at now. A run
// on a scope without one can ask for nothing.
func havePrices(scopes []door.Scope, now time.Time) bool {
	for _, scope := range scopes {
		if !slices.ContainsFunc(scope.ModelAPIs, func(access door.Access) bool {
			return slices.ContainsFunc(access.Models, func(model string) bool {
				_, err := access.API.PriceOf(model, now)
				return err == nil
			})
		}) {
			return false
		}
	}
	return true
}

// readKeys opens the secret store and reads the vendor key of every scope.
func readKeys(cfg config.Config, scopes []door.Scope) (*vendorkeys.Keys, error) {
	secrets, err := cfg.SecretStore.Open(api.ServiceName)
	if err != nil {
		return nil, err
	}
	var uses []vendorkeys.Use
	for _, scope := range scopes {
		for _, access := range scope.ModelAPIs {
			if use := (vendorkeys.Use{API: access.API, Name: access.KeyName}); !slices.Contains(uses, use) {
				uses = append(uses, use)
			}
		}
	}
	keys := vendorkeys.New(secrets, uses)
	if err := keys.ReadAll(context.Background()); err != nil {
		return nil, fmt.Errorf("read the vendor keys: %w", err)
	}
	return keys, nil
}

// Start listens at every address of the config, or at none.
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
	for _, scope := range a.cfg.Scopes {
		clients, _ := scope.Clients() // newApp has validated it. An invalid one holds no address.
		listener, err := listen("scope "+scope.Name, scope.BindAddress, scope.Port)
		if err != nil {
			return Addresses{}, err
		}
		addresses.Scopes = append(addresses.Scopes, listener.Addr().String())
		doors = append(doors, door.Limit(listener, clients))
	}
	go serve(a.control, tls.NewListener(control, tlsConfig))
	for i, listener := range doors {
		go serve(a.scopes[i], listener)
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
	servers := append([]*http.Server{a.control}, a.scopes...)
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
	a.runs.Close()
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
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}
