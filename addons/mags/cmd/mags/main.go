// Command mags runs MAGS, the Model Access Governance Service:
//
//	mags -config <file>
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"execution-substrate/addons/mags/api"
	"execution-substrate/addons/mags/app"
	"execution-substrate/addons/mags/config"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/pathtrust"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr, time.Now))
}

// loadConfig reads the config. It names every other path that MAGS trusts, so
// it is held to the parent-folder rule before it is read.
func loadConfig(path string) (config.Config, error) {
	if err := config.Service.Check(pathtrust.Path{Name: "the config file", Value: path}); err != nil {
		return config.Config{}, err
	}
	return config.Load(path)
}

func run(arguments []string, stderr io.Writer, now func() time.Time) int {
	log.SetOutput(observability.LogOutput(stderr))
	flags := flag.NewFlagSet("mags", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "Absolute path to the MAGS JSON config file")
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	if *configPath == "" || flags.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: mags -config <file>")
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "load config: %v\n", err)
		return 1
	}
	service, err := app.New(cfg, now)
	if err != nil {
		fmt.Fprintf(stderr, "build app: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	addresses, err := service.Start()
	if err != nil {
		fmt.Fprintf(stderr, "start app: %v\n", err)
		return 1
	}
	log.Printf("%s listening on %s", api.ServiceName, addresses.Control)
	for i, scope := range cfg.Scopes {
		log.Printf("scope %s listening on %s", scope.Name, addresses.Scopes[i])
	}

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer cancel()
	if err := service.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(stderr, "shutdown app: %v\n", err)
		return 1
	}
	return 0
}
