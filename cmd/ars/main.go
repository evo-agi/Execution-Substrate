package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"execution-substrate/ars/app"
	"execution-substrate/ars/config"
	"execution-substrate/ars/store"
)

func main() {
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "", "Absolute path to the ARS JSON config file")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}

	// Before app.New, which writes and syncs the index: a signal that ended
	// the process during a sync would leave its mark, and the next ARS would
	// not write until the host rebooted (ars/store/durable.go).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	service, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build app: %v\n", err)
		return 1
	}

	addr, err := service.Start(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start app: %v\n", err)
		return 1
	}

	log.Printf("artifact-registry listening on %s", addr)

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer cancel()

	shutdownErr := service.Shutdown(shutdownCtx)
	// A request that outlasted the shutdown timeout may still be syncing.
	store.FinishSyncs()
	if shutdownErr != nil {
		fmt.Fprintf(os.Stderr, "shutdown app: %v\n", shutdownErr)
		return 1
	}

	return 0
}
