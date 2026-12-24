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
	"execution-substrate/internal/pathtrust"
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

	// The config names every other path the service trusts, so it is held to
	// the parent-folder rule before it is read.
	if err := pathtrust.Service("ARS").Check(pathtrust.Path{Name: "the config file", Value: *configPath}); err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}

	// Before app.New, which writes and syncs the index: a signal that ended
	// the process during a sync would leave its mark, and the next ARS would
	// not write until the host rebooted (ars/store/durable.go). SIGHUP comes
	// when the terminal ARS runs in closes; an ARS started to outlive its
	// terminal (nohup) ignores it, and still does.
	//
	// SIGPIPE would end ARS too, when it logs to a pipe that nobody reads any
	// more (ars 2>&1 | tee): that log line is lost, and ARS goes on.
	signal.Ignore(syscall.SIGPIPE)
	endSignals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		endSignals = append(endSignals, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), endSignals...)
	defer stop()

	// However ARS ends from here on, it waits for the sync under way and takes
	// away its run mark. A request that outlasts the shutdown timeout may
	// still be syncing, and a start that fails has synced too.
	defer store.FinishSyncs()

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

	if err := service.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown app: %v\n", err)
		return 1
	}

	return 0
}
