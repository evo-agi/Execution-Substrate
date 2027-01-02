package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"execution-substrate/es/app"
	"execution-substrate/es/config"
	"execution-substrate/internal/pathtrust"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "state":
			os.Exit(app.RunState(os.Args[2:], os.Stdout, os.Stderr))
		case "decisions":
			os.Exit(app.RunDecisions(os.Args[2:], os.Stdout, os.Stderr))
		case "policy":
			os.Exit(app.RunPolicy(os.Args[2:], os.Stdout, os.Stderr))
		}
	}

	configPath := flag.String("config", "", "absolute path to ES config JSON")
	flag.Parse()
	if *configPath == "" {
		log.Fatal("load config: -config is required")
	}

	// The config names every other path ES trusts, so it is held to the
	// parent-folder rule before it is read. `es state` does not do this: an
	// operator may run it as root over a config of their own.
	if err := pathtrust.Service("ES").Check(pathtrust.Path{Name: "the config file", Value: *configPath}); err != nil {
		log.Fatalf("load config: %v", err)
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	service, err := app.New(cfg)
	if err != nil {
		log.Fatalf("build app: %v", err)
	}

	startCtx, startCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer startCancel()

	addr, err := service.Start(startCtx)
	if err != nil {
		log.Fatalf("start app: %v", err)
	}

	fmt.Fprintf(os.Stdout, "execution listening on %s\n", addr)

	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, syscall.SIGINT, syscall.SIGTERM)
	<-signalCh

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer shutdownCancel()

	if err := service.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("shutdown app: %v", err)
	}
}
