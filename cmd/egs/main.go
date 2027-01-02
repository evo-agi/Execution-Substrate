package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"execution-substrate/egs/app"
	"execution-substrate/egs/config"
	"execution-substrate/internal/pathtrust"
)

func main() {
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "", "Absolute path to the EGS JSON config file")
	// The word comes before the options: a build that doesn't know it finds
	// no -config and ends, where after the options it would be passed over
	// and that build would start.
	args := os.Args[1:]
	diagnose := len(args) > 0 && args[0] == "diagnose"
	if diagnose {
		args = args[1:]
	}
	// It exits by itself on an option that it does not know.
	_ = flag.CommandLine.Parse(args)

	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q; usage: egs [diagnose] -config <egs.json>\n", flag.Arg(0))
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		return 2
	}

	// The config names every other path the service trusts, so it is held to
	// the parent-folder rule before it is read.
	if err := pathtrust.Service("EGS").Check(pathtrust.Path{Name: "the config file", Value: *configPath}); err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}

	service, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build app: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if diagnose {
		if err := service.Diagnose(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "start app: %v\n", err)
			return 1
		}
		fmt.Printf("EGS can start with %s; port %d itself was not tried, so it can still be taken or not allowed\n", *configPath, cfg.HTTP.Port)
		return 0
	}

	addr, err := service.Start(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start app: %v\n", err)
		return 1
	}

	log.Printf("execution-governance listening on %s", addr)

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer cancel()

	if err := service.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown app: %v\n", err)
		return 1
	}

	return 0
}
