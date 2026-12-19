package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"execution-substrate/es/app"
	"execution-substrate/es/config"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "state" {
		os.Exit(runState(os.Args[2:]))
	}

	configPath := flag.String("config", "", "absolute path to ES config JSON")
	flag.Parse()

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

// runState runs `es state init` or `es state restore`
// (.docs/system_overview/configuration.md, "state"). ES must not be
// running: the installation database is open to one process at a time.
func runState(args []string) int {
	usage := "usage: es state init|restore -config <es.json> -trust-floor <n>"
	if len(args) == 0 || (args[0] != "init" && args[0] != "restore") {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet("es state "+command, flag.ContinueOnError)
	configPath := flags.String("config", "", "absolute path to ES config JSON")
	trustFloorText := flags.String("trust-floor", "", "the highest EGS update_revision ever published for this host, from a record kept off it; 0 on a new host")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	trustFloor, err := app.ParseTrustFloor(*trustFloorText)
	if err != nil {
		fmt.Fprintf(os.Stderr, "es state %s: %v\n", command, err)
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "es state %s: load config: %v\n", command, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := app.InitState
	if command == "restore" {
		run = app.RestoreState
	}
	line, err := run(ctx, cfg, trustFloor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "es state %s: %v\n", command, err)
		return 1
	}
	fmt.Fprintln(os.Stdout, line)
	return 0
}
