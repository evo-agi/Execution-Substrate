// Command mags runs MAGS, the Model Access Governance Service, or imports a
// vendor key for it:
//
//	mags -config <file>
//	mags key import -config <file> -api <model API> -name <key name> < <key file>
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"execution-substrate/internal/pathtrust"
	"execution-substrate/addons/mags/app"
	"execution-substrate/addons/mags/config"
	"execution-substrate/addons/mags/vendorkeys"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(arguments []string, stdin *os.File, stdout, stderr io.Writer) int {
	if flags, ok := cutPrefix(arguments, "key", "import"); ok {
		return importKey(flags, stdin, stdout, stderr)
	}
	return serve(arguments, stderr)
}

// cutPrefix returns what follows the words of a command.
func cutPrefix(arguments []string, words ...string) ([]string, bool) {
	if len(arguments) < len(words) || !slices.Equal(arguments[:len(words)], words) {
		return nil, false
	}
	return arguments[len(words):], true
}

// loadConfig reads the config. It names every other path that MAGS trusts, so
// it is held to the parent-folder rule before it is read.
func loadConfig(path string) (config.Config, error) {
	if err := config.Service.Check(pathtrust.Path{Name: "the config file", Value: path}); err != nil {
		return config.Config{}, err
	}
	return config.Load(path)
}

func serve(arguments []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("mags", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "Absolute path to the MAGS JSON config file")
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	if *configPath == "" || flags.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: mags -config <file>, or mags key import -config <file> -api <model API> -name <key name> < <key file>")
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "load config: %v\n", err)
		return 1
	}
	service, err := app.New(cfg)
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
	log.Printf("model-access-governance listening on %s", addresses.Control)
	for i, lane := range cfg.Lanes {
		log.Printf("lane %s listening on %s", lane.Name, addresses.Lanes[i])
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

// importKey takes the key from standard input only: an argument would show in
// the list of processes, and in the history of the shell.
func importKey(arguments []string, stdin *os.File, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("mags key import", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "Absolute path to the MAGS JSON config file")
	api := flags.String("api", "", "Model API that the key is for, such as anthropic-messages")
	name := flags.String("name", "", "Name of the key, which lanes refer to as key_name")
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	if *configPath == "" || *api == "" || *name == "" || flags.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: mags key import -config <file> -api <model API> -name <key name> < <key file>")
		return 2
	}
	// A key typed at a terminal stays on the screen.
	if info, err := stdin.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintln(stderr, "import key: standard input is a terminal: send the key from a file or a password manager instead")
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "load config: %v\n", err)
		return 1
	}
	if err := config.Service.Check(cfg.VendorKeys.TrustedPath()); err != nil {
		fmt.Fprintf(stderr, "import key: %v\n", err)
		return 1
	}
	fingerprint, err := vendorkeys.New(cfg.VendorKeys.Dir).Import(*api, *name, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "import key: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "imported %s/%s, fingerprint %s\n", *api, *name, fingerprint)
	return 0
}
