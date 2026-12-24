package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// commandWork is what a command does once its arguments are read.
type commandWork func(ctx context.Context, stdout, stderr io.Writer) error

// command adds its flags and returns the function that reads them after they
// are parsed.
type command func(*flag.FlagSet) func() (commandWork, error)

// stateWork is what a command does that also needs ES's configuration.
type stateWork func(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) error

// withConfig gives a command the flag -config, and its work the
// configuration in that file.
func withConfig(add func(*flag.FlagSet) func() (stateWork, error)) command {
	return func(flags *flag.FlagSet) func() (commandWork, error) {
		configPath := flags.String("config", "", "absolute path to ES config JSON")
		read := add(flags)
		return func() (commandWork, error) {
			work, err := read()
			if err != nil {
				return nil, err
			}
			return func(ctx context.Context, stdout, stderr io.Writer) error {
				cfg, err := config.Load(*configPath)
				if err != nil {
					return fmt.Errorf("load config: %w", err)
				}
				return work(ctx, cfg, stdout, stderr)
			}, nil
		}
	}
}

// runCommand runs the command that args name, one of the group's, such as
// `es state`, and returns the process's exit code: 0 done, 1 refused, 2 a
// usage error.
func runCommand(group, usage string, commands map[string]command, args []string, stdout, stderr io.Writer) int {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	add, known := commands[name]
	if !known {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet(group+" "+name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	read := add(flags)
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	work, err := read()
	if err != nil {
		fmt.Fprintf(stderr, "%s %s: %v\n", group, name, err)
		return 2
	}
	if err := work(context.Background(), stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "%s %s: %v\n", group, name, err)
		return 1
	}
	return 0
}

// openState opens the installation database in cfg's state.dir for a command.
func openState(ctx context.Context, cfg config.Config) (controlstate.Database, error) {
	if cfg.State.Dir == "" {
		return nil, errors.New("state.dir is not set in the config: set it to the folder of ES's installation database")
	}
	database, err := controlstate.Open(ctx, cfg.State.Dir)
	if errors.Is(err, controlstate.ErrHeld) {
		return nil, fmt.Errorf("open the installation database in %s: %w: stop ES first", cfg.State.Dir, err)
	}
	if err != nil {
		return nil, fmt.Errorf("open the installation database in %s: %w", cfg.State.Dir, err)
	}
	return database, nil
}
