package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// ParseTrustFloor reads the value of `es state`'s -trust-floor: a whole
// number from 0, which means none, to one below the highest sequence EGS
// can sign, so that EGS can still publish above it.
func ParseTrustFloor(text string) (int64, error) {
	if text == "" {
		return 0, errors.New("-trust-floor is required: give the highest EGS update_revision ever published for this host, from your record kept off it, or 0 on a new host")
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || value >= egscontract.MaxTrustModelSequence || strconv.FormatInt(value, 10) != text {
		return 0, fmt.Errorf("-trust-floor %q is not a whole number from 0 to %d, one below the highest sequence EGS can sign", text, int64(egscontract.MaxTrustModelSequence-1))
	}
	return value, nil
}

// InitState makes the installation database in cfg's state.dir, with the
// trust floor at trustFloor, and returns the line `es state init` prints.
func InitState(ctx context.Context, cfg config.Config, trustFloor int64) (string, error) {
	if cfg.State.Dir == "" {
		return "", errors.New("state.dir is not set in the config: set it to a folder that ES's user owns with mode 0700 (.docs/system_overview/configuration.md, \"state\")")
	}
	installation, floor, err := controlstate.Init(ctx, cfg.State.Dir, trustFloor)
	if errors.Is(err, controlstate.ErrExists) {
		return "", fmt.Errorf("make the installation database in %s: %w: ES uses it as it is, and es state restore applies the restore rule to it; "+
			"if an es state init was interrupted, remove the files in %s and run es state init again", cfg.State.Dir, err, cfg.State.Dir)
	}
	if err != nil {
		return "", fmt.Errorf("make the installation database in %s: %w", cfg.State.Dir, err)
	}
	return fmt.Sprintf("es state init: installation %x, epoch %d, trust floor sequence %d; ES accepts only EGS trust under a sequence above %d",
		installation.ID[:8], installation.Epoch, floor.Value, floor.Value), nil
}

// RestoreState applies the restore rule to the installation database in
// cfg's state.dir, with trustFloor as the value proven off the host, and
// returns the line `es state restore` prints.
func RestoreState(ctx context.Context, cfg config.Config, trustFloor int64) (string, error) {
	if cfg.State.Dir == "" {
		return "", errors.New("state.dir is not set in the config: set it to the folder of the restored installation database")
	}
	before, after, installation, err := controlstate.Restore(ctx, cfg.State.Dir, trustFloor)
	if err != nil {
		return "", fmt.Errorf("restore the installation database in %s: %w; fix this and run es state restore again before you start ES", cfg.State.Dir, err)
	}
	return fmt.Sprintf("es state restore: installation %x, epoch %d to %d, trust floor sequence %d (restored %d, given %d); "+
		"ES accepts only EGS trust under a sequence above %d: set EGS's update_revision above it and restart EGS before you start ES",
		installation.ID[:8], before.Epoch, installation.Epoch, after.Value, before.Value, trustFloor, after.Value), nil
}

// RunState runs `es state init` or `es state restore` with the arguments
// after `es state`, and returns the process's exit code: 0 done, 1 refused,
// 2 a usage error (.docs/system_overview/configuration.md, "state"). ES
// must not be running: the installation database is open to one process at
// a time.
func RunState(args []string, stdout, stderr io.Writer) int {
	usage := "usage: es state init|restore -config <es.json> -trust-floor <n>"
	if len(args) == 0 || (args[0] != "init" && args[0] != "restore") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet("es state "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "absolute path to ES config JSON")
	trustFloorText := flags.String("trust-floor", "", "the highest EGS update_revision ever published for this host, from a record kept off it; 0 on a new host")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	trustFloor, err := ParseTrustFloor(*trustFloorText)
	if err != nil {
		fmt.Fprintf(stderr, "es state %s: %v\n", command, err)
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "es state %s: load config: %v\n", command, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := InitState
	if command == "restore" {
		run = RestoreState
	}
	line, err := run(ctx, cfg, trustFloor)
	if err != nil {
		fmt.Fprintf(stderr, "es state %s: %v\n", command, err)
		return 1
	}
	fmt.Fprintln(stdout, line)
	return 0
}
