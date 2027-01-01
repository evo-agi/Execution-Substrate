package app

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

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

// openState opens the installation database in cfg's state.dir for a command
// that reads or trims the record of admission decisions.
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

// PrintDecisions writes each entry of the record of admission decisions with
// a sequence above after to w, as stored, one on each line, and returns the
// line `es state decisions` ends with. A record that ends before after is an
// error: an entry that was read once is gone.
func PrintDecisions(ctx context.Context, cfg config.Config, after int64, w io.Writer) (string, error) {
	database, err := openState(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer database.Close()
	installation, err := database.Installation(ctx)
	if err != nil {
		return "", err
	}
	held, err := database.DecisionRange(ctx)
	if err != nil {
		return "", err
	}
	if after > held.Last {
		return "", fmt.Errorf("the record ends at entry %d, before entry %d: if you have read entry %d of installation %x, entries were taken away since", held.Last, after, after, installation.ID[:8])
	}
	if held.Count() == 0 {
		return fmt.Sprintf("es state decisions: installation %x, epoch %d: the record has no entry", installation.ID[:8], installation.Epoch), nil
	}
	lines := bufio.NewWriter(w)
	printed := 0
	var newest controlstate.StoredDecision
	if err := database.Decisions(ctx, 0, func(entry controlstate.StoredDecision) error {
		newest = entry
		if entry.Sequence <= after {
			return nil
		}
		printed++
		if _, err := lines.Write(entry.Entry); err != nil {
			return err
		}
		return lines.WriteByte('\n')
	}); err != nil {
		return "", err
	}
	if err := lines.Flush(); err != nil {
		return "", fmt.Errorf("write the entries: %w", err)
	}
	return fmt.Sprintf("es state decisions: installation %x, epoch %d: the record has entries %d to %d and each names the one before it; printed %d; entry %d has the hash %s",
		installation.ID[:8], installation.Epoch, held.First, held.Last, printed, newest.Sequence, controlstate.DigestText(newest.Hash)), nil
}

// TrimDecisions removes the entries up to and including through from the
// record of admission decisions, if entry through has that hash, and returns
// the line `es state trim-decisions` prints.
func TrimDecisions(ctx context.Context, cfg config.Config, through int64, hash [32]byte) (string, error) {
	database, err := openState(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer database.Close()
	before, err := database.DecisionRange(ctx)
	if err != nil {
		return "", err
	}
	after, err := database.TrimDecisions(ctx, through, hash)
	if errors.Is(err, controlstate.ErrCommitUnknown) {
		return "", fmt.Errorf("trim the record: %w: run es state decisions to see which entries it has", err)
	}
	if err != nil {
		return "", fmt.Errorf("trim the record: %w; nothing was removed", err)
	}
	return trimmedMessage(before.First, through, after), nil
}

// trimmedMessage says what a trim removed and what the record has now. What
// became of an admitted run is stored past the limit too, so a record can have
// more entries than its limit, and then has room for none.
func trimmedMessage(first, through int64, after controlstate.DecisionRange) string {
	return fmt.Sprintf("es state trim-decisions: removed entries %d to %d; the record has entries %d to %d and room for %d more",
		first, through, after.First, after.Last, max(controlstate.MaxDecisions-after.Count(), 0))
}

// stateUsage is how `es state` is called.
const stateUsage = `usage: es state init|restore -config <es.json> -trust-floor <n>
       es state decisions -config <es.json> [-after <n>]
       es state trim-decisions -config <es.json> -through <n> -hash <sha256:...>`

// stateWork is what a command of `es state` does once its arguments and its
// configuration are read.
type stateWork func(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) error

// stateCommand returns a command of `es state` by its name, or nil. The
// command adds its own flags and returns the function that reads them after
// they are parsed.
func stateCommand(name string) func(*flag.FlagSet) func() (stateWork, error) {
	switch name {
	case "init":
		return trustFloorCommand(InitState)
	case "restore":
		return trustFloorCommand(RestoreState)
	case "decisions":
		return decisionsCommand
	case "trim-decisions":
		return trimDecisionsCommand
	}
	return nil
}

func trustFloorCommand(run func(context.Context, config.Config, int64) (string, error)) func(*flag.FlagSet) func() (stateWork, error) {
	return func(flags *flag.FlagSet) func() (stateWork, error) {
		text := flags.String("trust-floor", "", "the highest EGS update_revision ever published for this host, from a record kept off it; 0 on a new host")
		return func() (stateWork, error) {
			trustFloor, err := ParseTrustFloor(*text)
			if err != nil {
				return nil, err
			}
			return func(ctx context.Context, cfg config.Config, stdout, _ io.Writer) error {
				line, err := run(ctx, cfg, trustFloor)
				if err != nil {
					return err
				}
				fmt.Fprintln(stdout, line)
				return nil
			}, nil
		}
	}
}

// decisionsCommand prints the entries on stdout and what it says about them on
// stderr, so that the output is the entries alone.
func decisionsCommand(flags *flag.FlagSet) func() (stateWork, error) {
	text := flags.String("after", "0", "print only the entries after this one")
	return func() (stateWork, error) {
		after, err := parseSequence("-after", *text, 0)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) error {
			line, err := PrintDecisions(ctx, cfg, after, stdout)
			if err != nil {
				return err
			}
			fmt.Fprintln(stderr, line)
			return nil
		}, nil
	}
}

func trimDecisionsCommand(flags *flag.FlagSet) func() (stateWork, error) {
	throughText := flags.String("through", "", "remove every entry up to and including this one")
	hashText := flags.String("hash", "", "the SHA-256 of that entry, sha256: and 64 hexadecimal digits")
	return func() (stateWork, error) {
		through, err := parseSequence("-through", *throughText, 1)
		if err != nil {
			return nil, err
		}
		hash, err := controlstate.ParseDigest(*hashText)
		if err != nil {
			return nil, fmt.Errorf("-hash: %v", err)
		}
		return func(ctx context.Context, cfg config.Config, stdout, _ io.Writer) error {
			line, err := TrimDecisions(ctx, cfg, through, hash)
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, line)
			return nil
		}, nil
	}
}

// parseSequence reads the number of an entry given to flag name.
func parseSequence(name, text string, least int64) (int64, error) {
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < least || strconv.FormatInt(value, 10) != text {
		return 0, fmt.Errorf("%s %q is not the number of an entry: give a whole number from %d", name, text, least)
	}
	return value, nil
}

// RunState runs a command of `es state` with the arguments after `es state`,
// and returns the process's exit code: 0 done, 1 refused, 2 a usage error
// (.docs/system_overview/configuration.md, "state"). ES must not be running:
// the installation database is open to one process at a time. No command has a
// time limit: each but init reads the whole record of admission decisions, which
// takes minutes for a large one on a slow disk, and a restore cut short would
// have to begin again.
func RunState(args []string, stdout, stderr io.Writer) int {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	addFlags := stateCommand(command)
	if addFlags == nil {
		fmt.Fprintln(stderr, stateUsage)
		return 2
	}
	flags := flag.NewFlagSet("es state "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "absolute path to ES config JSON")
	read := addFlags(flags)
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, stateUsage)
		return 2
	}
	work, err := read()
	if err != nil {
		fmt.Fprintf(stderr, "es state %s: %v\n", command, err)
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "es state %s: load config: %v\n", command, err)
		return 1
	}
	if err := work(context.Background(), cfg, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "es state %s: %v\n", command, err)
		return 1
	}
	return 0
}
