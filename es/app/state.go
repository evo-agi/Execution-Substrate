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
	return fmt.Sprintf("es state init: installation %x, epoch %d, trust floor sequence %d; ES accepts only EGS trust under a sequence above %d, "+
		"and starts only once es policy install has installed the owner policy of this installation",
		installation.ID, installation.Epoch, floor.Value, floor.Value), nil
}

// RestoreState applies the restore rule to the installation database in
// cfg's state.dir, with trustFloor, policyFloor and policyDigest as the values
// proven off the host, and returns the line `es state restore` prints.
func RestoreState(ctx context.Context, cfg config.Config, trustFloor, policyFloor int64, policyDigest [32]byte) (string, error) {
	if cfg.State.Dir == "" {
		return "", errors.New("state.dir is not set in the config: set it to the folder of the restored installation database")
	}
	before, after, installation, err := controlstate.Restore(ctx, cfg.State.Dir, trustFloor, policyFloor, policyDigest)
	if err != nil {
		return "", fmt.Errorf("restore the installation database in %s: %w; fix this and run es state restore again before you start ES", cfg.State.Dir, err)
	}
	return fmt.Sprintf("es state restore: installation %x, epoch %d to %d, trust floor sequence %d (restored %d, given %d), policy floor revision %d (restored %d, given %d); "+
		"ES accepts only EGS trust under a sequence above %d: set EGS's update_revision above it and restart EGS before you start ES; "+
		"ES starts only under revision %d of the owner policy or a later one: es policy show says which one is installed",
		installation.ID[:8], before.Trust.Epoch, installation.Epoch, after.Trust.Value, before.Trust.Value, trustFloor,
		after.OwnerPolicy.Value, before.OwnerPolicy.Value, policyFloor, after.Trust.Value, after.OwnerPolicy.Value), nil
}

// parsePolicyFloor reads the value of `es state restore`'s -policy-floor: a
// whole number from 0, which means that no policy was ever installed.
func parsePolicyFloor(text string) (int64, error) {
	if text == "" {
		return 0, errors.New("-policy-floor is required: give the highest revision of the owner policy ever installed for this installation, from your record kept off it, or 0 if there was none")
	}
	return parseNumber("-policy-floor", text, 0, "a revision")
}

// parsePolicyDigest reads the value of `es state restore`'s -policy-digest: the
// digest of revision floor, and nothing when no policy was ever installed.
func parsePolicyDigest(text string, floor int64) ([32]byte, error) {
	if floor == 0 && text == "" {
		return [32]byte{}, nil
	}
	if floor == 0 {
		return [32]byte{}, errors.New("-policy-digest is the digest of a revision, and -policy-floor 0 says that there was none: leave it out, or give the number of that revision")
	}
	if text == "" {
		return [32]byte{}, fmt.Errorf("-policy-digest is required: give the digest of revision %d of the owner policy, the SHA-256 of its policy file, from your record", floor)
	}
	digest, err := controlstate.ParseDigest(text)
	if err != nil {
		return [32]byte{}, fmt.Errorf("-policy-digest: %v", err)
	}
	return digest, nil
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
const stateUsage = `usage: es state init -config <es.json> -trust-floor <n>
       es state restore -config <es.json> -trust-floor <n> -policy-floor <n> [-policy-digest <sha256:...>]
       es state decisions -config <es.json> [-after <n>]
       es state trim-decisions -config <es.json> -through <n> -hash <sha256:...>`

func trustFloorFlag(flags *flag.FlagSet) *string {
	return flags.String("trust-floor", "", "the highest EGS update_revision ever published for this host, from a record kept off it; 0 on a new host")
}

func initCommand(flags *flag.FlagSet) func() (stateWork, error) {
	text := trustFloorFlag(flags)
	return func() (stateWork, error) {
		trustFloor, err := ParseTrustFloor(*text)
		if err != nil {
			return nil, err
		}
		return printLine(func(ctx context.Context, cfg config.Config) (string, error) {
			return InitState(ctx, cfg, trustFloor)
		}), nil
	}
}

func restoreCommand(flags *flag.FlagSet) func() (stateWork, error) {
	trustText := trustFloorFlag(flags)
	policyText := flags.String("policy-floor", "", "the highest revision of the owner policy ever installed for this installation, from a record kept off it; 0 if there was none")
	digestText := flags.String("policy-digest", "", "the digest of that revision, sha256: and 64 hexadecimal digits, from the same record; left out when there was none")
	return func() (stateWork, error) {
		trustFloor, err := ParseTrustFloor(*trustText)
		if err != nil {
			return nil, err
		}
		policyFloor, err := parsePolicyFloor(*policyText)
		if err != nil {
			return nil, err
		}
		policyDigest, err := parsePolicyDigest(*digestText, policyFloor)
		if err != nil {
			return nil, err
		}
		return printLine(func(ctx context.Context, cfg config.Config) (string, error) {
			return RestoreState(ctx, cfg, trustFloor, policyFloor, policyDigest)
		}), nil
	}
}

// printLine is the work of a command that changes the installation database
// and prints one line about it.
func printLine(run func(context.Context, config.Config) (string, error)) stateWork {
	return func(ctx context.Context, cfg config.Config, stdout, _ io.Writer) error {
		line, err := run(ctx, cfg)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, line)
		return nil
	}
}

// decisionsCommand prints the entries on stdout and what it says about them on
// stderr, so that the output is the entries alone.
func decisionsCommand(flags *flag.FlagSet) func() (stateWork, error) {
	text := flags.String("after", "0", "print only the entries after this one")
	return func() (stateWork, error) {
		after, err := parseNumber("-after", *text, 0, "an entry")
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
		through, err := parseNumber("-through", *throughText, 1, "an entry")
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

// parseNumber reads the number given to flag name, of what it names.
func parseNumber(name, text string, least int64, what string) (int64, error) {
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < least || strconv.FormatInt(value, 10) != text {
		return 0, fmt.Errorf("%s %q is not the number of %s: give a whole number from %d", name, text, what, least)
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
	return runCommand("es state", stateUsage, map[string]command{
		"init":           withConfig(initCommand),
		"restore":        withConfig(restoreCommand),
		"decisions":      withConfig(decisionsCommand),
		"trim-decisions": withConfig(trimDecisionsCommand),
	}, args, stdout, stderr)
}
