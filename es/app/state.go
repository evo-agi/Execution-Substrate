package app

import (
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

// ParseTrustFloor reads the value of `es state`'s -highest-egs-revision, which
// becomes the trust floor: a whole number from 0, which means none, to one
// below the highest sequence EGS can sign, so that EGS can still publish above
// it.
func ParseTrustFloor(text string) (int64, error) {
	if text == "" {
		return 0, errors.New("-highest-egs-revision is required: give the highest EGS update_revision ever published for this host, from your record kept off it, or 0 on a new host")
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || value >= egscontract.MaxTrustModelSequence || strconv.FormatInt(value, 10) != text {
		return 0, fmt.Errorf("-highest-egs-revision %q is not a whole number from 0 to %d, one below the highest sequence EGS can sign", text, int64(egscontract.MaxTrustModelSequence-1))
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
		return "", fmt.Errorf("make the installation database in %s: %w: ES uses it as it is, and es state mark-restored applies the restore rule to it; "+
			"if an es state init was interrupted, remove the files in %s and run es state init again", cfg.State.Dir, err, cfg.State.Dir)
	}
	if errors.Is(err, controlstate.ErrReplaced) || errors.Is(err, controlstate.ErrStoredElsewhere) {
		return "", fmt.Errorf("make the installation database in %s: %w; find out what changed at that path before you go on", cfg.State.Dir, err)
	}
	if err != nil {
		return "", fmt.Errorf("make the installation database in %s: %w", cfg.State.Dir, err)
	}
	return fmt.Sprintf("es state init: installation %x, epoch %d, trust floor sequence %d; ES accepts only EGS trust under a sequence above %d, "+
		"and starts only once es policy install has installed the owner policy of this installation",
		installation.ID, installation.Epoch, floor.Value, floor.Value), nil
}

// MarkStateRestored applies the restore rule to the installation database in
// cfg's state.dir, which the operator has put back from a copy, with
// trustFloor, policyFloor and policyDigest as the values proven off the host,
// and returns the line `es state mark-restored` prints.
func MarkStateRestored(ctx context.Context, cfg config.Config, trustFloor, policyFloor int64, policyDigest [32]byte) (string, error) {
	if cfg.State.Dir == "" {
		return "", errors.New("state.dir is not set in the config: set it to the folder of the restored installation database")
	}
	before, after, installation, err := controlstate.Restore(ctx, cfg.State.Dir, trustFloor, policyFloor, policyDigest)
	if err != nil {
		return "", fmt.Errorf("mark the installation database in %s as restored: %w; fix this and run es state mark-restored again before you start ES", cfg.State.Dir, err)
	}
	next := fmt.Sprintf("ES starts only under revision %d of the owner policy or a later one: es policy show says which one is installed", after.OwnerPolicy.Value)
	if after.OwnerPolicy.Value == 0 {
		next = "ES starts only once es policy install has installed revision 1 of the owner policy"
	}
	return fmt.Sprintf("es state mark-restored: installation %x, epoch %d to %d, trust floor sequence %d (restored %d, given %d), policy floor revision %d (restored %d, given %d); "+
		"ES accepts only EGS trust under a sequence above %d: set EGS's update_revision above it and restart EGS before you start ES; %s",
		installation.ID[:8], before.Trust.Epoch, installation.Epoch, after.Trust.Value, before.Trust.Value, trustFloor,
		after.OwnerPolicy.Value, before.OwnerPolicy.Value, policyFloor, after.Trust.Value, next), nil
}

// parsePolicyFloor reads the value of `es state mark-restored`'s
// -highest-policy-revision, which becomes the owner policy's floor: a whole
// number from 0, which means that no policy was ever installed.
func parsePolicyFloor(text string) (int64, error) {
	if text == "" {
		return 0, errors.New("-highest-policy-revision is required: give the highest revision of the owner policy ever installed for this installation, from your record kept off it, or 0 if there was none")
	}
	return parseNumber("-highest-policy-revision", text, 0, "a revision")
}

// parsePolicyDigest reads the value of `es state mark-restored`'s
// -policy-digest: the digest of revision floor, and nothing when no policy was ever installed.
func parsePolicyDigest(text string, floor int64) ([32]byte, error) {
	if floor == 0 && text == "" {
		return [32]byte{}, nil
	}
	if floor == 0 {
		return [32]byte{}, errors.New("-policy-digest is the digest of a revision, and -highest-policy-revision 0 says that there was none: leave it out, or give the number of that revision")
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

// stateUsage is how `es state` is called.
const stateUsage = `usage: es state init -config <es.json> -highest-egs-revision <n>
       es state mark-restored -config <es.json> -highest-egs-revision <n> -highest-policy-revision <n> [-policy-digest <sha256:...>]`

func trustFloorFlag(flags *flag.FlagSet) *string {
	return flags.String("highest-egs-revision", "", "the highest EGS update_revision ever published for this host, from a record kept off it; 0 on a new host")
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

func markRestoredCommand(flags *flag.FlagSet) func() (stateWork, error) {
	trustText := trustFloorFlag(flags)
	policyText := flags.String("highest-policy-revision", "", "the highest revision of the owner policy ever installed for this installation, from a record kept off it; 0 if there was none")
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
			return MarkStateRestored(ctx, cfg, trustFloor, policyFloor, policyDigest)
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
// time limit: mark-restored reads the whole record of admission decisions, which
// takes minutes for a large one on a slow disk, and one cut short would have to
// begin again.
func RunState(args []string, stdout, stderr io.Writer) int {
	return runCommand("es state", stateUsage, map[string]command{
		"init":          withConfig(initCommand),
		"mark-restored": withConfig(markRestoredCommand),
	}, args, stdout, stderr)
}
