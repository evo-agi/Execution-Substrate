package app

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// ExportDecisions writes each entry of the record of admission decisions with
// a sequence above after to w, as stored, one on each line, and returns the
// line `es decisions export` ends with. A record that ends before after is an
// error: an entry that was read once is gone.
func ExportDecisions(ctx context.Context, cfg config.Config, after int64, w io.Writer) (string, error) {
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
		return fmt.Sprintf("es decisions export: installation %x, epoch %d: the record has no entry", installation.ID[:8], installation.Epoch), nil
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
	return fmt.Sprintf("es decisions export: installation %x, epoch %d: the record has entries %d to %d and each names the one before it; printed %d; entry %d has the hash %s",
		installation.ID[:8], installation.Epoch, held.First, held.Last, printed, newest.Sequence, controlstate.DigestText(newest.Hash)), nil
}

// TrimDecisions removes the entries up to and including through from the
// record of admission decisions, if entry through has that hash, and returns
// the line `es decisions trim` prints.
func TrimDecisions(ctx context.Context, cfg config.Config, through int64, hash [32]byte) (string, error) {
	database, err := openState(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer database.Close()
	return trimRecord(ctx, database, through, hash)
}

func trimRecord(ctx context.Context, database controlstate.Database, through int64, hash [32]byte) (string, error) {
	before, err := database.DecisionRange(ctx)
	if err != nil {
		return "", err
	}
	after, err := database.TrimDecisions(ctx, through, hash)
	if errors.Is(err, controlstate.ErrStoredUnconfirmed) {
		return "", fmt.Errorf("trim the record: %w; find out what changed at that path, then run es decisions export to see which entries the record has", err)
	}
	if errors.Is(err, controlstate.ErrCommitUnknown) {
		return "", fmt.Errorf("trim the record: %w: run es decisions export to see which entries it has", err)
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
	return fmt.Sprintf("es decisions trim: removed entries %d to %d; the record has entries %d to %d and room for %d more",
		first, through, after.First, after.Last, max(controlstate.MaxDecisions-after.Count(), 0))
}

// decisionsUsage is how `es decisions` is called.
const decisionsUsage = `usage: es decisions export -config <es.json> [-after <n>]
       es decisions trim -config <es.json> -through <n> -hash <sha256:...>`

// exportDecisionsCommand prints the entries on stdout and what it says about
// them on stderr, so that the output is the entries alone.
func exportDecisionsCommand(flags *flag.FlagSet) func() (stateWork, error) {
	text := flags.String("after", "0", "print only the entries after this one")
	return func() (stateWork, error) {
		after, err := parseNumber("-after", *text, 0, "an entry")
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) error {
			line, err := ExportDecisions(ctx, cfg, after, stdout)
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

// RunDecisions runs a command of `es decisions` with the arguments after
// `es decisions`, and returns the process's exit code: 0 done, 1 refused, 2 a
// usage error (.docs/system_overview/configuration.md, "state"). ES must not be
// running: the installation database is open to one process at a time. No command
// has a time limit: each reads the whole record.
func RunDecisions(args []string, stdout, stderr io.Writer) int {
	return runCommand("es decisions", decisionsUsage, map[string]command{
		"export": withConfig(exportDecisionsCommand),
		"trim":   withConfig(trimDecisionsCommand),
	}, args, stdout, stderr)
}
