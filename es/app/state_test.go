package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	egscontract "execution-substrate/egs/contract"
	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// newESStateFolder makes a folder with a new installation database, its
// trust floor at 0, as `es state init -trust-floor 0` makes on a new host.
func newESStateFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), dir, 0); err != nil {
		t.Fatalf("make the installation database: %v", err)
	}
	return dir
}

// -trust-floor takes one canonical whole number from 0 to the highest
// sequence EGS can sign, and nothing else.
func TestParseTrustFloorTakesOnlyACanonicalSequence(t *testing.T) {
	high := strconv.FormatInt(egscontract.MaxTrustModelSequence, 10)
	for text, want := range map[string]int64{"0": 0, "1": 1, "17": 17, high: egscontract.MaxTrustModelSequence} {
		if got, err := esapp.ParseTrustFloor(text); err != nil || got != want {
			t.Fatalf("-trust-floor %q: %d %v, want %d", text, got, err, want)
		}
	}
	if _, err := esapp.ParseTrustFloor(""); err == nil || !strings.Contains(err.Error(), "-trust-floor is required") {
		t.Fatalf("no -trust-floor: %v", err)
	}
	over := strconv.FormatInt(egscontract.MaxTrustModelSequence+1, 10)
	for _, text := range []string{"-1", "+1", "01", "00", " 1", "1 ", "1.0", "1e3", "0x10", "abc", over, "9223372036854775808"} {
		if _, err := esapp.ParseTrustFloor(text); err == nil || !strings.Contains(err.Error(), "is not a whole number from 0 to "+high) {
			t.Fatalf("-trust-floor %q: %v", text, err)
		}
	}
}

// es state init makes the database once; es state restore raises the
// epoch and takes the higher of the restored floor and the given one, and
// ES then accepts only a sequence above it.
func TestStateInitAndRestoreLines(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := esconfig.Config{State: esconfig.StateConfig{Dir: dir}}
	line, err := esapp.InitState(ctx, cfg, 5)
	if err != nil || !strings.HasPrefix(line, "es state init: installation ") ||
		!strings.HasSuffix(line, ", epoch 1, trust floor sequence 5; ES accepts only EGS trust under a sequence above 5") {
		t.Fatalf("init: %q %v", line, err)
	}
	if _, err := esapp.InitState(ctx, cfg, 5); !errors.Is(err, controlstate.ErrExists) {
		t.Fatalf("a second init: %v, want %v", err, controlstate.ErrExists)
	}
	for _, step := range []struct {
		given int64
		want  string
	}{
		{3, ", epoch 1 to 2, trust floor sequence 5 (restored 5, given 3); ES accepts only EGS trust under a sequence above 5: "},
		{9, ", epoch 2 to 3, trust floor sequence 9 (restored 5, given 9); ES accepts only EGS trust under a sequence above 9: "},
	} {
		line, err := esapp.RestoreState(ctx, cfg, step.given)
		if err != nil || !strings.HasPrefix(line, "es state restore: installation ") || !strings.Contains(line, step.want) ||
			!strings.HasSuffix(line, "set EGS's update_revision above it and restart EGS before you start ES") {
			t.Fatalf("restore with %d: %q %v", step.given, line, err)
		}
	}
	for name, run := range map[string]func(context.Context, esconfig.Config, int64) (string, error){
		"init": esapp.InitState, "restore": esapp.RestoreState,
	} {
		if _, err := run(ctx, esconfig.Config{}, 0); err == nil || !strings.Contains(err.Error(), "state.dir is not set in the config") {
			t.Fatalf("%s without state.dir: %v", name, err)
		}
	}
}
