package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	egscontract "execution-substrate/egs/contract"
	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

// newESStateFolder makes a folder with a new installation database, its
// trust floor at 0, as `es state init -highest-egs-revision 0` makes on a new host,
// and installs an owner policy that permits everything.
func newESStateFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), dir, 0); err != nil {
		t.Fatalf("make the installation database: %v", err)
	}
	ownerpolicytest.Install(t, dir, ownerpolicytest.PermitEverything)
	return dir
}

// -highest-egs-revision takes one canonical whole number from 0 to one below the
// highest sequence EGS can sign, and nothing else: a floor at the highest
// sequence would leave EGS no sequence above it, and no tool lowers a floor.
func TestParseTrustFloorTakesOnlyACanonicalSequence(t *testing.T) {
	high := strconv.FormatInt(egscontract.MaxTrustModelSequence-1, 10)
	for text, want := range map[string]int64{"0": 0, "1": 1, "17": 17, high: egscontract.MaxTrustModelSequence - 1} {
		if got, err := esapp.ParseTrustFloor(text); err != nil || got != want {
			t.Fatalf("-highest-egs-revision %q: %d %v, want %d", text, got, err, want)
		}
	}
	if _, err := esapp.ParseTrustFloor(""); err == nil || !strings.Contains(err.Error(), "-highest-egs-revision is required") {
		t.Fatalf("no -highest-egs-revision: %v", err)
	}
	highest := strconv.FormatInt(egscontract.MaxTrustModelSequence, 10)
	over := strconv.FormatInt(egscontract.MaxTrustModelSequence+1, 10)
	for _, text := range []string{"-1", "+1", "01", "00", " 1", "1 ", "1.0", "1e3", "0x10", "abc", highest, over, "9223372036854775808"} {
		if _, err := esapp.ParseTrustFloor(text); err == nil || !strings.Contains(err.Error(), "is not a whole number from 0 to "+high+", one below the highest sequence EGS can sign") {
			t.Fatalf("-highest-egs-revision %q: %v", text, err)
		}
	}
}

// es state init makes the database once; es state mark-restored raises the
// epoch and takes the higher of the restored floor and the given one, and
// ES then accepts only a sequence above it.
func TestStateInitAndMarkRestoredLines(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The state commands read only state.dir, so the test names no
	// admission policy.
	cfg := esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil}
	line, err := esapp.InitState(ctx, cfg, 5)
	if err != nil || !strings.HasPrefix(line, "es state init: installation ") ||
		!strings.Contains(line, ", epoch 1, trust floor sequence 5; ES accepts only EGS trust under a sequence above 5, ") {
		t.Fatalf("init: %q %v", line, err)
	}
	if _, err := esapp.InitState(ctx, cfg, 5); !errors.Is(err, controlstate.ErrExists) {
		t.Fatalf("a second init: %v, want %v", err, controlstate.ErrExists)
	}
	for _, step := range []struct {
		given, policy int64
		digest        [32]byte
		want          string
	}{
		{3, 2, [32]byte{2}, ", epoch 1 to 2, trust floor sequence 5 (restored 5, given 3), policy floor revision 2 (restored 0, given 2); ES accepts only EGS trust under a sequence above 5: "},
		{9, 1, [32]byte{1}, ", epoch 2 to 3, trust floor sequence 9 (restored 5, given 9), policy floor revision 2 (restored 2, given 1); ES accepts only EGS trust under a sequence above 9: "},
	} {
		line, err := esapp.MarkStateRestored(ctx, cfg, step.given, step.policy, step.digest)
		if err != nil || !regexp.MustCompile(`^es state mark-restored: installation [0-9a-f]{16}, `).MatchString(line) || !strings.Contains(line, step.want) ||
			!strings.HasSuffix(line, "set EGS's update_revision above it and restart EGS before you start ES; "+
				"ES starts only under revision 2 of the owner policy or a later one: es policy show says which one is installed") {
			t.Fatalf("mark-restored with %d and %d: %q %v", step.given, step.policy, line, err)
		}
	}
	for name, run := range map[string]func() (string, error){
		"init": func() (string, error) { return esapp.InitState(ctx, esconfig.Config{AdmissionPolicy: nil}, 0) },
		"mark-restored": func() (string, error) {
			return esapp.MarkStateRestored(ctx, esconfig.Config{AdmissionPolicy: nil}, 0, 0, [32]byte{})
		},
	} {
		if _, err := run(); err == nil || !strings.Contains(err.Error(), "state.dir is not set in the config") {
			t.Fatalf("%s without state.dir: %v", name, err)
		}
	}
}

// exampleConfigWithStateDir writes the example es.json with keys of its own
// and an empty state.dir, and returns the file and that folder.
func exampleConfigWithStateDir(t *testing.T) (configPath, dir string) {
	t.Helper()
	example, err := os.ReadFile(filepath.Join(executionPlatformRepoRoot(t), ".examples", "config", "es.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(example, &doc); err != nil {
		t.Fatal(err)
	}
	// ES refuses the example's published keys, so the file gets keys of its
	// own, one per key ID.
	fresh := map[string]string{}
	for name, entry := range doc["verification"].(map[string]any) {
		entry := entry.(map[string]any)
		id, _ := entry["key_id"].(string)
		if fresh[id] == "" {
			public, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("verification.%s: %v", name, err)
			}
			fresh[id] = hex.EncodeToString(public)
		}
		entry["public_key_hex"] = fresh[id]
	}
	dir = filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc["state"] = map[string]any{"dir": dir}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	configPath = filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(configPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath, dir
}

// `es state` runs init or mark-restored against the config's state.dir, prints
// its one line and exits 0; a usage error exits 2 and a refusal 1, and
// neither changes the database.
func TestRunStateInitsAndMarksTheConfigsInstallationDatabase(t *testing.T) {
	configPath, dir := exampleConfigWithStateDir(t)
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := esapp.RunState(args, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	floor := func() controlstate.Floor {
		t.Helper()
		store, err := controlstate.Open(context.Background(), dir)
		if err != nil {
			t.Fatalf("open the installation database: %v", err)
		}
		defer store.Close()
		floor, err := store.Floor(context.Background(), controlstate.FloorTrustSequence)
		if err != nil {
			t.Fatal(err)
		}
		return floor
	}
	usage := "usage: es state init -config <es.json> -highest-egs-revision <n>\n" +
		"       es state mark-restored -config <es.json> -highest-egs-revision <n> -highest-policy-revision <n> [-policy-digest <sha256:...>]\n"
	for _, args := range [][]string{nil, {"start"}, {"restore"}, {"decisions"}, {"init", "-config", configPath, "-highest-egs-revision", "4", "extra"}} {
		if code, stdout, stderr := run(args...); code != 2 || stdout != "" || stderr != usage {
			t.Fatalf("es state %q: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	if code, _, stderr := run("init", "-config", configPath); code != 2 || !strings.Contains(stderr, "es state init: -highest-egs-revision is required") {
		t.Fatalf("init without -highest-egs-revision: exit %d, %q", code, stderr)
	}
	for text, want := range map[string]string{
		"":   "-highest-policy-revision is required: give the highest revision of the owner policy ever installed for this installation, from your record kept off it, or 0 if there was none",
		"-1": `-highest-policy-revision "-1" is not the number of a revision: give a whole number from 0`,
		"01": `-highest-policy-revision "01" is not the number of a revision: give a whole number from 0`,
	} {
		if code, _, stderr := run("mark-restored", "-config", configPath, "-highest-egs-revision", "4", "-highest-policy-revision", text); code != 2 || stderr != "es state mark-restored: "+want+"\n" {
			t.Fatalf("mark-restored with -highest-policy-revision %q: exit %d, %q", text, code, stderr)
		}
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, c := range []struct{ floor, digest, want string }{
		{"3", "", "-policy-digest is required: give the digest of revision 3 of the owner policy, the SHA-256 of its policy file, from your record"},
		{"3", digest[7:], fmt.Sprintf("-policy-digest: %q is not a digest written as sha256: and 64 lowercase hexadecimal digits", digest[7:])},
		{"0", digest, "-policy-digest is the digest of a revision, and -highest-policy-revision 0 says that there was none: leave it out, or give the number of that revision"},
	} {
		if code, _, stderr := run("mark-restored", "-config", configPath, "-highest-egs-revision", "4", "-highest-policy-revision", c.floor, "-policy-digest", c.digest); code != 2 || stderr != "es state mark-restored: "+c.want+"\n" {
			t.Fatalf("mark-restored with -highest-policy-revision %s -policy-digest %q: exit %d, %q", c.floor, c.digest, code, stderr)
		}
	}
	if code, _, stderr := run("init", "-config", filepath.Join(t.TempDir(), "missing.json"), "-highest-egs-revision", "4"); code != 1 || !strings.Contains(stderr, "es state init: load config: ") {
		t.Fatalf("init with a missing config: exit %d, %q", code, stderr)
	}
	if code, _, stderr := run("mark-restored", "-config", configPath, "-highest-egs-revision", "4", "-highest-policy-revision", "0"); code != 1 ||
		stderr != "es state mark-restored: mark the installation database in "+dir+" as restored: the installation database does not exist; fix this and run es state mark-restored again before you start ES\n" {
		t.Fatalf("mark-restored before init: exit %d, %q", code, stderr)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("the refusals left %d files in state.dir (%v)", len(entries), err)
	}
	if code, stdout, stderr := run("init", "-config", configPath, "-highest-egs-revision", "4"); code != 0 || stderr != "" ||
		!strings.HasPrefix(stdout, "es state init: installation ") || !strings.HasSuffix(stdout, "trust floor sequence 4; ES accepts only EGS trust under a sequence above 4, "+
		"and starts only once es policy install has installed the owner policy of this installation\n") {
		t.Fatalf("init: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if got := floor(); got.Value != 4 || got.DigestKnown || got.Epoch != 1 {
		t.Fatalf("after init the floor is %d (lists known %t) in epoch %d", got.Value, got.DigestKnown, got.Epoch)
	}
	if code, _, stderr := run("init", "-config", configPath, "-highest-egs-revision", "9"); code != 1 || !strings.Contains(stderr, "es state init: make the installation database in "+dir) {
		t.Fatalf("a second init: exit %d, %q", code, stderr)
	}
	if code, stdout, stderr := run("mark-restored", "-config", configPath, "-highest-egs-revision", "7", "-highest-policy-revision", "0"); code != 0 || stderr != "" ||
		!strings.Contains(stdout, ", epoch 1 to 2, trust floor sequence 7 (restored 4, given 7), policy floor revision 0 (restored 0, given 0); ") {
		t.Fatalf("mark-restored: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if got := floor(); got.Value != 7 || got.DigestKnown || got.Epoch != 2 {
		t.Fatalf("after mark-restored the floor is %d (lists known %t) in epoch %d", got.Value, got.DigestKnown, got.Epoch)
	}
}

// RT4-N1 of red-team 04 of ES #160. es state mark-restored that fails names the
// next action: ES must not start before the restore rule has been applied,
// or it would run on the restored floor, and running es state mark-restored again
// is always safe. Here it fails because another process holds the
// database, as a running ES does.
func TestMarkRestoredThatFailsNamesTheNextAction(t *testing.T) {
	ctx := context.Background()
	dir := newESStateFolder(t)
	store, err := controlstate.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, err = esapp.MarkStateRestored(ctx, esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil}, 5, 0, [32]byte{})
	if !errors.Is(err, controlstate.ErrHeld) || !strings.HasPrefix(err.Error(), "mark the installation database in "+dir+" as restored: another process has the installation database open") ||
		!strings.HasSuffix(err.Error(), "; fix this and run es state mark-restored again before you start ES") {
		t.Fatalf("es state mark-restored while the database is held: %v", err)
	}
}

// RT160-6 of red-team 01 of ES #160. es state init in a folder that already
// holds the database refuses, and says what to do next: ES uses the
// database as it is, and an interrupted init is cleared by removing the
// files and running init again.
func TestStateInitOnAnExistingDatabaseNamesTheNextAction(t *testing.T) {
	dir := newESStateFolder(t)
	cfg := esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil}
	_, err := esapp.InitState(context.Background(), cfg, 5)
	if !errors.Is(err, controlstate.ErrExists) || !strings.Contains(err.Error(),
		"ES uses it as it is, and es state mark-restored applies the restore rule to it; if an es state init was interrupted, remove the files in "+dir+" and run es state init again") {
		t.Fatalf("es state init over an existing database: %v", err)
	}
}
