package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// Step 8 of the revocation runbook (.runbooks/system/Governed Execution ES
// Revoke An Artifact Or Signer.md) stops a publisher: a Python program removes
// every entry of authorization.allowed_spiffe_path_prefixes in ags.json that
// lets the caller publish, and prints only the allowlist, because ags.json
// holds AGS's private signing key. The tests below cut that program out of the
// runbook byte for byte, run it the way the runbook does (python3 -I, the
// program on standard input, the same arguments), and load every result with
// AGS's own Load, so a change to the program that breaks a promise the runbook
// makes fails here.

const step8RunbookPath = "../../.runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"

// step8Command is the program's command line, as the runbook gives it. The
// tests pass the arguments in this order.
const step8Command = `python3 -I - /etc/execution-substrate/ags.json "$CALLER" <<'PY'`

func step8Program(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(step8RunbookPath)
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	blocks := regexp.MustCompile("(?ms)^```bash\n(?:[^`\n][^\n]*\n)*?"+regexp.QuoteMeta(step8Command)+"\n(.*?)\nPY\n```$").FindAllStringSubmatch(string(raw), -1)
	if len(blocks) != 1 {
		t.Fatalf("runbook has %d blocks with the command line\n%s\nwant 1 (step 8). Update this test with the runbook.", len(blocks), step8Command)
	}
	return blocks[0][1] + "\n"
}

type step8Rig struct {
	python, program, privateKey string
	base                        map[string]any
}

func newStep8Rig(t *testing.T) *step8Rig {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("the runbook's program needs python3: %v", err)
	}
	cfg := validTestConfig(t)
	payload, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err := json.Unmarshal(payload, &base); err != nil {
		t.Fatal(err)
	}
	return &step8Rig{python: python, program: step8Program(t), privateKey: cfg.Signer.PrivateKeyHex, base: base}
}

// config is the test's valid ags.json with the given allowlist, as Go writes
// it (one line, no indentation).
func (r *step8Rig) config(t *testing.T, entries ...any) []byte {
	t.Helper()
	doc := map[string]any{}
	for k, v := range r.base {
		doc[k] = v
	}
	doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": entries}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func (r *step8Rig) write(t *testing.T, payload []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ags.json")
	if err := os.WriteFile(path, payload, 0o640); err != nil {
		t.Fatal(err)
	}
	// WriteFile's mode is cut by the umask.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

// run runs the program as the runbook does and returns its standard output,
// standard error and exit status. It fails the test if either output holds
// AGS's private key.
func (r *step8Rig) run(t *testing.T, path, caller string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(r.python, "-I", "-", path, caller)
	cmd.Stdin = strings.NewReader(r.program)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	status := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("run step 8: %v", err)
		}
		status = exit.ExitCode()
	}
	for _, out := range []string{stdout.String(), stderr.String()} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(r.privateKey)) {
			t.Fatalf("step 8 printed AGS's private key:\n%s", out)
		}
	}
	return stdout.String(), stderr.String(), status
}

type step8FileState struct {
	mode     os.FileMode
	uid, gid uint32
	bytes    []byte
}

func step8StateOf(t *testing.T, path string) step8FileState {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sys := info.Sys().(*syscall.Stat_t)
	return step8FileState{mode: info.Mode(), uid: sys.Uid, gid: sys.Gid, bytes: payload}
}

// requireOnlyTheConfig fails the test when the program left a temporary file
// beside the config.
func requireOnlyTheConfig(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("the config's folder holds %v, want only %s", names, filepath.Base(path))
	}
}

// requireRemoved runs the program on a config with the entries before and
// requires the lines the runbook names, the entries after, AGS's Load to
// accept the result, every other field unchanged, the owner, group and mode
// kept, two-space indentation and no temporary file.
func (r *step8Rig) requireRemoved(t *testing.T, path, caller string, wantLines []string, after []string) {
	t.Helper()
	before := step8StateOf(t, path)
	stdout, stderr, status := r.run(t, path, caller)
	if status != 0 || stderr != "" {
		t.Fatalf("step 8 exited %d with\n%s%s", status, stdout, stderr)
	}
	quoted := make([]string, len(after))
	for i, entry := range after {
		quoted[i] = "'" + entry + "'"
	}
	want := strings.Join(append(wantLines, "the file keeps its owner and mode", "allowed_spiffe_path_prefixes: ["+strings.Join(quoted, ", ")+"]"), "\n") + "\n"
	if stdout != want {
		t.Fatalf("step 8 printed\n%s\nwant\n%s", stdout, want)
	}
	now := step8StateOf(t, path)
	if now.mode != before.mode || now.uid != before.uid || now.gid != before.gid {
		t.Fatalf("step 8 changed the config from %v %d:%d to %v %d:%d", before.mode, before.uid, before.gid, now.mode, now.uid, now.gid)
	}
	if !bytes.HasPrefix(now.bytes, []byte("{\n  \"")) || !bytes.HasSuffix(now.bytes, []byte("}\n")) {
		t.Fatalf("step 8 did not write two-space indentation and a final line break:\n%.80s", now.bytes)
	}
	requireOnlyTheConfig(t, path)
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("AGS refuses the config step 8 wrote: %v", err)
	}
	if !reflect.DeepEqual(loaded.Authorization.AllowedSPIFFEPathPrefixes, after) {
		t.Fatalf("allowlist after step 8 = %q, want %q", loaded.Authorization.AllowedSPIFFEPathPrefixes, after)
	}
	var was, is map[string]any
	if err := json.Unmarshal(before.bytes, &was); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(now.bytes, &is); err != nil {
		t.Fatal(err)
	}
	afterAny := make([]any, len(after))
	for i, entry := range after {
		afterAny[i] = entry
	}
	was["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = afterAny
	if !reflect.DeepEqual(was, is) {
		t.Fatalf("step 8 changed another field:\nbefore %v\nafter  %v", was, is)
	}
}

// requireUnchanged runs the program and requires its exit status, its whole
// output and a config that is byte for byte as it was, with no temporary file.
func (r *step8Rig) requireUnchanged(t *testing.T, path, caller string, wantStatus int, wantStdout, wantStderr string) {
	t.Helper()
	before := step8StateOf(t, path)
	stdout, stderr, status := r.run(t, path, caller)
	if status != wantStatus || stdout != wantStdout || stderr != wantStderr {
		t.Fatalf("step 8 exited %d with\nstdout %q\nstderr %q\nwant %d with\nstdout %q\nstderr %q", status, stdout, stderr, wantStatus, wantStdout, wantStderr)
	}
	if now := step8StateOf(t, path); !reflect.DeepEqual(now, before) {
		t.Fatalf("step 8 changed the config:\n%s", now.bytes)
	}
	requireOnlyTheConfig(t, path)
}

func TestRevocationRunbookStep8RemovesEveryEntryThatLetsTheCallerPublish(t *testing.T) {
	rig := newStep8Rig(t)
	t.Run("own entry", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "operator/local", "service/control-plane", "user/alice"))
		rig.requireRemoved(t, path, "service/control-plane", []string{"removed 'service/control-plane'"}, []string{"operator/local", "user/alice"})
	})
	t.Run("every copy", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "service/ci", "operator/local", "service/ci"))
		rig.requireRemoved(t, path, "service/ci", []string{"removed 'service/ci'", "removed 'service/ci'"}, []string{"operator/local"})
	})
	t.Run("prefix entry", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "operator/local", "service/ci", "service/ci/runner-1", "service/ci-other"))
		rig.requireRemoved(t, path, "service/ci/runner-1", []string{
			"removed 'service/ci', a prefix of 'service/ci/runner-1': every other caller whose path starts with 'service/ci/' cannot publish either",
			"removed 'service/ci/runner-1'",
		}, []string{"operator/local", "service/ci-other"})
	})
	t.Run("no entry", func(t *testing.T) {
		// An entry that only begins like the caller's path, and one below
		// it, do not let it publish (internal/callerallowlist.Matches).
		path := rig.write(t, rig.config(t, "operator/local", "service/control", "service/control-plane/worker"))
		rig.requireUnchanged(t, path, "service/control-plane", 0,
			"no entry lets service/control-plane publish; the file is unchanged\nallowed_spiffe_path_prefixes: ['operator/local', 'service/control', 'service/control-plane/worker']\n", "")
	})
}

func TestRevocationRunbookStep8RefusesAndChangesNothing(t *testing.T) {
	rig := newStep8Rig(t)
	const repair = "; repair it with the tool that wrote it; nothing changed\n"
	t.Run("empty allowlist", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "service/ci", "service/ci/runner-1"))
		rig.requireUnchanged(t, path, "service/ci/runner-1", 1, "",
			"removing 'service/ci', 'service/ci/runner-1' would leave the allowlist empty, and AGS refuses to start with an empty allowlist; to stop every publisher, revoke the AGS signer with step 2; nothing changed\n")
	})
	for _, caller := range []string{"", "spiffe://execution.internal/service/ci", "/service/ci", "service/ci/", "service//ci", "service/./ci", "service/../ci", "service/c i", "service/ci\n"} {
		t.Run("caller "+caller, func(t *testing.T) {
			path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
			rig.requireUnchanged(t, path, caller, 1, "",
				"CALLER must be the caller's SPIFFE path without spiffe://execution.internal/, such as service/control-plane; nothing changed\n")
		})
	}
	t.Run("symbolic link", func(t *testing.T) {
		target := rig.write(t, rig.config(t, "operator/local", "service/ci"))
		link := filepath.Join(t.TempDir(), "ags.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		before := step8StateOf(t, target)
		rig.requireUnchanged(t, link, "service/ci", 1, "",
			link+" is a symbolic link; run this command on the file it points to; nothing changed\n")
		if now := step8StateOf(t, target); !reflect.DeepEqual(now, before) {
			t.Fatalf("step 8 changed the file the link points to")
		}
	})
	config := string(rig.config(t, "operator/local", "service/ci"))
	for _, tc := range []struct{ name, raw, stderr string }{
		{"two spellings at the top", strings.Replace(config, `"authorization":`, `"Authorization":{"allowed_spiffe_path_prefixes":["operator/local"]},"authorization":`, 1), "the file names 'authorization' twice at one level, in some letter case" + repair},
		{"a spelling Go folds", strings.Replace(config, `"signer":`, `"ſigner":{},"signer":`, 1), "the file names 'signer' twice at one level, in some letter case" + repair},
		{"the same name twice", strings.Replace(config, `"key_id":`, `"key_id":"other","key_id":`, 1), "the file names 'key_id' twice at one level, in some letter case" + repair},
		{"NaN", strings.Replace(config, `"port":8444`, `"port":NaN`, 1), "the file holds NaN, which AGS refuses" + repair},
		{"only another spelling", strings.Replace(config, `"authorization":`, `"Authorization":`, 1), "the file has no authorization.allowed_spiffe_path_prefixes list of strings" + repair},
		{"not a list", strings.Replace(config, `["operator/local","service/ci"]`, `"service/ci"`, 1), "the file has no authorization.allowed_spiffe_path_prefixes list of strings" + repair},
		{"not strings", strings.Replace(config, `["operator/local","service/ci"]`, `["operator/local",7]`, 1), "the file has no authorization.allowed_spiffe_path_prefixes list of strings" + repair},
		{"not an object", `["service/ci"]`, "the file has no authorization.allowed_spiffe_path_prefixes list of strings" + repair},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == config {
				t.Fatalf("setup: the replacement found nothing")
			}
			path := rig.write(t, []byte(tc.raw))
			rig.requireUnchanged(t, path, "service/ci", 1, "", tc.stderr)
		})
	}
}

// TestRevocationRunbookStep8KeepsAnotherOwner gives the config an owner and
// group that a file the program creates would not have, so keeping them
// takes the program's chown.
func TestRevocationRunbookStep8KeepsAnotherOwner(t *testing.T) {
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid, gid = 1234, 5678
	} else {
		groups, err := os.Getgroups()
		if err != nil {
			t.Fatalf("groups: %v", err)
		}
		for _, group := range groups {
			if group != os.Getegid() {
				gid = group
				break
			}
		}
		if gid < 0 {
			// The CI test gate fails on a test that skips itself unless the
			// list of environment-only tests names it.
			t.Skip("not root and no second group: a file step 8 creates would have the config's owner and group, so keeping them shows nothing")
		}
	}
	rig := newStep8Rig(t)
	path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatalf("chown config: %v", err)
	}
	before := step8StateOf(t, path)
	if (uid >= 0 && before.uid != uint32(uid)) || before.gid != uint32(gid) {
		t.Fatalf("setup: config is %d:%d, want %d:%d", before.uid, before.gid, uid, gid)
	}
	// requireRemoved fails when the owner, group or mode changed.
	rig.requireRemoved(t, path, "service/ci", []string{"removed 'service/ci'"}, []string{"operator/local"})
}
