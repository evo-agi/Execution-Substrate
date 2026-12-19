package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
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
	// sandbox, when set, is the command line prefix that runs the program
	// in step8Sandbox (TestRevocationRunbookStep8CanWriteOnlyItsFolder).
	sandbox []string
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

// printsTheKey reports whether output holds AGS's private key: its hex in
// either case, its raw bytes, or its base64 in any of the four encodings,
// each for the 32-byte seed and for the 64-byte key. It does not see a key
// cut into pieces or encoded some other way.
func (r *step8Rig) printsTheKey(output string) bool {
	if strings.Contains(strings.ToLower(output), strings.ToLower(r.privateKey)) {
		return true
	}
	key, err := hex.DecodeString(r.privateKey)
	if err != nil {
		panic(fmt.Sprintf("the test's private key is not hex: %v", err))
	}
	forms := [][]byte{key}
	if len(key) == ed25519.SeedSize {
		forms = append(forms, ed25519.NewKeyFromSeed(key))
	} else {
		forms = append(forms, key[:ed25519.SeedSize])
	}
	for _, form := range forms {
		if strings.Contains(output, string(form)) {
			return true
		}
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			// The last characters of an encoding depend on what follows,
			// so look for the part that does not.
			text := encoding.EncodeToString(form)
			if strings.Contains(output, text[:len(form)/3*4]) {
				return true
			}
		}
	}
	return false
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
	return r.writeMode(t, payload, 0o640)
}

// writeMode writes the config with the given permission bits, setgid
// included, and fails the test when the file does not get them.
func (r *step8Rig) writeMode(t *testing.T, payload []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ags.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	// WriteFile's mode is cut by the umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != mode {
		t.Fatalf("setup: config is %v, want %v", info.Mode(), mode)
	}
	return path
}

// run runs the program as the runbook does and returns its standard output,
// standard error and exit status. It fails the test if either output holds
// AGS's private key.
func (r *step8Rig) run(t *testing.T, path, caller string) (string, string, int) {
	t.Helper()
	return r.runVia(t, nil, path, caller)
}

// runVia runs the program as run does, through the command line prefix when
// one is given; prefix must end by running its arguments.
func (r *step8Rig) runVia(t *testing.T, prefix []string, path, caller string) (string, string, int) {
	t.Helper()
	args := append(append(append([]string{}, prefix...), r.sandbox...), r.python, "-I", "-", path, caller)
	cmd := exec.Command(args[0], args[1:]...)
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
		if r.printsTheKey(out) {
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
	beforeInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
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
	nowInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(beforeInfo, nowInfo) {
		t.Fatalf("step 8 wrote into the config instead of replacing it with a new file")
	}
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
	beforeInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, status := r.run(t, path, caller)
	if status != wantStatus || stdout != wantStdout || stderr != wantStderr {
		t.Fatalf("step 8 exited %d with\nstdout %q\nstderr %q\nwant %d with\nstdout %q\nstderr %q", status, stdout, stderr, wantStatus, wantStdout, wantStderr)
	}
	if now := step8StateOf(t, path); !reflect.DeepEqual(now, before) {
		t.Fatalf("step 8 changed the config:\n%s", now.bytes)
	}
	if nowInfo, err := os.Lstat(path); err != nil || !os.SameFile(beforeInfo, nowInfo) {
		t.Fatalf("step 8 replaced the config (%v)", err)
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
		// service/ci/runner-2 has an entry of its own, so it can still
		// publish, as the line for the prefix says.
		path := rig.write(t, rig.config(t, "operator/local", "service/ci", "service/ci/runner-1", "service/ci-other", "service/ci/runner-2"))
		rig.requireRemoved(t, path, "service/ci/runner-1", []string{
			"removed 'service/ci', a prefix of 'service/ci/runner-1': every other caller whose path starts with 'service/ci/' loses that entry too, and one with an entry of its own can still publish",
			"removed 'service/ci/runner-1'",
		}, []string{"operator/local", "service/ci-other", "service/ci/runner-2"})
	})
	// AGS accepts a path segment of letters in either case, digits, "_",
	// "." and "-" (internal/callerauth), so step 8 must accept each.
	for _, caller := range []string{"service/my_app", "service/ci.v2", "service/CI", "Service/ci-2"} {
		t.Run("caller "+caller, func(t *testing.T) {
			path := rig.write(t, rig.config(t, "operator/local", caller))
			rig.requireRemoved(t, path, caller, []string{"removed '" + caller + "'"}, []string{"operator/local"})
		})
	}
	// AGS matches caller paths and the "user" namespace in exact case
	// (internal/callerallowlist.Matches, internal/callerauth), so step 8 does
	// too: User/alice is not a user/<name> caller, and an entry in another
	// case names another caller. The namespace is the whole first segment
	// (callerauth's NamespaceIssuer.within), so users/alice is not a
	// user/<name> caller either.
	t.Run("users/alice is not a user/<name> caller", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "operator/local", "users/alice"))
		rig.requireRemoved(t, path, "users/alice", []string{"removed 'users/alice'"}, []string{"operator/local"})
	})
	t.Run("User/alice is not a user/<name> caller", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "operator/local", "User/alice"))
		rig.requireRemoved(t, path, "User/alice", []string{"removed 'User/alice'"}, []string{"operator/local"})
	})
	t.Run("an entry in another case is another caller", func(t *testing.T) {
		path := rig.write(t, rig.config(t, "operator/local", "Service/control-plane", "service/control-plane"))
		rig.requireRemoved(t, path, "service/control-plane", []string{"removed 'service/control-plane'"}, []string{"operator/local", "Service/control-plane"})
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
	for _, caller := range []string{"user/alice", "user"} {
		t.Run("caller "+caller, func(t *testing.T) {
			path := rig.write(t, rig.config(t, "operator/local", "user/alice"))
			rig.requireUnchanged(t, path, caller, 1, "",
				"revoke a user/<name> caller with step 9 of the User Identity runbook, which removes it from both allowlists; nothing changed\n")
		})
	}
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
		{"Infinity", strings.Replace(config, `"port":8444`, `"port":Infinity`, 1), "the file holds Infinity, which AGS refuses" + repair},
		{"-Infinity", strings.Replace(config, `"port":8444`, `"port":-Infinity`, 1), "the file holds -Infinity, which AGS refuses" + repair},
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

// TestRevocationRunbookStep8KeepsTheMode runs the program on configs whose
// permission bits differ from 0640, setgid included.
func TestRevocationRunbookStep8KeepsTheMode(t *testing.T) {
	rig := newStep8Rig(t)
	for _, mode := range []os.FileMode{0o600, 0o640 | os.ModeSetgid} {
		t.Run(mode.String(), func(t *testing.T) {
			path := rig.writeMode(t, rig.config(t, "operator/local", "service/ci"), mode)
			// requireRemoved fails when the mode changed.
			rig.requireRemoved(t, path, "service/ci", []string{"removed 'service/ci'"}, []string{"operator/local"})
		})
	}
}

// TestRevocationRunbookStep8ChangesNothingWhenTheWriteFails makes the write
// of the new config fail, with a file size limit (Python ignores SIGXFSZ, so
// the write raises), and requires the config byte for byte as it was, the
// same file, and no temporary file beside it.
func TestRevocationRunbookStep8ChangesNothingWhenTheWriteFails(t *testing.T) {
	rig := newStep8Rig(t)
	entries := []any{"operator/local", "service/ci"}
	for i := 0; i < 400; i++ {
		entries = append(entries, fmt.Sprintf("service/padding-%03d", i))
	}
	path := rig.write(t, rig.config(t, entries...))
	before := step8StateOf(t, path)
	// ulimit -f counts blocks of 512 or 1024 bytes, depending on the shell.
	if len(before.bytes) < 4096 {
		t.Fatalf("setup: config is %d bytes, want well over one block", len(before.bytes))
	}
	beforeInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, status := rig.runVia(t, []string{"/bin/sh", "-c", `ulimit -f 1 && exec "$@"`, "sh"}, path, "service/ci")
	if status == 0 || stdout != "" || !strings.Contains(stderr, "File too large") {
		t.Fatalf("step 8 exited %d with\nstdout %q\nstderr %q\nwant a failed write", status, stdout, stderr)
	}
	if now := step8StateOf(t, path); !reflect.DeepEqual(now, before) {
		t.Fatalf("a failed write changed the config")
	}
	if nowInfo, err := os.Lstat(path); err != nil || !os.SameFile(beforeInfo, nowInfo) {
		t.Fatalf("a failed write replaced the config (%v)", err)
	}
	requireOnlyTheConfig(t, path)
}

// step8DurabilityHarness runs step 8's program, read from standard input,
// in a Python whose os.fsync, os.replace and tempfile.mkstemp record what each
// touched (by fstat and lstat), then records the config's and its folder's
// final identity. It writes the record as JSON to the file named first.
const step8DurabilityHarness = `
import json, os, stat, sys, tempfile
log_path, path, caller = sys.argv[1:4]
program = sys.stdin.read()
events = []
real_fsync, real_replace, real_mkstemp = os.fsync, os.replace, tempfile.mkstemp
def fsync(fd):
    st = os.fstat(fd)
    events.append({"op": "fsync", "dir": stat.S_ISDIR(st.st_mode), "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size})
    return real_fsync(fd)
def replace(src, dst, **kw):
    events.append({"op": "replace", "ino": os.lstat(src).st_ino, "path": os.path.abspath(dst)})
    return real_replace(src, dst, **kw)
def mkstemp(*a, **kw):
    fd, name = real_mkstemp(*a, **kw)
    events.append({"op": "mkstemp", "path": os.path.dirname(os.path.abspath(name))})
    return fd, name
os.fsync, os.replace, tempfile.mkstemp = fsync, replace, mkstemp
sys.argv = ["-", path, caller]
try:
    exec(compile(program, "<stdin>", "exec"), {"__name__": "__main__"})
finally:
    config, folder = os.stat(path), os.stat(os.path.dirname(os.path.abspath(path)))
    events.append({"op": "end", "path": os.path.abspath(path), "ino": config.st_ino, "size": config.st_size})
    events.append({"op": "end", "path": os.path.dirname(os.path.abspath(path)), "dir": True, "dev": folder.st_dev, "ino": folder.st_ino})
    with open(log_path, "w") as out:
        json.dump(events, out)
`

type step8Event struct {
	Op   string `json:"op"`
	Dir  bool   `json:"dir"`
	Dev  int64  `json:"dev"`
	Ino  uint64 `json:"ino"`
	Size int64  `json:"size"`
	Path string `json:"path"`
}

// step8DurabilityProblems says what keeps the program's new config from
// surviving a power cut, from the harness's record: the temporary file must be
// made once, in the config's folder, so that the rename replaces the config on
// the same file system; the file that ends up at the config's path must be
// fsynced with all its bytes before the one os.replace puts it there; and the
// config's folder must be fsynced after it.
func step8DurabilityProblems(events []step8Event) []string {
	var problems []string
	if len(events) < 2 || events[len(events)-2].Op != "end" || events[len(events)-1].Op != "end" {
		return []string{"the harness did not record the end state"}
	}
	config, folder := events[len(events)-2], events[len(events)-1]
	events = events[:len(events)-2]
	var made []string
	for _, event := range events {
		if event.Op == "mkstemp" {
			made = append(made, event.Path)
		}
	}
	if len(made) != 1 || made[0] != folder.Path {
		problems = append(problems, fmt.Sprintf("the temporary file was made in %q, want once in the config's folder %q", made, folder.Path))
	}
	replaced := -1
	for i, event := range events {
		if event.Op == "replace" && event.Path == config.Path {
			if replaced >= 0 {
				replaced = -2
				break
			}
			replaced = i
		}
	}
	if replaced < 0 || events[replaced].Ino != config.Ino {
		return append(problems, "the new config did not reach the config's path by one os.replace")
	}
	synced := false
	for _, event := range events[:replaced] {
		synced = synced || (event.Op == "fsync" && !event.Dir && event.Ino == config.Ino && event.Size == config.Size)
	}
	if !synced {
		problems = append(problems, "the new config was not fsynced with all its bytes before os.replace put it in place")
	}
	synced = false
	for _, event := range events[replaced+1:] {
		synced = synced || (event.Op == "fsync" && event.Dir && event.Ino == folder.Ino && event.Dev == folder.Dev)
	}
	if !synced {
		problems = append(problems, "the config's folder was not fsynced after os.replace")
	}
	return problems
}

// TestRevocationRunbookStep8WritesDurably runs step 8's program in the
// harness and requires a write that survives a power cut (see
// step8DurabilityProblems). It also checks the check on records that break
// each rule.
func TestRevocationRunbookStep8WritesDurably(t *testing.T) {
	rig := newStep8Rig(t)
	path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
	logPath := filepath.Join(t.TempDir(), "events.json")
	cmd := exec.Command(rig.python, "-I", "-c", step8DurabilityHarness, logPath, path, "service/ci")
	cmd.Stdin = strings.NewReader(rig.program)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run step 8 in the harness: %v\n%s", err, output)
	}
	if rig.printsTheKey(string(output)) {
		t.Fatalf("step 8 printed AGS's private key")
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var events []step8Event
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatalf("read the harness record: %v", err)
	}
	if problems := step8DurabilityProblems(events); len(problems) != 0 {
		t.Fatalf("step 8's write would not survive a power cut:\n%s", strings.Join(problems, "\n"))
	}
	if loaded, err := Load(path); err != nil || !reflect.DeepEqual(loaded.Authorization.AllowedSPIFFEPathPrefixes, []string{"operator/local"}) {
		t.Fatalf("after the harness run, AGS loads %v (%v)", loaded, err)
	}

	// The check refuses a record that breaks each rule.
	folder := step8Event{Op: "end", Path: "/etc/x", Dir: true, Dev: 1, Ino: 2}
	config := step8Event{Op: "end", Path: "/etc/x/ags.json", Ino: 3, Size: 10}
	good := []step8Event{
		{Op: "mkstemp", Path: "/etc/x"},
		{Op: "fsync", Ino: 3, Size: 10},
		{Op: "replace", Ino: 3, Path: "/etc/x/ags.json"},
		{Op: "fsync", Dir: true, Dev: 1, Ino: 2},
	}
	if problems := step8DurabilityProblems(append(slices.Clone(good), config, folder)); len(problems) != 0 {
		t.Fatalf("the check refuses a good record: %q", problems)
	}
	for name, edit := range map[string]func([]step8Event) []step8Event{
		"temporary file elsewhere":       func(e []step8Event) []step8Event { e[0].Path = "/tmp"; return e },
		"no file fsync":                  func(e []step8Event) []step8Event { return slices.Delete(e, 1, 2) },
		"file fsync too early":           func(e []step8Event) []step8Event { e[1].Size = 0; return e },
		"file fsync after replace":       func(e []step8Event) []step8Event { e[1], e[2] = e[2], e[1]; return e },
		"fsync of another file":          func(e []step8Event) []step8Event { e[1].Ino = 9; return e },
		"no replace":                     func(e []step8Event) []step8Event { return slices.Delete(e, 2, 3) },
		"two replaces":                   func(e []step8Event) []step8Event { return slices.Insert(e, 2, e[2]) },
		"no folder fsync":                func(e []step8Event) []step8Event { return e[:3] },
		"folder fsync on the file":       func(e []step8Event) []step8Event { e[3] = step8Event{Op: "fsync", Ino: 3, Size: 10}; return e },
		"folder fsync before":            func(e []step8Event) []step8Event { return append([]step8Event{e[3]}, e[:3]...) },
		"a second temporary file":        func(e []step8Event) []step8Event { return slices.Insert(e, 1, step8Event{Op: "mkstemp", Path: "/tmp"}) },
		"a replace of another file":      func(e []step8Event) []step8Event { e[2].Ino = 9; return e },
		"file fsync on a folder":         func(e []step8Event) []step8Event { e[1].Dir = true; return e },
		"folder fsync not a folder":      func(e []step8Event) []step8Event { e[3].Dir = false; return e },
		"folder fsync on another device": func(e []step8Event) []step8Event { e[3].Dev = 7; return e },
	} {
		if problems := step8DurabilityProblems(append(edit(slices.Clone(good)), config, folder)); len(problems) == 0 {
			t.Errorf("the check accepts a record with %s", name)
		}
	}
	notEnd := folder
	notEnd.Op = "fsync"
	if problems := step8DurabilityProblems(append(slices.Clone(good), config, notEnd)); len(problems) == 0 {
		t.Errorf("the check accepts a record whose end state is missing")
	}
}

// TestRevocationRunbookStep8LeavesNothingInTheTemporaryFolder runs step 8
// with TMPDIR set to an empty folder and requires the folder to stay empty:
// a copy of the new ags.json, which holds AGS's private key, made with
// tempfile's default folder and left there, fails it. A control program run
// the same way must leave its file there, so the test fails if the rig stops
// passing TMPDIR on. TestRevocationRunbookStep8WritesNoOtherFile covers every
// other place.
func TestRevocationRunbookStep8LeavesNothingInTheTemporaryFolder(t *testing.T) {
	rig := newStep8Rig(t)
	path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	if _, stderr, status := rig.run(t, path, "service/ci"); status != 0 {
		t.Fatalf("step 8 exited %d: %s", status, stderr)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("step 8 left %d file(s) in the temporary folder", len(entries))
	}

	control := *rig
	control.program = "import os, tempfile\nos.close(tempfile.mkstemp()[0])\n"
	if _, stderr, status := control.run(t, path, "service/ci"); status != 0 {
		t.Fatalf("the control program exited %d: %s", status, stderr)
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 1 {
		t.Fatalf("a program that leaves a file in tempfile's default folder left %d there (%v): the rig does not pass TMPDIR on", len(entries), err)
	}
}

// step8WritesHarness runs step 8's program, read from standard input, with a
// Python audit hook (sys.addaudithook) that records the files the program's
// Python code opens to write or create, its renames, links, copies, new
// folders and truncations, and the processes and sockets it starts. After
// the program's last line it stops recording and writes the record as JSON
// to the file named first.
//
// It is a second check, beside TestRevocationRunbookStep8CanWriteOnlyItsFolder,
// where the kernel refuses the writes: it shows the order of step 8's own
// writes, and it runs where that sandbox cannot. It does not see native
// code (ctypes, a C extension), what a child process writes, an action that
// raises no audit event or one not in WATCH (os.mknod, os.mkfifo, an
// sqlite3 or xattr write, syslog), anything a thread or an atexit handler
// does after the program's last line, or a program that changes the
// harness's own state. So it cannot prove alone that step 8 writes no other
// file.
const step8WritesHarness = `
import json, os, sys
log_path, path, caller = sys.argv[1:4]
program = sys.stdin.read()
events, done = [], [False]
WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
WATCH = ("os.rename", "os.link", "os.symlink", "os.mkdir", "os.truncate",
         "shutil.copyfile", "shutil.copymode", "shutil.copystat", "shutil.copytree", "shutil.move",
         "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty", "subprocess.Popen",
         "socket.__new__")
def hook(event, args):
    if done[0]:
        return
    if event == "open":
        name, mode, flags = args
        if isinstance(name, int):
            return
        if (mode is not None and any(c in mode for c in "wax+")) or (flags or 0) & WRITE:
            events.append({"op": "write", "path": os.path.abspath(os.fsdecode(name))})
    elif event in WATCH:
        events.append({"op": event, "args": [os.path.abspath(os.fsdecode(a)) if isinstance(a, (str, bytes)) else str(a) for a in args[:2]]})
sys.addaudithook(hook)
sys.argv = ["-", path, caller]
try:
    exec(compile(program, "<stdin>", "exec"), {"__name__": "__main__"})
finally:
    done[0] = True
    with open(log_path, "w") as out:
        json.dump(events, out)
`

// step8Write is one record of step8WritesHarness.
type step8Write struct {
	Op   string   `json:"op"`
	Path string   `json:"path,omitempty"`
	Args []string `json:"args,omitempty"`
}

// recordWrites runs the program under step8WritesHarness, through the
// command line prefix when one is given, with the environment env (nil: the
// test's own), and returns the record, the exit status and the output. It
// fails the test if the output holds AGS's private key.
func (r *step8Rig) recordWrites(t *testing.T, prefix, env []string, path, caller string) ([]step8Write, int, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "writes.json")
	args := append(append([]string{}, prefix...), r.python, "-I", "-B", "-c", step8WritesHarness, logPath, path, caller)
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(r.program)
	output, err := cmd.CombinedOutput()
	status := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("run step 8 in the harness: %v", err)
		}
		status = exit.ExitCode()
	}
	if r.printsTheKey(string(output)) {
		t.Fatalf("step 8 printed AGS's private key")
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("the harness wrote no record: %v\n%s", err, output)
	}
	var events []step8Write
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatalf("read the harness record: %v", err)
	}
	return events, status, string(output)
}

// step8WritesProblems says how a record of step8WritesHarness differs from
// the only writes step 8 may make: its temporary file in the config's folder
// and, unless the write failed, one rename of that file onto the config. Any
// other write, rename, link, copy, folder, process or socket could leave a
// copy of ags.json, and with it AGS's private key, wherever it goes, so each
// is a problem.
func step8WritesProblems(events []step8Write, path string, failed bool) []string {
	if len(events) == 0 || events[0].Op != "write" || filepath.Dir(events[0].Path) != filepath.Dir(path) || events[0].Path == path {
		return []string{fmt.Sprintf("step 8 did not first write a temporary file beside the config: %+v", events)}
	}
	rest := events[1:]
	if !failed {
		if len(rest) == 0 || rest[0].Op != "os.rename" || !slices.Equal(rest[0].Args, []string{events[0].Path, path}) {
			return []string{fmt.Sprintf("step 8 did not next rename its temporary file onto the config: %+v", rest)}
		}
		rest = rest[1:]
	}
	var problems []string
	for _, event := range rest {
		problems = append(problems, fmt.Sprintf("step 8 also did %s %s%v, which could leave a copy of ags.json and its private key", event.Op, event.Path, event.Args))
	}
	return problems
}

// TestRevocationRunbookStep8WritesNoOtherFile runs step 8's program under
// step8WritesHarness, once with a write that succeeds and once with one that
// fails, each with the test's environment and with an empty one, and
// requires each record to hold only what step8WritesProblems allows: one
// temporary file beside the config, then its rename onto the config. It
// also checks the check on records that break each rule. What the harness
// does not see is said there; TestRevocationRunbookStep8CanWriteOnlyItsFolder
// is the check that the kernel refuses every write outside the config's
// folder.
func TestRevocationRunbookStep8WritesNoOtherFile(t *testing.T) {
	rig := newStep8Rig(t)
	entries := []any{"operator/local", "service/ci"}
	for i := 0; i < 400; i++ {
		entries = append(entries, fmt.Sprintf("service/padding-%03d", i))
	}
	for _, env := range []struct {
		name string
		env  []string
	}{{"the test's environment", nil}, {"an empty environment", []string{}}} {
		path := rig.write(t, rig.config(t, "operator/local", "service/ci"))
		events, status, output := rig.recordWrites(t, nil, env.env, path, "service/ci")
		if status != 0 {
			t.Fatalf("%s: step 8 exited %d: %s", env.name, status, output)
		}
		for _, problem := range step8WritesProblems(events, path, false) {
			t.Errorf("%s: %s", env.name, problem)
		}
		big := rig.write(t, rig.config(t, entries...))
		events, status, output = rig.recordWrites(t, []string{"/bin/sh", "-c", `ulimit -f 1 && exec "$@"`, "sh"}, env.env, big, "service/ci")
		if status == 0 || !strings.Contains(output, "File too large") {
			t.Fatalf("%s: step 8 exited %d with %q, want a failed write", env.name, status, output)
		}
		for _, problem := range step8WritesProblems(events, big, true) {
			t.Errorf("%s, failed write: %s", env.name, problem)
		}
	}

	// The check refuses a record that breaks each rule.
	const config, temporary = "/etc/x/ags.json", "/etc/x/.ags.json.1"
	good := []step8Write{{Op: "write", Path: temporary}, {Op: "os.rename", Args: []string{temporary, config}}}
	if problems := step8WritesProblems(slices.Clone(good), config, false); len(problems) != 0 {
		t.Fatalf("the check refuses a good record: %q", problems)
	}
	if problems := step8WritesProblems(good[:1], config, true); len(problems) != 0 {
		t.Fatalf("the check refuses a good record of a failed write: %q", problems)
	}
	for name, edit := range map[string]func([]step8Write) []step8Write{
		"a second write beside the config": func(e []step8Write) []step8Write {
			return append(e, step8Write{Op: "write", Path: "/etc/x/.ags.json.2"})
		},
		"a write elsewhere": func(e []step8Write) []step8Write {
			return append(e, step8Write{Op: "write", Path: "/var/tmp/ags.json"})
		},
		"a write elsewhere first": func(e []step8Write) []step8Write {
			return append([]step8Write{{Op: "write", Path: "/root/ags.json.copy"}}, e...)
		},
		"the config written in place": func(e []step8Write) []step8Write {
			e[0].Path, e[1].Args = config, []string{config, config}
			return e
		},
		"a link": func(e []step8Write) []step8Write {
			return append(e, step8Write{Op: "os.link", Args: []string{config, "/tmp/x"}})
		},
		"a rename of another file": func(e []step8Write) []step8Write { e[1].Args = []string{"/etc/x/other", config}; return e },
		"a temporary file elsewhere renamed onto the config": func(e []step8Write) []step8Write {
			e[0].Path, e[1].Args = "/var/tmp/.ags.json.1", []string{"/var/tmp/.ags.json.1", config}
			return e
		},
		"a rename onto another file": func(e []step8Write) []step8Write { e[1].Args = []string{temporary, "/etc/x/ags.json.bak"}; return e },
		"no rename":                  func(e []step8Write) []step8Write { return e[:1] },
		"a copy": func(e []step8Write) []step8Write {
			return append(e, step8Write{Op: "shutil.copyfile", Args: []string{config, "/tmp/x"}})
		},
		"a new folder": func(e []step8Write) []step8Write {
			return append(e, step8Write{Op: "os.mkdir", Args: []string{"/tmp/x"}})
		},
		"a process": func(e []step8Write) []step8Write {
			return append(e, step8Write{Op: "subprocess.Popen", Args: []string{"cp"}})
		},
		"a socket":                  func(e []step8Write) []step8Write { return append(e, step8Write{Op: "socket.__new__"}) },
		"nothing written":           func(e []step8Write) []step8Write { return nil },
		"a rename before the write": func(e []step8Write) []step8Write { return []step8Write{e[1], e[0]} },
	} {
		if problems := step8WritesProblems(edit(slices.Clone(good)), config, false); len(problems) == 0 {
			t.Errorf("the check accepts a record with %s", name)
		}
	}
	for name, record := range map[string][]step8Write{
		"a rename after a failed write":        good,
		"a write elsewhere after a failed one": {good[0], {Op: "write", Path: "/tmp/ags.json"}},
		"nothing written":                      nil,
	} {
		if problems := step8WritesProblems(slices.Clone(record), config, true); len(problems) == 0 {
			t.Errorf("the check accepts a failed write's record with %s", name)
		}
	}
}

// TestRevocationRunbookStep8KeyCheckSeesEachForm checks printsTheKey on
// output that holds the test's private key in each form it looks for, and
// on output that does not.
func TestRevocationRunbookStep8KeyCheckSeesEachForm(t *testing.T) {
	rig := newStep8Rig(t)
	key, err := hex.DecodeString(rig.privateKey)
	if err != nil || len(key) != ed25519.SeedSize {
		t.Fatalf("setup: the test's private key is %d bytes (%v), want a %d-byte seed", len(key), err, ed25519.SeedSize)
	}
	full := ed25519.NewKeyFromSeed(key)
	for name, output := range map[string]string{
		"hex":                          "x " + rig.privateKey + "\n",
		"hex in capitals":              strings.ToUpper(rig.privateKey),
		"raw bytes":                    "a" + string(key) + "b",
		"base64 of the seed":           base64.StdEncoding.EncodeToString(key),
		"unpadded base64 of the seed":  "key=" + base64.RawStdEncoding.EncodeToString(key) + ".",
		"URL base64 of the key":        base64.URLEncoding.EncodeToString(full),
		"hex of the 64-byte key":       hex.EncodeToString(full),
		"raw bytes of the 64-byte key": string(full),
	} {
		if !rig.printsTheKey(output) {
			t.Errorf("the key check misses the key as %s", name)
		}
	}
	for _, output := range []string{"", "removed 'service/ci'\n", rig.privateKey[:40], base64.StdEncoding.EncodeToString(key)[:30]} {
		if rig.printsTheKey(output) {
			t.Errorf("the key check sees the key in %q", output)
		}
	}
}
