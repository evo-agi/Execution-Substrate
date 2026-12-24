package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/internal/testports"
)

const rotationStatOverride = `import os, runpy, sys
target = os.path.normpath(os.environ["ROTATION_STAT_TARGET"])
uid = os.environ.get("ROTATION_STAT_UID")
gid = os.environ.get("ROTATION_STAT_GID")
paths = {}
real_open, real_close = os.open, os.close
real_lstat, real_fstat = os.lstat, os.fstat
def absolute(path, dir_fd=None):
    p = os.fsdecode(path)
    if dir_fd is not None and not os.path.isabs(p):
        p = os.path.join(paths.get(dir_fd, ""), p)
    if not os.path.isabs(p):
        p = os.path.abspath(p)
    return os.path.normpath(p)
def fake_open(path, flags, *args, **kwargs):
    fd = real_open(path, flags, *args, **kwargs)
    paths[fd] = absolute(path, kwargs.get("dir_fd"))
    return fd
def fake_close(fd):
    paths.pop(fd, None)
    return real_close(fd)
def changed(st):
    values = list(st)
    if uid is not None:
        values[4] = int(uid)
    if gid is not None:
        values[5] = int(gid)
    return os.stat_result(tuple(values))
def fake_lstat(path, *args, **kwargs):
    st = real_lstat(path, *args, **kwargs)
    if kwargs.get("dir_fd") is None and absolute(path) == target:
        return changed(st)
    return st
def fake_fstat(fd):
    st = real_fstat(fd)
    if paths.get(fd) == target:
        return changed(st)
    return st
os.open, os.close = fake_open, fake_close
os.lstat, os.fstat = fake_lstat, fake_fstat
helper = sys.argv[1]
sys.argv = [helper] + sys.argv[2:]
runpy.run_path(helper, run_name="__main__")
`

// runWithStatOverride runs the helper with a stat wrapper that changes the
// uid or gid of one host path, to stand in for another account owning it.
func (h *rotationHost) runWithStatOverride(t *testing.T, target string, uid, gid *int, args ...string) (string, string, int) {
	t.Helper()
	wrapper := filepath.Join(h.bin, "rotation_stat_override.py")
	if err := os.WriteFile(wrapper, []byte(rotationStatOverride), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := h.env
	h.env = append(append([]string{}, h.env...), "ROTATION_STAT_TARGET="+target)
	if uid != nil {
		h.env = append(h.env, fmt.Sprintf("ROTATION_STAT_UID=%d", *uid))
	}
	if gid != nil {
		h.env = append(h.env, fmt.Sprintf("ROTATION_STAT_GID=%d", *gid))
	}
	cmd := h.command(args...)
	h.env = saved
	cmd.Args = append([]string{"python3", "-I", "-B", wrapper}, cmd.Args[3:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("wrapper %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func editRotationBackupJSON(t *testing.T, backup, name string, change func(map[string]any)) {
	t.Helper()
	path := filepath.Join(backup, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	change(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *rotationHost) checkRefused(t *testing.T, want string) map[string]any {
	t.Helper()
	stdout, stderr, code := h.run("check")
	report := h.report(stdout, stderr, code)
	if code != 1 || !strings.Contains(rotationProblems(report), want) || strings.Contains(stderr, "Traceback") {
		t.Fatalf("check: exit %d problems %v, want %q\nstdout %s\nstderr %s", code, report["problems"], want, stdout, stderr)
	}
	return report
}

func (h *rotationHost) refused(t *testing.T, want string, args ...string) string {
	t.Helper()
	stdout, stderr, code := h.run(args...)
	if code != 1 || !strings.Contains(stderr, "refused") || !strings.Contains(stderr, want) || strings.Contains(stderr, "Traceback") {
		t.Fatalf("%v: exit %d, want refusal %q\nstdout %s\nstderr %s", args, code, want, stdout, stderr)
	}
	return stderr
}

// newRefusalRotationHost is the box without stand-in listeners, for checks
// that must refuse before the services matter.
func newRefusalRotationHost(t *testing.T) *rotationHost {
	t.Helper()
	base := t.TempDir()
	h := &rotationHost{t: t, root: filepath.Join(base, "root"), bin: filepath.Join(base, "bin"), state: filepath.Join(base, "state"),
		helper: repoPath(rotateSigningKeysPython)}
	for _, dir := range []string{h.bin, h.state, filepath.Join(h.root, "etc/execution-substrate"), filepath.Join(h.root, "var/backups"),
		filepath.Join(h.root, "var/lib/ars"), filepath.Join(h.root, "usr/bin"), filepath.Join(h.root, "run")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(h.root, "var/lib/ars"), 0o750); err != nil {
		t.Fatal(err)
	}
	arsPort := testports.Reserve(t, testports.Scripts)
	egsPort := testports.Reserve(t, testports.Scripts)
	var listeners []net.Listener
	for _, port := range []int{arsPort, egsPort} {
		listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
	}
	t.Cleanup(func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		testports.Release(t, testports.Scripts, arsPort)
		testports.Release(t, testports.Scripts, egsPort)
	})
	for name, path := range rotationConfigPaths {
		data, err := os.ReadFile(repoPath(".examples/config/" + name + ".json"))
		if err != nil {
			t.Fatal(err)
		}
		h.write(path, data, 0o640)
	}
	h.edit("egs", func(d map[string]any) { d["http"].(map[string]any)["port"] = egsPort })
	h.writeJSON("etc/execution-substrate/ars.json", map[string]any{
		"http":    map[string]any{"bind_address": "127.0.0.1", "port": arsPort},
		"storage": map[string]any{"root_dir": "/var/lib/ars/blobs", "index_file": "/" + rotationIndex},
	}, 0o640)
	h.writeJSON(rotationIndex, map[string]any{"a": 1, "b": 2, "c": 3}, 0o600)
	h.write("etc/execution-substrate/healthcheck.env",
		[]byte("CA_CERT=/etc/execution-substrate/tls/ca.pem\nOPERATOR_CERT=/etc/x/op.pem\nOPERATOR_KEY=/etc/x/op-key.pem\n"), 0o640)
	for name, script := range map[string]string{
		"systemctl": fmt.Sprintf(rotationFakeSystemctl, h.state, h.root),
		"curl":      fmt.Sprintf(rotationFakeCurl, h.state),
	} {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.fakeOpenSSL("")
	for _, pid := range []string{"4101", "4102", "4103", "4104"} {
		if err := os.MkdirAll(filepath.Join(h.state, "proc", pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/", filepath.Join(h.state, "proc", pid, "root")); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// TestSigningKeyRotationRulesCheckConfigParsing: strict parsing refuses
// deep nesting and a non-object cleanly.
func TestSigningKeyRotationRulesCheckConfigParsing(t *testing.T) {
	t.Parallel()

	t.Run("deep nesting", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.appendMember(rotationConfigPaths["ags"], `"deep": `+strings.Repeat("[", 200000)+strings.Repeat("]", 200000))
		before := h.snapshot()
		stdout, stderr, code := h.run("check")
		report := h.report(stdout, stderr, code)
		want := "ags.json is nested too deeply"
		if code != 1 || !strings.Contains(rotationProblems(report), want) || strings.Contains(stderr, "Traceback") {
			t.Fatalf("check with deep nesting: exit %d problems %v\nstdout %s\nstderr %s", code, report["problems"], stdout, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatal("check changed a file")
		}
	})

	t.Run("a config that is not an object", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.write(rotationConfigPaths["ags"], []byte("[1, 2, 3]\n"), 0o640)
		before := h.snapshot()
		stdout, stderr, code := h.run("check")
		report := h.report(stdout, stderr, code)
		want := "ags.json is not a JSON object"
		if code != 1 || !strings.Contains(rotationProblems(report), want) || strings.Contains(stderr, "Traceback") {
			t.Fatalf("check with an array config: exit %d problems %v\nstdout %s\nstderr %s", code, report["problems"], stdout, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatal("check changed a file")
		}
	})

}

// TestSigningKeyRotationRulesCheckTheConfigFolder: the config folder must
// belong to root.
func TestSigningKeyRotationRulesCheckTheConfigFolder(t *testing.T) {
	t.Parallel()

	t.Run("another owner", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		other := os.Getuid() + 1
		stdout, stderr, code := h.runWithStatOverride(t, h.path("etc/execution-substrate"), &other, nil, "check")
		report := h.report(stdout, stderr, code)
		if code != 1 || !strings.Contains(rotationProblems(report), "does not belong to root") || strings.Contains(stderr, "Traceback") {
			t.Fatalf("check with another folder owner: exit %d problems %v\n%s", code, report["problems"], stderr)
		}
	})

}

// TestSigningKeyRotationRulesManageTemporaryFiles: apply refuses a file
// already at a temporary name.
func TestSigningKeyRotationRulesManageTemporaryFiles(t *testing.T) {
	t.Parallel()

	t.Run("a regular file at the temporary name refuses apply", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_TEMP_SUFFIX=fixed"}
		stdout, stderr, code := h.runPausedAt("backup-written", func() {
			h.write("etc/execution-substrate/.egs.json.signing-key-rotation.fixed", []byte("planted"), 0o600)
		}, "apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "File exists") {
			t.Fatalf("apply over a planted temporary file: exit %d result %v failure %v\nstderr %s", code, report["result"], report["failure"], stderr)
		}
		if !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatal("the rollback did not put the configs and the index back")
		}
	})

}

// TestSigningKeyRotationRulesValidateHTTPAddress: an address without a port
// and a port in 1..65535 are required.
func TestSigningKeyRotationRulesValidateHTTPAddress(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"port 0", func(d map[string]any) { d["http"].(map[string]any)["port"] = 0 }},
		{"port 65536", func(d map[string]any) { d["http"].(map[string]any)["port"] = 65536 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			h.edit("es", tc.change)
			h.checkRefused(t, "es.json has no http.bind_address")
		})
	}
}

// TestSigningKeyRotationRulesValidateSignerFields: a signer must have
// exactly its four fields, a key ID and a lower-case hex private key.
func TestSigningKeyRotationRulesValidateSignerFields(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, want string
		change     func(map[string]any)
	}{
		{"upper-case private key", "private_key_hex is not a 32- or 64-byte key in lower-case hex", func(s map[string]any) {
			s["private_key_hex"] = strings.Repeat("AB", 32)
		}},
		{"a missing key ID field", "signer has the fields", func(s map[string]any) { delete(s, "key_id") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			h.edit("ags", func(d map[string]any) { tc.change(d["signer"].(map[string]any)) })
			h.checkRefused(t, tc.want)
		})
	}
}

// TestSigningKeyRotationRulesValidatePolicyAndRevision: update_revision has a
// boundary of 9007199254740989 for apply and rollback.
func TestSigningKeyRotationRulesValidatePolicyAndRevision(t *testing.T) {
	t.Parallel()

	t.Run("the highest revision apply and rollback can use", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		h.edit("egs", func(d map[string]any) {
			d["publication"].(map[string]any)["update_revision"] = 9007199254740989
		})
		h.requireReady()
		backup := h.apply()["backup_dir"].(string)
		revision := h.doc("egs")["publication"].(map[string]any)["update_revision"]
		if revision != float64(9007199254740990) {
			t.Fatalf("update_revision after apply = %v", revision)
		}
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		revision = h.doc("egs")["publication"].(map[string]any)["update_revision"]
		if code != 0 || report["result"] != "rolled_back" || revision != float64(9007199254740991) {
			t.Fatalf("rollback at the highest revision: exit %d result %v revision %v\n%s", code, report["result"], revision, stderr)
		}
	})
}

// TestSigningKeyRotationRulesCheckARSIndexOwnership: the index belongs to
// root or ARS's account, the last folder may belong to ARS's account, and
// others may not write the folder or the index.
func TestSigningKeyRotationRulesCheckARSIndexOwnership(t *testing.T) {
	t.Parallel()

	t.Run("another group owns the index", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.env = []string{fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_GID=%d", os.Getgid()+1),
			fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_GID_ARS=%d", os.Getgid()+2)}
		h.checkRefused(t, "index.json belongs to")
	})

	t.Run("ARS's account owns the index folder", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_UID_ARS=54325"}
		arsUID := 54325
		stdout, stderr, code := h.runWithStatOverride(t, h.path("var/lib/ars"), &arsUID, nil, "check")
		report := h.report(stdout, stderr, code)
		if code != 0 || report["result"] != "ready" {
			t.Fatalf("check with an ARS-owned index folder: exit %d problems %v\n%s", code, report["problems"], stderr)
		}
	})

	for _, tc := range []struct {
		name string
		rel  string
		mode os.FileMode
		want string
	}{
		{"others can write the index folder", "var/lib/ars", 0o702, "the folder /var/lib/ars is writable by its group or others"},
		{"others can write the index", rotationIndex, 0o602, "index.json is writable by its group or others"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			if err := os.Chmod(h.path(tc.rel), tc.mode); err != nil {
				t.Fatal(err)
			}
			h.checkRefused(t, tc.want)
		})
	}
}

// TestSigningKeyRotationRulesRollbackRefusesABrokenBackup: every backup field
// and copy is checked before anything is restored.
func TestSigningKeyRotationRulesRollbackRefusesABrokenBackup(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	manifest := filepath.Join(backup, "ars-index.manifest.json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		change     func(map[string]any)
	}{
		{"an index manifest with another owner", "the index manifest gives the index an owner or mode", func(m map[string]any) { m["uid"] = os.Getuid() + 12345 }},
		{"an index manifest with another group", "the index manifest gives the index an owner or mode", func(m map[string]any) { m["gid"] = os.Getgid() + 12345 }},
	} {
		editRotationBackupJSON(t, backup, "ars-index.manifest.json", tc.change)
		h.refused(t, tc.want, "rollback", "--backup-dir", backup)
		if err := os.WriteFile(manifest, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSigningKeyRotationRulesCheckLocksAndOwnership: the user identity lock
// belongs to this user and gives no other account any access.
func TestSigningKeyRotationRulesCheckLocksAndOwnership(t *testing.T) {
	t.Parallel()

	t.Run("the user identity lock belongs to another user", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.makeUserIdentityLockFile()
		other := os.Getuid() + 1
		stdout, stderr, code := h.runWithStatOverride(t, h.path(rotationUserIdentityLock), &other, nil, "apply")
		if code != 1 || stdout != "" || !strings.Contains(stderr, "is not a regular file owned by this user") ||
			!strings.Contains(stderr, "nothing was changed") {
			t.Fatalf("apply with another owner of the lock: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
	})

	for _, mode := range []os.FileMode{0o610, 0o601} {
		t.Run(fmt.Sprintf("the user identity lock gives execute access at %04o", mode), func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			h.makeUserIdentityLockFile()
			if err := os.Chmod(h.path(rotationUserIdentityLock), mode); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := h.run("apply")
			want := fmt.Sprintf("can be opened by other accounts (mode %04o)", mode)
			if code != 1 || stdout != "" || !strings.Contains(stderr, want) || !strings.Contains(stderr, "nothing was changed") {
				t.Fatalf("apply with lock mode %04o: exit %d\nstdout %s\nstderr %s", mode, code, stdout, stderr)
			}
		})
	}

}

// TestSigningKeyRotationRulesCheckTheCheckout: loose access under scripts is
// refused, and the owner of every file under scripts must be the checkout
// owner.
func TestSigningKeyRotationRulesCheckTheCheckout(t *testing.T) {
	t.Parallel()

	owner := fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_CHECKOUT_OWNER=%d", os.Getuid())

	for _, tc := range []struct {
		name string
		path func(*rotationClone) string
		mode os.FileMode
	}{
		{"the helper is writable by its group", func(c *rotationClone) string { return c.helper }, 0o775},
		{"the helper is writable by others", func(c *rotationClone) string { return c.helper }, 0o757},
		{"scripts is writable by its group", func(c *rotationClone) string { return c.scripts }, 0o775},
		{"scripts is writable by others", func(c *rotationClone) string { return c.scripts }, 0o757},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := newRotationClone(t)
			c.chmod(tc.path(c), tc.mode)
			h := newRefusalRotationHost(t)
			h.helper = c.helper
			h.env = []string{owner}
			h.refused(t, "is writable by its group or others", "check")
		})
	}

	t.Run("the helper belongs to another account", func(t *testing.T) {
		t.Parallel()

		c := newRotationClone(t)
		h := newRefusalRotationHost(t)
		h.helper = c.helper
		h.env = []string{owner}
		other := os.Getuid() + 1
		stdout, stderr, code := h.runWithStatOverride(t, filepath.Join(c.root, rotateSigningKeysPython), &other, nil, "check")
		if code != 1 || stdout != "" || !strings.Contains(stderr, "can change the code this rotation runs as root") ||
			!strings.Contains(stderr, fmt.Sprintf("%s belongs to uid %d", filepath.Join(c.root, rotateSigningKeysPython), other)) {
			t.Fatalf("check with another owner of the helper: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
	})
}
