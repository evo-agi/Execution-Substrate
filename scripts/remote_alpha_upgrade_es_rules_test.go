package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The rules in this file are the ones in
// scripts/internal/remote_alpha_upgrade_es.py that no other test noticed
// when they were broken. The tests use the host, backup and migrate-config
// stand-ins of the upgrade's other tests, and load the helper as m as the
// build hermetic tests do.

const esRulesShellConfigCheck = "#!/bin/sh\nexit 0\n"

func esRulesProbe[T any](t *testing.T, body string, args ...string) T {
	t.Helper()
	var got T
	upgradeProbe(t, upgradeESPython, body, &got, nil, args...)
	return got
}

func esRulesHost(t *testing.T) *upgradeHost {
	t.Helper()
	helper := filepath.Join(t.TempDir(), "esconfigcheck")
	if err := os.WriteFile(helper, []byte(esRulesShellConfigCheck), 0o755); err != nil {
		t.Fatal(err)
	}
	return newUpgradeHost(t, helper)
}

func esRulesBlocker(t *testing.T, blockers any, scope, says string) {
	t.Helper()
	for _, raw := range blockers.([]any) {
		b := raw.(map[string]any)
		summary := fmt.Sprint(b["summary"])
		if b["scope"] == scope && strings.Contains(summary, says) {
			t.Logf("blocker: %s: %s", scope, summary)
			return
		}
	}
	t.Fatalf("no %s blocker saying %q in %v", scope, says, blockers)
}

func esRulesOnlyBlocker(t *testing.T, blockers any, scope, summary string) {
	t.Helper()
	list, ok := blockers.([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("blockers %v, want one %s blocker %q", blockers, scope, summary)
	}
	blocker := list[0].(map[string]any)
	actual := fmt.Sprint(blocker["summary"])
	if blocker["scope"] != scope || actual != summary {
		t.Fatalf("blocker %s: %q, want %s: %q", blocker["scope"], actual, scope, summary)
	}
	t.Logf("blocker: %s: %s", scope, actual)
}

func esRulesCLIRefusal(t *testing.T, stderr, message string) {
	t.Helper()
	got := strings.TrimSpace(stderr)
	t.Logf("refusal: %s", got)
	want := "remote alpha ES upgrade refused: " + message
	if got != want {
		t.Fatalf("refusal %q, want %q", got, want)
	}
}

func esRulesWaitForFile(t *testing.T, cmd *exec.Cmd, path string, stdout, stderr *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := os.Stat(path)
		if err == nil {
			return
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			if killErr := cmd.Process.Kill(); killErr != nil {
				t.Fatalf("kill after missing %s: %v\n%s\n%s", path, killErr, stdout.String(), stderr.String())
			}
			t.Fatalf("timed out waiting for %s\n%s\n%s", path, stdout.String(), stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func esRulesWaitForProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if err != nil && !errors.Is(err, syscall.EPERM) {
			t.Fatalf("check process %d: %v", pid, err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("process %d still exists after 60 s", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

const esRulesStatPrelude = `
class EsRulesStat:
    def __init__(self, real, **changes):
        for name in dir(real):
            if name.startswith("st_"):
                setattr(self, name, getattr(real, name))
        for name, value in changes.items():
            setattr(self, name, value)

def es_rules_changed_lstat(target, **changes):
    real_lstat = os.lstat
    def wrapped(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.fsdecode(path) == target:
            return EsRulesStat(st, **changes)
        return st
    os.lstat = wrapped

def es_rules_changed_stat_name(name, **changes):
    real_stat = os.stat
    def wrapped(path, *args, **kwargs):
        st = real_stat(path, *args, **kwargs)
        if os.fsdecode(path) == name:
            return EsRulesStat(st, **changes)
        return st
    os.stat = wrapped

def es_rules_changed_fstat(target, **changes):
    real_stat = os.stat
    real_fstat = os.fstat
    target_stat = real_stat(target)
    target_id = (target_stat.st_dev, target_stat.st_ino)
    def wrapped(fd):
        st = real_fstat(fd)
        if (st.st_dev, st.st_ino) == target_id:
            return EsRulesStat(st, **changes)
        return st
    os.fstat = wrapped
`

func esRulesRunPythonWithin(t *testing.T, timeout time.Duration, args ...string) (string, string, int) {
	t.Helper()
	hostRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(hostRoot, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		"python3",
		append([]string{"-I", repoPath(upgradeESPython), "--host-root", hostRoot}, args...)...,
	)
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func esRulesPayload(t *testing.T, commit string) (string, map[string]any) {
	t.Helper()
	dir := t.TempDir()
	check := []byte(esRulesShellConfigCheck)
	es := stampedBinary("es", "go1.26.12", commit, "false")
	runtime := stampedBinary("es-runtime-support", "go1.26.12", commit, "false")
	files := map[string][]byte{
		"es":                 es,
		"es-runtime-support": runtime,
		"esconfigcheck":      check,
	}
	sums := map[string]any{}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
			t.Fatal(err)
		}
		sums[name] = sha256Hex(data)
	}
	prov := map[string]any{
		"commit":       commit,
		"go_version":   "go1.26.12",
		"vcs_modified": false,
		"sha256":       sums,
	}
	writeJSONFile(t, filepath.Join(dir, "provenance.json"), prov)
	return dir, prov
}

const esRulesInspectPrelude = `
m.HOST_ROOT = sys.argv[2]
payload, commit = sys.argv[3], sys.argv[4]
m.services_active = lambda: {name: "active" for name in m.SERVICES}
m.es_unit_problems = lambda: []
m.service_health = lambda: {u: ("ready" if u.endswith("/health") else "200") for u in m.health_urls()}
m.nomad_leader_named = lambda addr: True
m.run = lambda args, **kw: m.Completed(args, 0, "", "")
m.esconfigcheck = lambda *args, **kwargs: (True, "ok")
m.setup_tls_functions = lambda: ""

def inspect():
    return m.inspect_host(payload, commit)
`

func esRulesInspect(t *testing.T, h *upgradeHost, body string) map[string]any {
	t.Helper()
	return esRulesProbe[map[string]any](t, esRulesInspectPrelude+body, h.root, h.payload, h.commit)
}

func TestRemoteAlphaUpgradeESRulesCleanAbsolutePath(t *testing.T) {
	got := esRulesProbe[map[string]bool](t, `
paths = [
    "/tmp/key",
    "/tmp/a/b",
    "//tmp/key",
    "/key",
    "/tmp/a/../b",
    " /tmp/key",
    "/tmp/key ",
    "tmp/key",
    "/tmp/a\u0000b",
]
print(json.dumps({p: m.clean_absolute(p) for p in paths}))
`)
	for _, want := range []string{"/tmp/key", "/tmp/a/b"} {
		if !got[want] {
			t.Errorf("clean_absolute(%q) = false, want true", want)
		}
	}
	bad := []string{"//tmp/key", "/key", "/tmp/a/../b", " /tmp/key", "/tmp/key ", "tmp/key", "/tmp/a\x00b"}
	for _, path := range bad {
		if got[path] {
			t.Errorf("clean_absolute(%q) = true, want false", path)
		}
	}
}

func TestRemoteAlphaUpgradeESRulesMigrateConfigRefusesBadInputsAndGrants(t *testing.T) {
	t.Run("refusals", func(t *testing.T) {
		cases := []struct {
			name string
			edit func(map[string]any)
			doc  any
			pin  string
			says string
		}{
			{
				name: "long pin",
				pin:  strings.Repeat("a", 65),
				says: "lowercase hex SHA-256",
			},
			{
				name: "not an object",
				doc:  []any{},
				pin:  upgradeTestPin,
				says: "es.json is not a JSON object",
			},
			{
				name: "empty allowlist",
				edit: func(doc map[string]any) {
					doc["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = []any{}
				},
				pin:  upgradeTestPin,
				says: "is not a list of caller paths",
			},
			{
				name: "empty allowlist entry",
				edit: func(doc map[string]any) {
					doc["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = []any{""}
				},
				pin:  upgradeTestPin,
				says: "is not a list of caller paths",
			},
			{
				name: "empty provenance key id",
				edit: func(doc map[string]any) {
					provenance := doc["verification"].(map[string]any)["provenance"].(map[string]any)
					provenance["key_id"] = ""
				},
				pin:  upgradeTestPin,
				says: "es.json has no verification.provenance.key_id",
			},
			{
				name: "missing workload_vault_auth anchor",
				edit: func(doc map[string]any) {
					delete(doc, "workload_vault_auth")
				},
				pin:  upgradeTestPin,
				says: "expected key 'workload_vault_auth' is missing",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := tc.doc
				if doc == nil {
					doc = preHTTPSExample(t)
				}
				if tc.edit != nil {
					tc.edit(doc.(map[string]any))
				}
				dir := t.TempDir()
				in := filepath.Join(dir, "es.json")
				out := filepath.Join(dir, "migrated.json")
				writeJSONFile(t, in, doc)
				_, stderr, code := runUpgradeESPython(
					t,
					"migrate-config",
					"--input", in,
					"--output", out,
					"--spki-sha256", tc.pin,
				)
				t.Logf("refusal: %s", strings.TrimSpace(stderr))
				if code != 1 || !strings.Contains(stderr, tc.says) {
					t.Fatalf("exit %d, stderr %q, want refusal naming %q", code, stderr, tc.says)
				}
				if _, err := os.Lstat(out); !os.IsNotExist(err) {
					t.Fatalf("a refused migrate-config created %s: %v", out, err)
				}
			})
		}
	})

	t.Run("already HTTPS without grants gets today's grants", func(t *testing.T) {
		doc := preHTTPSExample(t)
		nomad := doc["nomad"].(map[string]any)
		nomad["base_url"] = "https://127.0.0.1:4646"
		nomad["server_name"] = "server.global.nomad"
		nomad["root_ca_file"] = "/etc/nomad.d/tls/ca.pem"
		nomad["server_spki_sha256"] = upgradeTestPin
		dir := t.TempDir()
		in := filepath.Join(dir, "es.json")
		out := filepath.Join(dir, "migrated.json")
		writeJSONFile(t, in, doc)
		stdout, stderr, code := runUpgradeESPython(
			t,
			"migrate-config",
			"--input", in,
			"--output", out,
			"--spki-sha256", upgradeTestPin,
		)
		if code != 0 || !strings.Contains(stdout, "admission_policy.workload_grants") {
			t.Fatalf("exit %d, stdout %s, stderr %s", code, stdout, stderr)
		}
		var migrated map[string]any
		if err := json.Unmarshal([]byte(mustRead(t, out)), &migrated); err != nil {
			t.Fatal(err)
		}
		keyID := doc["verification"].(map[string]any)["provenance"].(map[string]any)["key_id"]
		grants := migrated["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
		rules, ok := grants["rules"].([]any)
		if !ok || len(rules) != 2 {
			t.Fatalf("workload grants rules %v, want two profiles", grants["rules"])
		}
		for _, rule := range rules {
			if rule.(map[string]any)["signer_key_id"] != keyID {
				t.Fatalf("grant %v is not sealed with the provenance key %v", rule, keyID)
			}
		}
	})
}

func TestRemoteAlphaUpgradeESRulesProvisionKeyRefusesUnsafeInputs(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	gid := strconv.Itoa(os.Getgid())
	provision := func(key string) (string, string, int) {
		return runUpgradeESPython(
			t,
			"provision-key",
			"--key-file", key,
			"--owner-uid", uid,
			"--owner-gid", gid,
		)
	}
	create := func(t *testing.T) string {
		t.Helper()
		base := t.TempDir()
		if err := os.Chmod(base, 0o755); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(base, "retained-result-auth", "es.key")
		if _, stderr, code := provision(key); code != 0 {
			t.Fatalf("create key exited %d: %s", code, stderr)
		}
		return key
	}

	t.Run("world-writable parent", func(t *testing.T) {
		key := create(t)
		before, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Dir(key), 0o707); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := provision(key)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "must not be group- or world-writable") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		after, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, before) {
			t.Fatal("a refused run changed the key")
		}
	})

	t.Run("oversized key", func(t *testing.T) {
		key := create(t)
		before := bytes.Repeat([]byte("x"), 33)
		if err := os.Chmod(key, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, before, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(key, 0o400); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := provision(key)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "exactly 32 bytes") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		after, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, before) {
			t.Fatal("a refused run changed the oversized key")
		}
	})

	t.Run("group-readable key", func(t *testing.T) {
		key := create(t)
		before, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(key, 0o640); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := provision(key)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "mode must be 0400 or 0600") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		after, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, before) {
			t.Fatal("a refused run changed the group-readable key")
		}
	})

	t.Run("symlinked grandparent", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0o755); err != nil {
			t.Fatal(err)
		}
		real := filepath.Join(base, "real")
		if err := os.Mkdir(real, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(base, "link")); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(base, "link", "newdir", "es.key")
		_, stderr, code := provision(key)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "key directory's parent") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(real, "newdir")); !os.IsNotExist(err) {
			t.Fatalf("provision-key created a directory through a symlink: %v", err)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesBackupAndRestore(t *testing.T) {
	write := func(t *testing.T, path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	backup := func(t *testing.T, target string) string {
		t.Helper()
		backupDir := filepath.Join(t.TempDir(), "backup")
		_, stderr, code := runUpgradeESPython(
			t,
			"backup",
			"--backup-dir", backupDir,
			"--path", target,
		)
		if code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		return backupDir
	}
	manifestOf := func(t *testing.T, backupDir string) (string, map[string]any) {
		t.Helper()
		path := filepath.Join(backupDir, "manifest.json")
		var manifest map[string]any
		if err := json.Unmarshal([]byte(mustRead(t, path)), &manifest); err != nil {
			t.Fatal(err)
		}
		return path, manifest
	}
	writeManifest := func(t *testing.T, path string, manifest map[string]any) {
		t.Helper()
		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refuseRestore := func(t *testing.T, target, backupDir, says string) {
		t.Helper()
		before := mustRead(t, target)
		_, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, says) {
			t.Fatalf("exit %d, stderr %q, want %q", code, stderr, says)
		}
		if got := mustRead(t, target); got != before {
			t.Fatalf("a refused restore wrote %q", got)
		}
	}

	t.Run("v1 backup schema", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "es.json")
		write(t, target, "hello world\n", 0o640)
		backupDir := backup(t, target)
		path, manifest := manifestOf(t, backupDir)
		manifest["schema"] = "execution-substrate.remote-alpha.es-upgrade-backup.v1"
		writeManifest(t, path, manifest)
		write(t, target, "new\n", 0o600)
		refuseRestore(t, target, backupDir, "unknown schema")
	})

	t.Run("wrong recorded size", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "es.json")
		write(t, target, "hello world\n", 0o640)
		backupDir := backup(t, target)
		path, manifest := manifestOf(t, backupDir)
		entries, ok := manifest["files"].([]any)
		if !ok || len(entries) != 1 {
			t.Fatalf("manifest files %v", manifest["files"])
		}
		entry := entries[0].(map[string]any)
		size, ok := entry["size"].(float64)
		if !ok {
			t.Fatalf("manifest size %v", entry["size"])
		}
		entry["size"] = size + 1
		writeManifest(t, path, manifest)
		write(t, target, "new\n", 0o600)
		refuseRestore(t, target, backupDir, "does not match its manifest")
	})

	t.Run("same-length tampered copy", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "es.json")
		write(t, target, "hello world\n", 0o640)
		backupDir := backup(t, target)
		copies, err := filepath.Glob(filepath.Join(backupDir, "files", "*-es.json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(copies) != 1 {
			t.Fatalf("backup copies: %v", copies)
		}
		write(t, copies[0], "HELLO WORLD\n", 0o600)
		write(t, target, "current\n", 0o600)
		refuseRestore(t, target, backupDir, "does not match its manifest")
	})

	t.Run("mode-only restore", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "es.json")
		write(t, target, "hello world\n", 0o640)
		backupDir := backup(t, target)
		if err := os.Chmod(target, 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
		if code != 0 {
			t.Fatalf("restore exited %d: %s", code, stderr)
		}
		if got := modeOf(t, target); got != 0o640 {
			t.Fatalf("restore left mode %04o, want 0640", got)
		}
	})

	for _, tc := range []struct {
		name  string
		field string
	}{
		{name: "manifest uid", field: "uid"},
		{name: "manifest gid", field: "gid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "file")
			write(t, target, "same\n", 0o640)
			backupDir := backup(t, target)
			path, manifest := manifestOf(t, backupDir)
			entries, ok := manifest["files"].([]any)
			if !ok || len(entries) != 1 {
				t.Fatalf("manifest files %v", manifest["files"])
			}
			entry := entries[0].(map[string]any)
			value, ok := entry[tc.field].(float64)
			if !ok {
				t.Fatalf("manifest %s %v", tc.field, entry[tc.field])
			}
			entry[tc.field] = value + 4242
			writeManifest(t, path, manifest)
			beforeInfo, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
			afterInfo, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if os.SameFile(beforeInfo, afterInfo) {
				t.Fatalf("restore did not try to write %s: it is the same file afterwards", target)
			}
			if os.Geteuid() == 0 {
				if code != 0 {
					t.Fatalf("restore exited %d: %s", code, stderr)
				}
				var report struct {
					Restored []struct {
						Changed bool `json:"changed"`
					} `json:"restored"`
				}
				if err := json.Unmarshal([]byte(stdout), &report); err != nil {
					t.Fatal(err)
				}
				if len(report.Restored) != 1 || !report.Restored[0].Changed {
					t.Fatalf("restore report %s, want one changed file", stdout)
				}
			} else {
				t.Logf("refusal: %s", strings.TrimSpace(stderr))
				if code != 1 {
					t.Fatalf("restore exited %d, want 1: %s", code, stderr)
				}
				var report struct {
					Restored []any `json:"restored"`
					Failed   []struct {
						Path  string `json:"path"`
						Error string `json:"error"`
					} `json:"failed"`
				}
				if err := json.Unmarshal([]byte(stdout), &report); err != nil {
					t.Fatal(err)
				}
				if len(report.Restored) != 0 || len(report.Failed) != 1 || report.Failed[0].Path != target ||
					!strings.Contains(report.Failed[0].Error, "does not match its backup after the restore") {
					t.Fatalf("restore report %s, want the file failed after the write", stdout)
				}
			}
			if got := mustRead(t, target); got != "same\n" {
				t.Fatalf("restored file holds %q", got)
			}
		})
	}

	t.Run("repeated and unclean backup paths", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "file")
		write(t, target, "x\n", 0o600)
		cases := []struct {
			name  string
			paths []string
		}{
			{name: "duplicate", paths: []string{target, target}},
			{name: "relative", paths: []string{"relative-file"}},
			{name: "double slash", paths: []string{"//" + strings.TrimPrefix(target, "/")}},
			{name: "dot dot", paths: []string{dir + "/a/../file"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				backupDir := filepath.Join(t.TempDir(), "backup")
				args := []string{"backup", "--backup-dir", backupDir}
				for _, path := range tc.paths {
					args = append(args, "--path", path)
				}
				_, stderr, code := runUpgradeESPython(t, args...)
				t.Logf("refusal: %s", strings.TrimSpace(stderr))
				if code != 1 || !strings.Contains(stderr, "distinct clean absolute paths") {
					t.Fatalf("exit %d, stderr %q", code, stderr)
				}
				if _, err := os.Lstat(backupDir); !os.IsNotExist(err) {
					t.Fatalf("a refused backup created its directory: %v", err)
				}
			})
		}
	})

	t.Run("symlink backup path", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		write(t, target, "x\n", 0o600)
		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		_, stderr, code := runUpgradeESPython(
			t,
			"backup",
			"--backup-dir", backupDir,
			"--path", link,
		)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "is a symbolic link") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(backupDir, "manifest.json")); !os.IsNotExist(err) {
			t.Fatalf("a refused backup wrote a manifest: %v", err)
		}
	})

	t.Run("FIFO backup path", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		backupDir := filepath.Join(t.TempDir(), "backup")
		_, stderr, code := esRulesRunPythonWithin(
			t,
			60*time.Second,
			"backup",
			"--backup-dir", backupDir,
			"--path", fifo,
		)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "is not a regular file") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(backupDir, "manifest.json")); !os.IsNotExist(err) {
			t.Fatalf("a refused backup wrote a manifest: %v", err)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesRestoreNamespaceAndIdentityBounds(t *testing.T) {
	esJSON := "etc/execution-substrate/es.json"
	userSHA := strings.Repeat("a", 64)
	writeConfig := func(h *upgradeHost, allowlist []string) {
		var doc map[string]any
		if err := json.Unmarshal(boxStartESConfig(t, "http://127.0.0.1:4646"), &doc); err != nil {
			t.Fatal(err)
		}
		doc["security"].(map[string]any)["namespace_issuers"] = []any{
			map[string]any{
				"path_prefix":               "user",
				"issuer_certificate_sha256": userSHA,
			},
		}
		doc["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = allowlist
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		h.write(esJSON, string(out)+"\n", 0o640)
	}
	backup := func(t *testing.T, h *upgradeHost, paths ...string) string {
		t.Helper()
		backupDir := filepath.Join(t.TempDir(), "backup")
		args := []string{"backup", "--backup-dir", backupDir}
		for _, path := range paths {
			args = append(args, "--path", path)
		}
		if _, stderr, code := h.run(args...); code != 0 {
			t.Fatalf("backup exited %d: %s", code, stderr)
		}
		return backupDir
	}

	t.Run("look-alike prefix is not below a bound namespace", func(t *testing.T) {
		h := esRulesHost(t)
		writeConfig(h, []string{"operator/local", "users/claude"})
		backupDir := backup(t, h, h.path(esJSON))
		writeConfig(h, []string{"operator/local"})
		if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 0 {
			t.Fatalf("restore exited %d: %s", code, stderr)
		}
		if got := mustRead(t, h.path(esJSON)); !strings.Contains(got, `"users/claude"`) {
			t.Fatal("restore did not put the look-alike prefix back")
		}
	})

	t.Run("another file in es.json's folder is not another es.json", func(t *testing.T) {
		h := esRulesHost(t)
		writeConfig(h, []string{"operator/local"})
		other := h.path("etc/execution-substrate/other.txt")
		h.write("etc/execution-substrate/other.txt", "old\n", 0o600)
		backupDir := backup(t, h, h.path(esJSON), other)
		h.write("etc/execution-substrate/other.txt", "new\n", 0o600)
		if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 0 {
			t.Fatalf("restore exited %d: %s", code, stderr)
		}
		if got := mustRead(t, other); got != "old\n" {
			t.Fatalf("restore did not restore the other file: %q", got)
		}
	})

	t.Run("a restored entry equal to the bound namespace is refused", func(t *testing.T) {
		h := esRulesHost(t)
		writeConfig(h, []string{"operator/local", "user"})
		backupDir := backup(t, h, h.path(esJSON))
		writeConfig(h, []string{"operator/local"})
		before := mustRead(t, h.path(esJSON))
		_, stderr, code := h.run("restore", "--backup-dir", backupDir)
		if code != 1 {
			t.Fatalf("restore exited %d: %s", code, stderr)
		}
		message := fmt.Sprintf(
			"this restore would put user back into the allowlist of %s, which no longer lists it "+
				"(a revoked name would be admitted again); nothing was changed. The backup is older "+
				"than that change and cannot be put back as it is",
			h.path(esJSON),
		)
		esRulesCLIRefusal(t, stderr, message)
		if after := mustRead(t, h.path(esJSON)); after != before {
			t.Fatal("a refused restore changed es.json")
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(before), &doc); err != nil {
			t.Fatal(err)
		}
		prefixes := fmt.Sprint(doc["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"])
		if prefixes != "[operator/local]" {
			t.Fatalf("allowlist after the refused restore is %s, want [operator/local]", prefixes)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesReadyAnswer(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
cases = {
    "healthy ready false": {"status": "healthy", "ready": False},
    "unhealthy ready true": {"status": "unhealthy", "ready": True},
    "ready one": {"status": "healthy", "ready": 1},
    "list": [],
    "healthy ready true": {"status": "healthy", "ready": True},
}
out = {}
for name, doc in cases.items():
    m.curl_json = lambda url, extra=(), doc=doc: (doc, "200")
    try:
        out[name] = m.ready_answer("https://127.0.0.1:8445/health")
    except Exception as exc:
        out[name] = "raised: " + type(exc).__name__
print(json.dumps(out))
`)
	notReady := []struct {
		name string
		want string
	}{
		{name: "healthy ready false", want: `"ready":false`},
		{name: "unhealthy ready true", want: `"status":"unhealthy"`},
		{name: "ready one", want: `"ready":1`},
	}
	for _, tc := range notReady {
		answer, ok := got[tc.name].(string)
		if !ok || !strings.HasPrefix(answer, "200, not ready:") || !strings.Contains(answer, tc.want) {
			t.Errorf("ready_answer for %s answered %v, want a 200 not-ready answer with %s", tc.name, got[tc.name], tc.want)
		}
	}
	if got["list"] != "200, not ready: the answer is not a JSON object" {
		t.Errorf("ready_answer for a JSON list answered %v", got["list"])
	}
	if got["healthy ready true"] != "ready" {
		t.Errorf("ready_answer for a healthy ready body answered %v", got["healthy ready true"])
	}
}

func TestRemoteAlphaUpgradeESRulesNamedLeaderNeedsANonEmptyBody(t *testing.T) {
	got := esRulesProbe[map[string]bool](t, `
m.curl_json = lambda url, extra=(), timeout=5: ("", "200")
empty = m.nomad_leader_named("http://127.0.0.1:4646")
m.curl_json = lambda url, extra=(), timeout=5: ("127.0.0.1:4647", "200")
named = m.nomad_leader_named("http://127.0.0.1:4646")
print(json.dumps({"empty": empty, "named": named}))
`)
	if got["empty"] || !got["named"] {
		t.Fatalf("nomad_leader_named: empty %v, named %v", got["empty"], got["named"])
	}
}

func TestRemoteAlphaUpgradeESRulesHealthcheckEnvNamesEveryFile(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
import os

os.makedirs("host/etc/execution-substrate")
with open("host/etc/execution-substrate/healthcheck.env", "w") as handle:
    handle.write("OPERATOR_CERT=/etc/x/operator.pem\nOPERATOR_KEY=/etc/x/operator-key.pem\n")
m.HOST_ROOT = os.path.abspath("host")
try:
    m.healthcheck_env()
    print(json.dumps({"accepted": True, "error": ""}))
except m.Refusal as exc:
    print(json.dumps({"accepted": False, "error": str(exc)}))
`)
	if accepted, ok := got["accepted"].(bool); !ok || accepted {
		t.Fatalf("healthcheck_env without CA_CERT was accepted: %v", got)
	}
	errText := fmt.Sprint(got["error"])
	t.Logf("refusal: %s", errText)
	if errText != "healthcheck.env has no CA_CERT" {
		t.Fatalf("refusal %q, want %q", errText, "healthcheck.env has no CA_CERT")
	}
}

func TestRemoteAlphaUpgradeESRulesHostStateKeepsWhatItCouldRead(t *testing.T) {
	t.Run("each read is reported when the other fails", func(t *testing.T) {
		got := esRulesProbe[struct {
			WithoutServices map[string]any `json:"without_services"`
			WithoutHealth   map[string]any `json:"without_health"`
			WithoutBoth     map[string]any `json:"without_both"`
		}](t, `
def no_services():
    raise m.Refusal("systemctl is-active did not finish")
def no_health():
    raise m.Refusal("healthcheck.env is missing")
m.services_answer = no_services
m.service_health = lambda: {"https://es/health": "ready"}
without_services = m.host_state()
m.services_answer = lambda: ({"es": "active"}, None)
m.service_health = no_health
without_health = m.host_state()
m.services_answer = no_services
m.service_health = no_health
without_both = m.host_state()
print(json.dumps({"without_services": without_services, "without_health": without_health, "without_both": without_both}))
`)
		withoutServices := got.WithoutServices
		if len(withoutServices) != 2 || withoutServices["error"] != "services: systemctl is-active did not finish" {
			t.Fatalf("host_state without services %v, want the health answers and the services error", withoutServices)
		}
		if _, ok := withoutServices["health"].(map[string]any); !ok {
			t.Fatalf("host_state without services %v lost the health answers", withoutServices)
		}
		withoutHealth := got.WithoutHealth
		if len(withoutHealth) != 2 || withoutHealth["error"] != "health: healthcheck.env is missing" {
			t.Fatalf("host_state without health %v, want the services and the health error", withoutHealth)
		}
		if fmt.Sprint(withoutHealth["services"]) != "map[es:active]" {
			t.Fatalf("host_state without health %v lost the services", withoutHealth)
		}
		withoutBoth := got.WithoutBoth
		want := "services: systemctl is-active did not finish; health: healthcheck.env is missing"
		if len(withoutBoth) != 1 || withoutBoth["error"] != want {
			t.Fatalf("host_state without either %v, want only the error %q", withoutBoth, want)
		}
	})

	t.Run("only an active Nomad is asked for its leader", func(t *testing.T) {
		got := esRulesProbe[map[string]map[string]any](t, `
def leader(addr):
    raise m.Refusal("curl did not finish")
m.nomad_leader_named = leader
m.service_health = lambda: {}
answer = {}
for word in ("inactive", "active"):
    m.services_answer = lambda: ({"nomad": word}, None)
    answer[word] = m.host_state()
print(json.dumps(answer))
`)
		if state := got["inactive"]; len(state) != 2 {
			t.Fatalf("host_state with a stopped Nomad %v, want only the services and the health answers", state)
		}
		if state := got["active"]; len(state) != 3 || state["error"] != "nomad: curl did not finish" {
			t.Fatalf("host_state with a Nomad that can't be asked %v, want that error beside the rest", state)
		}
	})

	t.Run("any error in the question for the leader is reported", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
def leader(addr):
    raise Exception("not text")
m.nomad_leader_named = leader
m.service_health = lambda: {"https://es/health": "ready"}
m.services_answer = lambda: ({name: "active" for name in m.SERVICES}, None)
state = m.host_state()
print(json.dumps({"error": state.get("error"), "problem": m.state_problem(state)}))
`)
		want := "the host's state could not be read in full (nomad: not text)"
		if got["error"] != "nomad: not text" || got["problem"] != want {
			t.Fatalf("host_state after a leader answer that can't be read: %v, want the problem %q", got, want)
		}
	})

	t.Run("a failed wait keeps readable state and its error", func(t *testing.T) {
		got := esRulesProbe[struct {
			OK    bool           `json:"ok"`
			State map[string]any `json:"state"`
			Calls int            `json:"calls"`
		}](t, `
calls = []
def health():
    calls.append(1)
    if len(calls) == 1:
        raise m.Refusal("health read failed")
    return {"https://es/health": "ready"}
m.service_health = health
m.services_answer = lambda: ({"es": "active"}, None)
m.wait_for = lambda predicate, seconds, step=2: predicate()
ok, state = m.health_after_restore()
print(json.dumps({"ok": ok, "state": state, "calls": len(calls)}))
`)
		if got.OK || got.Calls != 2 {
			t.Fatalf("health_after_restore after a failed wait returned %v", got)
		}
		state := got.State
		if fmt.Sprint(state["services"]) != "map[es:active]" {
			t.Fatalf("health_after_restore state %v lost the services", state)
		}
		if _, ok := state["health"].(map[string]any); !ok {
			t.Fatalf("health_after_restore state %v lost the health answers", state)
		}
		if state["error"] != "health: health read failed" {
			t.Fatalf("health_after_restore error %v, want the wait error", state["error"])
		}
	})

	t.Run("a failed wait does not hide what the last look could not read", func(t *testing.T) {
		got := esRulesProbe[struct {
			OK    bool           `json:"ok"`
			State map[string]any `json:"state"`
		}](t, `
def health():
    raise m.Refusal("healthcheck.env is missing")
m.service_health = health
m.services_answer = lambda: ({"es": "active"}, "systemctl is-active answered for 1 of 9 services")
m.wait_for = lambda predicate, seconds, step=2: predicate()
ok, state = m.health_after_restore()
print(json.dumps({"ok": ok, "state": state}))
`)
		want := "services: systemctl is-active answered for 1 of 9 services; health: healthcheck.env is missing"
		if got.OK || got.State["error"] != want {
			t.Fatalf("health_after_restore after a failed wait returned %v, want the last look's error %q", got, want)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesPayloadMustBeRootsAndUntampered(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, dir string, prov map[string]any)
		says string
	}{
		{
			name: "provenance names another Go",
			edit: func(t *testing.T, dir string, prov map[string]any) {
				prov["go_version"] = "go1.26.5"
				writeJSONFile(t, filepath.Join(dir, "provenance.json"), prov)
			},
			says: "the payload was not built with the supported Go toolchain from a clean checkout",
		},
		{
			name: "provenance says modified",
			edit: func(t *testing.T, dir string, prov map[string]any) {
				prov["vcs_modified"] = true
				writeJSONFile(t, filepath.Join(dir, "provenance.json"), prov)
			},
			says: "the payload was not built with the supported Go toolchain from a clean checkout",
		},
		{
			name: "provenance is world-writable",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(filepath.Join(dir, "provenance.json"), 0o606); err != nil {
					t.Fatal(err)
				}
			},
			says: "provenance.json must be root:root and not writable by group or others",
		},
		{
			name: "payload file is world-writable",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(filepath.Join(dir, "es-runtime-support"), 0o757); err != nil {
					t.Fatal(err)
				}
			},
			says: "the payload file es-runtime-support must be root:root and not writable by group or others",
		},
		{
			name: "payload directory is group-writable only",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(dir, 0o720); err != nil {
					t.Fatal(err)
				}
			},
			says: "the payload directory must be a directory that root owns (root:root) and group and others cannot write",
		},
		{
			name: "payload directory is world-writable only",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(dir, 0o702); err != nil {
					t.Fatal(err)
				}
			},
			says: "the payload directory must be a directory that root owns (root:root) and group and others cannot write",
		},
		{
			name: "provenance is group-writable only",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(filepath.Join(dir, "provenance.json"), 0o620); err != nil {
					t.Fatal(err)
				}
			},
			says: "provenance.json must be root:root and not writable by group or others",
		},
		{
			name: "provenance is world-writable only",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(filepath.Join(dir, "provenance.json"), 0o602); err != nil {
					t.Fatal(err)
				}
			},
			says: "provenance.json must be root:root and not writable by group or others",
		},
		{
			name: "payload file is group-writable only",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(filepath.Join(dir, "es-runtime-support"), 0o620); err != nil {
					t.Fatal(err)
				}
			},
			says: "the payload file es-runtime-support must be root:root and not writable by group or others",
		},
		{
			name: "payload file is world-writable only",
			edit: func(t *testing.T, dir string, _ map[string]any) {
				if err := os.Chmod(filepath.Join(dir, "es-runtime-support"), 0o602); err != nil {
					t.Fatal(err)
				}
			},
			says: "the payload file es-runtime-support must be root:root and not writable by group or others",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, prov := esRulesPayload(t, upgradeTestCommit)
			tc.edit(t, dir, prov)
			got := esRulesProbe[map[string]any](t, `
try:
    m.HOST_ROOT = sys.argv[2]
    m.load_payload(sys.argv[3], sys.argv[4])
    print(json.dumps({"accepted": True, "error": ""}))
except m.Refusal as exc:
    print(json.dumps({"accepted": False, "error": str(exc)}))
`, filepath.Dir(dir), dir, upgradeTestCommit)
			if accepted, ok := got["accepted"].(bool); !ok || accepted {
				t.Fatalf("load_payload accepted %s: %v", tc.name, got)
			}
			errText := fmt.Sprint(got["error"])
			t.Logf("refusal: %s", errText)
			if errText != tc.says {
				t.Fatalf("load_payload refusal %q, want %q", errText, tc.says)
			}
		})
	}
}

func TestRemoteAlphaUpgradeESRulesPayloadRefusesCommitNotFortyCharacters(t *testing.T) {
	longCommit := strings.Repeat("a", 41)
	dir, prov := esRulesPayload(t, longCommit)
	if prov["commit"] != longCommit {
		t.Fatalf("fixture commit %v, want %q", prov["commit"], longCommit)
	}
	got := esRulesProbe[map[string]any](t, `
try:
    m.HOST_ROOT = sys.argv[2]
    m.load_payload(sys.argv[3], sys.argv[4])
    print(json.dumps({"accepted": True, "error": ""}))
except m.Refusal as exc:
    print(json.dumps({"accepted": False, "error": str(exc)}))
`, filepath.Dir(dir), dir, longCommit)
	if accepted, ok := got["accepted"].(bool); !ok || accepted {
		t.Fatalf("load_payload accepted a 41-character commit: %v", got)
	}
	errText := fmt.Sprint(got["error"])
	t.Logf("refusal: %s", errText)
	if errText != "the commit must be a full lower-case 40-character SHA-1" {
		t.Fatalf("load_payload refusal %q", errText)
	}
}

func TestRemoteAlphaUpgradeESRulesMixedPayloadAndOtherBinaries(t *testing.T) {
	root := t.TempDir()
	for rel, data := range map[string][]byte{
		"usr/local/lib/execution-substrate/bin/es": boxESBuild,
		"usr/local/bin/es-runtime-support":         newRuntimeSupportBuild,
	} {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(map[string]any{
		"sha256": map[string]any{
			"es":                 sha256Hex(newESBuild),
			"es-runtime-support": sha256Hex(newRuntimeSupportBuild),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := esRulesProbe[struct {
		Shape *string `json:"shape"`
		State string  `json:"state"`
	}](t, `
m.HOST_ROOT = sys.argv[2]
shape, state = m.binaries_shape(sys.argv[4], json.loads(sys.argv[3]))
print(json.dumps({"shape": shape, "state": state}))
`, root, string(raw), upgradeTestCommit)
	if got.Shape != nil || !strings.Contains(got.State, "es built from "+boxESCommit) {
		t.Fatalf("mixed box and new binaries: shape %v, state %q", got.Shape, got.State)
	}
}

func TestRemoteAlphaUpgradeESRulesStagePayload(t *testing.T) {
	t.Run("changed payload file is refused", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
import hashlib

payload = "payload"
os.mkdir(payload)
data = b"x"
for name in ("es", "es-runtime-support", "esconfigcheck"):
    with open(os.path.join(payload, name), "wb") as handle:
        handle.write(data)
with open(os.path.join(payload, "es"), "wb") as handle:
    handle.write(b"changed")
prov = {"sha256": {name: hashlib.sha256(data).hexdigest() for name in ("es", "es-runtime-support", "esconfigcheck")}}
try:
    m.stage_payload(payload, prov, "stage")
    print(json.dumps({"accepted": True, "error": ""}))
except m.Refusal as exc:
    print(json.dumps({"accepted": False, "error": str(exc)}))
`)
		if accepted, ok := got["accepted"].(bool); !ok || accepted {
			t.Fatalf("stage_payload accepted a file that does not match provenance: %v", got)
		}
		errText := fmt.Sprint(got["error"])
		t.Logf("refusal: %s", errText)
		if errText != "the payload file es changed while it was copied" {
			t.Fatalf("stage_payload refusal %q", errText)
		}
	})

	t.Run("stage directory is private", func(t *testing.T) {
		got := esRulesProbe[map[string]string](t, `
import hashlib

payload = "payload"
os.mkdir(payload)
data = b"x"
for name in ("es", "es-runtime-support", "esconfigcheck"):
    with open(os.path.join(payload, name), "wb") as handle:
        handle.write(data)
prov = {"sha256": {name: hashlib.sha256(data).hexdigest() for name in ("es", "es-runtime-support", "esconfigcheck")}}
stage = "stage"
m.stage_payload(payload, prov, stage)
print(json.dumps({"mode": format(os.stat(stage).st_mode & 0o777, "04o")}))
`)
		if got["mode"] != "0700" {
			t.Fatalf("stage directory mode %s, want 0700", got["mode"])
		}
	})
}

func TestRemoteAlphaUpgradeESRulesInspectMigratedBlocksBadTLSIdentity(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
report, blockers = {}, []
m.nomad_leader_named = lambda addr: True
m.tls_identity_check = lambda: (False, "no tls")
m.anonymous_nomad_problems = lambda: []
m.inspect_migrated(report, lambda scope, message: blockers.append([scope, message]))
print(json.dumps({"blockers": blockers}))
`)
	want := "[[nomad ES's Nomad TLS settings do not hold against the running Nomad: no tls]]"
	if fmt.Sprint(got["blockers"]) != want {
		t.Fatalf("inspect_migrated blockers %v", got["blockers"])
	}
	t.Logf("refusal: %s", want)
}

func TestRemoteAlphaUpgradeESRulesWaitLimitsAndTimeouts(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
import time

os.environ["ES_UPGRADE_TEST_WAIT_SECONDS"] = "1"
m.HOST_ROOT = "/"
started = time.monotonic()
try:
    m.run([sys.executable, "-I", "-c", "import time\ntime.sleep(120)"], timeout=0.5)
    timeout_result = "returned"
    timeout_error = ""
except m.Refusal as exc:
    timeout_result = "refused"
    timeout_error = str(exc)
print(json.dumps({
    "wait": m.wait_seconds(60),
    "port": m.nomad_port(),
    "leader": m.LEADER_WAIT_SECONDS,
    "placement": m.PLACEMENT_WAIT_SECONDS,
    "es": m.ES_WAIT_SECONDS,
    "timeout": timeout_result,
    "error": timeout_error,
    "elapsed": time.monotonic() - started,
}))
`)
	if got["wait"] != float64(60) || got["port"] != float64(4646) {
		t.Fatalf("real host wait %v s and port %v, want 60 and 4646", got["wait"], got["port"])
	}
	if got["leader"] != float64(90) || got["placement"] != float64(120) || got["es"] != float64(60) {
		t.Fatalf("wait limits %v, %v, %v, want 90, 120, 60", got["leader"], got["placement"], got["es"])
	}
	if got["timeout"] != "refused" {
		t.Fatalf("a command that did not finish within 0.5 s was %v", got["timeout"])
	}
	errText := fmt.Sprint(got["error"])
	t.Logf("refusal: %s", errText)
	if !strings.HasSuffix(errText, " did not finish within 0.5 s") {
		t.Fatalf("timeout refusal %q", errText)
	}
	if elapsed, ok := got["elapsed"].(float64); !ok || elapsed >= 60 {
		t.Fatalf("the 0.5 s timeout took %v s, want under 60", got["elapsed"])
	}
}

func TestRemoteAlphaUpgradeESRulesRunEndsDescendantsAfterANormalExit(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	child := filepath.Join(t.TempDir(), "child.sh")
	script := "#!/bin/sh\necho $$ > \"$1\"\nexec sleep 120\n"
	if err := os.WriteFile(child, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := filepath.Join(t.TempDir(), "runner.sh")
	runnerScript := "#!/bin/sh\n" +
		"( \"$1\" \"$2\" ) >/dev/null 2>&1 &\n" +
		"while [ ! -s \"$2\" ]\n" +
		"do\n" +
		"    sleep 0.01\n" +
		"done\n" +
		"exit 0\n"
	if err := os.WriteFile(runner, []byte(runnerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	got := esRulesProbe[struct {
		PID  int  `json:"pid"`
		Gone bool `json:"gone"`
	}](t, `
import time

m.run(["bash", sys.argv[2], sys.argv[3], sys.argv[4]], timeout=60)
with open(sys.argv[4]) as handle:
    pid = int(handle.read().strip())
deadline = time.monotonic() + 60
gone = False
while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        gone = True
        break
    time.sleep(0.05)
print(json.dumps({"pid": pid, "gone": gone}))
`, runner, child, pidFile)
	if got.PID <= 0 || !got.Gone {
		t.Fatalf("descendant process %d was not gone after the run: %+v", got.PID, got)
	}
}

func TestRemoteAlphaUpgradeESRulesBackupRootPrivateAndNotALink(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
import os

backup = "host/var/backups/execution-substrate-es-upgrade"
os.makedirs(backup)
os.chmod(backup, 0o755)
m.HOST_ROOT = os.path.abspath("host")
m.backup_root_ready()
mode = format(os.stat(backup).st_mode & 0o777, "04o")
target = os.path.abspath("host2/target")
os.makedirs(target)
os.makedirs("host2/var/backups")
os.symlink(target, "host2/var/backups/execution-substrate-es-upgrade")
m.HOST_ROOT = os.path.abspath("host2")
link_error = ""
try:
    m.backup_root_ready()
    link_error = "accepted"
except m.Refusal as exc:
    link_error = str(exc)
print(json.dumps({"mode": mode, "link_error": link_error}))
`)
	if got["mode"] != "0700" {
		t.Fatalf("backup_root_ready left an existing root in mode %s, want 0700", got["mode"])
	}
	errText := fmt.Sprint(got["link_error"])
	t.Logf("refusal: %s", errText)
	if errText != "/var/backups/execution-substrate-es-upgrade must be a directory root owns" {
		t.Fatalf("backup_root_ready symlink refusal %q", errText)
	}
}

func TestRemoteAlphaUpgradeESRulesCreatedManifestAndCleanup(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
import os

os.mkdir("backup")
with open("backup/created.json", "w") as handle:
    handle.write("{}")
manifest_error = ""
try:
    m.load_created("backup")
    manifest_error = "accepted"
except m.Refusal as exc:
    manifest_error = str(exc)
os.makedirs("host/etc/nomad.d")
open("host/etc/nomad.d/nomad.hcl", "w").close()
m.HOST_ROOT = os.path.abspath("host")
answer = m.remove_created([m.NOMAD_TLS_DIR])
print(json.dumps({"manifest_error": manifest_error, "removed": answer["removed"], "failed": answer["failed"]}))
`)
	errText := fmt.Sprint(got["manifest_error"])
	t.Logf("refusal: %s", errText)
	if errText != "the backup's created.json names paths that apply does not create" {
		t.Fatalf("load_created refusal %q", errText)
	}
	if fmt.Sprint(got["removed"]) != "[]" {
		t.Fatalf("remove_created of an absent path returned %v", got["removed"])
	}
	if fmt.Sprint(got["failed"]) != "[]" {
		t.Fatalf("remove_created of an absent path failed %v", got["failed"])
	}
}

func TestRemoteAlphaUpgradeESRulesLiveNomadAddressFollowsTLSBlock(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/nomad.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/nomad.d/nomad.hcl"), []byte(boxNomadHCLHTTPS), 0o640); err != nil {
		t.Fatal(err)
	}
	got := esRulesProbe[struct {
		Addr string `json:"addr"`
	}](t, `
m.HOST_ROOT = sys.argv[2]
print(json.dumps({"addr": m.live_nomad_addr()}))
`, root)
	if got.Addr != "https://127.0.0.1:4646" {
		t.Fatalf("live_nomad_addr with a TLS block said %q", got.Addr)
	}
}

func TestRemoteAlphaUpgradeESRulesMalformedESConfigIsABlockerNotACrash(t *testing.T) {
	got := esRulesProbe[struct {
		Shape *string `json:"shape"`
		State string  `json:"state"`
	}](t, `
import os

os.makedirs("host/etc/execution-substrate")
with open("host/etc/execution-substrate/es.json", "w") as handle:
    handle.write("{ not json")
m.HOST_ROOT = os.path.abspath("host")
shape, parts, pin = m.host_shape(sys.argv[2], None)
print(json.dumps({
    "shape": shape,
    "state": parts.get("es.json", ""),
    "pin": pin,
}))
`, upgradeTestCommit)
	if got.Shape != nil || !strings.HasPrefix(got.State, "unreadable") {
		t.Fatalf("host_shape of malformed es.json: shape %v, state %q", got.Shape, got.State)
	}
	t.Logf("blocker: %s", got.State)
}

func TestRemoteAlphaUpgradeESRulesTLSMaterialShape(t *testing.T) {
	got := esRulesProbe[struct {
		Shape *string `json:"shape"`
		State string  `json:"state"`
	}](t, `
import os

tls = "host/etc/nomad.d/tls"
os.makedirs(tls)
for name in ("ca.pem", "server-key.pem", "server.pem", "extra.txt"):
    with open(os.path.join(tls, name), "w"):
        pass
os.chmod(tls, 0o755)
m.HOST_ROOT = os.path.abspath("host")
m.nomad_tls = lambda fn, *args: m.Completed(["nomad-tls", fn], 0, "", "")
shape, state = m.tls_dir_shape()
print(json.dumps({"shape": shape, "state": state}))
`)
	if got.Shape != nil {
		t.Fatalf("tls_dir_shape with an extra file accepted shape %q", *got.Shape)
	}
	t.Logf("refusal: %s", got.State)
	want := "present, but holds ['ca.pem', 'extra.txt', 'server-key.pem', 'server.pem'], " +
		"not exactly ['ca.pem', 'server-key.pem', 'server.pem']"
	if got.State != want {
		t.Fatalf("tls_dir_shape state %q, want %q", got.State, want)
	}
}

func TestRemoteAlphaUpgradeESRulesCheckRefusesUnsafeHostStates(t *testing.T) {
	esJSON := "etc/execution-substrate/es.json"
	statPrelude := `
real_read = m.read_regular_file
class Stat:
    def __init__(self, real, **changes):
        for name in dir(real):
            if name.startswith("st_"):
                setattr(self, name, getattr(real, name))
        for name, value in changes.items():
            setattr(self, name, value)
`
	printBlockers := `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, h *upgradeHost)
		body  string
		scope string
		says  string
	}{
		{
			name: "es.json belongs to another group",
			body: statPrelude + `
def wrapped(path):
    data, st = real_read(path)
    if path == m.host(m.ES_CONFIG):
        st = Stat(st, st_gid=os.getgid() + 4242)
    return data, st
m.read_regular_file = wrapped` + printBlockers,
			scope: "es_config",
			says:  "not root:es 0640",
		},
		{
			name: "nomad.hcl belongs to another group",
			body: statPrelude + `
def wrapped(path):
    data, st = real_read(path)
    if path == m.host(m.NOMAD_HCL):
        st = Stat(st, st_gid=os.getgid() + 4242)
    return data, st
m.read_regular_file = wrapped` + printBlockers,
			scope: "nomad_hcl",
			says:  "not root:root 0640",
		},
		{
			name: "Nomad data directory belongs to another group",
			body: statPrelude + `
real_lstat = os.lstat
def wrapped(path, *args, **kwargs):
    st = real_lstat(path, *args, **kwargs)
    if os.fsdecode(path) == m.host("/opt/nomad/data"):
        st = Stat(st, st_gid=os.getgid() + 4242)
    return st
os.lstat = wrapped` + printBlockers,
			scope: "nomad_dirs",
			says:  "/opt/nomad/data is not a root:root 0700 directory",
		},
		{
			name: "Nomad would load another JSON config",
			setup: func(t *testing.T, h *upgradeHost) {
				h.write("etc/nomad.d/extra.json", "{}\n", 0o644)
			},
			body:  printBlockers,
			scope: "nomad_hcl",
			says:  "would also load ['extra.json']",
		},
		{
			name: "ES token file has a second link",
			setup: func(t *testing.T, h *upgradeHost) {
				token := h.path("etc/execution-substrate/nomad-acl/es-token")
				link := h.path("etc/execution-substrate/nomad-acl/es-token.link")
				if err := os.Link(token, link); err != nil {
					t.Fatal(err)
				}
			},
			body:  printBlockers,
			scope: "nomad_acl",
			says:  "one link",
		},
		{
			name: "retained result auth is not the box's",
			setup: func(t *testing.T, h *upgradeHost) {
				var doc map[string]any
				if err := json.Unmarshal([]byte(mustRead(t, h.path(esJSON))), &doc); err != nil {
					t.Fatal(err)
				}
				retained := doc["execution"].(map[string]any)["retained_result_auth"].(map[string]any)
				retained["store_id"] = "other"
				data, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				h.write(esJSON, string(data)+"\n", 0o640)
			},
			body:  printBlockers,
			scope: "shape",
			says:  "retained_result_auth is not what ES PR #54's upgrade set",
		},
		{
			name: "the new ES refuses the migrated config",
			body: `
m.esconfigcheck = lambda *args, **kwargs: (False, "refused")` + printBlockers,
			scope: "es_config",
			says:  "the new ES refuses the migrated config",
		},
		{
			name: "openssl missing",
			body: `
import shutil
_which = shutil.which
m.shutil.which = lambda name: None if name == "openssl" else _which(name)` + printBlockers,
			scope: "tools",
			says:  "openssl is not installed",
		},
		{
			name: "services list missing a unit",
			body: `
m.services_active = lambda: {name: "active" for name in m.SERVICES if name != "docker"}` + printBlockers,
			scope: "services",
			says:  "not every service is active",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := esRulesHost(t)
			if tc.setup != nil {
				tc.setup(t, h)
			}
			got := esRulesInspect(t, h, tc.body)
			esRulesBlocker(t, got["blockers"], tc.scope, tc.says)
		})
	}

	t.Run("every change is named", func(t *testing.T) {
		h := esRulesHost(t)
		got := esRulesInspect(t, h, `
report, blockers = inspect()
print(json.dumps({"blockers": blockers, "changes": report["changes"]}))
`)
		blockers, ok := got["blockers"].([]any)
		if !ok || len(blockers) != 0 {
			t.Fatalf("clean host blockers: %v", got["blockers"])
		}
		changes := fmt.Sprint(got["changes"])
		for _, want := range []string{"nomad.server_spki_sha256", "admission_policy.workload_grants"} {
			if !strings.Contains(changes, want) {
				t.Fatalf("check's changes %v do not name %q", got["changes"], want)
			}
		}
	})

	t.Run("esconfigcheck reports the helper's failure", func(t *testing.T) {
		helper := filepath.Join(t.TempDir(), "esconfigcheck")
		script := "#!/bin/sh\necho 'helper refused' >&2\nexit 1\n"
		if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "run"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "usr/local/lib/execution-substrate"), 0o755); err != nil {
			t.Fatal(err)
		}
		got := esRulesProbe[struct {
			OK  bool   `json:"ok"`
			Out string `json:"out"`
		}](t, `
m.HOST_ROOT = sys.argv[3]
m.test_mode = lambda: True
ok, out = m.esconfigcheck(sys.argv[2], {})
print(json.dumps({"ok": ok, "out": out}))
`, helper, root)
		if got.OK || got.Out != "helper refused" {
			t.Fatalf("esconfigcheck on a failing helper: ok %v, out %q", got.OK, got.Out)
		}
		t.Logf("refusal: %s", got.Out)
	})
	t.Run("esconfigcheck refuses a checker changed after it was read", func(t *testing.T) {
		helper := filepath.Join(t.TempDir(), "esconfigcheck")
		if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		got := esRulesProbe[struct {
			Error string `json:"error"`
		}](t, `
m.HOST_ROOT = sys.argv[3]
m.test_mode = lambda: True
try:
    m.esconfigcheck(sys.argv[2], {}, expected_sha256="0" * 64)
    answer = ""
except m.Refusal as exc:
    answer = str(exc)
print(json.dumps({"error": answer}))
`, helper, root)
		if got.Error != "the payload file esconfigcheck changed after it was read" {
			t.Fatalf("esconfigcheck with another record hash: %q", got.Error)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesNamesALeftConfigCheckFolder(t *testing.T) {
	h := esRulesHost(t)
	left := []string{
		"run/execution-substrate-es-upgrade-check.abcd",
		"usr/local/lib/execution-substrate/execution-substrate-es-upgrade-check.efgh",
	}
	for _, rel := range left {
		if err := os.MkdirAll(h.path(rel), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	got := esRulesInspect(t, h, `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`)
	blockers := got["blockers"].([]any)
	for _, rel := range left {
		path := "/" + rel
		want := path + " was left by a config check of this upgrade and may hold a copy of es.json: remove it with `rm -r " + path + "`"
		found := false
		for _, raw := range blockers {
			blocker := raw.(map[string]any)
			if blocker["scope"] == "es_config" && blocker["summary"] == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("no es_config blocker names %q in %v", want, blockers)
		}
	}
}

func TestRemoteAlphaUpgradeESRulesInstallESOwnsModesAndChecksConfig(t *testing.T) {
	t.Run("owns and modes what it writes", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
class FakeStat:
    st_uid = 501
    st_gid = 20
    st_mode = 0o100400

calls = []
m.user_ids = lambda name: (501, 20)
m.root_ids = lambda: (0, 0)
m.group_id = lambda name: 4242
m.provision_key = lambda *a, **k: "exists"
m.esconfigcheck = lambda *args, **kwargs: (True, "ok")
m.read_regular_file = lambda path: (b"", FakeStat())
m.atomic_replace = lambda path, data, uid, gid, mode: calls.append((path, uid, gid, mode))
m.install_es("/stage", {"a": 1}, lambda msg: None)
print(json.dumps({
    "es": list(calls[0]),
    "binaries": [list(call) for call in calls[1:]],
}))
`)
		es := got["es"].([]any)
		if es[0] != "/etc/execution-substrate/es.json" || es[1] != float64(0) ||
			es[2] != float64(4242) || fmt.Sprintf("%04o", int(es[3].(float64))) != "0640" {
			t.Fatalf("install_es wrote es.json as %v, want root:es 0640", es)
		}
		binaries, ok := got["binaries"].([]any)
		if !ok || len(binaries) != 2 {
			t.Fatalf("install_es wrote binaries %v", got["binaries"])
		}
		for _, raw := range binaries {
			binary := raw.([]any)
			if binary[1] != float64(0) || binary[2] != float64(0) ||
				fmt.Sprintf("%04o", int(binary[3].(float64))) != "0755" {
				t.Fatalf("install_es wrote binary %v, want root:root 0755", binary)
			}
		}
	})

	t.Run("refuses a config the new ES rejects", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
class FakeStat:
    st_uid = 501
    st_gid = 20
    st_mode = 0o100400

calls = []
m.user_ids = lambda name: (501, 20)
m.root_ids = lambda: (0, 0)
m.group_id = lambda name: 4242
m.provision_key = lambda *a, **k: "exists"
m.esconfigcheck = lambda *args, **kwargs: (False, "refused")
m.read_regular_file = lambda path: (b"", FakeStat())
m.atomic_replace = lambda path, data, uid, gid, mode: calls.append((path, uid, gid, mode))
error = ""
try:
    m.install_es("/stage", {"a": 1}, lambda msg: None)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "calls": calls}))
`)
		errText := fmt.Sprint(got["error"])
		t.Logf("refusal: %s", errText)
		if errText != "the new ES refuses the migrated config: refused" {
			t.Fatalf("install_es refusal %q", errText)
		}
		if calls, ok := got["calls"].([]any); !ok || len(calls) != 0 {
			t.Fatalf("install_es wrote files after the refused config: %v", got["calls"])
		}
	})

	for _, tc := range []struct {
		name       string
		mode       string
		wantError  string
		wantWrites bool
	}{
		{
			name:      "refuses a group-readable ES token",
			mode:      "0o100440",
			wantError: "the ES Nomad token file is not ES's own 0400/0600 file",
		},
		{
			name:       "accepts a 0600 ES token",
			mode:       "0o100600",
			wantWrites: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := esRulesProbe[map[string]any](t, `
class FakeStat:
    st_uid = 501
    st_gid = 20
    st_mode = `+tc.mode+`

calls = []
m.user_ids = lambda name: (501, 20)
m.root_ids = lambda: (0, 0)
m.group_id = lambda name: 4242
m.provision_key = lambda *a, **k: "exists"
m.esconfigcheck = lambda *args, **kwargs: (True, "ok")
m.read_regular_file = lambda path: (b"", FakeStat())
m.atomic_replace = lambda path, data, uid, gid, mode: calls.append((path, uid, gid, mode))
error = ""
try:
    m.install_es("/stage", {"a": 1}, lambda msg: None)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "calls": calls}))
`)
			errText := fmt.Sprint(got["error"])
			if errText != "" {
				t.Logf("refusal: %s", errText)
			}
			if errText != tc.wantError {
				t.Fatalf("install_es refusal %q, want %q", errText, tc.wantError)
			}
			calls, ok := got["calls"].([]any)
			if !ok || (len(calls) != 0) != tc.wantWrites {
				t.Fatalf("install_es calls %v, want writes %v", got["calls"], tc.wantWrites)
			}
		})
	}
}

func TestRemoteAlphaUpgradeESRulesApplyNomadTLSRefusesAChangedHCL(t *testing.T) {
	got := esRulesProbe[struct {
		Error  string `json:"error"`
		Called int    `json:"called"`
	}](t, `
import os

os.makedirs("host/etc/nomad.d")
with open("host/etc/nomad.d/nomad.hcl", "w") as handle:
    handle.write("changed\n")
m.HOST_ROOT = os.path.abspath("host")
called = []

def fake_nomad_tls(fn, *args):
    called.append(fn)
    return m.Completed(["nomad-tls"], 1, "", "failed")

m.nomad_tls = fake_nomad_tls
error = ""
try:
    m.apply_nomad_tls(lambda msg: None)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "called": len(called)}))
`)
	t.Logf("refusal: %s", got.Error)
	if got.Error != "nomad.hcl changed after check" || got.Called != 0 {
		t.Fatalf("apply_nomad_tls with nomad.hcl changed after check: %+v", got)
	}
}

func TestRemoteAlphaUpgradeESRulesApplyReportsAnUnhealthyRollback(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
import os

os.makedirs("host/etc/execution-substrate")
with open("host/etc/execution-substrate/es.json", "w") as handle:
    handle.write("{}")
os.mkdir("payload")
m.HOST_ROOT = os.path.abspath("host")
m.take_user_identity_lock = lambda: None
m.inspect_host = lambda p, c: ({"shape": "locked-http", "commit": c}, [])
m.load_payload = lambda p, c: {"sha256": {}}
m.backup_root_ready = lambda: os.getcwd()
m.backup_host = lambda d: None
m.stage_payload = lambda p, prov, s: s
m.stop_service = lambda name: None

def fail_apply(log):
    raise m.Refusal("boom")

m.apply_nomad_tls = fail_apply
m.restore_host = lambda d, log: {"removed": []}
m.health_after_restore = lambda: (False, {"services": {}, "health": {}})
m.services_active = lambda: {}
m.service_health = lambda: {}
captured = {}
m.write_summary = lambda path, report: captured.update(report)
m.say = lambda *a, **k: None
code = m.main(["--host-root", m.HOST_ROOT, "apply", "--payload", "payload", "--commit", sys.argv[2]])
print(json.dumps({
    "code": code,
    "result": captured.get("result"),
    "failure": captured.get("failure", ""),
}))
`, upgradeTestCommit)
	if got["code"] != float64(1) || got["result"] != "rolled_back_unhealthy" {
		t.Fatalf("unhealthy rollback reported code %v result %v", got["code"], got["result"])
	}
	if failure := fmt.Sprint(got["failure"]); !strings.Contains(failure, "boom") {
		t.Fatalf("unhealthy rollback failure %q", failure)
	}
}

func TestRemoteAlphaUpgradeESRulesRollbackUnhealthyAndSIGHUP(t *testing.T) {
	t.Run("unhealthy exits 1", func(t *testing.T) {
		got := esRulesProbe[struct {
			Code     int      `json:"code"`
			Messages []string `json:"messages"`
		}](t, `
messages = []
m.take_user_identity_lock = lambda: None
m.load_backup = lambda d: {"files": []}
m.refuse_split_trust = lambda manifest, d: None
m.restore_host = lambda d, log: {"restored": [], "absent_at_backup": []}
m.health_after_restore = lambda: (False, {"services": {name: "active" for name in m.SERVICES}, "health": {}})
m.say = lambda *a, **k: messages.append(str(a[0]))
code = m.main(["--host-root", sys.argv[2], "rollback", "--backup-dir", sys.argv[3]])
print(json.dumps({"code": code, "messages": messages}))
`, t.TempDir(), filepath.Join(t.TempDir(), "backup"))
		if got.Code != 1 || len(got.Messages) == 0 {
			t.Fatalf("rollback of an unhealthy host returned %+v", got)
		}
		errText := got.Messages[len(got.Messages)-1]
		t.Logf("refusal: %s", errText)
		want := "remote alpha ES upgrade refused: ES's and AGS's /health do not both answer ready, " +
			"or ES's contract does not answer 200, after the rollback"
		if errText != want {
			t.Fatalf("rollback refusal %q, want %q", errText, want)
		}
	})

	t.Run("SIGHUP does not interrupt it", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "restoring")
		release := filepath.Join(t.TempDir(), "release")
		driver := `
import time

m.take_user_identity_lock = lambda: None
m.load_backup = lambda d: {"files": []}
m.refuse_split_trust = lambda manifest, d: None
m.say = lambda *a, **k: None

def restore(d, log):
    with open(sys.argv[2], "w") as handle:
        handle.write("restoring")
    while not os.path.exists(sys.argv[3]):
        time.sleep(0.01)
    return {"restored": [], "absent_at_backup": []}

m.restore_host = restore
m.health_after_restore = lambda: (True, {"services": {}, "health": {}})
print(json.dumps(m.main(["--host-root", sys.argv[4], "rollback", "--backup-dir", sys.argv[5]])))
`
		cmd := exec.Command(
			"python3",
			"-I", "-B",
			"-c", upgradeProbePrelude+driver,
			repoPath(upgradeESPython),
			marker,
			release,
			t.TempDir(),
			filepath.Join(t.TempDir(), "backup"),
		)
		cmd.Dir = t.TempDir()
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			_, err := os.Stat(marker)
			if err == nil {
				break
			}
			if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if time.Now().After(deadline) {
				if killErr := cmd.Process.Kill(); killErr != nil {
					t.Fatalf("kill after missing marker: %v\n%s\n%s", killErr, stdout.String(), stderr.String())
				}
				t.Fatalf("rollback never reached restore:\n%s\n%s", stdout.String(), stderr.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(release, []byte("go"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("rollback after SIGHUP: %v\nstdout %q\nstderr %q", err, stdout.String(), stderr.String())
		}
		if stdout.String() != "0\n" || stderr.Len() != 0 {
			t.Fatalf("rollback after SIGHUP printed stdout %q stderr %q, want 0", stdout.String(), stderr.String())
		}
	})
}

func TestRemoteAlphaUpgradeESRulesWriteSummaryIsPrivate(t *testing.T) {
	got := esRulesProbe[map[string]string](t, `
import os

m.write_summary("summary.json", {"x": 1})
print(json.dumps({"mode": format(os.stat("summary.json").st_mode & 0o777, "04o")}))
`)
	if got["mode"] != "0600" {
		t.Fatalf("write_summary wrote mode %s, want 0600", got["mode"])
	}
}

func TestRemoteAlphaUpgradeESRulesStopServiceStates(t *testing.T) {
	for _, tc := range []struct {
		state string
		want  string
	}{
		{state: "active", want: "es is 'active' after systemctl stop"},
		{state: "deactivating", want: "es is 'deactivating' after systemctl stop"},
		{state: "activating", want: "es is 'activating' after systemctl stop"},
		{state: "inactive"},
		{state: "failed"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			got := esRulesProbe[struct {
				Result string `json:"result"`
				Error  string `json:"error"`
			}](t, `
def fake_run(args, **kwargs):
    if args[1] == "stop":
        if not kwargs.get("check"):
            raise Exception("systemctl stop was not checked")
        return m.Completed(args, 0, "", "")
    return m.Completed(args, 0, sys.argv[2] + "\n", "")

m.run = fake_run
error = ""
try:
    m.stop_service("es")
    result = "accepted"
except m.Refusal as exc:
    error = str(exc)
    result = "refused"
print(json.dumps({"result": result, "error": error}))
`, tc.state)
			if tc.want == "" {
				if got.Result != "accepted" || got.Error != "" {
					t.Fatalf("stop_service %s state %q: %v", got.Result, tc.state, got.Error)
				}
				return
			}
			if got.Result != "refused" {
				t.Fatalf("stop_service accepted state %q", tc.state)
			}
			t.Logf("refusal: %s", got.Error)
			if got.Error != tc.want {
				t.Fatalf("stop_service refusal %q, want %q", got.Error, tc.want)
			}
		})
	}
}

func TestRemoteAlphaUpgradeESRulesBuildAndMigrateDoNotOverwrite(t *testing.T) {
	t.Run("build refuses an existing payload directory", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "payload")
		if err := os.Mkdir(out, 0o755); err != nil {
			t.Fatal(err)
		}
		keep := filepath.Join(out, "keep")
		if err := os.WriteFile(keep, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		fakeGo := filepath.Join(dir, "go")
		if err := os.WriteFile(fakeGo, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runUpgradeESPython(
			t,
			"build",
			"--out", out,
			"--commit", upgradeTestCommit,
			"--go", fakeGo,
		)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "already exists") || mustRead(t, keep) != "keep" {
			t.Fatalf("build exited %d: %s", code, stderr)
		}
	})

	t.Run("migrate-config refuses an existing output file", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "es.json")
		out := filepath.Join(dir, "migrated.json")
		writeJSONFile(t, in, preHTTPSExample(t))
		if err := os.WriteFile(out, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runUpgradeESPython(
			t,
			"migrate-config",
			"--input", in,
			"--output", out,
			"--spki-sha256", upgradeTestPin,
		)
		t.Logf("stderr: %s", strings.TrimSpace(stderr))
		if code != 1 || mustRead(t, out) != "keep\n" {
			t.Fatalf("migrate-config exited %d: %s", code, stderr)
		}
	})

	t.Run("migrate-config names an existing output file and keeps it", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "es.json")
		out := filepath.Join(dir, "migrated.json")
		writeJSONFile(t, in, preHTTPSExample(t))
		if err := os.WriteFile(out, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runUpgradeESPython(
			t,
			"migrate-config",
			"--input", in,
			"--output", out,
			"--spki-sha256", upgradeTestPin,
		)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		want := "remote alpha ES upgrade refused: the output file " + out + " already exists; " +
			"this tool does not replace it\n"
		if code != 1 || stdout != "" || stderr != want || mustRead(t, out) != "keep\n" {
			t.Fatalf("migrate-config exited %d\nstdout %q\nstderr %q\nwant stderr %q", code, stdout, stderr, want)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesProvisionKeyAcceptsValidKeyAndRootParent(t *testing.T) {
	t.Run("root-owned parent", func(t *testing.T) {
		got := esRulesProbe[struct {
			Result string `json:"result"`
			Error  string `json:"error"`
		}](t, esRulesStatPrelude+`
import os

parent = os.path.abspath("retained-result-auth")
os.makedirs(parent, 0o755)
key = os.path.join(parent, "es.key")
owner_uid = os.getuid()
owner_gid = os.getgid()
es_rules_changed_fstat(parent, st_uid=0)
error = ""
try:
    result = m.provision_key(key, owner_uid, owner_gid, dry_run=True)
except m.Refusal as exc:
    result = ""
    error = str(exc)
print(json.dumps({"result": result, "error": error}))
`)
		if got.Error != "" {
			t.Logf("refusal: %s", got.Error)
			t.Fatalf("provision_key refused a root-owned parent: %s", got.Error)
		}
		if got.Result != "would create" {
			t.Fatalf("provision_key with a root-owned parent returned %q", got.Result)
		}
	})

	t.Run("0600 key", func(t *testing.T) {
		got := esRulesProbe[struct {
			Result string `json:"result"`
			Error  string `json:"error"`
		}](t, `
import os

parent = os.path.abspath("retained-result-auth")
os.makedirs(parent, 0o755)
key = os.path.join(parent, "es.key")
with open(key, "wb") as handle:
    handle.write(b"x" * 32)
os.chmod(key, 0o600)
owner_uid = os.getuid()
owner_gid = os.getgid()
error = ""
try:
    result = m.provision_key(key, owner_uid, owner_gid)
except m.Refusal as exc:
    result = ""
    error = str(exc)
print(json.dumps({"result": result, "error": error}))
`)
		if got.Error != "" {
			t.Logf("refusal: %s", got.Error)
			t.Fatalf("provision_key refused a 0600 key: %s", got.Error)
		}
		if got.Result != "exists" {
			t.Fatalf("provision_key with a 0600 key returned %q", got.Result)
		}
	})
}

func TestRemoteAlphaUpgradeESRulesOwnerChecks(t *testing.T) {
	t.Run("retained-result key user", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
		}](t, esRulesStatPrelude+`
import os

key_dir = "retained-result-auth"
os.makedirs(key_dir, 0o755)
key = os.path.abspath(os.path.join(key_dir, "es.key"))
with open(key, "wb") as handle:
    handle.write(b"x" * 32)
os.chmod(key, 0o400)
owner_uid = os.getuid()
owner_gid = os.getgid()
es_rules_changed_stat_name("es.key", st_uid=owner_uid + 4242)
error = ""
try:
    m.provision_key(key, owner_uid, owner_gid)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`)
		if got.Error == "" {
			t.Fatal("provision_key accepted a key owned by another user")
		}
		t.Logf("refusal: %s", got.Error)
		if got.Error != "the key file must be owned by ES's user" {
			t.Fatalf("provision_key refusal %q", got.Error)
		}
	})

	t.Run("backup directory user", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
		}](t, esRulesStatPrelude+`
import os

target = os.path.abspath("target")
with open(target, "w") as handle:
    handle.write("x\n")
os.chmod(target, 0o600)
backup = os.path.abspath("backup")
m.backup_files(backup, [target])
es_rules_changed_lstat(backup, st_uid=os.geteuid() + 4242)
error = ""
try:
    m.load_backup(backup)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`)
		if got.Error == "" {
			t.Fatal("load_backup accepted a backup directory owned by another user")
		}
		t.Logf("refusal: %s", got.Error)
		want := "the backup directory must be a 0700 directory owned by the user running the restore"
		if got.Error != want {
			t.Fatalf("load_backup refusal %q, want %q", got.Error, want)
		}
	})

	t.Run("lock file user", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
			Lock  string `json:"lock"`
		}](t, esRulesStatPrelude+`
import os

root = os.path.abspath("host")
os.makedirs(os.path.join(root, "run"), 0o755)
m.HOST_ROOT = root
lock = m.host(m.USER_IDENTITY_LOCK)
with open(lock, "w"):
    pass
os.chmod(lock, 0o600)
es_rules_changed_fstat(lock, st_uid=os.geteuid() + 4242)
error = ""
try:
    fd = m.take_user_identity_lock()
    os.close(fd)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "lock": m.USER_IDENTITY_LOCK}))
`)
		want := fmt.Sprintf(
			"the lock file %s is not a regular file owned by this user; nothing was changed",
			got.Lock,
		)
		if got.Error == "" {
			t.Fatal("take_user_identity_lock accepted a lock file owned by another user")
		}
		t.Logf("refusal: %s", got.Error)
		if got.Error != want {
			t.Fatalf("lock refusal %q, want %q", got.Error, want)
		}
	})

	t.Run("check token file user", func(t *testing.T) {
		h := esRulesHost(t)
		got := esRulesInspect(t, h, esRulesStatPrelude+`
token = m.host("/etc/execution-substrate/nomad-acl/es-token")
es_rules_changed_lstat(token, st_uid=os.getuid() + 4242)
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`)
		want := fmt.Sprintf(
			"/etc/execution-substrate/nomad-acl/es-token is not a 0400 file of uid %d with one link, "+
				"as provision left it",
			os.Getuid(),
		)
		esRulesOnlyBlocker(t, got["blockers"], "nomad_acl", want)
	})

	t.Run("install ES token user", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
			Calls []any  `json:"calls"`
		}](t, esRulesStatPrelude+`
import os

root = os.path.abspath("host")
token = os.path.join(root, "etc/execution-substrate/nomad-acl/es-token")
os.makedirs(os.path.dirname(token), 0o755)
with open(token, "wb") as handle:
    handle.write(b"token")
os.chmod(token, 0o400)
m.HOST_ROOT = root
es_rules_changed_fstat(token, st_uid=os.getuid() + 4242)
calls = []
m.root_ids = lambda: (0, 0)
m.group_id = lambda name: 4242
m.provision_key = lambda *a, **k: "exists"
m.esconfigcheck = lambda *args, **kwargs: (True, "ok")
m.atomic_replace = lambda path, data, uid, gid, mode: calls.append((path, uid, gid, mode))
error = ""
try:
    m.install_es("/stage", {"a": 1}, lambda msg: None)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "calls": calls}))
`)
		if got.Error == "" {
			t.Fatal("install_es accepted an ES token file owned by another user")
		}
		t.Logf("refusal: %s", got.Error)
		if got.Error != "the ES Nomad token file is not ES's own 0400/0600 file" {
			t.Fatalf("install_es refusal %q", got.Error)
		}
		if len(got.Calls) != 0 {
			t.Fatalf("install_es wrote files after refusing the token: %v", got.Calls)
		}
	})

	t.Run("backup root user", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
			Root  string `json:"root"`
		}](t, esRulesStatPrelude+`
import os

root = os.path.abspath("host")
backup_root = os.path.join(root, "var/backups/execution-substrate-es-upgrade")
os.makedirs(backup_root)
os.chmod(backup_root, 0o700)
m.HOST_ROOT = root
es_rules_changed_lstat(backup_root, st_uid=os.getuid() + 4242)
error = ""
try:
    m.backup_root_ready()
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "root": m.BACKUP_ROOT}))
`)
		want := got.Root + " must be a directory root owns"
		if got.Error == "" {
			t.Fatal("backup_root_ready accepted a backup root owned by another user")
		}
		t.Logf("refusal: %s", got.Error)
		if got.Error != want {
			t.Fatalf("backup_root_ready refusal %q, want %q", got.Error, want)
		}
	})

	for _, tc := range []struct {
		name   string
		change string
		uid    int
		gid    int
	}{
		{name: "TLS folder user", change: "st_uid", uid: os.Getuid() + 4242, gid: os.Getgid()},
		{name: "TLS folder group", change: "st_gid", uid: os.Getuid(), gid: os.Getgid() + 4242},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := tc.uid
			if tc.change == "st_gid" {
				value = tc.gid
			}
			wrapper := fmt.Sprintf(
				"es_rules_changed_lstat(tls, %s=%d)\nuid = %d\ngid = %d\n",
				tc.change,
				value,
				tc.uid,
				tc.gid,
			)
			got := esRulesProbe[struct {
				Shape *string `json:"shape"`
				State string  `json:"state"`
				UID   int     `json:"uid"`
				GID   int     `json:"gid"`
			}](t, esRulesStatPrelude+`
import os

root = os.path.abspath("host")
tls = os.path.join(root, "etc/nomad.d/tls")
os.makedirs(tls)
for name in ("ca.pem", "server-key.pem", "server.pem"):
    with open(os.path.join(tls, name), "w"):
        pass
os.chmod(tls, 0o755)
m.HOST_ROOT = root
m.nomad_tls = lambda fn, *args: m.Completed(["nomad-tls", fn], 0, "", "")
`+wrapper+`
shape, state = m.tls_dir_shape()
print(json.dumps({"shape": shape, "state": state, "uid": uid, "gid": gid}))
`)
			if got.Shape != nil {
				t.Fatalf("tls_dir_shape accepted %s: shape %q", tc.name, *got.Shape)
			}
			want := fmt.Sprintf(
				"present, but not root:root 0755 ({'uid': %d, 'gid': %d, 'mode': '0755'})",
				got.UID,
				got.GID,
			)
			t.Logf("refusal: %s", got.State)
			if got.State != want {
				t.Fatalf("tls_dir_shape state %q, want %q", got.State, want)
			}
		})
	}

	payloadCases := []struct {
		name   string
		change string
		target string
		says   string
	}{
		{
			name:   "payload folder user",
			change: "lstat",
			target: "",
			says:   "the payload directory must be a directory that root owns (root:root) and group and others cannot write",
		},
		{
			name:   "payload folder user, from inside",
			change: "stat",
			target: "",
			says:   "the payload directory must be a directory that root owns (root:root) and group and others cannot write",
		},
		{
			name:   "provenance user",
			change: "fstat",
			target: "provenance.json",
			says:   "provenance.json must be root:root and not writable by group or others",
		},
		{
			name:   "payload file user",
			change: "fstat",
			target: "es-runtime-support",
			says:   "the payload file es-runtime-support must be root:root and not writable by group or others",
		},
	}
	for _, tc := range payloadCases {
		t.Run(tc.name, func(t *testing.T) {
			dir, prov := esRulesPayload(t, upgradeTestCommit)
			if prov["commit"] != upgradeTestCommit {
				t.Fatalf("fixture commit %v", prov["commit"])
			}
			wrapper := `
es_rules_changed_lstat(payload_dir, st_uid=os.getuid() + 4242)
`
			if tc.change == "stat" {
				wrapper = `
es_rules_changed_stat_name(os.path.join(payload_dir, "."), st_uid=os.getuid() + 4242)
`
			}
			if tc.change == "fstat" {
				wrapper = `
es_rules_changed_fstat(os.path.join(payload_dir, "` + tc.target + `"), st_uid=os.getuid() + 4242)
`
			}
			got := esRulesProbe[struct {
				Error string `json:"error"`
			}](t, esRulesStatPrelude+`
import os

m.HOST_ROOT = sys.argv[2]
payload_dir = sys.argv[3]
commit = sys.argv[4]
`+wrapper+`
error = ""
try:
    m.load_payload(payload_dir, commit)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`, filepath.Dir(dir), dir, upgradeTestCommit)
			if got.Error == "" {
				t.Fatalf("load_payload accepted %s", tc.name)
			}
			t.Logf("refusal: %s", got.Error)
			if got.Error != tc.says {
				t.Fatalf("load_payload refusal %q, want %q", got.Error, tc.says)
			}
		})
	}

	hostCases := []struct {
		name  string
		setup func(t *testing.T, h *upgradeHost)
		body  string
		scope string
		says  string
	}{
		{
			name: "es.json user",
			body: esRulesStatPrelude + `
es_rules_changed_fstat(m.host(m.ES_CONFIG), st_uid=os.getuid() + 4242)
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "es_config",
			says:  "es.json is not root:es 0640",
		},
		{
			name: "nomad.hcl user",
			body: esRulesStatPrelude + `
es_rules_changed_fstat(m.host(m.NOMAD_HCL), st_uid=os.getuid() + 4242)
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_hcl",
			says:  "nomad.hcl is not root:root 0640",
		},
		{
			name: "Nomad data directory user",
			body: esRulesStatPrelude + `
es_rules_changed_lstat(m.host("/opt/nomad/data"), st_uid=os.getuid() + 4242)
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_dirs",
			says:  "/opt/nomad/data is not a root:root 0700 directory",
		},
	}
	for _, tc := range hostCases {
		t.Run(tc.name, func(t *testing.T) {
			h := esRulesHost(t)
			if tc.setup != nil {
				tc.setup(t, h)
			}
			got := esRulesInspect(t, h, tc.body)
			esRulesOnlyBlocker(t, got["blockers"], tc.scope, tc.says)
		})
	}
}

func TestRemoteAlphaUpgradeESRulesModeChecks(t *testing.T) {
	t.Run("backup directory mode", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode string
		}{
			{name: "group bits", mode: "740"},
			{name: "other bits", mode: "704"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := esRulesProbe[struct {
					Error string `json:"error"`
				}](t, `
import os

target = os.path.abspath("target")
with open(target, "w") as handle:
    handle.write("x\n")
os.chmod(target, 0o600)
backup = os.path.abspath("backup")
m.backup_files(backup, [target])
os.chmod(backup, int(sys.argv[2], 8))
error = ""
try:
    m.load_backup(backup)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`, tc.mode)
				if got.Error == "" {
					t.Fatalf("load_backup accepted a backup directory of mode 0%s", tc.mode)
				}
				t.Logf("refusal: %s", got.Error)
				want := "the backup directory must be a 0700 directory owned by the user running the restore"
				if got.Error != want {
					t.Fatalf("load_backup refusal %q, want %q", got.Error, want)
				}
			})
		}
	})

	t.Run("lock file mode", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode string
		}{
			{name: "group bits", mode: "0640"},
			{name: "other bits", mode: "0604"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := esRulesProbe[struct {
					Error string `json:"error"`
					Lock  string `json:"lock"`
				}](t, `
import os

root = os.path.abspath("host")
os.makedirs(os.path.join(root, "run"), 0o755)
m.HOST_ROOT = root
lock = m.host(m.USER_IDENTITY_LOCK)
with open(lock, "w"):
    pass
os.chmod(lock, int(sys.argv[2], 8))
error = ""
try:
    fd = m.take_user_identity_lock()
    os.close(fd)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "lock": m.USER_IDENTITY_LOCK}))
`, tc.mode)
				if got.Error == "" {
					t.Fatalf("take_user_identity_lock accepted lock mode %s", tc.mode)
				}
				t.Logf("refusal: %s", got.Error)
				want := fmt.Sprintf(
					"the lock file %[1]s can be opened by other accounts (mode %[2]s), and any of them "+
						"could hold it and keep the ES upgrade, the user identity helper, the signing key rotation, "+
						"the service upgrade, the ES config/TLS preparation, the ARS and EGS hardening and the recovery "+
						"reissue out; nothing was changed. Once none of them runs "+
						"(fuser -v %[1]s lists each process that has it open), remove it and run this again: "+
						"the next run makes it 0600",
					got.Lock,
					tc.mode,
				)
				if got.Error != want {
					t.Fatalf("lock refusal %q, want %q", got.Error, want)
				}
			})
		}
	})

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, h *upgradeHost)
		body  string
		scope string
		says  string
	}{
		{
			name: "es.json group mode bits",
			setup: func(t *testing.T, h *upgradeHost) {
				if err := os.Chmod(h.path("etc/execution-substrate/es.json"), 0o650); err != nil {
					t.Fatal(err)
				}
			},
			body: `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "es_config",
			says:  "es.json is not root:es 0640",
		},
		{
			name: "nomad.hcl group mode bits",
			setup: func(t *testing.T, h *upgradeHost) {
				if err := os.Chmod(h.path("etc/nomad.d/nomad.hcl"), 0o650); err != nil {
					t.Fatal(err)
				}
			},
			body: `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_hcl",
			says:  "nomad.hcl is not root:root 0640",
		},
		{
			name: "Nomad data directory other mode bits",
			setup: func(t *testing.T, h *upgradeHost) {
				if err := os.Chmod(h.path("opt/nomad/data"), 0o704); err != nil {
					t.Fatal(err)
				}
			},
			body: `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_dirs",
			says:  "/opt/nomad/data is not a root:root 0700 directory",
		},
		{
			name: "management token other mode bits",
			setup: func(t *testing.T, h *upgradeHost) {
				path := h.path("etc/execution-substrate/nomad-acl/management-token")
				if err := os.Chmod(path, 0o604); err != nil {
					t.Fatal(err)
				}
			},
			body: `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_acl",
			says: fmt.Sprintf(
				"/etc/execution-substrate/nomad-acl/management-token is not a 0600 file of uid %d with one link, "+
					"as provision left it",
				os.Getuid(),
			),
		},
		{
			name: "ES token group mode bits",
			setup: func(t *testing.T, h *upgradeHost) {
				path := h.path("etc/execution-substrate/nomad-acl/es-token")
				if err := os.Chmod(path, 0o440); err != nil {
					t.Fatal(err)
				}
			},
			body: `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_acl",
			says: fmt.Sprintf(
				"/etc/execution-substrate/nomad-acl/es-token is not a 0400 file of uid %d with one link, "+
					"as provision left it",
				os.Getuid(),
			),
		},
		{
			name: "ES token other mode bits",
			setup: func(t *testing.T, h *upgradeHost) {
				path := h.path("etc/execution-substrate/nomad-acl/es-token")
				if err := os.Chmod(path, 0o404); err != nil {
					t.Fatal(err)
				}
			},
			body: `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`,
			scope: "nomad_acl",
			says: fmt.Sprintf(
				"/etc/execution-substrate/nomad-acl/es-token is not a 0400 file of uid %d with one link, "+
					"as provision left it",
				os.Getuid(),
			),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := esRulesHost(t)
			tc.setup(t, h)
			got := esRulesInspect(t, h, tc.body)
			esRulesOnlyBlocker(t, got["blockers"], tc.scope, tc.says)
		})
	}

	t.Run("TLS directory mode", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode string
		}{
			{name: "group bits", mode: "0775"},
			{name: "other bits", mode: "0757"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := esRulesProbe[struct {
					Shape *string `json:"shape"`
					State string  `json:"state"`
				}](t, `
import os

root = os.path.abspath("host")
tls = os.path.join(root, "etc/nomad.d/tls")
os.makedirs(tls)
for name in ("ca.pem", "server-key.pem", "server.pem"):
    with open(os.path.join(tls, name), "w"):
        pass
os.chmod(tls, int(sys.argv[2], 8))
m.HOST_ROOT = root
m.nomad_tls = lambda fn, *args: m.Completed(["nomad-tls", fn], 0, "", "")
shape, state = m.tls_dir_shape()
print(json.dumps({"shape": shape, "state": state}))
`, tc.mode)
				if got.Shape != nil {
					t.Fatalf("tls_dir_shape accepted mode %s: shape %q", tc.mode, *got.Shape)
				}
				want := fmt.Sprintf(
					"present, but not root:root 0755 ({'uid': %d, 'gid': %d, 'mode': '%s'})",
					os.Getuid(),
					os.Getgid(),
					tc.mode,
				)
				t.Logf("refusal: %s", got.State)
				if got.State != want {
					t.Fatalf("tls_dir_shape state %q, want %q", got.State, want)
				}
			})
		}
	})
}

func TestRemoteAlphaUpgradeESRulesTypeChecks(t *testing.T) {
	t.Run("key parent is not a directory", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
		}](t, `
import os

with open("parent", "w") as handle:
    handle.write("x")
fd = os.open("parent", os.O_RDONLY)
error = ""
try:
    m.check_key_parent(fd, os.getuid())
except m.Refusal as exc:
    error = str(exc)
finally:
    os.close(fd)
print(json.dumps({"error": error}))
`)
		if got.Error == "" {
			t.Fatal("check_key_parent accepted a regular file as the key parent")
		}
		t.Logf("refusal: %s", got.Error)
		if got.Error != "the key's parent is not a directory" {
			t.Fatalf("check_key_parent refusal %q", got.Error)
		}
	})

	t.Run("payload path is not a directory", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
		}](t, `
import os

m.HOST_ROOT = os.path.abspath(".")
with open("payload", "w") as handle:
    handle.write("x")
os.chmod("payload", 0o755)
error = ""
try:
    m.load_payload(os.path.abspath("payload"), "0" * 40)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`)
		if got.Error == "" {
			t.Fatal("load_payload accepted a regular file as the payload directory")
		}
		t.Logf("refusal: %s", got.Error)
		want := "the payload directory must be a directory that root owns (root:root) and group and others cannot write"
		if got.Error != want {
			t.Fatalf("load_payload refusal %q, want %q", got.Error, want)
		}
	})

	t.Run("backup path is not a directory", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
		}](t, `
import os

backup = os.path.abspath("backup")
with open(backup, "w") as handle:
    handle.write("x")
os.chmod(backup, 0o700)
error = ""
try:
    m.load_backup(backup)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`)
		if got.Error == "" {
			t.Fatal("load_backup accepted a regular file as the backup directory")
		}
		t.Logf("refusal: %s", got.Error)
		want := "the backup directory must be a 0700 directory owned by the user running the restore"
		if got.Error != want {
			t.Fatalf("load_backup refusal %q, want %q", got.Error, want)
		}
	})

	t.Run("TLS path is not a directory", func(t *testing.T) {
		got := esRulesProbe[struct {
			Shape *string `json:"shape"`
			State string  `json:"state"`
		}](t, `
import os

root = os.path.abspath("host")
tls = os.path.join(root, "etc/nomad.d/tls")
os.makedirs(os.path.dirname(tls))
with open(tls, "w") as handle:
    handle.write("x")
os.chmod(tls, 0o755)
m.HOST_ROOT = root
shape, state = m.tls_dir_shape()
print(json.dumps({"shape": shape, "state": state}))
`)
		if got.Shape != nil {
			t.Fatalf("tls_dir_shape accepted a regular file: shape %q", *got.Shape)
		}
		t.Logf("refusal: %s", got.State)
		if got.State != "present, but not a directory" {
			t.Fatalf("tls_dir_shape state %q, want %q", got.State, "present, but not a directory")
		}
	})

	t.Run("token file is not a regular file", func(t *testing.T) {
		h := esRulesHost(t)
		token := h.path("etc/execution-substrate/nomad-acl/es-token")
		if err := os.Remove(token); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(token, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(token, 0o400); err != nil {
			t.Fatal(err)
		}
		got := esRulesInspect(t, h, `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`)
		want := fmt.Sprintf(
			"/etc/execution-substrate/nomad-acl/es-token is not a 0400 file of uid %d with one link, "+
				"as provision left it",
			os.Getuid(),
		)
		esRulesOnlyBlocker(t, got["blockers"], "nomad_acl", want)
	})

	t.Run("Nomad data path is not a directory", func(t *testing.T) {
		h := esRulesHost(t)
		path := h.path("opt/nomad/data")
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
		got := esRulesInspect(t, h, `
report, blockers = inspect()
print(json.dumps({"blockers": blockers}))
`)
		esRulesOnlyBlocker(
			t,
			got["blockers"],
			"nomad_dirs",
			"/opt/nomad/data is not a root:root 0700 directory",
		)
	})

	t.Run("lock file is not a regular file", func(t *testing.T) {
		got := esRulesProbe[struct {
			Error string `json:"error"`
			Lock  string `json:"lock"`
		}](t, `
import os

root = os.path.abspath("host")
os.makedirs(os.path.join(root, "run"), 0o755)
m.HOST_ROOT = root
lock = m.host(m.USER_IDENTITY_LOCK)
os.mkfifo(lock, 0o600)
error = ""
try:
    fd = m.take_user_identity_lock()
    os.close(fd)
except m.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error, "lock": m.USER_IDENTITY_LOCK}))
`)
		want := fmt.Sprintf(
			"the lock file %s is not a regular file owned by this user; nothing was changed",
			got.Lock,
		)
		if got.Error == "" {
			t.Fatal("take_user_identity_lock accepted a FIFO lock file")
		}
		t.Logf("refusal: %s", got.Error)
		if got.Error != want {
			t.Fatalf("lock refusal %q, want %q", got.Error, want)
		}
	})

	t.Run("remove_created removes a regular file", func(t *testing.T) {
		got := esRulesProbe[map[string]any](t, `
import os

root = os.path.abspath("host")
path = os.path.join(root, "etc/nomad.d/tls")
os.makedirs(os.path.dirname(path))
with open(path, "w") as handle:
    handle.write("x")
open(os.path.join(root, "etc/nomad.d/nomad.hcl"), "w").close()
m.HOST_ROOT = root
answer = m.remove_created([m.NOMAD_TLS_DIR])
print(json.dumps({"removed": answer["removed"], "failed": answer["failed"], "exists": os.path.exists(path)}))
`)
		if fmt.Sprint(got["removed"]) != "[/etc/nomad.d/tls]" {
			t.Fatalf("remove_created returned %v", got["removed"])
		}
		if fmt.Sprint(got["failed"]) != "[]" {
			t.Fatalf("remove_created failed %v", got["failed"])
		}
		if exists, ok := got["exists"].(bool); !ok || exists {
			t.Fatalf("remove_created left the file: %v", got["exists"])
		}
	})
}

func TestRemoteAlphaUpgradeESRulesApplyIgnoresSignalsDuringRollback(t *testing.T) {
	h := esRulesHost(t)
	h.mark("nomad-invalid", "")
	script := `#!/usr/bin/env bash
set -u
s="$FAKE_STATE"
echo "systemctl $*" >> "$s/calls.log"
if [[ "$1" == "is-active" ]]
then
    shift
    for u in "$@"
    do
        if [[ -e "$s/inactive-$u" ]]
        then
            echo inactive
        else
            echo active
        fi
    done
elif [[ "$1" == "show" ]]
then
    printf 'User=es\n'
    printf 'Group=es\n'
    printf 'UMask=0027\n'
    printf 'ExecStart=argv[]=/usr/local/lib/execution-substrate/bin/es -config /etc/execution-substrate/es.json ;\n'
elif [[ "$1" == "stop" ]]
then
    unit="$2"
    if [[ "$unit" == "es" ]]
    then
        if [[ -e "$s/stopped-es-once" ]]
        then
            touch "$s/rollback-stop-es"
            while [[ ! -e "$s/release-rollback" ]]
            do
                sleep 0.01
            done
        else
            touch "$s/stopped-es-once"
        fi
    fi
    touch "$s/inactive-$unit"
elif [[ "$1" == "start" ]]
then
    rm -f "$s/inactive-$2"
    if [[ "$2" == "nomad" ]]
    then
        hcl="$FAKE_HOST_ROOT/etc/nomad.d/nomad.hcl"
        if grep -q '^acl {' "$hcl"
        then
            touch "$s/locked"
        else
            rm -f "$s/locked"
        fi
        if grep -q '^tls {' "$hcl"
        then
            touch "$s/tls"
        else
            rm -f "$s/tls"
        fi
    fi
else
    exit 2
fi
`
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	cmd := h.command("apply", "--payload", h.payload, "--commit", h.commit)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(h.state, "rollback-stop-es")
	esRulesWaitForFile(t, cmd, marker, &stdout, &stderr)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(h.state, "release-rollback")
	if err := os.WriteFile(release, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	if text := strings.TrimSpace(stderr.String()); text != "" {
		t.Logf("refusal: %s", text)
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 || !strings.Contains(stderr.String(), "result rolled_back") {
		t.Fatalf("apply after SIGTERM during rollback: err %v\nstdout %s\nstderr %s",
			err, stdout.String(), stderr.String())
	}
	assertRestored(t, before, h.snapshot())
	_, summary := readSummary(t, h)
	if summary["result"] != "rolled_back" {
		t.Fatalf("rollback result %v, want rolled_back", summary["result"])
	}
}

func TestRemoteAlphaUpgradeESRulesRaiseInterruptedIgnoresSecondSignal(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "child.sh")
	childScript := `#!/bin/bash
marker="$1"
pidfile="$2"
handler() {
    touch "$marker"
    trap '' TERM
}
trap 'handler' TERM
echo $$ > "$pidfile"
while true
do
    sleep 0.1
done
`
	if err := os.WriteFile(child, []byte(childScript), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "term-seen")
	pidFile := filepath.Join(dir, "child.pid")
	resultFile := filepath.Join(dir, "result.json")
	driver := `
import signal

for signum in m.INTERRUPT_SIGNALS:
    signal.signal(signum, m.raise_interrupted)
result = {}
try:
    m.run(["bash", sys.argv[2], sys.argv[3], sys.argv[4]], timeout=60)
    result["outcome"] = "returned"
    result["message"] = ""
except m.Interrupted as exc:
    result["outcome"] = "interrupted"
    result["message"] = str(exc)
with open(sys.argv[5], "w") as handle:
    json.dump(result, handle)
`
	cmd := exec.Command(
		"python3",
		"-I", "-B",
		"-c", upgradeProbePrelude+driver,
		repoPath(upgradeESPython),
		child,
		marker,
		pidFile,
		resultFile,
	)
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	esRulesWaitForFile(t, cmd, pidFile, &stdout, &stderr)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	esRulesWaitForFile(t, cmd, marker, &stdout, &stderr)
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("signal driver exited %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	}
	var result struct {
		Outcome string `json:"outcome"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(mustRead(t, resultFile)), &result); err != nil {
		t.Fatal(err)
	}
	wantMessage := fmt.Sprintf("signal %d", int(syscall.SIGTERM))
	if result.Outcome != "interrupted" || result.Message != wantMessage {
		t.Fatalf("signal result %+v, want interrupted with %q", result, wantMessage)
	}
	t.Logf("result: %s", result.Message)
	pid, err := strconv.Atoi(strings.TrimSpace(mustRead(t, pidFile)))
	if err != nil {
		t.Fatal(err)
	}
	esRulesWaitForProcessGone(t, pid)
}

const esConfigCheckAccountScript = `
import json, os, subprocess, sys, types
root = sys.argv[2]
m.HOST_ROOT = root
starts = []

class FakeProc:
    pid = 424242
    returncode = 0

    def __init__(self, args, **kwargs):
        self.args = args
        starts.append({
            "args": [str(a) for a in args],
            "user": kwargs.get("user"),
            "group": kwargs.get("group"),
            "extra_groups": kwargs.get("extra_groups"),
            "has_extra_groups": "extra_groups" in kwargs,
        })

    def communicate(self, timeout=None):
        return ("es config accepted\n", "")

    def poll(self):
        return 0

m.subprocess = types.SimpleNamespace(Popen=FakeProc, DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE,
                                     TimeoutExpired=subprocess.TimeoutExpired)
m.group_alive = lambda pid: False
helper = os.path.join(root, "esconfigcheck")
results = {}

def run_case(name, uid):
    if uid is None:
        os.environ.pop("ES_UPGRADE_TEST_UID_ES", None)
    else:
        os.environ["ES_UPGRADE_TEST_UID_ES"] = uid
    starts.clear()
    entry = {"ok": False, "text": "", "error": "", "error_type": ""}
    try:
        ok, text = m.esconfigcheck(helper, {})
        entry["ok"] = ok
        entry["text"] = text
    except Exception as exc:
        entry["error"] = str(exc)
        entry["error_type"] = type(exc).__name__
    entry["starts"] = list(starts)
    results[name] = entry

run_case("ok", os.environ.get("ES_UPGRADE_TEST_UID_ES"))
run_case("missing_account", "missing")
run_case("root_account", "0")
print(json.dumps(results, sort_keys=True))
`

func TestRemoteAlphaUpgradeESConfigCheckRunsAsTheESAccount(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, dir := range []string{"run", "usr/local/lib/execution-substrate"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join(root, "esconfigcheck")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid() + 1111
	gid := os.Getgid() + 2222
	type checkStart struct {
		Args           []string `json:"args"`
		User           *int     `json:"user"`
		Group          *int     `json:"group"`
		ExtraGroups    []any    `json:"extra_groups"`
		HasExtraGroups bool     `json:"has_extra_groups"`
	}
	type checkCase struct {
		OK        bool         `json:"ok"`
		Text      string       `json:"text"`
		Error     string       `json:"error"`
		ErrorType string       `json:"error_type"`
		Starts    []checkStart `json:"starts"`
	}
	var got map[string]checkCase
	env := []string{
		"ES_UPGRADE_TEST_UID_ES=" + fmt.Sprint(uid),
		"ES_UPGRADE_TEST_GID_ES=" + fmt.Sprint(gid),
	}
	upgradeProbe(t, upgradeESPython, esConfigCheckAccountScript, &got, env, root)
	ok := got["ok"]
	if !ok.OK || ok.Text != "es config accepted" || ok.Error != "" || len(ok.Starts) != 1 {
		t.Fatalf("the ES config check with ES's account: %+v", ok)
	}
	first := ok.Starts[0]
	if first.User == nil || *first.User != uid {
		t.Fatalf("the ES config check started as user %v, want %d", first.User, uid)
	}
	if first.Group == nil || *first.Group != gid {
		t.Fatalf("the ES config check started in group %v, want %d", first.Group, gid)
	}
	if !first.HasExtraGroups || first.ExtraGroups == nil || len(first.ExtraGroups) != 0 {
		t.Fatalf("the ES config check started with extra_groups %v (present %v), want []",
			first.ExtraGroups, first.HasExtraGroups)
	}
	if filepath.Base(first.Args[0]) != "esconfigcheck" ||
		!strings.Contains(first.Args[0], "execution-substrate-es-upgrade-check.") ||
		filepath.Base(first.Args[1]) != "es.json" {
		t.Fatalf("the ES config check arguments: %v", first.Args)
	}
	for _, tc := range []struct {
		name string
		want string
	}{
		{"missing_account", "the account es does not exist"},
		{"root_account", "the account es is root"},
	} {
		entry := got[tc.name]
		if entry.Error != tc.want || entry.ErrorType != "Refusal" || len(entry.Starts) != 0 {
			t.Fatalf("%s: %+v, want refusal %q and no start", tc.name, entry, tc.want)
		}
		t.Logf("%s refusal: %s", tc.name, entry.Error)
	}
}
