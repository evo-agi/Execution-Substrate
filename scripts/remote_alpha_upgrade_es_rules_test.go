package scripts_test

import (
	"bytes"
	"encoding/json"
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
		if b["scope"] == scope && strings.Contains(fmt.Sprint(b["summary"]), says) {
			return
		}
	}
	t.Fatalf("no %s blocker saying %q in %v", scope, says, blockers)
}

const esRulesInspectPrelude = `
m.HOST_ROOT = sys.argv[2]
payload, commit = sys.argv[3], sys.argv[4]
m.services_active = lambda: {name: "active" for name in m.SERVICES}
m.es_unit_problems = lambda: []
m.service_health = lambda: {u: ("ready" if u.endswith("/health") else "200") for u in m.health_urls()}
m.nomad_leader_named = lambda addr: True
m.run = lambda args, **kw: m.Completed(args, 0, "", "")
m.esconfigcheck = lambda helper, doc: (True, "ok")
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
paths = ["/tmp/key", "/tmp/a/b", "//tmp/key", "/key", "/tmp/a/../b", " /tmp/key", "/tmp/key ", "tmp/key", "/tmp/a\u0000b"]
print(json.dumps({p: m.clean_absolute(p) for p in paths}))
`)
	for _, want := range []string{"/tmp/key", "/tmp/a/b"} {
		if !got[want] {
			t.Errorf("clean_absolute(%q) = false, want true", want)
		}
	}
	for _, path := range []string{"//tmp/key", "/key", "/tmp/a/../b", " /tmp/key", "/tmp/key ", "tmp/key", "/tmp/a\x00b"} {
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
			{"long pin", nil, nil, strings.Repeat("a", 65), "lowercase hex SHA-256"},
			{"not an object", nil, []any{}, upgradeTestPin, "es.json is not a JSON object"},
			{"empty allowlist", func(d map[string]any) { d["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = []any{} }, nil, upgradeTestPin, "is not a list of caller paths"},
			{"empty allowlist entry", func(d map[string]any) {
				d["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"] = []any{""}
			}, nil, upgradeTestPin, "is not a list of caller paths"},
			{"empty provenance key id", func(d map[string]any) {
				d["verification"].(map[string]any)["provenance"].(map[string]any)["key_id"] = ""
			}, nil, upgradeTestPin, "es.json has no verification.provenance.key_id"},
			{"missing workload_vault_auth anchor", func(d map[string]any) { delete(d, "workload_vault_auth") }, nil, upgradeTestPin, "expected key 'workload_vault_auth' is missing"},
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
				in, out := filepath.Join(dir, "es.json"), filepath.Join(dir, "migrated.json")
				writeJSONFile(t, in, doc)
				_, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--output", out, "--spki-sha256", tc.pin)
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
		nomad["base_url"], nomad["server_name"] = "https://127.0.0.1:4646", "server.global.nomad"
		nomad["root_ca_file"], nomad["server_spki_sha256"] = "/etc/nomad.d/tls/ca.pem", upgradeTestPin
		dir := t.TempDir()
		in, out := filepath.Join(dir, "es.json"), filepath.Join(dir, "migrated.json")
		writeJSONFile(t, in, doc)
		stdout, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--output", out, "--spki-sha256", upgradeTestPin)
		if code != 0 || !strings.Contains(stdout, "admission_policy.workload_grants") {
			t.Fatalf("exit %d, stdout %s, stderr %s", code, stdout, stderr)
		}
		var migrated map[string]any
		if err := json.Unmarshal([]byte(mustRead(t, out)), &migrated); err != nil {
			t.Fatal(err)
		}
		keyID := doc["verification"].(map[string]any)["provenance"].(map[string]any)["key_id"]
		rules, _ := migrated["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)["rules"].([]any)
		if len(rules) != 2 {
			t.Fatalf("workload grants rules %v, want two profiles", rules)
		}
		for _, rule := range rules {
			if rule.(map[string]any)["signer_key_id"] != keyID {
				t.Fatalf("grant %v is not sealed with the provenance key %v", rule, keyID)
			}
		}
	})
}

func TestRemoteAlphaUpgradeESRulesProvisionKeyRefusesUnsafeInputs(t *testing.T) {
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	provision := func(key string) (string, string, int) {
		return runUpgradeESPython(t, "provision-key", "--key-file", key, "--owner-uid", uid, "--owner-gid", gid)
	}
	create := func(t *testing.T) (string, []byte) {
		t.Helper()
		base := t.TempDir()
		if err := os.Chmod(base, 0o755); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(base, "retained-result-auth", "es.key")
		if _, stderr, code := provision(key); code != 0 {
			t.Fatalf("create key exited %d: %s", code, stderr)
		}
		data, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		return key, data
	}
	for name, tc := range map[string]struct {
		break_ func(t *testing.T, key string, data []byte)
		says   string
	}{
		"world-writable parent": {
			func(t *testing.T, key string, _ []byte) {
				_ = os.Chmod(filepath.Dir(key), 0o707)
				t.Cleanup(func() { _ = os.Chmod(filepath.Dir(key), 0o755) })
			},
			"must not be group- or world-writable",
		},
		"oversized key": {
			func(t *testing.T, key string, _ []byte) {
				_ = os.Chmod(key, 0o600)
				_ = os.WriteFile(key, bytes.Repeat([]byte("x"), 33), 0o600)
				_ = os.Chmod(key, 0o400)
			},
			"exactly 32 bytes",
		},
		"group-readable key": {func(t *testing.T, key string, _ []byte) { _ = os.Chmod(key, 0o640) }, "mode must be 0400 or 0600"},
	} {
		t.Run(name, func(t *testing.T) {
			key, before := create(t)
			tc.break_(t, key, before)
			afterBefore, _ := os.ReadFile(key)
			_, stderr, code := provision(key)
			t.Logf("refusal: %s", strings.TrimSpace(stderr))
			if code != 1 || !strings.Contains(stderr, tc.says) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.says)
			}
			if after, _ := os.ReadFile(key); !bytes.Equal(after, afterBefore) {
				t.Fatal("a refused run changed the key")
			}
		})
	}
	t.Run("symlinked grandparent", func(t *testing.T) {
		base := t.TempDir()
		_ = os.Chmod(base, 0o755)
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
		if _, stderr, code := runUpgradeESPython(t, "backup", "--backup-dir", backupDir, "--path", target); code != 0 {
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
		data, _ := json.Marshal(manifest)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name   string
		break_ func(t *testing.T, dir, target, backupDir string)
		says   string
	}{
		{"v1 backup schema", func(t *testing.T, _, target, backupDir string) {
			path, manifest := manifestOf(t, backupDir)
			manifest["schema"] = "execution-substrate.remote-alpha.es-upgrade-backup.v1"
			writeManifest(t, path, manifest)
			write(t, target, "new\n", 0o600)
		}, "unknown schema"},
		{"same-length tampered copy", func(t *testing.T, _, target, backupDir string) {
			copies, _ := filepath.Glob(filepath.Join(backupDir, "files", "*-es.json"))
			if len(copies) != 1 {
				t.Fatalf("backup copies: %v", copies)
			}
			write(t, copies[0], "HELLO WORLD\n", 0o600)
			write(t, target, "current\n", 0o600)
		}, "does not match its manifest"},
		{"mode-only restore", func(t *testing.T, _, target string, backupDir string) {
			if err := os.Chmod(target, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir); code != 0 {
				t.Fatalf("restore exited %d: %s", code, stderr)
			}
			if got := modeOf(t, target); got != 0o640 {
				t.Fatalf("restore left mode %04o, want 0640", got)
			}
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "es.json")
			write(t, target, "hello world\n", 0o640)
			backupDir := backup(t, target)
			tc.break_(t, dir, target, backupDir)
			if tc.says == "" {
				return
			}
			before := mustRead(t, target)
			_, stderr, code := runUpgradeESPython(t, "restore", "--backup-dir", backupDir)
			t.Logf("refusal: %s", strings.TrimSpace(stderr))
			if code != 1 || !strings.Contains(stderr, tc.says) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.says)
			}
			if got := mustRead(t, target); got != before {
				t.Fatalf("a refused restore wrote %q", got)
			}
		})
	}
	t.Run("repeated and unclean backup paths", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "file")
		write(t, target, "x\n", 0o600)
		for name, paths := range map[string][]string{"duplicate": {target, target}, "relative": {"relative-file"}} {
			t.Run(name, func(t *testing.T) {
				backupDir := filepath.Join(t.TempDir(), "backup")
				args := []string{"backup", "--backup-dir", backupDir}
				for _, path := range paths {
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
		_, stderr, code := runUpgradeESPython(t, "backup", "--backup-dir", backupDir, "--path", link)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "is a symbolic link") {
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
		doc["security"].(map[string]any)["namespace_issuers"] = []any{map[string]any{"path_prefix": "user", "issuer_certificate_sha256": userSHA}}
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
			t.Fatalf("restore did not put the look-alike prefix back")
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
	for _, name := range []string{"healthy ready false", "unhealthy ready true", "ready one", "list"} {
		if got[name] == "ready" || strings.HasPrefix(fmt.Sprint(got[name]), "raised:") {
			t.Errorf("ready_answer for %s answered %v, want a non-ready answer", name, got[name])
		}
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

func TestRemoteAlphaUpgradeESRulesPayloadMustBeRootsAndUntampered(t *testing.T) {
	makePayload := func(t *testing.T) (string, map[string]any) {
		t.Helper()
		dir := t.TempDir()
		check := []byte(esRulesShellConfigCheck)
		files := map[string][]byte{"es": newESBuild, "es-runtime-support": newRuntimeSupportBuild, "esconfigcheck": check}
		sums := map[string]any{}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
				t.Fatal(err)
			}
			sums[name] = sha256Hex(data)
		}
		prov := map[string]any{"commit": upgradeTestCommit, "go_version": "go1.26.12", "vcs_modified": false, "sha256": sums}
		writeJSONFile(t, filepath.Join(dir, "provenance.json"), prov)
		return dir, prov
	}
	for name, edit := range map[string]func(t *testing.T, dir string, prov map[string]any){
		"provenance names another Go": func(t *testing.T, dir string, prov map[string]any) {
			prov["go_version"] = "go1.26.5"
			writeJSONFile(t, filepath.Join(dir, "provenance.json"), prov)
		},
		"provenance is world-writable": func(t *testing.T, dir string, _ map[string]any) {
			_ = os.Chmod(filepath.Join(dir, "provenance.json"), 0o606)
		},
		"payload file is world-writable": func(t *testing.T, dir string, _ map[string]any) {
			_ = os.Chmod(filepath.Join(dir, "es-runtime-support"), 0o757)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, prov := makePayload(t)
			edit(t, dir, prov)
			got := esRulesProbe[map[string]any](t, `
try:
    m.HOST_ROOT = sys.argv[2]; m.load_payload(sys.argv[3], sys.argv[4])
    print(json.dumps({"accepted": True}))
except m.Refusal as exc:
    print(json.dumps({"accepted": False, "error": str(exc)}))
`, filepath.Dir(dir), dir, upgradeTestCommit)
			t.Logf("refusal: %v", got["error"])
			if got["accepted"] != false {
				t.Fatalf("load_payload accepted %s", name)
			}
		})
	}
}

func TestRemoteAlphaUpgradeESRulesMixedPayloadAndOtherBinaries(t *testing.T) {
	root := t.TempDir()
	for rel, data := range map[string][]byte{
		"usr/local/lib/execution-substrate/bin/es": boxESBuild,
		"usr/local/bin/es-runtime-support":         newRuntimeSupportBuild,
	} {
		path := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(map[string]any{"sha256": map[string]any{
		"es": sha256Hex(newESBuild), "es-runtime-support": sha256Hex(newRuntimeSupportBuild),
	}})
	got := esRulesProbe[struct {
		Shape *string `json:"shape"`
		State string  `json:"state"`
	}](t, `
m.HOST_ROOT = sys.argv[2]
shape, state = m.binaries_shape(sys.argv[4], json.loads(sys.argv[3])); print(json.dumps({"shape": shape, "state": state}))
`, root, string(raw), upgradeTestCommit)
	if got.Shape != nil || !strings.Contains(got.State, "es built from "+boxESCommit) {
		t.Fatalf("mixed box and new binaries: shape %v, state %q", got.Shape, got.State)
	}
}

func TestRemoteAlphaUpgradeESRulesInspectMigratedBlocksBadTLSIdentity(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
report, blockers = {}, []
m.nomad_leader_named = lambda addr: True; m.tls_identity_check = lambda: (False, "no tls"); m.anonymous_nomad_problems = lambda: []
m.inspect_migrated(report, lambda scope, message: blockers.append([scope, message]))
print(json.dumps({"blockers": blockers}))
`)
	if fmt.Sprint(got["blockers"]) != "[[nomad ES's Nomad TLS settings do not hold against the running Nomad: no tls]]" {
		t.Fatalf("inspect_migrated blockers %v", got["blockers"])
	}
}

func TestRemoteAlphaUpgradeESRulesWaitLimitsAndTimeouts(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
import time
os.environ["ES_UPGRADE_TEST_WAIT_SECONDS"] = "1"; m.HOST_ROOT = "/"
started = time.monotonic()
try:
    m.run([sys.executable, "-I", "-c", "import time; time.sleep(10)"], timeout=0.5); timeout_result = "returned"
except m.Refusal:
    timeout_result = "refused"
print(json.dumps({
    "wait": m.wait_seconds(60), "port": m.nomad_port(), "leader": m.LEADER_WAIT_SECONDS,
    "placement": m.PLACEMENT_WAIT_SECONDS, "es": m.ES_WAIT_SECONDS,
    "timeout": timeout_result, "elapsed": time.monotonic() - started,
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
	if elapsed, _ := got["elapsed"].(float64); elapsed > 5 {
		t.Fatalf("the 0.5 s timeout took %.1f s", elapsed)
	}
}

func TestRemoteAlphaUpgradeESRulesRunEndsDescendantsAfterANormalExit(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "descendant-wrote")
	got := esRulesProbe[bool](t, `
import time
m.run(["bash", "-c", '(sleep 0.5; touch "$1") >/dev/null 2>&1 & exit 0', "sh", sys.argv[2]], timeout=5)
time.sleep(1.0); print(json.dumps(os.path.exists(sys.argv[2])))
`, marker)
	if got {
		t.Fatal("a descendant of a command that exited normally kept running")
	}
}

func TestRemoteAlphaUpgradeESRulesBackupRootPrivateAndNotALink(t *testing.T) {
	got := esRulesProbe[map[string]string](t, `
os.makedirs("host/var/backups/execution-substrate-es-upgrade"); os.chmod("host/var/backups/execution-substrate-es-upgrade", 0o755)
m.HOST_ROOT = os.path.abspath("host"); m.backup_root_ready()
mode = format(os.stat("host/var/backups/execution-substrate-es-upgrade").st_mode & 0o777, "04o")
os.makedirs("host2/target"); os.makedirs("host2/var/backups", exist_ok=True)
os.symlink("target", "host2/var/backups/execution-substrate-es-upgrade"); m.HOST_ROOT = os.path.abspath("host2")
try:
    m.backup_root_ready(); link = "accepted"
except m.Refusal:
    link = "refused"
print(json.dumps({"mode": mode, "link": link}))
`)
	if got["mode"] != "0700" || got["link"] != "refused" {
		t.Fatalf("backup_root_ready: mode %s, symlink %s", got["mode"], got["link"])
	}
}

func TestRemoteAlphaUpgradeESRulesCreatedManifestAndCleanup(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
os.mkdir("backup")
open("backup/created.json", "w").write("{}")
try:
    m.load_created("backup"); manifest = "accepted"
except m.Refusal:
    manifest = "refused"
os.mkdir("host"); m.HOST_ROOT = os.path.abspath("host")
try:
    removed = m.remove_created([m.NOMAD_TLS_DIR]); absent = "returned"
except Exception as exc:
    removed, absent = None, "raised:" + type(exc).__name__
print(json.dumps({"manifest": manifest, "removed": removed, "absent": absent}))
`)
	if got["manifest"] != "refused" || got["absent"] != "returned" || fmt.Sprint(got["removed"]) != "[]" {
		t.Fatalf("created manifest and cleanup: %v", got)
	}
}

func TestRemoteAlphaUpgradeESRulesMalformedESConfigIsABlockerNotACrash(t *testing.T) {
	got := esRulesProbe[struct {
		Shape *string `json:"shape"`
		State string  `json:"state"`
	}](t, `
os.makedirs("host/etc/execution-substrate"); open("host/etc/execution-substrate/es.json", "w").write("{ not json")
m.HOST_ROOT = os.path.abspath("host")
shape, parts, pin = m.host_shape(sys.argv[2], None)
print(json.dumps({"shape": shape, "state": parts.get("es.json", ""), "pin": pin}))
`, upgradeTestCommit)
	if got.Shape != nil || !strings.HasPrefix(got.State, "unreadable") {
		t.Fatalf("host_shape of malformed es.json: shape %v, state %q", got.Shape, got.State)
	}
}
func TestRemoteAlphaUpgradeESRulesCheckRefusesUnsafeHostStates(t *testing.T) {
	esJSON := "etc/execution-substrate/es.json"
	host := func(t *testing.T) *upgradeHost { return esRulesHost(t) }
	statPrelude := `
real_read = m.read_regular_file
class Stat:
    def __init__(self, real, **changes):
        [setattr(self, n, getattr(real, n)) for n in dir(real) if n.startswith("st_")]
        [setattr(self, n, v) for n, v in changes.items()]
`
	printBlockers := `
report, blockers = inspect(); print(json.dumps({"blockers": blockers}))
`
	for name, tc := range map[string]struct {
		setup func(t *testing.T, h *upgradeHost)
		body  string
		scope string
		says  string
	}{
		"es.json belongs to another group": {
			nil,
			statPrelude + `
def wrapped(path):
    data, st = real_read(path)
    if path == m.host(m.ES_CONFIG): st = Stat(st, st_gid=os.getgid() + 4242)
    return data, st
m.read_regular_file = wrapped` + printBlockers,
			"es_config", "not root:es 0640",
		},
		"nomad.hcl belongs to another group": {
			nil,
			statPrelude + `
def wrapped(path):
    data, st = real_read(path)
    if path == m.host(m.NOMAD_HCL): st = Stat(st, st_gid=os.getgid() + 4242)
    return data, st
m.read_regular_file = wrapped` + printBlockers,
			"nomad_hcl", "not root:root 0640",
		},
		"Nomad data directory belongs to another group": {
			nil,
			statPrelude + `
real_lstat = os.lstat
def wrapped(path, *args, **kwargs):
    st = real_lstat(path, *args, **kwargs)
    if os.fsdecode(path) == m.host("/opt/nomad/data"): st = Stat(st, st_gid=os.getgid() + 4242)
    return st
os.lstat = wrapped` + printBlockers,
			"nomad_dirs", "/opt/nomad/data is not a root:root 0700 directory",
		},
		"Nomad would load another JSON config": {
			func(t *testing.T, h *upgradeHost) { h.write("etc/nomad.d/extra.json", "{}\n", 0o644) },
			printBlockers, "nomad_hcl", "would also load ['extra.json']",
		},
		"ES token file has a second link": {
			func(t *testing.T, h *upgradeHost) {
				if err := os.Link(h.path("etc/execution-substrate/nomad-acl/es-token"), h.path("etc/execution-substrate/nomad-acl/es-token.link")); err != nil {
					t.Fatal(err)
				}
			},
			printBlockers, "nomad_acl", "one link",
		},
		"retained result auth is not the box's": {
			func(t *testing.T, h *upgradeHost) {
				var doc map[string]any
				_ = json.Unmarshal([]byte(mustRead(t, h.path(esJSON))), &doc)
				doc["execution"].(map[string]any)["retained_result_auth"].(map[string]any)["store_id"] = "other"
				data, _ := json.MarshalIndent(doc, "", "  ")
				h.write(esJSON, string(data)+"\n", 0o640)
			},
			printBlockers, "shape", "retained_result_auth is not what ES PR #54's upgrade set",
		},
		"the new ES refuses the migrated config": {
			nil, `m.esconfigcheck = lambda helper, doc: (False, "refused")` + printBlockers,
			"es_config", "the new ES refuses the migrated config",
		},
		"openssl missing": {
			nil, `import shutil
_which = shutil.which; m.shutil.which = lambda name: None if name == "openssl" else _which(name)` + printBlockers,
			"tools", "openssl is not installed",
		},
		"services list missing a unit": {
			nil, `m.services_active = lambda: {name: "active" for name in m.SERVICES if name != "docker"}` + printBlockers,
			"services", "not every service is active",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := host(t)
			if tc.setup != nil {
				tc.setup(t, h)
			}
			got := esRulesInspect(t, h, tc.body)
			esRulesBlocker(t, got["blockers"], tc.scope, tc.says)
		})
	}
	t.Run("every change is named", func(t *testing.T) {
		got := esRulesInspect(t, host(t), `report, blockers = inspect()
print(json.dumps({"blockers": blockers, "changes": report["changes"]}))`)
		if len(got["blockers"].([]any)) != 0 {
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
		if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if esRulesProbe[bool](t, `print(json.dumps(m.esconfigcheck(sys.argv[2], {})[0]))`, helper) {
			t.Fatal("esconfigcheck accepted a helper that exited 1")
		}
	})
}
func TestRemoteAlphaUpgradeESRulesInstallESOwnsAndModesWhatItWrites(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
class FakeStat:
    st_uid, st_gid, st_mode = 501, 20, 0o100400
calls = []
m.user_ids = lambda name: (501, 20); m.root_ids = lambda: (0, 0); m.group_id = lambda name: 4242
m.provision_key = lambda *a, **k: "exists"; m.esconfigcheck = lambda helper, doc: (True, "ok")
m.read_regular_file = lambda path: (b"", FakeStat())
m.atomic_replace = lambda path, data, uid, gid, mode: calls.append((path, uid, gid, mode))
m.install_es("/stage", {"a": 1}, lambda msg: None)
print(json.dumps({"es": list(calls[0]), "binaries": [list(c) for c in calls[1:]]}))
`)
	es := got["es"].([]any)
	if es[0] != "/etc/execution-substrate/es.json" || es[1] != float64(0) || es[2] != float64(4242) || fmt.Sprintf("%04o", int(es[3].(float64))) != "0640" {
		t.Fatalf("install_es wrote es.json as %v, want root:es 0640", es)
	}
	for _, raw := range got["binaries"].([]any) {
		b := raw.([]any)
		if b[1] != float64(0) || b[2] != float64(0) || fmt.Sprintf("%04o", int(b[3].(float64))) != "0755" {
			t.Fatalf("install_es wrote binary %v, want root:root 0755", b)
		}
	}
}
func TestRemoteAlphaUpgradeESRulesApplyNomadTLSRefusesAChangedHCL(t *testing.T) {
	got := esRulesProbe[struct {
		Result string `json:"result"`
		Called int    `json:"called"`
	}](t, `
os.makedirs("host/etc/nomad.d"); open("host/etc/nomad.d/nomad.hcl", "w").write("changed\n")
m.HOST_ROOT = os.path.abspath("host")
called = []; m.nomad_tls = lambda fn, *args: (called.append(fn), m.Completed(["nomad-tls"], 1, "", "failed"))[1]
try:
    m.apply_nomad_tls(lambda msg: None); result = "accepted"
except m.Refusal:
    result = "refused"
print(json.dumps({"result": result, "called": len(called)}))
`)
	if got.Result != "refused" || got.Called != 0 {
		t.Fatalf("apply_nomad_tls with nomad.hcl changed after check: %+v", got)
	}
}
func TestRemoteAlphaUpgradeESRulesApplyReportsAnUnhealthyRollback(t *testing.T) {
	got := esRulesProbe[map[string]any](t, `
os.makedirs("host/etc/execution-substrate"); open("host/etc/execution-substrate/es.json", "w").write("{}"); os.mkdir("payload")
m.HOST_ROOT = os.path.abspath("host"); m.take_user_identity_lock = lambda: None
m.inspect_host = lambda p, c: ({"shape": "locked-http", "commit": c}, []); m.load_payload = lambda p, c: {"sha256": {}}
m.backup_root_ready = lambda: os.getcwd(); m.backup_host = lambda d: None; m.stage_payload = lambda p, prov, s: s
m.stop_service = lambda name: None
def fail_apply(log):
    raise m.Refusal("boom")
m.apply_nomad_tls = fail_apply; m.restore_host = lambda d, log: {"removed": []}
m.health_after_restore = lambda: (False, {"services": {}, "health": {}}); m.services_active = lambda: {}; m.service_health = lambda: {}
captured = {}; m.write_summary = lambda path, report: captured.update(report); m.say = lambda *a, **k: None
code = m.main(["--host-root", m.HOST_ROOT, "apply", "--payload", "payload", "--commit", sys.argv[2]])
print(json.dumps({"code": code, "result": captured.get("result")}))
`, upgradeTestCommit)
	if got["code"] != float64(1) || got["result"] != "rolled_back_unhealthy" {
		t.Fatalf("unhealthy rollback reported code %v result %v", got["code"], got["result"])
	}
}
func TestRemoteAlphaUpgradeESRulesRollbackUnhealthyAndSIGHUP(t *testing.T) {
	stubs := `
m.take_user_identity_lock = lambda: None; m.load_backup = lambda d: {"files": []}
m.refuse_split_trust = lambda manifest, d: None; m.say = lambda *a, **k: None
`
	t.Run("unhealthy exits 1", func(t *testing.T) {
		got := esRulesProbe[int](t, stubs+`
m.restore_host = lambda d, log: {"restored": [], "absent_at_backup": []}
m.health_after_restore = lambda: (False, {"services": {}, "health": {}})
print(json.dumps(m.main(["--host-root", sys.argv[2], "rollback", "--backup-dir", sys.argv[3]])))
`, t.TempDir(), filepath.Join(t.TempDir(), "backup"))
		if got != 1 {
			t.Fatalf("rollback of an unhealthy host exited %d, want 1", got)
		}
	})
	t.Run("SIGHUP does not interrupt it", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "restoring")
		driver := stubs + `
import time
def restore(d, log):
    open(sys.argv[2], "w").write("x"); time.sleep(0.6)
    return {"restored": [], "absent_at_backup": []}
m.restore_host = restore; m.health_after_restore = lambda: (True, {"services": {}, "health": {}})
print(json.dumps(m.main(["--host-root", sys.argv[3], "rollback", "--backup-dir", sys.argv[4]])))
`
		cmd := exec.Command("python3", "-I", "-B", "-c", upgradeProbePrelude+driver, repoPath(upgradeESPython), marker, t.TempDir(), filepath.Join(t.TempDir(), "backup"))
		cmd.Dir = t.TempDir()
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				t.Fatalf("rollback never reached restore:\n%s\n%s", stdout.String(), stderr.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil || !strings.Contains(stdout.String(), "0") {
			t.Fatalf("rollback after SIGHUP: %v, stdout %q, stderr %q", err, stdout.String(), stderr.String())
		}
	})
}
func TestRemoteAlphaUpgradeESRulesBuildAndMigrateDoNotOverwrite(t *testing.T) {
	t.Run("build refuses an existing payload directory", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "payload")
		_ = os.Mkdir(out, 0o755)
		_ = os.WriteFile(filepath.Join(out, "keep"), []byte("keep"), 0o644)
		fakeGo := filepath.Join(dir, "go")
		_ = os.WriteFile(fakeGo, []byte("#!/bin/sh\nexit 1\n"), 0o755)
		_, stderr, code := runUpgradeESPython(t, "build", "--out", out, "--commit", upgradeTestCommit, "--go", fakeGo)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "already exists") || mustRead(t, filepath.Join(out, "keep")) != "keep" {
			t.Fatalf("build exited %d: %s", code, stderr)
		}
	})
	t.Run("migrate-config refuses an existing output file", func(t *testing.T) {
		dir := t.TempDir()
		in, out := filepath.Join(dir, "es.json"), filepath.Join(dir, "migrated.json")
		writeJSONFile(t, in, preHTTPSExample(t))
		_ = os.WriteFile(out, []byte("keep\n"), 0o600)
		_, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--output", out, "--spki-sha256", upgradeTestPin)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "File exists") || mustRead(t, out) != "keep\n" {
			t.Fatalf("migrate-config exited %d: %s", code, stderr)
		}
	})
}
