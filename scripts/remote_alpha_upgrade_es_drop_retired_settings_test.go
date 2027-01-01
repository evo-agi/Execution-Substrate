package scripts_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	dropSettingsESConfig = "etc/execution-substrate/es.json"
	dropSettingsLock     = "run/execution-substrate-remote-alpha-user-identity.lock"
	droppedConfig        = "execution.runtime_profiles.control_plane_normal_shell (removed)"
	droppedGrants        = "admission_policy.workload_grants.rules (grants for the retired profile removed)"
	droppedBackupRefusal = "this backup of drop-retired-settings holds an older es.json, which does not go back whole; " +
		"put-back-identity-settings takes the settings an older ES needs from it; nothing was changed"
)

// httpsBoxESConfig is an es.json as a box that is on HTTPS has it once the
// retired settings are out: no workload grants, so no caller has the network, a
// caller the owner no longer uses still in the allowlist, and a user with the
// binding of its CA. It is the shape the Remote Alpha box had on 2026-12-12.
func httpsBoxESConfig(t *testing.T) map[string]any {
	t.Helper()
	doc := exampleESConfig(t)
	doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "service/control-plane", "user/claude"}}
	doc["security"].(map[string]any)["namespace_issuers"] = []any{map[string]any{"path_prefix": "user", "issuer_certificate_sha256": strings.Repeat("c", 64)}}
	doc["nomad"].(map[string]any)["server_spki_sha256"] = upgradeTestPin
	delete(doc, "admission_policy")
	return doc
}

// jsonText is doc as the tool writes it, but with sorted keys.
func jsonText(t *testing.T, doc map[string]any) string {
	t.Helper()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func dropSettingsHost(t *testing.T, config string) *upgradeHost {
	t.Helper()
	h := &upgradeHost{t: t, root: t.TempDir(), state: t.TempDir(), env: map[string]string{}}
	h.mkdir("run", 0o755)
	h.mkdir("var/backups", 0o755)
	h.write(dropSettingsESConfig, config, 0o640)
	return h
}

type dropSettingsReport struct {
	Changes   []string `json:"changes"`
	BackupDir string   `json:"backup_dir"`
}

func dropSettings(t *testing.T, h *upgradeHost, args ...string) dropSettingsReport {
	t.Helper()
	stdout, stderr, code := h.run(append([]string{"drop-retired-settings"}, args...)...)
	if code != 0 || stderr != "" {
		t.Fatalf("drop-retired-settings exited %d: %s", code, stderr)
	}
	var report dropSettingsReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("drop-retired-settings printed %q: %v", stdout, err)
	}
	return report
}

// The ES that reads a box's es.json over HTTPS enforces workload grants, so a
// grant that is not in the file is one the owner did not give. The command
// takes out the retired profile's config, the grants for that profile and the
// settings of the workload identity that all runs on the default profile
// shared. It adds nothing, and every other grant stays, also one that current ES
// refuses: that one is the owner's to change.
func TestRemoteAlphaUpgradeESDropRetiredSettingsOnlyRemoves(t *testing.T) {
	helper := buildESConfigCheck(t)
	rulesOf := func(doc map[string]any) map[string]any {
		return doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
	}
	addTwins := func(doc map[string]any) {
		var rules []any
		for _, rule := range rulesOf(doc)["rules"].([]any) {
			rules = append(rules, rule, retiredProfileGrant(rule.(map[string]any)))
		}
		rulesOf(doc)["rules"] = rules
	}
	const runtimeConfig, vaultAuth, spireSocket, tmpfsSize = "runtime_config (removed)", "workload_vault_auth (removed)",
		"execution.spire_workload_api_socket_path (removed)", "execution.runtime_identity_tmpfs_size (removed)"
	policy := func(value any) func(*testing.T, map[string]any) {
		return func(_ *testing.T, doc map[string]any) { doc["admission_policy"] = value }
	}
	grantsFor := func(prefixes ...any) func(*testing.T, map[string]any) {
		return func(t *testing.T, doc map[string]any) {
			doc["admission_policy"] = exampleWorkloadGrantsFor(t, prefixes...)
		}
	}
	for _, c := range []struct {
		name string
		// keeps is what the file has besides the retired settings, before and after.
		keeps func(*testing.T, map[string]any)
		// adds is the retired settings.
		adds    func(map[string]any)
		changes []string
		refused string
	}{
		{"no admission policy", nil, addRetiredRuntimeProfile, []string{droppedConfig}, ""},
		{"the profile disabled", nil, func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			doc["execution"].(map[string]any)["runtime_profiles"].(map[string]any)["control_plane_normal_shell"].(map[string]any)["enabled"] = false
		}, []string{droppedConfig}, ""},
		{"an empty admission policy", policy(map[string]any{}), addRetiredRuntimeProfile, []string{droppedConfig}, ""},
		{"a null admission policy", policy(nil), addRetiredRuntimeProfile, []string{droppedConfig}, ""},
		{"empty workload grants", policy(map[string]any{"workload_grants": map[string]any{}}), addRetiredRuntimeProfile, []string{droppedConfig}, ""},
		{"a lane without rules", func(t *testing.T, doc map[string]any) {
			grantsFor("operator/local")(t, doc)
			rulesOf(doc)["rules"] = []any{}
		}, addRetiredRuntimeProfile, []string{droppedConfig}, ""},
		{"a grant for the retired profile alone", func(t *testing.T, doc map[string]any) {
			grantsFor("operator/local")(t, doc)
			rulesOf(doc)["rules"] = []any{}
		}, func(doc map[string]any) {
			rulesOf(doc)["rules"] = []any{retiredProfileGrant(exampleWorkloadGrantsFor(t, "operator/local")["workload_grants"].(map[string]any)["rules"].([]any)[0].(map[string]any))}
		}, []string{droppedGrants}, ""},
		{"the grants an earlier upgrade wrote", grantsFor("operator/local", "service/control-plane"), func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			addTwins(doc)
		}, []string{droppedConfig, droppedGrants}, ""},
		{"the owner's rule for a user", grantsFor("user/claude"), func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			addTwins(doc)
		}, []string{droppedConfig, droppedGrants}, ""},
		{"the grants without the config", grantsFor("operator/local", "user/claude"), addTwins, []string{droppedGrants}, ""},
		{"a grant for another profile", func(t *testing.T, doc map[string]any) {
			grantsFor("operator/local")(t, doc)
			rulesOf(doc)["rules"].([]any)[0].(map[string]any)["runtime_profile"] = "another/v1"
		}, func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			addTwins(doc)
		}, []string{droppedConfig, droppedGrants}, "runtime_profile must be"},
		{"a grant for a profile with a longer name", func(t *testing.T, doc map[string]any) {
			grantsFor("operator/local")(t, doc)
			rulesOf(doc)["rules"].([]any)[0].(map[string]any)["runtime_profile"] = "control-plane-normal-shell/v10"
		}, func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			addTwins(doc)
		}, []string{droppedConfig, droppedGrants}, "runtime_profile must be"},
		{"the agent profile's config", func(_ *testing.T, doc map[string]any) { addAgentRuntimeProfile(doc) }, func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			addAgentRuntimeProfile(doc)
		}, []string{droppedConfig}, ""},
		{"all an earlier upgrade left", grantsFor("operator/local", "service/control-plane"), func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			addTwins(doc)
			addWorkloadIdentitySettings(doc)
		}, []string{droppedConfig, droppedGrants, runtimeConfig, vaultAuth, spireSocket}, ""},
		{"the identity settings", nil, addWorkloadIdentitySettings, []string{runtimeConfig, vaultAuth, spireSocket}, ""},
		{"runtime_config alone, empty", nil, func(doc map[string]any) { doc["runtime_config"] = map[string]any{} }, []string{runtimeConfig}, ""},
		{"workload_vault_auth alone, null", nil, func(doc map[string]any) { doc["workload_vault_auth"] = nil }, []string{vaultAuth}, ""},
		{"spire_workload_api_socket_path alone", nil, func(doc map[string]any) {
			doc["execution"].(map[string]any)["spire_workload_api_socket_path"] = "/run/spire/sockets/agent.sock"
		}, []string{spireSocket}, ""},
		{"runtime_identity_tmpfs_size alone", nil, func(doc map[string]any) {
			doc["execution"].(map[string]any)["runtime_identity_tmpfs_size"] = 1 << 20
		}, []string{tmpfsSize}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := httpsBoxESConfig(t)
			if c.keeps != nil {
				c.keeps(t, doc)
			}
			want := jsonText(t, doc)
			c.adds(doc)
			old := jsonText(t, doc)
			h := dropSettingsHost(t, old)
			esAccepts := func() (string, bool) {
				cmd := exec.Command(helper, h.path(dropSettingsESConfig))
				cmd.Dir = h.state
				out, err := cmd.CombinedOutput()
				return string(out), err == nil
			}
			if out, ok := esAccepts(); ok {
				t.Fatalf("current ES accepts the file before the command, so this row proves nothing: %s", out)
			}

			before := h.snapshot()
			if got := dropSettings(t, h, "--dry-run"); strings.Join(got.Changes, "\n") != strings.Join(c.changes, "\n") || got.BackupDir != "" {
				t.Errorf("--dry-run reported %+v, want the changes %q and no backup", got, c.changes)
			}
			if after := h.snapshot(); len(after) != len(before) || after[dropSettingsESConfig] != before[dropSettingsESConfig] {
				t.Errorf("--dry-run changed the host: before %v, after %v", before, after)
			}

			report := dropSettings(t, h)
			if strings.Join(report.Changes, "\n") != strings.Join(c.changes, "\n") {
				t.Errorf("reported %q, want %q", report.Changes, c.changes)
			}
			if got := mustRead(t, h.path(dropSettingsESConfig)); got != want {
				t.Errorf("es.json after the command:\n%s\nwant\n%s", got, want)
			}
			if out, ok := esAccepts(); ok != (c.refused == "") || !strings.Contains(out, c.refused) {
				t.Errorf("ES accepts the result: %v, %s; want a refusal with %q, or none for an empty one", ok, out, c.refused)
			}
			if mode := modeOf(t, h.path(dropSettingsESConfig)); mode != 0o640 {
				t.Errorf("es.json is %04o after the command, want the 0640 it had", mode)
			}

			// A second run finds nothing, and neither writes nor backs up.
			done := h.snapshot()
			stdout, _, code := h.run("drop-retired-settings")
			if code != 0 || strings.TrimSpace(stdout) != `{"changes": []}` {
				t.Errorf("second run: exit %d, %s", code, stdout)
			}
			if after := h.snapshot(); len(after) != len(done) || after[dropSettingsESConfig] != done[dropSettingsESConfig] {
				t.Errorf("the second run changed the host: before %v, after %v", done, after)
			}

			// The backup holds the old file, which does not go back whole.
			if dirs := backupDirs(t, h); len(dirs) != 1 || dirs[0] != report.BackupDir || !strings.HasSuffix(dirs[0], "-drop-retired-settings") {
				t.Fatalf("backups %v, reported %q", dirs, report.BackupDir)
			}
			for _, dir := range []string{filepath.Dir(report.BackupDir), report.BackupDir} {
				if mode := modeOf(t, dir); mode != 0o700 {
					t.Errorf("%s is %04o, want 0700", dir, mode)
				}
			}
			if got := mustRead(t, filepath.Join(report.BackupDir, "files", "00-es.json")); got != old {
				t.Errorf("the backup holds\n%s\nwant\n%s", got, old)
			}
			refused := func(dir string) {
				t.Helper()
				for _, command := range []string{"restore", "rollback"} {
					_, stderr, code := h.run(command, "--backup-dir", dir)
					if code != 1 || !strings.Contains(stderr, droppedBackupRefusal) {
						t.Errorf("%s of %s: exit %d, %q, want a refusal with %q", command, dir, code, stderr, droppedBackupRefusal)
					}
				}
			}
			refused(report.BackupDir)
			refused(report.BackupDir + "/")
			assertRestored(t, done, h.snapshot())

			// The folder's name has no say: a copy and a renamed folder are
			// refused too. The restore of an older checkout refuses every manifest
			// whose schema is not the one of apply's backups.
			kept := filepath.Join(t.TempDir(), "kept")
			if err := errors.Join(os.CopyFS(kept, os.DirFS(report.BackupDir)), os.Chmod(kept, 0o700)); err != nil {
				t.Fatal(err)
			}
			refused(kept)
			renamed := filepath.Join(filepath.Dir(report.BackupDir), "before-the-upgrade")
			if err := os.Rename(report.BackupDir, renamed); err != nil {
				t.Fatal(err)
			}
			refused(renamed)
			if manifest := mustRead(t, filepath.Join(renamed, "manifest.json")); strings.Contains(manifest, `"execution-substrate.remote-alpha.es-upgrade-backup.v2"`) {
				t.Errorf("the backup's manifest has the schema of apply's backups: %s", manifest)
			}
			if got := mustRead(t, h.path(dropSettingsESConfig)); got != want {
				t.Errorf("es.json after the refused restores:\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// addAgentRuntimeProfile adds the agent profile's config, as an owner enables
// it, beside the config of the profiles doc has.
func addAgentRuntimeProfile(doc map[string]any) {
	execution := doc["execution"].(map[string]any)
	if execution["runtime_profiles"] == nil {
		execution["runtime_profiles"] = map[string]any{}
	}
	execution["runtime_profiles"].(map[string]any)["agent"] = map[string]any{
		"enabled":             true,
		"image":               "registry.example/agent@sha256:" + strings.Repeat("a", 64),
		"max_timeout_seconds": 900,
		"max_cpu":             1500,
		"max_memory_mb":       2048,
		"max_processes":       300,
	}
}

// A file with nothing retired stays as it is, whatever its block of runtime
// profiles holds.
func TestRemoteAlphaUpgradeESDropRetiredSettingsLeavesOtherRuntimeProfilesAlone(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"no block":          func(map[string]any) {},
		"an empty block":    func(doc map[string]any) { doc["execution"].(map[string]any)["runtime_profiles"] = map[string]any{} },
		"a null block":      func(doc map[string]any) { doc["execution"].(map[string]any)["runtime_profiles"] = nil },
		"the agent profile": addAgentRuntimeProfile,
	} {
		t.Run(name, func(t *testing.T) {
			doc := httpsBoxESConfig(t)
			edit(doc)
			h := dropSettingsHost(t, jsonText(t, doc))
			before := h.snapshot()
			if report := dropSettings(t, h); len(report.Changes) != 0 || report.BackupDir != "" {
				t.Errorf("reported %+v, want no change and no backup", report)
			}
			assertRestored(t, before, h.snapshot())
		})
	}
}

// ES's own config check judges an execution part that is no object; the command
// leaves it and does not stop on it.
func TestRemoteAlphaUpgradeESDropRetiredSettingsLeavesAnExecutionPartItCannotRead(t *testing.T) {
	for _, execution := range []any{nil, []any{}, "execution.spire_workload_api_socket_path"} {
		doc := httpsBoxESConfig(t)
		doc["execution"] = execution
		want := jsonText(t, doc)
		doc["runtime_config"] = map[string]any{}
		h := dropSettingsHost(t, jsonText(t, doc))
		if report := dropSettings(t, h); strings.Join(report.Changes, "\n") != "runtime_config (removed)" {
			t.Errorf("%v: reported %q", execution, report.Changes)
		}
		if got := mustRead(t, h.path(dropSettingsESConfig)); got != want {
			t.Errorf("%v: es.json after the command:\n%s\nwant\n%s", execution, got, want)
		}
	}
}

// The file keeps its key order, and a value outside ASCII is not escaped.
func TestRemoteAlphaUpgradeESDropRetiredSettingsKeepsTheKeyOrder(t *testing.T) {
	want := strings.Replace(mustRead(t, repoPath(".examples/config/es.json")), "Bootstrap Root CA Example", "Bootstrap Root CA é", 1)
	const execution = "  \"execution\": {\n"
	if strings.Count(want, execution) != 1 {
		t.Fatalf("the example es.json has no single %q", execution)
	}
	h := dropSettingsHost(t, strings.Replace(want, execution, execution+
		"    \"runtime_profiles\": {\n      \"control_plane_normal_shell\": {\n        \"enabled\": true\n      }\n    },\n", 1))
	dropSettings(t, h)
	if got := mustRead(t, h.path(dropSettingsESConfig)); got != want {
		t.Fatalf("es.json after the command:\n%s\nwant\n%s", got, want)
	}
}

// The file keeps its owner and group: ES reads es.json through its group
// (root:es 0640).
func TestRemoteAlphaUpgradeESDropRetiredSettingsKeepsTheOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file to another account")
	}
	doc := httpsBoxESConfig(t)
	addWorkloadIdentitySettings(doc)
	h := dropSettingsHost(t, jsonText(t, doc))
	if err := os.Chown(h.path(dropSettingsESConfig), 1, 2); err != nil {
		t.Fatal(err)
	}
	keepsOwner := func(command string) {
		t.Helper()
		info, err := os.Lstat(h.path(dropSettingsESConfig))
		if err != nil {
			t.Fatal(err)
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid != 1 || st.Gid != 2 || info.Mode() != 0o640 {
			t.Fatalf("es.json is %d:%d %v after %s, want 1:2 0640", st.Uid, st.Gid, info.Mode(), command)
		}
	}
	report := dropSettings(t, h)
	keepsOwner("drop-retired-settings")
	putBackIdentitySettings(t, h, report.BackupDir)
	keepsOwner("put-back-identity-settings")
}

func TestRemoteAlphaUpgradeESDropRetiredSettingsRefusals(t *testing.T) {
	withProfile := func(t *testing.T) string {
		doc := httpsBoxESConfig(t)
		addRetiredRuntimeProfile(doc)
		return jsonText(t, doc)
	}
	const unread = "cannot read /etc/execution-substrate/es.json ("
	for _, c := range []struct {
		name string
		edit func(t *testing.T, h *upgradeHost)
		want string
	}{
		{"no es.json", func(t *testing.T, h *upgradeHost) {
			if err := os.Remove(h.path(dropSettingsESConfig)); err != nil {
				t.Fatal(err)
			}
		}, unread + "[Errno 2] No such file or directory"},
		{"a link", func(t *testing.T, h *upgradeHost) {
			if err := os.Rename(h.path(dropSettingsESConfig), h.path("etc/real.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../real.json", h.path(dropSettingsESConfig)); err != nil {
				t.Fatal(err)
			}
		}, "es.json is a symbolic link"},
		{"not JSON", func(_ *testing.T, h *upgradeHost) { h.write(dropSettingsESConfig, "{", 0o640) }, unread + "Expecting property name"},
		{"not an object", func(_ *testing.T, h *upgradeHost) { h.write(dropSettingsESConfig, "[]\n", 0o640) }, unread + "it is not a JSON object)"},
		// json.loads keeps the last of two equal keys, so writing the file
		// again would drop the first.
		{"a repeated key", func(t *testing.T, h *upgradeHost) {
			h.write(dropSettingsESConfig, strings.Replace(withProfile(t), "{\n", "{\n  \"http\": {},\n", 1), 0o640)
		}, unread + "the key 'http' is repeated)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := dropSettingsHost(t, withProfile(t))
			c.edit(t, h)
			before := h.snapshot()
			stdout, stderr, code := h.run("drop-retired-settings")
			if code != 1 || stdout != "" || !strings.Contains(stderr, "remote alpha ES upgrade refused: ") || !strings.Contains(stderr, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want a refusal with %q", code, stdout, stderr, c.want)
			}
			assertRestored(t, before, h.snapshot())
			if dirs := backupDirs(t, h); len(dirs) != 0 {
				t.Fatalf("a refused run left backups: %v", dirs)
			}
		})
	}
}

// putBackIdentitySettings runs the command and returns what it put back.
func putBackIdentitySettings(t *testing.T, h *upgradeHost, backupDir string) []string {
	t.Helper()
	stdout, stderr, code := h.run("put-back-identity-settings", "--backup-dir", backupDir)
	if code != 0 || stderr != "" {
		t.Fatalf("put-back-identity-settings exited %d: %s", code, stderr)
	}
	var report dropSettingsReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("put-back-identity-settings printed %q: %v", stdout, err)
	}
	return report.Changes
}

func parsedJSON(t *testing.T, text string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return doc
}

// An older ES does not start without the settings of the identity that it gave
// every run on the default profile. They go back without the rest of the older
// file: a limit the owner has set since stays, and an access the owner has
// taken away since stays away.
func TestRemoteAlphaUpgradeESPutBackIdentitySettingsKeepsWhatChangedSince(t *testing.T) {
	const runtimeConfig, vaultAuth, spireSocket, tmpfsSize = "runtime_config (put back)", "workload_vault_auth (put back)",
		"execution.spire_workload_api_socket_path (put back)", "execution.runtime_identity_tmpfs_size (put back)"
	all := []string{runtimeConfig, vaultAuth, spireSocket}
	for _, c := range []struct {
		name string
		// older is what the older file has besides the identity settings.
		older func(map[string]any)
		// identity is the identity settings of the older file.
		identity func(map[string]any)
		// since is what the owner changes after drop-retired-settings.
		since   func(map[string]any)
		changes []string
	}{
		{"nothing changed", nil, addWorkloadIdentitySettings, nil, all},
		{"limits set since", func(doc map[string]any) {
			delete(doc["security"].(map[string]any), "namespace_issuers")
			addAgentRuntimeProfile(doc)
		}, addWorkloadIdentitySettings, func(doc map[string]any) {
			doc["security"].(map[string]any)["namespace_issuers"] = []any{map[string]any{"path_prefix": "operator", "issuer_certificate_sha256": strings.Repeat("d", 64)}}
			doc["execution"].(map[string]any)["runtime_profiles"].(map[string]any)["agent"].(map[string]any)["max_cpu"] = 100
			doc["a_later_limit"] = map[string]any{"enabled": true}
		}, all},
		{"access taken away since", func(doc map[string]any) {
			doc["admission_policy"] = exampleWorkloadGrantsFor(t, "operator/local", "user/claude")
		}, addWorkloadIdentitySettings, func(doc map[string]any) {
			doc["admission_policy"] = exampleWorkloadGrantsFor(t, "operator/local")
			doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local"}}
		}, all},
		{"the retired runtime profile and its grant", func(doc map[string]any) {
			addRetiredRuntimeProfile(doc)
			doc["admission_policy"] = exampleWorkloadGrantsFor(t, "operator/local")
			grants := doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
			grants["rules"] = append(grants["rules"].([]any), retiredProfileGrant(grants["rules"].([]any)[0].(map[string]any)))
		}, addWorkloadIdentitySettings, nil, all},
		{"the setting that an older ES can do without", nil, func(doc map[string]any) {
			addWorkloadIdentitySettings(doc)
			doc["execution"].(map[string]any)["runtime_identity_tmpfs_size"] = 1 << 20
		}, nil, append(all[:3:3], tmpfsSize)},
		{"settings that are there already", nil, addWorkloadIdentitySettings, func(doc map[string]any) {
			doc["workload_vault_auth"] = map[string]any{"default_mode": "another"}
			doc["execution"].(map[string]any)["spire_workload_api_socket_path"] = "/run/another.sock"
		}, []string{runtimeConfig}},
		{"an identity setting that is null", nil, func(doc map[string]any) { doc["workload_vault_auth"] = nil }, nil, []string{vaultAuth}},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := httpsBoxESConfig(t)
			if c.older != nil {
				c.older(doc)
			}
			c.identity(doc)
			h := dropSettingsHost(t, jsonText(t, doc))
			backupDir := dropSettings(t, h).BackupDir

			now := parsedJSON(t, mustRead(t, h.path(dropSettingsESConfig)))
			if c.since != nil {
				c.since(now)
			}
			h.write(dropSettingsESConfig, jsonText(t, now), 0o640)
			want := parsedJSON(t, jsonText(t, now))
			for _, key := range []string{"runtime_config", "workload_vault_auth"} {
				if value, ok := doc[key]; ok && !hasKey(want, key) {
					want[key] = value
				}
			}
			for _, key := range []string{"spire_workload_api_socket_path", "runtime_identity_tmpfs_size"} {
				execution := want["execution"].(map[string]any)
				if value, ok := doc["execution"].(map[string]any)[key]; ok && !hasKey(execution, key) {
					execution[key] = value
				}
			}

			if got := putBackIdentitySettings(t, h, backupDir); strings.Join(got, "\n") != strings.Join(c.changes, "\n") {
				t.Errorf("reported %q, want %q", got, c.changes)
			}
			text := mustRead(t, h.path(dropSettingsESConfig))
			if got := jsonText(t, parsedJSON(t, text)); got != jsonText(t, want) {
				t.Errorf("es.json after the command:\n%s\nwant\n%s", got, jsonText(t, want))
			}
			if mode := modeOf(t, h.path(dropSettingsESConfig)); mode != 0o640 {
				t.Errorf("es.json is %04o after the command, want the 0640 it had", mode)
			}
			if dirs := backupDirs(t, h); len(dirs) != 1 {
				t.Errorf("backups %v, want only the one drop-retired-settings made", dirs)
			}

			// A second run finds nothing to put back and writes nothing.
			done := h.snapshot()
			file, err := os.Lstat(h.path(dropSettingsESConfig))
			if err != nil {
				t.Fatal(err)
			}
			if got := putBackIdentitySettings(t, h, backupDir); len(got) != 0 {
				t.Errorf("the second run put back %q", got)
			}
			assertRestored(t, done, h.snapshot())
			if after, err := os.Lstat(h.path(dropSettingsESConfig)); err != nil || !os.SameFile(file, after) {
				t.Errorf("the second run replaced es.json (%v)", err)
			}
		})
	}
}

func hasKey(doc map[string]any, key string) bool {
	_, ok := doc[key]
	return ok
}

func TestRemoteAlphaUpgradeESPutBackIdentitySettingsRefusals(t *testing.T) {
	withIdentity := func(t *testing.T) string {
		doc := httpsBoxESConfig(t)
		addWorkloadIdentitySettings(doc)
		return jsonText(t, doc)
	}
	withGrants := func(t *testing.T, callers ...any) string {
		doc := httpsBoxESConfig(t)
		addWorkloadIdentitySettings(doc)
		doc["admission_policy"] = exampleWorkloadGrantsFor(t, callers...)
		return jsonText(t, doc)
	}
	editESConfig := func(t *testing.T, h *upgradeHost, edit func(map[string]any)) {
		doc := parsedJSON(t, mustRead(t, h.path(dropSettingsESConfig)))
		edit(doc)
		h.write(dropSettingsESConfig, jsonText(t, doc), 0o640)
	}
	letInSince := func(names string) string {
		return "es.json has what the backup's does not: " + names + "; the older ES would give every run on the default profile the shared workload identity, " +
			"so take these out first (a user with scripts/remote_alpha_user_identity.sh revoke) or keep the current ES; nothing was changed"
	}
	for _, c := range []struct {
		name, older string
		edit        func(t *testing.T, h *upgradeHost, backupDir string)
		want        string
	}{
		{"a backup without an identity setting", func() string {
			doc := httpsBoxESConfig(t)
			addRetiredRuntimeProfile(doc)
			return jsonText(t, doc)
		}(), nil, "the backup's es.json has no setting of the shared workload identity; nothing was changed"},
		{"a backup without es.json", withIdentity(t), func(t *testing.T, h *upgradeHost, backupDir string) {
			if err := os.RemoveAll(backupDir); err != nil {
				t.Fatal(err)
			}
			h.write("etc/other.json", "{}\n", 0o640)
			if _, stderr, code := h.run("backup", "--backup-dir", backupDir, "--path", h.path("etc/other.json")); code != 0 {
				t.Fatalf("backup exited %d: %s", code, stderr)
			}
		}, "the backup does not hold /etc/execution-substrate/es.json once; nothing was changed"},
		{"a damaged backup", withIdentity(t), func(t *testing.T, _ *upgradeHost, backupDir string) {
			if err := os.WriteFile(filepath.Join(backupDir, "files", "00-es.json"), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "does not match its manifest"},
		{"an older file with a repeated key", strings.Replace(withIdentity(t), "{\n", "{\n  \"http\": {},\n", 1), nil,
			"cannot read the backup's es.json (the key 'http' is repeated); nothing was changed"},
		{"an es.json with a repeated key", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			h.write(dropSettingsESConfig, strings.Replace(mustRead(t, h.path(dropSettingsESConfig)), "{\n", "{\n  \"http\": {},\n", 1), 0o640)
		}, "cannot read /etc/execution-substrate/es.json (the key 'http' is repeated); nothing was changed"},
		{"a caller let in since", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) {
				authorization := doc["authorization"].(map[string]any)
				authorization["allowed_spiffe_path_prefixes"] = append(authorization["allowed_spiffe_path_prefixes"].([]any), "service/new")
			})
		}, letInSince("the caller service/new")},
		{"a caller below an older entry", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) {
				authorization := doc["authorization"].(map[string]any)
				authorization["allowed_spiffe_path_prefixes"] = append(authorization["allowed_spiffe_path_prefixes"].([]any), "operator/local/laptop")
			})
		}, letInSince("the caller operator/local/laptop")},
		{"a caller that differs in letter case only", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) {
				authorization := doc["authorization"].(map[string]any)
				authorization["allowed_spiffe_path_prefixes"] = append(authorization["allowed_spiffe_path_prefixes"].([]any), "Operator/local")
			})
		}, letInSince("the caller Operator/local")},
		{"a workload grant added since", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) { doc["admission_policy"] = exampleWorkloadGrantsFor(t, "operator/local") })
		}, letInSince("the workload grant operator-local-default, the egress lane unrestricted")},
		{"a workload grant widened since", withGrants(t, "operator/local", "service/old"), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) {
				grants := doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
				grants["rules"].([]any)[1].(map[string]any)["caller_principal"] = "spiffe://execution.internal/operator/local"
			})
		}, letInSince("the workload grant service-old-default")},
		{"an egress lane changed since", withGrants(t, "operator/local"), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) {
				grants := doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)
				grants["egress_lanes"].([]any)[0].(map[string]any)["reaches_workload_vault"] = false
			})
		}, letInSince("the egress lane unrestricted")},
		{"many let in since", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			editESConfig(t, h, func(doc map[string]any) {
				doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"a/1", "a/2", "a/3", "a/4", "a/5", "a/6", "a/7"}}
			})
		}, letInSince("the caller a/1, the caller a/2, the caller a/3, the caller a/4, the caller a/5 and 2 others")},
		{"no execution section", withIdentity(t), func(t *testing.T, h *upgradeHost, _ string) {
			doc := parsedJSON(t, mustRead(t, h.path(dropSettingsESConfig)))
			delete(doc, "execution")
			h.write(dropSettingsESConfig, jsonText(t, doc), 0o640)
		}, "es.json has no execution section to put the identity settings in; nothing was changed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var h *upgradeHost
			var backupDir string
			if strings.HasPrefix(c.name, "an older file") {
				// drop-retired-settings refuses such a file, so backup copies it.
				h = dropSettingsHost(t, c.older)
				backupDir = h.path("var/backups/by-hand")
				if _, stderr, code := h.run("backup", "--backup-dir", backupDir, "--path", h.path(dropSettingsESConfig)); code != 0 {
					t.Fatalf("backup exited %d: %s", code, stderr)
				}
				h.write(dropSettingsESConfig, jsonText(t, httpsBoxESConfig(t)), 0o640)
			} else {
				h = dropSettingsHost(t, c.older)
				backupDir = dropSettings(t, h).BackupDir
			}
			if c.edit != nil {
				c.edit(t, h, backupDir)
			}
			before := h.snapshot()
			stdout, stderr, code := h.run("put-back-identity-settings", "--backup-dir", backupDir)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "remote alpha ES upgrade refused: ") || !strings.Contains(stderr, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want a refusal with %q", code, stdout, stderr, c.want)
			}
			assertRestored(t, before, h.snapshot())
		})
	}
}

// The user identity helper writes es.json too. Without its lock, a name it
// revoked between this command's read and its write would be admitted again.
func TestRemoteAlphaUpgradeESDropRetiredSettingsHoldsTheUserIdentityLock(t *testing.T) {
	doc := httpsBoxESConfig(t)
	addRetiredRuntimeProfile(doc)
	config := jsonText(t, doc)

	t.Run("held by another run", func(t *testing.T) {
		for name, how := range map[string]int{"exclusive": syscall.LOCK_EX, "shared": syscall.LOCK_SH} {
			h := dropSettingsHost(t, config)
			fd, err := syscall.Open(h.path(dropSettingsLock), syscall.O_RDWR|syscall.O_CREAT, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Flock(fd, how|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			before := h.snapshot()
			_, stderr, code := h.run("drop-retired-settings")
			_, _, dryCode := h.run("drop-retired-settings", "--dry-run")
			_ = syscall.Close(fd)
			if code != 1 || !strings.Contains(stderr, "holds /"+dropSettingsLock+"; nothing was changed") {
				t.Errorf("%s: exit %d, stderr %q, want a refusal that names the lock", name, code, stderr)
			}
			if dryCode != 0 {
				t.Errorf("%s: --dry-run, which only reads, exited %d", name, dryCode)
			}
			assertRestored(t, before, h.snapshot())
			if dirs := backupDirs(t, h); len(dirs) != 0 {
				t.Errorf("%s: a refused run left backups: %v", name, dirs)
			}
		}
	})

	t.Run("held from the first read to the last write", func(t *testing.T) {
		h := dropSettingsHost(t, config)
		out := filepath.Join(t.TempDir(), "span.json")
		cmd := exec.Command("python3", "-I", "-c", lockSpanDriver, repoPath(upgradeESPython), h.path(dropSettingsLock), out,
			"--host-root", h.root, "drop-retired-settings")
		cmd.Dir, cmd.Env = h.state, h.environ()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the driver failed: %v\n%s", err, output)
		}
		want := `{"code": 0, "seen": [["es.json's first read", "held"], ["es.json's first write", "held"], ` +
			`["es.json's last write", "held"], ["the end of the run", "held"]]}`
		if got := mustRead(t, out); got != want {
			t.Fatalf("the driver saw\n%s\nwant\n%s", got, want)
		}
	})
}

// Without the lock, a name that the helper revoked between this command's read
// and its write would be admitted again.
func TestRemoteAlphaUpgradeESPutBackIdentitySettingsHoldsTheUserIdentityLock(t *testing.T) {
	doc := httpsBoxESConfig(t)
	addWorkloadIdentitySettings(doc)
	h := dropSettingsHost(t, jsonText(t, doc))
	backupDir := dropSettings(t, h).BackupDir

	fd, err := syscall.Open(h.path(dropSettingsLock), syscall.O_RDWR|syscall.O_CREAT, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	_, stderr, code := h.run("put-back-identity-settings", "--backup-dir", backupDir)
	_ = syscall.Close(fd)
	if code != 1 || !strings.Contains(stderr, "holds /"+dropSettingsLock+"; nothing was changed") {
		t.Errorf("held by another run: exit %d, stderr %q, want a refusal that names the lock", code, stderr)
	}
	assertRestored(t, before, h.snapshot())

	out := filepath.Join(t.TempDir(), "span.json")
	cmd := exec.Command("python3", "-I", "-c", lockSpanDriver, repoPath(upgradeESPython), h.path(dropSettingsLock), out,
		"--host-root", h.root, "put-back-identity-settings", "--backup-dir", backupDir)
	cmd.Dir, cmd.Env = h.state, h.environ()
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the driver failed: %v\n%s", err, output)
	}
	want := `{"code": 0, "seen": [["es.json's first read", "held"], ["es.json's first read", "held"], ` +
		`["es.json's first write", "held"], ["es.json's last write", "held"], ["the end of the run", "held"]]}`
	if got := mustRead(t, out); got != want {
		t.Fatalf("the driver saw\n%s\nwant\n%s", got, want)
	}
}

// rollback stops ES and Nomad, for a backup apply wrote. It refuses this
// command's backup before it stops anything.
func TestRemoteAlphaUpgradeESRollbackRefusesADropRetiredSettingsBackup(t *testing.T) {
	h := newUpgradeHost(t, buildESConfigCheck(t))
	report := dropSettings(t, h)
	h.clearCalls()
	before := h.snapshot()
	_, stderr, code := h.run("rollback", "--backup-dir", report.BackupDir)
	if code != 1 || !strings.Contains(stderr, "remote alpha ES upgrade refused: "+droppedBackupRefusal) {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	onlyReads(t, h, "a refused rollback")
	assertRestored(t, before, h.snapshot())
}

// Once es.json reaches Nomad over HTTPS, migrate-config changes nothing in it:
// it neither takes the retired settings out nor writes a grant the file does
// not have.
func TestRemoteAlphaUpgradeESMigrateConfigChangesNothingOnHTTPS(t *testing.T) {
	const noGrants = "es.json already reaches Nomad over HTTPS and has no workload grants, and this upgrade writes them only " +
		"when it moves es.json to HTTPS; the owner adds one by hand for a run that should have the network"
	const retired = "es.json still has retired settings; drop-retired-settings takes them out"
	for _, c := range []struct {
		name string
		edit func(doc map[string]any)
		want string
	}{
		{"no workload grants", func(map[string]any) {}, noGrants},
		{"the retired profile, no workload grants", addRetiredRuntimeProfile, retired},
		{"the retired profile's grants", func(doc map[string]any) {
			policy := exampleWorkloadGrantsFor(t, "operator/local", "service/control-plane")
			grants := policy["workload_grants"].(map[string]any)
			grants["rules"] = append(grants["rules"].([]any), retiredProfileGrant(grants["rules"].([]any)[0].(map[string]any)))
			doc["admission_policy"] = policy
		}, retired},
		{"the identity settings", addWorkloadIdentitySettings, retired},
		{"the owner's grant", func(doc map[string]any) { doc["admission_policy"] = exampleWorkloadGrantsFor(t, "user/claude") },
			"es.json already has an admission_policy other than the workload grants this upgrade writes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := httpsBoxESConfig(t)
			c.edit(doc)
			dir := t.TempDir()
			in, out := filepath.Join(dir, "es.json"), filepath.Join(dir, "new.json")
			writeJSONFile(t, in, doc)
			before := mustRead(t, in)
			stdout, stderr, code := runUpgradeESPython(t, "migrate-config", "--input", in, "--output", out, "--spki-sha256", upgradeTestPin)
			if code != 1 || stdout != "" || !strings.Contains(stderr, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want a refusal with %q", code, stdout, stderr, c.want)
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatalf("a refused migration wrote its output: %v", err)
			}
			if after := mustRead(t, in); !bytes.Equal([]byte(after), []byte(before)) {
				t.Fatal("the migration changed its input")
			}
		})
	}
}

// The upgrade takes the retired settings out itself, so where it starts it does
// not matter whether they are still there.
func TestRemoteAlphaUpgradeESCheckTakesAStartWithoutTheRetiredSettings(t *testing.T) {
	h := newUpgradeHost(t, buildESConfigCheck(t))
	dropSettings(t, h)
	report, stderr, code := h.check()
	if code != 0 || report["shape"] != "locked-http" || report["result"] != "ready" {
		t.Fatalf("exit %d, shape %v, result %v: %s", code, report["shape"], report["result"], stderr)
	}
	changes, _ := json.Marshal(report["es_config"].(map[string]any)["changes"])
	if want := `["nomad.base_url","nomad.server_name","nomad.root_ca_file","nomad.server_spki_sha256","admission_policy.workload_grants"]`; string(changes) != want {
		t.Fatalf("es.json changes %s, want %s", changes, want)
	}
}
