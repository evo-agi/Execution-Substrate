package scripts_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	dropSettingsESConfig = "etc/execution-substrate/es.json"
	dropSettingsLock     = "run/execution-substrate-remote-alpha-user-identity.lock"
	droppedConfig        = "execution.runtime_profiles.control_plane_normal_shell (removed)"
	droppedGrants        = "admission_policy.workload_grants.rules (grants for the retired profile removed)"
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
	h := &upgradeHost{t: t, root: t.TempDir(), state: t.TempDir(), bin: t.TempDir(), env: map[string]string{}}
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte(fakeSystemctl), 0o755); err != nil {
		t.Fatal(err)
	}
	h.mkdir("run", 0o755)
	h.mkdir("proc", 0o755)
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
// settings of the workload identity that all runs shared. It adds nothing, and
// every other grant stays, also one that current ES refuses: that one is the
// owner's to change.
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

			// The backup holds the old file, and restore puts it back.
			if dirs := backupDirs(t, h); len(dirs) != 1 || dirs[0] != report.BackupDir || !strings.HasSuffix(dirs[0], "-drop-retired-settings") {
				t.Fatalf("backups %v, reported %q", dirs, report.BackupDir)
			}
			for _, dir := range []string{filepath.Dir(report.BackupDir), report.BackupDir} {
				if mode := modeOf(t, dir); mode != 0o700 {
					t.Errorf("%s is %04o, want 0700", dir, mode)
				}
			}
			if _, stderr, code := h.run("restore", "--backup-dir", report.BackupDir); code != 0 {
				t.Fatalf("restore exited %d: %s", code, stderr)
			}
			if got := mustRead(t, h.path(dropSettingsESConfig)); got != old {
				t.Errorf("es.json after the restore:\n%s\nwant\n%s", got, old)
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

// The old es.json is that of an ES whose runs need the shared identity, so
// restore puts it back only while SPIRE is on.
func TestRemoteAlphaUpgradeESDropRetiredSettingsBackupNeedsSPIRE(t *testing.T) {
	doc := httpsBoxESConfig(t)
	addWorkloadIdentitySettings(doc)
	old := jsonText(t, doc)
	h := dropSettingsHost(t, old)
	backupDir := dropSettings(t, h).BackupDir
	h.spireOff()
	before := h.snapshot()
	if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 1 || !strings.Contains(stderr, "run sudo scripts/remote_alpha_identity_services.sh on --apply first; nothing was changed") {
		t.Fatalf("restore with SPIRE switched off: exit %d: %s", code, stderr)
	}
	assertRestored(t, before, h.snapshot())
	for _, unit := range identityServicesUnits {
		h.spireUnit(unit, "loaded", "active", "enabled")
	}
	if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 0 {
		t.Fatalf("restore with SPIRE on: exit %d: %s", code, stderr)
	}
	if got := mustRead(t, h.path(dropSettingsESConfig)); got != old {
		t.Fatalf("es.json after the restore:\n%s\nwant\n%s", got, old)
	}
}

// The backup is as old as the command. Once the owner has changed es.json since,
// restore refuses it: a network grant taken out would quietly be back. A file
// that only looks different holds no change to lose; one that is gone may have.
func TestRemoteAlphaUpgradeESDropRetiredSettingsBackupUndoesNoLaterChange(t *testing.T) {
	// config is what the command makes of es.json, with one later change. It
	// allows no user: a user name taken out has a refusal of its own.
	config := func(change func(doc map[string]any)) string {
		doc := httpsBoxESConfig(t)
		doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "service/control-plane"}}
		doc["admission_policy"] = exampleWorkloadGrantsFor(t, "operator/local")
		doc["a_switch"] = true
		change(doc)
		return jsonText(t, doc)
	}
	made := config(func(map[string]any) {})
	old := config(func(doc map[string]any) {
		addRetiredRuntimeProfile(doc)
		addWorkloadIdentitySettings(doc)
	})
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(made)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, now string
		refused   bool
	}{
		{"as the command left it", made, false},
		{"with other white space", compact.String(), false},
		{"with the keys in another order", strings.TrimSuffix(strings.Replace(made, "\n  \"a_switch\": true,", "", 1), "\n}\n") + ",\n  \"a_switch\": true\n}\n", false},
		{"already put back", old, false},
		{"gone", "", true},
		{"a grant taken out", config(func(doc map[string]any) {
			doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)["rules"] = []any{}
		}), true},
		{"an allowed caller taken out", config(func(doc map[string]any) {
			doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local"}}
		}), true},
		{"a setting added", config(func(doc map[string]any) { doc["added"] = "x" }), true},
		// Python takes these two for equal.
		{"true turned into 1", config(func(doc map[string]any) { doc["a_switch"] = 1 }), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := dropSettingsHost(t, old)
			backupDir := dropSettings(t, h).BackupDir
			if c.now == "" {
				if err := os.Remove(h.path(dropSettingsESConfig)); err != nil {
					t.Fatal(err)
				}
			} else {
				h.write(dropSettingsESConfig, c.now, 0o640)
			}
			if c.refused {
				// This refusal comes before the one for SPIRE, so that nobody
				// switches SPIRE on for a restore that then does not run.
				h.spireOff()
			}
			before := h.snapshot()
			_, stderr, code := h.run("restore", "--backup-dir", backupDir)
			if !c.refused {
				if code != 0 {
					t.Fatalf("exit %d: %s", code, stderr)
				}
				if got := mustRead(t, h.path(dropSettingsESConfig)); got != old {
					t.Fatalf("es.json after the restore:\n%s\nwant\n%s", got, old)
				}
				return
			}
			want := "/etc/execution-substrate/es.json is gone or has changed since drop-retired-settings made this backup, and the old file could undo a change, such as a network grant taken out; nothing was changed. " +
				"Only to go back to the ES from before that command: switch SPIRE on (sudo scripts/remote_alpha_identity_services.sh on --apply), make the same change in a copy of " +
				filepath.Join(backupDir, "files", "00-es.json") + " and install the copy by hand"
			if code != 1 || !strings.Contains(stderr, want) {
				t.Fatalf("exit %d: %s; want a refusal with %q", code, stderr, want)
			}
			assertRestored(t, before, h.snapshot())
		})
	}
}

// The command makes the same es.json of two old files that differ only in a
// retired setting, a network grant for a retired profile included. So once it
// has run again, only its last backup goes back.
func TestRemoteAlphaUpgradeESDropRetiredSettingsRestoresItsLastBackup(t *testing.T) {
	config := func(change func(doc map[string]any)) string {
		doc := httpsBoxESConfig(t)
		addRetiredRuntimeProfile(doc)
		change(doc)
		return jsonText(t, doc)
	}
	first := config(addWorkloadIdentitySettings)
	second := config(func(map[string]any) {})
	refusal := func(newest string) string {
		return newest + " is a newer backup of drop-retired-settings with another es.json, and this older one would undo what changed between them, such as a network grant taken out; nothing was changed. Restore the newer one"
	}
	// dropAgain runs the command on another es.json, one second or more after
	// the last time, because the second names the backup.
	dropAgain := func(t *testing.T, h *upgradeHost, last, now string) string {
		t.Helper()
		h.write(dropSettingsESConfig, now, 0o640)
		for start := time.Now(); time.Since(start) < 5*time.Second && filepath.Base(last)[:16] >= time.Now().UTC().Format("20060102T150405Z"); {
			time.Sleep(20 * time.Millisecond)
		}
		return dropSettings(t, h).BackupDir
	}
	refused := func(t *testing.T, h *upgradeHost, backupDir, want string) {
		t.Helper()
		before := h.snapshot()
		if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 1 || !strings.Contains(stderr, want) {
			t.Fatalf("exit %d: %s; want a refusal with %q", code, stderr, want)
		}
		assertRestored(t, before, h.snapshot())
	}
	restored := func(t *testing.T, h *upgradeHost, backupDir, want string) {
		t.Helper()
		if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 0 {
			t.Fatalf("restore exited %d: %s", code, stderr)
		}
		if got := mustRead(t, h.path(dropSettingsESConfig)); got != want {
			t.Fatalf("es.json after the restore:\n%s\nwant\n%s", got, want)
		}
	}

	t.Run("an older backup with another es.json", func(t *testing.T) {
		h := dropSettingsHost(t, first)
		older := dropSettings(t, h).BackupDir
		newest := dropAgain(t, h, older, second)
		refused(t, h, older, refusal(newest))
		restored(t, h, newest, second)
		refused(t, h, older, refusal(newest))
	})

	t.Run("an older backup with the same es.json", func(t *testing.T) {
		h := dropSettingsHost(t, first)
		older := dropSettings(t, h).BackupDir
		dropAgain(t, h, older, first)
		restored(t, h, older, first)
	})

	// The command changes es.json only once its backup has a manifest.
	t.Run("a newer folder that never became a backup", func(t *testing.T) {
		h := dropSettingsHost(t, first)
		backupDir := dropSettings(t, h).BackupDir
		h.mkdir("var/backups/execution-substrate-es-upgrade/99990101T000000Z-drop-retired-settings", 0o700)
		h.mkdir("var/backups/execution-substrate-es-upgrade/99990101T000000Z-other", 0o700)
		h.write("var/backups/execution-substrate-es-upgrade/99990101T000000Z-other/manifest.json", "{}", 0o600)
		restored(t, h, backupDir, first)
	})

	// restore takes the last name for the last backup, so a clock that was
	// turned back must not give a later backup an earlier name.
	t.Run("the clock is behind the last backup", func(t *testing.T) {
		h := dropSettingsHost(t, first)
		last := dropSettings(t, h).BackupDir
		future := filepath.Join(filepath.Dir(last), "99990101T000000Z-drop-retired-settings")
		if err := os.Rename(last, future); err != nil {
			t.Fatal(err)
		}
		h.write(dropSettingsESConfig, second, 0o640)
		before := h.snapshot()
		if _, stderr, code := h.run("drop-retired-settings"); code != 1 || !strings.Contains(stderr, "the clock is not past the last backup, "+future+"; nothing was changed. Set the clock right and run this again") {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		assertRestored(t, before, h.snapshot())
	})
}

// Any other backup is put back whatever changed since: undoing a change is what
// it is for.
func TestRemoteAlphaUpgradeESRestoreUndoesALaterChangeFromAnotherBackup(t *testing.T) {
	doc := httpsBoxESConfig(t)
	made := jsonText(t, doc)
	doc["added"] = true
	later := jsonText(t, doc)
	delete(doc, "added")
	addRetiredRuntimeProfile(doc)
	const other = "etc/execution-substrate/other.json"
	for _, c := range []struct {
		name, old string
		paths     []string
	}{
		{"es.json without a retired setting", made, []string{dropSettingsESConfig}},
		{"es.json beside another file", jsonText(t, doc), []string{dropSettingsESConfig, other}},
		{"another file", made, []string{other}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := dropSettingsHost(t, c.old)
			h.write(other, "old\n", 0o640)
			backupDir := h.path("var/backups/one")
			args := []string{"backup", "--backup-dir", backupDir}
			for _, path := range c.paths {
				args = append(args, "--path", h.path(path))
			}
			if _, stderr, code := h.run(args...); code != 0 {
				t.Fatalf("backup exited %d: %s", code, stderr)
			}
			h.write(dropSettingsESConfig, later, 0o640)
			h.write(other, "new\n", 0o640)
			if _, stderr, code := h.run("restore", "--backup-dir", backupDir); code != 0 {
				t.Fatalf("restore exited %d: %s", code, stderr)
			}
			for _, path := range c.paths {
				if got := mustRead(t, h.path(path)); got != map[string]string{dropSettingsESConfig: c.old, other: "old\n"}[path] {
					t.Errorf("%s after the restore:\n%s", path, got)
				}
			}
		})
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
	addRetiredRuntimeProfile(doc)
	h := dropSettingsHost(t, jsonText(t, doc))
	if err := os.Chown(h.path(dropSettingsESConfig), 1, 2); err != nil {
		t.Fatal(err)
	}
	dropSettings(t, h)
	info, err := os.Lstat(h.path(dropSettingsESConfig))
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); st.Uid != 1 || st.Gid != 2 || info.Mode() != 0o640 {
		t.Fatalf("es.json is %d:%d %v after the command, want 1:2 0640", st.Uid, st.Gid, info.Mode())
	}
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
		want := `{"code": 0, "seen": [["the profile's first read", "held"], ["the profile's first write", "held"], ` +
			`["the profile's last write", "held"], ["the end of the run", "held"]]}`
		if got := mustRead(t, out); got != want {
			t.Fatalf("the driver saw\n%s\nwant\n%s", got, want)
		}
	})
}

// rollback stops ES and Nomad, for a backup apply wrote. This command's backup
// holds only es.json, so rollback refuses it before it stops anything.
func TestRemoteAlphaUpgradeESRollbackRefusesADropRetiredSettingsBackup(t *testing.T) {
	h := newUpgradeHost(t, buildESConfigCheck(t))
	report := dropSettings(t, h)
	h.clearCalls()
	before := h.snapshot()
	_, stderr, code := h.run("rollback", "--backup-dir", report.BackupDir)
	if code != 1 || !strings.Contains(stderr, "remote alpha ES upgrade refused: the backup has no created.json, so apply did not write it; restore puts its files back") {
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
