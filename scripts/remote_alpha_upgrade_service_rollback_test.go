package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// What a rollback of ARS or EGS leaves behind when something else goes wrong
// with it: systemd refuses to start the service again, a file cannot be put
// back, or a service that asks it is down. A rollback that ends rolled_back
// left everything running that ran before the upgrade.

// killAt runs the upgrade with args and requires that it is killed at point.
func (h *agsHost) killAt(point string, args ...string) {
	h.t.Helper()
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_KILL_AT="+point)
	defer func() { h.env = h.env[:len(h.env)-1] }()
	if _, _, code := h.run(args...); code != -1 && code != 137 {
		h.t.Fatalf("%s was not killed at %s: exit %d", args[0], point, code)
	}
}

func (h *agsHost) runs(unit string) bool {
	h.t.Helper()
	_, err := os.Lstat(filepath.Join(h.state, "inactive-"+unit))
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	return err != nil
}

// requireNoTemporaryFile requires that no folder the upgrade writes in holds a
// temporary file of it.
func (h *agsHost) requireNoTemporaryFile() {
	h.t.Helper()
	for _, dir := range []string{"etc/execution-substrate", "usr/local/lib/execution-substrate/bin", arsUpgradeDropInDir} {
		entries, err := os.ReadDir(h.path(dir))
		if err != nil && !os.IsNotExist(err) {
			h.t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), "-upgrade.") {
				h.t.Fatalf("left %s/%s", dir, entry.Name())
			}
		}
	}
}

// systemd refuses to start a unit that started too often within its start
// limit, which a build that ends at each start uses up. The upgrade has it
// forget the earlier starts before each restart, whatever the limit is.
func TestServiceUpgradeRestartsAServiceThatUsedUpItsStarts(t *testing.T) {
	t.Parallel()
	arsChecker, egsChecker := buildConfigCheck(t, "arsconfigcheck"), buildConfigCheck(t, "egsconfigcheck")
	for _, service := range []string{"ars", "egs"} {
		t.Run(service+"/before the upgrade", func(t *testing.T) {
			t.Parallel()
			h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
			h.mark("limit-"+service, "")
			h.upgrade()
		})
		t.Run(service+"/a build that ends at each start", func(t *testing.T) {
			t.Parallel()
			h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
			oldConfig, oldBinary := h.read(h.config()), h.read(h.binary())
			h.mark("down-"+service+"-at-restart-1", "failed")
			h.mark("down-es-at-restart-1", "failed")
			report, stderr, code := h.apply()
			if code != 1 || report["result"] != "rolled_back" || !h.runs(service) || !h.runs("es") {
				t.Fatalf("apply: exit %d result %v, %s runs: %v, ES runs: %v\n%s", code, report["result"], service, h.runs(service), h.runs("es"), stderr)
			}
			if !strings.Contains(stderr, "/health as ready after the restart; result rolled_back; summary ") {
				t.Fatalf("apply's last line:\n%s", stderr)
			}
			if !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), oldBinary) {
				t.Fatalf("the files are not back")
			}
		})
		t.Run(service+"/before a rollback", func(t *testing.T) {
			t.Parallel()
			h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
			h.upgrade()
			h.mark("inactive-"+service, "failed")
			h.mark("limit-"+service, "")
			if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" || !h.runs(service) {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
		})
	}
}

// A rollback writes all it needs before it changes a file. Neither build of
// ARS starts with the other's ars.json, so a rollback that puts only one of the
// two back and restarts ARS would stop an ARS that ran.
func TestARSUpgradeRollbackThatCannotWriteChangesNothing(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	for _, point := range []string{"beside-written:ars", "copy-written:ars", "beside-written:ars.json", "copy-written:ars.json"} {
		_, name, _ := strings.Cut(point, ":")
		t.Run("rollback/"+point, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			h.upgrade()
			newConfig := h.read(h.config())
			dir := h.onlyBackup()
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT="+point)
			h.mark("calls.log", "")
			report, stderr, code := h.rollback(dir)
			path := map[string]string{"ars": h.binary(), "ars.json": h.config()}[name]
			shown := strings.TrimPrefix(dir, h.root)
			want := "remote alpha ARS upgrade: rollback result rollback_failed: cannot write the backup's copy of /" + path +
				" next to it: [Errno 28] No space left on device; ars was not restarted: `rollback --service ars --backup-dir " + shown +
				"` tries again, or, once the host is settled by hand, move " + shown + " out of /var/backups/execution-substrate-ars-upgrade\n"
			if code != 1 || report["result"] != "rollback_failed" || !strings.HasSuffix(stderr, want) {
				t.Fatalf("rollback: exit %d result %v\n%s\nwant %s", code, report["result"], stderr, want)
			}
			requireStrings(t, "rollback steps", stepNames(report["rollback_steps"]), []string{"write the backup's copies next to the files: failed"})
			if !bytes.Equal(h.read(h.binary()), newARSBuild) || !bytes.Equal(h.read(h.config()), newConfig) || string(h.read(arsUpgradeDropIn)) != arsDropInData {
				t.Fatalf("the rollback changed a file")
			}
			h.requireCalls()
			h.requireNoTemporaryFile()
			check, _, code := h.check()
			if code != 1 {
				t.Fatalf("check: exit %d", code)
			}
			requireProblem(t, check, "the last rollback of "+shown+" could not put everything back (rollback_failed)")
			h.env = h.env[:len(h.env)-1]
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("a second rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			h.requireOldARS(oldConfig)
		})
	}
	t.Run("apply's own rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("unhealthy-ars-after-restart-1", "")
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=copy-written:ars.json")
		report, stderr, code := h.apply()
		if code != 1 || report["result"] != "rollback_failed" ||
			!strings.Contains(stderr, "; result rollback_failed: cannot write the backup's copy of /"+h.config()+" next to it: ") {
			t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(h.binary()), newARSBuild) || !h.there(arsUpgradeDropIn) {
			t.Fatalf("the rollback changed a file")
		}
		h.requireCalls(arsReload, arsReset, arsRestart)
	})
}

// A file that holds its copy already needs no room and is not written again,
// unless its mode is another one.
func TestARSUpgradeRollbackWritesOnlyWhatIsNotBack(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	stopped := func(t *testing.T) (*agsHost, []byte) {
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.killAt("temp-written:ars", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		return h, oldConfig
	}
	t.Run("no room for the binary", func(t *testing.T) {
		t.Parallel()
		h, oldConfig := stopped(t)
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=beside-written:ars")
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireOldARS(oldConfig)
		h.requireNoTemporaryFile()
	})
	t.Run("the binary has another mode", func(t *testing.T) {
		t.Parallel()
		h, oldConfig := stopped(t)
		if err := os.Chmod(h.path(h.binary()), 0o700); err != nil {
			t.Fatal(err)
		}
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireOldARS(oldConfig)
		if mode := fileMode(t, h.path(h.binary())); mode != 0o755 {
			t.Fatalf("the binary's mode is %v", mode)
		}
	})
}

// A file that cannot be put back stops the ones after it, and ARS is restarted
// only with both the binary and ars.json back.
func TestARSUpgradeRollbackStopsAtAFileThatDoesNotGoBack(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	// inTheWay puts a folder where a file is, which no rename replaces.
	inTheWay := func(h *agsHost, rel string) {
		if err := os.Remove(h.path(rel)); err != nil {
			h.t.Fatal(err)
		}
		h.mkdir(rel, 0o755)
	}
	for _, tc := range []struct {
		name       string
		file       string
		binaryBack bool
		calls      []string
	}{
		{"the binary", "usr/local/lib/execution-substrate/bin/ars", false, []string{arsStop}},
		{"ars.json", "etc/execution-substrate/ars.json", true, []string{arsStop, arsStop}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			h.upgrade()
			newConfig := h.read(h.config())
			h.mark("calls.log", "")
			resume := h.pausedRun("copies-written", "rollback", "--backup-dir", h.onlyBackup())
			inTheWay(h, tc.file)
			out, code := resume()
			if code != 1 || !strings.Contains(out, "rollback result rollback_failed: [Errno 21] Is a directory: ") || !strings.Contains(out, "; ars is left stopped: ") {
				t.Fatalf("rollback: exit %d\n%s", code, out)
			}
			if tc.binaryBack {
				if !bytes.Equal(h.read(h.binary()), boxARSBuild) {
					t.Fatalf("the binary is not back")
				}
			} else if !bytes.Equal(h.read(h.config()), newConfig) {
				t.Fatalf("ars.json went back without the binary")
			}
			if !h.there(arsUpgradeDropIn) {
				t.Fatalf("the drop-in is gone")
			}
			h.requireCalls(tc.calls...)
			h.requireNoTemporaryFile()
		})
	}
	// The binary went back and the step failed after that, so ars.json follows
	// and ARS is restarted, but the rollback did not work.
	t.Run("a step that fails after the binary is back", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		dir := h.onlyBackup()
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=restored-ars")
		report, stderr, code := h.rollback(dir)
		if code != 1 || report["result"] != "rollback_failed" || report["rollback_failure"] != "[Errno 28] No space left on device" {
			t.Fatalf("rollback: exit %d result %v failure %v\n%s", code, report["result"], report["rollback_failure"], stderr)
		}
		h.requireOldARS(oldConfig)
	})
	t.Run("the binary is changed again as it goes back", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		newConfig := h.read(h.config())
		h.mark("calls.log", "")
		resume := h.pausedRun("restored-ars", "rollback", "--backup-dir", h.onlyBackup())
		h.write(h.binary(), newARSBuild, 0o755)
		out, code := resume()
		if code != 1 || !strings.Contains(out, "rollback result rollback_failed: /"+h.binary()+" does not match its backup after the restore; ars is left stopped: ") {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
		if !bytes.Equal(h.read(h.config()), newConfig) {
			t.Fatalf("ars.json went back without the binary")
		}
		h.requireCalls(arsStop)
	})
	// systemd still has the drop-in, which is gone: the files are back and ARS
	// runs, but the unit is not what it was.
	t.Run("systemd does not read the unit again", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		dir := h.onlyBackup()
		h.mark("fail-daemon-reload-once", "")
		report, stderr, code := h.rollback(dir)
		if code != 1 || report["result"] != "rollback_failed" || !strings.HasPrefix(fmt.Sprint(report["rollback_failure"]), "systemctl daemon-reload failed") {
			t.Fatalf("rollback: exit %d result %v failure %v\n%s", code, report["result"], report["rollback_failure"], stderr)
		}
		h.requireOldARS(oldConfig)
		if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("a second rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
	})
	t.Run("a kill before the first file", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		dir := h.onlyBackup()
		h.killAt("copies-written", "rollback", "--backup-dir", dir)
		if !bytes.Equal(h.read(h.binary()), newARSBuild) {
			t.Fatalf("the rollback changed the binary")
		}
		report, _, _ := h.check()
		requireProblem(t, report, "a rollback of "+strings.TrimPrefix(dir, h.root)+" did not finish")
		for _, name := range []string{"ars", "ars.json"} {
			requireProblem(t, report, "/."+name+".ars-upgrade.")
		}
		if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("a second rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireOldARS(oldConfig)
		h.requireNoTemporaryFile()
	})
	t.Run("a temporary file that cannot be removed", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		h.write(filepath.Dir(h.config())+"/.ars.json.ars-upgrade.0123", nil, 0o600)
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=removing-leftovers")
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || report["result"] != "rollback_failed" || !strings.Contains(stderr, "result rollback_failed: [Errno 28] No space left on device: ") {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireOldARS(oldConfig)
	})
	t.Run("a failure before the first file", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=copies-written")
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 1 || report["result"] != "rollback_failed" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireNoTemporaryFile()
	})
}

// The backup names the services that were ready before the upgrade. A rollback
// of an upgrade that was stopped halfway, when one of them is down, waits for
// it and starts it, and is not rolled_back without it.
func TestServiceUpgradeRollbackBringsBackWhatRanBeforeTheUpgrade(t *testing.T) {
	t.Parallel()
	arsChecker, egsChecker := buildConfigCheck(t, "arsconfigcheck"), buildConfigCheck(t, "egsconfigcheck")
	for service, point := range map[string]string{"ars": "temp-written:ars", "egs": "write-summary.json"} {
		for _, state := range []string{"failed", "inactive"} {
			for _, comesBack := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/%v", service, state, comesBack), func(t *testing.T) {
					t.Parallel()
					h := newARSOrEGSHost(t, service, arsChecker, egsChecker)
					h.killAt(point, "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
					for _, unit := range []string{service, "es"} {
						h.mark("inactive-"+unit, state)
						h.mark("limit-"+unit, "")
					}
					if !comesBack {
						h.mark("stays-down-es", "")
					}
					report, stderr, code := h.rollback(h.onlyBackup())
					if dependentReady(t, report["before"], "es") || !h.runs(service) || h.runs("es") != comesBack {
						t.Fatalf("before %v, %s runs: %v, ES runs: %v", report["before"], service, h.runs(service), h.runs("es"))
					}
					requireStrings(t, "started", stringsOf(report["after_rollback"].(map[string]any)["started"]), []string{"es"})
					want, wantCode := "rolled_back", 0
					if !comesBack {
						want, wantCode = "rolled_back_unhealthy", 1
						asks := map[string]string{"ars": "ags es", "egs": "es"}[service]
						if !strings.HasSuffix(stderr, "rollback result rolled_back_unhealthy: ES was ready before and is not now: run `systemctl reset-failed "+
							service+" "+asks+"`, then `systemctl restart "+service+"`, then `systemctl start "+asks+"`; if one stays down, `journalctl -u <its name>` says why\n") {
							t.Fatalf("the rollback's last line:\n%s", stderr)
						}
					}
					if code != wantCode || report["result"] != want {
						t.Fatalf("rollback: exit %d result %v, want %d %s\n%s", code, report["result"], wantCode, want, stderr)
					}
				})
			}
		}
	}
}

// ready_dependents names services that ask the upgraded one, in order. AGS,
// which nothing asks, has none, like the backups of the AGS upgrade tool this
// one replaced.
func TestServiceUpgradeRollbackReadsWhatWasReady(t *testing.T) {
	t.Parallel()
	const fields = "the backup manifest does not have exactly the fields "
	const notList = "the backup manifest's ready_dependents is not a list of ags, es in order"
	// record writes ready_dependents into the backup's manifest, or takes it
	// out for nil.
	record := func(t *testing.T, h *agsHost, value any) string {
		t.Helper()
		dir := h.onlyBackup()
		manifest := h.record(dir, "manifest.json")
		if value == nil {
			delete(manifest, "ready_dependents")
		} else {
			manifest["ready_dependents"] = value
		}
		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	t.Run("ars", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
		h.upgrade()
		for _, tc := range []struct {
			value any
			want  string
		}{
			{nil, fields},
			{"es", notList},
			{[]string{"es", "ags"}, notList},
			{[]string{"es", "es"}, notList},
			{[]string{"egs"}, notList},
			{[]any{map[string]any{}}, notList},
		} {
			dir := record(t, h, tc.value)
			before := h.tree()
			_, stderr, code := h.rollback(dir)
			if code != 1 || !strings.Contains(stderr, "refused: "+tc.want) {
				t.Fatalf("%v: exit %d\n%s\nwant %s", tc.value, code, stderr, tc.want)
			}
			requireSameTree(t, "a refused rollback", before, h.tree())
		}
		if report, stderr, code := h.rollback(record(t, h, []string{"es"})); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
	})
	t.Run("ags", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, buildConfigCheck(t, "agsconfigcheck"))
		h.upgrade()
		if _, there := h.record(h.onlyBackup(), "manifest.json")["ready_dependents"]; there {
			t.Fatalf("AGS's backup names dependents")
		}
		if _, stderr, code := h.rollback(record(t, h, []string{})); code != 1 || !strings.Contains(stderr, "refused: "+fields) {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		if report, stderr, code := h.rollback(record(t, h, nil)); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
	})
}

// A rollback puts back what apply changed and nothing else: a revocation
// written into egs.json after an upgrade of EGS, which leaves egs.json alone,
// stays, whether the upgrade ended or was stopped.
func TestServiceUpgradeRollbackLeavesWhatTheUpgradeDidNotChange(t *testing.T) {
	t.Parallel()
	arsChecker, egsChecker := buildConfigCheck(t, "arsconfigcheck"), buildConfigCheck(t, "egsconfigcheck")
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("egs.json, the upgrade stopped: %v", stopped), func(t *testing.T) {
			t.Parallel()
			h := newEGSHost(t, egsChecker)
			if stopped {
				h.killAt("write-summary.json", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			} else {
				h.upgrade()
			}
			revoked := bytes.Replace(h.read(h.config()), []byte(`"update_revision": 7`), []byte(`"update_revision": 8`), 1)
			if bytes.Equal(revoked, h.read(h.config())) {
				t.Fatalf("egs.json has no revision 7")
			}
			h.write(h.config(), revoked, 0o640)
			if stopped {
				report, _, _ := h.check()
				shown := strings.TrimPrefix(h.onlyBackup(), h.root)
				requireProblem(t, report, "its backup is "+shown+"; `rollback --service egs --backup-dir "+shown+"` puts that backup back")
			}
			report, stderr, code := h.rollback(h.onlyBackup())
			if code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			if !bytes.Equal(h.read(h.config()), revoked) || !bytes.Equal(h.read(h.binary()), boxEGSBuild) {
				t.Fatalf("the rollback did not leave egs.json alone and put the binary back")
			}
			if !strings.Contains(stderr, "putting back /usr/local/lib/execution-substrate/bin/egs from ") {
				t.Fatalf("the rollback did not say what it puts back:\n%s", stderr)
			}
		})
	}
	// An upgrade between two later builds of ARS writes the binary alone. The
	// service is then asked where the config it has now says.
	t.Run("ars.json and the drop-in", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, arsChecker)
		h.upgrade()
		later := stampedBinary("ars", "go1.26.12", arsLaterCommit, "false")
		h.write(h.binary(), later, 0o755)
		h.dropBackups()
		h.upgrade()
		changed := bytes.Replace(h.read(h.config()), []byte(`"port": 8442`), []byte(`"port": 9442`), 1)
		h.write(h.config(), changed, 0o640)
		h.mark("port-9442", "ars")
		if err := os.Remove(filepath.Join(h.state, "port-8442")); err != nil {
			t.Fatal(err)
		}
		h.dropIn("20-runtime-directory.conf", arsDropInData+"# a remark\n")
		dropIn := h.read(arsUpgradeDropIn)
		h.mark("calls.log", "")
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(h.config()), changed) || !bytes.Equal(h.read(arsUpgradeDropIn), dropIn) || !bytes.Equal(h.read(h.binary()), later) {
			t.Fatalf("the rollback did not leave ars.json and the drop-in alone and put the binary back")
		}
		h.requireCalls(joined([]string{arsStop, arsStop, arsReset, arsRestart}, esStartCalls)...)
	})
	t.Run("the binary", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, buildConfigCheck(t, "agsconfigcheck"))
		oldConfig := h.read(h.config())
		h.write(h.binary(), newAGSBuild, 0o755)
		h.upgrade()
		other := stampedBinary("ags", "go1.26.12", arsLaterCommit, "false")
		h.write(h.binary(), other, 0o755)
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 0 || report["result"] != "rolled_back" || report["restoring"] != nil {
			t.Fatalf("rollback: exit %d result %v restoring %v\n%s", code, report["result"], report["restoring"], stderr)
		}
		if !bytes.Equal(h.read(h.binary()), other) || !bytes.Equal(h.read(h.config()), oldConfig) {
			t.Fatalf("the rollback did not leave the binary alone and put ags.json back")
		}
	})
}

// The box's ags.json lists operator/local already, so an upgrade of AGS there
// changes the binary alone. The older AGS may still refuse what allow wrote
// into ags.json since, and would then stay down.
func TestServiceUpgradeRollbackOfAGSRefusesAChangedFile(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "agsconfigcheck")
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("the upgrade stopped: %v", stopped), func(t *testing.T) {
			t.Parallel()
			h := newAGSHost(t, checker)
			moved := bytes.Replace(h.read(h.config()), []byte(`"operator"`), []byte(`"operator/local"`), 1)
			h.write(h.config(), moved, 0o640)
			if stopped {
				h.killAt("write-summary.json", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			} else {
				h.upgrade()
			}
			if !bytes.Equal(h.read(h.config()), moved) {
				t.Fatalf("the upgrade changed ags.json")
			}
			allowed := bytes.Replace(moved, []byte(`"operator/local"`), []byte(`"operator/local", "user/claude"`), 1)
			h.write(h.config(), allowed, 0o640)
			const stale = "/etc/execution-substrate/ags.json is neither what this backup's apply wrote nor what it replaced"
			if stopped {
				report, _, _ := h.check()
				requireProblem(t, report, stale+", so a rollback refuses it: ")
			}
			before := h.tree()
			if _, stderr, code := h.rollback(h.onlyBackup()); code != 1 || !strings.Contains(stderr, " refused: "+stale+"; ") {
				t.Fatalf("rollback: exit %d\n%s", code, stderr)
			}
			requireSameTree(t, "a refused rollback", before, h.tree())
			// With ags.json as it was, the binary goes back.
			h.write(h.config(), moved, 0o640)
			if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" || !bytes.Equal(h.read(h.binary()), boxAGSBuild) {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
		})
	}
	t.Run("the binary changed", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, checker)
		h.upgrade()
		h.write(h.binary(), stampedBinary("ags", "go1.26.12", arsLaterCommit, "false"), 0o755)
		before := h.tree()
		if _, stderr, code := h.rollback(h.onlyBackup()); code != 1 || !strings.Contains(stderr, " refused: /usr/local/lib/execution-substrate/bin/ags is neither ") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
}

// A config that apply did change and something else changed since is not put
// back, and the advice is to make the later change again, not to lose it.
func TestServiceUpgradeRollbackAdviceKeepsALaterChange(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
	h.killAt("write-summary.json", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	h.write(h.config(), append(h.read(h.config()), '\n'), 0o640)
	dir := h.onlyBackup()
	shown := strings.TrimPrefix(dir, h.root)
	byHand := func(dir string) string {
		return "note what changed in each such file since, put the backup's copy (in " + dir + ") back by hand, or remove the file where " +
			"the backup has none, roll back again, and then make that change again"
	}
	report, _, _ := h.check()
	requireProblem(t, report, "/etc/execution-substrate/ars.json is neither what this backup's apply wrote nor what it replaced, so a rollback refuses it: "+
		byHand(shown)+"; `rollback --service ars --backup-dir "+shown+"` puts that backup back")
	before := h.tree()
	if _, stderr, code := h.rollback(dir); code != 1 || !strings.Contains(stderr, "; an upgrade of this backup did not finish and a file changed since: "+byHand(dir)+"\n") {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

// The config check's folder holds a copy of egs.json or ags.json, with the
// private key. A signal ends check and apply only once it is removed, and one
// that stayed is named until someone removes it.
func TestServiceUpgradeLeavesNoCopyOfTheConfig(t *testing.T) {
	t.Parallel()
	egsChecker := buildConfigCheck(t, "egsconfigcheck")
	folders := func(t *testing.T, h *agsHost) []string {
		t.Helper()
		var out []string
		for _, dir := range []string{"run", "usr/local/lib/execution-substrate"} {
			found, err := filepath.Glob(filepath.Join(h.path(dir), "execution-substrate-egs-upgrade-check.*"))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, found...)
		}
		return out
	}
	args := func(h *agsHost, command string) []string {
		return []string{command, "--payload", h.payload, "--commit", agsUpgradeCommit}
	}
	left := func(folder string) string {
		return folder + " was left by a config check of this upgrade and may hold a copy of egs.json: remove it with `rm -r " + folder + "`"
	}
	for _, command := range []string{"check", "apply"} {
		for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT} {
			t.Run(command+"/"+sig.String(), func(t *testing.T) {
				t.Parallel()
				h := newEGSHost(t, egsChecker)
				before := h.tree()
				process, resume := h.pausedProcess("config-check-written", args(h, command)...)
				if len(folders(t, h)) != 2 {
					t.Fatalf("the config check has the folders %v, want two", folders(t, h))
				}
				if err := process.Signal(sig); err != nil {
					t.Fatal(err)
				}
				out, code := resume()
				name := map[syscall.Signal]string{syscall.SIGHUP: "SIGHUP", syscall.SIGTERM: "SIGTERM", syscall.SIGINT: "SIGINT", syscall.SIGQUIT: "SIGQUIT"}[sig]
				if code != 1 || !strings.HasSuffix(out, "remote alpha EGS upgrade refused: "+name+" received before any change; nothing was changed\n") {
					t.Fatalf("%s: exit %d\n%s", command, code, out)
				}
				requireSameTree(t, command, before, h.tree())
			})
		}
	}
	t.Run("a killed check", func(t *testing.T) {
		t.Parallel()
		h := newEGSHost(t, egsChecker)
		h.killAt("config-check-written", args(h, "check")...)
		stayed := folders(t, h)
		if len(stayed) != 2 {
			t.Fatalf("a kill left %v, want two folders", stayed)
		}
		var want []string
		for _, folder := range stayed {
			want = append(want, left(strings.TrimPrefix(folder, h.root)))
		}
		for _, run := range []func() (map[string]any, string, int){func() (map[string]any, string, int) { return h.check() }, h.apply} {
			report, _, code := run()
			if code != 1 {
				t.Fatalf("exit %d with a folder left", code)
			}
			requireStrings(t, "problems", problemsOf(report), want)
		}
		// Those of a check that runs are not left.
		for _, folder := range stayed {
			if err := os.RemoveAll(folder); err != nil {
				t.Fatal(err)
			}
		}
		resume := h.pausedRun("config-check-written", args(h, "check")...)
		h.requireCheck("ready")
		if out, code := resume(); code != 0 {
			t.Fatalf("the paused check: exit %d\n%s", code, out)
		}
	})
	t.Run("something else of that name", func(t *testing.T) {
		t.Parallel()
		h := newEGSHost(t, egsChecker)
		h.write("run/execution-substrate-egs-upgrade-check.x", nil, 0o600)
		h.write("run/execution-substrate-ars-upgrade-check.x", nil, 0o600)
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check: exit %d", code)
		}
		requireStrings(t, "problems", problemsOf(report), []string{left("/run/execution-substrate-egs-upgrade-check.x")})
	})
	t.Run("folders that cannot be removed", func(t *testing.T) {
		t.Parallel()
		h := newEGSHost(t, egsChecker)
		oldConfig := h.read(h.config())
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=config-check-cleanup")
		report, _, code := h.apply()
		stayed := folders(t, h)
		if code != 1 || len(stayed) != 2 {
			t.Fatalf("apply: exit %d, left %v", code, stayed)
		}
		requireStrings(t, "problems", problemsOf(report), []string{left(strings.TrimPrefix(stayed[0], h.root)), left(strings.TrimPrefix(stayed[1], h.root))})
		h.requireOldEGS(oldConfig)
		h.requireCalls()
	})
}

// The files are back, and yet the rollback did not bring the old build back up
// or cannot tell: the last line says why.
func TestServiceUpgradeRollbackThatCannotTellWhatRuns(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "egsconfigcheck")
	const advice = ": run `systemctl reset-failed egs es`, then `systemctl restart egs`, then `systemctl start es`; if one stays down, `journalctl -u <its name>` says why\n"
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		wrong   string
		waited  bool
	}{
		// The EGS that answers may still be the new build.
		{"systemd does not restart EGS, which runs", func(h *agsHost) { h.mark("refuse-restart-egs-once", "") },
			"systemctl restart egs failed: Failed to restart egs.service: Connection timed out", true},
		{"es.json does not say how to ask EGS", func(h *agsHost) {
			h.editES(func(doc map[string]any) { delete(doc["dependencies"].(map[string]any), "execution_governance") })
		}, "es.json has no dependencies.execution_governance, which says how ES asks EGS", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newEGSHost(t, checker)
			oldBinary := h.read(h.binary())
			h.upgrade()
			tc.prepare(h)
			report, stderr, code := h.rollback(h.onlyBackup())
			if code != 1 || report["result"] != "rolled_back_unhealthy" || !h.runs("egs") || !bytes.Equal(h.read(h.binary()), oldBinary) {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			// One that did not restart is waited for all the same.
			if _, waited := report["after_rollback"]; waited != tc.waited {
				t.Fatalf("the rollback saw %v after the restart, want an answer %t", report["after_rollback"], tc.waited)
			}
			if !strings.HasSuffix(stderr, "rollback result rolled_back_unhealthy: "+tc.wrong+advice) {
				t.Fatalf("the rollback's last line:\n%s\nwant %s%s", stderr, tc.wrong, advice)
			}
		})
	}
}

// Each program the upgrade runs ends, with all it started, once it takes too
// long or prints too much.
func TestServiceUpgradeEndsAProgramThatHangsOrPrintsTooMuch(t *testing.T) {
	t.Parallel()
	const tooMuch, tooLong = "bash printed more than 4194304 bytes", "did not finish within "
	for _, tc := range []struct{ name, script, timeout, want string }{
		{"output without end", "yes", "60", tooMuch},
		{"errors without end", "yes >&2", "60", tooMuch},
		{"no output", "sleep 300", "1", tooLong},
		{"closed output", "exec >&- 2>&-; sleep 300", "1", tooLong},
		{"output held by a program it started", "sleep 300 & exit 0", "1", tooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			group := filepath.Join(t.TempDir(), "group")
			cmd := exec.Command("python3", "-I", "-c", `
import importlib.util, subprocess, sys, time
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
try:
    print(upgrade.run(["/bin/bash", "-c", 'echo $$ > "$0"; ' + sys.argv[3], sys.argv[2]], timeout=int(sys.argv[4])))
except upgrade.Refusal as exc:
    print(exc)
group = open(sys.argv[2]).read().strip()
deadline = time.monotonic() + 20
while True:
    rows = [row.split() for row in subprocess.run(["ps", "-A", "-o", "pgid=,stat="], capture_output=True, text=True, check=True).stdout.splitlines()]
    # A zombie has ended, and waits for its parent to notice.
    if not any(row[0] == group and row[1][0] != "Z" for row in rows):
        break
    if time.monotonic() > deadline:
        sys.exit("the program or one it started still runs")
    time.sleep(0.1)
`, repoPath("scripts/internal/remote_alpha_upgrade_service.py"), group, tc.script, tc.timeout)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("%v\n%s\nwant %s", err, out, tc.want)
			}
		})
	}
}

const (
	arsFailedSyncRecord  = `{"boot_id":"x"}`
	arsFailedSyncProblem = "ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots"
)

// startES starts ES as an operator or another tool would.
func (h *agsHost) startES() {
	h.t.Helper()
	cmd := exec.Command(filepath.Join(h.bin, "systemctl"), "--no-block", "start", "es")
	cmd.Dir = h.state
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("start es: %v\n%s", err, out)
	}
}

// Red-team finding RT-8. ES requires ARS, so whatever starts ES starts ARS too,
// also the older ARS that a rollback put back after a failed sync, which does
// not know that it must not write before the reboot.
func TestServiceUpgradeRT8NothingStartsARSAfterAFailedSync(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags", "egs"} {
		t.Run(service+" waits for the reboot", func(t *testing.T) {
			t.Parallel()
			var h *agsHost
			switch checker := buildConfigCheck(t, service+"configcheck"); service {
			case "ars":
				h = newARSHost(t, checker)
			case "ags":
				h = newAGSHost(t, checker)
			case "egs":
				h = newEGSHost(t, checker)
			}
			h.upgrade()
			dir := h.onlyBackup()
			if service != "ars" {
				h.mkdir("run/ars", 0o700)
			}
			h.write(arsRuntimeRecord, []byte(arsFailedSyncRecord), 0o600)
			h.mark("calls.log", "")
			before := h.tree()
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check: exit %d", code)
			}
			requireStrings(t, "problems", problemsOf(report), []string{arsFailedSyncProblem + ": reboot the host first"})
			if report, stderr, code := h.apply(); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: 1 problem(s); nothing was changed\n") {
				t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
			}
			_, stderr, code := h.rollback(dir)
			if code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+arsFailedSyncProblem+": reboot the host first; nothing was changed\n") {
				t.Fatalf("rollback: exit %d\n%s", code, stderr)
			}
			h.requireCalls()
			requireSameTree(t, "check, apply and rollback", before, h.tree())
			h.reboot()
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
			}
		})
	}
	checker := buildConfigCheck(t, "arsconfigcheck")
	t.Run("ES does not start it", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("sync-fails-at-stop", arsFailedSyncRecord)
		// The folder is there already when the unit has another drop-in there.
		if err := os.MkdirAll(h.path(filepath.Dir(arsHold)), 0o755); err != nil {
			t.Fatal(err)
		}
		h.write(filepath.Dir(arsHold)+"/50-other.conf", []byte("[Service]\nCPUWeight=50\n"), 0o644)
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 1 || report["result"] != "rolled_back_reboot" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		const want = "# A sync of ARS's storage failed, and this build of ARS would write again before the\n" +
			"# host reboots. The service upgrade wrote this file, and the reboot removes it.\n" +
			arsHoldSetting
		if got := string(h.read(arsHold)); got != want || fileMode(t, h.path(arsHold)) != 0o644 {
			t.Fatalf("the drop-in for systemd is %q, mode %v; want %q", got, fileMode(t, h.path(arsHold)), want)
		}
		h.startES()
		if h.runs("ars") || h.runs("es") {
			t.Fatalf("after a start of ES, ARS runs: %v, ES runs: %v", h.runs("ars"), h.runs("es"))
		}
		h.reboot()
		h.startES()
		if !h.runs("ars") || !h.runs("es") {
			t.Fatalf("after the reboot, ARS runs: %v, ES runs: %v", h.runs("ars"), h.runs("es"))
		}
	})
	// systemd goes on with a start it was asked for before it read the drop-in,
	// so ARS is stopped once more after that.
	t.Run("a start right after the stop", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("sync-fails-at-stop", arsFailedSyncRecord)
		h.mark("starts-again-after-stop-once", "")
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 1 || report["result"] != "rolled_back_reboot" || h.runs("ars") || h.runs("es") {
			t.Fatalf("rollback: exit %d result %v, ARS runs: %v, ES runs: %v\n%s", code, report["result"], h.runs("ars"), h.runs("es"), stderr)
		}
		if atStop, err := os.ReadFile(filepath.Join(h.state, "ars-at-stop")); err != nil || !bytes.Equal(atStop, newARSBuild) {
			t.Fatalf("the older build was there before the last stop (%v)", err)
		}
	})
	// A sync can also fail in an ARS that someone starts after the record was
	// read, while the newer build is still there. ARS is stopped and the record
	// read again before ars.json goes back, since the older build could start
	// from then on.
	t.Run("a start right after the stop, and then a failed sync", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		newConfig := h.read(h.config())
		h.mark("starts-again-after-stop-once", arsFailedSyncRecord)
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || report["result"] != "rolled_back_reboot" || h.runs("ars") || h.runs("es") {
			t.Fatalf("rollback: exit %d result %v, ARS runs: %v, ES runs: %v\n%s", code, report["result"], h.runs("ars"), h.runs("es"), stderr)
		}
		requireStrings(t, "the first rollback steps", stepNames(report["rollback_steps"])[:6], []string{
			"write the backup's copies next to the files: done",
			"stop ars: done",
			"restore /" + h.binary() + ": done",
			"stop ars again: done",
			"keep ars stopped until the host reboots: done",
			"restore /" + h.config() + ": done",
		})
		if atStop, err := os.ReadFile(filepath.Join(h.state, "ars.json-at-stop")); err != nil || !bytes.Equal(atStop, newConfig) {
			t.Fatalf("the older ars.json was there before the last stop (%v)", err)
		}
		h.startES()
		if h.runs("ars") || h.runs("es") {
			t.Fatalf("after a start of ES, ARS runs: %v, ES runs: %v", h.runs("ars"), h.runs("es"))
		}
		h.reboot()
		h.startES()
		if !h.runs("ars") {
			t.Fatalf("ARS does not run after the reboot")
		}
		h.requireOldARS(oldConfig)
	})
	// The older build does not go back while systemd could start it.
	for name, prepare := range map[string]func(h *agsHost){
		"systemd does not read the drop-in":   func(h *agsHost) { h.mark("ignores-run", "") },
		"systemd does not reload":             func(h *agsHost) { h.mark("fail-daemon-reload-once", "") },
		"the drop-in's folder cannot be made": func(h *agsHost) { h.write("run/systemd", nil, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			h.upgrade()
			dir := h.onlyBackup()
			newConfig := h.read(h.config())
			h.mark("sync-fails-at-stop", arsFailedSyncRecord)
			prepare(h)
			report, stderr, code := h.rollback(dir)
			if code != 1 || report["result"] != "rollback_failed" || !strings.Contains(stderr, "; ars is left stopped; "+arsFailedSyncProblem+": reboot the host now, then `rollback ") {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			if !bytes.Equal(h.read(h.binary()), newARSBuild) || !bytes.Equal(h.read(h.config()), newConfig) || !h.there(arsUpgradeDropIn) {
				t.Fatalf("the rollback changed a file")
			}
			h.requireNoTemporaryFile()
			for _, name := range []string{"sync-fails-at-stop", "ignores-run"} {
				if err := os.RemoveAll(filepath.Join(h.state, name)); err != nil {
					t.Fatal(err)
				}
			}
			h.reboot()
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
			}
			h.requireOldARS(oldConfig)
		})
	}
}

// Red-team finding RT-9. systemd starts a service that ended again by itself.
// Were the files of an ARS that keeps ending back before it is stopped, that
// would start the older build.
func TestARSUpgradeRT9RollbackStopsARSBeforeItsFilesChange(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	for name, record := range map[string]string{"no failed sync": "", "a failed sync": arsFailedSyncRecord} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			h.mark("unhealthy-ars-after-restart-1", "")
			if record != "" {
				h.mark("failed-sync", record)
			}
			report, stderr, code := h.apply()
			if want := map[string]string{"": "rolled_back", arsFailedSyncRecord: "rolled_back_reboot"}[record]; code != 1 || report["result"] != want {
				t.Fatalf("apply: exit %d result %v, want %s\n%s", code, report["result"], want, stderr)
			}
			atStop, err := os.ReadFile(filepath.Join(h.state, "ars-at-first-stop"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(atStop, newARSBuild) || !bytes.Equal(h.read(h.binary()), boxARSBuild) {
				t.Fatalf("the older build was there before ARS was stopped, or is not there now")
			}
			steps := []string{"write the backup's copies next to the files: done", "stop ars: done"}
			requireStrings(t, "the first rollback steps", stepNames(report["rollback_steps"])[:2], steps)
		})
	}
}

// Red-team finding RT-10. A stop that failed or took too long may still end
// ARS, and its last sync may fail after the look at its record.
func TestARSUpgradeRT10RollbackDoesNotRestartAnARSThatDidNotStop(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.upgrade()
	dir := h.onlyBackup()
	newConfig := h.read(h.config())
	h.mark("fail-stop-ars-once", "")
	h.mark("calls.log", "")
	report, stderr, code := h.rollback(dir)
	if code != 1 || report["result"] != "rollback_failed" ||
		!strings.Contains(stderr, "result rollback_failed: systemctl stop ars failed: Job for ars.service canceled; ars was not restarted: `rollback ") {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireCalls(arsStop)
	if !bytes.Equal(h.read(h.binary()), newARSBuild) || !bytes.Equal(h.read(h.config()), newConfig) || !h.there(arsUpgradeDropIn) {
		t.Fatalf("the rollback changed a file")
	}
	h.requireNoTemporaryFile()
	if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("a second rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireOldARS(oldConfig)
}

// The same for the stop once the binary is back: ars.json stays, so that the
// older build does not start. An upgrade from a build that has the runtime
// folder already changed the binary alone; ARS is not restarted then either.
func TestARSUpgradeRT10RollbackDoesNotGoOnWhenTheSecondStopFails(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	for _, tc := range []struct {
		name  string
		later bool
	}{{"the binary, ars.json and the drop-in", false}, {"the binary alone", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			if tc.later {
				h.upgrade()
				h.write(h.binary(), stampedBinary("ars", "go1.26.12", arsLaterCommit, "false"), 0o755)
				h.dropBackups()
			}
			oldBinary, oldConfig := h.read(h.binary()), h.read(h.config())
			h.upgrade()
			dir, newConfig := h.onlyBackup(), h.read(h.config())
			h.mark("calls.log", "")
			resume := h.pausedRun("restored-ars", "rollback", "--backup-dir", dir)
			h.mark("fail-stop-ars-once", "")
			out, code := resume()
			if code != 1 || !strings.Contains(out, "rollback result rollback_failed: systemctl stop ars failed: Job for ars.service canceled; ars was not restarted: `rollback ") {
				t.Fatalf("rollback: exit %d\n%s", code, out)
			}
			h.requireCalls(arsStop, arsStop)
			if !bytes.Equal(h.read(h.binary()), oldBinary) || !bytes.Equal(h.read(h.config()), newConfig) || !h.there(arsUpgradeDropIn) {
				t.Fatalf("the rollback went on after the binary")
			}
			h.requireNoTemporaryFile()
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("a second rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			if !bytes.Equal(h.read(h.config()), oldConfig) || h.there(arsUpgradeDropIn) != tc.later || !h.runs("ars") {
				t.Fatalf("the second rollback did not put everything back")
			}
		})
	}
}
