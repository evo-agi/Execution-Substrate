package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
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
	arsChecker, egsChecker := buildConfigCheckBeforePathRule(t, "arsconfigcheck"), buildConfigCheckBeforePathRule(t, "egsconfigcheck")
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
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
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
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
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

// While apply waits for the service, a file can change by hand. Apply fails
// and its own rollback puts the backup back, keeping a copy of what it
// replaces in the backup folder and naming both in the report and on stderr.
func TestServiceUpgradeApplyRollbackKeepsAChangedFile(t *testing.T) {
	t.Parallel()
	editedConfig := func(h *agsHost) []byte {
		before := h.read(h.config())
		edited := bytes.Replace(before, []byte(`"operator/local"`), []byte(`"operator/local", "service/by-hand"`), 1)
		if bytes.Equal(edited, before) {
			h.t.Fatalf("%s has no operator/local entry to edit", h.config())
		}
		h.write(h.config(), edited, 0o640)
		return edited
	}
	unhealthy := func(service string) string {
		if service == "ags" {
			return "unhealthy-after-restart-1"
		}
		return "unhealthy-" + service + "-after-restart-1"
	}
	pauseCurl := func(h *agsHost) {
		h.t.Helper()
		original, err := os.ReadFile(filepath.Join(h.bin, "curl"))
		if err != nil {
			h.t.Fatal(err)
		}
		h.tool("curl.real", string(original))
		h.tool("curl", fmt.Sprintf(`#!/usr/bin/env bash
set -u
s=%q
if [[ ! -e "$s/health-paused" ]] && grep -q '^systemctl restart %s$' "$s/calls.log" 2>/dev/null; then
  : > "$s/health-paused"
  for _ in $(seq 3000); do
    [[ -e "$s/release-health" ]] && break
    [[ -d "$s" ]] || exit 1
    sleep 0.02
  done
fi
exec "$0.real" "$@"
`, h.state, h.service))
	}
	runWhileWaiting := func(h *agsHost, act func(h *agsHost)) (string, int) {
		h.t.Helper()
		cmd := h.command("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			h.t.Fatal(err)
		}
		finished := false
		defer func() {
			if !finished {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		marker := filepath.Join(h.state, "health-paused")
		deadline := time.Now().Add(60 * time.Second)
		for {
			if _, err := os.Lstat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				h.t.Fatalf("apply did not reach its wait for %s:\n%s", h.service, out.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		act(h)
		if err := os.WriteFile(filepath.Join(h.state, "release-health"), nil, 0o644); err != nil {
			h.t.Fatal(err)
		}
		err := cmd.Wait()
		finished = true
		code := 0
		if err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				h.t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		h.noKey("output of apply", out.String())
		return out.String(), code
	}
	const configMaxBytes = 1 << 20
	for _, tc := range []struct {
		name      string
		service   string
		change    func(h *agsHost) []byte // the kept bytes, or nil when no copy is kept
		wantEntry bool
		problem   string // expected problem when copy is null; "{path}" is the config path
		verify    func(t *testing.T, h *agsHost)
	}{
		{"ags.json", "ags", editedConfig, true, "", nil},
		{"ars.json", "ars", editedConfig, true, "", nil},
		{"nothing changed", "ags", func(h *agsHost) []byte {
			return nil
		}, false, "", nil},
		{"an empty ags.json", "ags", func(h *agsHost) []byte {
			h.write(h.config(), nil, 0o640)
			return []byte{}
		}, true, "", nil},
		{"ags.json replaced by a symbolic link", "ags", func(h *agsHost) []byte {
			h.write("etc/by-hand", []byte("by hand\n"), 0o640)
			if err := os.Remove(h.path(h.config())); err != nil {
				h.t.Fatal(err)
			}
			if err := os.Symlink("by-hand", h.path(h.config())); err != nil {
				h.t.Fatal(err)
			}
			return nil
		}, true, "{path} is a symbolic link", func(t *testing.T, h *agsHost) {
			if got := h.read("etc/by-hand"); !bytes.Equal(got, []byte("by hand\n")) {
				t.Fatalf("the link's target holds %q, want it unchanged", got)
			}
		}},
		{"a config larger than the limit", "ags", func(h *agsHost) []byte {
			h.write(h.config(), bytes.Repeat([]byte("x"), configMaxBytes+1), 0o640)
			return nil
		}, true, fmt.Sprintf("{path} is larger than %d bytes", configMaxBytes), nil},
		{"a deleted config", "ags", func(h *agsHost) []byte {
			if err := os.Remove(h.path(h.config())); err != nil {
				h.t.Fatal(err)
			}
			return nil
		}, true, "it was gone", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, tc.service, buildConfigCheckBeforePathRule(t, tc.service+"configcheck"))
			oldConfig := h.read(h.config())
			pauseCurl(h)
			h.mark(unhealthy(tc.service), "")
			var changed []byte
			out, code := runWhileWaiting(h, func(h *agsHost) {
				changed = tc.change(h)
			})
			if code != 1 {
				t.Fatalf("apply: exit %d\n%s", code, out)
			}
			dir := h.onlyBackup()
			summary := h.record(dir, "summary.json")
			if summary["result"] != "rolled_back" ||
				!strings.Contains(fmt.Sprint(summary["failure"]), "does not run and answer /health as ready") {
				t.Fatalf("apply: result %v failure %v\n%s", summary["result"], summary["failure"], out)
			}
			if !bytes.Equal(h.read(h.config()), oldConfig) {
				t.Fatal("the rollback did not put the old config back")
			}
			if tc.verify != nil {
				tc.verify(t, h)
			}
			kept, hasKept := summary["replaced_files_kept"]
			path := "/" + h.config()
			if !tc.wantEntry {
				if hasKept {
					t.Fatalf("the report named kept files %v, want none", kept)
				}
				for _, phrase := range []string{path + " changed after apply wrote it",
					path + " was gone when the rollback put it back"} {
					if strings.Contains(out, phrase) {
						t.Fatalf("apply said %q when nothing changed:\n%s", phrase, out)
					}
				}
				return
			}
			if changed == nil {
				problem := strings.ReplaceAll(tc.problem, "{path}", path)
				wantLine := fmt.Sprintf("%s changed after apply wrote it and could not be copied (%s); the rollback replaces it",
					path, problem)
				if problem == "it was gone" {
					wantLine = path + " was gone when the rollback put it back"
				}
				if !strings.Contains(out, wantLine) {
					t.Fatalf("apply did not name %s on stderr:\n%s", wantLine, out)
				}
				list, ok := kept.([]any)
				if !ok || len(list) != 1 {
					t.Fatalf("the report names kept files %v, want one", kept)
				}
				item, ok := list[0].(map[string]any)
				if !ok || item["path"] != path || item["copy"] != nil || item["problem"] != problem {
					t.Fatalf("the report names %v, want %s with copy null and problem %q", item, path, problem)
				}
				copyPath := filepath.Join(dir, tc.service+".replaced-apply.json")
				if _, err := os.Lstat(copyPath); !os.IsNotExist(err) {
					t.Fatalf("the rollback left a copy %s (%v)", copyPath, err)
				}
				return
			}
			copyPath := filepath.Join(dir, tc.service+".replaced-apply.json")
			if !strings.Contains(out, path+" changed after apply wrote it; kept its copy as "+copyPath) {
				t.Fatalf("apply did not name the file and its copy on stderr:\n%s", out)
			}
			data, err := os.ReadFile(copyPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, changed) {
				t.Fatalf("the kept copy holds %q, want %q", data, changed)
			}
			st, err := os.Lstat(copyPath)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("the kept copy has mode %v, want 0600", st.Mode().Perm())
			}
			list, ok := kept.([]any)
			if !ok || len(list) != 1 {
				t.Fatalf("the report names kept files %v, want one", kept)
			}
			item, ok := list[0].(map[string]any)
			if !ok || item["path"] != path || item["copy"] != copyPath {
				t.Fatalf("the report names %v, want %s kept as %s", kept, path, copyPath)
			}
		})
	}
	t.Run("the binary and the config", func(t *testing.T) {
		t.Parallel()
		h := newHostOf(t, "ags", buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
		oldConfig, oldBinary := h.read(h.config()), h.read(h.binary())
		pauseCurl(h)
		h.mark("unhealthy-after-restart-1", "")
		changedBinary := []byte("a binary put there by hand\n")
		var changedConfig []byte
		out, code := runWhileWaiting(h, func(h *agsHost) {
			changedConfig = editedConfig(h)
			h.write(h.binary(), changedBinary, 0o755)
		})
		if code != 1 {
			t.Fatalf("apply: exit %d\n%s", code, out)
		}
		dir := h.onlyBackup()
		summary := h.record(dir, "summary.json")
		if summary["result"] != "rolled_back" {
			t.Fatalf("apply: result %v\n%s", summary["result"], out)
		}
		if !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), oldBinary) {
			t.Fatal("the rollback did not put the old files back")
		}
		list, ok := summary["replaced_files_kept"].([]any)
		if !ok || len(list) != 2 {
			t.Fatalf("the report names kept files %v, want two", summary["replaced_files_kept"])
		}
		want := []struct {
			path string
			name string
			data []byte
		}{
			{h.binary(), "ags.replaced-apply", changedBinary},
			{h.config(), "ags.replaced-apply.json", changedConfig},
		}
		for i, one := range want {
			copyTo := filepath.Join(dir, one.name)
			item := list[i].(map[string]any)
			if item["path"] != "/"+one.path || item["copy"] != copyTo {
				t.Fatalf("entry %d is %v, want %s kept as %s", i, item, "/"+one.path, copyTo)
			}
			data, err := os.ReadFile(copyTo)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, one.data) {
				t.Fatalf("the kept copy %s holds %q, want %q", copyTo, data, one.data)
			}
		}
	})
	t.Run("a copy that cannot be kept", func(t *testing.T) {
		t.Parallel()
		h := newHostOf(t, "ags", buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
		pauseCurl(h)
		h.mark("unhealthy-after-restart-1", "")
		var changed []byte
		var blocked string
		out, code := runWhileWaiting(h, func(h *agsHost) {
			changed = editedConfig(h)
			blocked = filepath.Join(h.onlyBackup(), "ags.replaced-apply.json")
			if err := os.WriteFile(blocked, []byte("in the way"), 0o600); err != nil {
				h.t.Fatal(err)
			}
		})
		if code != 1 {
			t.Fatalf("apply: exit %d\n%s", code, out)
		}
		dir := h.onlyBackup()
		summary := h.record(dir, "summary.json")
		if summary["result"] != "rollback_failed" {
			t.Fatalf("apply: result %v\n%s", summary["result"], out)
		}
		failure := fmt.Sprint(summary["rollback_failure"])
		expectedProblem := "cannot keep the changed /" + h.config() + " in " + blocked + ": File exists"
		if !strings.Contains(failure, expectedProblem) {
			t.Fatalf("apply: rollback_failure %q, want %q", failure, expectedProblem)
		}
		if _, ok := summary["replaced_files_kept"]; ok {
			t.Fatalf("the report names kept files %v, want none", summary["replaced_files_kept"])
		}
		if !bytes.Equal(h.read(h.config()), changed) {
			t.Fatal("the rollback overwrote the change it could not keep")
		}
	})
	t.Run("a later rollback accepts the backup with the kept copy", func(t *testing.T) {
		t.Parallel()
		h := newHostOf(t, "ags", buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
		oldConfig, oldBinary := h.read(h.config()), h.read(h.binary())
		h.mark("proc-root-once-at-restart-ags", t.TempDir())
		pauseCurl(h)
		h.mark("unhealthy-after-restart-1", "")
		var changed []byte
		out, code := runWhileWaiting(h, func(h *agsHost) {
			changed = editedConfig(h)
		})
		if code != 1 {
			t.Fatalf("apply: exit %d\n%s", code, out)
		}
		dir := h.onlyBackup()
		summary := h.record(dir, "summary.json")
		if summary["result"] != "rollback_failed" ||
			!strings.Contains(fmt.Sprint(summary["rollback_failure"]), "cannot see ") {
			t.Fatalf("apply: result %v rollback_failure %v\n%s", summary["result"], summary["rollback_failure"], out)
		}
		keptCopy := filepath.Join(dir, "ags.replaced-apply.json")
		if data, err := os.ReadFile(keptCopy); err != nil || !bytes.Equal(data, changed) {
			t.Fatalf("the kept copy is %q (%v), want %q", data, err, changed)
		}
		if err := os.Remove(filepath.Join(h.state, "proc", "4103", "root")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/", filepath.Join(h.state, "proc", "4103", "root")); err != nil {
			t.Fatal(err)
		}
		report, stderr, code := h.rollback(dir)
		if code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), oldBinary) {
			t.Fatal("the rollback did not put the old files back")
		}
		if data, err := os.ReadFile(keptCopy); err != nil || !bytes.Equal(data, changed) {
			t.Fatalf("the later rollback changed the kept copy %q (%v), want %q", data, err, changed)
		}
	})
}

// When apply's write fails, the file still holds what the backup holds (or is
// absent where the backup had no file), so apply's own rollback puts the
// backup back without a word about somebody else's change, even when the
// backup folder takes no more data.
func TestServiceUpgradeApplyRollbackIgnoresAFailedWrite(t *testing.T) {
	t.Parallel()
	agsChecker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	arsChecker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	for _, tc := range []struct {
		name    string
		service string
		checker string
		failAt  string
		blocked string
	}{
		{"AGS program", "ags", agsChecker, "temp-written:ags", "ags.replaced-apply"},
		{"AGS config", "ags", agsChecker, "temp-written:ags.json", "ags.replaced-apply.json"},
		{"ARS program", "ars", arsChecker, "temp-written:ars", "ars.replaced-apply"},
		{"ARS config", "ars", arsChecker, "temp-written:ars.json", "ars.replaced-apply.json"},
		{"ARS drop-in that was not there", "ars", arsChecker, "temp-written:20-runtime-directory.conf",
			"20-runtime-directory.replaced-apply.conf"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, tc.service, tc.checker)
			oldConfig, oldBinary := h.read(h.config()), h.read(h.binary())
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT="+tc.failAt)
			resume := h.pausedRun("backup-copied", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			incomplete, err := filepath.Glob(filepath.Join(h.path(h.backupRoot()), ".incomplete-*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(incomplete) != 1 {
				t.Fatalf("incomplete backups %v, want one", incomplete)
			}
			blocker := filepath.Join(incomplete[0], tc.blocked)
			if err := os.Mkdir(blocker, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(blocker, 0o700); err != nil {
				t.Fatal(err)
			}
			out, code := resume()
			if code != 1 {
				t.Fatalf("apply: exit %d\n%s", code, out)
			}
			summary := h.record(h.onlyBackup(), "summary.json")
			if summary["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(summary["failure"]), "No space left on device") {
				t.Fatalf("apply: result %v failure %v\n%s", summary["result"], summary["failure"], out)
			}
			if kept, ok := summary["replaced_files_kept"]; ok {
				t.Fatalf("the report names kept files %v, want none", kept)
			}
			for _, phrase := range []string{"changed after apply wrote it", "was gone when the rollback put it back"} {
				if strings.Contains(out, phrase) {
					t.Fatalf("apply said %q after a failed write:\n%s", phrase, out)
				}
			}
			if !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), oldBinary) {
				t.Fatalf("the files are not back")
			}
			if tc.service == "ars" && h.there(arsUpgradeDropIn) {
				t.Fatalf("the drop-in that was not there is still there")
			}
		})
	}
}

// A file that cannot be put back stops the ones after it, and ARS is restarted
// only with both the binary and ars.json back.
func TestARSUpgradeRollbackStopsAtAFileThatDoesNotGoBack(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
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
	arsChecker, egsChecker := buildConfigCheckBeforePathRule(t, "arsconfigcheck"), buildConfigCheckBeforePathRule(t, "egsconfigcheck")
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
		h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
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
		h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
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
	arsChecker, egsChecker := buildConfigCheckBeforePathRule(t, "arsconfigcheck"), buildConfigCheckBeforePathRule(t, "egsconfigcheck")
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
		h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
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
	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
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
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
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

// Rolling back an earlier upgrade after a later one finished names the later
// backup and tells the operator to roll it back first, also when a file was
// changed by hand too: the later backup comes first.
func TestServiceUpgradeRollbackNamesALaterFinishedBackup(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	laterUpgrade := func(t *testing.T, h *agsHost) string {
		t.Helper()
		older := h.onlyBackup()
		later := stampedBinary("ags", "go1.26.12", arsLaterCommit, "false")
		h.writePayload(map[string][]byte{
			"ags":            later,
			"agsconfigcheck": h.payloadBytes("agsconfigcheck"),
		}, map[string]any{"commit": arsLaterCommit})
		report, stderr, code := h.run("apply", "--payload", h.payload, "--commit", arsLaterCommit)
		if code != 0 || h.report(report, stderr, code)["result"] != "upgraded" {
			t.Fatalf("second apply: exit %d\nstdout %s\nstderr %s", code, report, stderr)
		}
		dirs := h.backupDirs()
		if len(dirs) != 2 {
			t.Fatalf("backup folders %v, want two", dirs)
		}
		for _, dir := range dirs {
			if dir != older {
				return dir
			}
		}
		t.Fatalf("backup folders %v have no other than %s", dirs, older)
		return ""
	}
	guidance := func(shown string) string {
		return "a later backup of this service recorded one of these files as changed, so roll it back first: " +
			shown + "; `rollback --service ags --backup-dir " + shown + "`"
	}
	t.Run("the later backup first", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, checker)
		oldConfig, oldBinary := h.read(h.config()), h.read(h.binary())
		h.upgrade()
		older := h.onlyBackup()
		firstConfig, firstBinary := h.read(h.config()), h.read(h.binary())
		laterDir := laterUpgrade(t, h)
		olderStamp := strings.SplitN(filepath.Base(older), "-", 2)[0]
		laterSuffix := strings.SplitN(filepath.Base(laterDir), "-", 2)[1]
		renamed := filepath.Join(filepath.Dir(laterDir), olderStamp+"-"+laterSuffix)
		if renamed != laterDir {
			if err := os.Rename(laterDir, renamed); err != nil {
				t.Fatal(err)
			}
			laterDir = renamed
		}
		now := time.Now()
		if err := os.Chtimes(filepath.Join(older, "manifest.json"), now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(laterDir, "manifest.json"), now, now); err != nil {
			t.Fatal(err)
		}
		shown := strings.TrimPrefix(laterDir, h.root)
		before := h.tree()
		_, stderr, code := h.rollback(older)
		if code != 1 || !strings.Contains(stderr, " refused: ") || !strings.Contains(stderr, guidance(shown)) {
			t.Fatalf("rollback of the older backup: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
		report, stderr, code := h.rollback(laterDir)
		if code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback of the later backup: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(h.config()), firstConfig) || !bytes.Equal(h.read(h.binary()), firstBinary) {
			t.Fatalf("the later backup's rollback did not put the first upgrade's files back")
		}
		report, stderr, code = h.rollback(older)
		if code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback of the older backup after the later one: exit %d result %v\n%s",
				code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), oldBinary) {
			t.Fatalf("the older backup's files are not back")
		}
	})
	t.Run("a hand change too puts the later backup first", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, checker)
		h.upgrade()
		older := h.onlyBackup()
		laterDir := laterUpgrade(t, h)
		shown := strings.TrimPrefix(laterDir, h.root)
		h.write(h.config(), append(h.read(h.config()), '\n'), 0o640)
		before := h.tree()
		_, stderr, code := h.rollback(older)
		if code != 1 || !strings.Contains(stderr, guidance(shown)) {
			t.Fatalf("rollback of the older backup: exit %d\n%s", code, stderr)
		}
		if strings.Contains(stderr, "note what changed in each such file") {
			t.Fatalf("the refusal gave the steps for a change by hand before the later backup:\n%s", stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("a later backup that did not change the hand-changed file", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, checker)
		h.upgrade()
		older := h.onlyBackup()
		laterDir := laterUpgrade(t, h)
		shownLater := strings.TrimPrefix(laterDir, h.root)
		h.write(h.binary(), boxAGSBuild, 0o755)
		h.write(h.config(), append(h.read(h.config()), '\n'), 0o640)
		_, stderr, code := h.rollback(older)
		if code != 1 || !strings.Contains(stderr, "note what changed in each such file") {
			t.Fatalf("rollback of the older backup: exit %d\n%s", code, stderr)
		}
		if strings.Contains(stderr, guidance(shownLater)) {
			t.Fatalf("the refusal named a later backup that changed none of the stale files:\n%s", stderr)
		}
	})
	t.Run("check names the later backup first too", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, checker)
		h.upgrade()
		older := h.onlyBackup()
		laterDir := laterUpgrade(t, h)
		shown := strings.TrimPrefix(laterDir, h.root)
		if err := os.Remove(filepath.Join(older, "summary.json")); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := h.run("check", "--payload", h.payload, "--commit", arsLaterCommit)
		if code != 1 {
			t.Fatalf("check: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		problems := strings.Join(problemsOf(h.report(stdout, stderr, code)), "\n")
		if !strings.Contains(problems, guidance(shown)) {
			t.Fatalf("check problems do not name the later backup first:\n%s", problems)
		}
	})
	t.Run("a later backup that was rolled back", func(t *testing.T) {
		t.Parallel()
		h := newAGSHost(t, checker)
		h.upgrade()
		older := h.onlyBackup()
		laterDir := laterUpgrade(t, h)
		shown := strings.TrimPrefix(laterDir, h.root)
		report, stderr, code := h.rollback(laterDir)
		if code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback of the later backup: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.write(h.binary(), []byte("a binary put there by hand\n"), 0o755)
		_, stderr, code = h.rollback(older)
		if code != 1 || !strings.Contains(stderr, "note what changed in each such file") {
			t.Fatalf("rollback of the older backup: exit %d\n%s", code, stderr)
		}
		if strings.Contains(stderr, guidance(shown)) {
			t.Fatalf("the refusal named a later backup that was rolled back:\n%s", stderr)
		}
	})
}

// A rollback refuses an older backup while another backup of the same service
// is unfinished, names that backup as the one to roll back first, and changes
// nothing; rolling that one back first lets the older one go back.
func TestServiceUpgradeRollbackRefusesWhileAnotherBackupIsUnfinished(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, service, buildConfigCheckBeforePathRule(t, service+"configcheck"))
			oldConfig, oldBinary := h.read(h.config()), h.read(h.binary())
			h.upgrade()
			older := h.onlyBackup()
			firstConfig, firstBinary := h.read(h.config()), h.read(h.binary())
			firstPayload := h.payloadBytes(service)
			later := stampedBinary(service, "go1.26.12", arsLaterCommit, "false")
			h.writePayload(map[string][]byte{
				service:                 later,
				service + "configcheck": h.payloadBytes(service + "configcheck"),
			}, map[string]any{"commit": arsLaterCommit})
			h.killAt("temp-written:"+service, "apply", "--payload", h.payload, "--commit", arsLaterCommit)
			dirs := h.backupDirs()
			if len(dirs) != 2 {
				t.Fatalf("backup folders %v, want two", dirs)
			}
			unfinished := ""
			for _, dir := range dirs {
				if dir != older {
					unfinished = dir
				}
			}
			if unfinished == "" {
				t.Fatalf("backup folders %v have no other than %s", dirs, older)
			}
			shown := strings.TrimPrefix(unfinished, h.root)
			want := "remote alpha " + strings.ToUpper(service) + " upgrade refused: another backup of this service is " +
				"unfinished, so roll it back first: an upgrade did not finish (it was stopped, or its summary could not be " +
				"written): its backup is " + shown + "; `rollback --service " + service + " --backup-dir " + shown +
				"` puts that backup back; nothing was changed\n"
			before := h.tree()
			report, stderr, code := h.rollback(older)
			if code != 1 || report != nil || stderr != want {
				t.Fatalf("rollback of the older backup: exit %d report %v\nstderr %q\nwant %q", code, report, stderr, want)
			}
			requireSameTree(t, "a refused rollback", before, h.tree())
			if result, stderr, code := h.rollback(unfinished); code != 0 || result["result"] != "rolled_back" {
				t.Fatalf("rollback of the unfinished backup: exit %d result %v\n%s", code, result["result"], stderr)
			}
			if !bytes.Equal(h.read(h.config()), firstConfig) || !bytes.Equal(h.read(h.binary()), firstBinary) {
				t.Fatalf("the unfinished backup's rollback did not put the first upgrade's files back")
			}
			if result, stderr, code := h.rollback(older); code != 0 || result["result"] != "rolled_back" {
				t.Fatalf("rollback of the older backup after the unfinished one: exit %d result %v\n%s",
					code, result["result"], stderr)
			}
			if !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), oldBinary) {
				t.Fatalf("the older backup's files are not back")
			}
			h.writePayload(map[string][]byte{
				service:                 firstPayload,
				service + "configcheck": h.payloadBytes(service + "configcheck"),
			}, nil)
			h.requireCheck("ready")
			firstIncomplete := filepath.Join(h.path(h.backupRoot()), ".incomplete-20261225T000000Z-0123456789ab")
			secondIncomplete := filepath.Join(h.path(h.backupRoot()), ".incomplete-20261225T000001Z-0123456789ab")
			for _, dir := range []string{firstIncomplete, secondIncomplete} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			incompleteShown := strings.TrimPrefix(secondIncomplete, h.root)
			incompleteWant := "remote alpha " + strings.ToUpper(service) + " upgrade refused: another backup of this service is " +
				"unfinished, so roll it back first: " + incompleteShown + " is the backup of an apply that stopped before it " +
				"changed anything; `rollback --service " + service + " --backup-dir " + incompleteShown +
				"` removes it; nothing was changed\n"
			incompleteBefore := h.tree()
			incompleteReport, incompleteStderr, incompleteCode := h.rollback(firstIncomplete)
			if incompleteCode != 1 || incompleteReport != nil || incompleteStderr != incompleteWant {
				t.Fatalf("rollback of an incomplete backup: exit %d report %v\nstderr %q\nwant %q",
					incompleteCode, incompleteReport, incompleteStderr, incompleteWant)
			}
			requireSameTree(t, "a refused incomplete rollback", incompleteBefore, h.tree())
			for _, dir := range []string{secondIncomplete, firstIncomplete} {
				report, stderr, code := h.rollback(dir)
				if code != 0 || report["result"] != "removed_incomplete_backup" {
					t.Fatalf("rollback of %s: exit %d result %v\n%s", dir, code, report["result"], stderr)
				}
				if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
					t.Fatalf("%s is still there after its rollback: %v", dir, statErr)
				}
			}
		})
	}
}

// A rollback of a finished upgrade whose file was changed since says why and
// what to do next, as a rollback of an upgrade that did not finish does.
func TestServiceUpgradeRollbackOfAFinishedUpgradeSaysWhatToDo(t *testing.T) {
	t.Parallel()
	h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	changed := bytes.Replace(h.read(h.config()), []byte(`"service/control-plane"`), []byte(`"service/control-plane",
      "user/claude"`), 1)
	h.write(h.config(), changed, 0o640)
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	byHand := "note what changed in each such file since, put the backup's copy (in " + dir + ") back by hand, or remove the file where " +
		"the backup has none, roll back again, and then make that change again"
	want := "remote alpha AGS upgrade refused: /etc/execution-substrate/ags.json is neither what this backup's apply wrote nor what it replaced; " +
		"a rollback puts a backup back only over the files its apply replaced or wrote, so this one is not put back: " +
		"it is not the latest upgrade's backup, or a file was changed after that upgrade (the user identity helper's allow, " +
		"the signing key rotation or a hand edit); " + byHand + "\n"
	if code != 1 || stderr != want {
		t.Fatalf("rollback over a file changed after a finished upgrade: exit %d\nstderr %q\nwant %q", code, stderr, want)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

// The config check's folder holds a copy of egs.json or ags.json, with the
// private key. A signal ends check and apply only once it is removed, and one
// that stayed is named until someone removes it.
func TestServiceUpgradeLeavesNoCopyOfTheConfig(t *testing.T) {
	t.Parallel()
	egsChecker := buildConfigCheckBeforePathRule(t, "egsconfigcheck")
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
	checker := buildConfigCheckBeforePathRule(t, "egsconfigcheck")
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
			h := newHostOf(t, service, buildConfigCheckBeforePathRule(t, service+"configcheck"))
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
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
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
		const want = "# A sync of ARS's storage may have failed, and this build of ARS would write again\n" +
			"# before the host reboots. The service upgrade wrote this file, and the reboot removes it.\n" +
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
	// The drop-in is needed just as much when the second stop finds the failed
	// sync: systemd did not read it, so ars.json and the drop-in stay as apply
	// left them, and the older build cannot start.
	t.Run("a start right after the stop, a failed sync, and systemd does not read the drop-in", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		newConfig := h.read(h.config())
		h.mark("starts-again-after-stop-once", arsFailedSyncRecord)
		h.mark("ignores-run", "")
		h.mark("calls.log", "")
		report, stderr, code := h.rollback(dir)
		shown := strings.TrimPrefix(dir, h.root)
		want := "remote alpha ARS upgrade: rollback result rollback_failed: systemd did not read /" + arsHold +
			"; ars is left stopped; " + arsFailedSyncProblem + ": reboot the host now, then `rollback --service ars --backup-dir " +
			shown + "` tries again, or, once the host is settled by hand, move " + shown +
			" out of /var/backups/execution-substrate-ars-upgrade\n"
		if code != 1 || report["result"] != "rollback_failed" || !strings.HasSuffix(stderr, want) {
			t.Fatalf("rollback: exit %d result %v\n%s\nwant %s", code, report["result"], stderr, want)
		}
		requireStrings(t, "the rollback steps", stepNames(report["rollback_steps"]), []string{
			"write the backup's copies next to the files: done",
			"stop ars: done",
			"restore /" + h.binary() + ": done",
			"stop ars again: done",
			"keep ars stopped until the host reboots: failed",
		})
		if !bytes.Equal(h.read(h.config()), newConfig) || !h.there(arsUpgradeDropIn) {
			t.Fatalf("the rollback put back ars.json or the drop-in after systemd did not read the hold")
		}
		h.requireCalls(arsStop, arsStop, arsReload)
		h.requireNoTemporaryFile()
		if h.runs("ars") {
			t.Fatalf("ARS runs after the rollback")
		}
		h.startES()
		if h.runs("ars") {
			t.Fatalf("after a start of ES, ARS runs")
		}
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
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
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
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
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
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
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

// arsMark is ARS's runtime record while it syncs path, as ARS writes it.
func arsMark(path string) string {
	return fmt.Sprintf("%-4096s", `{"boot_id":"x","error":"","sync_under_way":"`+path+`"}`)
}

const (
	arsSyncDidNotEndProblem = "ARS did not end the sync that /run/ars/ars-sync-state names, so it may have failed, and ARS must not write again before the host reboots"
	arsRecordLostProblem    = "/run/ars/ars-sync-state went away or was replaced, so a sync of ARS may have failed unseen, and ARS must not write again before the host reboots"
	arsHeldProblem          = "a rollback keeps ARS stopped (/" + arsHold + "), since a sync of it may have failed, and ARS must not write again before the host reboots"
)

// overwriteRecord changes ARS's runtime record as ARS does, in place.
func (h *agsHost) overwriteRecord(data string) {
	h.t.Helper()
	if err := os.WriteFile(h.path(arsRuntimeRecord), []byte(data), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// ARS names each sync in its runtime record while the sync runs (ES PR #227).
// A sync that ends is no failed one, and one that stays may be: ARS was killed
// in it, or its disk hangs. What the record holds after the upgrade's first
// look is written while the upgrade waits.
func TestServiceUpgradeWaitsForARSToEndASync(t *testing.T) {
	t.Parallel()
	blank := strings.Repeat(" ", 4096)
	mark, next := arsMark("/var/lib/ars/blobs/.tmp-1"), arsMark("/var/lib/ars/blobs")
	failed := fmt.Sprintf("%-4096s", `{"boot_id":"x","error":"sync /var/lib/ars/blobs: input/output error"}`)
	// What a reader can see while ARS overwrites one record with another.
	marking, clearing := mark[:60]+blank[60:], blank[:20]+mark[20:]
	for _, tc := range []struct {
		name, record, then string
		problem            string // "" when the sync counts as one that ended well
	}{
		// ARS never does these, so they do not say that the sync ended.
		{"the record is removed", mark, "", arsRecordLostProblem},
		{"the record is emptied", mark, "", arsRecordLostProblem},
		{"another file replaces the record", mark, blank, arsRecordLostProblem},
		{"it ends", mark, blank, ""}, // this and "it stays" for each service
		{"the next one starts", mark, next, ""},
		{"it ends while ARS writes the record", clearing, blank, ""},
		{"it fails", mark, failed, arsFailedSyncProblem},
		{"it fails while ARS writes the record", mark[:40] + failed[40:], failed, arsFailedSyncProblem},
		{"it stays", mark, mark, arsSyncDidNotEndProblem},
		{"it stays once the record is written", marking, mark, arsSyncDidNotEndProblem},
		{"a record that was cut short stays", mark, marking, arsSyncDidNotEndProblem},
		{"the record is one byte short", mark, blank[1:], arsFailedSyncProblem},
		{"the record is a list", mark, fmt.Sprintf("%-4096s", `["sync_under_way"]`), arsFailedSyncProblem},
		{"the record is nested without end", mark, strings.Repeat("[", 4096), arsSyncDidNotEndProblem},
		{"the record names no sync", mark, arsMark(""), arsFailedSyncProblem},
	} {
		services := []string{"ars"}
		if tc.name == "it ends" || tc.name == "it stays" {
			services = append(services, "ags", "egs")
		}
		for _, service := range services {
			t.Run(service+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				h := newHostOf(t, service, buildConfigCheckBeforePathRule(t, service+"configcheck"))
				h.upgrade()
				dir := h.onlyBackup()
				if service != "ars" {
					h.mkdir("run/ars", 0o700)
				}
				h.write(arsRuntimeRecord, []byte(tc.record), 0o600)
				h.mark("calls.log", "")
				resume := h.pausedRun("sync-under-way", "check", "--payload", h.payload, "--commit", agsUpgradeCommit)
				switch tc.name {
				case "the record is removed":
					if err := os.Remove(h.path(arsRuntimeRecord)); err != nil {
						t.Fatal(err)
					}
				case "another file replaces the record":
					h.write("run/ars/new", []byte(tc.then), 0o600)
					if err := os.Rename(h.path("run/ars/new"), h.path(arsRuntimeRecord)); err != nil {
						t.Fatal(err)
					}
				default:
					h.overwriteRecord(tc.then)
				}
				before := h.tree()
				out, code := resume()
				if tc.problem == "" {
					if code != 0 || !strings.Contains(out, `"result": "nothing to do"`) {
						t.Fatalf("check: exit %d\n%s", code, out)
					}
				} else if code != 1 || !strings.Contains(out, "\"problems\": [\n    \""+tc.problem+": reboot the host first\"\n  ]") {
					t.Fatalf("check: exit %d\n%s", code, out)
				}
				h.requireCalls()
				requireSameTree(t, "check", before, h.tree())
				// What a lost record said is lost for a later run.
				if tc.problem == "" || tc.problem == arsRecordLostProblem {
					return
				}
				if report, stderr, code := h.apply(); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: 1 problem(s); nothing was changed\n") {
					t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
				}
				if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+tc.problem+": reboot the host first; nothing was changed\n") {
					t.Fatalf("rollback: exit %d\n%s", code, stderr)
				}
				h.requireCalls()
				requireSameTree(t, "apply and rollback", before, h.tree())
			})
		}
	}
	t.Run("a signal ends the wait", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
		h.upgrade()
		h.write(arsRuntimeRecord, []byte(mark), 0o600)
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_WAIT_SECONDS=60")
		start := time.Now()
		process, resume := h.pausedProcess("sync-under-way", "check", "--payload", h.payload, "--commit", agsUpgradeCommit)
		if err := process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if out, code := resume(); code == 0 || !strings.Contains(out, "SIGTERM received") || time.Since(start) > 50*time.Second {
			t.Fatalf("check: exit %d after %v\n%s", code, time.Since(start), out)
		}
	})
}

// A stop can kill ARS in a sync, which leaves its name in the record. An older
// ARS would write again then, as after a failed sync. The ARS that a rollback
// put back may sync at once.
func TestARSUpgradeRollbackReadsASyncUnderWay(t *testing.T) {
	t.Parallel()
	mark := arsMark("/var/lib/ars/blobs")
	t.Run("the stop kills ARS in a sync", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
		oldConfig := h.read(h.config())
		h.upgrade()
		dir := h.onlyBackup()
		h.mark("sync-fails-at-stop", mark)
		report, stderr, code := h.rollback(dir)
		if code != 1 || report["result"] != "rolled_back_reboot" || report["failed_sync"] != arsSyncDidNotEndProblem || h.runs("ars") || h.runs("es") ||
			!strings.HasSuffix(stderr, "\nremote alpha ARS upgrade: rollback result rolled_back_reboot: "+arsSyncDidNotEndProblem+
				"; ars stays stopped until then (/"+arsHold+"): reboot the host now\n") {
			t.Fatalf("rollback: exit %d result %v, ARS runs: %v, ES runs: %v\n%s", code, report["result"], h.runs("ars"), h.runs("es"), stderr)
		}
		if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, "so nothing was changed; "+arsSyncDidNotEndProblem+": reboot the host now\n") {
			t.Fatalf("a rollback after it: exit %d\n%s", code, stderr)
		}
		h.reboot()
		h.startES()
		h.requireOldARS(oldConfig)
	})
	t.Run("the ARS that is back syncs", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
		h.upgrade()
		h.write(h.binary(), stampedBinary("ars", "go1.26.12", arsLaterCommit, "false"), 0o755)
		h.dropBackups()
		h.upgrade()
		h.mark("failed-sync", mark)
		resume := h.pausedRun("sync-under-way", "rollback", "--backup-dir", h.onlyBackup())
		h.overwriteRecord(strings.Repeat(" ", 4096))
		if out, code := resume(); code != 0 || !strings.Contains(out, `"result": "rolled_back"`) {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
	})
}

// Red-team finding RT-11. ARS overwrites its record in place, so a read that
// ARS overtakes holds the start of a sync's name and the end of the failure
// that ARS writes over it. That can be whole JSON and look like the name of
// another sync, which would say that the first ended well. Nor does a record
// say that when it is emptied or replaced between any two reads.
const arsRecordReads = `
import importlib.util, json, sys, types
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
upgrade.time.sleep = lambda seconds: None
path = "/var/lib/execution-substrate/ars/blobs/sha256/c1/38/.ars-upload-1698042781"

def record(**fields):
    return json.dumps(dict({"boot_id": "x"}, **fields), separators=(",", ":")).encode().ljust(4096)

mark = record(error="", sync_under_way=path)
failure = record(error=f"sync {path}: input/output error")
blank = b" " * 4096
file, other = types.SimpleNamespace(st_dev=1, st_ino=1), types.SimpleNamespace(st_dev=1, st_ino=2)

def verdict(reads, last=file):
    """What failed_sync says when each read gives the next of reads, and the last one, of the file last, from then on."""
    left = [(data, file) for data in reads[:-1]] + [(reads[-1], last)]
    upgrade.read_regular_file = lambda *args, **named: left.pop(0) if len(left) > 1 else left[0]
    return upgrade.failed_sync()

out = {"another": 0, "failed": set(), "ended": set(), "lost": set()}
for cut in range(len(failure.rstrip()) + 1):
    for start, end in ((mark, failure), (failure, mark)):
        torn = start[:cut] + end[cut:]
        try:
            out["another"] += torn != mark and bool(json.loads(torn).get("sync_under_way"))
        except ValueError:
            pass
        for before in range(5):
            out["failed"].add(verdict([mark] * before + [torn, failure]))
    for start, end in ((mark, blank), (blank, mark)):
        for before in range(5):
            out["ended"].add(verdict([mark] * before + [start[:cut] + end[cut:], blank]))
for before in range(1, 5):
    out["lost"].add(verdict([mark] * before + [b""]))
    out["lost"].add(verdict([mark] * before + [blank], last=other))
print(json.dumps({key: sorted(map(str, value)) if isinstance(value, set) else value for key, value in out.items()}))
`

func TestServiceUpgradeRT11ReadsARecordThatARSOverwrites(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	record := filepath.Join(root, arsRuntimeRecord)
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", "-c", arsRecordReads, repoPath("scripts/internal/remote_alpha_upgrade_service.py"), root)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got struct {
		Another             int
		Failed, Ended, Lost []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Another == 0 {
		t.Fatal("no torn read looks like the name of another sync, so this test proves nothing")
	}
	requireStrings(t, "what the upgrade says of a sync that fails", got.Failed, []string{arsFailedSyncProblem})
	requireStrings(t, "what the upgrade says of a sync that ends", got.Ended, []string{"None"})
	requireStrings(t, "what the upgrade says of a record that is lost", got.Lost, []string{arsRecordLostProblem})
}

// rollbackWithoutPreserve rolls ARS's only backup back, and once the rollback
// has looked at the unit, another drop-in sets RuntimeDirectoryPreserve=no. A
// rollback does not begin with that setting there.
func rollbackWithoutPreserve(t *testing.T, h *agsHost) (report map[string]any, out string, code int) {
	t.Helper()
	dir := h.onlyBackup()
	resume := h.pausedRun("write-rollback-started.json", "rollback", "--backup-dir", dir)
	h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
	out, code = resume()
	data, err := os.ReadFile(filepath.Join(dir, "rollback.json"))
	if err != nil {
		t.Fatalf("rollback: exit %d, %v\n%s", code, err, out)
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	return report, out, code
}

// Red-team finding RT-12. When another drop-in sets
// RuntimeDirectoryPreserve=no, systemd removes the record with ARS, and with it
// the name of a sync that the rollback's own stop killed ARS in. An older ARS
// must not write then either.
func TestARSUpgradeRT12RollbackNoticesThatTheRecordIsGone(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	mark := arsMark("/var/lib/ars/blobs")
	upgraded := func(t *testing.T) (h *agsHost, oldConfig []byte) {
		h = newARSHost(t, checker)
		oldConfig = h.read(h.config())
		h.upgrade()
		return h, oldConfig
	}
	requireHeld := func(t *testing.T, h *agsHost, oldConfig []byte, report map[string]any, stderr string, code int) {
		t.Helper()
		if code != 1 || report["result"] != "rolled_back_reboot" || report["failed_sync"] != arsRecordLostProblem || h.there("run/ars") ||
			!strings.HasSuffix(stderr, "\nremote alpha ARS upgrade: rollback result rolled_back_reboot: "+arsRecordLostProblem+
				"; ars stays stopped until then (/"+arsHold+"): reboot the host now\n") {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.startES()
		if h.runs("ars") || h.runs("es") {
			t.Fatalf("after a start of ES, ARS runs: %v, ES runs: %v", h.runs("ars"), h.runs("es"))
		}
		if _, stderr, code := h.rollback(h.onlyBackup()); code != 1 || !strings.HasSuffix(stderr, "so nothing was changed; "+arsHeldProblem+": reboot the host now\n") {
			t.Fatalf("a rollback after it: exit %d\n%s", code, stderr)
		}
		h.reboot()
		h.startES()
		h.requireOldARS(oldConfig)
	}
	t.Run("the stop kills ARS in a sync", func(t *testing.T) {
		t.Parallel()
		h, oldConfig := upgraded(t)
		h.mark("sync-fails-at-stop", mark)
		report, stderr, code := rollbackWithoutPreserve(t, h)
		requireHeld(t, h, oldConfig, report, stderr, code)
	})
	t.Run("the second stop does, in an ARS that did not run before", func(t *testing.T) {
		t.Parallel()
		h, oldConfig := upgraded(t)
		for _, path := range []string{"run/ars", arsRunMark} { // it ended in order
			if err := os.RemoveAll(h.path(path)); err != nil {
				t.Fatal(err)
			}
		}
		h.mark("inactive-ars", "")
		h.mark("starts-again-after-stop-once", mark)
		report, stderr, code := rollbackWithoutPreserve(t, h)
		if steps := stepNames(report["rollback_steps"]); len(steps) < 5 || steps[3] != "stop ars again: done" || steps[4] != "keep ars stopped until the host reboots: done" {
			t.Fatalf("the rollback steps: %q", steps)
		}
		requireHeld(t, h, oldConfig, report, stderr, code)
	})
	t.Run("ARS ends after the upgrade gave up on its stop", func(t *testing.T) {
		t.Parallel()
		h, _ := upgraded(t)
		h.mark("sync-fails-at-stop", mark)
		h.mark("fail-stop-ars-once", "late")
		report, stderr, code := rollbackWithoutPreserve(t, h)
		if code != 1 || report["result"] != "rollback_failed" || h.there("run/ars") ||
			!strings.Contains(stderr, "; ars stays stopped until the host reboots (/"+arsHold+"); "+arsRecordLostProblem+": reboot the host now, then `rollback ") {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(h.binary()), newARSBuild) {
			t.Fatal("the rollback changed the binary")
		}
		requireRefusedUntilReboot(t, h, arsHeldProblem)
	})
	t.Run("then a file does not go back", func(t *testing.T) {
		t.Parallel()
		h, _ := upgraded(t)
		h.mark("sync-fails-at-stop", mark)
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=restored-ars")
		report, stderr, code := rollbackWithoutPreserve(t, h)
		if code != 1 || report["result"] != "rollback_failed" || report["failed_sync"] != arsRecordLostProblem || !h.there(arsHold) {
			t.Fatalf("rollback: exit %d result %v failed_sync %v\n%s", code, report["result"], report["failed_sync"], stderr)
		}
	})
	// check refuses the drop-in, so only apply's own rollback, which comes
	// without a look at the record, can meet both.
	t.Run("a record that ARS cannot have written", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("unhealthy-ars-after-restart-1", "")
		h.mark("failed-sync", strings.Repeat("x", 4097))
		resume := h.pausedRun("copies-written", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
		if out, code := resume(); code != 1 || !strings.Contains(out, "result rolled_back_reboot: "+arsRecordLostProblem+"; ") || h.runs("ars") {
			t.Fatalf("apply: exit %d, ARS runs: %v\n%s", code, h.runs("ars"), out)
		}
	})
}

// requireRefusedUntilReboot requires that check and a rollback of ARS's only
// backup name problem and change nothing, and that nothing starts ARS; and that
// the rollback goes through after the reboot, once the disk works again and the
// other drop-in is gone.
func requireRefusedUntilReboot(t *testing.T, h *agsHost, problem string) {
	t.Helper()
	dir := h.onlyBackup()
	h.startES()
	if h.runs("ars") || h.runs("es") {
		t.Fatalf("after a start of ES, ARS runs: %v, ES runs: %v", h.runs("ars"), h.runs("es"))
	}
	before := h.tree()
	if report, _, code := h.check(); code != 1 || !slices.Contains(problemsOf(report), problem+": reboot the host first") {
		t.Fatalf("check: exit %d problems %q", code, problemsOf(report))
	}
	if report, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+problem+": reboot the host first; nothing was changed\n") {
		t.Fatalf("a second rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	requireSameTree(t, "check and rollback", before, h.tree())
	for _, path := range []string{filepath.Join(h.state, "sync-fails-at-stop"), h.path(arsUpgradeDropInDir + "/30-other.conf")} {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	h.loadDropIns()
	h.reboot()
	h.startES()
	if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("a rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
	}
}

// Finding K-1 of the check after red-team finding RT-12. A rollback that ends
// rollback_failed asks for the reboot after a failed sync too. ARS can end
// later, and systemd can remove its record then, so the rollback keeps ARS
// stopped here as well, or the same rollback would go through without the
// reboot and the older ARS would write.
func TestARSUpgradeRollbackThatFailsKeepsARSStoppedAfterAFailedSync(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	mark := arsMark("/var/lib/ars/blobs")
	const stays = "; ars stays stopped until the host reboots (/" + arsHold + "); "
	t.Run("the first stop fails", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("sync-fails-at-stop", mark)
		h.mark("fail-stop-ars-once", "late")
		h.mark("calls.log", "")
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || report["result"] != "rollback_failed" ||
			!strings.Contains(stderr, ": systemctl stop ars failed: Job for ars.service canceled"+stays+arsSyncDidNotEndProblem+": reboot the host now, then `rollback ") {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireCalls(arsStop, arsReload, arsStop)
		requireRefusedUntilReboot(t, h, arsSyncDidNotEndProblem)
	})
	t.Run("the second stop fails", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		resume := h.pausedRun("restored-ars", "rollback", "--backup-dir", h.onlyBackup())
		h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
		h.mark("sync-fails-at-stop", mark)
		h.mark("fail-stop-ars-once", "late")
		if out, code := resume(); code != 1 || !strings.Contains(out, "result rollback_failed: systemctl stop ars failed: Job for ars.service canceled"+stays+arsRecordLostProblem+": ") {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
		requireRefusedUntilReboot(t, h, arsHeldProblem)
	})
	t.Run("a copy cannot be written", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=copy-written:ars")
		resume := h.pausedRun("write-rollback-started.json", "rollback", "--backup-dir", h.onlyBackup())
		h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
		h.overwriteRecord(mark)
		if out, code := resume(); code != 1 || !strings.Contains(out, "No space left on device"+stays+arsSyncDidNotEndProblem+": ") || h.there("run/ars") {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
		h.env = h.env[:len(h.env)-1]
		requireRefusedUntilReboot(t, h, arsHeldProblem)
	})
	t.Run("a copy cannot be written, nor the drop-in read", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("ignores-run", "")
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=copy-written:ars")
		resume := h.pausedRun("write-rollback-started.json", "rollback", "--backup-dir", h.onlyBackup())
		h.overwriteRecord(mark)
		if out, code := resume(); code != 1 || !strings.Contains(out, "No space left on device; systemd did not read /"+arsHold+
			"; ars was not restarted; "+arsSyncDidNotEndProblem+": reboot the host now, then `rollback ") {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
	})
	// The ARS that is back and runs stopped its writes itself, so it runs on.
	t.Run("the ARS that is back", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.write(h.binary(), stampedBinary("ars", "go1.26.12", arsLaterCommit, "false"), 0o755)
		h.dropBackups()
		h.upgrade()
		h.mark("failed-sync", arsFailedSyncRecord)
		h.write(filepath.Dir(h.config())+"/.ars.json.ars-upgrade.0123", nil, 0o600)
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=removing-leftovers")
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || report["result"] != "rollback_failed" ||
			!strings.Contains(stderr, "result rollback_failed: [Errno 28] No space left on device; "+arsFailedSyncProblem+": reboot the host now, then `rollback ") {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if h.there(arsHold) || !h.runs("ars") {
			t.Fatal("the rollback stopped the ARS that it had put back and started")
		}
	})
	// Only ARS's own rollback stops ARS. EGS's names the reboot.
	t.Run("EGS's rollback", func(t *testing.T) {
		t.Parallel()
		h := newEGSHost(t, buildConfigCheckBeforePathRule(t, "egsconfigcheck"))
		h.upgrade()
		h.mkdir("run/ars", 0o700)
		h.mark("calls.log", "")
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=copy-written:egs")
		resume := h.pausedRun("write-rollback-started.json", "rollback", "--backup-dir", h.onlyBackup())
		h.write(arsRuntimeRecord, []byte(arsFailedSyncRecord), 0o600)
		if out, code := resume(); code != 1 || !strings.Contains(out, "No space left on device; egs was not restarted; "+arsFailedSyncProblem+": ") {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
		h.requireCalls()
		if h.there(arsHold) || !h.runs("ars") {
			t.Fatal("EGS's rollback stopped ARS")
		}
	})
}

// A record that systemd removes with ARS is lost for the next run too when a
// SIGKILL ends the rollback during its stop of ARS. So no rollback of ARS
// begins while systemd would remove it.
func TestARSUpgradeRollbackWantsTheRecordToOutliveARS(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	problem := func(preserve string) string {
		return "systemd has RuntimeDirectoryPreserve=" + preserve + " for ars.service, so it would remove /run/ars, and the record of a failed sync " +
			"with it, when the rollback stops ARS: find what sets that with `systemctl cat ars.service`, take it out, run systemctl daemon-reload, reboot the host, " +
			"since a stop of ARS may have removed such a record already, and roll back again"
	}
	ours := func(h *agsHost) {
		if err := os.Remove(h.path(arsUpgradeDropIn)); err != nil {
			h.t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(h *agsHost)
		want   string
	}{
		{"another drop-in says no", func(h *agsHost) { h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n") }, problem("no")},
		{"another drop-in keeps it over a restart only", func(h *agsHost) { h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=restart\n") }, problem("restart")},
		{"another drop-in in place of ours", func(h *agsHost) {
			ours(h)
			h.dropIn("30-other.conf", "[Service]\nRuntimeDirectory=ars\nRuntimeDirectoryMode=0700\n")
		}, problem("no")},
		{"systemd does not say", func(h *agsHost) {
			h.mark("hide-RuntimeDirectory", "")
			h.mark("hide-RuntimeDirectoryPreserve", "")
		}, problem("?")},
		{"another mode", func(h *agsHost) { h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryMode=0750\n") }, ""},
		{"no runtime folder", func(h *agsHost) {
			ours(h)
			h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			h.upgrade()
			tc.change(h)
			dir := h.onlyBackup()
			if tc.want != "" {
				h.mark("calls.log", "")
				before := h.tree()
				if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, "remote alpha ARS upgrade refused: "+tc.want+"; nothing was changed\n") {
					t.Fatalf("rollback: exit %d\n%s", code, stderr)
				}
				h.requireCalls()
				requireSameTree(t, "a refused rollback", before, h.tree())
				for _, path := range []string{h.path(arsUpgradeDropInDir + "/30-other.conf"), filepath.Join(h.state, "hide-RuntimeDirectory"),
					filepath.Join(h.state, "hide-RuntimeDirectoryPreserve")} {
					if err := os.RemoveAll(path); err != nil {
						t.Fatal(err)
					}
				}
				h.loadDropIns()
			}
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
			}
			h.requireOldARS(oldConfig)
		})
	}
}

// Once a rollback keeps ARS stopped, no run of the three goes on before the
// reboot, also when ARS's record does not say why, or no longer.
func TestServiceUpgradeWaitsForTheRebootWhileARSIsKeptStopped(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags", "egs"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			h := newHostOf(t, service, buildConfigCheckBeforePathRule(t, service+"configcheck"))
			h.upgrade()
			dir := h.onlyBackup()
			if err := os.MkdirAll(h.path(filepath.Dir(arsHold)), 0o755); err != nil {
				t.Fatal(err)
			}
			h.write(arsHold, []byte(arsHoldSetting), 0o644)
			before := h.tree()
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check: exit %d", code)
			}
			requireStrings(t, "problems", problemsOf(report), []string{arsHeldProblem + ": reboot the host first"})
			if _, stderr, code := h.apply(); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: 1 problem(s); nothing was changed\n") {
				t.Fatalf("apply: exit %d\n%s", code, stderr)
			}
			if _, stderr, code := h.rollback(dir); code != 1 || !strings.HasSuffix(stderr, " upgrade refused: "+arsHeldProblem+": reboot the host first; nothing was changed\n") {
				t.Fatalf("rollback: exit %d\n%s", code, stderr)
			}
			requireSameTree(t, "check, apply and rollback", before, h.tree())
			h.reboot()
			if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("rollback after the reboot: exit %d result %v\n%s", code, report["result"], stderr)
			}
		})
	}
}
