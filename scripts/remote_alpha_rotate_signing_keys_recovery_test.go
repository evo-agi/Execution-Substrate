package scripts_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests of the rotation's rollback, signal and read-back paths that the
// audits of ES PR #76 found no test for (S76-3 of the Sonnet shadow audit,
// F3 and F5 of the Opus re-audit). Each names the change it pins.

// runPausedAt runs the rotation with args until it reaches the test point
// named point, calls during while it waits there, and lets it go on.
func (h *rotationHost) runPausedAt(point string, during func(), args ...string) (string, string, int) {
	h.t.Helper()
	marker := filepath.Join(h.state, "paused")
	saved := h.env
	h.env = append(append([]string{}, h.env...), "SIGNING_KEY_ROTATION_TEST_PAUSE_AT="+point,
		"SIGNING_KEY_ROTATION_TEST_PAUSE_MARKER="+marker)
	cmd := h.command(args...)
	h.env = saved
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	h.pid = cmd.Process.Pid
	h.t.Cleanup(func() { _ = cmd.Process.Kill() })
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Lstat(marker); err == nil {
			break
		}
		select {
		case err := <-exited:
			h.t.Fatalf("%v ended (%v) before it reached %s\nstdout %s\nstderr %s", args, err, point, stdout.String(), stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%v did not reach %s", args, point)
		}
		time.Sleep(20 * time.Millisecond)
	}
	during()
	if err := os.Remove(marker); err != nil {
		h.t.Fatal(err)
	}
	code := 0
	if err := <-exited; err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			h.t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func rotationProblems(report map[string]any) string { return fmt.Sprint(report["problems"]) }

// A rollback that a SIGKILL stops is named by check and apply, with the
// backup that finishes it; rolling that backup back again settles the
// host (Opus re-audit F3).
func TestSigningKeyRotationNamesARollbackThatDidNotFinish(t *testing.T) {
	t.Parallel()

	for _, step := range []string{"stop-ars", "restart-ars", "restart-es"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			before := h.snapshot()
			backup := h.apply()["backup_dir"].(string)
			shown := "/" + rotationBackupRoot + "/" + filepath.Base(backup)
			h.mark("signal-KILL-at-" + step)
			if _, stderr, code := h.run("rollback", "--backup-dir", backup); code != -1 && code != 137 {
				t.Fatalf("rollback was not killed at %s: exit %d\n%s", step, code, stderr)
			}
			for _, mode := range []string{"check", "apply"} {
				stdout, stderr, code := h.run(mode)
				report := h.report(stdout, stderr, code)
				if code != 1 || !strings.Contains(rotationProblems(report), "a rollback of "+shown+" did not finish") {
					t.Fatalf("%s after a rollback killed at %s: exit %d problems %v", mode, step, code, report["problems"])
				}
			}
			stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
			if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "rolled_back" {
				t.Fatalf("second rollback: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr)
			}
			if !sameAfterRollback(t, h.snapshot(), before) {
				t.Fatal("the second rollback did not put the configs and the index back")
			}
			h.requireReady()
		})
	}
}

// A rollback that finds ARS still running after a stop that answered
// success must not put the index back under it, must say rollback_failed,
// and check must name it until a second rollback settles it (Sonnet N02,
// Opus A18 and A52, Opus re-audit F3).
func TestSigningKeyRotationRollbackSaysWhenItCouldNotPutEverythingBack(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	backup := h.apply()["backup_dir"].(string)
	afterApply := h.snapshot()
	h.mark("stop-leaves-running-ars-once")
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rollback_failed" {
		t.Fatalf("rollback with ARS still running: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr)
	}
	if !bytes.Equal(h.snapshot()["index"], afterApply["index"]) {
		t.Fatal("the index was put back while ARS was running")
	}
	stdout, stderr, code = h.run("check")
	if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
		t.Fatalf("check after a failed rollback: exit %d problems %v", code, r["problems"])
	}
	stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("second rollback: exit %d result %v\n%s", code, r["result"], stderr)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the second rollback did not put the configs and the index back")
	}
	h.requireReady()
}

// A backup that was rolled back already is not put back again: its index
// copy would drop the records ARS took since (Sonnet shadow audit O-S1). The
// refused rollback leaves every file and folder under the host root, the
// backup included, as it was.
func TestSigningKeyRotationDoesNotRollBackTwice(t *testing.T) {
	// Not parallel: its first case gives the services 1 second so the wait that must give up ends.

	t.Run("after apply rolled itself back", func(t *testing.T) {
		h := newRotationHost(t)
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
		h.mark("unhealthy-after-es-start-1")
		stdout, stderr, code := h.run("apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" {
			t.Fatalf("apply: exit %d result %v", code, report["result"])
		}
		h.writeJSON(rotationIndex, map[string]any{"a": 1, "b": 2, "c": 3, "taken-after-the-rollback": 4}, 0o600)
		withNew := h.snapshot()
		stdout, stderr, code = h.runChangingNothing("rollback", "--backup-dir", report["backup_dir"].(string))
		if code != 1 || !strings.Contains(stderr, "was rolled back already (result rolled_back):") {
			t.Fatalf("a second rollback: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), withNew) {
			t.Fatal("a refused rollback changed a config or the index")
		}
		h.requireReady()
	})
	t.Run("after the rollback command", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		backup := h.apply()["backup_dir"].(string)
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v", code, r["result"])
		}
		before := h.snapshot()
		if _, stderr, code := h.runChangingNothing("rollback", "--backup-dir", backup); code != 1 || !strings.Contains(stderr, "was rolled back already") {
			t.Fatalf("a second rollback: exit %d\n%s", code, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatal("a refused rollback changed a config or the index")
		}
	})
	t.Run("after a rollback whose services did not all answer", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		backup := h.apply()["backup_dir"].(string)
		h.mark("fail-stop-es-once")
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 1 || r["result"] != "rolled_back_unhealthy" {
			t.Fatalf("rollback: exit %d result %v", code, r["result"])
		}
		before := h.snapshot()
		_, stderr, code = h.runChangingNothing("rollback", "--backup-dir", backup)
		if code != 1 || !strings.Contains(stderr, "was rolled back already (result rolled_back_unhealthy): its files are back") ||
			!strings.Contains(stderr, "start the ones that do not run") {
			t.Fatalf("a second rollback: exit %d\n%s", code, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatal("a refused rollback changed a config or the index")
		}
	})
}

// The rollback command records TERM, HUP, INT and QUIT and does not stop
// for them (Sonnet N01, Opus A64).
func TestSigningKeyRotationRollbackCommandHoldsSignals(t *testing.T) {
	t.Parallel()

	for sig, step := range map[string]string{"TERM": "stop-ars", "HUP": "restart-ars", "INT": "restart-egs", "QUIT": "restart-es"} {
		t.Run(sig, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			before := h.snapshot()
			backup := h.apply()["backup_dir"].(string)
			h.mark("signal-" + sig + "-at-" + step)
			stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
			report := h.report(stdout, stderr, code)
			if code != 0 || report["result"] != "rolled_back" || fmt.Sprint(report["signals_received"]) != "[SIG"+sig+"]" {
				t.Fatalf("rollback with SIG%s at %s: exit %d result %v signals %v\n%s", sig, step, code, report["result"], report["signals_received"], stderr)
			}
			if !sameAfterRollback(t, h.snapshot(), before) {
				t.Fatal("the rollback did not put the configs and the index back")
			}
		})
	}
}

// A signal during apply turns into a rollback at the next step: after a
// TERM at the stop of AGS, apply stops nothing more before it rolls back
// (Sonnet N07).
func TestSigningKeyRotationRollsBackAtTheStepAfterASignal(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	h.mark("signal-TERM-at-stop-ags")
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" {
		t.Fatalf("exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
	}
	want := []string{"systemctl stop es", "systemctl stop ags", "systemctl stop es", "systemctl stop ags", "systemctl stop ars"}
	if calls := h.serviceCalls(); len(calls) < len(want) || !reflect.DeepEqual(calls[:len(want)], want) {
		t.Fatalf("the forward run went on after the signal: %v", calls)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("not restored")
	}
}

// ARS must accept connections before EGS restarts: apply stops there and
// rolls back (Sonnet N16; the EGS wait has its own test).
func TestSigningKeyRotationWaitsForARSBeforeEGS(t *testing.T) {
	// Not parallel: it gives ARS 1 second so the wait for it gives up.

	h := newRotationHost(t)
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
	h.mark("no-listen-once-ars")
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "ARS does not accept connections") {
		t.Fatalf("exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
	}
	// The rollback stops ES again and then restarts EGS itself; the forward
	// run must not have restarted EGS before that.
	calls := h.serviceCalls()
	lastStopES, firstRestartEGS := -1, -1
	for i, call := range calls {
		if call == "systemctl stop es" {
			lastStopES = i
		}
		if call == "systemctl restart egs" && firstRestartEGS < 0 {
			firstRestartEGS = i
		}
	}
	if lastStopES <= 0 || firstRestartEGS < lastStopES {
		t.Fatalf("EGS was restarted though ARS did not accept connections: %v", calls)
	}
}

// The backup gets its name only if every config still holds what check
// read: a config changed while the copies were written stops apply before
// anything changes, with no backup left (Sonnet N09: this test point is new).
func TestSigningKeyRotationRechecksTheConfigsBeforeTheBackupIsNamed(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	var edited []byte
	stdout, stderr, code := h.runPausedAt("backup-copied", func() {
		edited = append(h.read(rotationConfigPaths["es"]), '\n')
		h.write(rotationConfigPaths["es"], edited, 0o640)
	}, "apply")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "/etc/execution-substrate/es.json changed while apply ran; nothing was changed") {
		t.Fatalf("apply with es.json changed while the backup was written: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if dirs := h.backupDirs(); len(dirs) != 0 {
		t.Fatalf("a backup was left: %v", dirs)
	}
	if !bytes.Equal(h.read(rotationConfigPaths["es"]), edited) || len(h.serviceCalls()) != 0 {
		t.Fatal("apply changed something")
	}
}

// An apply that failed and put everything back leaves its key as the next
// one, so an apply right after it would give its backup the same name, made
// of the second and that key. It takes a name of its own instead: here the
// names of this second and the next two are taken when it chooses.
func TestSigningKeyRotationGivesEachBackupANameOfItsOwn(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.mark("fail-restart-es-once")
	stdout, stderr, code := h.run("apply")
	failed := h.report(stdout, stderr, code)
	if code != 1 || failed["result"] != "rolled_back" {
		t.Fatalf("apply with a failing ES: exit %d result %v\n%s", code, failed["result"], stderr)
	}
	_, key, _ := strings.Cut(filepath.Base(failed["backup_dir"].(string)), "-")
	const ended = "{\"result\": \"rolled_back\"}\n"
	taken := map[string]bool{}
	var last time.Time
	stdout, stderr, code = h.runPausedAt("inspected", func() {
		now := time.Now().UTC().Truncate(time.Second)
		for i := range 3 {
			last = now.Add(time.Duration(i) * time.Second)
			folder := h.path(rotationBackupRoot + "/" + last.Format("20060102T150405Z") + "-" + key)
			taken[filepath.Base(folder)] = true
			if err := os.MkdirAll(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			// Each looks like the backup of an apply that has ended.
			if err := os.WriteFile(filepath.Join(folder, "summary.json"), []byte(ended), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}, "apply")
	done := h.report(stdout, stderr, code)
	if code != 0 || done["result"] != "rotated" {
		t.Fatalf("apply right after a failed one: exit %d result %v failure %v\nstderr %s", code, done["result"], done["failure"], stderr)
	}
	name := filepath.Base(done["backup_dir"].(string))
	stamp, sameKey, _ := strings.Cut(name, "-")
	if at, err := time.Parse("20060102T150405Z", stamp); err != nil || sameKey != key || taken[name] || !at.After(last) {
		t.Fatalf("the backup is called %s; want a time after %s and the key %s (%v)", name, last.Format("20060102T150405Z"), key, err)
	}
	for earlier := range taken {
		data, err := os.ReadFile(h.path(rotationBackupRoot + "/" + earlier + "/summary.json"))
		if err != nil || string(data) != ended {
			t.Errorf("the backup %s changed: %q %v", earlier, data, err)
		}
	}
}

// Each config and the index are read back after the restore puts them
// back; a file that does not hold its backup then makes the result
// rollback_failed (Sonnet N36, Opus A19; these test points are new).
func TestSigningKeyRotationRollbackReadsEachRestoredFileBack(t *testing.T) {
	t.Parallel()

	for point, rel := range map[string]string{"restored-ags.json": rotationConfigPaths["ags"], "restored-index": rotationIndex} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			backup := h.apply()["backup_dir"].(string)
			stdout, stderr, code := h.runPausedAt(point, func() {
				h.write(rel, append(h.read(rel), '\n'), 0o600)
			}, "rollback", "--backup-dir", backup)
			report := h.report(stdout, stderr, code)
			if code != 1 || report["result"] != "rollback_failed" || !strings.Contains(fmt.Sprint(report["rollback_steps"]), "does not match its backup after the restore") {
				t.Fatalf("rollback with %s changed after its restore: exit %d result %v steps %v\n%s", rel, code, report["result"], report["rollback_steps"], stderr)
			}
		})
	}
}

// Each config is read back after apply writes it: one that another writer
// changed between the temporary file and the rename makes apply roll back
// (Opus A12).
func TestSigningKeyRotationReadsEachWrittenConfigBack(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	original := h.read(rotationConfigPaths["ags"])
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_TEMP_SUFFIX=fixed"}
	stdout, stderr, code := h.runPausedAt("config-temp-written:ags", func() {
		if err := os.WriteFile(h.path("etc/execution-substrate/.ags.json.signing-key-rotation.fixed"), original, 0o640); err != nil {
			t.Fatal(err)
		}
	}, "apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "does not hold the rotated config after the write") {
		t.Fatalf("exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
	}
}

// rollback puts back only a folder directly under the backup root, even an
// exact copy of a real backup (Sonnet N34, Opus A25).
func TestSigningKeyRotationRollbackRefusesABackupOutsideTheRoot(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	elsewhere := h.path("var/tmp/" + filepath.Base(backup))
	if err := os.MkdirAll(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(backup)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(backup, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		h.write(strings.TrimPrefix(filepath.Join(elsewhere, entry.Name()), h.root+"/"), data, 0o600)
	}
	before, calls := h.snapshot(), len(h.serviceCalls())
	stdout, stderr, code := h.runChangingNothing("rollback", "--backup-dir", elsewhere)
	if code != 1 || !strings.Contains(stderr, "is not a folder directly under /var/backups/execution-substrate-signing-keys") {
		t.Fatalf("rollback of a copy outside the backup root: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != calls {
		t.Fatal("a refused rollback changed something")
	}
}

// rollback removes an unfinished backup folder only when root owns it
// (Sonnet N33, Opus A24), and the refusal leaves every file and folder under
// the host root as it was (audit 39, A39-1).
func TestSigningKeyRotationRollbackKeepsAnUnfinishedBackupOfAnotherOwner(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	folder := h.path(rotationBackupRoot + "/.incomplete-20261127T000000Z-ags-0000000000000000")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	h.env = []string{fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_UID=%d", os.Getuid()+1)}
	h.makeUserIdentityLockFile()
	_, stderr, code := h.runChangingNothing("rollback", "--backup-dir", folder)
	if _, err := os.Lstat(folder); err != nil || code != 1 || !strings.Contains(stderr, "is not a folder root owns") {
		t.Fatalf("rollback of an unfinished folder another uid owns: exit %d, kept %v\n%s", code, err == nil, stderr)
	}
}

// rollback refuses a backup root that root does not own before it reads any
// backup, and the refusal leaves every file and folder under the host root as
// it was; once root owns it, the same rollback runs (audit 39, O39-1: no
// test reached this refusal; apply's own check is in the rotation test).
func TestSigningKeyRotationRollbackRefusesABackupRootOfAnotherOwner(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	h.env = []string{fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_UID=%d", os.Getuid()+1)}
	before, calls := h.snapshot(), len(h.serviceCalls())
	stdout, stderr, code := h.runChangingNothing("rollback", "--backup-dir", backup)
	if code != 1 || !strings.Contains(stderr, "/"+rotationBackupRoot+" must be a folder root owns") {
		t.Fatalf("rollback with a backup root another uid owns: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != calls {
		t.Fatal("a refused rollback changed something")
	}
	h.env = nil
	stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("rollback once root owns the backup root: exit %d result %v\n%s", code, r["result"], stderr)
	}
}

// rollback refuses to remove an unfinished backup folder root owns when the
// backup root is not a folder root owns (here a link to one), before it
// removes anything, and the refusal leaves every file and folder under the
// host root as it was (check 41, R41-1: no test reached this refusal on the
// rollback of an .incomplete- folder; the owner case is in the rotation
// test's TestSigningKeyRotationKeepsOwnersAndGroupsAsRoot).
func TestSigningKeyRotationRollbackKeepsAnUnfinishedBackupUnderALinkedBackupRoot(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	if err := os.Mkdir(h.path("var/backups/linked-backup-root"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("linked-backup-root", h.path(rotationBackupRoot)); err != nil {
		t.Fatal(err)
	}
	folder := h.path(rotationBackupRoot + "/.incomplete-20261127T000000Z-ags-0000000000000000")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	h.makeUserIdentityLockFile()
	stdout, stderr, code := h.runChangingNothing("rollback", "--backup-dir", folder)
	if _, err := os.Lstat(folder); err != nil || code != 1 || !strings.Contains(stderr, "/"+rotationBackupRoot+" must be a folder root owns") {
		t.Fatalf("rollback of an unfinished folder under a linked backup root: exit %d, kept %v\nstdout %s\nstderr %s", code, err == nil, stdout, stderr)
	}
}

// A command that outlives its time limit is ended with every process it
// started: the rotation starts each in a process group of its own and kills
// the group (Sonnet N19, Opus A50).
func TestSigningKeyRotationTimeoutEndsTheWholeProcessGroup(t *testing.T) {
	// Not parallel: it times a 1-second child timeout and checks the child stops growing after it.
	dir := t.TempDir()
	beat := filepath.Join(dir, "beat")
	script := fmt.Sprintf(`
import importlib.util, os, sys, time
spec = importlib.util.spec_from_file_location("rotation", sys.argv[1])
rotation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rotation)
try:
    rotation.run(["/bin/sh", "-c", "(while :; do echo x >> %s; sleep 0.05; done) & sleep 300"], timeout=1)
except rotation.Refusal as exc:
    print("refused:", exc)
time.sleep(0.3)
first = os.path.getsize(%q)
time.sleep(0.6)
print("grows:", os.path.getsize(%q) > first)
`, beat, beat, beat)
	cmd := exec.Command("python3", "-I", "-B", "-c", script, repoPath(rotateSigningKeysPython))
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "did not finish within 1 s") || !strings.Contains(string(out), "grows: False") {
		t.Fatalf("a timed-out command's child kept running:\n%s", out)
	}
}

// The health calls go over HTTPS only, with the CA and the operator
// certificate and key that healthcheck.env names, and ~/.curlrc unread
// (Sonnet N20, N21, N22).
func TestSigningKeyRotationHealthCallsUseTheOperatorCertificate(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	// A /health call reads the body: a ready answer, a newline and 200. Its
	// -w argument holds a newline, which the log shows as \n.
	script := fmt.Sprintf("#!/usr/bin/env bash\nargs=\"$*\"\necho \"curl-args ${args//$'\\n'/\\\\n}\" >> %q\n"+
		"[[ \"${@: -1}\" == */health ]] && printf '{\"status\":\"healthy\",\"ready\":true}\\n'\nprintf 200\n", filepath.Join(h.state, "calls.log"))
	if err := os.WriteFile(filepath.Join(h.bin, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	h.requireReady()
	lines := h.calls("curl-args")
	if len(lines) != 3 {
		t.Fatalf("health calls: %v", lines)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "curl-args -q ") {
			t.Fatalf("a health call does not start with -q: %s", line)
		}
		for _, want := range []string{"--proto =https", "--cacert /etc/execution-substrate/tls/ca.pem", "--cert /etc/x/op.pem",
			"--key /etc/x/op-key.pem", " https://127.0.0.1:"} {
			if !strings.Contains(line, want) {
				t.Fatalf("a health call lacks %q: %s", want, line)
			}
		}
	}
}

// Something that starts ARS after apply's stop and before the empty index
// is in place gives an ARS that keeps the retired records in memory; a
// start of a running unit does nothing, so apply restarts ARS, AGS and ES,
// and the ARS that runs at the end read the empty index (red-team RT10-7).
// The rollback restarts them the same way.
func TestSigningKeyRotationRestartsWhatSomethingElseStarted(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	startARS := func() {
		cmd := exec.Command(filepath.Join(h.bin, "systemctl"), "start", "ars")
		cmd.Dir = h.state
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("start ars: %v %s", err, out)
		}
		if loaded, err := os.ReadFile(filepath.Join(h.state, "ars-loaded-index")); err != nil || !strings.Contains(string(loaded), `"a"`) {
			t.Fatalf("the ARS started in the window did not read the old index: %q (%v)", loaded, err)
		}
	}
	stdout, stderr, code := h.runPausedAt("index-temp-written", startARS, "apply")
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rotated" {
		t.Fatalf("apply: exit %d result %v\n%s", code, r["result"], stderr)
	}
	// The operator's log says what was done (Opus re-audit 21, N3).
	if !strings.Contains(stderr, "ars, egs, ags and es restarted") || strings.Contains(stderr, "started,") {
		t.Fatalf("apply's log does not say that the four units were restarted:\n%s", stderr)
	}
	if loaded, err := os.ReadFile(filepath.Join(h.state, "ars-loaded-index")); err != nil || string(loaded) != string(h.read(rotationIndex)) || strings.Contains(string(loaded), `"a"`) {
		t.Fatalf("the ARS running after apply did not read the empty index: %q (%v); on disk %q", loaded, err, h.read(rotationIndex))
	}
	backups := h.backupDirs()
	if len(backups) != 1 {
		t.Fatalf("backups: %v", backups)
	}
	backup := backups[0]
	stdout, stderr, code = h.runPausedAt("restored-index", startARS, "rollback", "--backup-dir", backup)
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v steps %v\n%s", code, r["result"], r["rollback_steps"], stderr)
	}
	if loaded, err := os.ReadFile(filepath.Join(h.state, "ars-loaded-index")); err != nil || string(loaded) != string(h.read(rotationIndex)) {
		t.Fatalf("the ARS running after the rollback did not read the restored index: %q (%v)", loaded, err)
	}
}

// One apply or rollback at a time (red-team RT10-5, Sonnet O-S2). While an
// apply holds the lock on the backup root, here held just before it writes
// egs.json, a second apply and a rollback are refused and change nothing,
// and check names the running apply; the first apply then rotates. The
// second apply and the rollback are refused already on the user identity
// helper's lock, which the running apply holds too and which they take
// first.
func TestSigningKeyRotationRunsOneAtATime(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	earlier := h.apply()["backup_dir"].(string)
	h.makeNextKeys()
	stdout, stderr, code := h.runPausedAt("config-temp-written:egs", func() {
		mid := h.snapshot()
		calls := len(h.serviceCalls())
		const held = "another apply or rollback of this rotation"
		stdout, stderr, code := h.run("apply")
		if code != 1 || !strings.Contains(stderr, held) || strings.TrimSpace(stdout) != "" {
			t.Errorf("a second apply while one runs: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		// The running apply's backup and temporary file are its work in
		// progress: check names the lock, not them, and offers no rollback
		// that the lock would refuse (red-team re-check 19 note, Opus re-audit
		// 21 O7).
		stdout, stderr, code = h.run("check")
		if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "an apply or rollback is running now") ||
			strings.Contains(rotationProblems(r), "rollback --backup-dir") || strings.Contains(rotationProblems(r), "was left by a rotation") {
			t.Errorf("check while an apply runs: exit %d problems %v", code, r["problems"])
		}
		_, stderr, code = h.runChangingNothing("rollback", "--backup-dir", earlier)
		if code != 1 || !strings.Contains(stderr, held) {
			t.Errorf("a rollback while an apply runs: exit %d\n%s", code, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), mid) || len(h.serviceCalls()) != calls {
			t.Error("a refused run changed something")
		}
	}, "apply")
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rotated" {
		t.Fatalf("the apply that held the lock: exit %d result %v\n%s", code, r["result"], stderr)
	}
	h.requireReady()
}

// A lock that another process holds on the backup root, as an apply or a
// rollback would, stops apply and rollback, and check names it; once it
// is released, both run.
func TestSigningKeyRotationWaitsForNoOneHoldingTheLock(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	lock, err := os.Open(h.path(rotationBackupRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	for _, args := range [][]string{{"check"}, {"apply"}} {
		stdout, stderr, code := h.run(args...)
		if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "an apply or rollback is running now") {
			t.Fatalf("%s while the lock is held: exit %d problems %v", args[0], code, r["problems"])
		}
	}
	if _, stderr, code := h.runChangingNothing("rollback", "--backup-dir", backup); code != 1 || !strings.Contains(stderr, "another apply or rollback is running") {
		t.Fatalf("rollback while the lock is held: exit %d\n%s", code, stderr)
	}
	if !reflect.DeepEqual(h.snapshot(), before) {
		t.Fatal("a refused run changed a config or the index")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("rollback once the lock is released: exit %d result %v\n%s", code, r["result"], stderr)
	}
}

// Before a rollback puts the backup's index back, it keeps the index it
// replaces in the backup folder, so records ARS took since are not lost
// with no copy (red-team RT10-3). apply's own rollback keeps it too.
func TestSigningKeyRotationRollbackKeepsTheIndexItReplaces(t *testing.T) {
	// Not parallel: its second apply gives the services 1 second so the wait that must give up ends.

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	h.writeJSON(rotationIndex, map[string]any{"taken-after-the-rotation": 1}, 0o600)
	taken := h.read(rotationIndex)
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	want := filepath.Join(backup, "ars-index.replaced-"+fmt.Sprint(report["rollback_id"])+".json")
	if report["replaced_index_kept"] != want {
		t.Fatalf("the report names %v as the kept index, want %s", report["replaced_index_kept"], want)
	}
	kept, err := os.ReadFile(want)
	if err != nil || !bytes.Equal(kept, taken) {
		t.Fatalf("the kept index %q (%v), want the replaced one %q", kept, err, taken)
	}
	if st, err := os.Lstat(want); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the kept index is not 0600: %v %v", st, err)
	}

	h = newRotationHost(t)
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
	h.mark("unhealthy-after-es-start-1")
	stdout, stderr, code = h.run("apply")
	report = h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" {
		t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
	}
	want = filepath.Join(fmt.Sprint(report["backup_dir"]), "ars-index.replaced-apply.json")
	if kept, err := os.ReadFile(want); err != nil || string(kept) != "{}\n" || report["replaced_index_kept"] != want {
		t.Fatalf("apply's rollback kept %q (%v) as %v, want the empty index at %s", kept, err, report["replaced_index_kept"], want)
	}
}

// A folder named like a rotation's temporary file is no rotation's: ARS's
// account owns the folder that holds the index and can make one there.
// check names it with advice that works, and a rollback leaves it in place,
// removes the files a stopped rotation left beside it, and still says
// rolled_back (red-team 10 note on local denial of service).
func TestSigningKeyRotationLeavesAFolderNamedLikeATemporaryFile(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	backup := h.apply()["backup_dir"].(string)
	name := ".index.json.signing-key-rotation.planted"
	planted := filepath.Join(filepath.Dir(h.path(rotationIndex)), name)
	if err := os.Mkdir(planted, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted+"-file", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	shown := "/" + filepath.Dir(rotationIndex) + "/" + name
	stdout, stderr, code := h.run("check")
	problems := rotationProblems(h.report(stdout, stderr, code))
	if code != 1 || !strings.Contains(problems, shown+" is a folder named like a rotation's temporary file; no rotation makes folders, so `rollback` leaves it") ||
		strings.Contains(problems, shown+" was left by a rotation") || !strings.Contains(problems, shown+"-file was left by a rotation") {
		t.Fatalf("check with a planted folder: exit %d problems %v", code, problems)
	}
	stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback with a planted folder: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr)
	}
	if fmt.Sprint(report["folders_left_in_place"]) != "["+shown+"]" || fmt.Sprint(report["removed"]) != "["+shown+"-file]" {
		t.Fatalf("the rollback left %v and removed %v, want [%s] and [%s-file]", report["folders_left_in_place"], report["removed"], shown, shown)
	}
	if st, err := os.Lstat(planted); err != nil || !st.IsDir() {
		t.Fatalf("the planted folder is gone: %v %v", st, err)
	}
	if _, err := os.Lstat(planted + "-file"); !os.IsNotExist(err) {
		t.Fatalf("the temporary file beside it is still there: %v", err)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
	stdout, stderr, code = h.run("check")
	if problems := rotationProblems(h.report(stdout, stderr, code)); code != 1 || !strings.Contains(problems, shown+" is a folder named like") {
		t.Fatalf("check after the rollback: exit %d problems %v", code, problems)
	}
	if err := os.Remove(planted); err != nil {
		t.Fatal(err)
	}
	h.requireReady()
}

// A run that ends between apply's inspection and its lock can leave a
// backup that is not settled; apply reads the backups again under the lock
// and refuses, changing nothing (red-team RT10-5).
func TestSigningKeyRotationRereadsTheBackupsUnderTheLock(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	calls := len(h.serviceCalls())
	late := filepath.Join(h.path(rotationBackupRoot), "20261127T000000Z-late")
	stdout, stderr, code := h.runPausedAt("inspected", func() {
		if err := os.MkdirAll(late, 0o700); err != nil {
			t.Fatal(err)
		}
	}, "apply")
	shown := "/" + rotationBackupRoot + "/" + filepath.Base(late)
	if code != 1 || !strings.Contains(stderr, "a rotation did not finish") || !strings.Contains(stderr, shown) ||
		!strings.Contains(stderr, "nothing was changed") {
		t.Fatalf("apply with a backup that appeared after its inspection: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != calls {
		t.Fatal("the refused apply changed something")
	}
	if dirs := h.backupDirs(); len(dirs) != 1 {
		t.Fatalf("backup folders after the refused apply: %v", dirs)
	}
}

// A backup whose records cannot be read is named by check, never passed
// over: it may hold the only record of an unfinished rollback (red-team
// RT10-9, push mutant P19).
func TestSigningKeyRotationNamesABackupWhoseRecordsCannotBeRead(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	summary := filepath.Join(backup, "summary.json")
	if err := os.WriteFile(summary, []byte("{\"result\": \"rotated\""), 0o600); err != nil {
		t.Fatal(err)
	}
	shown := "/" + rotationBackupRoot + "/" + filepath.Base(backup)
	for _, mode := range []string{"check", "apply"} {
		stdout, stderr, code := h.run(mode)
		if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "cannot read the records of "+shown) {
			t.Fatalf("%s with an unreadable summary: exit %d problems %v", mode, code, r["problems"])
		}
	}
}

// An ARS that something else starts between the stop and the restart holds
// the index it read then, and writes its whole index from memory on every
// registration; one that a publish reaches before the restart stops it puts
// the retired records back on disk (red-team re-check 19, RT19-1). apply
// reads the index once more after the restarts and rolls back when a record
// of the retired index is in it, keeping that index. A record of the same
// artifact published again under the new key differs from the retired one
// and passes.
func TestSigningKeyRotationRollsBackWhenAnEarlyARSWritesTheRetiredIndexBack(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	writtenBack := `{"a": 1, "b": 2, "c": 3, "z": 26}` + "\n"
	h.markWith("write-index-once-at-restart-ars", writtenBack)
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" ||
		!strings.Contains(fmt.Sprint(report["failure"]), "holds 3 record(s) of the retired index again after the restart") {
		t.Fatalf("apply with the retired index written back: exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
	kept := filepath.Join(fmt.Sprint(report["backup_dir"]), "ars-index.replaced-apply.json")
	if data, err := os.ReadFile(kept); err != nil || string(data) != writtenBack || report["replaced_index_kept"] != kept {
		t.Fatalf("the rollback kept %q (%v) as %v, want the written-back index at %s", data, err, report["replaced_index_kept"], kept)
	}
	h.requireReady()

	t.Run("a record published again since", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		h.markWith("write-index-once-at-restart-ars", `{"a": {"published": "again, under the new key"}}`+"\n")
		if r := h.apply(); r["result"] != "rotated" {
			t.Fatalf("apply with a record published again: result %v", r["result"])
		}
	})
	t.Run("an index that is not an object of records", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		h.markWith("write-index-once-at-restart-ars", "[1, 2, 3]\n")
		stdout, stderr, code := h.run("apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "index.json is not a JSON object of records") {
			t.Fatalf("apply with an index ARS does not write: exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
		}
		if !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatal("the rollback did not put the configs and the index back")
		}
	})
}

// The same in a rollback: an early ARS that writes the index it read over
// the copy put back drops records ES trusts again. The rollback reads the
// index once more after the restarts and ends rollback_failed, naming the
// copy and the kept index; check names the backup, and a second rollback
// settles it, keeping the index it replaces (red-team re-check 19, RT19-1).
func TestSigningKeyRotationRollbackFailsWhenAnEarlyARSWritesOverTheIndexPutBack(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	backup := h.apply()["backup_dir"].(string)
	// What an ARS started in the window would hold: the rotated index with
	// a record of a published again under the new key, and one new record.
	writtenOver := `{"a": {"published": "again, under the new key"}, "b": 2, "c": 3, "w": 23}` + "\n"
	h.markWith("write-index-once-at-restart-ars", writtenOver)
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	failure := fmt.Sprint(report["rollback_failure"])
	if code != 1 || report["result"] != "rollback_failed" ||
		!strings.Contains(failure, "lacks 1 record(s) of the copy put back after the restart") ||
		!strings.Contains(failure, filepath.Join(backup, "ars-index.json")) ||
		!strings.Contains(failure, fmt.Sprint(report["replaced_index_kept"])) {
		t.Fatalf("rollback with another index written over the copy: exit %d result %v failure %s\n%s", code, report["result"], failure, stderr)
	}
	stdout, stderr, code = h.run("check")
	if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
		t.Fatalf("check after the failed rollback: exit %d problems %v", code, r["problems"])
	}
	stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
	report = h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("the second rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the second rollback did not put the configs and the index back")
	}
	if data, err := os.ReadFile(fmt.Sprint(report["replaced_index_kept"])); err != nil || string(data) != writtenOver {
		t.Fatalf("the second rollback kept %q (%v), want the index written over the copy", data, err)
	}
	h.requireReady()

	t.Run("an index that cannot be read after the restart", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		backup := h.apply()["backup_dir"].(string)
		h.markWith("write-index-once-at-restart-ars", "[1, 2, 3]\n")
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		failure := fmt.Sprint(report["rollback_failure"])
		if code != 1 || report["result"] != "rollback_failed" || !strings.Contains(failure, "cannot be read after the restart") ||
			!strings.Contains(failure, "is not a JSON object of records") {
			t.Fatalf("rollback with an index ARS does not write: exit %d result %v failure %s\n%s", code, report["result"], failure, stderr)
		}
		stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("the second rollback: exit %d result %v\n%s", code, r["result"], stderr)
		}
	})
}

// apply's own rollback that cannot put the index back ends rollback_failed
// and records it in summary.json, and check names the backup until a
// rollback settles it (red-team RT10-2's second case; Opus re-audit 21,
// mutant A01).
func TestSigningKeyRotationApplyOwnRollbackFailedIsRecordedAndNamed(t *testing.T) {
	// Not parallel: its cases give the services 1 second so the wait that must give up ends.

	h := newRotationHost(t)
	before := h.snapshot()
	h.mark("unhealthy-after-es-start-1")
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_FAIL_AT=index-replaced-kept", "SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rollback_failed" {
		t.Fatalf("apply whose rollback cannot put the index back: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr)
	}
	backup := report["backup_dir"].(string)
	summary, err := os.ReadFile(filepath.Join(backup, "summary.json"))
	if err != nil || !strings.Contains(string(summary), `"result": "rollback_failed"`) {
		t.Fatalf("summary.json does not record rollback_failed: %v\n%s", err, summary)
	}
	h.env = nil
	stdout, stderr, code = h.run("check")
	if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
		t.Fatalf("check after apply's failed rollback: exit %d problems %v", code, r["problems"])
	}
	stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("rollback after apply's failed rollback: exit %d result %v steps %v\n%s", code, r["result"], r["rollback_steps"], stderr)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
	h.requireReady()

	t.Run("a config it cannot put back", func(t *testing.T) {
		h := newRotationHost(t)
		before := h.snapshot()
		h.mark("unhealthy-after-es-start-1")
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_FAIL_AT=restored-ags.json", "SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
		stdout, stderr, code := h.run("apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rollback_failed" {
			t.Fatalf("apply whose rollback cannot put ags.json back: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr)
		}
		h.env = nil
		stdout, stderr, code = h.run("rollback", "--backup-dir", report["backup_dir"].(string))
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("rollback after apply's failed rollback: exit %d result %v\n%s", code, r["result"], stderr)
		}
	})
}

// A rollback whose restart step fails is not rolled_back, even when every
// service answers by the end: here EGS accepts connections only after the
// rollback's wait for it gave up, so AGS and ES were restarted before EGS
// listened (Opus re-audit 21, mutant A28).
func TestSigningKeyRotationRollbackNamesAFailedRestartStepEvenWhenTheServicesAnswer(t *testing.T) {
	// Not parallel: it times a 2-second wait against a 2.6-second listen delay.
	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	h.markWith("listen-delay-egs", "2.6")
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=2"}
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back_unhealthy" {
		t.Fatalf("rollback whose wait for EGS gave up: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr)
	}
	if steps := fmt.Sprint(report["rollback_steps"]); !strings.Contains(steps, "EGS does not accept connections") {
		t.Fatalf("the rollback did not record the failed wait: %s", steps)
	}
	if after, ok := report["after_rollback"].(map[string]any); !ok || len(after) == 0 {
		t.Fatalf("the rollback did not record that the services answer: %v", report["after_rollback"])
	}
}

// Removing an incomplete backup is a rollback too: while another run holds
// the lock (an apply still writing that backup), the removal is refused and
// the folder kept; once the lock is free it goes (Opus re-audit 21 mutant
// A06, Sonnet re-audit 20 mutant S18).
func TestSigningKeyRotationRollbackOfAnIncompleteBackupWaitsForTheLock(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_KILL_AT=backup-written"}
	if _, _, code := h.run("apply"); code != -1 && code != 137 {
		t.Fatalf("apply was not killed: exit %d", code)
	}
	h.env = nil
	dirs := h.backupDirs()
	if len(dirs) != 1 || !strings.HasPrefix(filepath.Base(dirs[0]), ".incomplete-") || !reflect.DeepEqual(h.snapshot(), before) {
		t.Fatalf("after a kill while the backup was made: backups %v", dirs)
	}
	lock, err := os.Open(h.path(rotationBackupRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := h.runChangingNothing("rollback", "--backup-dir", dirs[0]); code != 1 || !strings.Contains(stderr, "another apply or rollback is running") {
		t.Fatalf("removal of an incomplete backup while the lock is held: exit %d\n%s", code, stderr)
	}
	if got := h.backupDirs(); !reflect.DeepEqual(got, dirs) {
		t.Fatalf("a refused removal changed the backups: %v", got)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := h.run("rollback", "--backup-dir", dirs[0])
	if code != 0 || !strings.Contains(stdout, "removed_incomplete_backup") || len(h.backupDirs()) != 0 {
		t.Fatalf("removal once the lock is released: exit %d\n%s\n%s", code, stdout, stderr)
	}
}

// apply waits a few seconds for the lock, so a check that holds it for a
// moment does not refuse the run (Opus re-audit 21, O1 and mutant A36).
func TestSigningKeyRotationWaitsBrieflyForACheckHoldingTheLock(t *testing.T) {
	// Not parallel: it holds the lock for 1.5 seconds to test the 3-second lock wait.
	h := newRotationHost(t)
	if err := os.MkdirAll(h.path(rotationBackupRoot), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.Open(h.path(rotationBackupRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	unlocked := make(chan struct{})
	stdout, stderr, code := h.runPausedAt("inspected", func() {
		fd := int(lock.Fd())
		if err := syscall.Flock(fd, syscall.LOCK_SH); err != nil {
			t.Fatal(err)
		}
		go func() {
			defer close(unlocked)
			time.Sleep(1500 * time.Millisecond)
			_ = syscall.Flock(fd, syscall.LOCK_UN)
		}()
	}, "apply")
	<-unlocked
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rotated" {
		t.Fatalf("apply while a check held the lock for a moment: exit %d result %v\n%s", code, r["result"], stderr)
	}
}

// A folder named like a temporary file beside the configs is named by check
// too, not only one beside the index (Sonnet re-audit 20, mutant P12).
func TestSigningKeyRotationNamesAFolderNamedLikeATemporaryFileBesideTheConfigs(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	planted := filepath.Join(h.path("etc/execution-substrate"), ".ags.json.signing-key-rotation.planted")
	if err := os.Mkdir(planted, 0o755); err != nil {
		t.Fatal(err)
	}
	shown := "/etc/execution-substrate/.ags.json.signing-key-rotation.planted"
	stdout, stderr, code := h.run("check")
	if problems := rotationProblems(h.report(stdout, stderr, code)); code != 1 || !strings.Contains(problems, shown+" is a folder named like a rotation's temporary file") {
		t.Fatalf("check with a planted folder beside the configs: exit %d problems %v", code, problems)
	}
}
