package scripts_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests of what the rotation asks of the running services and of systemd:
// that each service sees the host's own config and index files (red-team
// RT10-4), that a starting ARS is not taken for a stopped one, that a
// --host-root bind of / is the host (red-team re-check 19, RT19-2), that a
// rollback compares what it put back the same way (Codex review, re-check
// 23), and that a rollback that cannot keep the index it replaces leaves
// it alone.

var rotationServiceFiles = []string{
	"etc/execution-substrate/ags.json", "etc/execution-substrate/egs.json", "etc/execution-substrate/es.json",
	"etc/execution-substrate/ars.json", rotationIndex,
}

// otherRoot makes a folder a unit can be shown as its root folder, holding
// a copy of each config and of the index at the paths the unit reads: the
// files a unit with a RootDirectory= or BindPaths= of its own would read.
func (h *rotationHost) otherRoot() string {
	h.t.Helper()
	real, err := filepath.EvalSymlinks(h.root)
	if err != nil {
		h.t.Fatal(err)
	}
	other := filepath.Join(h.t.TempDir(), "other")
	for _, rel := range rotationServiceFiles {
		path := filepath.Join(other, real, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(path, h.read(rel), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
	return other
}

// showRoot makes the unit's stand-in process see root as its root folder.
func (h *rotationHost) showRoot(unit, root string) {
	h.t.Helper()
	pid := map[string]string{"ars": "4101", "egs": "4102", "ags": "4103", "es": "4104"}[unit]
	link := filepath.Join(h.state, "proc", pid, "root")
	if err := os.Remove(link); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(root, link); err != nil {
		h.t.Fatal(err)
	}
}

// rotationShownBackup is the name the helper gives a backup folder: under
// the backup root as the host sees it.
func rotationShownBackup(backup string) string {
	return "/" + rotationBackupRoot + "/" + filepath.Base(backup)
}

// seenAs makes a process of the fake /proc with the pid given that sees
// root as its root folder, for a unit whose MainPID names it.
func (h *rotationHost) seenAs(pid, root string) {
	h.t.Helper()
	dir := filepath.Join(h.state, "proc", pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(dir, "root")); err != nil {
		h.t.Fatal(err)
	}
}

// The ExecStart rule pins the command line only. A unit's own root folder
// or mounts can show its service other files under the config's name, and
// the service would then keep the retired key while apply said rotated.
// check and apply compare each config (and ARS's index) with the file the
// unit's main process sees there, and refuse before anything changes.
func TestSigningKeyRotationRefusesAServiceThatSeesOtherFiles(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, h *rotationHost)
		want  string
	}{
		{"AGS has a root folder of its own", func(t *testing.T, h *rotationHost) { h.showRoot("ags", h.otherRoot()) },
			"ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
		{"ES sees a symbolic link where its config is", func(t *testing.T, h *rotationHost) {
			other := h.otherRoot()
			real, err := filepath.EvalSymlinks(h.root)
			if err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(other, real, "etc/execution-substrate/es.json")
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(h.path("etc/execution-substrate/es.json"), link); err != nil {
				t.Fatal(err)
			}
			h.showRoot("es", other)
		}, "/etc/execution-substrate/es.json is a symbolic link there"},
		{"AGS has no main process", func(t *testing.T, h *rotationHost) { h.markWith("mainpid-ags", "0") },
			"ags.service has no main process, so the files it reads cannot be compared"},
		{"ARS's main process is gone", func(t *testing.T, h *rotationHost) { h.markWith("mainpid-ars", "4999") },
			"cannot see /etc/execution-substrate/ars.json as ars sees it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			tc.setup(t, h)
			before := h.snapshot()
			stdout, stderr, code := h.run("check")
			if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), tc.want) {
				t.Fatalf("check: exit %d problems %v, want %q", code, r["problems"], tc.want)
			}
			stdout, stderr, code = h.run("apply")
			if code != 1 || !strings.Contains(stdout, tc.want) || !strings.Contains(stderr, "nothing was changed") {
				t.Fatalf("apply: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			if !reflect.DeepEqual(h.snapshot(), before) || len(h.backupDirs()) != 0 {
				t.Fatalf("a refused apply changed the host: backups %v", h.backupDirs())
			}
		})
	}
}

// After the restarts, apply asks again: a unit restarted into a root
// folder of its own, or a config a command at the unit's start rewrote, is
// a failure, and so is a unit with no main process to compare: apply rolls
// back. A unit that keeps its own root folder when the rollback restarts it
// still sees other files, so the rollback ends rollback_failed, and a
// second one settles it once the unit sees the host's files.
func TestSigningKeyRotationRollsBackWhenARestartedServiceSeesOtherFiles(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		setup func(h *rotationHost)
		want  string
		// unit still sees its own root folder when the rollback restarts it,
		// so the rollback ends rollback_failed until it sees the host's
		// files again; "" when nothing is left for the rollback to find.
		unit string
	}{
		{"EGS restarted with a root folder of its own", func(h *rotationHost) {
			h.markWith("proc-root-once-at-restart-egs", h.otherRoot())
		}, "egs sees another file at /etc/execution-substrate/egs.json than the host has there", "egs"},
		{"ARS restarted with a root folder of its own", func(h *rotationHost) {
			h.markWith("proc-root-once-at-restart-ars", h.otherRoot())
		}, "ars sees another file at /etc/execution-substrate/ars.json than the host has there", "ars"},
		{"AGS's config written again when it starts", func(h *rotationHost) {
			h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
		}, "/etc/execution-substrate/ags.json no longer holds what the rotation wrote after ags restarted", ""},
		// apply's comparison requires each unit to show its main process
		// (only the rollback's leaves a unit without one to the health
		// check). AGS shows it to the first reading, then none after the
		// restarts (re-check 23, R06).
		{"AGS with no main process after the restarts", func(h *rotationHost) {
			h.markWith("mainpid-seq-ags", "4103\n0\n0\n0\n")
		}, "ags.service has no main process, so the files it reads cannot be compared", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			before := h.snapshot()
			tc.setup(h)
			stdout, stderr, code := h.run("apply")
			report := h.report(stdout, stderr, code)
			want := "rolled_back"
			if tc.unit != "" {
				want = "rollback_failed"
			}
			if code != 1 || report["result"] != want || !strings.Contains(fmt.Sprint(report["failure"]), tc.want) {
				t.Fatalf("apply: exit %d result %v failure %v, want %s and %q\n%s", code, report["result"], report["failure"], want, tc.want, stderr)
			}
			if !sameAfterRollback(t, h.snapshot(), before) {
				t.Fatal("the rollback did not put the configs and the index back")
			}
			if tc.unit != "" {
				if failure := fmt.Sprint(report["rollback_failure"]); !strings.Contains(failure, tc.want) {
					t.Fatalf("the rollback's failure %q does not name %q", failure, tc.want)
				}
				h.showRoot(tc.unit, "/")
				stdout, stderr, code = h.run("check")
				if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
					t.Fatalf("check after the failed rollback: exit %d problems %v", code, r["problems"])
				}
				stdout, stderr, code = h.run("rollback", "--backup-dir", report["backup_dir"].(string))
				if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
					t.Fatalf("the second rollback: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
				}
			}
			h.requireReady()
		})
	}
}

// A rollback compares what it put back the way apply compares what it
// wrote: once the services have restarted, each unit that runs must see
// the host's config (and ARS its index), and each config must still hold
// the copy put back, since a command a unit runs when it starts could
// write it again. Otherwise the rollback ends rollback_failed, check names
// the backup, and a second rollback settles it (Codex review of ES PR #76
// at afb5bac). A unit that does not run after the rollback, or whose
// process is gone on every read, is the health check's to judge:
// TestSigningKeyRotationRollbackTriesEveryStep ends rolled_back_unhealthy.
// Its config's bytes are still compared, and a comparison problem fails
// the rollback whether or not the services answer.
func TestSigningKeyRotationRollbackComparesWhatItPutBackAfterTheRestarts(t *testing.T) {
	// Not parallel: two cases give the services 1 second so the wait that must give up ends.
	runCase := func(t *testing.T, setup, fix func(h *rotationHost), want string) {
		h := newRotationHost(t)
		before := h.snapshot()
		backup := h.apply()["backup_dir"].(string)
		setup(h)
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		if failure := fmt.Sprint(report["rollback_failure"]); code != 1 || report["result"] != "rollback_failed" || !strings.Contains(failure, want) {
			t.Fatalf("rollback: exit %d result %v failure %s, want %q\n%s", code, report["result"], failure, want, stderr)
		}
		stdout, stderr, code = h.run("check")
		if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
			t.Fatalf("check after the failed rollback: exit %d problems %v", code, r["problems"])
		}
		fix(h)
		stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
			t.Fatalf("the second rollback: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
		}
		if !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatal("the second rollback did not put the configs and the index back")
		}
		h.requireReady()
	}
	for _, tc := range []struct {
		name  string
		setup func(h *rotationHost)
		fix   func(h *rotationHost)
		want  string
	}{
		{"a config written again when its unit starts", func(h *rotationHost) {
			// What a unit that renders its config when it starts writes:
			// the rotated config the rollback replaced.
			h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
		}, func(*rotationHost) {}, "/etc/execution-substrate/ags.json no longer holds what the rollback put back after ags restarted"},
		{"AGS restarted with a root folder of its own", func(h *rotationHost) {
			h.markWith("proc-root-once-at-restart-ags", h.otherRoot())
		}, func(h *rotationHost) { h.showRoot("ags", "/") },
			"ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
		{"ARS restarted with a root folder of its own", func(h *rotationHost) {
			h.markWith("proc-root-once-at-restart-ars", h.otherRoot())
		}, func(h *rotationHost) { h.showRoot("ars", "/") },
			"ars sees another file at /var/lib/ars/index.json than the host has there"},
		// AGS's process sees another file on the first read and is gone on
		// the next two: what was seen is still named, not cleared by a
		// process that is gone (as one systemd restarts would be).
		{"AGS seen with a root folder of its own, then gone", func(h *rotationHost) {
			h.seenAs("4199", h.otherRoot())
			h.markWith("mainpid-seq-ags", "4199\n4198\n4198\n")
		}, func(*rotationHost) {}, "ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
		// The same with no main process on the next two reads (MainPID=0,
		// as for a unit systemd is about to restart) instead of a process
		// that is gone (re-check 23: Opus R01, Sonnet S08).
		{"AGS seen with a root folder of its own, then with no main process", func(h *rotationHost) {
			h.seenAs("4199", h.otherRoot())
			h.markWith("mainpid-seq-ags", "4199\n0\n0\n")
		}, func(*rotationHost) {}, "ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
		// A process that is gone on the first read is not compared on that
		// read; the next read finds the process systemd started, which sees
		// another file (re-check 23, R04: one read would miss it).
		{"AGS gone on the first read, then seen with a root folder of its own", func(h *rotationHost) {
			h.seenAs("4199", h.otherRoot())
			h.markWith("mainpid-seq-ags", "4198\n4199\n4199\n")
		}, func(*rotationHost) {}, "ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
		// A process that runs but whose root folder has no config is not a
		// process that is gone: the rollback names the file it cannot
		// compare (re-check 23, R03).
		{"AGS restarted with a root folder that has no config", func(h *rotationHost) {
			h.markWith("proc-root-once-at-restart-ags", h.t.TempDir())
		}, func(h *rotationHost) { h.showRoot("ags", "/") },
			"cannot see /etc/execution-substrate/ags.json as ags sees it"},
		// A unit with no main process is not compared by view, but its
		// config's bytes still are (re-check 23, R02).
		{"EGS's config written again when it starts, EGS with no main process", func(h *rotationHost) {
			h.markWith("write-config-once-at-restart-egs", string(h.read(rotationConfigPaths["egs"])))
			h.markWith("mainpid-egs", "0")
		}, func(h *rotationHost) { h.unmark("mainpid-egs") },
			"/etc/execution-substrate/egs.json no longer holds what the rollback put back after egs restarted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runCase(t, tc.setup, tc.fix, tc.want)
		})
	}

	// A comparison problem fails the rollback also when a service does not
	// answer afterwards: the result says the files are not all back
	// (rollback_failed, which check names and a second rollback may
	// settle), not rolled_back_unhealthy (re-check 23, R05).
	t.Run("a config written again while another service does not answer", func(t *testing.T) {
		// Not parallel: this case gives the services 1 second so the wait that must give up ends.
		runCase(t, func(h *rotationHost) {
			h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
			h.mark("fail-restart-egs-always")
			h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
		}, func(h *rotationHost) {
			h.unmark("fail-restart-egs-always")
			h.env = nil
		}, "/etc/execution-substrate/ags.json no longer holds what the rollback put back after ags restarted")
	})

	// apply's own rollback: ES does not answer after the restarts, and AGS
	// writes the rotated config again when the rollback restarts it (the
	// rollback puts EGS's config back first, so AGS's still holds the
	// rotated one when the rollback has just put EGS's back).
	t.Run("apply's own rollback", func(t *testing.T) {
		h := newRotationHost(t)
		before := h.snapshot()
		h.mark("unhealthy-after-es-start-1")
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
		stdout, stderr, code := h.runPausedAt("restored-egs.json", func() {
			h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
		}, "apply")
		report := h.report(stdout, stderr, code)
		want := "/etc/execution-substrate/ags.json no longer holds what the rollback put back after ags restarted"
		if failure := fmt.Sprint(report["rollback_failure"]); code != 1 || report["result"] != "rollback_failed" || !strings.Contains(failure, want) {
			t.Fatalf("apply: exit %d result %v failure %s, want %q\n%s", code, report["result"], failure, want, stderr)
		}
		backup := report["backup_dir"].(string)
		h.env = nil
		if summary, err := os.ReadFile(filepath.Join(backup, "summary.json")); err != nil || !strings.Contains(string(summary), `"result": "rollback_failed"`) {
			t.Fatalf("summary.json does not record rollback_failed: %v\n%s", err, summary)
		}
		stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("the second rollback: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
		}
		h.requireReady()
	})

	// Each path is read up to three times, so a process systemd replaces
	// between two reads is not taken for a bad view: AGS's process sees
	// another file on the first read and the host's on the second, and the
	// rollback ends rolled_back (Sonnet re-check 23, mutant S10: one read
	// ends rollback_failed).
	t.Run("a unit that sees the host's files on a later read", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		backup := h.apply()["backup_dir"].(string)
		h.seenAs("4199", h.otherRoot())
		h.markWith("mainpid-seq-ags", "4199\n4103\n")
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("rollback: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
		}
		h.requireReady()
	})
}

// After a rollback_failed, check says what a rollback of that backup would
// do, read the way the rollback reads it (Sonnet re-check 23, O23-2). A
// unit that writes a third content into its config when the rollback
// restarts it leaves a config that is neither the rotated one nor the one
// replaced: a rollback refuses that backup until the backup's copy is put
// back by hand, so check says so instead of offering a rollback that
// refuses, and the refusal names the failed rollback, not an older backup.
// A backup a rollback cannot read is named as such.
func TestSigningKeyRotationAdviceAfterAFailedRollbackIsWhatARollbackDoes(t *testing.T) {
	t.Parallel()

	t.Run("a unit writes a third content into its config", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		backup := h.apply()["backup_dir"].(string)
		h.markWith("write-config-once-at-restart-ags", `{"third": "content"}`+"\n")
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		want := "/etc/execution-substrate/ags.json no longer holds what the rollback put back after ags restarted"
		if failure := fmt.Sprint(report["rollback_failure"]); code != 1 || report["result"] != "rollback_failed" || !strings.Contains(failure, want) {
			t.Fatalf("rollback: exit %d result %v failure %s, want %q\n%s", code, report["result"], failure, want, stderr)
		}
		// Both forms of the advice keep the way out: a host settled by hand
		// lets the folder be moved out of the backup root (Sonnet re-check
		// 24, T03 and T04).
		way := "tries again, or, once the host is settled by hand, move " + rotationShownBackup(backup) + " out of /" + rotationBackupRoot
		stdout, stderr, code = h.checkChangingNothing()
		problems := rotationProblems(h.report(stdout, stderr, code))
		for _, want := range []string{
			"could not put everything back (rollback_failed); /etc/execution-substrate/ags.json is neither the config this backup's rotation wrote nor the one it replaced, so a rollback refuses it until the backup's copy of each such config",
			"is put back by hand; then `rollback --backup-dir", way,
		} {
			if code != 1 || !strings.Contains(problems, want) {
				t.Fatalf("check after the failed rollback: exit %d problems %s, want %q", code, problems, want)
			}
		}
		held := h.snapshot()
		stdout, stderr, code = h.runChangingNothing("rollback", "--backup-dir", backup)
		want = "/etc/execution-substrate/ags.json is neither the config this backup's rotation wrote nor the one it replaced; the last rollback of this backup could not put everything back and a config changed since: put the backup's copy of each such config"
		if code != 1 || stdout != "" || !strings.Contains(stderr, want) || strings.Contains(stderr, "latest rotation") {
			t.Fatalf("the second rollback: exit %d stdout %s stderr %s, want a refusal %q", code, stdout, stderr, want)
		}
		if !reflect.DeepEqual(h.snapshot(), held) {
			t.Fatal("the refused rollback changed a file")
		}
		// What the advice says: the backup's copy put back by hand.
		copy, err := os.ReadFile(filepath.Join(backup, "ags.json"))
		if err != nil {
			t.Fatal(err)
		}
		h.write(rotationConfigPaths["ags"], copy, 0o640)
		stdout, stderr, code = h.checkChangingNothing()
		if problems := rotationProblems(h.report(stdout, stderr, code)); code != 1 || !strings.Contains(problems, "could not put everything back (rollback_failed); `rollback --backup-dir "+rotationShownBackup(backup)+"` "+way) {
			t.Fatalf("check once the copy is back: exit %d problems %s", code, problems)
		}
		stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("the rollback once the copy is back: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
		}
		h.requireReady()
	})

	// Each config that holds neither the rotated nor the replaced config is
	// named, by check's advice and by the refusal, one config or two at
	// once (Sonnet re-check 24, T02 and T05).
	for _, tc := range []struct {
		name    string
		configs []string
	}{
		{"EGS's config changed by hand after the failed rollback", []string{"egs"}},
		{"AGS's config changed by hand after the failed rollback", []string{"ags"}},
		{"ES's config changed by hand after the failed rollback", []string{"es"}},
		{"EGS's and ES's configs changed by hand after the failed rollback", []string{"egs", "es"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			backup := h.apply()["backup_dir"].(string)
			h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
			stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
			if r := h.report(stdout, stderr, code); code != 1 || r["result"] != "rollback_failed" {
				t.Fatalf("rollback: exit %d result %v\n%s", code, r["result"], stderr)
			}
			for _, config := range tc.configs {
				h.write(rotationConfigPaths[config], []byte(`{"third": "`+config+`"}`+"\n"), 0o640)
			}
			stdout, stderr, code = h.checkChangingNothing()
			problems := rotationProblems(h.report(stdout, stderr, code))
			held := h.snapshot()
			_, refusal, rcode := h.runChangingNothing("rollback", "--backup-dir", backup)
			if code != 1 || rcode != 1 || !strings.Contains(problems, "is put back by hand; then `rollback --backup-dir") {
				t.Fatalf("check: exit %d problems %s; rollback: exit %d", code, problems, rcode)
			}
			for _, config := range tc.configs {
				want := "/etc/execution-substrate/" + config + ".json is neither the config this backup's rotation wrote nor the one it replaced"
				if !strings.Contains(problems, want) || !strings.Contains(refusal, want) {
					t.Fatalf("%s is not named by both\ncheck: %s\nrollback: %s", config, problems, refusal)
				}
			}
			if !reflect.DeepEqual(h.snapshot(), held) {
				t.Fatal("the refused rollback changed a file")
			}
		})
	}

	t.Run("a backup a rollback cannot read", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		backup := h.apply()["backup_dir"].(string)
		h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 1 || r["result"] != "rollback_failed" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, r["result"], stderr)
		}
		copyPath := filepath.Join(backup, "egs.json")
		copy, err := os.ReadFile(copyPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(copyPath, append(append([]byte{}, copy...), ' '), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code = h.checkChangingNothing()
		problems := rotationProblems(h.report(stdout, stderr, code))
		want := "could not put everything back (rollback_failed); a rollback cannot read that backup (the backup copy of /etc/execution-substrate/egs.json does not match its manifest); once the host is settled by hand, move"
		if code != 1 || !strings.Contains(problems, want) || strings.Contains(problems, "tries again") {
			t.Fatalf("check with a damaged backup: exit %d problems %s, want %q", code, problems, want)
		}
		if err := os.WriteFile(copyPath, copy, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
		if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("the rollback once the copy is whole: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
		}
		h.requireReady()
	})
}

// hostTree describes every file and folder under the host root: type,
// mode, owner, links, size, modification time and a hash of the bytes.
func (h *rotationHost) hostTree() map[string]string {
	h.t.Helper()
	out := map[string]string{}
	err := filepath.Walk(h.root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("no stat for %s", path)
		}
		desc := fmt.Sprintf("%v %o %d:%d links %d size %d mtime %d", info.Mode().Type(), info.Mode().Perm(), st.Uid, st.Gid,
			st.Nlink, info.Size(), info.ModTime().UnixNano())
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			desc += fmt.Sprintf(" sha256 %x", sha256.Sum256(data))
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			desc += " -> " + target
		}
		out[path] = desc
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// checkChangingNothing runs check and requires every file and folder under
// the host root, backups included, to be as it was (Sonnet re-check 27,
// O27b-3: check reads a backup to give its advice and must write none).
func (h *rotationHost) checkChangingNothing() (string, string, int) {
	h.t.Helper()
	return h.runChangingNothing("check")
}

// runChangingNothing runs the helper and requires every file and folder
// under the host root, backups included, to be as it was: check writes
// nothing, and a refused rollback changes nothing, whether it refuses
// before or after reading the backup (check 30, Sonnet O30-1, and check 35,
// O35-1: the refusal tests compared only the three configs and ARS's index).
func (h *rotationHost) runChangingNothing(args ...string) (string, string, int) {
	h.t.Helper()
	before := h.hostTree()
	stdout, stderr, code := h.run(args...)
	if after := h.hostTree(); !reflect.DeepEqual(after, before) {
		var changed []string
		for path, desc := range after {
			if before[path] != desc {
				changed = append(changed, path)
			}
		}
		for path := range before {
			if _, ok := after[path]; !ok {
				changed = append(changed, path)
			}
		}
		sort.Strings(changed)
		h.t.Fatalf("%v changed %v\nstdout %s\nstderr %s", args, changed, stdout, stderr)
	}
	return stdout, stderr, code
}

// killedAtAGSRestart runs the helper with args and requires a SIGKILL to
// stop it as AGS restarts (the fake systemctl's signal-KILL-at-restart-ags),
// where no handler can run.
func (h *rotationHost) killedAtAGSRestart(args ...string) {
	h.t.Helper()
	h.mark("signal-KILL-at-restart-ags")
	if stdout, stderr, code := h.run(args...); code != -1 && code != 137 {
		h.t.Fatalf("%v was not killed: exit %d\nstdout %s\nstderr %s", args, code, stdout, stderr)
	}
}

// rotationRunsThatDidNotFinish are the kinds of backup folder whose run did
// not finish, each stopped by a SIGKILL as AGS restarts. stop
// returns the backup folder, with every config holding the config the
// rotation wrote or the one it replaced.
var rotationRunsThatDidNotFinish = []struct {
	name    string
	stop    func(h *rotationHost) string
	named   string // how check names the backup, before its advice (%s: the backup as shown)
	does    string // what check says the rollback does there
	refusal string // what the refusal says after the configs it names (%s: the backup)
	// notSaid are the other refusals' texts.
	notSaid []string
}{
	{
		name: "a rotation that did not finish",
		stop: func(h *rotationHost) string {
			h.killedAtAGSRestart("apply")
			dirs := h.backupDirs()
			if len(dirs) != 1 {
				h.t.Fatalf("backups %v", dirs)
			}
			return dirs[0]
		},
		named:   "a rotation did not finish (it was stopped, or its summary could not be written): its backup is %s; ",
		does:    "puts that backup back",
		refusal: "a rotation of this backup did not finish and a config changed since: put the backup's copy of each such config (in %s) back by hand, then roll back again",
		notSaid: []string{"not the latest rotation's backup", "a rollback of this backup did not finish", "could not put everything back"},
	},
	{
		// A rollback of that backup stopped too: rollback-started.json,
		// and still no summary.json and no rollback.json. check names the
		// rotation, and so does the refusal (Opus re-check 27, O27-1).
		name: "a rotation that did not finish, then a rollback of it",
		stop: func(h *rotationHost) string {
			h.killedAtAGSRestart("apply")
			dirs := h.backupDirs()
			if len(dirs) != 1 {
				h.t.Fatalf("backups %v", dirs)
			}
			h.killedAtAGSRestart("rollback", "--backup-dir", dirs[0])
			return dirs[0]
		},
		named:   "a rotation did not finish (it was stopped, or its summary could not be written): its backup is %s; ",
		does:    "puts that backup back",
		refusal: "a rotation of this backup did not finish and a config changed since: put the backup's copy of each such config (in %s) back by hand, then roll back again",
		notSaid: []string{"not the latest rotation's backup", "a rollback of this backup did not finish", "could not put everything back"},
	},
	{
		// The commonest stopped rollback: the first one of a rotated
		// backup (Opus re-check 27, R27-2).
		name: "a first rollback that did not finish",
		stop: func(h *rotationHost) string {
			backup := h.apply()["backup_dir"].(string)
			h.killedAtAGSRestart("rollback", "--backup-dir", backup)
			return backup
		},
		named:   "a rollback of %s did not finish (it was stopped, or its record could not be written); ",
		does:    "finishes it",
		refusal: "a rollback of this backup did not finish and a config changed since: put the backup's copy of each such config (in %s) back by hand, then roll back again",
		notSaid: []string{"not the latest rotation's backup", "a rotation of this backup did not finish", "could not put everything back"},
	},
	{
		name: "a rollback that did not finish after a failed one",
		stop: func(h *rotationHost) string {
			backup := h.apply()["backup_dir"].(string)
			h.markWith("write-config-once-at-restart-ags", string(h.read(rotationConfigPaths["ags"])))
			stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
			if r := h.report(stdout, stderr, code); code != 1 || r["result"] != "rollback_failed" {
				h.t.Fatalf("rollback: exit %d result %v\n%s", code, r["result"], stderr)
			}
			h.killedAtAGSRestart("rollback", "--backup-dir", backup)
			return backup
		},
		named:   "a rollback of %s did not finish (it was stopped, or its record could not be written); ",
		does:    "finishes it",
		refusal: "a rollback of this backup did not finish and a config changed since: put the backup's copy of each such config (in %s) back by hand, then roll back again",
		notSaid: []string{"not the latest rotation's backup", "a rotation of this backup did not finish", "could not put everything back"},
	},
}

// A rotation or a rollback that did not finish gets the same advice as a
// failed rollback (re-check 24, Opus O24-2 and Sonnet O24-1): check reads
// the backup and the configs as a rollback does, so it does not offer a
// rollback that refuses. Each config that holds neither the rotated nor the
// replaced config is named, one or two of them (Sonnet re-check 27, O27b-2),
// with the backup's copy to put back by hand first, and the refusal says the
// same, naming the run that did not finish (Opus re-check 27, R27-1 and
// R27-2). Once the copies are back, check offers the rollback, which then
// puts everything back. A backup a rollback cannot read is named as such,
// with no rollback offered, after each of them (Sonnet re-check 27,
// O27b-1). check changes nothing under the host root in any of these states.
func TestSigningKeyRotationAdviceAfterARunThatDidNotFinishIsWhatARollbackDoes(t *testing.T) {
	t.Parallel()

	neither := func(config string) string {
		return "/etc/execution-substrate/" + config + ".json is neither the config this backup's rotation wrote nor the one it replaced"
	}
	for _, run := range rotationRunsThatDidNotFinish {
		for _, configs := range [][]string{{"ags"}, {"egs", "es"}} {
			t.Run(run.name+", "+strings.Join(configs, " and ")+" changed since", func(t *testing.T) {
				t.Parallel()

				h := newRotationHost(t)
				before := h.snapshot()
				backup := run.stop(h)
				shown := rotationShownBackup(backup)
				named := fmt.Sprintf(run.named, shown)
				rollback := "`rollback --backup-dir " + shown + "` " + run.does
				var names []string
				for _, config := range configs {
					h.write(rotationConfigPaths[config], []byte(`{"third": "`+config+`"}`+"\n"), 0o640)
					names = append(names, neither(config))
				}

				stdout, stderr, code := h.checkChangingNothing()
				problems := rotationProblems(h.report(stdout, stderr, code))
				want := named + strings.Join(names, "; ") + ", so a rollback refuses it until the backup's copy of each such config (in " +
					shown + ") is put back by hand; then " + rollback
				// Only a failed rollback's advice offers to settle the host by
				// hand instead.
				if code != 1 || !strings.Contains(problems, want) || strings.Contains(problems, "settled by hand") {
					t.Fatalf("check: exit %d problems %s, want %q", code, problems, want)
				}
				held := h.snapshot()
				stdout, stderr, code = h.runChangingNothing("rollback", "--backup-dir", backup)
				refusal := strings.Join(names, "; ") + "; " + strings.ReplaceAll(run.refusal, "%s", backup)
				if code != 1 || stdout != "" || !strings.Contains(stderr, refusal) {
					t.Fatalf("rollback: exit %d stdout %q stderr %s, want %q", code, stdout, stderr, refusal)
				}
				for _, other := range run.notSaid {
					if strings.Contains(stderr, other) {
						t.Fatalf("rollback says %q: %s", other, stderr)
					}
				}
				if !reflect.DeepEqual(h.snapshot(), held) {
					t.Fatal("the refused rollback changed a file")
				}

				for _, config := range configs {
					copy, err := os.ReadFile(filepath.Join(backup, config+".json"))
					if err != nil {
						t.Fatal(err)
					}
					h.write(rotationConfigPaths[config], copy, 0o640)
				}
				stdout, stderr, code = h.checkChangingNothing()
				problems = rotationProblems(h.report(stdout, stderr, code))
				if code != 1 || !strings.Contains(problems, named+rollback) || strings.Contains(problems, "is neither") || strings.Contains(problems, "settled by hand") {
					t.Fatalf("check once the copies are back: exit %d problems %s, want %q", code, problems, named+rollback)
				}
				stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
				if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
					t.Fatalf("the rollback once the copies are back: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
				}
				h.requireReady()
			})
		}

		t.Run(run.name+", with a backup a rollback cannot read", func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			backup := run.stop(h)
			shown := rotationShownBackup(backup)
			copyPath := filepath.Join(backup, "egs.json")
			copy, err := os.ReadFile(copyPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(copyPath, append(append([]byte{}, copy...), ' '), 0o600); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := h.checkChangingNothing()
			problems := rotationProblems(h.report(stdout, stderr, code))
			want := fmt.Sprintf(run.named, shown) + "a rollback cannot read that backup (the backup copy of /etc/execution-substrate/egs.json " +
				"does not match its manifest); once the host is settled by hand, move " + shown + " out of /" + rotationBackupRoot
			if code != 1 || !strings.Contains(problems, want) || strings.Contains(problems, run.does) {
				t.Fatalf("check with a damaged backup: exit %d problems %s, want %q", code, problems, want)
			}
			held := h.snapshot()
			if _, stderr, code := h.runChangingNothing("rollback", "--backup-dir", backup); code != 1 || !strings.Contains(stderr, "the backup copy of /etc/execution-substrate/egs.json does not match its manifest") {
				t.Fatalf("rollback of a damaged backup: exit %d stderr %s", code, stderr)
			}
			if !reflect.DeepEqual(h.snapshot(), held) {
				t.Fatal("the refused rollback changed a file")
			}
		})
	}
}

// rotationSeenByStandIn is the process that stands in for the unit's main
// process. It ends by itself with an error after 110 seconds, so a test
// that breaks off leaves no process behind.
const rotationSeenByStandIn = `import sys, time
time.sleep(110)
sys.stderr.write("stand-in main process timed out\n")
sys.exit(1)
`

// startSeenBy starts a process that stands in for the unit's main process,
// in a mount namespace of its own when mounts is not empty (each pair binds
// its first file over its second), and names it in the fake systemctl's
// MainPID. It returns once the stand-in has started, its mounts made.
func (h *rotationHost) startSeenBy(unit string, mounts [][2]string) {
	h.t.Helper()
	script := ""
	for _, m := range mounts {
		script += fmt.Sprintf("mount --bind %q %q && ", m[0], m[1])
	}
	argv := []string{"python3", "-I", "-B", "-c", rotationSeenByStandIn}
	if len(mounts) != 0 {
		argv = []string{"unshare", "-m", "sh", "-c", script + "exec python3 -I -B -c " + shellQuote(rotationSeenByStandIn)}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = h.state
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_, _ = cmd.Process.Wait()
	})
	deadline := time.Now().Add(60 * time.Second)
	for {
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", cmd.Process.Pid))
		if strings.HasPrefix(strings.TrimSpace(string(comm)), "python3") {
			break
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("the stand-in of %s did not start: %q", unit, comm)
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.markWith("mainpid-"+unit, strconv.Itoa(cmd.Process.Pid))
}

// rotationMountNamespaceProbe asks the kernel for a mount namespace.
func rotationMountNamespaceProbe(t *testing.T) error {
	probe := exec.Command("unshare", "-m", "true")
	probe.Dir = t.TempDir()
	return probe.Run()
}

// The same with the kernel's own view: real processes, the real /proc, and
// a mount namespace in which a file is bound over a config or the index,
// as systemd makes one for a unit with BindPaths= or RootDirectory=. Needs
// root to make the mounts; the CI job runs it as root.
func TestSigningKeyRotationSeesTheFilesEachServiceSeesAsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() != 0 {
		t.Skip("needs root to make mount namespaces and mounts")
	}
	if err := rotationMountNamespaceProbe(t); err != nil {
		t.Skipf("no mount namespaces here: %v", err)
	}
	for _, tc := range []struct {
		name, unit, rel, want string
	}{
		{"none", "", "", ""},
		{"a file bound over AGS's config", "ags", rotationConfigPaths["ags"],
			"ags sees another file at /etc/execution-substrate/ags.json than the host has there"},
		{"a file bound over ARS's index", "ars", rotationIndex,
			"ars sees another file at /var/lib/ars/index.json than the host has there"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			h.env = []string{"SIGNING_KEY_ROTATION_TEST_PROC=/proc"}
			for _, unit := range []string{"ars", "egs", "ags", "es"} {
				var mounts [][2]string
				if unit == tc.unit {
					copyPath := filepath.Join(t.TempDir(), "copy")
					if err := os.WriteFile(copyPath, h.read(tc.rel), 0o644); err != nil {
						t.Fatal(err)
					}
					mounts = [][2]string{{copyPath, h.path(tc.rel)}}
				}
				h.startSeenBy(unit, mounts)
			}
			stdout, stderr, code := h.run("check")
			r := h.report(stdout, stderr, code)
			if tc.want == "" {
				if code != 0 || r["result"] != "ready" {
					t.Fatalf("check with every service seeing the host's files: exit %d problems %v\n%s", code, r["problems"], stderr)
				}
				return
			}
			if code != 1 || !strings.Contains(rotationProblems(r), tc.want) {
				t.Fatalf("check: exit %d problems %v, want %q", code, r["problems"], tc.want)
			}
		})
	}
}

// The rollback's comparison with the kernel's own view: real processes,
// the real /proc, and a mount namespace in which a copy of the config
// folder is bound over /etc/execution-substrate for AGS, as BindPaths= of a
// folder or RootDirectory= would show it (re-check 23). A folder, not a
// file: renaming a file over a file's mount point detaches that mount in
// the other namespaces, so the rollback would put its copy back past it.
// Needs root to make the mount; the CI job runs it as root.
func TestSigningKeyRotationRollbackSeesARealMountNamespaceAsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() != 0 {
		t.Skip("needs root to make mount namespaces and mounts")
	}
	if err := rotationMountNamespaceProbe(t); err != nil {
		t.Skipf("no mount namespaces here: %v", err)
	}
	h := newRotationHost(t)
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_PROC=/proc"}
	before := h.snapshot()
	for _, unit := range []string{"ars", "egs", "ags", "es"} {
		h.startSeenBy(unit, nil)
	}
	backup := h.apply()["backup_dir"].(string)
	// AGS now runs in a namespace that shows a copy of the rotated configs.
	copyDir := filepath.Join(t.TempDir(), "etc-copy")
	if err := os.Mkdir(copyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"ags", "egs", "es", "ars"} {
		rel := filepath.Join("etc/execution-substrate", unit+".json")
		if err := os.WriteFile(filepath.Join(copyDir, unit+".json"), h.read(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.startSeenBy("ags", [][2]string{{copyDir, h.path("etc/execution-substrate")}})
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	want := "ags sees another file at /etc/execution-substrate/ags.json than the host has there"
	if failure := fmt.Sprint(report["rollback_failure"]); code != 1 || report["result"] != "rollback_failed" || !strings.Contains(failure, want) {
		t.Fatalf("rollback: exit %d result %v failure %s, want %q\n%s", code, report["result"], failure, want, stderr)
	}
	stdout, stderr, code = h.run("check")
	if r := h.report(stdout, stderr, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
		t.Fatalf("check after the failed rollback: exit %d problems %v", code, r["problems"])
	}
	h.startSeenBy("ags", nil)
	stdout, stderr, code = h.run("rollback", "--backup-dir", backup)
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatalf("the second rollback: exit %d result %v failure %v\n%s", code, r["result"], r["rollback_failure"], stderr)
	}
	stdout, stderr, code = h.run("check")
	if r := h.report(stdout, stderr, code); code != 0 || r["result"] != "ready" {
		t.Fatalf("check after the second rollback: exit %d problems %v\n%s", code, r["problems"], stderr)
	}
}

// A --host-root that is a bind mount of / is the host itself (Sonnet O-S3):
// it never turns the test hooks on over the host's files. Red-team re-check
// 19 found that no test pinned it (mutant M25). Needs root to make the
// mount; the CI job runs it as root.
func TestSigningKeyRotationHostRootBoundToSlashIsTheHostAsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() != 0 {
		t.Skip("needs root to make a mount namespace and a bind mount")
	}
	if err := rotationMountNamespaceProbe(t); err != nil {
		t.Skipf("no mount namespaces here: %v", err)
	}
	bind := filepath.Join(t.TempDir(), "slash")
	if err := os.Mkdir(bind, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := "/nonexistent/rotation-test-hook-systemctl"
	script := fmt.Sprintf("mount --bind / %q && exec python3 -I -B %q --host-root %q check", bind, repoPath(rotateSigningKeysPython), bind)
	cmd := exec.Command("unshare", "-m", "sh", "-c", script)
	cmd.Dir = t.TempDir()
	// The hook would turn on under a test host root; the clone check of the
	// host runs, and refuses a clone root does not own, as the CI's is.
	cmd.Env = append(os.Environ(), "SIGNING_KEY_ROTATION_TEST_SYSTEMCTL="+hook)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	_ = cmd.Run()
	out := stdout.String() + stderr.String()
	if strings.Contains(out, hook) || strings.Contains(out, fmt.Sprintf(`"host_root": %q`, bind)) {
		t.Fatalf("a --host-root bound to / turned the test hooks on:\n%s", out)
	}
	if !strings.Contains(out, `"host_root": "/"`) && !strings.Contains(out, "can change the code") {
		t.Fatalf("a --host-root bound to / did not run as the host:\n%s", out)
	}
}

// An ARS that systemd reports as activating right after the rotation
// stopped it (something else is starting it) is not stopped: apply must
// not replace the index under it (red-team re-check 19, mutant M34).
func TestSigningKeyRotationRefusesAnARSThatIsStartingAfterTheStop(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	h.markWith("stopped-state-ars", "activating")
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "ars is activating after systemctl stop ars") {
		t.Fatalf("apply with ARS activating after the stop: exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
}

// rotationFullDiskAtKeep runs the helper with every creation of a kept
// copy of the index failing as a full disk would.
const rotationFullDiskAtKeep = `import errno, os, runpy, sys
real = os.open
def fake_open(path, flags, *args, **kwargs):
    if os.path.basename(str(path)).startswith("ars-index.replaced-"):
        raise OSError(errno.ENOSPC, "No space left on device")
    return real(path, flags, *args, **kwargs)
os.open = fake_open
helper = sys.argv[1]
sys.argv = [helper] + sys.argv[2:]
runpy.run_path(helper, run_name="__main__")
`

// A rollback that cannot keep the index it would replace (a full disk)
// leaves the index in place, ends rollback_failed and is named by check
// until a rollback settles it (red-team re-check 19, mutant M06).
func TestSigningKeyRotationRollbackThatCannotKeepTheIndexLeavesItInPlace(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	backup := h.apply()["backup_dir"].(string)
	h.writeJSON(rotationIndex, map[string]any{"d": 4}, 0o600)
	withD := h.read(rotationIndex)
	wrapper := filepath.Join(h.bin, "full_disk_at_keep.py")
	if err := os.WriteFile(wrapper, []byte(rotationFullDiskAtKeep), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := h.command("rollback", "--backup-dir", backup)
	cmd.Args = append([]string{"python3", "-I", "-B", wrapper}, cmd.Args[3:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	report := h.report(stdout.String(), stderr.String(), code)
	if code != 1 || report["result"] != "rollback_failed" || !bytes.Equal(h.read(rotationIndex), withD) {
		t.Fatalf("rollback that cannot keep the index: exit %d result %v steps %v\n%s", code, report["result"], report["rollback_steps"], stderr.String())
	}
	stdout2, stderr2, code := h.run("check")
	if r := h.report(stdout2, stderr2, code); code != 1 || !strings.Contains(rotationProblems(r), "could not put everything back (rollback_failed)") {
		t.Fatalf("check after the failed rollback: exit %d problems %v", code, r["problems"])
	}
	stdout2, stderr2, code = h.run("rollback", "--backup-dir", backup)
	report = h.report(stdout2, stderr2, code)
	if code != 0 || report["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatalf("the second rollback: exit %d result %v\n%s", code, report["result"], stderr2)
	}
	if data, err := os.ReadFile(fmt.Sprint(report["replaced_index_kept"])); err != nil || !bytes.Equal(data, withD) {
		t.Fatalf("the second rollback kept %q (%v), want the index with record d", data, err)
	}
}
