package scripts_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

const upgradeRestoredLine = "files restored from "

// wrapSystemctlForPartialAnswer makes the read of all services run actions
// instead of answering, while the marker services-cut-short is present.
func wrapSystemctlForPartialAnswer(t *testing.T, h *upgradeHost, actions string) {
	t.Helper()
	if err := os.Rename(filepath.Join(h.bin, "systemctl"), filepath.Join(h.bin, "systemctl-original")); err != nil {
		t.Fatal(err)
	}
	body := "#!/usr/bin/env bash\nset -u\n" +
		"if [[ -e \"$FAKE_STATE/services-cut-short\" && \"$1\" == is-active && $# -gt 2 ]]; then\n" + actions + "\nfi\n" +
		"exec \"$(dirname \"$0\")/systemctl-original\" \"$@\"\n"
	testutil.WriteExecutable(t, filepath.Join(h.bin, "systemctl"), []byte(body), 0o755)
}

// eventTexts returns the events of a report of apply, in order.
func eventTexts(t *testing.T, report map[string]any) []string {
	t.Helper()
	var texts []string
	for _, event := range objectList(t, report["events"]) {
		texts = append(texts, fmt.Sprint(event["event"]))
	}
	return texts
}

// TestRemoteAlphaUpgradeESPartialServiceStateIsNotHealthy holds that a
// systemctl which can't say what every service does is a failed read: the
// restored host doesn't count as healthy, and the report says why.
func TestRemoteAlphaUpgradeESPartialServiceStateIsNotHealthy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, actions, why string
		services           map[string]any
	}{
		{"no answer", `echo "Failed to connect to bus: Connection refused" >&2; exit 1`,
			"services: systemctl is-active answered for 0 of 7 services: Failed to connect to bus: Connection refused", map[string]any{}},
		{"three answers", `printf 'active\nactive\nactive\n'; echo "Failed to retrieve unit state: Connection timed out" >&2; exit 1`,
			"services: systemctl is-active answered for 3 of 7 services: Failed to retrieve unit state: Connection timed out",
			map[string]any{"ars": "active", "egs": "active", "ags": "active"}},
		{"no answer and no message", `exit 4`,
			"services: systemctl is-active answered for 0 of 7 services: exit code 4 and no message", map[string]any{}},
	} {
		tc := tc
		wantState := func(t *testing.T, label string, raw any, health any) {
			t.Helper()
			want := map[string]any{"services": tc.services, "health": health, "error": tc.why}
			if after := objectValue(t, raw, label); !reflect.DeepEqual(after, want) {
				t.Fatalf("%s %v, want %v", label, after, want)
			}
		}
		t.Run("rollback, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			if _, stderr, code := h.apply(); code != 0 {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			backupDir, _ := readSummary(t, h)
			wrapSystemctlForPartialAnswer(t, h, tc.actions)
			h.mark("services-cut-short", "")
			stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
			if code != 1 {
				t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			wantState(t, "rollback after", rollbackJSON(t, stdout)["after"], wantHostState("active", "active")["health"])
		})
		t.Run("apply with a whole restore, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapSystemctlForPartialAnswer(t, h, tc.actions)
			h.mark("acl-check-fails", "")
			wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"`)
			_, stderr, code := h.apply()
			if code != 1 || !strings.Contains(stderr, "apply failed; result rolled_back_unhealthy") {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			_, summary := readSummary(t, h)
			wantState(t, "after_rollback", summary["after_rollback"], wantHostState("active", "active")["health"])
		})
		t.Run("apply with a failed restore, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapSystemctlForPartialAnswer(t, h, tc.actions)
			h.mark("acl-check-fails", "")
			wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"
rm -rf "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
mkdir "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
echo keep > "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support/keep"`)
			summary := applyRollbackFailure(t, h)
			wantState(t, "after_rollback", summary["after_rollback"], wantHostState("inactive", "inactive")["health"])
		})
	}
}

// TestRemoteAlphaUpgradeESRestoreNeedsReadyAnswers holds the plain case: every
// file is back and the state can be read, but a service isn't ready.
func TestRemoteAlphaUpgradeESRestoreNeedsReadyAnswers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, marker, content string }{
		{"ES is not ready", "es-health-body", `{"status":"unhealthy","ready":false}`},
		{"AGS is not ready", "ags-health-body", `{"status":"unhealthy","ready":false}`},
		{"neither answers", "unhealthy", ""},
	} {
		tc := tc
		t.Run("rollback, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			if _, stderr, code := h.apply(); code != 0 {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			backupDir, _ := readSummary(t, h)
			h.mark(tc.marker, tc.content)
			stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
			if code != 1 || !strings.Contains(stderr, "do not both answer ready") {
				t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			if after := objectValue(t, rollbackJSON(t, stdout)["after"], "rollback after"); after["error"] != nil {
				t.Fatalf("after %v holds an error although the state could be read", after)
			}
		})
		t.Run("apply, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			h.mark("acl-check-fails", "")
			h.mark("body-for-later", tc.content)
			wrapACLSetupCheck(t, h, `cp "$FAKE_STATE/body-for-later" "$FAKE_STATE/`+tc.marker+`"`)
			_, stderr, code := h.apply()
			if code != 1 || !strings.Contains(stderr, "apply failed; result rolled_back_unhealthy") {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			_, summary := readSummary(t, h)
			if after := objectValue(t, summary["after_rollback"], "after_rollback"); after["error"] != nil {
				t.Fatalf("after_rollback %v holds an error although the state could be read", after)
			}
		})
	}
}

// TestRemoteAlphaUpgradeESRestoreNeedsNomadToStart: when Nomad doesn't start
// again, ES isn't started either, and the restore has failed.
func TestRemoteAlphaUpgradeESRestoreNeedsNomadToStart(t *testing.T) {
	t.Parallel()
	h := esRulesHost(t)
	if _, stderr, code := h.apply(); code != 0 {
		t.Fatalf("apply exited %d: %s", code, stderr)
	}
	backupDir, _ := readSummary(t, h)
	h.mark("fail-start-nomad-once", "")
	stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
	if code != 1 || !strings.Contains(stderr, "systemctl start nomad failed: Job for nomad.service failed") {
		t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	report := rollbackJSON(t, stdout)
	if want := wantHostState("inactive", "inactive"); !reflect.DeepEqual(report["after"], want) {
		t.Fatalf("after %v, want %v", report["after"], want)
	}
	if restored := objectList(t, objectValue(t, report["restored"], "restored")["restored"]); len(restored) != 4 {
		t.Fatalf("restored %v, want four files", restored)
	}
}

// TestRemoteAlphaUpgradeESRestoreNamesFilesAbsentAtBackup: a file that the
// backup holds as absent is named in the result of the whole restore.
func TestRemoteAlphaUpgradeESRestoreNamesFilesAbsentAtBackup(t *testing.T) {
	t.Parallel()
	got := esRulesProbe[struct {
		Result map[string]any `json:"result"`
	}](t, `
m.load_backup = lambda backup_dir: None
m.load_created = lambda backup_dir: []
m.stop_service = lambda name: None
m.restore_files = lambda backup_dir: {"restored": [], "absent_at_backup": ["/etc/nomad.d/nomad.hcl"]}
m.remove_created = lambda created: {"removed": []}
m.run = lambda args, **kwargs: m.Completed(args, 0, "", "")
m.live_nomad_addr = lambda: "http://127.0.0.1:4646"
m.nomad_leader_named = lambda addr: True
print(json.dumps({"result": m.restore_host("/backup", lambda message: None)}))
`)
	if absent := stringList(t, got.Result["absent_at_backup"]); !reflect.DeepEqual(absent, []string{"/etc/nomad.d/nomad.hcl"}) {
		t.Fatalf("absent_at_backup %v, want the file that the backup holds as absent", absent)
	}
}

// TestRemoteAlphaUpgradeESFailedRestoreNeverSaysRestored: no line of the
// output and no event says that the files are back when one of them isn't.
func TestRemoteAlphaUpgradeESFailedRestoreNeverSaysRestored(t *testing.T) {
	t.Parallel()
	const incomplete = " is incomplete: 1 path(s) not back; es and nomad stay stopped"
	t.Run("apply", func(t *testing.T) {
		t.Parallel()
		h := esRulesHost(t)
		h.mark("acl-check-fails", "")
		wrapACLSetupCheck(t, h, `rm -rf "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
mkdir "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
echo keep > "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support/keep"`)
		stdout, stderr, code := h.apply()
		if code != 1 || !strings.Contains(stderr, "result rollback_failed") {
			t.Fatalf("apply exited %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
		_, summary := readSummary(t, h)
		events := strings.Join(eventTexts(t, summary), "\n")
		for label, text := range map[string]string{"output": stdout, "events": events} {
			if strings.Contains(text, upgradeRestoredLine) || !strings.Contains(text, incomplete) {
				t.Fatalf("%s of a failed restore: want %q and no %q:\n%s", label, incomplete, upgradeRestoredLine, text)
			}
		}
	})
	t.Run("rollback", func(t *testing.T) {
		t.Parallel()
		h := esRulesHost(t)
		if _, stderr, code := h.apply(); code != 0 {
			t.Fatalf("apply exited %d: %s", code, stderr)
		}
		backupDir, summary := readSummary(t, h)
		if events := strings.Join(eventTexts(t, summary), "\n"); strings.Contains(events, "restore") {
			t.Fatalf("a good apply speaks of a restore:\n%s", events)
		}
		replaceWithNonEmptyDir(t, h.path("usr/local/bin/es-runtime-support"))
		stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
		if code != 1 || strings.Contains(stdout, upgradeRestoredLine) || !strings.Contains(stdout, incomplete) {
			t.Fatalf("rollback exited %d, want 1, %q and no %q\nstdout %s\nstderr %s", code, incomplete, upgradeRestoredLine, stdout, stderr)
		}
	})
}

// TestRemoteAlphaUpgradeESReportSurvivesAnUnwritableSummary: what keeps the
// summary from being written, for example a disk that turned read-only, must
// not keep the report from being printed.
func TestRemoteAlphaUpgradeESReportSurvivesAnUnwritableSummary(t *testing.T) {
	t.Parallel()
	const blockSummary = `for dir in "$FAKE_HOST_ROOT"/var/backups/execution-substrate-es-upgrade/*/; do mkdir "${dir}summary.json"; done`
	for _, tc := range []struct{ name, actions, result, line string }{
		{"the upgrade is applied", "", "applied", "apply finished with result applied; "},
		{"the restore is whole", `touch "$FAKE_STATE/acl-check-fails"`, "rolled_back", "apply failed; result rolled_back; "},
		{"the restore failed", `touch "$FAKE_STATE/acl-check-fails"
rm -rf "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
mkdir "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support"
echo keep > "$FAKE_HOST_ROOT/usr/local/bin/es-runtime-support/keep"`, "rollback_failed", "apply failed; result rollback_failed; "},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapACLSetupCheck(t, h, blockSummary+"\n"+tc.actions)
			stdout, stderr, code := h.apply()
			if report := printedReport(t, "apply output", stdout); report["result"] != tc.result {
				t.Fatalf("printed result %v, want %s", report["result"], tc.result)
			}
			want := "remote alpha ES upgrade refused: " + tc.line + "summary.json could not be written ("
			if code != 1 || !strings.HasPrefix(stderr, want) || !strings.HasSuffix(stderr, "); keep the report above, it is the only copy\n") {
				t.Fatalf("apply exited %d, want 1 and one line that says where the report is\nstderr %s", code, stderr)
			}
			if strings.Contains(stdout, "summary written to") {
				t.Fatalf("the output says that the summary was written:\n%s", stdout)
			}
		})
	}
}

// TestRemoteAlphaUpgradeESSummaryKnowsWhetherTheReportWasSeen checks the two
// places that say whether the output was lost: the printed report says that it
// was not, and the summary says so when the report itself could not be printed.
func TestRemoteAlphaUpgradeESSummaryKnowsWhetherTheReportWasSeen(t *testing.T) {
	t.Parallel()
	got := esRulesProbe[struct {
		Printed struct {
			OutputLost *bool `json:"output_lost"`
		} `json:"printed"`
		SeenSummary map[string]any `json:"seen_summary"`
		LostSummary map[string]any `json:"lost_summary"`
	}](t, `
import io, tempfile
folder = tempfile.mkdtemp(dir=os.getcwd())
seen, lost = os.path.join(folder, "seen.json"), os.path.join(folder, "lost.json")
real, sys.stdout = sys.stdout, io.StringIO()
m.report_and_record({"result": "applied"}, seen)
printed, sys.stdout = json.loads(sys.stdout.getvalue()), real
keep = os.dup(1)
reader, writer = os.pipe()
os.close(reader)
os.dup2(writer, 1)
m.report_and_record({"result": "applied"}, lost)
answer = {"printed": printed, "seen_summary": json.load(open(seen)), "lost_summary": json.load(open(lost))}
os.write(keep, json.dumps(answer).encode())
`)
	if got.Printed.OutputLost == nil || *got.Printed.OutputLost {
		t.Fatalf("the printed report has output_lost %v, want false", got.Printed.OutputLost)
	}
	if got.SeenSummary["output_lost"] != false {
		t.Fatalf("summary after a report that was printed: %v, want output_lost false", got.SeenSummary)
	}
	if got.LostSummary["output_lost"] != true {
		t.Fatalf("summary after a report that could not be printed: %v, want output_lost true", got.LostSummary)
	}
}

// TestRemoteAlphaUpgradeESLastLookDecides holds one rule at the three ends
// that can report a good result: rollback by hand, apply's own rollback, and a
// good apply. The state that the report shows decides, so a service that is
// down there, or an answer that isn't good there, is never a good end, also
// when everything was ready a moment before.
func TestRemoteAlphaUpgradeESLastLookDecides(t *testing.T) {
	t.Parallel()
	// Each row's actions run at the first question about all services after the
	// marker is set, which is the one for the report. The state before it is good.
	const answer = "rm -f \"$FAKE_STATE/services-cut-short\"\n"
	const notReady = "ES's and AGS's /health do not both answer ready, or ES's contract does not answer 200"
	states := func(word string) string {
		// ES is the fourth of the seven.
		return "printf 'active\\nactive\\nactive\\n" + word + "\\nactive\\nactive\\nactive\\n'; exit 3"
	}
	for _, tc := range []struct{ name, actions, problem string }{
		{"Docker is down", answer + `touch "$FAKE_STATE/inactive-docker"`, "not every service is active (docker)"},
		{"Vault and Docker are down", answer + `touch "$FAKE_STATE/inactive-vault" "$FAKE_STATE/inactive-docker"`,
			"not every service is active (vault, docker)"},
		{"the SPIRE agent has failed", answer + `printf 'LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n' > "$FAKE_STATE/unit-spire-agent.service"`,
			`SPIRE is neither on nor switched off (what to do is under "spire" in the report)`},
		{"ES has ended", answer + `touch "$FAKE_STATE/inactive-es"`, "not every service is active (es)"},
		{"Nomad has ended", answer + `touch "$FAKE_STATE/inactive-nomad"`, "not every service is active (nomad)"},
		{"ES has failed", states("failed"), "not every service is active (es)"},
		{"ES is starting again", states("activating"), "not every service is active (es)"},
		{"ES is no longer ready", answer + `printf '{"status":"unhealthy","ready":false}' > "$FAKE_STATE/es-health-body"`, notReady},
		{"AGS is no longer ready", answer + `printf '{"status":"unhealthy","ready":false}' > "$FAKE_STATE/ags-health-body"`, notReady},
		{"ES's contract answers 503", answer + `echo 503 > "$FAKE_STATE/es-contract-code"`, notReady},
		{"Nomad has lost its leader", answer + `touch "$FAKE_STATE/no-leader"`, "Nomad is active but names no leader"},
		{"systemd does not answer", `echo "Failed to connect to bus: Connection refused" >&2; exit 1`,
			"the host's state could not be read in full (services: systemctl is-active answered for 0 of 7 services: Failed to connect to bus: Connection refused)"},
		{"systemd answers ten times", "printf 'active\\n%.0s' 1 2 3 4 5 6 7 8 9 10; exit 0",
			"the host's state could not be read in full (services: systemctl is-active answered for 10 of 7 services: exit code 0 and no message)"},
	} {
		tc := tc
		check := func(t *testing.T, state map[string]any, nomad, stdout, stderr, line string) {
			t.Helper()
			if !strings.HasSuffix(strings.TrimSpace(stderr), line) {
				t.Fatalf("stderr %q, want it to end with %q\nstdout %s", stderr, line, stdout)
			}
			if _, unread := state["error"]; unread != strings.HasPrefix(tc.problem, "the host's state could not be read") {
				t.Fatalf("state %v and problem %q don't agree about what could be read", state, tc.problem)
			}
			var leader any
			if strings.Contains(tc.problem, "names no leader") {
				leader = "none at " + nomad
			}
			if state["nomad_leader"] != leader {
				t.Fatalf("state %v for the problem %q, want nomad_leader %v", state, tc.problem, leader)
			}
		}
		t.Run("rollback, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			if _, stderr, code := h.apply(); code != 0 {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			backupDir, _ := readSummary(t, h)
			wrapSystemctlForPartialAnswer(t, h, tc.actions+"\nexec \"$0\" \"$@\"")
			h.mark("services-cut-short", "")
			stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
			if code != 1 {
				t.Fatalf("rollback exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			check(t, objectValue(t, rollbackJSON(t, stdout)["after"], "rollback after"), "http://127.0.0.1:4646", stdout, stderr,
				"remote alpha ES upgrade refused: "+tc.problem+", after the rollback")
		})
		t.Run("apply with a whole restore, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapSystemctlForPartialAnswer(t, h, tc.actions+"\nexec \"$0\" \"$@\"")
			h.mark("acl-check-fails", "")
			wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"`)
			stdout, stderr, code := h.apply()
			if code != 1 {
				t.Fatalf("apply exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			backupDir, summary := readSummary(t, h)
			check(t, objectValue(t, summary["after_rollback"], "after_rollback"), "http://127.0.0.1:4646", stdout, stderr,
				"apply failed; result rolled_back_unhealthy; summary "+backupDir+"/summary.json")
			if summary["result"] != "rolled_back_unhealthy" || summary["after_rollback_problem"] != tc.problem {
				t.Fatalf("result %v for the problem %v, want rolled_back_unhealthy for %q", summary["result"], summary["after_rollback_problem"], tc.problem)
			}
		})
		t.Run("good apply, "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapSystemctlForPartialAnswer(t, h, tc.actions+"\nexec \"$0\" \"$@\"")
			wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"`)
			stdout, stderr, code := h.apply()
			if code != 1 {
				t.Fatalf("apply exited %d, want 1\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			backupDir, summary := readSummary(t, h)
			check(t, objectValue(t, summary["after"], "after"), "https://127.0.0.1:4646", stdout, stderr,
				"remote alpha ES upgrade refused: the upgrade is in place, but "+tc.problem+", after it; summary "+backupDir+"/summary.json")
			printed := printedReport(t, "apply output", stdout)
			for _, report := range []map[string]any{summary, printed} {
				if report["result"] != "applied_unhealthy" || report["after_problem"] != tc.problem {
					t.Fatalf("result %v for the problem %v, want applied_unhealthy for %q", report["result"], report["after_problem"], tc.problem)
				}
			}
			if !reflect.DeepEqual(summary["after"], printed["after"]) {
				t.Fatalf("the summary has the state %v, and %v was printed", summary["after"], printed["after"])
			}
		})
	}
}

// TestRemoteAlphaUpgradeESTheReportedLookIsTheOneJudged: a service that is down
// only in the look that the report shows, and active in every later one, is
// still not a good end, and each of the nine services counts.
func TestRemoteAlphaUpgradeESTheReportedLookIsTheOneJudged(t *testing.T) {
	t.Parallel()
	services := []string{"ars", "ags", "egs", "es", "vault", "nomad", "docker"}
	for _, down := range services {
		var words []string
		for _, name := range services {
			if name == down {
				words = append(words, "failed")
			} else {
				words = append(words, "active")
			}
		}
		// The marker goes first, so only one question gets this answer.
		once := "rm -f \"$FAKE_STATE/services-cut-short\"\nprintf '" + strings.Join(words, `\n`) + "\\n'; exit 3"
		problem := "not every service is active (" + down + ")"
		reported := func(t *testing.T, state any) {
			t.Helper()
			if got := objectValue(t, objectValue(t, state, "state")["services"], "services")[down]; got != "failed" {
				t.Fatalf("the report shows %s as %v, want the state that was judged: failed", down, got)
			}
		}
		t.Run("rollback, "+down, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			if _, stderr, code := h.apply(); code != 0 {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			backupDir, _ := readSummary(t, h)
			wrapSystemctlForPartialAnswer(t, h, once)
			h.mark("services-cut-short", "")
			stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
			if code != 1 || !strings.Contains(stderr, problem) {
				t.Fatalf("rollback exited %d, want 1 and %q\nstderr %s", code, problem, stderr)
			}
			reported(t, rollbackJSON(t, stdout)["after"])
		})
		t.Run("apply with a whole restore, "+down, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapSystemctlForPartialAnswer(t, h, once)
			h.mark("acl-check-fails", "")
			wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"`)
			if _, stderr, code := h.apply(); code != 1 || !strings.Contains(stderr, "result rolled_back_unhealthy") {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			_, summary := readSummary(t, h)
			if summary["after_rollback_problem"] != problem {
				t.Fatalf("after_rollback_problem %v, want %q", summary["after_rollback_problem"], problem)
			}
			reported(t, summary["after_rollback"])
		})
		t.Run("good apply, "+down, func(t *testing.T) {
			t.Parallel()
			h := esRulesHost(t)
			wrapSystemctlForPartialAnswer(t, h, once)
			wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"`)
			if _, stderr, code := h.apply(); code != 1 || !strings.Contains(stderr, problem) {
				t.Fatalf("apply exited %d, want 1 and %q: %s", code, problem, stderr)
			}
			_, summary := readSummary(t, h)
			if summary["result"] != "applied_unhealthy" || summary["after_problem"] != problem {
				t.Fatalf("result %v for the problem %v, want applied_unhealthy for %q", summary["result"], summary["after_problem"], problem)
			}
			reported(t, summary["after"])
		})
	}
}

// TestRemoteAlphaUpgradeESGoodApplyReportsAnUnreadableState holds the end of a
// good apply when the health answers can't even be asked for: a report, a
// summary and one line, no traceback.
func TestRemoteAlphaUpgradeESGoodApplyReportsAnUnreadableState(t *testing.T) {
	t.Parallel()
	h := esRulesHost(t)
	wrapSystemctlForPartialAnswer(t, h, `rm "$FAKE_STATE/services-cut-short" "$FAKE_HOST_ROOT/etc/execution-substrate/healthcheck.env"; exec "$0" "$@"`)
	wrapACLSetupCheck(t, h, `touch "$FAKE_STATE/services-cut-short"`)
	stdout, stderr, code := h.apply()
	if code != 1 || strings.Contains(stderr, "Traceback") ||
		!strings.Contains(stderr, "the upgrade is in place, but the host's state could not be read in full (health: ") {
		t.Fatalf("apply exited %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	_, summary := readSummary(t, h)
	after := objectValue(t, summary["after"], "after")
	if summary["result"] != "applied_unhealthy" || !reflect.DeepEqual(after["services"], wantHostState("active", "active")["services"]) {
		t.Fatalf("result %v and state %v, want applied_unhealthy and the services that could be read", summary["result"], after)
	}
	if after := objectValue(t, printedReport(t, "apply output", stdout)["after"], "printed after"); !strings.HasPrefix(fmt.Sprint(after["error"]), "health: ") {
		t.Fatalf("printed state %v does not say what could not be read", after)
	}
}

// TestRemoteAlphaUpgradeESRestoreAsksAgain holds the two waits of a restore:
// Nomad may name its leader, and ES may answer as ready, only after a while.
func TestRemoteAlphaUpgradeESRestoreAsksAgain(t *testing.T) {
	// Not parallel: it counts the asks within a one-second restore wait.
	for _, tc := range []struct {
		name, url, marker, content string
		// The wait asks twice in the second that the tests give it. ES is asked
		// once more for the report, so there two bad answers show the wait.
		badAnswers int
	}{
		{"Nomad has no leader at first", "http://127.0.0.1:4646/v1/status/leader", "no-leader", "", 1},
		{"ES is not ready at first", "https://127.0.0.1:8445/health", "es-health-body", `{"status":"unhealthy","ready":false}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := esRulesHost(t)
			if _, stderr, code := h.apply(); code != 0 {
				t.Fatalf("apply exited %d: %s", code, stderr)
			}
			backupDir, _ := readSummary(t, h)
			if err := os.Rename(filepath.Join(h.bin, "curl"), filepath.Join(h.bin, "curl-original")); err != nil {
				t.Fatal(err)
			}
			h.mark("bad-answer", tc.content)
			h.mark("bad-answers-left", fmt.Sprint(tc.badAnswers))
			// The marker is there for the first questions about this address only.
			body := fmt.Sprintf(`#!/usr/bin/env bash
set -u
left="$(cat "$FAKE_STATE/bad-answers-left")"
if [[ "${@: -1}" == %q ]] && (( left > 0 )); then
  cp "$FAKE_STATE/bad-answer" "$FAKE_STATE/%s"
  "$(dirname "$0")/curl-original" "$@"; code=$?
  rm "$FAKE_STATE/%s"
  echo $((left - 1)) > "$FAKE_STATE/bad-answers-left"
  exit "$code"
fi
exec "$(dirname "$0")/curl-original" "$@"
`, tc.url, tc.marker, tc.marker)
			testutil.WriteExecutable(t, filepath.Join(h.bin, "curl"), []byte(body), 0o755)
			stdout, stderr, code := h.run("rollback", "--backup-dir", backupDir)
			if code != 0 {
				t.Fatalf("rollback exited %d, want 0: a later answer was good\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			if left, err := os.ReadFile(filepath.Join(h.state, "bad-answers-left")); err != nil || strings.TrimSpace(string(left)) != "0" {
				t.Fatalf("%s bad answers are left (%v), so this row shows nothing", left, err)
			}
			if after, want := rollbackJSON(t, stdout)["after"], wantHostState("active", "active"); !reflect.DeepEqual(after, any(want)) {
				t.Fatalf("after %v, want %v", after, want)
			}
		})
	}
}
