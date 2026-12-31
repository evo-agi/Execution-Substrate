package scripts_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRemoteAlphaESBinaryDeploymentStageSavesOnlyThisRunsApplySummary: an
// output folder can be used again, and --remote-summary-path can name a file
// that an earlier run left on the host. With --apply the wrapper saves a
// summary only when this run's apply names it, which apply does once it has
// written it. An earlier run's never stays in the folder as this run's,
// wherever the run stops.
func TestRemoteAlphaESBinaryDeploymentStageSavesOnlyThisRunsApplySummary(t *testing.T) {
	t.Parallel()

	const artifactRoot = "/tmp/execution-substrate-es-binary-deployment-artifacts-again"
	const byDefault = artifactRoot + "/es-binary-deployment-summary.json"
	const named = "/var/tmp/execution-substrate-remote-alpha/named-summary.json"
	const earlier = `{"result":{"ok":true},"run":"earlier"}` + "\n"
	const (
		saved     = "saved"
		notNamed  = "not named"
		wroteNone = "wrote none"
		notSeen   = "not seen"
		noApply   = "no apply"
		checkOnly = "check-only" // no --apply: the earlier apply's summary stays
	)
	const applyFails = "FAKE_REMOTE_APPLY_EXIT=1"
	const connectionBreaks = "FAKE_REMOTE_APPLY_EXIT=255"
	const signalEndsSSH = "FAKE_REMOTE_APPLY_EXIT=137"
	const applyError = "an error that apply prints\n"
	for _, tc := range []struct {
		name        string
		summary     string // on the host
		interactive bool
		env         []string
		shell       string // runs before the wrapper
		noSummary   bool   // apply writes none
		checkFails  bool
		folder      bool // stands at the saved summary's place and cannot be removed
		want        string
	}{
		{name: "apply passes", summary: byDefault, want: saved},
		{name: "apply passes, named path", summary: named, want: saved},
		{name: "apply passes, interactive sudo", summary: named, interactive: true, want: saved},
		{name: "apply's checks fail", summary: byDefault, env: []string{applyFails}, want: saved},
		{name: "apply's checks fail, named path", summary: named, env: []string{applyFails}, want: saved},

		{name: "apply stops before its summary", summary: byDefault, env: []string{applyFails}, noSummary: true, want: wroteNone},
		{name: "apply stops before its summary, named path", summary: named, env: []string{applyFails}, noSummary: true, want: notNamed},
		{name: "apply passes without a summary, named path", summary: named, noSummary: true, want: notNamed},
		{name: "apply passes without a summary, interactive sudo", summary: named, interactive: true, noSummary: true, want: notNamed},
		{name: "apply stops before its summary, interactive sudo", summary: named, interactive: true, env: []string{applyFails}, noSummary: true, want: notNamed},
		{name: "apply does not name its summary", summary: byDefault, env: []string{applyFails, "FAKE_REMOTE_APPLY_UNNAMED=true"}, want: notNamed},
		{name: "apply names its summary before its last line", summary: byDefault, env: []string{applyFails, "FAKE_REMOTE_APPLY_LAST_LINE=more\n"}, want: notNamed},
		{name: "the connection breaks after apply named its summary", summary: named, env: []string{connectionBreaks}, want: saved},
		{name: "the connection breaks", summary: byDefault, env: []string{connectionBreaks}, noSummary: true, want: notSeen},
		{name: "the connection breaks, named path", summary: named, env: []string{connectionBreaks}, noSummary: true, want: notSeen},
		{name: "the connection breaks, interactive sudo", summary: named, interactive: true, env: []string{connectionBreaks}, noSummary: true, want: notSeen},
		{name: "a signal ends ssh", summary: byDefault, env: []string{signalEndsSSH}, noSummary: true, want: notSeen},
		{name: "a signal ends ssh, named path", summary: named, env: []string{signalEndsSSH}, noSummary: true, want: notSeen},
		{name: "apply's stdout cannot be fetched", summary: byDefault, env: []string{"FAKE_SCP_FETCH_FAIL_ON=es-binary-deployment-apply-stdout.txt"}, want: notSeen},
		{name: "apply's stdout cannot be fetched, named path", summary: named, env: []string{"FAKE_SCP_FETCH_FAIL_ON=es-binary-deployment-apply-stdout.txt"}, want: notSeen},

		{name: "ssh is missing", summary: named, shell: `remote_alpha_deploy_es_binaries_require_command() { [[ "$1" != ssh ]]; }`, want: noApply},
		{name: "the earlier summary cannot be removed", summary: named, folder: true, want: noApply},
		{name: "the build fails", summary: named, shell: "remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() { return 1; }", want: noApply},
		{name: "sudo asks for a password", summary: named, env: []string{"FAKE_REMOTE_SUDO_PREFLIGHT_EXIT=1"}, want: noApply},
		{name: "staging fails", summary: named, env: []string{"FAKE_REMOTE_INSTALL_FAIL_ON=/payload/es"}, want: noApply},
		{name: "check-only finds a blocker", summary: named, env: []string{"FAKE_REMOTE_CHECK_ONLY_EXIT=1"}, checkFails: true, want: noApply},
		{name: "check-only", summary: named, want: checkOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
			applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
			report := goodESBinaryDeploymentStageCheckOnlyReport()
			if tc.checkFails {
				report["overall_classification"] = "blocker"
				report["blockers"] = []any{map[string]any{"summary": "a blocker"}}
				report["plan"] = map[string]any{"deployment_needed": true, "apply_ready": false}
			}
			writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, report)
			if !tc.noSummary {
				writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
			}
			h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)

			outputDir := filepath.Join(tmpDir, "output")
			savedPath := filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageApplySummaryArtifactName)
			onHost := fakeRemotePath(h.remoteRoot, tc.summary)
			for _, path := range []string{savedPath, onHost} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(earlier), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			if tc.folder {
				if err := errors.Join(os.Remove(savedPath), os.Mkdir(savedPath, 0o755)); err != nil {
					t.Fatal(err)
				}
			}

			args := "--output-dir " + outputDir
			if tc.want != checkOnly {
				args += " --apply"
			}
			if tc.interactive {
				args += " --interactive-sudo"
			}
			if tc.summary == named {
				args += " --remote-summary-path " + named
			}
			output, err := runSourcedESBinaryDeploymentHelper(t, h.env(append(tc.env, "FAKE_REMOTE_APPLY_STDERR="+applyError)...), fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() {
  local payload_dir=$1
`+esBinaryStageFakeScripts+`  mkdir -p "$payload_dir"
  for name in es es-runtime-support esconfigcheck agsconfigcheck egsconfigcheck; do
    printf '%%s\n' "$name" > "$payload_dir/$name"
    chmod 0755 "$payload_dir/$name"
  done
  printf '{}\n' > "$payload_dir/build-provenance.json"
}
remote_alpha_deploy_es_binaries_stage_run_remote_batch_with_tty() {
  local script=$1
  shift
  remote_alpha_deploy_es_binaries_stage_run_remote_batch "${script}" "$@"
}
%s
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id again %s
`, tc.shell, args))

			applyFailed := tc.want == saved && len(tc.env) != 0
			if wantErr := applyFailed || tc.want != saved && tc.want != checkOnly; (err != nil) != wantErr {
				t.Fatalf("the wrapper returned %v, want a failure %v:\n%s", err, wantErr, output)
			}
			if ran := strings.Contains(readIfExists(h.helperLogPath), "apply\t"); ran != (tc.want != noApply && tc.want != checkOnly) {
				t.Fatalf("apply ran: %v\n%s", ran, output)
			} else if ran != strings.Contains(string(output), applyError) {
				t.Errorf("apply ran: %v, and the operator sees its error output: %v\n%s", ran, !ran, output)
			}

			wantSaved := "<missing>"
			switch tc.want {
			case saved:
				wantSaved = mustRead(t, applySummaryPath)
			case checkOnly:
				wantSaved = earlier
			}
			if got := readIfExists(savedPath); got != wantSaved {
				t.Errorf("the output folder's apply summary is %q, want %q", got, wantSaved)
			}

			if log := readIfExists(h.sshLogPath); tc.folder && log != "<missing>" {
				t.Errorf("the wrapper went on to the host: %s", log)
			}

			// The wrapper leaves the host's file alone. The default one goes
			// with the artifact folder, unless that may hold this run's.
			_, statErr := os.Stat(fakeRemotePath(h.remoteRoot, artifactRoot))
			kept := tc.summary == byDefault && (tc.want == notNamed || tc.want == notSeen)
			if (statErr == nil) != kept {
				t.Errorf("the artifact folder is still on the host: %v, want %v", statErr == nil, kept)
			}
			if tc.summary == named {
				wantOnHost := earlier
				if !tc.noSummary && tc.want != noApply && tc.want != checkOnly {
					wantOnHost = mustRead(t, applySummaryPath)
				}
				if got := readIfExists(onHost); got != wantOnHost {
					t.Errorf("the host's summary is %q, want %q", got, wantOnHost)
				}
			}

			texts := map[string]struct{ said, recorded string }{
				notNamed: {
					"apply did not report that it wrote its summary, so none was saved; the file at " + tc.summary + " on the host is incomplete or an earlier run's: read apply's error output above",
					"remote ES binary deployment apply did not report that it wrote its summary; the file at " + tc.summary + " on the host is incomplete or an earlier run's",
				},
				wroteNone: {
					"apply wrote no summary at " + tc.summary + "; read apply's error output above",
					"remote ES binary deployment apply wrote no summary at " + tc.summary,
				},
				notSeen: {
					"could not fetch the apply summary or see whether apply wrote it; if it did, it stays on the host at " + tc.summary + ": look there; a file there can be an earlier run's",
					"could not fetch remote ES binary deployment apply summary " + tc.summary + "; if apply wrote it, it stays on the host; a file there can be an earlier run's",
				},
			}
			want, told := texts[tc.want]
			if !told {
				return
			}
			if line := "remote alpha ES binary deployment: " + want.said + "\n"; !strings.Contains(string(output), line) {
				t.Errorf("the operator is not told %q:\n%s", line, output)
			}
			record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
			if record["sudo_or_preflight_blocker"] != want.recorded || record["apply_ran"] != true {
				t.Errorf("the staging record says %q, apply_ran=%v, want %q", record["sudo_or_preflight_blocker"], record["apply_ran"], want.recorded)
			}
		})
	}
}
