package scripts_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// TestRemoteAlphaESBinaryDeploymentStopsWithoutTheInstallationDatabase: ES
// does not start without state.dir, or without the installation database in
// it, and the deployment has no automatic rollback. The payload's
// esconfigcheck says neither: it is ES's config.Load, which accepts an
// es.json without state.dir and does not look for the database. So the
// deployment looks itself: check-only names what is missing as a blocker,
// and apply then installs nothing and restarts nothing.
//
// Each case runs the real esconfigcheck of this tree, and says what it
// answers. Where it accepts es.json, the deployment's own look is all that
// stops the deployment.
func TestRemoteAlphaESBinaryDeploymentStopsWithoutTheInstallationDatabase(t *testing.T) {
	t.Parallel()
	esConfigCheck, err := os.ReadFile(buildESConfigCheck(t))
	if err != nil {
		t.Fatal(err)
	}
	var example map[string]any
	if err := json.Unmarshal([]byte(testutil.Read(t, ".examples/config/es.json")), &example); err != nil {
		t.Fatal(err)
	}
	testutil.WithFreshSigningKeys(t, example)
	database := esStateDatabaseName(t)

	const state = `(.docs/system_overview/configuration.md, ES, "state")`
	const older = `if the ES on this host is from before the installation database, leave es.json as that ES reads it, without state: ` +
		`it moves only together with AGS and EGS (.docs/system_overview/remote_supported_host_alpha.md, "Remote ES Binary Deployment Surface", step 3)`
	const notSet = "/config/es.json does not set state.dir, without which the new es does not start, so nothing is installed: " +
		older + "; otherwise set state.dir to the folder of ES's database"
	noDatabase := func(dir string) string {
		return "state.dir " + dir + " has no installation database, without which the new es does not start, so nothing is installed: " +
			older + "; otherwise follow the restore rule " + state
	}
	notRegular := "the installation database /es-state/" + database + " is not a regular file, without which the new es does not start, " +
		"so nothing is installed: put the database file itself there " + state
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name string
		// state is es.json's "state", nil for none. change prepares the disk.
		state  func(f esBinaryDeploymentFixture) any
		change func(t *testing.T, f esBinaryDeploymentFixture)
		// want is the start of the state_database blocker, without the
		// test's folder; empty when there is none and check-only passes.
		want          string
		esConfigCheck string
		// inPlace: the payload's two binaries are installed already.
		inPlace bool
	}{
		{name: "state.dir and its database", esConfigCheck: "pass"},
		{name: "no state", state: func(esBinaryDeploymentFixture) any { return nil }, want: notSet, esConfigCheck: "pass"},
		{name: "a state without dir", state: func(esBinaryDeploymentFixture) any { return map[string]any{} }, want: notSet, esConfigCheck: "pass"},
		{name: "an empty state.dir", state: func(esBinaryDeploymentFixture) any { return map[string]any{"dir": ""} }, want: notSet, esConfigCheck: "pass"},
		{name: "a state.dir that is no text", state: func(esBinaryDeploymentFixture) any { return map[string]any{"dir": 5} }, want: notSet, esConfigCheck: "blocker"},
		{name: "a state that is no object", state: func(esBinaryDeploymentFixture) any { return "dir" }, want: notSet, esConfigCheck: "blocker"},
		{name: "no folder", change: func(t *testing.T, f esBinaryDeploymentFixture) {
			remove(t, f.StateDir)
		}, want: noDatabase("/es-state"), esConfigCheck: "pass"},
		{name: "an empty folder", change: func(t *testing.T, f esBinaryDeploymentFixture) {
			remove(t, filepath.Join(f.StateDir, database))
		}, want: noDatabase("/es-state"), esConfigCheck: "pass"},
		{name: "an empty folder, and nothing to install", change: func(t *testing.T, f esBinaryDeploymentFixture) {
			remove(t, filepath.Join(f.StateDir, database))
		}, want: noDatabase("/es-state"), esConfigCheck: "pass", inPlace: true},
		{name: "a file in the folder's place", change: func(t *testing.T, f esBinaryDeploymentFixture) {
			remove(t, f.StateDir)
			if err := os.WriteFile(f.StateDir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: noDatabase("/es-state"), esConfigCheck: "pass"},
		{name: "a folder in the database's place", change: func(t *testing.T, f esBinaryDeploymentFixture) {
			remove(t, filepath.Join(f.StateDir, database))
			if err := os.Mkdir(filepath.Join(f.StateDir, database), 0o700); err != nil {
				t.Fatal(err)
			}
		}, want: notRegular, esConfigCheck: "pass"},
		{name: "a link in the database's place", change: func(t *testing.T, f esBinaryDeploymentFixture) {
			moved := filepath.Join(f.StateDir, "moved")
			if err := os.Rename(filepath.Join(f.StateDir, database), moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, filepath.Join(f.StateDir, database)); err != nil {
				t.Fatal(err)
			}
		}, want: notRegular, esConfigCheck: "pass"},
		{name: "a state.dir that no path can be", state: func(f esBinaryDeploymentFixture) any {
			return map[string]any{"dir": f.StateDir + "\x00"}
		}, want: "could not look for the installation database in state.dir /es-state\x00, so nothing is installed: ", esConfigCheck: "blocker"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, mode := range []string{"check-only", "apply"} {
				if mode == "apply" && tc.want == "" {
					continue // the tests of apply cover a deployment that runs
				}
				tmpDir := t.TempDir()
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatal(err)
				}
				fixture := setupESBinaryDeploymentFixture(t, tmpDir)
				setupFakeESBinaryDeploymentCommands(t, fakeBin, fixture)
				if err := os.WriteFile(filepath.Join(fixture.PayloadDir, "esconfigcheck"), esConfigCheck, 0o755); err != nil {
					t.Fatal(err)
				}
				doc, err := jsonRoundTrip(example)
				if err != nil {
					t.Fatal(err)
				}
				doc["state"] = map[string]any{"dir": fixture.StateDir}
				if tc.state != nil {
					if doc["state"] = tc.state(fixture); doc["state"] == nil {
						delete(doc, "state")
					}
				}
				esJSON, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(fixture.ConfigPath, esJSON, 0o644); err != nil {
					t.Fatal(err)
				}
				if tc.change != nil {
					tc.change(t, fixture)
				}
				live := map[string]string{}
				for name, path := range map[string]string{"es": fixture.LiveESBinaryPath, "es-runtime-support": fixture.LiveRuntimePath} {
					if tc.inPlace {
						if err := os.WriteFile(path, []byte(mustReadBinary(t, filepath.Join(fixture.PayloadDir, name))), 0o755); err != nil {
							t.Fatal(err)
						}
					}
					live[path] = mustReadBinary(t, path)
				}

				summaryPath := filepath.Join(tmpDir, "summary.json")
				args := fmt.Sprintf("--summary-path %q", summaryPath)
				if mode == "apply" {
					args = "--apply " + args
				}
				output, runErr := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+fixture.MutationLogPath,
					"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(tmpDir, "backup-root"),
				), esBinaryDeploymentExpectedSliceShell(fixture)+"remote_alpha_deploy_es_binaries_main "+args+"\n")
				report := output
				if mode == "apply" {
					if report, err = os.ReadFile(summaryPath); err != nil {
						t.Fatalf("apply wrote no summary: %v\n%s", err, output)
					}
				}
				payload := parseESBinaryDeploymentOutput(t, report)
				if mode == "apply" {
					requireESBinaryDeploymentBackup(t, payload, fixture)
				}
				validation := nestedMap(t, payload, "validation")
				if es := nestedMap(t, nestedMap(t, validation, "config_checks"), "es"); es["classification"] != tc.esConfigCheck {
					t.Fatalf("%s: esconfigcheck is %v, want %s", mode, es, tc.esConfigCheck)
				}
				state := nestedMap(t, validation, "state_database")

				if tc.want == "" {
					if runErr != nil || state["classification"] != "pass" ||
						state["path"] != filepath.Join(fixture.StateDir, database) ||
						state["summary"] != "the installation database is there; only ES says whether it can use it, when it starts" {
						t.Fatalf("%s: %v, installation database %v, blockers %v\n%s", mode, runErr, state, payload["blockers"], output)
					}
					continue
				}

				if runErr == nil {
					t.Fatalf("%s passed:\n%s", mode, output)
				}
				blocker := DeployESRulesBlockerFor(t, payload, "state_database")
				got := strings.ReplaceAll(fmt.Sprint(blocker["summary"]), tmpDir, "")
				if !strings.HasPrefix(got, tc.want) {
					t.Fatalf("%s: the state_database blocker is\n%s\nwant\n%s", mode, got, tc.want)
				}
				if state["classification"] != "blocker" || state["summary"] != blocker["summary"] {
					t.Fatalf("%s: validation.state_database is %v", mode, state)
				}
				if needed := nestedMap(t, payload, "plan")["deployment_needed"]; needed != !tc.inPlace {
					t.Fatalf("%s: plan.deployment_needed is %v", mode, needed)
				}
				for path, before := range live {
					if got := readIfExists(path); got != before {
						t.Fatalf("%s changed %s: %q", mode, path, got)
					}
				}
				if _, err := os.Stat(fixture.MutationLogPath); !os.IsNotExist(err) {
					t.Fatalf("%s restarted the service: %s", mode, readIfExists(fixture.MutationLogPath))
				}
				if backups, _ := filepath.Glob(filepath.Join(tmpDir, "backup-root", "es-binary-deployment-*")); len(backups) != 0 {
					t.Fatalf("%s made a backup: %v", mode, backups)
				}
			}
		})
	}
}

// An es.json that the deployment cannot read is the one blocker
// runtime_config: what it says of state.dir is unknown, and the report says
// that it was not looked at.
func TestRemoteAlphaESBinaryDeploymentDoesNotJudgeTheStateDirOfAConfigItCannotRead(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(f esBinaryDeploymentFixture) error{
		"missing":   func(f esBinaryDeploymentFixture) error { return os.Remove(f.ConfigPath) },
		"malformed": func(f esBinaryDeploymentFixture) error { return os.WriteFile(f.ConfigPath, []byte("{"), 0o644) },
		// Python's json gives up on this one with an error of its own kind.
		"nested too deeply": func(f esBinaryDeploymentFixture) error {
			return os.WriteFile(f.ConfigPath, []byte(`{"state": `+strings.Repeat("[", 100_000)), 0o644)
		},
	} {
		name, change := name, change
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			payload := runESBinaryDeploymentCheckOnly(t, func(t *testing.T, f esBinaryDeploymentFixture) {
				if err := change(f); err != nil {
					t.Fatal(err)
				}
			})
			state := nestedMap(t, nestedMap(t, payload, "validation"), "state_database")
			if state["classification"] != "not_observed" || state["summary"] != "ES config could not be read, so its state.dir was not looked at" {
				t.Fatalf("validation.state_database is %v", state)
			}
			blockers, _ := payload["blockers"].([]any)
			if len(blockers) != 1 || blockers[0].(map[string]any)["scope"] != "runtime_config" {
				t.Fatalf("the blockers are %v, want runtime_config alone", blockers)
			}
		})
	}
}
