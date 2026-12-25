package app_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSupportedLocalProofCleanupRemovesOnlyOwnedScratch(t *testing.T) {
	repoRoot := executionPlatformRepoRoot(t)
	parentDir := filepath.Join(t.TempDir(), "guest-tmp")
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		t.Fatalf("mkdir parent dir: %v", err)
	}

	staleOwned := filepath.Join(parentDir, "es-proof-stale-owned")
	writeOwnedProofScratch(t, staleOwned)
	if err := os.MkdirAll(staleOwned+".bootstrap", 0o755); err != nil {
		t.Fatalf("mkdir stale bootstrap dir: %v", err)
	}

	currentOwned := filepath.Join(parentDir, "es-proof-current-owned")
	writeOwnedProofScratch(t, currentOwned)
	if err := os.MkdirAll(currentOwned+".bootstrap", 0o755); err != nil {
		t.Fatalf("mkdir current bootstrap dir: %v", err)
	}

	foreignNamed := filepath.Join(parentDir, "es-proof-foreign")
	if err := os.MkdirAll(foreignNamed, 0o755); err != nil {
		t.Fatalf("mkdir foreign dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(foreignNamed, "note.txt"), []byte("not proof-owned\n"), 0o644); err != nil {
		t.Fatalf("write foreign note: %v", err)
	}

	orphanBootstrap := filepath.Join(parentDir, "es-proof-orphan.bootstrap")
	if err := os.MkdirAll(orphanBootstrap, 0o755); err != nil {
		t.Fatalf("mkdir orphan bootstrap dir: %v", err)
	}
	// Setup keeps each proof's ES state folder at
	// <SUPPORTED_LOCAL_ES_STATE_PARENT>/<proof-id>/es-state, outside the
	// proof folder: it goes with its stale proof folder, before it, and
	// stays for the current proof and for a folder that is not a proof's.
	stateParent := filepath.Join(t.TempDir(), "es-state-parent")
	for _, id := range []string{"stale-owned", "current-owned", "foreign"} {
		if err := os.MkdirAll(filepath.Join(stateParent, id, "es-state"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A stale proof folder whose name holds no proof id, here "..", names
	// no ES state folder: the cleanup removes it and nothing at
	// <SUPPORTED_LOCAL_ES_STATE_PARENT>/.., the parent's own parent.
	staleNoID := filepath.Join(parentDir, "es-proof-..")
	writeOwnedProofScratch(t, staleNoID)
	fakeBin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	sudoLog := filepath.Join(t.TempDir(), "fake-sudo.log")
	fakeSudo := `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_SUDO_LOG"
[ "$1" = -n ] || exit 91
shift
if [ "$1" = true ]; then exit 0; fi
if [ "$1" = rm ] && [ "$2" = -rf ] && [ "$#" = 3 ]; then
  case "$3" in
    "$FAKE_PROOF_PARENT"/es-proof-stale-owned|"$FAKE_PROOF_PARENT"/es-proof-stale-owned.bootstrap|"$FAKE_PROOF_PARENT"/es-proof-orphan.bootstrap|"$FAKE_STATE_PARENT"/stale-owned|"$FAKE_PROOF_PARENT"/es-proof-..)
      exec /bin/rm -rf "$3" ;;
  esac
fi
exit 92
`
	if err := os.WriteFile(filepath.Join(fakeBin, "sudo"), []byte(fakeSudo), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeBin, "ss"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	helperPath := filepath.Join(repoRoot, "scripts", "internal", "supported_local_proof_cleanup.sh")
	command := exec.Command("bash", helperPath, "cleanup-stale")
	command.Dir = repoRoot
	command.Env = auditControlledScriptEnv(t,
		"PATH="+fakeBin+string(os.PathListSeparator)+auditSafeScriptPath(t),
		"FAKE_SUDO_LOG="+sudoLog,
		"FAKE_PROOF_PARENT="+parentDir,
		"FAKE_STATE_PARENT="+stateParent,
		"SUPPORTED_LOCAL_PROOF_PARENT="+parentDir,
		"SUPPORTED_LOCAL_ES_STATE_PARENT="+stateParent,
		"SUPPORTED_LOCAL_PROOF_DIR="+currentOwned,
		"SUPPORTED_LOCAL_CLEANUP_RUN_BRINGUP_DOWN=0",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run cleanup helper: %v output=%s", err, string(output))
	}
	text := string(output)
	if !strings.Contains(text, staleOwned) {
		t.Fatalf("expected cleanup output to mention stale dir %s, got %s", staleOwned, text)
	}
	if !strings.Contains(text, currentOwned) {
		t.Fatalf("expected cleanup output to mention preserved current dir %s, got %s", currentOwned, text)
	}
	if !strings.Contains(text, orphanBootstrap) {
		t.Fatalf("expected cleanup output to mention orphan bootstrap dir %s, got %s", orphanBootstrap, text)
	}

	assertPathRemoved(t, staleOwned)
	assertPathRemoved(t, staleOwned+".bootstrap")
	assertPathPresent(t, currentOwned)
	assertPathPresent(t, currentOwned+".bootstrap")
	assertPathPresent(t, foreignNamed)
	assertPathRemoved(t, orphanBootstrap)
	assertPathRemoved(t, filepath.Join(stateParent, "stale-owned"))
	assertPathRemoved(t, staleNoID)
	assertPathPresent(t, filepath.Join(stateParent, "current-owned", "es-state"))
	assertPathPresent(t, filepath.Join(stateParent, "foreign", "es-state"))
	transport, err := os.ReadFile(sudoLog)
	if err != nil || strings.Count(string(transport), "-n true\n") != 5 ||
		strings.Count(string(transport), "-n rm -rf ") != 5 ||
		strings.Contains(string(transport), currentOwned) || strings.Contains(string(transport), foreignNamed) ||
		strings.Contains(string(transport), "current-owned") || strings.Contains(string(transport), filepath.Join(stateParent, "foreign")) {
		t.Fatalf("cleanup privilege fixture exceeded exact owned paths: err=%v calls=%q", err, transport)
	}
	stateRemoved := strings.Index(string(transport), "-n rm -rf "+filepath.Join(stateParent, "stale-owned")+"\n")
	proofRemoved := strings.Index(string(transport), "-n rm -rf "+staleOwned+"\n")
	if stateRemoved < 0 || proofRemoved < stateRemoved {
		t.Fatalf("the stale proof's ES state is not removed before its proof folder: %q", transport)
	}
}

func TestSupportedLocalProofCleanupReportsFoldersThatStay(t *testing.T) {
	repoRoot := executionPlatformRepoRoot(t)
	helperPath := filepath.Join(repoRoot, "scripts", "internal", "supported_local_proof_cleanup.sh")
	for _, test := range []struct {
		name        string
		withSudo    bool
		failure     string
		onlyOrphans bool
		wantExit    int
	}{
		{name: "proof folder stays with sudo", withSudo: true, failure: "proof", wantExit: 1},
		{name: "proof folder stays without sudo", withSudo: false, failure: "proof", wantExit: 1},
		{name: "proof bootstrap stays with sudo", withSudo: true, failure: "bootstrap", wantExit: 1},
		{name: "proof bootstrap stays without sudo", withSudo: false, failure: "bootstrap", wantExit: 1},
		{name: "orphan bootstrap stays with sudo", withSudo: true, failure: "orphan", wantExit: 1},
		{name: "orphan bootstrap stays without sudo", withSudo: false, failure: "orphan", wantExit: 1},
		{name: "ES state folder stays with sudo", withSudo: true, failure: "state", wantExit: 1},
		{name: "ES state folder stays without sudo", withSudo: false, failure: "state", wantExit: 1},
		{name: "failed rm after removal with sudo", withSudo: true, failure: "removed-proof", wantExit: 1},
		{name: "all folders removed without sudo", withSudo: false, wantExit: 0},
		{name: "orphan bootstrap removed without stale proofs", onlyOrphans: true, wantExit: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			workspace := t.TempDir()
			parentDir := filepath.Join(workspace, "guest-tmp")
			if err := os.MkdirAll(parentDir, 0o755); err != nil {
				t.Fatal(err)
			}
			stateParent := filepath.Join(workspace, "es-state-parent")

			proof := filepath.Join(parentDir, "es-proof-stale-proof")
			proofBootstrap := proof + ".bootstrap"
			stateDir := filepath.Join(stateParent, "stale-proof")
			otherProof := filepath.Join(parentDir, "es-proof-other-proof")
			otherBootstrap := otherProof + ".bootstrap"
			otherStateDir := filepath.Join(stateParent, "other-proof")
			orphan := filepath.Join(parentDir, "es-proof-orphan.bootstrap")
			if err := os.MkdirAll(orphan, 0o755); err != nil {
				t.Fatal(err)
			}
			otherOrphan := filepath.Join(parentDir, "es-proof-other-orphan.bootstrap")
			if err := os.MkdirAll(otherOrphan, 0o755); err != nil {
				t.Fatal(err)
			}
			if !test.onlyOrphans {
				writeOwnedProofScratch(t, proof)
				if err := os.MkdirAll(proofBootstrap, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(stateDir, "es-state"), 0o700); err != nil {
					t.Fatal(err)
				}
				writeOwnedProofScratch(t, otherProof)
				if err := os.MkdirAll(otherBootstrap, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(otherStateDir, "es-state"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			stayPath := ""
			removeFailPath := ""
			switch test.failure {
			case "proof":
				stayPath = proof
			case "bootstrap":
				stayPath = proofBootstrap
			case "orphan":
				stayPath = orphan
			case "state":
				stayPath = stateDir
			case "removed-proof":
				removeFailPath = proof
			}

			fakeBin := filepath.Join(workspace, "bin")
			if err := os.MkdirAll(fakeBin, 0o700); err != nil {
				t.Fatal(err)
			}
			rmLog := filepath.Join(workspace, "rm.log")
			fakeRM := `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_RM_LOG"
if [ "$1" = -rf ]; then
  if [ -n "${FAKE_STAY_PATH:-}" ] && [ "$2" = "$FAKE_STAY_PATH" ]; then
    exit 93
  fi
  if [ -n "${FAKE_REMOVE_FAIL_PATH:-}" ] && [ "$2" = "$FAKE_REMOVE_FAIL_PATH" ]; then
    /bin/rm -rf "$2"
    exit 93
  fi
fi
exec /bin/rm "$@"
`
			if err := os.WriteFile(filepath.Join(fakeBin, "rm"), []byte(fakeRM), 0o700); err != nil {
				t.Fatal(err)
			}
			sudoLog := filepath.Join(workspace, "sudo.log")
			fakeSudo := "#!/bin/sh\nexit 92\n"
			if test.withSudo {
				fakeSudo = `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_SUDO_LOG"
[ "$1" = -n ] || exit 91
shift
if [ "$1" = true ]; then exit 0; fi
exec "$@"
`
			}
			if err := os.WriteFile(filepath.Join(fakeBin, "sudo"), []byte(fakeSudo), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fakeBin, "ss"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
				t.Fatal(err)
			}

			command := exec.Command("bash", helperPath, "cleanup-stale")
			command.Dir = repoRoot
			command.Env = auditControlledScriptEnv(t,
				"PATH="+fakeBin+string(os.PathListSeparator)+auditSafeScriptPath(t),
				"FAKE_RM_LOG="+rmLog,
				"FAKE_SUDO_LOG="+sudoLog,
				"FAKE_STAY_PATH="+stayPath,
				"FAKE_REMOVE_FAIL_PATH="+removeFailPath,
				"SUPPORTED_LOCAL_PROOF_PARENT="+parentDir,
				"SUPPORTED_LOCAL_ES_STATE_PARENT="+stateParent,
				"SUPPORTED_LOCAL_CLEANUP_RUN_BRINGUP_DOWN=0",
			)
			output, err := command.CombinedOutput()
			exitCode := 0
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					exitCode = exitErr.ExitCode()
				} else {
					t.Fatalf("cleanup failed to start: err=%v output=%s", err, output)
				}
			}
			if exitCode != test.wantExit {
				t.Fatalf("cleanup exit = %d, want %d: err=%v output=%s", exitCode, test.wantExit, err, output)
			}
			text := string(output)
			wantFailureLines := []string{}
			switch test.failure {
			case "proof":
				wantFailureLines = append(wantFailureLines,
					"cleanup: could not remove proof-owned guest scratch "+proof+"; it stayed")
			case "bootstrap":
				wantFailureLines = append(wantFailureLines,
					"cleanup: could not remove proof-owned bootstrap scratch "+proofBootstrap+"; it stayed",
					"cleanup: could not remove orphan proof-owned bootstrap scratch "+proofBootstrap+"; it stayed")
			case "orphan":
				wantFailureLines = append(wantFailureLines,
					"cleanup: could not remove orphan proof-owned bootstrap scratch "+orphan+"; it stayed")
			case "state":
				wantFailureLines = append(wantFailureLines,
					"cleanup: could not remove proof-owned ES state "+stateDir+"; it stayed",
					"cleanup: leaving proof-owned guest scratch "+proof+"; its proof-owned ES state could not be removed")
			case "removed-proof":
				wantFailureLines = append(wantFailureLines,
					"cleanup: could not remove proof-owned guest scratch "+proof+"\n")
			}
			for _, line := range wantFailureLines {
				if strings.Count(text, line) != 1 {
					t.Fatalf("cleanup output lacks %q once: %s", line, text)
				}
			}
			wantFailedRemovals := 0
			if test.failure != "" {
				wantFailedRemovals = 1
			}
			if test.failure == "bootstrap" {
				wantFailedRemovals = 2
			}
			if strings.Count(text, "cleanup: could not remove ") != wantFailedRemovals {
				t.Fatalf("cleanup reported %d failed removals, want %d: %s",
					strings.Count(text, "cleanup: could not remove "), wantFailedRemovals, text)
			}
			if test.failure == "removed-proof" && strings.Contains(text, proof+"; it stayed") {
				t.Fatalf("cleanup said a removed folder stayed: %s", text)
			}
			if test.wantExit == 0 && strings.Contains(text, "cleanup: no stale proof-owned guest scratch found") {
				t.Fatalf("cleanup said no stale scratch after it removed scratch: %s", text)
			}
			assertPathRemoved(t, otherStateDir)
			assertPathRemoved(t, otherProof)
			assertPathRemoved(t, otherBootstrap)
			assertPathRemoved(t, otherOrphan)
			switch test.failure {
			case "proof":
				assertPathPresent(t, proof)
				assertPathRemoved(t, stateDir)
				assertPathRemoved(t, proofBootstrap)
				assertPathRemoved(t, orphan)
			case "bootstrap":
				assertPathRemoved(t, proof)
				assertPathRemoved(t, stateDir)
				assertPathPresent(t, proofBootstrap)
				assertPathRemoved(t, orphan)
			case "orphan":
				assertPathRemoved(t, proof)
				assertPathRemoved(t, stateDir)
				assertPathRemoved(t, proofBootstrap)
				assertPathPresent(t, orphan)
			case "state":
				assertPathPresent(t, proof)
				assertPathPresent(t, stateDir)
				assertPathRemoved(t, proofBootstrap)
				assertPathRemoved(t, orphan)
			default:
				assertPathRemoved(t, proof)
				assertPathRemoved(t, stateDir)
				assertPathRemoved(t, proofBootstrap)
				assertPathRemoved(t, orphan)
			}
			rmCalls, err := os.ReadFile(rmLog)
			if err != nil {
				t.Fatal(err)
			}
			wantRemovals := 8
			if test.onlyOrphans {
				wantRemovals = 2
			} else if test.failure == "state" {
				wantRemovals = 7
			} else if test.failure == "bootstrap" {
				wantRemovals = 9
			}
			if strings.Count(string(rmCalls), "\n") != wantRemovals {
				t.Fatalf("stand-in rm saw %d calls, want %d: %q",
					strings.Count(string(rmCalls), "\n"), wantRemovals, rmCalls)
			}
			if test.failure != "" && test.failure != "removed-proof" &&
				!strings.Contains(string(rmCalls), "-rf "+stayPath+"\n") {
				t.Fatalf("stand-in rm did not see the folder that stays: %q", rmCalls)
			}
			if test.withSudo {
				sudoCalls, err := os.ReadFile(sudoLog)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Count(string(sudoCalls), "-n rm -rf ") != wantRemovals {
					t.Fatalf("sudo stand-in saw %d removals, want %d: %q",
						strings.Count(string(sudoCalls), "-n rm -rf "), wantRemovals, sudoCalls)
				}
			}
		})
	}
}

// RT2-4 (red-team 02 of ES #160): the cleanup names a proof's ES state
// folder only from the proof folder's own last name, es-proof-<id>. A name
// with a trailing line break, or without the prefix, names none, so the
// cleanup cannot take another proof's state folder with it.
func TestSupportedLocalProofCleanupNamesTheStateFolderOnlyFromTheProofFolder(t *testing.T) {
	helperPath := filepath.Join(executionPlatformRepoRoot(t), "scripts", "internal", "supported_local_proof_cleanup.sh")
	for dir, want := range map[string]string{
		"/tmp/es-proof-a":                          "/run/es-state-parent/a",
		"es-proof-a":                               "/run/es-state-parent/a",
		"/tmp/es-proof-Proof_1-x":                  "/run/es-state-parent/Proof_1-x",
		"/tmp/es-proof-a\n":                        "",
		"/tmp/es-proof-a\n\n":                      "",
		"/tmp/es-proof-a/":                         "",
		"/tmp/a":                                   "",
		"/tmp/x-es-proof-a":                        "",
		"/tmp/es-proof-a/es-state":                 "",
		"/tmp/es-proof-":                           "",
		"/tmp/es-proof-..":                         "",
		"/tmp/es-proof-a b":                        "",
		"/tmp/es-proof-" + strings.Repeat("a", 80): "/run/es-state-parent/" + strings.Repeat("a", 80),
		"/tmp/es-proof-" + strings.Repeat("a", 81): "",
	} {
		command := exec.Command("bash", "-c", `source "$1" help >/dev/null; es_state_dir_for "$2"; printf end`, "bash", helperPath, dir)
		command.Env = auditControlledScriptEnv(t, "PATH="+auditSafeScriptPath(t), "SUPPORTED_LOCAL_ES_STATE_PARENT=/run/es-state-parent")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("es_state_dir_for %q: %v %q", dir, err, output)
		}
		if want != "" {
			want += "\n"
		}
		if string(output) != want+"end" {
			t.Fatalf("es_state_dir_for %q printed %q, want %q", dir, output, want)
		}
	}
}

func writeOwnedProofScratch(t *testing.T, dir string) {
	t.Helper()

	for _, path := range []string{
		dir,
		filepath.Join(dir, "bringup-state"),
		filepath.Join(dir, "workdirs"),
	} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
	}
	for name, contents := range map[string]string{
		"env.sh":                                "export BRINGUP_DIR=\"" + filepath.Join(dir, "bringup-state") + "\"\n",
		"managed-secrets.conf":                  "PROOF_VAULT_PORT=\"18460\"\n",
		"ars.json":                              "{}\n",
		"egs.json":                              "{}\n",
		"ags.json":                              "{}\n",
		"es.json":                               "{}\n",
		"workload-zone-vault-config-digest.txt": "sha256:test\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func assertPathRemoved(t *testing.T, path string) {
	t.Helper()

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed, got %v", path, err)
	}
}

func assertPathPresent(t *testing.T, path string) {
	t.Helper()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected %s to remain present: %v", path, err)
	}
}
