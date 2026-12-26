package app_test

import (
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

// A failed bring-up down stops the cleanup before it removes the proof
// folder, because down now exits 1 when it did not stop every service.
func TestSupportedLocalProofCleanupStopsWhenBringupDownFails(t *testing.T) {
	helperPath := filepath.Join(executionPlatformRepoRoot(t), "scripts", "internal", "supported_local_proof_cleanup.sh")
	parentDir := filepath.Join(t.TempDir(), "guest-tmp")
	stale := filepath.Join(parentDir, "es-proof-stale")
	writeOwnedProofScratch(t, stale)
	repoRoot := filepath.Join(t.TempDir(), "repo")
	scriptsDir := filepath.Join(repoRoot, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	down := `#!/bin/sh
[ "$1" = down ] || exit 91
echo "down: synthetic failure" >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(scriptsDir, "01_bringup.sh"), []byte(down), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", helperPath, "cleanup-stale")
	command.Env = auditControlledScriptEnv(t,
		"EXECUTION_SUBSTRATE_REPO_ROOT="+repoRoot,
		"SUPPORTED_LOCAL_PROOF_PARENT="+parentDir,
		"SUPPORTED_LOCAL_ES_STATE_PARENT="+filepath.Join(t.TempDir(), "state-parent"),
		"SUPPORTED_LOCAL_CLEANUP_RUN_BRINGUP_DOWN=1",
	)
	output, err := command.CombinedOutput()
	exitError, ok := err.(*exec.ExitError)
	if !ok || exitError.ExitCode() != 1 {
		t.Fatalf("cleanup with a failed down: err=%v output=%q, want exit 1", err, output)
	}
	if strings.Count(string(output), "down: synthetic failure") != 1 {
		t.Fatalf("cleanup output = %q, want the down failure once", output)
	}
	assertPathPresent(t, stale)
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
