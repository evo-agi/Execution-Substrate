package scripts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/testports"
)

// proofStoreTool makes the Vault that keeps the signing keys of one
// supported-local proof.
const proofStoreTool = "scripts/internal/supported_local_secret_store.py"

// startProofStore runs the tool for the proof folder proof and stops the
// Vault it started, if any, at the end of the test.
func startProofStore(t *testing.T, proof string, port int) (string, error) {
	t.Helper()
	command := exec.Command("python3", "-I", repoPath(proofStoreTool), proof, strconv.Itoa(port))
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err == nil {
		stopProofStoreAtTheEnd(t, proof)
	}
	return string(output), err
}

func stopProofStoreAtTheEnd(t *testing.T, proof string) {
	t.Helper()
	pid := proofStoreProcess(t, proof)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
}

func proofStoreProcess(t *testing.T, proof string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(proof, "secret-store.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		t.Fatalf("secret-store.pid holds %q", data)
	}
	return pid
}

func needsVaultOnLinux(t *testing.T) {
	t.Helper()
	skipUnlessSupportedLocalHost(t)
	if _, err := exec.LookPath("vault"); err != nil {
		t.Skip("needs the vault binary on PATH (CI installs it)")
	}
}

// proofStoreSettings is what the tool writes for a service.
type proofStoreSettings struct {
	SecretStore storeconfig.Config `json:"secret_store"`
	SigningKeys []struct {
		Name         string `json:"name"`
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"signing_keys"`
}

func readProofStoreSettings(t *testing.T, proof, service string) proofStoreSettings {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(proof, "secret-store", service+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var settings proofStoreSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	return settings
}

// TestSupportedLocalSecretStoreSignsForItsServices uses the Vault of a proof
// the way AGS and EGS do: with the settings that the tool wrote, through the
// services' own client.
func TestSupportedLocalSecretStoreSignsForItsServices(t *testing.T) {
	needsVaultOnLinux(t)
	proof, port := t.TempDir(), testports.Reserve(t, testports.Scripts)
	if output, err := startProofStore(t, proof, port); err != nil {
		t.Fatalf("%v\n%s", err, output)
	} else if strings.Contains(string(output), "remote_alpha") {
		t.Errorf("setup gives advice that is for a host:\n%s", output)
	}
	// Vault listens at 127.0.0.1 alone, not at every address of the machine.
	// On Linux all of 127.0.0.0/8 is the machine itself.
	if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.2:%d", port)); err == nil {
		conn.Close()
		t.Error("the proof's Vault listens at more than 127.0.0.1")
	}
	// Ctrl-C and a closed terminal reach the session of the shell that ran
	// setup. The Vault has its own, so it goes on.
	pid := proofStoreProcess(t, proof)
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	_, fields, _ := strings.Cut(string(stat), ") ") // state, parent, process group, session
	if got := strings.Fields(fields); len(got) < 4 || got[3] != strconv.Itoa(pid) {
		t.Errorf("the Vault %d is not the first process of a session of its own: %q", pid, stat)
	}

	message := []byte("a statement")
	keys := map[string]string{}
	for _, service := range []string{"ags", "egs"} {
		settings := readProofStoreSettings(t, proof, service)
		if len(settings.SigningKeys) != 1 {
			t.Fatalf("%s has the signing keys %+v, want one", service, settings.SigningKeys)
		}
		key := settings.SigningKeys[0]
		public, err := hex.DecodeString(key.PublicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		if err := settings.SecretStore.Validate(); err != nil {
			t.Fatal(err)
		}
		store, err := settings.SecretStore.Open(service)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := store.Sign(context.Background(), key.Name, message)
		if err != nil || !ed25519.Verify(public, message, signature) {
			t.Errorf("%s cannot sign with %s: %v", service, key.Name, err)
		}
		for other := range keys {
			if _, err := store.Sign(context.Background(), other, message); err == nil {
				t.Errorf("%s can sign with %s, the key of another service", service, other)
			}
		}
		keys[key.Name] = key.PublicKeyHex
	}
	if len(keys) != 2 || keys["ags-signing-1"] == keys["egs-signing-1"] {
		t.Errorf("the services have the keys %v, want two different ones", keys)
	}
}

// TestSupportedLocalSecretStoreKeepsNothingThatOpensIt looks at what the tool
// leaves behind: other users cannot reach the login keys, and neither a token
// nor an unseal key is in a file or in its output.
func TestSupportedLocalSecretStoreKeepsNothingThatOpensIt(t *testing.T) {
	needsVaultOnLinux(t)
	proof := t.TempDir()
	output, err := startProofStore(t, proof, testports.Reserve(t, testports.Scripts))
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	if info, err := os.Lstat(filepath.Join(proof, "secret-store")); err != nil || info.Mode() != os.ModeDir|0o700 {
		t.Errorf("the folder with the login keys: %v %v, want a folder with mode 0700", info, err)
	}
	if info, err := os.Lstat(filepath.Join(proof, "logs", "secret-store.log")); err != nil || info.Mode() != 0o600 {
		t.Errorf("the log: %v %v, want a file with mode 0600", info, err)
	}
	texts := map[string]string{"the output": output}
	if err := filepath.Walk(proof, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		texts[path] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(texts[filepath.Join(proof, "logs", "secret-store.log")], `"path":"auth/token/revoke-self"`) {
		t.Error("the log does not show that the root token was revoked")
	}
	// Vault's tokens start with hvs., hvb. or hvr. An unseal key is 64 hex
	// digits or 44 characters of base64, and Vault calls it a key. What the
	// log has instead starts with hmac-.
	secret := regexp.MustCompile(`\bhv[sbr]\.[A-Za-z0-9_-]{8}|"keys(_base64)?":\s*\[\s*"[^h]|"key":\s*"[^h"]`)
	for place, text := range texts {
		if found := secret.FindString(text); found != "" {
			t.Errorf("%s holds what looks like a token or an unseal key: %.12s...", place, found)
		}
	}
}

// TestSupportedLocalSecretStoreRefusals: each run ends with one line that
// says why, and leaves no Vault running.
func TestSupportedLocalSecretStoreRefusals(t *testing.T) {
	needsVaultOnLinux(t)
	proof, port := t.TempDir(), testports.Reserve(t, testports.Scripts)
	if output, err := startProofStore(t, proof, port); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	first := readProofStoreSettings(t, proof, "ags")
	fresh := t.TempDir()
	for name, refusal := range map[string]struct {
		proof string
		want  string
	}{
		"the proof has a store already": {proof, proof + "/secret-store: File exists\n"},
		"the port is taken":             {fresh, "Vault ended with status 1. See " + fresh + "/logs/secret-store.log\n"},
	} {
		output, err := startProofStore(t, refusal.proof, port)
		if err == nil || !strings.HasSuffix(output, refusal.want) {
			t.Errorf("%s: %v, output %q; want a refusal that ends with %q", name, err, output, refusal.want)
		}
	}
	if err := syscall.Kill(proofStoreProcess(t, fresh), 0); err == nil {
		t.Error("the run that found the port taken left a process")
	}
	store, err := first.SecretStore.Open("ags")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Sign(context.Background(), first.SigningKeys[0].Name, []byte("a statement")); err != nil {
		t.Errorf("the refused runs harmed the first store: %v", err)
	}
	for _, arguments := range [][]string{{}, {proof}, {"proof", "8200"}, {proof, "0"}, {proof, "65536"}, {proof, "x"}, {proof, "8200", "x"}} {
		command := exec.Command("python3", append([]string{"-I", repoPath(proofStoreTool)}, arguments...)...)
		command.Dir = t.TempDir()
		if output, err := command.CombinedOutput(); command.ProcessState.ExitCode() != 2 || !strings.HasPrefix(string(output), "usage: ") {
			t.Errorf("arguments %q: %v, output %q; want exit status 2 and the usage", arguments, err, output)
		}
	}
}

// TestSupportedLocalSecretStoreStopsItsVaultWhenItIsStopped: a signal while
// the Vault does not answer yet ends the run, and the Vault with it.
func TestSupportedLocalSecretStoreStopsItsVaultWhenItIsStopped(t *testing.T) {
	needsVaultOnLinux(t)
	bin, proof := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "vault"), []byte("#!/bin/sh\nexec sleep 600\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("python3", "-I", repoPath(proofStoreTool), proof, strconv.Itoa(testports.Reserve(t, testports.Scripts)))
	command.Dir = t.TempDir()
	command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(proof, "secret-store.pid")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if data, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(data), "\n") {
			break
		}
		if time.Now().After(deadline) {
			_ = command.Process.Kill()
			_ = command.Wait()
			t.Fatalf("no %s after 30 seconds; output %q", pidFile, output.String())
		}
	}
	stopProofStoreAtTheEnd(t, proof)
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = command.Wait()
	if status, want := command.ProcessState.ExitCode(), "supported-local secret store: stopped by SIGTERM\n"; status != 1 || !strings.HasSuffix(output.String(), want) {
		t.Errorf("exit status %d, output %q; want 1 and an output that ends with %q", status, output.String(), want)
	}
	if err := syscall.Kill(proofStoreProcess(t, proof), 0); err == nil {
		t.Error("the stopped run left its Vault running")
	}
}

// TestSupportedLocalScriptsStopTheSecretStore: a proof's Vault ends with the
// proof, whichever script ends it. The process here only carries the name that
// ps shows for such a Vault.
func TestSupportedLocalScriptsStopTheSecretStore(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	const (
		newSetup = `source "$1/72_supported_local_setup.sh"
for step in require_command detect_docker_bridge_gateway $(compgen -A function preflight_supported_local_setup_); do
  eval "${step}() { :; }"
done
stop_vault_dev_listener() { exit 0; }
setup`
		endOfAProof = `source "$1/73_supported_local_proof.sh"
run_guest_stdin() { GUEST_PROOF_DIR="${PROOF}" GUEST_BOOTSTRAP_DIR="${PROOF}.bootstrap" bash -seuo pipefail; }
cleanup_control_plane`
		oldProofs = `exec bash "$1/internal/supported_local_proof_cleanup.sh" cleanup-stale`
	)
	for name, test := range map[string]struct {
		script string
		of     string // the proof whose Vault runs, when it is another one
		stops  bool
		folder bool // whether the proof's folder stays
	}{
		"a new setup in the same place":              {newSetup, "", true, true},
		"the end of a proof":                         {endOfAProof, "", true, true},
		"the cleanup of old proofs":                  {oldProofs, "", true, false},
		"the cleanup meets the Vault of another one": {oldProofs, "/elsewhere/es-proof-2", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			proof := filepath.Join(t.TempDir(), "es-proof-1")
			if err := os.Mkdir(proof, 0o700); err != nil {
				t.Fatal(err)
			}
			of := test.of
			if of == "" {
				of = proof
			}
			vault := exec.Command("sleep", "600")
			vault.Dir = t.TempDir()
			vault.Args[0] = "vault server -config=" + of + "/secret-store/vault.hcl"
			if err := vault.Start(); err != nil {
				t.Fatal(err)
			}
			ended := make(chan struct{})
			go func() { _ = vault.Wait(); close(ended) }()
			t.Cleanup(func() { _ = vault.Process.Kill(); <-ended })
			if err := os.WriteFile(filepath.Join(proof, "secret-store.pid"), []byte(strconv.Itoa(vault.Process.Pid)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			command := exec.Command("/bin/bash", "-c", test.script, "bash", repoPath("scripts"))
			command.Dir = repoPath(".")
			command.Env = append(os.Environ(), "PROOF="+proof, "SUPPORTED_LOCAL_PROOF_DIR="+proof, "PATH="+bin+":"+os.Getenv("PATH"))
			if test.script == oldProofs {
				command.Env = append(command.Env, "SUPPORTED_LOCAL_PROOF_DIR=", "SUPPORTED_LOCAL_PROOF_PARENT="+filepath.Dir(proof),
					"SUPPORTED_LOCAL_ES_STATE_PARENT="+t.TempDir(), "SUPPORTED_LOCAL_CLEANUP_RUN_BRINGUP_DOWN=0")
			}
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			patience := 5 * time.Second
			if !test.stops {
				patience = 0
			}
			select {
			case <-ended:
				if !test.stops {
					t.Error("the Vault of another proof was stopped")
				}
			case <-time.After(patience):
				if test.stops {
					t.Error("the Vault still runs")
				}
			}
			if _, err := os.Lstat(proof); (err == nil) != test.folder {
				t.Errorf("the proof's folder: %v, want it to stay: %t", err, test.folder)
			}
		})
	}
}

// TestBringUpRunbookGivesAGSAndEGSTheirKeys runs the commands of step 1 of the
// bring-up runbook that start a Vault and print what goes into ags.json and
// egs.json, as they are written there apart from the folder and the port. Each
// service can then sign with the key it was given, although one user runs all.
func TestBringUpRunbookGivesAGSAndEGSTheirKeys(t *testing.T) {
	needsVaultOnLinux(t)
	runbook, err := os.ReadFile(repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```bash\n(.*?)```\n").FindAllStringSubmatch(string(runbook), -1)
	var start, show string
	for i, block := range blocks {
		if strings.Contains(block[1], "supported_local_secret_store.py") && i+1 < len(blocks) {
			start, show = block[1], blocks[i+1][1]
		}
	}
	folder, port := filepath.Join(t.TempDir(), "store"), testports.Reserve(t, testports.Scripts)
	for old, value := range map[string]string{`"/abs/path/store"`: `"` + folder + `"`, `"$STORE_DIR" 8206`: fmt.Sprintf(`"$STORE_DIR" %d`, port)} {
		if strings.Count(start, old) != 1 {
			t.Fatalf("the runbook's commands do not hold %s once:\n%s", old, start)
		}
		start = strings.Replace(start, old, value, 1)
	}
	run := exec.Command("bash", "-euc", start+show)
	run.Dir = repoPath(".")
	var stdout, stderr bytes.Buffer
	run.Stdout, run.Stderr = &stdout, &stderr
	if err := run.Run(); err != nil {
		t.Fatalf("the runbook's commands: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	stopProofStoreAtTheEnd(t, folder)
	for _, service := range []string{"ags", "egs"} {
		_, printed, found := strings.Cut("\n"+stdout.String(), "\n"+service+".json: ")
		if !found {
			t.Fatalf("the runbook's commands print nothing for %s.json:\n%s", service, stdout.String())
		}
		var config struct {
			Signer struct {
				KeyName      string `json:"key_name"`
				PublicKeyHex string `json:"public_key_hex"`
			} `json:"signer"`
			SecretStore storeconfig.Config `json:"secret_store"`
		}
		if err := json.NewDecoder(strings.NewReader(printed)).Decode(&config); err != nil {
			t.Fatal(err)
		}
		public, err := hex.DecodeString(config.Signer.PublicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		if err := config.SecretStore.Validate(); err != nil {
			t.Fatal(err)
		}
		store, err := config.SecretStore.Open(service)
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("a statement")
		if signature, err := store.Sign(t.Context(), config.Signer.KeyName, message); err != nil || !ed25519.Verify(public, message, signature) {
			t.Errorf("%s cannot sign with the key that the runbook gives it: %v", service, err)
		}
	}
}
