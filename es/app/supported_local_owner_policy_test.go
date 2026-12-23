package app_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"execution-substrate/es/ownerpolicy"
)

// Supported-local setup is the owner of the ES it makes: it signs revision 1 of
// the owner policy with keys that it removes at once, and installs it before
// the env file that starts the proof, because ES does not start without one
// (.docs/system_overview/configuration.md, "The owner policy"). The function
// runs here with the real es tool and the real openssl.
func TestSupportedLocalSetupInstallsItsOwnerPolicy(t *testing.T) {
	repo := executionPlatformRepoRoot(t)
	script := filepath.Join(repo, "scripts", "72_supported_local_setup.sh")
	setup, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	state := strings.Index(string(setup), "\n  create_supported_local_es_state \"${PROOF_DIR}\" ")
	policy := strings.Index(string(setup), "\n  install_supported_local_owner_policy \"${PROOF_DIR}\"\n")
	env := strings.Index(string(setup), "\n  write_env_file \"${PROOF_DIR}/env.sh\"\n")
	if state < 0 || policy < state || env < policy {
		t.Fatalf("setup does not install the owner policy after the installation database and before the env file: %d %d %d", state, policy, env)
	}

	tool := filepath.Join(t.TempDir(), "es")
	build := exec.Command("go", "build", "-o", tool, "./cmd/es")
	build.Dir = repo
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build es: %v\n%s", err, output)
	}

	// newProof is a proof folder as setup has it by then: es.json for the
	// callers, the es tool and an installation database without a policy.
	newProof := func(t *testing.T, callers ...string) (proof, stateDir string) {
		t.Helper()
		configPath, stateDir := exampleConfigWithStateDir(t)
		data, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": callers}
		if data, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
		proof = filepath.Join(t.TempDir(), "proof")
		if err := os.MkdirAll(filepath.Join(proof, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proof, "es.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(tool, filepath.Join(proof, "bin", "es")); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(tool, "state", "init", "-config", filepath.Join(proof, "es.json"), "-trust-floor", "0").CombinedOutput(); err != nil {
			t.Fatalf("es state init: %v\n%s", err, output)
		}
		return proof, stateDir
	}
	// install runs the setup's function with stubs, the programs to put
	// before the real ones.
	install := func(t *testing.T, proof string, stubs map[string]string) (string, error) {
		t.Helper()
		bin := t.TempDir()
		all := map[string]string{"sudo": "shift; exec \"$@\"\n"}
		for name, body := range stubs {
			all[name] = body
		}
		for name, body := range all {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		command := exec.Command("/bin/bash", "-c", `source "$1"; install_supported_local_owner_policy "$2"; echo after`, "bash", script, proof)
		command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		output, err := command.CombinedOutput()
		if (err == nil) != strings.HasSuffix(string(output), "\nafter\n") {
			t.Fatalf("setup goes on after a failure: %v\n%s", err, output)
		}
		return string(output), err
	}
	// requireNoPrivateKey fails when a file of the proof folder holds one.
	requireNoPrivateKey := func(t *testing.T, proof string) {
		t.Helper()
		err := filepath.WalkDir(proof, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() {
				return err
			}
			data, err := os.ReadFile(path)
			if err == nil && strings.Contains(string(data), "PRIVATE KEY") {
				err = errors.New(path + " holds a private key")
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if left, _ := filepath.Glob(filepath.Join(proof, "owner-keys*")); len(left) != 0 {
			t.Fatalf("the folder of the private keys is left: %q", left)
		}
	}

	t.Run("each caller may run what it published", func(t *testing.T) {
		callers := []string{"operator/local", "service/control-plane"}
		proof, stateDir := newProof(t, callers...)
		output, err := install(t, proof, nil)
		if err != nil {
			t.Fatalf("install: %v\n%s", err, output)
		}
		requireNoPrivateKey(t, proof)
		document := installedOwnerPolicy(t, stateDir)
		if kept, err := os.ReadFile(filepath.Join(proof, "owner-policy", "policy-1.json")); err != nil || string(kept) != string(document) || len(document) == 0 {
			t.Fatalf("the kept policy is not the installed one: %v\n%s\n%s", err, kept, document)
		}
		installed, err := ownerpolicy.Load(document)
		if err != nil {
			t.Fatal(err)
		}
		principals := []string{"spiffe://execution.internal/operator/local", "spiffe://execution.internal/service/control-plane", "spiffe://execution.internal/user/alice"}
		for _, caller := range principals {
			for _, publisher := range principals {
				run := ownerpolicy.Run{Caller: caller, RuntimeProfile: "static-script/default", CPU: 100, MemoryMB: 128,
					Package: ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("a", 64), ArtifactType: "static-script", Publisher: publisher, SignerKeyID: "key-1"}}
				want := caller == publisher && caller != principals[2]
				for effect, ask := range map[string]func() ([]string, error){
					"run":         func() ([]string, error) { return installed.Rules.PermitRun(run) },
					"use_network": func() ([]string, error) { return installed.Rules.PermitNetwork(run, "unrestricted") },
					"mount": func() ([]string, error) {
						return installed.Rules.PermitMount(run, run.Package, "/execution/mounts/data")
					},
				} {
					if _, err := ask(); (err == nil) != want {
						t.Errorf("%s for %s of a package of %s: %v, want permitted %t", effect, caller, publisher, err, want)
					}
				}
				foreign := run.Package
				foreign.Publisher = "spiffe://execution.internal/user/bob"
				if _, err := installed.Rules.PermitMount(run, foreign, "/execution/mounts/data"); err == nil {
					t.Errorf("%s may mount a package of another publisher", caller)
				}
			}
		}

		// A second setup of the same installation stops, and the policy stays.
		output, err = install(t, proof, nil)
		if err == nil || !strings.Contains(output, "names no installation without an owner policy") || !strings.Contains(output, "supported-local owner policy could not be installed") {
			t.Fatalf("a second install: %v\n%s", err, output)
		}
		if !slices.Equal(installedOwnerPolicy(t, stateDir), document) {
			t.Fatal("a refused second install changed the policy")
		}
	})

	t.Run("the default setup permits the operator alone", func(t *testing.T) {
		proof, stateDir := newProof(t, "operator/local")
		if output, err := install(t, proof, nil); err != nil {
			t.Fatalf("install: %v\n%s", err, output)
		}
		if document := string(installedOwnerPolicy(t, stateDir)); !strings.Contains(document, "operator/local") || strings.Contains(document, "control-plane") {
			t.Fatalf("the policy is not the operator's alone:\n%s", document)
		}
	})

	realOpenSSL, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal(err)
	}
	for name, stubs := range map[string]map[string]string{
		"a signature fails":     {"openssl": `if [[ $1 == dgst && $3 == -sign ]]; then exit 3; fi; exec ` + realOpenSSL + ` "$@"` + "\n"},
		"a fingerprint is off":  {"cut": "echo " + strings.Repeat("0", 64) + "\n"},
		"the rules are missing": {"python3": "exit 3\n"},
	} {
		t.Run(name, func(t *testing.T) {
			proof, stateDir := newProof(t, "operator/local")
			output, err := install(t, proof, stubs)
			if err == nil || !strings.HasSuffix(output, "supported-local owner policy could not be installed\n") {
				t.Fatalf("setup went on: %v\n%s", err, output)
			}
			requireNoPrivateKey(t, proof)
			if document := installedOwnerPolicy(t, stateDir); len(document) != 0 {
				t.Fatalf("a policy was installed:\n%s", document)
			}
		})
	}
}
