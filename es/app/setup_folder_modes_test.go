package app_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// ARS, EGS, AGS and ES refuse a path below a folder that its group can write
// (.docs/system_overview/configuration.md, "Paths a service trusts"), and on
// Ubuntu a user's umask is 002, which leaves new folders like that. So the
// scripts that make folders for the services' paths make none that way. The
// launchers' own folders are in TestServiceLaunchersContainerUser and
// TestESLauncherChecksStateDirOnTheHost, which run them with that umask.
func TestSetupScriptsMakeNoFolderThatItsGroupCanWrite(t *testing.T) {
	scripts := filepath.Join(executionPlatformRepoRoot(t), "scripts")
	for _, test := range []struct {
		name, body string
		folders    []string
	}{
		{
			// setup runs until it hands over to the execution roots, which
			// is right after it has made the proof's folders.
			name: "72_supported_local_setup.sh",
			body: `source "$1/72_supported_local_setup.sh"
uname() { echo Linux; }
for step in require_command stop_background_process stop_vault_dev_listener $(compgen -A function | grep -E '^preflight_supported_local_setup_'); do
  eval "$step() { :; }"
done
detect_docker_bridge_gateway() { echo 10.0.0.1; }
provision_supported_local_execution_roots() { echo reached; exit 0; }
setup`,
			folders: []string{"proof", "proof/tls", "proof/ars-storage", "proof/bin"},
		},
		{
			name: "01_bringup.sh",
			body: `source "$1/01_bringup.sh" --help >/dev/null
wait_for_nomad_leader() { echo reached; exit 0; }
provision_bringup_nomad_acl`,
			folders: []string{"bringup", "bringup/nomad-acl", "es", "es/token"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(workspace, "es.json")
			data, err := json.Marshal(map[string]any{"nomad": map[string]any{"token_file": filepath.Join(workspace, "es", "token", "es-token")}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(config, data, 0o600); err != nil {
				t.Fatal(err)
			}
			command := exec.Command("/bin/bash", "-c", "umask 002\n"+test.body, "bash", scripts)
			command.Dir = workspace
			command.Env = auditControlledScriptEnv(t,
				"SUPPORTED_LOCAL_PROOF_DIR="+filepath.Join(workspace, "proof"),
				"ES_CONFIG="+config, "BRINGUP_DIR="+filepath.Join(workspace, "bringup"),
			)
			output, err := command.CombinedOutput()
			if err != nil || string(output) != "reached\n" {
				t.Fatalf("the script did not reach the step after its folders: %v: %s", err, output)
			}
			for _, name := range test.folders {
				info, err := os.Lstat(filepath.Join(workspace, name))
				if err != nil {
					t.Fatal(err)
				}
				if !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
					t.Errorf("%s has mode %v: its group or others can write it", name, fs.FileMode(info.Mode()))
				}
			}
		})
	}
}
