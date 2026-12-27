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
// scripts that make folders for the services' paths make none that way.
// TestServiceLaunchersContainerUser and TestESLauncherChecksStateDirOnTheHost
// run the whole launchers with that umask.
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
write_nomad_provisioning_files() { echo reached; exit 0; }
provision_bringup_nomad_acl`,
			folders: []string{"bringup", "bringup/nomad-acl", "es", "es/token"},
		},
		// Both checks go on to Docker, which is not here; by then they have
		// made the folders.
		{
			name: "ARS's storage check in control_plane.sh",
			body: `source "$1/internal/bringup.sh"; source "$1/internal/control_plane.sh"
docker() { :; }
control_plane_mount_specs() { :; }
verify_ars_storage_for_operator "${ARS_CONFIG}" "$(id -u):$(id -g)" >/dev/null 2>&1 || true
echo reached`,
			folders: []string{"ars", "ars/storage", "ars-run", "ars-run/runtime"},
		},
		{
			name: "ES's staging check in control_plane.sh",
			body: `source "$1/internal/bringup.sh"; source "$1/internal/control_plane.sh"
control_plane_mount_specs() { :; }
verify_es_staging_invariant "${ES_CONFIG}" >/dev/null 2>&1 || true
echo reached`,
			folders: []string{"stage", "stage/staging", "out", "out/results"},
		},
	} {
		// 077 is a caller who shares nothing: a script that set its own
		// umask would open the folders to everyone.
		for umask, mustNot := range map[string]fs.FileMode{"002": 0o022, "077": 0o077} {
			t.Run(test.name+" with umask "+umask, func(t *testing.T) {
				workspace, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				config := filepath.Join(workspace, "es.json")
				arsConfig, index := filepath.Join(workspace, "ars.json"), filepath.Join(workspace, "index.json")
				for path, value := range map[string]any{
					config: map[string]any{
						"nomad": map[string]any{"token_file": filepath.Join(workspace, "es", "token", "es-token")},
						"execution": map[string]any{
							"staging_root_dir": filepath.Join(workspace, "stage", "staging"),
							"results_root_dir": filepath.Join(workspace, "out", "results"),
						},
					},
					arsConfig: map[string]any{"storage": map[string]any{
						"root_dir":    filepath.Join(workspace, "ars", "storage"),
						"index_file":  index,
						"runtime_dir": filepath.Join(workspace, "ars-run", "runtime"),
					}},
					index: map[string]any{},
				} {
					data, err := json.Marshal(value)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				command := exec.Command("/bin/bash", "-c", "umask "+umask+"\n"+test.body, "bash", scripts)
				command.Dir = workspace
				command.Env = auditControlledScriptEnv(t,
					"SUPPORTED_LOCAL_PROOF_DIR="+filepath.Join(workspace, "proof"),
					"ES_CONFIG="+config, "ARS_CONFIG="+arsConfig, "BRINGUP_DIR="+filepath.Join(workspace, "bringup"),
					"NOMAD_CONFIG="+filepath.Join(workspace, "nomad.hcl"),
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
					if !info.IsDir() || info.Mode().Perm()&mustNot != 0 {
						t.Errorf("%s has mode %v, and none of %04o may be set", name, info.Mode(), mustNot)
					}
				}
			})
		}
	}
}
