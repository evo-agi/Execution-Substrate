package scripts_test

// Tests that the Remote Alpha root helpers refuse a planted output folder
// before they write anything into it. TestRemoteAlphaRootHelperRefusesPlantedArtifactFolder
// covers more of the Vault service-user migration, and
// TestRemoteAlphaESBinaryDeploymentApplyChecksItsFoldersBeforeItWrites covers
// scripts/remote_alpha_deploy_es_binaries.sh; the table below runs seven
// scripts that carry the check, each through the part of the script that uses
// its output path.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runRemoteAlphaOutputDirMain sources script and calls main with args, after
// giving the test a PATH with a stand-in id that reports root.
func runRemoteAlphaOutputDirMain(t *testing.T, fakeBin, script, main string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, script)
	body := fmt.Sprintf("set -euo pipefail\nsource %q\n%s \"$@\"\n", helperPath, main)
	cmd := exec.Command("/bin/bash", append([]string{"-c", body, "remote-alpha-output-dir-planted-test"}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = envWithPath(fakeBin, extraEnv...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func remoteAlphaOutputDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func requireRemoteAlphaOutputDirOnlyRefusal(t *testing.T, output string) {
	t.Helper()
	trimmed := strings.TrimSpace(output)
	if strings.Contains(trimmed, "\n") || !strings.HasPrefix(trimmed, "remote alpha output folder: ") {
		t.Fatalf("expected only the output folder refusal, got:\n%s", output)
	}
}

func TestRemoteAlphaOutputDirRootHelpersRefusePlantedOutputFolder(t *testing.T) {
	type row struct {
		name string
		run  func(t *testing.T, fakeBin, outputPath string) (string, error)
	}
	rows := []row{
		{
			name: "ES service TLS renew",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_es_service_tls_renew.sh",
					"remote_alpha_es_service_tls_renew_main", nil,
					"--status", "--summary-path", outputPath)
			},
		},
		{
			name: "operator healthcheck TLS renew",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh",
					"remote_alpha_operator_healthcheck_tls_renew_main", nil,
					"--status", "--summary-path", outputPath)
			},
		},
		{
			name: "harden AGS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_ags_service.sh",
					"remote_alpha_ags_hardening_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "harden ARS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_ars_service.sh",
					"remote_alpha_ars_hardening_main",
					[]string{"remote_alpha_ars_hardening_expected_user_identity_lock_path=" + filepath.Join(t.TempDir(), "user-identity.lock")},
					"--summary-path", outputPath)
			},
		},
		{
			name: "harden EGS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_egs_service.sh",
					"remote_alpha_egs_hardening_main",
					[]string{"remote_alpha_egs_hardening_expected_user_identity_lock_path=" + filepath.Join(t.TempDir(), "user-identity.lock")},
					"--summary-path", outputPath)
			},
		},
		{
			name: "Vault service-user migration",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin),
					fmt.Sprintf("remote_alpha_migrate_vault_service_user_main --summary-path %q", outputPath))
				return string(output), err
			},
		},
		{
			name: "ES config/TLS prep",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin),
					fmt.Sprintf("remote_alpha_es_config_tls_prep_main --check-only --summary-path %q", outputPath))
				return string(output), err
			},
		},
	}

	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, plantedKind := range []string{"symbolic link", "folder others can write"} {
				plantedKind := plantedKind
				t.Run(plantedKind, func(t *testing.T) {
					base := remoteAlphaOutputDirTempDir(t)
					fakeBin := filepath.Join(base, "bin")
					if err := os.Mkdir(fakeBin, 0o755); err != nil {
						t.Fatalf("mkdir fake bin: %v", err)
					}
					writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ]; then
  echo 0
  exit 0
fi
exec /usr/bin/id "$@"
`)

					planted := filepath.Join(base, "execution-substrate-remote-alpha")
					var holder, want string
					switch plantedKind {
					case "symbolic link":
						holder = filepath.Join(base, "victim")
						if err := os.Mkdir(holder, 0o755); err != nil {
							t.Fatalf("mkdir victim: %v", err)
						}
						if err := os.Symlink(holder, planted); err != nil {
							t.Fatalf("plant link: %v", err)
						}
						want = planted + " is not a directory or is a symbolic link"
					case "folder others can write":
						holder = planted
						if err := os.Mkdir(holder, 0o755); err != nil {
							t.Fatalf("mkdir planted folder: %v", err)
						}
						if err := os.Chmod(holder, 0o777); err != nil {
							t.Fatalf("chmod planted folder: %v", err)
						}
						want = planted + " can be written by its group or others"
					}
					outputPath := filepath.Join(planted, "summary.json")
					before := remoteAlphaOutputDirNames(t, holder)

					output, err := tc.run(t, fakeBin, outputPath)
					requireRemoteAlphaOutputDirRefusal(t, output, err, planted, want)
					requireRemoteAlphaOutputDirOnlyRefusal(t, output)
					if after := remoteAlphaOutputDirNames(t, holder); !slices.Equal(before, after) {
						t.Fatalf("%s changed during refusal: before %v, after %v", holder, before, after)
					}
				})
			}
		})
	}
}
