package scripts_test

// Tests that the Remote Alpha root helpers refuse a planted output folder
// before they write anything into it. TestRemoteAlphaRootHelperRefusesPlantedArtifactFolder
// covers the runtime identity summary and scripts/remote_alpha_deploy_es_binaries.sh
// (TestRemoteAlphaESBinaryDeploymentApplyChecksItsFoldersBeforeItWrites); the
// table below covers eleven other scripts that carry the check, each run
// through the part of the script that uses its output path. The tests after it
// cover the other folder of four scripts and a folder replaced between two
// checks of the summary's folder.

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
	cmd.Env = envWithPath(fakeBin, append(append([]string{}, extraEnv...), "LC_ALL=C")...)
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
	const seededSummary = "{\"vault\":{\"address\":\"https://127.0.0.1:8200\"}}\n"
	type row struct {
		name string
		// seed is the existing summary behind the planted folder, for the one
		// script that reads a summary instead of writing one. forbid is text
		// from that summary that must not appear: the script refuses the
		// folder and never reads the summary behind it.
		seed   string
		forbid []string
		run    func(t *testing.T, fakeBin, outputPath string) (string, error)
	}
	rows := []row{
		{
			name:   "reset disposable vault summary",
			seed:   seededSummary,
			forbid: []string{"https://127.0.0.1:8200"},
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, ok, _ := runResetHelperFunctions(t,
					repoPath("scripts/remote_alpha_reset_disposable_vault.sh"),
					fmt.Sprintf("VAULT_WORKLOAD_AUTH_SUMMARY_PATH=%q\nsummary_field vault.address", outputPath),
					"LC_ALL=C")
				if ok {
					return output, nil
				}
				return output, fmt.Errorf("summary_field exited with a refusal")
			},
		},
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
					"remote_alpha_ars_hardening_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "harden EGS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_egs_service.sh",
					"remote_alpha_egs_hardening_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "normal-shell runtime image check",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_normal_shell_runtime_image_check.sh",
					"remote_alpha_runtime_image_check_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "Vault workload-auth check",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_vault_workload_auth_check.sh",
					"remote_alpha_vault_workload_auth_check_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "Vault service-user migration",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin, "LC_ALL=C"),
					fmt.Sprintf("remote_alpha_migrate_vault_service_user_main --summary-path %q", outputPath))
				return string(output), err
			},
		},
		{
			name: "ES config/TLS prep",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin, "LC_ALL=C"),
					fmt.Sprintf("remote_alpha_es_config_tls_prep_main --check-only --summary-path %q", outputPath))
				return string(output), err
			},
		},
		{
			name: "Vault workload-auth bootstrap",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_vault_workload_auth_bootstrap.sh",
					"remote_alpha_vault_workload_auth_bootstrap_main",
					[]string{"REMOTE_ALPHA_BOOTSTRAP_SUMMARY_PATH=" + outputPath})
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
					writeRemoteAlphaOutputDirRootID(t, fakeBin)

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
					if tc.seed != "" {
						if err := os.WriteFile(outputPath, []byte(tc.seed), 0o600); err != nil {
							t.Fatalf("write planted summary: %v", err)
						}
					}
					before := remoteAlphaOutputDirNames(t, holder)

					output, err := tc.run(t, fakeBin, outputPath)
					requireRemoteAlphaOutputDirRefusal(t, output, err, planted, want)
					requireRemoteAlphaOutputDirOnlyRefusal(t, output)
					if len(tc.forbid) > 0 {
						assertContainsNone(t, "refusal output", output, tc.forbid...)
					}
					if after := remoteAlphaOutputDirNames(t, holder); !slices.Equal(before, after) {
						t.Fatalf("%s changed during refusal: before %v, after %v", holder, before, after)
					}
					if tc.seed != "" && mustRead(t, outputPath) != tc.seed {
						t.Fatalf("seeded summary behind the planted folder changed:\n%s", mustRead(t, outputPath))
					}
				})
			}
		})
	}
}

func writeRemoteAlphaOutputDirRootID(t *testing.T, fakeBin string) {
	t.Helper()
	writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ]; then
  echo 0
  exit 0
fi
exec /usr/bin/id "$@"
`)
}

// TestRemoteAlphaOutputDirRootHelpersRefusePlantedSecondFolder runs each call
// that checks a second folder, or a backup root a second time, through the
// mode that reaches it: with the summary's folder good and the folder that
// call checks planted as a symbolic link or as a folder others can write. The
// script must refuse with the one refusal line, write nothing into either
// folder, and make none of the changes that call guards.
func TestRemoteAlphaOutputDirRootHelpersRefusePlantedSecondFolder(t *testing.T) {
	t.Parallel()
	type caseFolders struct {
		base            string
		fakeBin         string
		planted         string
		goodSummaryPath string
	}
	type row struct {
		name string
		run  func(t *testing.T, c caseFolders) (string, error, func(t *testing.T))
	}
	rows := []row{
		{
			name: "ES service TLS renew main backup root",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				output, err := runRemoteAlphaOutputDirMain(t, c.fakeBin,
					"scripts/internal/remote_alpha_es_service_tls_renew.sh",
					"remote_alpha_es_service_tls_renew_main",
					[]string{
						"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + c.planted,
						"remote_alpha_es_service_tls_renew_expected_ars_config_path=" + filepath.Join(c.base, "missing-ars.json"),
						"remote_alpha_es_service_tls_renew_expected_ags_config_path=" + filepath.Join(c.base, "missing-ags.json"),
						"remote_alpha_es_service_tls_renew_expected_es_config_path=" + filepath.Join(c.base, "missing-es.json"),
					},
					"--execute-renew", "--summary-path", c.goodSummaryPath)
				return output, err, nil
			},
		},
		{
			name: "ES service TLS renew create backup",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				metaPath := filepath.Join(c.base, "es-backup-meta.json")
				sentinel := filepath.Join(c.base, "es-backup-sentinel")
				output, err := runRemoteAlphaOutputDirMain(t, c.fakeBin,
					"scripts/internal/remote_alpha_es_service_tls_renew.sh",
					"remote_alpha_es_service_tls_renew_defaults\nremote_alpha_es_service_tls_renew_create_backup",
					[]string{
						"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + c.planted,
						"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH=" + sentinel,
						"REMOTE_ALPHA_TEST_TIMESTAMP=20260101T000000Z",
						"REMOTE_ALPHA_SUMMARY_PATH=" + c.goodSummaryPath,
					},
					metaPath)
				return output, err, func(t *testing.T) {
					t.Helper()
					for _, path := range []string{metaPath, sentinel} {
						if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
							t.Fatalf("the refused backup wrote %s: %v", path, statErr)
						}
					}
				}
			},
		},
		{
			name: "operator healthcheck TLS renew main backup root",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				output, err := runRemoteAlphaOutputDirMain(t, c.fakeBin,
					"scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh",
					"remote_alpha_operator_healthcheck_tls_renew_main",
					[]string{"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + c.planted},
					"--execute-renew", "--summary-path", c.goodSummaryPath)
				return output, err, nil
			},
		},
		{
			name: "operator healthcheck TLS renew create backup",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				metaPath := filepath.Join(c.base, "operator-backup-meta.json")
				sentinel := filepath.Join(c.base, "operator-backup-sentinel")
				output, err := runRemoteAlphaOutputDirMain(t, c.fakeBin,
					"scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh",
					"remote_alpha_operator_healthcheck_tls_defaults\nremote_alpha_operator_healthcheck_tls_create_backup",
					[]string{
						"REMOTE_ALPHA_TEST_BACKUP_ROOT=" + c.planted,
						"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH=" + sentinel,
						"REMOTE_ALPHA_TEST_TIMESTAMP=20260101T000000Z",
						"REMOTE_ALPHA_SUMMARY_PATH=" + c.goodSummaryPath,
					},
					metaPath)
				return output, err, func(t *testing.T) {
					t.Helper()
					for _, path := range []string{metaPath, sentinel} {
						if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
							t.Fatalf("the refused backup wrote %s: %v", path, statErr)
						}
					}
				}
			},
		},
		{
			name: "Vault service-user migration preflight folder",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				tmpDir := filepath.Join(c.base, "migration-preflight")
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatalf("mkdir fake bin: %v", err)
				}
				fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
				mutationLog := filepath.Join(tmpDir, "mutations.log")
				setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
					Present:   true,
					UID:       os.Getuid(),
					GID:       os.Getgid(),
					GroupName: "vault",
				}, fixture, mutationLog)
				preflightPath := filepath.Join(c.planted, "vault-service-user-migration-check-only.json")
				shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q
`, c.goodSummaryPath, preflightPath, fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath)
				output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLog,
					"LC_ALL=C",
				), shellBody)
				return string(output), err, func(t *testing.T) {
					t.Helper()
					if _, statErr := os.Lstat(mutationLog); !os.IsNotExist(statErr) {
						t.Fatalf("the refused migration recorded mutations in %s: %v", mutationLog, statErr)
					}
				}
			},
		},
		{
			name: "Vault service-user migration backup root",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				tmpDir := filepath.Join(c.base, "migration-backup")
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatalf("mkdir fake bin: %v", err)
				}
				fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
				mutationLog := filepath.Join(tmpDir, "mutations.log")
				setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
					Present:   true,
					UID:       os.Getuid(),
					GID:       os.Getgid(),
					GroupName: "vault",
				}, fixture, mutationLog)
				preflightDir := filepath.Join(tmpDir, "preflight")
				if err := os.MkdirAll(preflightDir, 0o755); err != nil {
					t.Fatalf("mkdir preflight folder: %v", err)
				}
				preflightPath := filepath.Join(preflightDir, "vault-service-user-migration-check-only.json")
				shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q
`, c.goodSummaryPath, preflightPath, c.planted, fixture.ESConfigPath, fixture.HealthEnvPath)
				output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLog,
					"LC_ALL=C",
				), shellBody)
				return string(output), err, func(t *testing.T) {
					t.Helper()
					if _, statErr := os.Lstat(mutationLog); !os.IsNotExist(statErr) {
						t.Fatalf("the refused migration recorded mutations in %s: %v", mutationLog, statErr)
					}
					if entries := remoteAlphaOutputDirNames(t, preflightDir); len(entries) != 0 {
						t.Fatalf("the refused migration wrote its preflight folder: %v", entries)
					}
				}
			},
		},
		{
			name: "ES config/TLS prep backup root",
			run: func(t *testing.T, c caseFolders) (string, error, func(t *testing.T)) {
				output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(c.fakeBin,
					"REMOTE_ALPHA_TEST_BACKUP_ROOT="+c.planted,
					"remote_alpha_es_config_tls_prep_expected_binary_path="+filepath.Join(c.base, "missing-es"),
					"remote_alpha_es_config_tls_prep_expected_config_path="+filepath.Join(c.base, "missing-es.json"),
					"remote_alpha_es_config_tls_prep_expected_healthcheck_env_path="+filepath.Join(c.base, "missing-healthcheck.env"),
					"remote_alpha_es_config_tls_prep_expected_service_unit_path="+filepath.Join(c.base, "missing-es.service"),
					"remote_alpha_es_config_tls_prep_expected_tls_dir="+filepath.Join(c.base, "missing-es-tls"),
					"LC_ALL=C",
				), fmt.Sprintf("remote_alpha_es_config_tls_prep_main --summary-path %q", c.goodSummaryPath))
				return string(output), err, nil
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
					writeRemoteAlphaOutputDirRootID(t, fakeBin)
					goodSummaryDir := filepath.Join(base, "good-summary")
					if err := os.Mkdir(goodSummaryDir, 0o755); err != nil {
						t.Fatalf("mkdir good summary folder: %v", err)
					}
					goodSummaryPath := filepath.Join(goodSummaryDir, "summary.json")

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
					holderBefore := remoteAlphaOutputDirNames(t, holder)
					summaryBefore := remoteAlphaOutputDirNames(t, goodSummaryDir)

					output, err, extraCheck := tc.run(t, caseFolders{
						base:            base,
						fakeBin:         fakeBin,
						planted:         planted,
						goodSummaryPath: goodSummaryPath,
					})
					requireRemoteAlphaOutputDirRefusal(t, output, err, planted, want)
					requireRemoteAlphaOutputDirOnlyRefusal(t, output)
					if after := remoteAlphaOutputDirNames(t, holder); !slices.Equal(holderBefore, after) {
						t.Fatalf("%s changed during refusal: before %v, after %v", holder, holderBefore, after)
					}
					if after := remoteAlphaOutputDirNames(t, goodSummaryDir); !slices.Equal(summaryBefore, after) {
						t.Fatalf("the good summary folder changed during refusal: before %v, after %v", summaryBefore, after)
					}
					if _, statErr := os.Lstat(goodSummaryPath); !os.IsNotExist(statErr) {
						t.Fatalf("the refused script wrote the summary path %s: %v", goodSummaryPath, statErr)
					}
					if extraCheck != nil {
						extraCheck(t)
					}
				})
			}
		})
	}
}

func remoteAlphaOutputDirPlantOnHostname(t *testing.T, fakeBin, goodSummaryDir, victim, marker, hostname string) {
	t.Helper()
	writeExecutable(t, fakeBin, "hostname", fmt.Sprintf(`#!/bin/sh
if [ ! -e %q ]; then
  rm -rf %q && ln -s %q %q && : > %q
fi
printf '%%s\n' %q
`, marker, goodSummaryDir, victim, goodSummaryDir, marker, hostname))
}

func remoteAlphaOutputDirPlantOnCurl(t *testing.T, fakeBin, goodSummaryDir, victim, marker string) {
	t.Helper()
	curlPath := filepath.Join(fakeBin, "curl")
	realPath := filepath.Join(fakeBin, "curl.real")
	if err := os.Rename(curlPath, realPath); err != nil {
		t.Fatalf("move curl stand-in: %v", err)
	}
	writeExecutable(t, fakeBin, "curl", fmt.Sprintf(`#!/bin/sh
if [ ! -e %q ]; then
  rm -rf %q && ln -s %q %q && : > %q
fi
exec %q "$@"
`, marker, goodSummaryDir, victim, goodSummaryDir, marker, realPath))
}

// TestRemoteAlphaOutputDirSecondCheckReplacesGoodFolderByLink shows that when
// a stand-in program between the two checks of the summary's folder replaces
// the good folder by a link, the second check refuses and nothing is written
// behind the link. The rows cover the three ways the five scripts write the
// summary after the second check: hardening's Python summary writer, runtime
// image check's install, and Vault workload-auth check's move.
func TestRemoteAlphaOutputDirSecondCheckReplacesGoodFolderByLink(t *testing.T) {
	t.Parallel()
	type result struct {
		output      string
		err         error
		summaryDir  string
		summaryPath string
		victim      string
		marker      string
	}
	type row struct {
		name string
		run  func(t *testing.T, base string) result
	}
	rows := []row{
		{
			name: "harden AGS service",
			run: func(t *testing.T, base string) result {
				tmpDir := filepath.Join(base, "ags")
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatalf("mkdir fake bin: %v", err)
				}
				binaryPath := filepath.Join(tmpDir, "fake-ags")
				if err := os.WriteFile(binaryPath, []byte("binary"), 0o755); err != nil {
					t.Fatalf("write binary: %v", err)
				}
				tlsDir := filepath.Join(tmpDir, "tls")
				if err := os.MkdirAll(tlsDir, 0o755); err != nil {
					t.Fatalf("mkdir tls dir: %v", err)
				}
				for _, name := range []string{
					"ags-server-cert.pem",
					"ags-server-key.pem",
					"combined-service-ca-bundle.pem",
					"ags-client-cert.pem",
					"ags-client-key.pem",
					"runtime-ca.pem",
					"operator-client-cert.pem",
					"operator-client-key.pem",
				} {
					if err := os.WriteFile(filepath.Join(tlsDir, name), []byte(name+"\n"), 0o600); err != nil {
						t.Fatalf("write tls file %s: %v", name, err)
					}
				}
				configPath := filepath.Join(tmpDir, "ags.json")
				if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`{
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8444
  },
  "tls": {
    "cert_file": %q,
    "key_file": %q,
    "client_ca_file": %q
  },
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.artifact-registry.internal"
    }
  }
}
`,
					filepath.Join(tlsDir, "ags-server-cert.pem"),
					filepath.Join(tlsDir, "ags-server-key.pem"),
					filepath.Join(tlsDir, "combined-service-ca-bundle.pem"),
					filepath.Join(tlsDir, "ags-client-cert.pem"),
					filepath.Join(tlsDir, "ags-client-key.pem"),
					filepath.Join(tlsDir, "runtime-ca.pem"),
				)), 0o600); err != nil {
					t.Fatalf("write ags config: %v", err)
				}
				healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
				if err := os.WriteFile(healthcheckEnvPath, []byte(strings.Join([]string{
					"CA_CERT=" + filepath.Join(tlsDir, "combined-service-ca-bundle.pem"),
					"OPERATOR_CERT=" + filepath.Join(tlsDir, "operator-client-cert.pem"),
					"OPERATOR_KEY=" + filepath.Join(tlsDir, "operator-client-key.pem"),
					"",
				}, "\n")), 0o600); err != nil {
					t.Fatalf("write healthcheck env: %v", err)
				}
				unitPath := filepath.Join(tmpDir, "ags.service")
				if err := os.WriteFile(unitPath, []byte(fmt.Sprintf(`[Unit]
Description=Execution Substrate Artifact Governance Service

[Service]
ExecStart=%s -config %s
`, binaryPath, configPath)), 0o644); err != nil {
					t.Fatalf("write unit file: %v", err)
				}
				dropInDir := filepath.Join(tmpDir, "ags.service.d")
				dropInPath := filepath.Join(dropInDir, "10-account.conf")
				summaryDir := filepath.Join(tmpDir, "summary")
				if err := os.MkdirAll(summaryDir, 0o755); err != nil {
					t.Fatalf("mkdir summary folder: %v", err)
				}
				summaryPath := filepath.Join(summaryDir, "ags-service-hardening-summary.json")
				victim := filepath.Join(tmpDir, "victim")
				if err := os.MkdirAll(victim, 0o755); err != nil {
					t.Fatalf("mkdir victim: %v", err)
				}
				marker := filepath.Join(tmpDir, "curl-swapped")
				setupFakeAGSHardeningCommands(t, fakeBin, unitPath, configPath, binaryPath)
				remoteAlphaOutputDirPlantOnCurl(t, fakeBin, summaryDir, victim, marker)
				output, err := runSourcedAGSHardeningHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
					"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
					"LC_ALL=C",
				), agsHardeningExpectedSliceShell(binaryPath, configPath, healthcheckEnvPath, unitPath, dropInDir, dropInPath)+"remote_alpha_ags_hardening_main")
				return result{output: string(output), err: err, summaryDir: summaryDir, summaryPath: summaryPath, victim: victim, marker: marker}
			},
		},
		{
			name: "normal-shell runtime image check",
			run: func(t *testing.T, base string) result {
				tmpDir := filepath.Join(base, "runtime-image")
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatalf("mkdir fake bin: %v", err)
				}
				setupFakeRuntimeImageCommands(t, fakeBin)
				summaryDir := filepath.Join(tmpDir, "summary")
				if err := os.MkdirAll(summaryDir, 0o755); err != nil {
					t.Fatalf("mkdir summary folder: %v", err)
				}
				summaryPath := filepath.Join(summaryDir, "normal-shell-runtime-image-summary.json")
				victim := filepath.Join(tmpDir, "victim")
				if err := os.MkdirAll(victim, 0o755); err != nil {
					t.Fatalf("mkdir victim: %v", err)
				}
				marker := filepath.Join(tmpDir, "hostname-swapped")
				remoteAlphaOutputDirPlantOnHostname(t, fakeBin, summaryDir, victim, marker, "m75q-test")
				output, err := runSourcedRuntimeImageHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
					"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
					"FAKE_DOCKER_IMAGE_PRESENT=1",
					"FAKE_DOCKER_RUN_STDOUT=Python 3.11.2\ngit version 2.39.5\ncodex-proof-shim supported-local-proof-codex-shim/v1\n",
					"FAKE_DOCKER_RUN_EXIT=0",
					"LC_ALL=C",
				), "remote_alpha_runtime_image_check_main")
				return result{output: string(output), err: err, summaryDir: summaryDir, summaryPath: summaryPath, victim: victim, marker: marker}
			},
		},
		{
			name: "Vault workload-auth check",
			run: func(t *testing.T, base string) result {
				jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
				server, _, caBundlePEM := startFakeVault(
					t,
					jwt,
					false,
					remoteAlphaDefaultProofReadPath,
					remoteAlphaDefaultProofRuntimeSecretPath,
					remoteAlphaDefaultProofRuntimeSecretField,
				)
				tmpDir := filepath.Join(base, "vault-auth")
				fakeBin := filepath.Join(tmpDir, "bin")
				if err := os.MkdirAll(fakeBin, 0o755); err != nil {
					t.Fatalf("mkdir fake bin: %v", err)
				}
				setupFakeCommands(t, fakeBin, jwt)
				configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
				writeWorkloadZoneConfig(t, configPath, server.URL, "jwt", "service_execution", "vault", caBundlePEM)
				summaryDir := filepath.Join(tmpDir, "summary")
				if err := os.MkdirAll(summaryDir, 0o755); err != nil {
					t.Fatalf("mkdir summary folder: %v", err)
				}
				summaryPath := filepath.Join(summaryDir, "vault-workload-auth-summary.json")
				victim := filepath.Join(tmpDir, "victim")
				if err := os.MkdirAll(victim, 0o755); err != nil {
					t.Fatalf("mkdir victim: %v", err)
				}
				marker := filepath.Join(tmpDir, "hostname-swapped")
				remoteAlphaOutputDirPlantOnHostname(t, fakeBin, summaryDir, victim, marker, "m75q-test")
				output, err := runSourcedHelper(t, envWithPath(fakeBin,
					"REMOTE_ALPHA_VAULT_ADDRESS="+server.URL,
					"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
					"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
					"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
					"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
					"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
					"LC_ALL=C",
				), "remote_alpha_vault_workload_auth_check_main")
				return result{output: string(output), err: err, summaryDir: summaryDir, summaryPath: summaryPath, victim: victim, marker: marker}
			},
		},
	}

	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			base := remoteAlphaOutputDirTempDir(t)
			r := tc.run(t, base)
			requireRemoteAlphaOutputDirRefusal(t, r.output, r.err, r.summaryDir, "is not a directory or is a symbolic link")
			requireRemoteAlphaOutputDirOnlyRefusal(t, r.output)
			if _, statErr := os.Lstat(r.marker); statErr != nil {
				t.Fatalf("the stand-in program between the two checks did not run (%s): %v", r.marker, statErr)
			}
			info, statErr := os.Lstat(r.summaryDir)
			if statErr != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("the stand-in program did not replace the good folder %s by a link: %v %v", r.summaryDir, info, statErr)
			}
			target, readErr := os.Readlink(r.summaryDir)
			if readErr != nil || target != r.victim {
				t.Fatalf("the link at %s points to %q, want %q: %v", r.summaryDir, target, r.victim, readErr)
			}
			requireEmptyDir(t, r.victim)
			if _, statErr := os.Lstat(r.summaryPath); !os.IsNotExist(statErr) {
				t.Fatalf("the refused script wrote a summary behind the link: %v", statErr)
			}
		})
	}
}
