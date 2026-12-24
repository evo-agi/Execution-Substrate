package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeVaultServiceUserAccount struct {
	Present             bool
	UID                 int
	GID                 int
	GroupName           string
	SupplementaryGroups []string
	GroupEntryMembers   []string
}

type vaultServiceUserMigrationFixture struct {
	VaultConfigPath   string
	ServiceUnitPath   string
	ServiceDropInDir  string
	ServiceDropInPath string
	TLSDir            string
	StorageDir        string
	LogDir            string
	LogPath           string
	AuditDir          string
	AuditPath         string
	ESConfigPath      string
	HealthEnvPath     string
	BackupRootDir     string
}

// runSourcedVaultServiceUserMigrationHelper sources the migration helper and
// runs shellBody. The helper puts its backups, preflight and summary under
// /var/tmp/execution-substrate-remote-alpha unless a flag names another
// path, so every run here moves that default to a folder under t.TempDir():
// no test writes into the host's real artifact folder. shellBody can read
// the helper's own default as ${vault_migration_host_artifact_root}.
func runSourcedVaultServiceUserMigrationHelper(t *testing.T, env []string, shellBody string) ([]byte, error) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_migrate_vault_service_user.sh")
	artifactRoot := filepath.Join(t.TempDir(), "artifact-root")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n"+
		"vault_migration_host_artifact_root=\"${remote_alpha_migrate_vault_service_user_default_artifact_root}\"\n"+
		"remote_alpha_migrate_vault_service_user_default_artifact_root=%q\n%s\n", helperPath, artifactRoot, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	return cmd.CombinedOutput()
}

func setupVaultServiceUserMigrationFixture(t *testing.T, tmpDir string) vaultServiceUserMigrationFixture {
	t.Helper()

	fixture := vaultServiceUserMigrationFixture{
		VaultConfigPath:   filepath.Join(tmpDir, "vault", "vault.json"),
		ServiceUnitPath:   filepath.Join(tmpDir, "systemd", "vault.service"),
		ServiceDropInDir:  filepath.Join(tmpDir, "systemd", "vault.service.d"),
		ServiceDropInPath: filepath.Join(tmpDir, "systemd", "vault.service.d", "10-account.conf"),
		TLSDir:            filepath.Join(tmpDir, "vault", "tls"),
		StorageDir:        filepath.Join(tmpDir, "vault", "data"),
		LogDir:            filepath.Join(tmpDir, "vault", "logs"),
		LogPath:           filepath.Join(tmpDir, "vault", "logs", "vault.log"),
		AuditDir:          filepath.Join(tmpDir, "vault", "audit"),
		AuditPath:         filepath.Join(tmpDir, "vault", "audit", "audit.log"),
		ESConfigPath:      filepath.Join(tmpDir, "es", "es.json"),
		HealthEnvPath:     filepath.Join(tmpDir, "es", "healthcheck.env"),
		BackupRootDir:     filepath.Join(tmpDir, "backups"),
	}

	for _, dir := range []string{
		filepath.Dir(fixture.VaultConfigPath),
		filepath.Dir(fixture.ServiceUnitPath),
		fixture.TLSDir,
		fixture.StorageDir,
		fixture.LogDir,
		fixture.AuditDir,
		filepath.Dir(fixture.ESConfigPath),
		fixture.BackupRootDir,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	for _, name := range []string{"vault-server-cert.pem", "vault-server-key.pem", "vault-client-ca.pem"} {
		if err := os.WriteFile(filepath.Join(fixture.TLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}
	if err := os.WriteFile(fixture.LogPath, []byte("vault log\n"), 0o640); err != nil {
		t.Fatalf("write log file: %v", err)
	}
	if err := os.WriteFile(fixture.AuditPath, []byte("audit log\n"), 0o640); err != nil {
		t.Fatalf("write audit file: %v", err)
	}
	if err := os.WriteFile(fixture.ServiceUnitPath, []byte("[Service]\nExecStart=/usr/bin/vault server -config=/placeholder\n"), 0o644); err != nil {
		t.Fatalf("write service unit: %v", err)
	}

	writeJSONFile(t, fixture.VaultConfigPath, map[string]any{
		"api_addr": "https://127.0.0.1:8200",
		"storage": []map[string]any{
			{
				"type": "raft",
				"path": fixture.StorageDir,
			},
		},
		"listener": []map[string]any{
			{
				"type":               "tcp",
				"address":            "127.0.0.1:8200",
				"tls_cert_file":      filepath.Join(fixture.TLSDir, "vault-server-cert.pem"),
				"tls_key_file":       filepath.Join(fixture.TLSDir, "vault-server-key.pem"),
				"tls_client_ca_file": filepath.Join(fixture.TLSDir, "vault-client-ca.pem"),
			},
		},
		"log_file": fixture.LogPath,
		"audit": []map[string]any{
			{
				"type": "file",
				"path": fixture.AuditPath,
			},
		},
	})

	writeJSONFile(t, fixture.ESConfigPath, map[string]any{
		"http": map[string]any{
			"bind_address": "127.0.0.1",
			"port":         8445,
		},
	})

	healthEnv := fmt.Sprintf(
		"CA_CERT=%s\nOPERATOR_CERT=%s\nOPERATOR_KEY=%s\n",
		filepath.Join(fixture.TLSDir, "vault-client-ca.pem"),
		filepath.Join(fixture.TLSDir, "vault-server-cert.pem"),
		filepath.Join(fixture.TLSDir, "vault-server-key.pem"),
	)
	if err := os.WriteFile(fixture.HealthEnvPath, []byte(healthEnv), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}

	return fixture
}

func setupFakeVaultServiceUserMigrationCommands(
	t *testing.T,
	dir string,
	account fakeVaultServiceUserAccount,
	fixture vaultServiceUserMigrationFixture,
	mutationLogPath string,
) {
	t.Helper()

	groupName := account.GroupName
	if groupName == "" {
		groupName = "vault"
	}
	allGroups := append([]string{groupName}, account.SupplementaryGroups...)
	groupMembersCSV := strings.Join(account.GroupEntryMembers, ",")

	writeExecutable(t, dir, "id", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo "${REMOTE_ALPHA_TEST_CURRENT_EUID:-0}"
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "vault" ]; then
  if [ %q != "true" ]; then
    exit 1
  fi
  echo %d
  exit 0
fi
if [ "$1" = "-g" ] && [ "$2" = "vault" ]; then
  if [ %q != "true" ]; then
    exit 1
  fi
  echo %d
  exit 0
fi
if [ "$1" = "-gn" ] && [ "$2" = "vault" ]; then
  if [ %q != "true" ]; then
    exit 1
  fi
  echo %q
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "vault" ]; then
  if [ %q != "true" ]; then
    exit 1
  fi
  echo %q
  exit 0
fi
exec /usr/bin/id "$@"
`, fmt.Sprintf("%t", account.Present), account.UID, fmt.Sprintf("%t", account.Present), account.GID, fmt.Sprintf("%t", account.Present), groupName, fmt.Sprintf("%t", account.Present), strings.Join(allGroups, " ")))

	writeExecutable(t, dir, "getent", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ] && [ "$2" = "vault" ]; then
  if [ %q != "true" ]; then
    exit 2
  fi
  echo "%s:x:%d:%s"
  exit 0
fi
if [ "$1" = "passwd" ] && [ $# -eq 1 ]; then
  cat <<'EOF'
root:x:0:0:root:/root:/bin/bash
EOF
  if [ %q = "true" ]; then
    echo "vault:x:%d:%d::/nonexistent:/usr/sbin/nologin"
  fi
  exit 0
fi
exit 2
`, fmt.Sprintf("%t", account.Present), groupName, account.GID, groupMembersCSV, fmt.Sprintf("%t", account.Present), account.UID, account.GID))

	writeExecutable(t, dir, "systemctl", fmt.Sprintf(`#!/bin/sh
require_backup_ok() {
  if [ -n "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" ] && [ ! -f "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" ]; then
    echo "mutation command ran before backup sentinel ${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" >&2
    exit 98
  fi
}

case "$1" in
  daemon-reload)
    require_backup_ok
    if [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
      printf '%%s\n' "systemctl daemon-reload" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
    fi
    exit 0
    ;;
  restart)
    require_backup_ok
    if [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
      printf '%%s\n' "systemctl restart $2" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
    fi
    exit 0
    ;;
  is-active|is-enabled)
    exit 0
    ;;
  show)
    service_name="$2"
    if [ "$service_name" != "vault" ] && [ "$service_name" != "vault.service" ]; then
      exit 1
    fi
    user=""
    group=""
    umask=""
    if [ "${REMOTE_ALPHA_TEST_SYSTEMCTL_IGNORE_DROPIN:-false}" != "true" ] && [ -f %q ]; then
      if grep -q '^User=vault$' %q; then
        user="vault"
      fi
      if grep -q '^Group=vault$' %q; then
        group="vault"
      fi
      if grep -q '^UMask=0027$' %q; then
        umask="0027"
      fi
    fi
    cat <<EOF
User=${user}
Group=${group}
UMask=${umask}
ExecStart={ path=/usr/bin/vault ; argv[]=/usr/bin/vault server -config=%s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
FragmentPath=%s
ActiveState=${REMOTE_ALPHA_TEST_VAULT_ACTIVE_STATE:-active}
SubState=${REMOTE_ALPHA_TEST_VAULT_SUB_STATE:-running}
EOF
    exit 0
    ;;
esac
exit 1
`, fixture.ServiceDropInPath, fixture.ServiceDropInPath, fixture.ServiceDropInPath, fixture.ServiceDropInPath, fixture.VaultConfigPath, fixture.ServiceUnitPath))

	// The stand-in takes the URL only from --url and refuses any argument that
	// is not a known option or its value.
	writeExecutable(t, dir, "curl", `#!/bin/bash
if [ -n "${REMOTE_ALPHA_TEST_CURL_ARGS_LOG_PATH:-}" ]; then
  { printf '%s\n' "$@"; echo "end of call"; } >> "${REMOTE_ALPHA_TEST_CURL_ARGS_LOG_PATH}"
fi
url=""
wformat=""
cutoff=false
while [ $# -gt 0 ]; do
  case "$1" in
    --fail-with-body|--silent|--show-error)
      shift
      ;;
    --proto|--connect-timeout|--max-time|--cacert|--cert|--key)
      shift 2
      ;;
    --write-out)
      wformat="$2"
      shift 2
      ;;
    --url)
      url="$2"
      shift 2
      ;;
    *)
      echo "unexpected curl argument: $1" >&2
      exit 2
      ;;
  esac
done
case "$url" in
  https://127.0.0.1:8200/v1/sys/health)
    if [ "${REMOTE_ALPHA_TEST_CURL_FAIL_VAULT_HEALTH:-false}" = "true" ]; then
      echo "simulated vault health failure" >&2
      exit 1
    fi
    body='{"initialized":true,"sealed":false,"standby":false}'
    status=200
    ;;
  https://127.0.0.1:8445/health)
    if [ "${REMOTE_ALPHA_TEST_CURL_FAIL_ES_HEALTH:-false}" = "true" ]; then
      echo "simulated es health failure" >&2
      exit 1
    fi
    if [ "${REMOTE_ALPHA_TEST_CURL_ES_HEALTH_BODY+x}" = "x" ]; then
      body="${REMOTE_ALPHA_TEST_CURL_ES_HEALTH_BODY}"
    else
      body='{"status":"healthy","ready":true,"service":"execution"}'
    fi
    status="${REMOTE_ALPHA_TEST_CURL_ES_HEALTH_STATUS:-200}"
    cutoff="${REMOTE_ALPHA_TEST_CURL_ES_HEALTH_CUTOFF:-false}"
    ;;
  https://127.0.0.1:8445/v1/executions:contract)
    if [ "${REMOTE_ALPHA_TEST_CURL_FAIL_CONTRACT:-false}" = "true" ]; then
      echo "simulated contract failure" >&2
      exit 1
    fi
    body='{"schema_version":"execution-substrate.producer-contract/v1","service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":true}}'
    status=200
    ;;
  *)
    echo "unexpected curl url: $url" >&2
    exit 1
    ;;
esac
printf '%s' "$body"
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/$status}"
fi
if [ "$cutoff" = "true" ]; then
  echo "curl: (18) transfer closed with 1 bytes remaining to read" >&2
  exit 18
fi
case "$status" in
  [0-9]*)
    if [ "$status" -ge 400 ]; then
      exit 22
    fi
    ;;
esac
`+serviceConfigCurlTimeoutExit)

	writeExecutable(t, dir, "install", `#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" && ! -f "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" ]]; then
  echo "install ran before backup sentinel ${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" >&2
  exit 98
fi
directory=false
mode="0755"
owner=""
group=""
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d)
      directory=true
      shift
      ;;
    -m)
      mode="$2"
      shift 2
      ;;
    -o|-g)
      shift 2
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
if [[ "$directory" == "true" ]]; then
  for dest in "${args[@]}"; do
    mkdir -p "$dest"
    /bin/chmod "$mode" "$dest"
    if [[ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]]; then
      printf '%%s\n' "install -d $dest" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
    fi
  done
  exit 0
fi
if [[ "${#args[@]}" -ne 2 ]]; then
  echo "unexpected install args: ${args[*]}" >&2
  exit 64
fi
src="${args[0]}"
dest="${args[1]}"
mkdir -p "$(dirname "$dest")"
cp "$src" "$dest"
/bin/chmod "$mode" "$dest"
if [[ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]]; then
  printf '%%s\n' "install $src $dest" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
fi
`)

	for _, name := range []string{"chown", "chmod", "groupadd", "useradd"} {
		writeExecutable(t, dir, name, fmt.Sprintf(`#!/bin/sh
if [ -n "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" ] && [ ! -f "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" ]; then
  echo "%s ran before backup sentinel ${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" >&2
  exit 98
fi
if [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
  printf '%%s\n' %q >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
fi
exit 0
`, name, name))
	}
}

func TestRemoteAlphaVaultServiceUserMigrationTestRunsKeepArtifactsOutOfTheHostFolder(t *testing.T) {
	t.Parallel()

	// The helper's own default artifact root, then the four paths a run
	// takes from the default in force when no flag names them: the backup
	// root, the preflight, and the summary in apply and in check-only mode.
	const printDefaultPaths = `remote_alpha_migrate_vault_service_user_defaults
REMOTE_ALPHA_OPERATION_MODE=apply
remote_alpha_migrate_vault_service_user_finalize_paths
apply_summary="${REMOTE_ALPHA_SUMMARY_PATH}"
REMOTE_ALPHA_SUMMARY_PATH=""
REMOTE_ALPHA_OPERATION_MODE=check_only
remote_alpha_migrate_vault_service_user_finalize_paths
printf '%s\n%s\n%s\n%s\n%s' "${vault_migration_host_artifact_root}" "${REMOTE_ALPHA_BACKUP_ROOT_DIR}" "${REMOTE_ALPHA_PRECHECK_PATH}" "${apply_summary}" "${REMOTE_ALPHA_SUMMARY_PATH}"`
	env := envWithPath(t.TempDir())
	for _, entry := range env {
		if name, _, _ := strings.Cut(entry, "="); name == "REMOTE_ALPHA_BACKUP_ROOT_DIR" || name == "REMOTE_ALPHA_PRECHECK_PATH" || name == "REMOTE_ALPHA_SUMMARY_PATH" {
			t.Fatalf("the test environment names %s", name)
		}
	}
	// defaultPaths runs the helper, checks its own default is the host
	// folder, and returns the artifact root that all four default paths
	// share.
	defaultPaths := func(t *testing.T) string {
		t.Helper()
		output, err := runSourcedVaultServiceUserMigrationHelper(t, env, printDefaultPaths)
		if err != nil {
			t.Fatalf("print the default paths: %v\n%s", err, output)
		}
		hostDefault, rest, _ := strings.Cut(string(output), "\n")
		if hostDefault != "/var/tmp/execution-substrate-remote-alpha" {
			t.Fatalf("helper output %q, want the host default /var/tmp/execution-substrate-remote-alpha on its first line", output)
		}
		paths := strings.Split(rest, "\n")
		if len(paths) != 4 {
			t.Fatalf("helper output %q, want the host default and four paths", output)
		}
		root := paths[0]
		want := []string{root, filepath.Join(root, "vault-service-user-migration-check-only.json"), filepath.Join(root, "vault-service-user-migration-apply-summary.json"), filepath.Join(root, "vault-service-user-migration-check-only.json")}
		if !slices.Equal(paths, want) {
			t.Fatalf("default paths %q, want %q: all four under one artifact root", paths, want)
		}
		return root
	}
	root := defaultPaths(t)
	if !filepath.IsAbs(root) || filepath.Base(root) != "artifact-root" || !strings.HasPrefix(root, os.TempDir()+string(os.PathSeparator)) {
		t.Fatalf("a run that names no paths writes under %q, want an artifact-root folder under %s", root, os.TempDir())
	}
	if info, err := os.Stat(filepath.Dir(root)); err != nil || !info.IsDir() {
		t.Fatalf("the artifact root's parent %s is not a folder of the test: %v", filepath.Dir(root), err)
	}
	// The default is the running test's own folder, not one that tests
	// share: it is gone once the test that ran the helper has ended.
	var subtestRoot string
	t.Run("default root goes with its test", func(t *testing.T) {
		subtestRoot = defaultPaths(t)
	})
	if !filepath.IsAbs(subtestRoot) {
		t.Fatalf("the subtest's run printed artifact root %q, want an absolute folder", subtestRoot)
	}
	if _, err := os.Lstat(filepath.Dir(subtestRoot)); !os.IsNotExist(err) {
		t.Fatalf("a run that names no paths writes under %s, which outlives the test that ran it (%v)", filepath.Dir(subtestRoot), err)
	}
}

func TestRemoteAlphaVaultServiceUserMigrationCheckOnlyIsDefaultAndNonMutating(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
	summaryPath := filepath.Join(tmpDir, "vault-service-user-migration-check-only.json")
	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, mutationLogPath)

	shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --summary-path %q --es-config-path %q --healthcheck-env-path %q
`, summaryPath, fixture.ESConfigPath, fixture.HealthEnvPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLogPath), shellBody)
	if err != nil {
		t.Fatalf("helper failed: %v\noutput=%s", err, string(output))
	}
	if strings.TrimSpace(string(output)) != summaryPath {
		t.Fatalf("unexpected helper output %q", strings.TrimSpace(string(output)))
	}

	summary := readJSONFile(t, summaryPath)
	mode := nestedMap(t, summary, "mode")
	plan := nestedMap(t, summary, "plan")
	proof := nestedMap(t, summary, "proof")
	if summary["collection_status"] != "collected" {
		t.Fatalf("expected collected collection_status, got %+v", summary["collection_status"])
	}
	if mode["name"] != "check_only" || mode["non_mutating"] != true {
		t.Fatalf("unexpected mode payload %+v", mode)
	}
	if plan["apply_ready"] != true {
		t.Fatalf("expected apply_ready=true, got %+v", plan)
	}
	if proof["host_mutation_performed"] != false {
		t.Fatalf("expected host_mutation_performed=false, got %+v", proof)
	}
	if summary["apply_performed"] != false {
		t.Fatalf("expected apply_performed=false, got %+v", summary["apply_performed"])
	}
	if summary["governed_smoke_performed"] != false {
		t.Fatalf("expected governed_smoke_performed=false, got %+v", summary["governed_smoke_performed"])
	}
	semantics := nestedMap(t, summary, "workload_zone_semantics")
	if semantics["workload_performs_vault_jwt_login"] != true {
		t.Fatalf("expected workload-side vault login to remain documented, got %+v", semantics)
	}
	if semantics["es_vault_token_brokerage"] != false {
		t.Fatalf("expected ES vault token brokerage to remain absent, got %+v", semantics)
	}
	nonAuthorityLabels := jsonStringSlice(t, summary["non_authority_labels"])
	if len(nonAuthorityLabels) == 0 {
		t.Fatalf("expected non-authority labels, got %+v", summary["non_authority_labels"])
	}
	if summary["overall_classification"] != "pass" {
		t.Fatalf("expected overall pass, got %v", summary["overall_classification"])
	}
	if _, err := os.Stat(mutationLogPath); !os.IsNotExist(err) {
		t.Fatalf("mutation log should not exist, got %q", mutationLogPath)
	}
	if _, err := os.Stat(fixture.ServiceDropInPath); !os.IsNotExist(err) {
		t.Fatalf("drop-in should not be written in check-only mode")
	}
}

func TestRemoteAlphaVaultServiceUserMigrationCheckOnlyWritesBlockedArtifactWhenNoninteractiveRootUnavailable(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	summaryPath := filepath.Join(tmpDir, "vault-service-user-migration-check-only.json")
	writeExecutable(t, fakeBin, "sudo", `#!/bin/sh
echo "sudo: a password is required" >&2
exit 1
`)

	shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --summary-path %q
`, summaryPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_TEST_CURRENT_EUID=1000",
	), shellBody)
	if err == nil {
		t.Fatalf("expected blocked check-only helper result when noninteractive root is unavailable\noutput=%s", output)
	}
	if strings.TrimSpace(string(output)) != summaryPath {
		t.Fatalf("unexpected helper output %q", strings.TrimSpace(string(output)))
	}

	summary := readJSONFile(t, summaryPath)
	if summary["collection_status"] != "preflight_blocked" {
		t.Fatalf("expected preflight_blocked collection_status, got %+v", summary["collection_status"])
	}
	if summary["apply_performed"] != false {
		t.Fatalf("expected apply_performed=false, got %+v", summary["apply_performed"])
	}
	if summary["governed_smoke_performed"] != false {
		t.Fatalf("expected governed_smoke_performed=false, got %+v", summary["governed_smoke_performed"])
	}
	plan := nestedMap(t, summary, "plan")
	if plan["apply_ready"] != false {
		t.Fatalf("expected blocked preflight apply_ready=false, got %+v", plan)
	}
	prerequisiteProbe := nestedMap(t, summary, "prerequisite_probe")
	if prerequisiteProbe["command"] != "sudo -n true" {
		t.Fatalf("expected prerequisite probe command to be recorded, got %+v", prerequisiteProbe)
	}
	if prerequisiteProbe["attempted"] != true {
		t.Fatalf("expected prerequisite probe attempted=true, got %+v", prerequisiteProbe)
	}
	if !strings.Contains(fmt.Sprint(prerequisiteProbe["detail"]), "sudo: a password is required") {
		t.Fatalf("expected blocked prerequisite detail to include sudo failure, got %+v", prerequisiteProbe)
	}
	blockers, ok := summary["blockers"].([]any)
	if !ok || len(blockers) == 0 {
		t.Fatalf("expected blockers in blocked artifact, got %+v", summary["blockers"])
	}
	skippedChecks, ok := summary["skipped_checks"].([]any)
	if !ok || len(skippedChecks) == 0 {
		t.Fatalf("expected skipped checks in blocked artifact, got %+v", summary["skipped_checks"])
	}
	nonAuthorityLabels := jsonStringSlice(t, summary["non_authority_labels"])
	if len(nonAuthorityLabels) == 0 {
		t.Fatalf("expected non-authority labels, got %+v", summary["non_authority_labels"])
	}
	if summary["overall_classification"] != "blocker" {
		t.Fatalf("expected blocker overall classification, got %+v", summary["overall_classification"])
	}
}

func TestRemoteAlphaVaultServiceUserMigrationApplyRequiresReadyPreflight(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
	preflightPath := filepath.Join(tmpDir, "preflight.json")
	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, mutationLogPath)

	writeJSONFile(t, preflightPath, map[string]any{
		"schema_version": "execution-substrate.remote-alpha.vault-service-user-migration-summary.v1",
		"mode": map[string]any{
			"name":         "check_only",
			"non_mutating": true,
		},
		"plan": map[string]any{
			"apply_ready": false,
		},
		"overall_classification": "blocker",
	})

	shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --es-config-path %q --healthcheck-env-path %q
`, summaryPath, preflightPath, fixture.ESConfigPath, fixture.HealthEnvPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLogPath), shellBody)
	if err == nil {
		t.Fatalf("expected apply to fail when preflight is not ready\noutput=%s", output)
	}

	summary := readJSONFile(t, summaryPath)
	result := nestedMap(t, summary, "result")
	if result["status"] != "preflight_blocked" {
		t.Fatalf("expected preflight_blocked result, got %+v", result)
	}
	if _, err := os.Stat(mutationLogPath); !os.IsNotExist(err) {
		t.Fatalf("mutation log should not exist when apply is blocked, got %q", mutationLogPath)
	}
}

func TestRemoteAlphaVaultServiceUserMigrationApplyCreatesBackupRollbackAndHonestSkippedSmoke(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
	summaryPath := filepath.Join(tmpDir, "vault-service-user-migration-apply-summary.json")
	preflightPath := filepath.Join(tmpDir, "vault-service-user-migration-check-only.json")
	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	backupSentinelPath := filepath.Join(tmpDir, "backup.sentinel")
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, mutationLogPath)

	shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q
`, summaryPath, preflightPath, fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLogPath,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+backupSentinelPath,
	), shellBody)
	if err != nil {
		t.Fatalf("apply helper failed: %v\noutput=%s\nsummary=%s", err, string(output), mustRead(t, summaryPath))
	}
	if strings.TrimSpace(string(output)) != summaryPath {
		t.Fatalf("unexpected helper output %q", strings.TrimSpace(string(output)))
	}
	if got := mustRead(t, fixture.ServiceDropInPath); got != "[Service]\nUser=vault\nGroup=vault\nUMask=0027\n" {
		t.Fatalf("unexpected drop-in contents %q", got)
	}

	summary := readJSONFile(t, summaryPath)
	if nestedMap(t, summary, "result")["ok"] != true {
		t.Fatalf("expected successful apply summary, got %+v", nestedMap(t, summary, "result"))
	}
	backup := nestedMap(t, summary, "backup")
	if backup["path"] == "" || backup["snapshot_path"] == "" || backup["rollback_notes_path"] == "" {
		t.Fatalf("expected backup evidence paths, got %+v", backup)
	}
	rollbackNotes := jsonStringSlice(t, backup["rollback_notes"])
	if len(rollbackNotes) == 0 {
		t.Fatalf("expected rollback notes, got %+v", backup)
	}
	postChecks := nestedMap(t, summary, "post_apply_checks")
	for _, name := range []string{"vault_health", "es_health", "es_contract"} {
		check := jsonMap(t, postChecks[name])
		if check["status"] != "pass" {
			t.Fatalf("expected %s pass, got %+v", name, check)
		}
	}
	smoke := jsonMap(t, postChecks["governed_execution_smoke"])
	if smoke["status"] != "skipped" {
		t.Fatalf("expected governed smoke skipped, got %+v", smoke)
	}
	if smoke["passed"] == true {
		t.Fatalf("skipped smoke must not be reported as passed: %+v", smoke)
	}
	explicitNonClaims := jsonStringSlice(t, summary["explicit_non_claims"])
	if len(explicitNonClaims) == 0 {
		t.Fatalf("expected explicit non-claims, got %+v", summary["explicit_non_claims"])
	}
	summaryText := mustRead(t, summaryPath)
	if strings.Contains(summaryText, "full ES/runtime de-root") {
		t.Fatalf("summary must not overclaim full ES/runtime de-root: %s", summaryText)
	}
}

func TestRemoteAlphaVaultServiceUserMigrationApplyRepresentsPostApplyContractFailureHonestly(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	preflightPath := filepath.Join(tmpDir, "preflight.json")
	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	backupSentinelPath := filepath.Join(tmpDir, "backup.sentinel")
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, mutationLogPath)

	shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q
`, summaryPath, preflightPath, fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLogPath,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+backupSentinelPath,
		"REMOTE_ALPHA_TEST_CURL_FAIL_CONTRACT=true",
	), shellBody)
	if err == nil {
		t.Fatalf("expected apply failure when ES contract check fails\noutput=%s", output)
	}

	summary := readJSONFile(t, summaryPath)
	result := nestedMap(t, summary, "result")
	if result["status"] != "post_apply_validation_failed" {
		t.Fatalf("expected post_apply_validation_failed, got %+v", result)
	}
	contractCheck := jsonMap(t, nestedMap(t, summary, "post_apply_checks")["es_contract"])
	if contractCheck["status"] != "fail" {
		t.Fatalf("expected failed contract check, got %+v", contractCheck)
	}
}

func TestRemoteAlphaVaultServiceUserMigrationApplyRejectsESHealthStatusOtherThan200(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		status      string
		setBody     bool
		body        string
		cutOff      bool
		wantSummary string
	}{
		{name: "201 with a ready answer", status: "201", wantSummary: "HTTP 201"},
		{name: "302 with a ready answer", status: "302", wantSummary: "HTTP 302"},
		{name: "503 with a ready answer", status: "503", wantSummary: "HTTP 503"},
		{name: "200 with an empty answer", status: "200", setBody: true, body: ""},
		{name: "200 with an answer that is not JSON", status: "200", setBody: true, body: "ok"},
		{name: "200 with a JSON list", status: "200", setBody: true, body: "[]"},
		{name: "without a status", status: "missing", wantSummary: "status missing"},
		{name: "200 with a ready answer that is not valid UTF-8", status: "200", setBody: true, body: "{\"status\":\"healthy\",\"ready\":true,\"service\":\"exec" + string([]byte{0xff}) + "\"}", wantSummary: "not valid UTF-8"},
		{name: "200 with a ready answer cut off by curl", status: "200", cutOff: true, wantSummary: "curl: (18)"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
			summaryPath := filepath.Join(tmpDir, "apply-summary.json")
			preflightPath := filepath.Join(tmpDir, "preflight.json")
			mutationLogPath := filepath.Join(tmpDir, "mutations.log")
			backupSentinelPath := filepath.Join(tmpDir, "backup.sentinel")
			setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
				Present:   true,
				UID:       os.Getuid(),
				GID:       os.Getgid(),
				GroupName: "vault",
			}, fixture, mutationLogPath)

			env := []string{
				"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH=" + mutationLogPath,
				"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH=" + backupSentinelPath,
				"REMOTE_ALPHA_TEST_CURL_ES_HEALTH_STATUS=" + tc.status,
			}
			if tc.setBody {
				env = append(env, "REMOTE_ALPHA_TEST_CURL_ES_HEALTH_BODY="+tc.body)
			}
			if tc.cutOff {
				env = append(env, "REMOTE_ALPHA_TEST_CURL_ES_HEALTH_CUTOFF=true")
			}
			shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q
`, summaryPath, preflightPath, fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath)
			output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin, env...), shellBody)
			if err == nil {
				t.Fatalf("apply accepted %s\noutput=%s\nsummary=%s", tc.name, output, mustRead(t, summaryPath))
			}
			summary := readJSONFile(t, summaryPath)
			if got := nestedMap(t, summary, "result")["status"]; got != "post_apply_validation_failed" {
				t.Fatalf("result status %v, want post_apply_validation_failed\nsummary=%s", got, mustRead(t, summaryPath))
			}
			esHealth := jsonMap(t, nestedMap(t, summary, "post_apply_checks")["es_health"])
			if got := esHealth["status"]; got != "fail" {
				t.Fatalf("es_health status %v, want fail: %+v", got, esHealth)
			}
			if tc.wantSummary != "" {
				if got := fmt.Sprint(esHealth["summary"]); !strings.Contains(got, tc.wantSummary) {
					t.Fatalf("es_health summary %q does not name %q", got, tc.wantSummary)
				}
			}
			if tc.cutOff {
				if got := fmt.Sprint(esHealth["summary"]); strings.Contains(got, "HTTP ") {
					t.Fatalf("cut-off answer named an HTTP status: %q", got)
				}
			}
		})
	}
}

func TestRemoteAlphaVaultServiceUserMigrationValidateSummaryRejectsSecretLikeMaterial(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	summaryPath := filepath.Join(tmpDir, "summary.json")
	secretSummary := `{"schema_version":"execution-substrate.remote-alpha.vault-service-user-migration-summary.v1","jwt":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGVjdXRpb24uaW50ZXJuYWwvd29ya2xvYWQifQ.signature","token":"hvs.secretmaterial123456","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}`
	if err := os.WriteFile(summaryPath, []byte(secretSummary), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}

	output, err := runSourcedVaultServiceUserMigrationHelper(t, os.Environ(), fmt.Sprintf(
		"remote_alpha_migrate_vault_service_user_validate_summary_file %q",
		summaryPath,
	))
	if err == nil {
		t.Fatalf("expected validator to fail for secret-like material")
	}
	if !strings.Contains(string(output), "summary contains") {
		t.Fatalf("unexpected validator output %q", output)
	}
}

type vaultServiceUserMigrationApplyRun struct {
	summaryPath string
	output      []byte
	err         error
}

func runVaultServiceUserMigrationApplyWith(t *testing.T, extraEnv ...string) vaultServiceUserMigrationApplyRun {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
	summaryPath := filepath.Join(tmpDir, "apply-summary.json")
	preflightPath := filepath.Join(tmpDir, "preflight.json")
	mutationLogPath := filepath.Join(tmpDir, "mutations.log")
	backupSentinelPath := filepath.Join(tmpDir, "backup.sentinel")
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, mutationLogPath)
	env := []string{
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH=" + mutationLogPath,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH=" + backupSentinelPath,
	}
	env = append(env, extraEnv...)
	shellBody := fmt.Sprintf(`
remote_alpha_migrate_vault_service_user_main --apply \
  --summary-path %q \
  --preflight-path %q \
  --backup-root-dir %q \
  --es-config-path %q \
  --healthcheck-env-path %q
`, summaryPath, preflightPath, fixture.BackupRootDir, fixture.ESConfigPath, fixture.HealthEnvPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin, env...), shellBody)
	return vaultServiceUserMigrationApplyRun{summaryPath: summaryPath, output: output, err: err}
}

func TestRemoteAlphaVaultServiceUserMigrationEveryCurlCallHasTheTimeLimits(t *testing.T) {
	t.Parallel()

	const script = "scripts/internal/remote_alpha_migrate_vault_service_user.sh"
	const connectName = "remote_alpha_migrate_vault_service_user_curl_connect_timeout_seconds"
	const maxName = "remote_alpha_migrate_vault_service_user_curl_max_time_seconds"
	requireScriptCurlLimitConstants(t, script, connectName, maxName)
	requireEveryCurlCallHasTheTimeLimits(t, script,
		`"--connect-timeout", CURL_CONNECT_TIMEOUT_SECONDS`,
		`"--max-time", CURL_MAX_TIME_SECONDS`)
}

func TestRemoteAlphaVaultServiceUserMigrationCurlCallsPassTheTimeLimits(t *testing.T) {
	t.Parallel()

	logPath := filepath.Join(t.TempDir(), "curl-args.log")
	run := runVaultServiceUserMigrationApplyWith(t, "REMOTE_ALPHA_TEST_CURL_ARGS_LOG_PATH="+logPath)
	calls := curlCallsFromLog(t, logPath)
	for _, tc := range []struct {
		name string
		url  string
	}{
		{"Vault health", "https://127.0.0.1:8200/v1/sys/health"},
		{"ES health", "https://127.0.0.1:8445/health"},
		{"ES contract", "https://127.0.0.1:8445/v1/executions:contract"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			matched := curlCallsMatching(calls, func(args []string) bool { return curlCallURL(args) == tc.url })
			if len(matched) != 1 {
				t.Fatalf("%s: found %d matching curl calls in %q", tc.name, len(matched), calls)
			}
			requireCurlTimeLimits(t, matched[0])
		})
	}
	if run.err != nil && !t.Failed() {
		t.Fatalf("Vault service-user migration apply failed with its limits in place: %v\n%s", run.err, run.output)
	}
}

func TestRemoteAlphaVaultServiceUserMigrationCurlTimeoutsFailTheCheck(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		url      string
		checkKey string
	}{
		{"Vault health", "https://127.0.0.1:8200/v1/sys/health", "vault_health"},
		{"ES health", "https://127.0.0.1:8445/health", "es_health"},
		{"ES contract", "https://127.0.0.1:8445/v1/executions:contract", "es_contract"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := runVaultServiceUserMigrationApplyWith(t, "REMOTE_ALPHA_TEST_CURL_TIMEOUT_URL="+tc.url)
			if run.err == nil {
				t.Fatalf("%s timed out but apply passed\n%s", tc.name, run.output)
			}
			exitErr, ok := run.err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Fatalf("%s: exit error %v, want status 1\n%s", tc.name, run.err, run.output)
			}
			summary := readJSONFile(t, run.summaryPath)
			result := jsonMap(t, summary["result"])
			if result["status"] != "post_apply_validation_failed" || result["ok"] != false {
				t.Fatalf("%s: result %+v, want failed post-apply validation", tc.name, result)
			}
			checks := jsonMap(t, summary["post_apply_checks"])
			check := jsonMap(t, checks[tc.checkKey])
			if check["status"] != "fail" {
				t.Fatalf("%s: summary status %v, want fail", tc.name, check["status"])
			}
			if got := fmt.Sprint(check["summary"]); !strings.Contains(got, serviceConfigCurlTimeoutText) {
				t.Fatalf("%s: summary %q does not hold %q", tc.name, got, serviceConfigCurlTimeoutText)
			}
		})
	}
}
