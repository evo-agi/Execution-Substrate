package scripts_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runSourcedESConfigTLSPrepHelper sources the prep helper and runs
// shellBody. The helper writes its pre-apply backups under
// /var/tmp/execution-substrate-remote-alpha unless REMOTE_ALPHA_TEST_BACKUP_ROOT
// names another folder, so a run that does not name one gets a folder under
// t.TempDir(): no test writes into the host's real backup folder.
func runSourcedESConfigTLSPrepHelper(t *testing.T, env []string, shellBody string) ([]byte, error) {
	t.Helper()
	if !slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "REMOTE_ALPHA_TEST_BACKUP_ROOT=") }) {
		env = append(slices.Clip(env), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(t.TempDir(), "backup-root"))
	}
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_prepare_es_config_tls.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	return cmd.CombinedOutput()
}

func esConfigTLSPrepMutationScript(name, nextState string) string {
	return fmt.Sprintf(`#!/bin/sh
if [ "${REMOTE_ALPHA_TEST_FORBID_MUTATIONS:-false}" = "true" ]; then
  echo "%[1]s should not be called in check-only mode" >&2
  exit 97
fi
if [ -n "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" ] && [ ! -f "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" ]; then
  echo "%[1]s ran before backup snapshot marker ${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" >&2
  exit 98
fi
if [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
  printf '%%s\n' %[1]q >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
fi
if [ -n "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE:-}" ] && [ -n %[2]q ]; then
  printf '%%s' %[2]q > "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE}"
fi
exit 0
`, name, nextState)
}

func setupFakeESConfigTLSPrepCommands(t *testing.T, dir, esUnitPath, esConfigPath, esBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath, esGroups, dsGroups string, ownerships map[string]string) {
	t.Helper()

	// The helper runs on Linux, whose sync takes its options.
	writeExecutable(t, dir, "sync", "#!/bin/sh\nexit 0\n")
	writeExecutable(t, dir, "id", fmt.Sprintf(`#!/bin/sh
prep_state="${REMOTE_ALPHA_TEST_FAKE_PREP_ACCOUNT_STATE:-present}"
if [ -n "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE:-}" ] && [ -f "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE}" ]; then
  prep_state="$(cat "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE}")"
fi
if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-u" ] && [ "$2" = "es" ]; then
  if [ "$prep_state" != "present" ]; then
    exit 1
  fi
  echo 994
  exit 0
fi
if [ "$1" = "-gn" ] && [ "$2" = "es" ]; then
  if [ "$prep_state" != "present" ]; then
    exit 1
  fi
  echo es
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "es" ]; then
  if [ "$prep_state" != "present" ]; then
    exit 1
  fi
  echo %q
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "ds" ]; then
  echo %q
  exit 0
fi
exec /usr/bin/id "$@"
`, esGroups, dsGroups))
	// The service's group is the caller's own, so that the helper can give it to
	// the files of the test. Root is in another group here: the helper refuses a
	// service group with other members, and the caller may be root.
	writeExecutable(t, dir, "getent", `#!/bin/sh
prep_state="${REMOTE_ALPHA_TEST_FAKE_PREP_ACCOUNT_STATE:-present}"
if [ -n "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE:-}" ] && [ -f "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE}" ]; then
  prep_state="$(cat "${REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE}")"
fi
if [ "$1" = "group" ] && [ "$2" = "es" ]; then
  if [ "$prep_state" = "missing" ]; then
    exit 2
  fi
  echo "es:x:$(/usr/bin/id -g):"
  exit 0
fi
if [ "$1" = "passwd" ]; then
  if [ "$prep_state" != "present" ]; then
    cat <<EOF
root:x:0:$(($(/usr/bin/id -g) + 1)):root:/root:/bin/bash
EOF
    exit 0
  fi
  cat <<EOF
root:x:0:$(($(/usr/bin/id -g) + 1)):root:/root:/bin/bash
es:x:994:$(/usr/bin/id -g)::/nonexistent:/usr/sbin/nologin
EOF
  exit 0
fi
exit 2
`)
	writeExecutable(t, dir, "groupadd", esConfigTLSPrepMutationScript("groupadd", "group-only"))
	writeExecutable(t, dir, "useradd", esConfigTLSPrepMutationScript("useradd", "present"))
	writeExecutable(t, dir, "chown", esConfigTLSPrepMutationScript("chown", ""))
	writeExecutable(t, dir, "chmod", esConfigTLSPrepMutationScript("chmod", ""))
	writeExecutable(t, dir, "systemctl", fmt.Sprintf(`#!/bin/sh
`+serviceConfigLockHeldAtRestart(esConfigPath)+`case "$1" in
  restart)
    if [ "${REMOTE_ALPHA_TEST_FORBID_MUTATIONS:-false}" = "true" ]; then
      echo "systemctl restart should not be called in check-only mode" >&2
      exit 97
    fi
    if [ -n "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH:-}" ] && [ ! -f "${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" ]; then
      echo "systemctl restart ran before backup snapshot marker ${REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH}" >&2
      exit 98
    fi
    if [ -n "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH:-}" ]; then
      printf '%%s\n' "systemctl restart" >> "${REMOTE_ALPHA_TEST_MUTATION_LOG_PATH}"
    fi
    exit 0
    ;;
  is-enabled)
    exit 0
    ;;
  show)
    service="$2"
    case "$service" in
      es.service)
        cat <<'EOF'
User=
Group=
ExecStart={ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
FragmentPath=%s
ActiveState=active
SubState=running
EOF
        ;;
      ags.service)
        cat <<'EOF'
User=ags
Group=ags
ExecStart={ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
FragmentPath=/etc/systemd/system/ags.service
ActiveState=active
SubState=running
EOF
        ;;
      ars.service)
        cat <<'EOF'
User=ars
Group=ars
ExecStart={ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
FragmentPath=/etc/systemd/system/ars.service
ActiveState=active
SubState=running
EOF
        ;;
      egs.service)
        cat <<'EOF'
User=egs
Group=egs
ExecStart={ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
FragmentPath=/etc/systemd/system/egs.service
ActiveState=active
SubState=running
EOF
        ;;
      *)
        exit 1
        ;;
    esac
    exit 0
    ;;
esac
exit 1
`, esBinaryPath, esBinaryPath, esConfigPath, esUnitPath, agsBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsBinaryPath, egsConfigPath))
	writeExecutable(t, dir, "curl", `#!/bin/bash
`+serviceConfigCurlTimeLimits+`url=""
wformat=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--write-out" ]; then
    wformat="$arg"
    prev=""
    continue
  fi
  case "$arg" in
    --write-out)
      prev="--write-out"
      ;;
    http://*|https://*)
      url="$arg"
      ;;
  esac
done
case "$url" in
  https://10.0.0.10:8445/health)
    cat <<'EOF'
{"status":"healthy","ready":true,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"healthy"}}}
EOF
    ;;
  https://10.0.0.10:8445/v1/executions:contract)
    cat <<'EOF'
{"schema_version":"execution-substrate.producer-contract/v1","service":"execution","governed_execution":{"contract":"governed-execution-producer/v1","enabled":true}}
EOF
    ;;
  *)
    echo "unexpected curl url: $url" >&2
    exit 1
    ;;
esac
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/200}"
fi
`+serviceConfigCurlTimeoutExit)
	writeExecutable(t, dir, "stat", fmt.Sprintf(`#!/bin/sh
if [ "$1" != "-c" ]; then
  echo "unexpected stat args: $*" >&2
  exit 1
fi
shift 2
for path in "$@"; do
  case "$path" in
%s
    *)
      echo "unknown stat path: $path" >&2
      exit 1
      ;;
  esac
done
`, formatFakeStatCases(ownerships)))
}

func esConfigTLSPrepExpectedSliceShell(binaryPath, configPath, healthcheckEnvPath, unitPath, tlsDir string) string {
	return fmt.Sprintf(`
remote_alpha_es_config_tls_prep_expected_binary_path=%q
remote_alpha_es_config_tls_prep_expected_config_path=%q
remote_alpha_es_config_tls_prep_expected_healthcheck_env_path=%q
remote_alpha_es_config_tls_prep_expected_user_identity_lock_path=%q
remote_alpha_es_config_tls_prep_expected_service_unit_path=%q
remote_alpha_es_config_tls_prep_expected_tls_dir=%q
`, binaryPath, configPath, healthcheckEnvPath, serviceConfigLockPath(configPath), unitPath, tlsDir)
}

func slicesContain(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestRemoteAlphaESConfigTLSPrepPassWritesSummaryAndRewritesConfig(t *testing.T) {
	t.Parallel()
	runESConfigTLSPrep(t, "")
}

// The wrapper on another machine fetches whatever is at the path that the
// tool names last on stdout, so the tool must not name a summary that it
// could not write.
func TestRemoteAlphaESConfigTLSPrepDoesNotNameASummaryItCannotWrite(t *testing.T) {
	t.Parallel()
	runESConfigTLSPrepWith(t, "", true)
}

// runESConfigTLSPrep runs the whole tool and checks what it writes. With silentURL,
// the service at that URL accepts the call and never answers: then it checks
// only that the tool ends and lets go of the lock.
func runESConfigTLSPrep(t *testing.T, silentURL string) {
	t.Helper()
	runESConfigTLSPrepWith(t, silentURL, false)
}

// runESConfigTLSPrepWith is runESConfigTLSPrep, and with summaryIsFolder a
// folder stands where the tool writes its summary: then it checks only that
// the tool fails and names no summary.
type esConfigTLSPrepRunOption struct {
	extraEnv []string
	check    func(t *testing.T, summaryPath string, output []byte, err error)
}

func runESConfigTLSPrepWith(t *testing.T, silentURL string, summaryIsFolder bool, options ...esConfigTLSPrepRunOption) {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	esBinaryPath := filepath.Join(tmpDir, "fake-es")
	if err := os.WriteFile(esBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write es binary: %v", err)
	}
	agsBinaryPath := filepath.Join(tmpDir, "fake-ags")
	if err := os.WriteFile(agsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ags binary: %v", err)
	}
	arsBinaryPath := filepath.Join(tmpDir, "fake-ars")
	if err := os.WriteFile(arsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ars binary: %v", err)
	}
	egsBinaryPath := filepath.Join(tmpDir, "fake-egs")
	if err := os.WriteFile(egsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write egs binary: %v", err)
	}

	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.MkdirAll(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls dir: %v", err)
	}
	for _, name := range []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"es-client-cert.pem",
		"es-client-key.pem",
		"runtime-ca.pem",
		"combined-service-ca-bundle.pem",
		"operator-client-cert.pem",
		"operator-client-key.pem",
	} {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}

	esConfigPath := filepath.Join(tmpDir, "es.json")
	originalConfig := fmt.Sprintf(`{
  "authorization": {
    "allowed_spiffe_path_prefixes": [
      "operator/local"
    ]
  },
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.artifact-registry.internal",
      "timeout_seconds": 5
    },
    "execution_governance": {
      "base_url": "https://127.0.0.1:8443",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.execution-governance.internal",
      "timeout_seconds": 5
    }
  },
  "execution": {
    "base_image": "alpine:3.20",
    "results_root_dir": "/var/lib/execution-substrate/es-results",
    "runtime_support_binary": "/usr/local/bin/es-runtime-support",
    "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "staging_root_dir": "/var/lib/execution-substrate/es-staging"
  },
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8445
  },
  "nomad": {
    "base_url": "http://127.0.0.1:4646",
    "datacenter": "dc1",
    "timeout_seconds": 5
  },
  "runtime_config": {
    "workload_zone_vault_config_ref": {
      "digest": "sha256:test-workload-zone-config"
    }
  },
  "security": {
    "bootstrap_issuer_common_name": "Bootstrap Root CA Example"
  },
  "tls": {
    "cert_file": %q,
    "client_ca_file": %q,
    "key_file": %q
  },
  "verification": {
    "derivation_attestation": {
      "algorithm": "ed25519",
      "key_id": "ags-key-1",
      "public_key_hex": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    },
    "provenance": {
      "algorithm": "ed25519",
      "key_id": "ags-key-1",
      "public_key_hex": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    },
    "trust_model": {
      "algorithm": "ed25519",
      "key_id": "egs-key-1",
      "public_key_hex": "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
    },
    "workload_identity_binding": {
      "algorithm": "ed25519",
      "key_id": "ags-key-1",
      "public_key_hex": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    }
  },
  "workload_vault_auth": {
    "default_mode": "vault_identity_jwt"
  }
}
`,
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
	)
	if err := os.WriteFile(esConfigPath, []byte(originalConfig), 0o600); err != nil {
		t.Fatalf("write es config: %v", err)
	}

	agsConfigPath := filepath.Join(tmpDir, "ags.json")
	if err := os.WriteFile(agsConfigPath, []byte(`{
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8444
  }
}
`), 0o600); err != nil {
		t.Fatalf("write ags config: %v", err)
	}

	arsConfigPath := filepath.Join(tmpDir, "ars.json")
	if err := os.WriteFile(arsConfigPath, []byte(`{
  "http": {
    "bind_address": "127.0.0.1",
    "port": 8442
  }
}
`), 0o600); err != nil {
		t.Fatalf("write ars config: %v", err)
	}

	egsConfigPath := filepath.Join(tmpDir, "egs.json")
	if err := os.WriteFile(egsConfigPath, []byte(`{
  "http": {
    "bind_address": "127.0.0.1",
    "port": 8443
  }
}
`), 0o600); err != nil {
		t.Fatalf("write egs config: %v", err)
	}

	healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	if err := os.WriteFile(healthcheckEnvPath, []byte(strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}

	unitPath := filepath.Join(tmpDir, "es.service")
	if err := os.WriteFile(unitPath, []byte(fmt.Sprintf(`[Unit]
Description=Execution Substrate Execution Service

[Service]
ExecStart=%s -config %s
`, esBinaryPath, esConfigPath)), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	dedicatedTLSDir := filepath.Join(tmpDir, "es-tls")
	summaryPath := filepath.Join(tmpDir, "es-config-tls-prep-summary.json")
	backupRoot := filepath.Join(tmpDir, "backup-root")
	backupSentinelPath := filepath.Join(tmpDir, "backup-snapshot.ready")
	backupPathFile := filepath.Join(tmpDir, "backup-path.txt")
	mutationLogPath := filepath.Join(tmpDir, "mutation.log")
	backupTimestamp := "20260425T120304Z"
	comparedPath := filepath.Join(tmpDir, "compared.txt")

	ownerships := map[string]string{
		esConfigPath:    fmt.Sprintf("root:es 640 %s", esConfigPath),
		dedicatedTLSDir: fmt.Sprintf("root:es 710 %s", dedicatedTLSDir),
		filepath.Join(dedicatedTLSDir, "es-server-cert.pem"):                   fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-cert.pem")),
		filepath.Join(dedicatedTLSDir, "es-server-key.pem"):                    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-key.pem")),
		filepath.Join(dedicatedTLSDir, "server-client-ca.pem"):                 fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "server-client-ca.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem"):    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem"):        fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem"): fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem"):  fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem")),
	}

	setupFakeESConfigTLSPrepCommands(t, fakeBin, unitPath, esConfigPath, esBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath, "es", "ds adm wheel", ownerships)

	call := "remote_alpha_es_config_tls_prep_main"
	if summaryIsFolder {
		if err := os.Mkdir(summaryPath, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if silentURL != "" || summaryIsFolder {
		call += " | sed 's/^/stdout: /'"
	}
	env := append(serviceConfigSilentService(t, silentURL),
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",

		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+backupSentinelPath,
		"REMOTE_ALPHA_TEST_BACKUP_PATH_FILE="+backupPathFile,
		"REMOTE_ALPHA_TEST_BACKUP_TIMESTAMP="+backupTimestamp,
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLogPath,
		// The helper compares its copies of the config in its temporary
		// folder; the wrapper below writes down their modes first.
		"COMPARED_PATH="+comparedPath,
	)
	if len(options) > 0 {
		env = append(env, options[0].extraEnv...)
	}
	sliceShell := esConfigTLSPrepExpectedSliceShell(esBinaryPath, esConfigPath, healthcheckEnvPath, unitPath, dedicatedTLSDir)
	output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin, env...), sliceShell+`
eval "original_$(declare -f remote_alpha_es_config_tls_prep_config_rewrite_scope_meta)"
remote_alpha_es_config_tls_prep_config_rewrite_scope_meta() {
  ls -ld -- "$1" "$2" >>"${COMPARED_PATH}"
  original_remote_alpha_es_config_tls_prep_config_rewrite_scope_meta "$@"
}
`+call)
	if summaryIsFolder {
		if err == nil || !strings.Contains(string(output), summaryPath+" is not a summary of this tool") || strings.Contains(string(output), "stdout: "+summaryPath) {
			t.Fatalf("the tool returned %v with a folder at its summary's path, want a failure that says so and names no summary:\n%s", err, output)
		}
		return
	}
	if silentURL != "" {
		requireServiceConfigToolEndedAfterASilentService(t, serviceConfigLockPath(esConfigPath), summaryPath, output, err)
		// The wrapper for another machine fetches a summary only when stdout
		// names it, after failed checks too.
		if !strings.Contains(string(output), "stdout: "+summaryPath+"\n") {
			t.Errorf("stdout does not name the summary that the tool wrote:\n%s", output)
		}
		return
	}
	if len(options) > 0 && options[0].check != nil {
		options[0].check(t, summaryPath, output, err)
		return
	}
	if err != nil {
		t.Fatalf("ES config/TLS prep helper failed: %v\n%s", err, output)
	}

	if got := strings.TrimSpace(string(output)); got != summaryPath {
		t.Fatalf("unexpected summary path output %q", got)
	}

	if _, err := os.Stat(backupSentinelPath); err != nil {
		t.Fatalf("expected backup sentinel %s: %v", backupSentinelPath, err)
	}
	backupPath := strings.TrimSpace(mustRead(t, backupPathFile))
	if backupPath == "" {
		t.Fatal("expected backup path file to be populated")
	}
	if !strings.HasPrefix(backupPath, backupRoot+string(os.PathSeparator)) {
		t.Fatalf("backup path %q should be under %q", backupPath, backupRoot)
	}
	if !strings.Contains(filepath.Base(backupPath), backupTimestamp) {
		t.Fatalf("backup path %q missing timestamp %q", backupPath, backupTimestamp)
	}
	backupConfig := rootPathStat(t, filepath.Join(backupPath, "es.json"))
	if backupConfig.bytes != originalConfig {
		t.Fatalf("backup config copy mismatch:\nwant=%s\ngot=%s", originalConfig, backupConfig.bytes)
	}
	if backupConfig.mode != 0o600 {
		t.Fatalf("backup config copy has mode %04o, want 0600", backupConfig.mode)
	}
	compared := strings.Split(strings.TrimSpace(mustRead(t, comparedPath)), "\n")
	if len(compared) != 4 {
		t.Fatalf("compared %q, want the copy of the config with the planned and then with the new config", compared)
	}
	for i, want := range []string{"-rw------- source-es-config.json", "-rw------- planned-es-config.json", "-rw------- source-es-config.json", "-rw-r----- es.json"} {
		mode, name, _ := strings.Cut(want, " ")
		// ls sorts its arguments, so a pair may come in either order.
		if !slices.ContainsFunc(compared[i/2*2:i/2*2+2], func(line string) bool {
			return strings.HasPrefix(line, mode) && strings.HasSuffix(line, "/"+name)
		}) {
			t.Errorf("compared %q, want %s among the files of comparison %d", compared, want, i/2+1)
		}
	}
	mutationLog := strings.Fields(mustRead(t, mutationLogPath))
	if len(mutationLog) == 0 {
		t.Fatal("expected mutation log to record apply-side mutations")
	}

	rewrittenConfig := mustRead(t, esConfigPath)
	for _, expected := range []string{
		filepath.Join(dedicatedTLSDir, "es-server-cert.pem"),
		filepath.Join(dedicatedTLSDir, "es-server-key.pem"),
		filepath.Join(dedicatedTLSDir, "server-client-ca.pem"),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem"),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem"),
		filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem"),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem"),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem"),
		filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem"),
		"/var/lib/execution-substrate/es-staging",
		"/var/lib/execution-substrate/es-results",
		"/run/spire/sockets/agent.sock",
	} {
		if !strings.Contains(rewrittenConfig, expected) {
			t.Fatalf("rewritten config missing %q: %q", expected, rewrittenConfig)
		}
	}

	summary := readJSONFile(t, summaryPath)
	if got := summary["schema_version"]; got != "execution-substrate.remote-alpha.es-config-tls-prep-summary.v1" {
		t.Fatalf("unexpected schema version %v", got)
	}

	slice := jsonMap(t, summary["slice"])
	if got := slice["classification"]; got != "ownership_prep_slice" {
		t.Fatalf("unexpected slice classification %v", got)
	}
	if got := slice["not_a_new_happy_path_proof"]; got != true {
		t.Fatalf("expected prep slice to avoid happy-path proof claim, got %v", got)
	}

	service := jsonMap(t, summary["service"])
	if got := service["live_user"]; got != "root(default)" {
		t.Fatalf("unexpected ES live user %v", got)
	}
	if got := service["live_group"]; got != "root(default)" {
		t.Fatalf("unexpected ES live group %v", got)
	}
	if got := service["binary_path"]; got != esBinaryPath {
		t.Fatalf("unexpected binary path %v", got)
	}
	if got := service["config_path"]; got != esConfigPath {
		t.Fatalf("unexpected config path %v", got)
	}

	dependencies := jsonMap(t, summary["dependencies"])
	serverTLS := jsonMap(t, dependencies["server_tls"])
	if got := serverTLS["cert_file"]; got != filepath.Join(dedicatedTLSDir, "es-server-cert.pem") {
		t.Fatalf("unexpected server cert path %v", got)
	}
	artifactRegistry := jsonMap(t, dependencies["artifact_registry"])
	if got := artifactRegistry["client_cert_file"]; got != filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem") {
		t.Fatalf("unexpected artifact registry client cert %v", got)
	}
	executionGovernance := jsonMap(t, dependencies["execution_governance"])
	if got := executionGovernance["client_key_file"]; got != filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem") {
		t.Fatalf("unexpected execution governance client key %v", got)
	}
	localStatePaths := jsonMap(t, dependencies["local_state_paths"])
	if got := localStatePaths["staging_root_dir"]; got != "/var/lib/execution-substrate/es-staging" {
		t.Fatalf("unexpected staging root %v", got)
	}
	if got := localStatePaths["results_root_dir"]; got != "/var/lib/execution-substrate/es-results" {
		t.Fatalf("unexpected results root %v", got)
	}
	if got := localStatePaths["spire_workload_api_socket_path"]; got != "/run/spire/sockets/agent.sock" {
		t.Fatalf("unexpected spire socket path %v", got)
	}

	ownership := jsonMap(t, summary["ownership_model"])
	prepAccount := jsonMap(t, ownership["prep_account"])
	if got := prepAccount["primary_group"]; got != "es" {
		t.Fatalf("unexpected prep account primary group %v", got)
	}
	if got := prepAccount["narrow_dedicated_account"]; got != true {
		t.Fatalf("unexpected prep account narrowness %v", got)
	}
	if got := jsonStringSlice(t, prepAccount["supplementary_groups"]); len(got) != 0 {
		t.Fatalf("expected no supplementary groups, got %v", got)
	}
	configOwnership := jsonMap(t, ownership["config_file"])
	if got := configOwnership["owner"]; got != "root:es" {
		t.Fatalf("unexpected config ownership %v", got)
	}
	liveServicePosture := jsonMap(t, ownership["live_service_posture"])
	if got := liveServicePosture["unchanged_root_default"]; got != true {
		t.Fatalf("unexpected live service posture %v", got)
	}
	writableState := jsonMap(t, ownership["writable_state"])
	if got := writableState["changed"]; got != false {
		t.Fatalf("unexpected writable state change flag %v", got)
	}

	backup := jsonMap(t, summary["backup"])
	if got := backup["status"]; got != "created" {
		t.Fatalf("unexpected backup status %v", got)
	}
	if got := backup["created"]; got != true {
		t.Fatalf("unexpected backup created flag %v", got)
	}
	if got := backup["parent_dir"]; got != backupRoot {
		t.Fatalf("unexpected backup parent_dir %v", got)
	}
	if got := backup["path"]; got != backupPath {
		t.Fatalf("unexpected backup path %v", got)
	}
	if got := backup["pre_apply_config_copy"]; got != filepath.Join(backupPath, "es.json") {
		t.Fatalf("unexpected backup config copy path %v", got)
	}
	if got := backup["snapshot_manifest_path"]; got != filepath.Join(backupPath, "pre-apply-snapshot.json") {
		t.Fatalf("unexpected backup manifest path %v", got)
	}
	preApplyPrepAccount := jsonMap(t, backup["pre_apply_prep_account"])
	if got := preApplyPrepAccount["user_exists"]; got != true {
		t.Fatalf("unexpected pre-apply prep-account user_exists %v", got)
	}
	if got := preApplyPrepAccount["group_exists"]; got != true {
		t.Fatalf("unexpected pre-apply prep-account group_exists %v", got)
	}
	preApplyService := jsonMap(t, backup["pre_apply_service"])
	if got := preApplyService["active_state"]; got != "active" {
		t.Fatalf("unexpected pre-apply ActiveState %v", got)
	}
	if got := preApplyService["sub_state"]; got != "running" {
		t.Fatalf("unexpected pre-apply SubState %v", got)
	}
	preApplySourceTLS, ok := backup["pre_apply_source_tls"].([]any)
	if !ok {
		t.Fatalf("expected pre_apply_source_tls slice, got %T", backup["pre_apply_source_tls"])
	}
	if len(preApplySourceTLS) != 9 {
		t.Fatalf("expected 9 pre-apply TLS entries, got %d", len(preApplySourceTLS))
	}
	foundServerCert := false
	for _, raw := range preApplySourceTLS {
		entry := jsonMap(t, raw)
		if entry["field"] != "tls.cert_file" {
			continue
		}
		foundServerCert = true
		if got := entry["path"]; got != filepath.Join(sourceTLSDir, "es-server-cert.pem") {
			t.Fatalf("unexpected pre-apply tls.cert_file path %v", got)
		}
		if got := entry["mode"]; got != "0600" {
			t.Fatalf("unexpected pre-apply tls.cert_file mode %v", got)
		}
		if got := entry["size_bytes"]; got != float64(len("es-server-cert.pem\n")) {
			t.Fatalf("unexpected pre-apply tls.cert_file size %v", got)
		}
		if got := entry["owner"]; got == "" {
			t.Fatalf("expected non-empty pre-apply tls.cert_file owner")
		}
		if got := entry["group"]; got == "" {
			t.Fatalf("expected non-empty pre-apply tls.cert_file group")
		}
		if got := entry["sha256"]; len(fmt.Sprint(got)) != 64 {
			t.Fatalf("unexpected pre-apply tls.cert_file sha256 %v", got)
		}
	}
	if !foundServerCert {
		t.Fatal("missing pre-apply tls.cert_file entry")
	}
	rollbackNotes := jsonStringSlice(t, backup["rollback_notes"])
	if len(rollbackNotes) == 0 {
		t.Fatal("expected backup rollback notes")
	}
	if !slicesContain(rollbackNotes, "Restart es.service after restoring the pre-apply config/TLS posture.") {
		t.Fatalf("missing restart rollback note: %v", rollbackNotes)
	}

	validation := jsonMap(t, summary["validation"])
	localESHealth := jsonMap(t, validation["local_es_health"])
	if got := localESHealth["status"]; got != "pass" {
		t.Fatalf("unexpected local ES health status %v", got)
	}
	localESContract := jsonMap(t, validation["local_es_contract_probe"])
	if got := localESContract["status"]; got != "pass" {
		t.Fatalf("unexpected local ES contract status %v", got)
	}
	prepAccountNarrowness := jsonMap(t, validation["prep_account_narrowness"])
	if got := prepAccountNarrowness["status"]; got != "pass" {
		t.Fatalf("unexpected prep account narrowness status %v", got)
	}
	ownershipValidation := jsonMap(t, validation["ownership"])
	if got := ownershipValidation["status"]; got != "pass" {
		t.Fatalf("unexpected ownership validation status %v", got)
	}
	rewriteScope := jsonMap(t, validation["config_rewrite_scope"])
	if got := rewriteScope["status"]; got != "pass" {
		t.Fatalf("unexpected rewrite scope status %v", got)
	}
	if got := jsonStringSlice(t, rewriteScope["unexpected_paths"]); len(got) != 0 {
		t.Fatalf("expected no unexpected rewrite paths, got %v", got)
	}
	esPosture := jsonMap(t, validation["es_service_posture"])
	if got := esPosture["effective_user"]; got != "root(default)" {
		t.Fatalf("unexpected es posture %v", got)
	}
	agsPosture := jsonMap(t, validation["ags_service_posture"])
	if got := agsPosture["effective_user"]; got != "ags" {
		t.Fatalf("unexpected ags posture %v", got)
	}
	arsPosture := jsonMap(t, validation["ars_service_posture"])
	if got := arsPosture["effective_user"]; got != "ars" {
		t.Fatalf("unexpected ars posture %v", got)
	}
	egsPosture := jsonMap(t, validation["egs_service_posture"])
	if got := egsPosture["effective_user"]; got != "egs" {
		t.Fatalf("unexpected egs posture %v", got)
	}

	preserved := jsonMap(t, summary["preserved_remote_path"])
	directHTTPS := jsonMap(t, preserved["direct_https_mtls"])
	if got := directHTTPS["status"]; got != "inferred" {
		t.Fatalf("unexpected direct_https_mtls status %v", got)
	}
	if got := directHTTPS["value"]; got != true {
		t.Fatalf("unexpected direct_https_mtls value %v", got)
	}
	noBridge := jsonMap(t, preserved["no_bridge"])
	if got := noBridge["status"]; got != "operator_assertion" {
		t.Fatalf("unexpected no_bridge status %v", got)
	}
	noSharedFilesystem := jsonMap(t, preserved["no_shared_filesystem"])
	if got := noSharedFilesystem["status"]; got != "operator_assertion" {
		t.Fatalf("unexpected no_shared_filesystem status %v", got)
	}

	security := jsonMap(t, summary["security"])
	if got := security["ds_not_in_docker_group"]; got != "true" {
		t.Fatalf("unexpected ds_not_in_docker_group %v", got)
	}
	if got := security["passwordless_sudo_for_ds"]; got != "false" {
		t.Fatalf("unexpected passwordless_sudo_for_ds %v", got)
	}
	sharedUnixAccountModel := jsonMap(t, security["shared_unix_account_model_introduced"])
	if got := sharedUnixAccountModel["status"]; got != "derived" {
		t.Fatalf("unexpected shared_unix_account_model_introduced status %v", got)
	}
	if got := sharedUnixAccountModel["value"]; got != false {
		t.Fatalf("unexpected shared_unix_account_model_introduced value %v", got)
	}

	notClaimed := jsonMap(t, summary["not_claimed"])
	if got := notClaimed["es_de_root"]; got != "not_claimed" {
		t.Fatalf("unexpected es_de_root claim %v", got)
	}
	if got := notClaimed["staging_or_results_ownership_changes"]; got != "not_claimed" {
		t.Fatalf("unexpected staging/results claim %v", got)
	}
}

func TestRemoteAlphaESConfigTLSPrepCreatesBackupBeforeAccountMutations(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	esBinaryPath := filepath.Join(tmpDir, "fake-es")
	if err := os.WriteFile(esBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write es binary: %v", err)
	}
	agsBinaryPath := filepath.Join(tmpDir, "fake-ags")
	if err := os.WriteFile(agsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ags binary: %v", err)
	}
	arsBinaryPath := filepath.Join(tmpDir, "fake-ars")
	if err := os.WriteFile(arsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ars binary: %v", err)
	}
	egsBinaryPath := filepath.Join(tmpDir, "fake-egs")
	if err := os.WriteFile(egsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write egs binary: %v", err)
	}

	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.MkdirAll(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls dir: %v", err)
	}
	for _, name := range []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"es-client-cert.pem",
		"es-client-key.pem",
		"runtime-ca.pem",
		"combined-service-ca-bundle.pem",
		"operator-client-cert.pem",
		"operator-client-key.pem",
	} {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}

	esConfigPath := filepath.Join(tmpDir, "es.json")
	if err := os.WriteFile(esConfigPath, []byte(fmt.Sprintf(`{
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q
    },
    "execution_governance": {
      "base_url": "https://127.0.0.1:8443",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q
    }
  },
  "execution": {
    "results_root_dir": "/var/lib/execution-substrate/es-results",
    "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "staging_root_dir": "/var/lib/execution-substrate/es-staging"
  },
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8445
  },
  "tls": {
    "cert_file": %q,
    "client_ca_file": %q,
    "key_file": %q
  }
}
`,
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
	)), 0o600); err != nil {
		t.Fatalf("write es config: %v", err)
	}

	agsConfigPath := filepath.Join(tmpDir, "ags.json")
	if err := os.WriteFile(agsConfigPath, []byte(`{"http":{"bind_address":"10.0.0.10","port":8444}}`), 0o600); err != nil {
		t.Fatalf("write ags config: %v", err)
	}
	arsConfigPath := filepath.Join(tmpDir, "ars.json")
	if err := os.WriteFile(arsConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1","port":8442}}`), 0o600); err != nil {
		t.Fatalf("write ars config: %v", err)
	}
	egsConfigPath := filepath.Join(tmpDir, "egs.json")
	if err := os.WriteFile(egsConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1","port":8443}}`), 0o600); err != nil {
		t.Fatalf("write egs config: %v", err)
	}

	healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	if err := os.WriteFile(healthcheckEnvPath, []byte(strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}

	unitPath := filepath.Join(tmpDir, "es.service")
	if err := os.WriteFile(unitPath, []byte(fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", esBinaryPath, esConfigPath)), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	dedicatedTLSDir := filepath.Join(tmpDir, "es-tls")
	summaryPath := filepath.Join(tmpDir, "es-config-tls-prep-summary.json")
	backupRoot := filepath.Join(tmpDir, "backup-root")
	backupSentinelPath := filepath.Join(tmpDir, "backup-snapshot.ready")
	backupPathFile := filepath.Join(tmpDir, "backup-path.txt")
	mutationLogPath := filepath.Join(tmpDir, "mutation.log")
	backupTimestamp := "20260425T123500Z"
	prepAccountStatePath := filepath.Join(tmpDir, "prep-account-state.txt")
	if err := os.WriteFile(prepAccountStatePath, []byte("missing"), 0o600); err != nil {
		t.Fatalf("write prep-account-state: %v", err)
	}

	ownerships := map[string]string{
		esConfigPath:    fmt.Sprintf("root:es 640 %s", esConfigPath),
		dedicatedTLSDir: fmt.Sprintf("root:es 710 %s", dedicatedTLSDir),
		filepath.Join(dedicatedTLSDir, "es-server-cert.pem"):                   fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-cert.pem")),
		filepath.Join(dedicatedTLSDir, "es-server-key.pem"):                    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-key.pem")),
		filepath.Join(dedicatedTLSDir, "server-client-ca.pem"):                 fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "server-client-ca.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem"):    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem"):        fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem"): fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem"):  fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem")),
	}

	setupFakeESConfigTLSPrepCommands(t, fakeBin, unitPath, esConfigPath, esBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath, "es", "ds adm wheel", ownerships)

	output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+backupSentinelPath,
		"REMOTE_ALPHA_TEST_BACKUP_PATH_FILE="+backupPathFile,
		"REMOTE_ALPHA_TEST_BACKUP_TIMESTAMP="+backupTimestamp,
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+mutationLogPath,
		"REMOTE_ALPHA_TEST_PREP_ACCOUNT_STATE_FILE="+prepAccountStatePath,
	), esConfigTLSPrepExpectedSliceShell(esBinaryPath, esConfigPath, healthcheckEnvPath, unitPath, dedicatedTLSDir)+"remote_alpha_es_config_tls_prep_main")
	if err != nil {
		t.Fatalf("ES config/TLS prep helper with missing prep account failed: %v\n%s", err, output)
	}

	if _, err := os.Stat(backupSentinelPath); err != nil {
		t.Fatalf("expected backup sentinel %s: %v", backupSentinelPath, err)
	}
	backupPath := strings.TrimSpace(mustRead(t, backupPathFile))
	if !strings.HasPrefix(backupPath, backupRoot+string(os.PathSeparator)) {
		t.Fatalf("backup path %q should be under %q", backupPath, backupRoot)
	}

	mutationLog := strings.Split(strings.TrimSpace(mustRead(t, mutationLogPath)), "\n")
	if len(mutationLog) < 2 {
		t.Fatalf("expected mutation log entries, got %v", mutationLog)
	}
	if mutationLog[0] != "groupadd" {
		t.Fatalf("expected first mutation to be groupadd after backup, got %v", mutationLog)
	}
	if mutationLog[1] != "useradd" {
		t.Fatalf("expected second mutation to be useradd after backup, got %v", mutationLog)
	}

	summary := readJSONFile(t, summaryPath)
	backup := jsonMap(t, summary["backup"])
	preApplyPrepAccount := jsonMap(t, backup["pre_apply_prep_account"])
	if got := preApplyPrepAccount["user_exists"]; got != false {
		t.Fatalf("unexpected pre-apply missing user_exists %v", got)
	}
	if got := preApplyPrepAccount["group_exists"]; got != false {
		t.Fatalf("unexpected pre-apply missing group_exists %v", got)
	}
	rollbackNotes := jsonStringSlice(t, backup["rollback_notes"])
	expectedRollback := "The pre-apply snapshot recorded es:es as absent before apply; remove the dedicated prep account/group only if you are explicitly undoing this prep slice and no later step depends on it."
	if !slicesContain(rollbackNotes, expectedRollback) {
		t.Fatalf("missing rollback note %q in %v", expectedRollback, rollbackNotes)
	}
}

func TestRemoteAlphaESConfigTLSPrepCheckOnlyDoesNotMutateOrRestart(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	esBinaryPath := filepath.Join(tmpDir, "fake-es")
	if err := os.WriteFile(esBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write es binary: %v", err)
	}
	agsBinaryPath := filepath.Join(tmpDir, "fake-ags")
	if err := os.WriteFile(agsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ags binary: %v", err)
	}
	arsBinaryPath := filepath.Join(tmpDir, "fake-ars")
	if err := os.WriteFile(arsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ars binary: %v", err)
	}
	egsBinaryPath := filepath.Join(tmpDir, "fake-egs")
	if err := os.WriteFile(egsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write egs binary: %v", err)
	}

	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.MkdirAll(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls dir: %v", err)
	}
	for _, name := range []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"es-client-cert.pem",
		"es-client-key.pem",
		"runtime-ca.pem",
		"combined-service-ca-bundle.pem",
		"operator-client-cert.pem",
		"operator-client-key.pem",
	} {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}

	esConfigPath := filepath.Join(tmpDir, "es.json")
	originalConfig := fmt.Sprintf(`{
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q
    },
    "execution_governance": {
      "base_url": "https://127.0.0.1:8443",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q
    }
  },
  "execution": {
    "results_root_dir": "/var/lib/execution-substrate/es-results",
    "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "staging_root_dir": "/var/lib/execution-substrate/es-staging"
  },
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8445
  },
  "tls": {
    "cert_file": %q,
    "client_ca_file": %q,
    "key_file": %q
  }
}
`,
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
	)
	if err := os.WriteFile(esConfigPath, []byte(originalConfig), 0o600); err != nil {
		t.Fatalf("write es config: %v", err)
	}

	agsConfigPath := filepath.Join(tmpDir, "ags.json")
	if err := os.WriteFile(agsConfigPath, []byte(`{"http":{"bind_address":"10.0.0.10","port":8444}}`), 0o600); err != nil {
		t.Fatalf("write ags config: %v", err)
	}
	arsConfigPath := filepath.Join(tmpDir, "ars.json")
	if err := os.WriteFile(arsConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1","port":8442}}`), 0o600); err != nil {
		t.Fatalf("write ars config: %v", err)
	}
	egsConfigPath := filepath.Join(tmpDir, "egs.json")
	if err := os.WriteFile(egsConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1","port":8443}}`), 0o600); err != nil {
		t.Fatalf("write egs config: %v", err)
	}

	healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	if err := os.WriteFile(healthcheckEnvPath, []byte(strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}

	unitPath := filepath.Join(tmpDir, "es.service")
	if err := os.WriteFile(unitPath, []byte(fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", esBinaryPath, esConfigPath)), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	dedicatedTLSDir := filepath.Join(tmpDir, "es-tls")
	summaryPath := filepath.Join(tmpDir, "es-config-tls-prep-summary.json")
	backupRoot := filepath.Join(tmpDir, "backup-root")
	ownerships := map[string]string{
		esConfigPath: fmt.Sprintf("root:es 640 %s", esConfigPath),
	}

	setupFakeESConfigTLSPrepCommands(t, fakeBin, unitPath, esConfigPath, esBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath, "es", "ds adm wheel", ownerships)

	output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_FAKE_PREP_ACCOUNT_STATE=missing",
		"REMOTE_ALPHA_TEST_FORBID_MUTATIONS=true",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot,
	), esConfigTLSPrepExpectedSliceShell(esBinaryPath, esConfigPath, healthcheckEnvPath, unitPath, dedicatedTLSDir)+"remote_alpha_es_config_tls_prep_main --check-only")
	if err != nil {
		t.Fatalf("ES config/TLS prep check-only should succeed without mutations: %v\n%s", err, output)
	}

	if _, err := os.Stat(summaryPath); !os.IsNotExist(err) {
		t.Fatalf("check-only should not write apply summary path %s, err=%v", summaryPath, err)
	}
	if got := mustRead(t, esConfigPath); got != originalConfig {
		t.Fatalf("check-only mutated ES config:\nwant=%s\ngot=%s", originalConfig, got)
	}
	if _, err := os.Stat(dedicatedTLSDir); !os.IsNotExist(err) {
		t.Fatalf("check-only should not create dedicated TLS dir %s, err=%v", dedicatedTLSDir, err)
	}
	if _, err := os.Stat(backupRoot); !os.IsNotExist(err) {
		t.Fatalf("check-only should not create backup root %s, err=%v", backupRoot, err)
	}

	var report map[string]any
	if err := json.Unmarshal(output, &report); err != nil {
		t.Fatalf("check-only output should be JSON, got %q: %v", output, err)
	}

	mode := jsonMap(t, report["mode"])
	if got := mode["name"]; got != "check_only" {
		t.Fatalf("unexpected mode name %v", got)
	}
	if got := mode["non_mutating"]; got != true {
		t.Fatalf("expected non-mutating mode, got %v", got)
	}
	if got := mode["output"]; got != "stdout_json" {
		t.Fatalf("unexpected mode output %v", got)
	}

	plan := jsonMap(t, report["plan"])
	prepAccount := jsonMap(t, plan["prep_account"])
	if got := prepAccount["user_exists"]; got != false {
		t.Fatalf("expected missing prep user, got %v", got)
	}
	if got := prepAccount["group_exists"]; got != false {
		t.Fatalf("expected missing prep group, got %v", got)
	}
	if got := prepAccount["would_create_user"]; got != true {
		t.Fatalf("expected check-only plan to create prep user, got %v", got)
	}
	if got := prepAccount["would_create_group"]; got != true {
		t.Fatalf("expected check-only plan to create prep group, got %v", got)
	}
	if got := prepAccount["apply_ready"]; got != true {
		t.Fatalf("expected check-only plan to remain apply-ready, got %v", got)
	}
	if got := prepAccount["blocker"]; got != false {
		t.Fatalf("expected no prep-account blocker, got %v", got)
	}
	if got := plan["service_identity_would_remain_root_default"]; got != true {
		t.Fatalf("expected ES service identity to remain root(default), got %v", got)
	}
	if got := plan["restart_required_in_apply_mode"]; got != true {
		t.Fatalf("expected restart to be required in apply mode, got %v", got)
	}

	pathsRead := jsonStringSlice(t, plan["paths_read"])
	for _, expected := range []string{
		esBinaryPath,
		esConfigPath,
		healthcheckEnvPath,
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
	} {
		if !slicesContain(pathsRead, expected) {
			t.Fatalf("paths_read missing %q: %v", expected, pathsRead)
		}
	}

	pathsWritten := jsonStringSlice(t, plan["paths_written"])
	for _, expected := range []string{
		esConfigPath,
		dedicatedTLSDir,
		filepath.Join(dedicatedTLSDir, "es-server-cert.pem"),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem"),
		filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem"),
		summaryPath,
	} {
		if !slicesContain(pathsWritten, expected) {
			t.Fatalf("paths_written missing %q: %v", expected, pathsWritten)
		}
	}

	ownershipChanges, ok := plan["ownership_changes"].([]any)
	if !ok {
		t.Fatalf("ownership_changes has unexpected type %T", plan["ownership_changes"])
	}
	if len(ownershipChanges) == 0 {
		t.Fatal("ownership_changes should not be empty")
	}
	dedicatedDirPlanned := false
	for _, raw := range ownershipChanges {
		change := jsonMap(t, raw)
		if change["path"] != dedicatedTLSDir {
			continue
		}
		dedicatedDirPlanned = true
		if got := change["planned_owner"]; got != "root:es" {
			t.Fatalf("unexpected planned owner for dedicated TLS dir %v", got)
		}
		if got := change["planned_mode"]; got != "0710" {
			t.Fatalf("unexpected planned mode for dedicated TLS dir %v", got)
		}
		if got := change["change_required"]; got != true {
			t.Fatalf("expected dedicated TLS dir change_required, got %v", got)
		}
	}
	if !dedicatedDirPlanned {
		t.Fatalf("ownership_changes missing dedicated TLS dir plan: %v", ownershipChanges)
	}

	validation := jsonMap(t, report["validation"])
	if got := jsonMap(t, validation["ownership"])["status"]; got != "needs_change" {
		t.Fatalf("expected ownership inspection to show needs_change, got %v", got)
	}

	result := jsonMap(t, report["result"])
	if got := result["status"]; got != "pass" {
		t.Fatalf("unexpected check-only result status %v", got)
	}
	if got := result["ok"]; got != true {
		t.Fatalf("expected check-only result ok=true, got %v", got)
	}
	if got := result["non_mutating"]; got != true {
		t.Fatalf("expected check-only result to be non-mutating, got %v", got)
	}
}

func TestRemoteAlphaESConfigTLSPrepRejectsPreexistingBroadPrepAccount(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	esBinaryPath := filepath.Join(tmpDir, "fake-es")
	if err := os.WriteFile(esBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write es binary: %v", err)
	}
	agsBinaryPath := filepath.Join(tmpDir, "fake-ags")
	if err := os.WriteFile(agsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ags binary: %v", err)
	}
	arsBinaryPath := filepath.Join(tmpDir, "fake-ars")
	if err := os.WriteFile(arsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ars binary: %v", err)
	}
	egsBinaryPath := filepath.Join(tmpDir, "fake-egs")
	if err := os.WriteFile(egsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write egs binary: %v", err)
	}

	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.MkdirAll(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls dir: %v", err)
	}
	for _, name := range []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"es-client-cert.pem",
		"es-client-key.pem",
		"runtime-ca.pem",
		"combined-service-ca-bundle.pem",
		"operator-client-cert.pem",
		"operator-client-key.pem",
	} {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}

	esConfigPath := filepath.Join(tmpDir, "es.json")
	if err := os.WriteFile(esConfigPath, []byte(fmt.Sprintf(`{
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q
    },
    "execution_governance": {
      "base_url": "https://127.0.0.1:8443",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q
    }
  },
  "execution": {
    "results_root_dir": "/var/lib/execution-substrate/es-results",
    "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "staging_root_dir": "/var/lib/execution-substrate/es-staging"
  },
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8445
  },
  "tls": {
    "cert_file": %q,
    "client_ca_file": %q,
    "key_file": %q
  }
}
`,
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
	)), 0o600); err != nil {
		t.Fatalf("write es config: %v", err)
	}

	agsConfigPath := filepath.Join(tmpDir, "ags.json")
	if err := os.WriteFile(agsConfigPath, []byte(`{"http":{"bind_address":"10.0.0.10","port":8444}}`), 0o600); err != nil {
		t.Fatalf("write ags config: %v", err)
	}
	arsConfigPath := filepath.Join(tmpDir, "ars.json")
	if err := os.WriteFile(arsConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1","port":8442}}`), 0o600); err != nil {
		t.Fatalf("write ars config: %v", err)
	}
	egsConfigPath := filepath.Join(tmpDir, "egs.json")
	if err := os.WriteFile(egsConfigPath, []byte(`{"http":{"bind_address":"127.0.0.1","port":8443}}`), 0o600); err != nil {
		t.Fatalf("write egs config: %v", err)
	}
	healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	if err := os.WriteFile(healthcheckEnvPath, []byte(strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}
	unitPath := filepath.Join(tmpDir, "es.service")
	if err := os.WriteFile(unitPath, []byte(fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", esBinaryPath, esConfigPath)), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	dedicatedTLSDir := filepath.Join(tmpDir, "es-tls")
	summaryPath := filepath.Join(tmpDir, "es-config-tls-prep-summary.json")
	ownerships := map[string]string{
		esConfigPath:    fmt.Sprintf("root:es 640 %s", esConfigPath),
		dedicatedTLSDir: fmt.Sprintf("root:es 710 %s", dedicatedTLSDir),
		filepath.Join(dedicatedTLSDir, "es-server-cert.pem"):                   fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-cert.pem")),
		filepath.Join(dedicatedTLSDir, "es-server-key.pem"):                    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-key.pem")),
		filepath.Join(dedicatedTLSDir, "server-client-ca.pem"):                 fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "server-client-ca.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem"):    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem"):        fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem"): fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem"):  fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem")),
	}

	setupFakeESConfigTLSPrepCommands(t, fakeBin, unitPath, esConfigPath, esBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath, "es docker", "ds adm wheel", ownerships)

	output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
	), esConfigTLSPrepExpectedSliceShell(esBinaryPath, esConfigPath, healthcheckEnvPath, unitPath, dedicatedTLSDir)+"remote_alpha_es_config_tls_prep_main")
	if err == nil {
		t.Fatalf("expected broad pre-existing prep account rejection, got success\n%s", output)
	}
	if !strings.Contains(string(output), "supplementary groups present: docker") {
		t.Fatalf("expected supplementary group rejection, got %q", output)
	}
}

func TestRemoteAlphaESConfigTLSPrepRecordsDSSecurityWarningsWithoutFailing(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	esBinaryPath := filepath.Join(tmpDir, "fake-es")
	if err := os.WriteFile(esBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write es binary: %v", err)
	}
	agsBinaryPath := filepath.Join(tmpDir, "fake-ags")
	if err := os.WriteFile(agsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ags binary: %v", err)
	}
	arsBinaryPath := filepath.Join(tmpDir, "fake-ars")
	if err := os.WriteFile(arsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write ars binary: %v", err)
	}
	egsBinaryPath := filepath.Join(tmpDir, "fake-egs")
	if err := os.WriteFile(egsBinaryPath, []byte("binary"), 0o755); err != nil {
		t.Fatalf("write egs binary: %v", err)
	}

	sourceTLSDir := filepath.Join(tmpDir, "tls")
	if err := os.MkdirAll(sourceTLSDir, 0o755); err != nil {
		t.Fatalf("mkdir source tls dir: %v", err)
	}
	for _, name := range []string{
		"es-server-cert.pem",
		"es-server-key.pem",
		"es-client-cert.pem",
		"es-client-key.pem",
		"runtime-ca.pem",
		"combined-service-ca-bundle.pem",
		"operator-client-cert.pem",
		"operator-client-key.pem",
	} {
		if err := os.WriteFile(filepath.Join(sourceTLSDir, name), []byte(name+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", name, err)
		}
	}

	esConfigPath := filepath.Join(tmpDir, "es.json")
	if err := os.WriteFile(esConfigPath, []byte(fmt.Sprintf(`{
  "authorization": {
    "allowed_spiffe_path_prefixes": [
      "operator/local"
    ]
  },
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://127.0.0.1:8442",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.artifact-registry.internal",
      "timeout_seconds": 5
    },
    "execution_governance": {
      "base_url": "https://127.0.0.1:8443",
      "client_cert_file": %q,
      "client_key_file": %q,
      "root_ca_file": %q,
      "server_name": "server.execution-governance.internal",
      "timeout_seconds": 5
    }
  },
  "execution": {
    "base_image": "alpine:3.20",
    "results_root_dir": "/var/lib/execution-substrate/es-results",
    "runtime_support_binary": "/usr/local/bin/es-runtime-support",
    "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "staging_root_dir": "/var/lib/execution-substrate/es-staging"
  },
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8445
  },
  "nomad": {
    "base_url": "http://127.0.0.1:4646",
    "datacenter": "dc1",
    "timeout_seconds": 5
  },
  "runtime_config": {
    "workload_zone_vault_config_ref": {
      "digest": "sha256:test-workload-zone-config"
    }
  },
  "security": {
    "bootstrap_issuer_common_name": "Bootstrap Root CA Example"
  },
  "tls": {
    "cert_file": %q,
    "client_ca_file": %q,
    "key_file": %q
  },
  "verification": {
    "derivation_attestation": {
      "algorithm": "ed25519",
      "key_id": "ags-key-1",
      "public_key_hex": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    },
    "provenance": {
      "algorithm": "ed25519",
      "key_id": "ags-key-1",
      "public_key_hex": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    },
    "trust_model": {
      "algorithm": "ed25519",
      "key_id": "egs-key-1",
      "public_key_hex": "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
    },
    "workload_identity_binding": {
      "algorithm": "ed25519",
      "key_id": "ags-key-1",
      "public_key_hex": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    }
  },
  "workload_vault_auth": {
    "default_mode": "vault_identity_jwt"
  }
}
`,
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-client-cert.pem"),
		filepath.Join(sourceTLSDir, "es-client-key.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-cert.pem"),
		filepath.Join(sourceTLSDir, "runtime-ca.pem"),
		filepath.Join(sourceTLSDir, "es-server-key.pem"),
	)), 0o600); err != nil {
		t.Fatalf("write es config: %v", err)
	}

	agsConfigPath := filepath.Join(tmpDir, "ags.json")
	if err := os.WriteFile(agsConfigPath, []byte(`{
  "http": {
    "bind_address": "10.0.0.10",
    "port": 8444
  }
}
`), 0o600); err != nil {
		t.Fatalf("write ags config: %v", err)
	}

	arsConfigPath := filepath.Join(tmpDir, "ars.json")
	if err := os.WriteFile(arsConfigPath, []byte(`{
  "http": {
    "bind_address": "127.0.0.1",
    "port": 8442
  }
}
`), 0o600); err != nil {
		t.Fatalf("write ars config: %v", err)
	}

	egsConfigPath := filepath.Join(tmpDir, "egs.json")
	if err := os.WriteFile(egsConfigPath, []byte(`{
  "http": {
    "bind_address": "127.0.0.1",
    "port": 8443
  }
}
`), 0o600); err != nil {
		t.Fatalf("write egs config: %v", err)
	}

	healthcheckEnvPath := filepath.Join(tmpDir, "healthcheck.env")
	if err := os.WriteFile(healthcheckEnvPath, []byte(strings.Join([]string{
		"CA_CERT=" + filepath.Join(sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}

	unitPath := filepath.Join(tmpDir, "es.service")
	if err := os.WriteFile(unitPath, []byte(fmt.Sprintf(`[Unit]
Description=Execution Substrate Execution Service

[Service]
ExecStart=%s -config %s
`, esBinaryPath, esConfigPath)), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	dedicatedTLSDir := filepath.Join(tmpDir, "es-tls")
	summaryPath := filepath.Join(tmpDir, "es-config-tls-prep-summary.json")

	ownerships := map[string]string{
		esConfigPath:    fmt.Sprintf("root:es 640 %s", esConfigPath),
		dedicatedTLSDir: fmt.Sprintf("root:es 710 %s", dedicatedTLSDir),
		filepath.Join(dedicatedTLSDir, "es-server-cert.pem"):                   fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-cert.pem")),
		filepath.Join(dedicatedTLSDir, "es-server-key.pem"):                    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "es-server-key.pem")),
		filepath.Join(dedicatedTLSDir, "server-client-ca.pem"):                 fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "server-client-ca.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem"):    fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem"):        fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "artifact-registry-root-ca.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem"): fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-cert.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem"):  fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-client-key.pem")),
		filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem"):     fmt.Sprintf("root:es 640 %s", filepath.Join(dedicatedTLSDir, "execution-governance-root-ca.pem")),
	}

	setupFakeESConfigTLSPrepCommands(t, fakeBin, unitPath, esConfigPath, esBinaryPath, agsBinaryPath, agsConfigPath, arsBinaryPath, arsConfigPath, egsBinaryPath, egsConfigPath, "es", "ds adm wheel docker", ownerships)

	backupRoot := filepath.Join(tmpDir, "backup-root")
	output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=true",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot,
	), esConfigTLSPrepExpectedSliceShell(esBinaryPath, esConfigPath, healthcheckEnvPath, unitPath, dedicatedTLSDir)+"remote_alpha_es_config_tls_prep_main")
	if err != nil {
		t.Fatalf("ES config/TLS prep helper should record ds security warnings without failing: %v\n%s", err, output)
	}
	// The apply's one pre-apply backup lands in the test's own folder, not in
	// the host's /var/tmp/execution-substrate-remote-alpha.
	backups, err := os.ReadDir(backupRoot)
	if err != nil {
		t.Fatalf("read backup root: %v", err)
	}
	if len(backups) != 1 || !backups[0].IsDir() || !strings.HasPrefix(backups[0].Name(), "es-config-tls-prep-") {
		t.Fatalf("backup root %s holds %v, want one es-config-tls-prep-* folder", backupRoot, backups)
	}
	for _, name := range []string{"es.json", "pre-apply-snapshot.json"} {
		if _, err := os.Stat(filepath.Join(backupRoot, backups[0].Name(), name)); err != nil {
			t.Fatalf("backup folder lacks %s: %v", name, err)
		}
	}

	if got := strings.TrimSpace(string(output)); got != summaryPath {
		t.Fatalf("unexpected summary path output %q", got)
	}

	summary := readJSONFile(t, summaryPath)
	security := jsonMap(t, summary["security"])
	if got := security["ds_not_in_docker_group"]; got != "false" {
		t.Fatalf("unexpected ds_not_in_docker_group %v", got)
	}
	if got := security["passwordless_sudo_for_ds"]; got != "true" {
		t.Fatalf("unexpected passwordless_sudo_for_ds %v", got)
	}

	validation := jsonMap(t, summary["validation"])
	if got := jsonMap(t, validation["prep_account_narrowness"])["status"]; got != "pass" {
		t.Fatalf("unexpected prep account narrowness status %v", got)
	}
	if got := jsonMap(t, validation["config_rewrite_scope"])["status"]; got != "pass" {
		t.Fatalf("unexpected rewrite scope status %v", got)
	}
	if got := jsonMap(t, validation["es_service_posture"])["effective_user"]; got != "root(default)" {
		t.Fatalf("unexpected es posture %v", got)
	}
}

// A backup needs the config's copy and the snapshot that describes it. The step
// fails without either, so that the caller doesn't go on to change the config,
// and says only of a whole backup that there is one.
func TestRemoteAlphaESConfigTLSPrepBackupFailsUnlessItIsWhole(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// before runs ahead of the step.
		before string
		whole  bool
		// says is what the step says when only the sync to disk fails.
		says string
	}{
		{name: "whole", whole: true, before: `sync() { echo "synced $* $(ls "$3" | wc -l)"; [ "$(uname)" != Linux ] || command sync "$@"; }`},
		{name: "not on disk", before: `sync() { return 1; }`, says: " cannot be synced to disk; es.json and the TLS files were not changed\n"},
		{name: "no copy of the config", before: `remote_alpha_es_config_tls_prep_capture_config_copy() { echo partial >"$2"; return 1; }`},
		{name: "a TLS file that the snapshot cannot describe", before: `rm "${tmp}/tls-file"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			runtimeMeta := map[string]any{}
			for _, helper := range serviceFileHelpers {
				if helper.prefix == "remote_alpha_es_config_tls_prep" {
					for _, file := range helper.files {
						setJSONField(runtimeMeta, file.metaField, filepath.Join(tmpDir, "tls-file"))
					}
				}
			}
			writeJSONFile(t, filepath.Join(tmpDir, "runtime.json"), runtimeMeta)
			writeFile(t, filepath.Join(tmpDir, "tls-file"), []byte("certificate\n"), 0o600)
			writeFile(t, filepath.Join(tmpDir, "es.json"), []byte("{}\n"), 0o600)
			backupRoot := filepath.Join(tmpDir, "backup-root")
			output, err := runSourcedESConfigTLSPrepHelper(t, append(os.Environ(), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot), fmt.Sprintf(`
tmp=%q
remote_alpha_es_config_tls_prep_defaults
%s
remote_alpha_es_config_tls_prep_create_backup_snapshot "${tmp}/backup.json" "${tmp}/runtime.json" "${tmp}/es.json" "${tmp}/es.json" "${tmp}/es.json" || exit 7
`, tmpDir, tc.before))
			var exit *exec.ExitError
			if tc.whole && err != nil || !tc.whole && (!errors.As(err, &exit) || exit.ExitCode() != 7) {
				t.Fatalf("%v, want success: %v, and exit status 7 otherwise\n%s", err, tc.whole, output)
			}
			if tc.says != "" {
				if !strings.Contains(string(output), tc.says) {
					t.Errorf("the step says %q, want %q", output, tc.says)
				}
				return
			}
			if _, err := os.Lstat(filepath.Join(tmpDir, "backup.json")); os.IsNotExist(err) == tc.whole {
				t.Errorf("the step says that there is a backup: %v (%v), want %v", !os.IsNotExist(err), err, tc.whole)
			}
			manifests, err := filepath.Glob(filepath.Join(backupRoot, "*", "pre-apply-snapshot.json"))
			if err != nil || (len(manifests) == 1) != tc.whole {
				t.Errorf("the step wrote the snapshots %q (%v)", manifests, err)
			}
			if tc.whole {
				if got, want := strings.Join(strings.Fields(string(output)), " "), fmt.Sprintf("synced -f -- %s 2", filepath.Dir(manifests[0])); got != want {
					t.Errorf("synced to disk %q, want the folder with the copy and the snapshot, %q", got, want)
				}
			}
		})
	}
}

// Every run through runSourcedESConfigTLSPrepHelper backs up into a folder
// of the test's own: a run that names no backup root gets one under
// t.TempDir(), and a run that names one keeps it.
func TestRemoteAlphaESConfigTLSPrepTestRunsKeepBackupsOutOfTheHostFolder(t *testing.T) {
	t.Parallel()

	const printBackupRoot = `remote_alpha_es_config_tls_prep_defaults
printf '%s\n%s' "${remote_alpha_es_config_tls_prep_backup_root_dir_default}" "${remote_alpha_es_config_tls_prep_backup_root_dir}"`
	tmpDir := t.TempDir()
	env := slices.DeleteFunc(envWithPath(tmpDir), func(entry string) bool {
		return strings.HasPrefix(entry, "REMOTE_ALPHA_TEST_BACKUP_ROOT=")
	})
	output, err := runSourcedESConfigTLSPrepHelper(t, env, printBackupRoot)
	if err != nil {
		t.Fatalf("print the backup root: %v\n%s", err, output)
	}
	hostDefault, root, ok := strings.Cut(string(output), "\n")
	if !ok || hostDefault != "/var/tmp/execution-substrate-remote-alpha" {
		t.Fatalf("helper output %q, want the host default /var/tmp/execution-substrate-remote-alpha on its first line", output)
	}
	if !filepath.IsAbs(root) || filepath.Base(root) != "backup-root" || !strings.HasPrefix(root, os.TempDir()+string(os.PathSeparator)) {
		t.Fatalf("a run that names no backup root backs up into %q, want a backup-root folder under %s", root, os.TempDir())
	}
	if info, err := os.Stat(filepath.Dir(root)); err != nil || !info.IsDir() {
		t.Fatalf("the backup root's parent %s is not a folder of the test: %v", filepath.Dir(root), err)
	}
	// The default is the running test's own folder, not one that tests
	// share: it is gone once the test that ran the helper has ended.
	var subtestRoot string
	t.Run("default root goes with its test", func(t *testing.T) {
		output, err := runSourcedESConfigTLSPrepHelper(t, env, printBackupRoot)
		if err != nil {
			t.Fatalf("print the backup root: %v\n%s", err, output)
		}
		_, subtestRoot, _ = strings.Cut(string(output), "\n")
	})
	if !filepath.IsAbs(subtestRoot) {
		t.Fatalf("the subtest's run printed backup root %q, want an absolute folder", subtestRoot)
	}
	if _, err := os.Lstat(filepath.Dir(subtestRoot)); !os.IsNotExist(err) {
		t.Fatalf("a run that names no backup root backs up under %s, which outlives the test that ran it (%v)", filepath.Dir(subtestRoot), err)
	}

	named := filepath.Join(tmpDir, "named-backup-root")
	output, err = runSourcedESConfigTLSPrepHelper(t, append(env, "REMOTE_ALPHA_TEST_BACKUP_ROOT="+named), printBackupRoot)
	if err != nil {
		t.Fatalf("print the named backup root: %v\n%s", err, output)
	}
	if _, root, _ := strings.Cut(string(output), "\n"); root != named {
		t.Fatalf("a run that names backup root %s backs up into %q", named, root)
	}
}

func TestRemoteAlphaESConfigTLSPrepRejectsSliceOverrideEnv(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		env      string
		snippet  string
		wantLine string
	}{
		{
			name:     "service name",
			env:      "REMOTE_ALPHA_SERVICE_NAME=other",
			snippet:  "REMOTE_ALPHA_SERVICE_NAME",
			wantLine: "remote alpha ES config/TLS prep does not accept REMOTE_ALPHA_SERVICE_NAME: it always uses es (got other)",
		},
		{
			name:    "prep user",
			env:     "REMOTE_ALPHA_PREP_USER=root",
			snippet: "REMOTE_ALPHA_PREP_USER",
		},
		{
			name:    "prep group",
			env:     "REMOTE_ALPHA_PREP_GROUP=root",
			snippet: "REMOTE_ALPHA_PREP_GROUP",
		},
		{
			name:    "binary path",
			env:     "REMOTE_ALPHA_BINARY_PATH=/tmp/not-es",
			snippet: "REMOTE_ALPHA_BINARY_PATH",
		},
		{
			name:    "config path",
			env:     "REMOTE_ALPHA_CONFIG_PATH=/tmp/not-es.json",
			snippet: "REMOTE_ALPHA_CONFIG_PATH",
		},
		{
			name:    "healthcheck env path",
			env:     "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/tmp/not-healthcheck.env",
			snippet: "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH",
		},
		{
			name:    "service unit path",
			env:     "REMOTE_ALPHA_SERVICE_UNIT_PATH=/tmp/not-es.service",
			snippet: "REMOTE_ALPHA_SERVICE_UNIT_PATH",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}

			output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin, tc.env), "remote_alpha_es_config_tls_prep_main")
			if err == nil {
				t.Fatalf("expected slice override rejection for %s, got success\n%s", tc.name, output)
			}
			if !strings.Contains(string(output), tc.snippet) {
				t.Fatalf("expected output to mention %q, got %q", tc.snippet, output)
			}
			if tc.wantLine != "" {
				if got := strings.TrimSpace(string(output)); got != tc.wantLine {
					t.Fatalf("expected output line %q, got %q", tc.wantLine, got)
				}
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRejectsSliceOverrideFlags(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		body     string
		snippet  string
		wantLine string
	}{
		{
			name:     "service name",
			body:     "remote_alpha_es_config_tls_prep_main --service-name other",
			snippet:  "--service-name",
			wantLine: "remote alpha ES config/TLS prep does not accept --service-name: it always uses the value in this repository",
		},
		{
			name:    "prep user",
			body:    "remote_alpha_es_config_tls_prep_main --prep-user root",
			snippet: "--prep-user",
		},
		{
			name:    "prep group",
			body:    "remote_alpha_es_config_tls_prep_main --prep-group root",
			snippet: "--prep-group",
		},
		{
			name:    "binary path",
			body:    "remote_alpha_es_config_tls_prep_main --binary-path /tmp/not-es",
			snippet: "--binary-path",
		},
		{
			name:    "config path",
			body:    "remote_alpha_es_config_tls_prep_main --config-path /tmp/not-es.json",
			snippet: "--config-path",
		},
		{
			name:    "healthcheck env path",
			body:    "remote_alpha_es_config_tls_prep_main --healthcheck-env-path /tmp/not-healthcheck.env",
			snippet: "--healthcheck-env-path",
		},
		{
			name:    "service unit path",
			body:    "remote_alpha_es_config_tls_prep_main --service-unit-path /tmp/not-es.service",
			snippet: "--service-unit-path",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}

			output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin), tc.body)
			if err == nil {
				t.Fatalf("expected slice flag rejection for %s, got success\n%s", tc.name, output)
			}
			if !strings.Contains(string(output), tc.snippet) {
				t.Fatalf("expected output to mention %q, got %q", tc.snippet, output)
			}
			if tc.wantLine != "" {
				if got := strings.TrimSpace(string(output)); got != tc.wantLine {
					t.Fatalf("expected output line %q, got %q", tc.wantLine, got)
				}
			}
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepRequiresRoot(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}

	writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ]; then
  echo 1000
  exit 0
fi
exec /usr/bin/id "$@"
`)

	output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin), "remote_alpha_es_config_tls_prep_require_root")
	if err == nil {
		t.Fatalf("expected root requirement failure, got success\n%s", output)
	}
	if !strings.Contains(string(output), "must run as root") {
		t.Fatalf("expected root failure message, got %q", output)
	}
}

func TestRemoteAlphaESConfigTLSPrepHealthProbeRequiresStatus200(t *testing.T) {
	t.Parallel()

	for _, tc := range healthProbeStatusCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeHealthProbeCurlStandIn(t, fakeBin)
			healthEnvMetaPath := filepath.Join(tmpDir, "health-env-meta.json")
			writeHealthEnvMeta(t, healthEnvMetaPath, tmpDir)

			output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin, healthProbeCaseEnv(tc)...), fmt.Sprintf(
				"remote_alpha_es_config_tls_prep_health_probe_meta %q %q %q %q %q || exit $?",
				"https://10.0.0.10:8445/health",
				healthEnvMetaPath,
				filepath.Join(tmpDir, "health.out"),
				filepath.Join(tmpDir, "health.err"),
				"artifact_registry",
			))
			checkHealthProbeStatusCase(t, tc, output, err)
		})
	}
}

func TestRemoteAlphaESConfigTLSPrepEveryCurlCallHasTheTimeLimits(t *testing.T) {
	t.Parallel()

	const script = "scripts/internal/remote_alpha_prepare_es_config_tls.sh"
	const connectName = "remote_alpha_es_config_tls_prep_curl_connect_timeout_seconds"
	const maxName = "remote_alpha_es_config_tls_prep_curl_max_time_seconds"
	requireScriptCurlLimitConstants(t, script, connectName, maxName)
	requireEveryCurlCallHasTheTimeLimits(t, script,
		`--connect-timeout "${`+connectName+`}"`,
		`--max-time "${`+maxName+`}"`)
}

func TestRemoteAlphaESConfigTLSPrepCurlCallsPassTheTimeLimits(t *testing.T) {
	t.Parallel()

	logPath := filepath.Join(t.TempDir(), "curl-args.log")
	runESConfigTLSPrepWith(t, "", false, esConfigTLSPrepRunOption{
		extraEnv: []string{"REMOTE_ALPHA_TEST_CURL_ARGS_LOG_PATH=" + logPath},
		check: func(t *testing.T, _ string, output []byte, err error) {
			calls := curlCallsFromLog(t, logPath)
			for _, tc := range []struct {
				name  string
				match func([]string) bool
			}{
				{"health", func(args []string) bool { return strings.HasSuffix(curlCallURL(args), "/health") }},
				{"contract", func(args []string) bool {
					return strings.HasSuffix(curlCallURL(args), "/v1/executions:contract")
				}},
			} {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					matched := curlCallsMatching(calls, tc.match)
					if len(matched) != 1 {
						t.Fatalf("%s: found %d matching curl calls in %q", tc.name, len(matched), calls)
					}
					requireCurlTimeLimits(t, matched[0])
				})
			}
			if err != nil && !t.Failed() {
				t.Fatalf("ES config/TLS prep helper failed with its limits in place: %v\n%s", err, output)
			}
		},
	})
}

func TestRemoteAlphaESConfigTLSPrepCurlTimeoutsFailTheCheck(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		url           string
		validationKey string
	}{
		{"health", "https://10.0.0.10:8445/health", "local_es_health"},
		{"contract", "https://10.0.0.10:8445/v1/executions:contract", "local_es_contract_probe"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runESConfigTLSPrepWith(t, "", false, esConfigTLSPrepRunOption{
				extraEnv: []string{"REMOTE_ALPHA_TEST_CURL_TIMEOUT_URL=" + tc.url},
				check: func(t *testing.T, summaryPath string, output []byte, err error) {
					if err == nil {
						t.Fatalf("%s timed out but the check passed\n%s", tc.name, output)
					}
					exitErr, ok := err.(*exec.ExitError)
					if !ok || exitErr.ExitCode() != 1 {
						t.Fatalf("%s: exit error %v, want status 1\n%s", tc.name, err, output)
					}
					if !strings.Contains(string(output), "remote alpha ES config/TLS prep finished with validation failures; see "+summaryPath+"\n") {
						t.Fatalf("%s: output does not name the failed summary %s:\n%s", tc.name, summaryPath, output)
					}
					summary := readJSONFile(t, summaryPath)
					validation := jsonMap(t, summary["validation"])
					check := jsonMap(t, validation[tc.validationKey])
					if check["status"] != "fail" {
						t.Fatalf("%s: summary status %v, want fail", tc.name, check["status"])
					}
					if got := fmt.Sprint(check["error"]); !strings.Contains(got, serviceConfigCurlTimeoutText) {
						t.Fatalf("%s: summary error %q does not hold %q", tc.name, got, serviceConfigCurlTimeoutText)
					}
				},
			})
		})
	}
}
