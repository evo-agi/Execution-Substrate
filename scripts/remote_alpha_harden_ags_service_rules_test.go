package scripts_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the rules of scripts/internal/remote_alpha_harden_ags_service.sh
// that the existing tests of that helper do not hold.

type AGSHardeningRulesService struct {
	User         string
	Group        string
	ActiveState  string
	SubState     string
	FragmentPath string
	ExecStart    string
	Enabled      bool
}

type AGSHardeningRulesFixture struct {
	t                  *testing.T
	root               string
	fakeBin            string
	logPath            string
	tmpDir             string
	statePath          string
	binaryPath         string
	configPath         string
	healthcheckEnvPath string
	unitPath           string
	dropInDir          string
	dropInPath         string
	summaryDir         string
	summaryPath        string
	tlsDir             string
	tlsCert            string
	tlsKey             string
	tlsCA              string
	arsCert            string
	arsKey             string
	arsCA              string
	operatorCert       string
	operatorKey        string
	serviceUser        string
	serviceGroup       string
	services           map[string]AGSHardeningRulesService
	healthStatus       string
	healthBody         string
	publishStatus      string
	publishBody        string
	healthMetaStatus   string
	publishMetaStatus  string
	dockerGroups       string
	groupExists        bool
	userExists         bool
	userPrimaryGroup   string
	daemonReloadFail   bool
	enableFail         bool
	restartFail        bool
	groupAddFail       bool
	userAddFail        bool
	chmodFailPath      string
	chmodFailMessage   string
	swapSummaryDir     bool
	summaryMoved       string
	victimDir          string
	idRoot             string
}

func AGSHardeningRulesShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func AGSHardeningRulesScript(template string, replacements ...string) string {
	return strings.NewReplacer(replacements...).Replace(template)
}

var AGSHardeningRulesSharedOnce sync.Once
var AGSHardeningRulesSharedErr error
var AGSHardeningRulesSharedDir string
var AGSHardeningRulesSharedDispatcher string

func AGSHardeningRulesSharedBin(t *testing.T) string {
	t.Helper()
	AGSHardeningRulesSharedOnce.Do(func() {
		dir := os.Getenv("AGSHARDENING_RULES_SHARED_BIN")
		if dir == "" {
			var err error
			dir, err = os.MkdirTemp("", "ags-hardening-rules-commands-")
			if err != nil {
				AGSHardeningRulesSharedErr = err
				return
			}
		} else if err := os.MkdirAll(dir, 0o755); err != nil {
			AGSHardeningRulesSharedErr = err
			return
		}
		realPython, err := exec.LookPath("python3")
		if err != nil {
			AGSHardeningRulesSharedErr = err
			return
		}
		realChmod, err := exec.LookPath("chmod")
		if err != nil {
			AGSHardeningRulesSharedErr = err
			return
		}
		realMkdir, err := exec.LookPath("mkdir")
		if err != nil {
			AGSHardeningRulesSharedErr = err
			return
		}
		dispatcher := filepath.Join(dir, "ags-hardening-rules-command")
		script := AGSHardeningRulesScript(AGSHardeningRulesDispatcherBody,
			"{{REAL_PYTHON}}", AGSHardeningRulesShellQuote(realPython),
			"{{REAL_CHMOD}}", AGSHardeningRulesShellQuote(realChmod),
			"{{REAL_MKDIR}}", AGSHardeningRulesShellQuote(realMkdir),
		)
		existing, readErr := os.ReadFile(dispatcher)
		if readErr != nil || string(existing) != script {
			if err := os.WriteFile(dispatcher, []byte(script), 0o755); err != nil {
				AGSHardeningRulesSharedErr = err
				return
			}
		}
		for _, name := range []string{
			"id", "getent", "groupadd", "useradd", "chown", "chmod",
			"systemctl", "curl", "sudo", "nologin", "mktemp", "stat",
		} {
			if _, err := os.Lstat(filepath.Join(dir, name)); errors.Is(err, os.ErrNotExist) {
				if err := os.Symlink(dispatcher, filepath.Join(dir, name)); err != nil {
					AGSHardeningRulesSharedErr = err
					return
				}
			}
		}
		AGSHardeningRulesSharedDir = dir
		AGSHardeningRulesSharedDispatcher = dispatcher
	})
	if AGSHardeningRulesSharedErr != nil {
		t.Fatalf("create shared AGS hardening rule stand-ins: %v", AGSHardeningRulesSharedErr)
	}
	return AGSHardeningRulesSharedDir
}

func AGSHardeningRulesDispatcherCommand(t *testing.T) string {
	t.Helper()
	AGSHardeningRulesSharedBin(t)
	return AGSHardeningRulesSharedDispatcher
}

const AGSHardeningRulesDispatcherBody = `#!/bin/bash
case "${0##*/}" in
  python3)
    exec {{REAL_PYTHON}} "$@"
    ;;
esac
. "${AGSHARDENING_STATE_FILE}"
case "${0##*/}" in
  mktemp)
    path="${MKTEMP_BASE}/work.$$"
    {{REAL_MKDIR}} -p "$path"
    printf '%s\n' "$path"
    exit 0
    ;;
  id)
    if [ "$1" = "-u" ] && [ $# -eq 1 ]; then
      printf '%s\n' "${ID_ROOT:-0}"
      exit 0
    fi
    if [ "$1" = "-u" ] && [ "$2" = "${SERVICE_USER:-}" ]; then
      if [ "${USER_EXISTS:-true}" = "true" ]; then
        printf '991\n'
        exit 0
      fi
      exit 1
    fi
    if [ "$1" = "-gn" ] && [ "$2" = "${SERVICE_USER:-}" ]; then
      printf '%s\n' "${PRIMARY_GROUP:-${SERVICE_GROUP:-}}"
      exit 0
    fi
    if [ "$1" = "-nG" ] && [ "$2" = "ds" ]; then
      if [ "${DOCKER_GROUPS_FAIL:-false}" = "true" ]; then
        exit 1
      fi
      printf '%s\n' "${DOCKER_GROUPS:-ds adm wheel}"
      exit 0
    fi
    exit 1
    ;;
  getent)
    if [ "$1" = "group" ] && [ "$2" = "${SERVICE_GROUP:-}" ]; then
      if [ "${GROUP_EXISTS:-true}" = "true" ]; then
        printf '%s:x:991:\n' "${SERVICE_GROUP:-}"
        exit 0
      fi
      exit 2
    fi
    exit 2
    ;;
  groupadd)
    printf 'groupadd %s\n' "$*" >> "${LOG_PATH}"
    if [ "${GROUPADD_FAIL:-false}" = "true" ]; then
      echo 'groupadd failed' >&2
      exit 1
    fi
    exit 0
    ;;
  useradd)
    printf 'useradd %s\n' "$*" >> "${LOG_PATH}"
    if [ "${USERADD_FAIL:-false}" = "true" ]; then
      echo 'useradd failed' >&2
      exit 1
    fi
    exit 0
    ;;
  chown)
    printf 'chown %s\n' "$*" >> "${LOG_PATH}"
    exit 0
    ;;
  stat)
    for path in "$@"; do :; done
    if [ ! -e "$path" ]; then
      exit 1
    fi
    mode=$({{REAL_PYTHON}} -I -c 'import os, stat, sys; print(format(stat.S_IMODE(os.stat(sys.argv[1]).st_mode), "o"))' "$path") || exit 1
    printf '%s %s %s\n' "${STAT_OWNER:-root:${SERVICE_GROUP:-}}" "$mode" "$path"
    exit 0
    ;;
  chmod)
    printf 'chmod %s\n' "$*" >> "${LOG_PATH}"
    if [ -n "${CHMOD_FAIL_PATH:-}" ] && [ "$2" = "${CHMOD_FAIL_PATH}" ]; then
      printf '%s\n' "${CHMOD_FAIL_MESSAGE:-chmod failed}" >&2
      exit 1
    fi
    if [ "${CHMOD_REAL:-true}" = "true" ]; then
      PATH=/usr/bin:/bin exec {{REAL_CHMOD}} "$@"
    fi
    exit 0
    ;;
  nologin)
    exit 0
    ;;
  sudo)
    printf 'sudo %s\n' "$*" >> "${LOG_PATH}"
    exit "${SUDO_EXIT:-0}"
    ;;
  systemctl)
    printf 'systemctl %s\n' "$*" >> "${LOG_PATH}"
    case "$1" in
      daemon-reload)
        if [ "${SYSTEMCTL_SWAP_SUMMARY_DIR:-false}" = "true" ]; then
          mv "${SUMMARY_DIR}" "${SUMMARY_MOVED}"
          ln -s "${VICTIM_DIR}" "${SUMMARY_DIR}"
        fi
        if [ "${SYSTEMCTL_DAEMON_RELOAD_FAIL:-false}" = "true" ]; then
          echo 'daemon-reload failed' >&2
          exit 1
        fi
        exit 0
        ;;
      enable)
        echo 'enable-noise'
        if [ "${SYSTEMCTL_ENABLE_FAIL:-false}" = "true" ]; then
          echo 'enable failed' >&2
          exit 1
        fi
        exit 0
        ;;
      restart)
        if [ "${SYSTEMCTL_RESTART_FAIL:-false}" = "true" ]; then
          echo 'restart failed' >&2
          exit 1
        fi
        exit 0
        ;;
      is-enabled)
        unit="$3"
        case "$unit" in
          ags.service) enabled="${SVC_AGS_ENABLED:-true}" ;;
          ars.service) enabled="${SVC_ARS_ENABLED:-true}" ;;
          egs.service) enabled="${SVC_EGS_ENABLED:-true}" ;;
          es.service) enabled="${SVC_ES_ENABLED:-true}" ;;
          *) exit 1 ;;
        esac
        if [ "$enabled" = "true" ]; then
          exit 0
        fi
        exit 1
        ;;
      show)
        unit="$2"
        shift 2
        props=""
        prev=""
        for arg in "$@"; do
          if [ "$prev" = "-p" ]; then
            props="$props $arg"
          fi
          prev="$arg"
        done
        case "$unit" in
          ags.service) prefix=SVC_AGS ;;
          ars.service) prefix=SVC_ARS ;;
          egs.service) prefix=SVC_EGS ;;
          es.service) prefix=SVC_ES ;;
          *) exit 1 ;;
        esac
        for prop in $props; do
          case "$prop" in
            User) eval "value=\${${prefix}_USER}" ;;
            Group) eval "value=\${${prefix}_GROUP}" ;;
            ExecStart) eval "value=\${${prefix}_EXEC_START}" ;;
            FragmentPath) eval "value=\${${prefix}_FRAGMENT_PATH}" ;;
            ActiveState) eval "value=\${${prefix}_ACTIVE_STATE}" ;;
            SubState) eval "value=\${${prefix}_SUB_STATE}" ;;
            *) continue ;;
          esac
          printf '%s=%s\n' "$prop" "$value"
        done
        exit 0
        ;;
      *)
        exit 1
        ;;
    esac
    ;;
  curl)
    printf 'curl invocation\n' >> "${LOG_PATH}"
    url=""
    wformat=""
    prev=""
    for arg in "$@"; do
      if [ "$prev" = "--write-out" ]; then
        wformat="$arg"
        prev=""
        continue
      fi
      printf '%s\n' "$arg" >> "${LOG_PATH}"
      case "$arg" in
        --write-out)
          prev="--write-out"
          ;;
        http://*|https://*)
          url="$arg"
          ;;
      esac
    done
    status="${CURL_HEALTH_STATUS:-200}"
    body='{"status":"healthy","ready":true}'
    if [ "${CURL_HEALTH_BODY+x}" = "x" ]; then
      body="$CURL_HEALTH_BODY"
    fi
    case "$url" in
      */health)
        ;;
      */v1/artifacts:publish)
        status="${CURL_PUBLISH_STATUS:-200}"
        body='{"published":true}'
        if [ "${CURL_PUBLISH_BODY+x}" = "x" ]; then
          body="$CURL_PUBLISH_BODY"
        fi
        ;;
      *)
        echo "unexpected curl url: $url" >&2
        exit 64
        ;;
    esac
    printf '%s' "$body"
    if [ -n "$wformat" ]; then
      http_code='%{http_code}'
      printf '%s' "${wformat//"$http_code"/$status}"
    fi
    if [ "$status" -ge 400 ]; then
      echo "curl: (22) The requested URL returned error: $status" >&2
      exit 22
    fi
    exit 0
    ;;
esac
exit 1
`

func AGSHardeningRulesWriteState(t *testing.T, path string, values map[string]string) string {
	t.Helper()
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key + "=" + AGSHardeningRulesShellQuote(values[key]) + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write state %s: %v", path, err)
	}
	return path
}

func newAGSHardeningRulesFixture(t *testing.T) *AGSHardeningRulesFixture {
	t.Helper()
	root := t.TempDir()
	f := &AGSHardeningRulesFixture{
		t:                  t,
		root:               root,
		fakeBin:            AGSHardeningRulesSharedBin(t),
		logPath:            filepath.Join(root, "calls.log"),
		tmpDir:             filepath.Join(root, "main-tmp"),
		statePath:          filepath.Join(root, "state.env"),
		binaryPath:         filepath.Join(root, "fake-ags"),
		configPath:         filepath.Join(root, "ags.json"),
		healthcheckEnvPath: filepath.Join(root, "healthcheck.env"),
		unitPath:           filepath.Join(root, "ags.service"),
		dropInDir:          filepath.Join(root, "ags.service.d"),
		dropInPath:         filepath.Join(root, "ags.service.d", "10-account.conf"),
		summaryDir:         filepath.Join(root, "summary"),
		summaryPath:        filepath.Join(root, "summary", "ags-service-hardening-summary.json"),
		tlsDir:             filepath.Join(root, "tls"),
		serviceUser:        "ags",
		serviceGroup:       "ags",
		healthStatus:       "200",
		publishStatus:      "200",
		healthMetaStatus:   "pass",
		publishMetaStatus:  "pass",
		dockerGroups:       "ds adm wheel",
		groupExists:        true,
		userExists:         true,
		userPrimaryGroup:   "ags",
	}
	f.tlsCert = filepath.Join(f.tlsDir, "ags-server-cert.pem")
	f.tlsKey = filepath.Join(f.tlsDir, "ags-server-key.pem")
	f.tlsCA = filepath.Join(f.tlsDir, "combined-service-ca-bundle.pem")
	f.arsCert = filepath.Join(f.tlsDir, "ags-client-cert.pem")
	f.arsKey = filepath.Join(f.tlsDir, "ags-client-key.pem")
	f.arsCA = filepath.Join(f.tlsDir, "runtime-ca.pem")
	f.operatorCert = filepath.Join(f.tlsDir, "operator-client-cert.pem")
	f.operatorKey = filepath.Join(f.tlsDir, "operator-client-key.pem")
	for _, dir := range []string{f.fakeBin, f.summaryDir, f.tlsDir, f.tmpDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(f.binaryPath, []byte("binary\n"), 0o755); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	for _, path := range []string{f.tlsCert, f.tlsKey, f.tlsCA, f.arsCert, f.arsKey, f.arsCA, f.operatorCert, f.operatorKey} {
		if err := os.WriteFile(path, []byte(filepath.Base(path)+"\n"), 0o600); err != nil {
			t.Fatalf("write tls file %s: %v", path, err)
		}
	}
	f.writeAGSHardeningRulesConfig(t)
	if err := os.Chmod(f.configPath, 0o640); err != nil {
		t.Fatalf("chmod config: %v", err)
	}
	if err := os.Chmod(f.tlsDir, 0o710); err != nil {
		t.Fatalf("chmod tls dir: %v", err)
	}
	for _, path := range []string{f.tlsCert, f.tlsKey, f.tlsCA, f.arsCert, f.arsKey, f.arsCA} {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatalf("chmod tls file %s: %v", path, err)
		}
	}
	f.writeAGSHardeningRulesHealthEnv(t)
	if err := os.WriteFile(f.unitPath, []byte(fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", f.binaryPath, f.configPath)), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}
	if err := os.WriteFile(f.logPath, []byte{}, 0o644); err != nil {
		t.Fatalf("write command log: %v", err)
	}
	f.services = map[string]AGSHardeningRulesService{
		"ags": {
			User: "ags", Group: "ags", ActiveState: "active", SubState: "running",
			FragmentPath: f.unitPath, ExecStart: f.binaryPath + " -config " + f.configPath, Enabled: true,
		},
		"ars": {
			User: "ars", Group: "ars", ActiveState: "active", SubState: "running",
			FragmentPath: "/etc/systemd/system/ars.service", ExecStart: "/usr/local/lib/execution-substrate/bin/ars", Enabled: true,
		},
		"egs": {
			User: "egs", Group: "egs", ActiveState: "active", SubState: "running",
			FragmentPath: "/etc/systemd/system/egs.service", ExecStart: "/usr/local/lib/execution-substrate/bin/egs", Enabled: true,
		},
		"es": {
			User: "es", Group: "es", ActiveState: "active", SubState: "running",
			FragmentPath: "/etc/systemd/system/es.service", ExecStart: "/usr/local/lib/execution-substrate/bin/es", Enabled: true,
		},
	}
	f.healthBody = `{"status":"healthy","ready":true,"service":"artifact-governance","additional_properties":{"dependencies":{"artifact_registry":"healthy"}}}`
	f.publishBody = `{"published":true,"artifact_digest":"sha256:test-artifact"}`
	f.writeAGSHardeningRulesFakeCommands(t)
	return f
}

func (f *AGSHardeningRulesFixture) writeAGSHardeningRulesConfig(t *testing.T) {
	t.Helper()
	config := map[string]any{
		"http": map[string]any{
			"bind_address": "10.0.0.10",
			"port":         8444,
		},
		"tls": map[string]any{
			"cert_file":      f.tlsCert,
			"key_file":       f.tlsKey,
			"client_ca_file": f.tlsCA,
		},
		"dependencies": map[string]any{
			"artifact_registry": map[string]any{
				"base_url":         "https://127.0.0.1:8442",
				"client_cert_file": f.arsCert,
				"client_key_file":  f.arsKey,
				"root_ca_file":     f.arsCA,
				"server_name":      "server.artifact-registry.internal",
			},
		},
	}
	writeJSONFile(t, f.configPath, config)
}

func (f *AGSHardeningRulesFixture) writeAGSHardeningRulesHealthEnv(t *testing.T) {
	t.Helper()
	content := strings.Join([]string{
		"CA_CERT=" + f.tlsCA,
		"OPERATOR_CERT=" + f.operatorCert,
		"OPERATOR_KEY=" + f.operatorKey,
		"",
	}, "\n")
	if err := os.WriteFile(f.healthcheckEnvPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write healthcheck env: %v", err)
	}
}

func (f *AGSHardeningRulesFixture) writeAGSHardeningRulesFakeCommands(t *testing.T) {
	t.Helper()
	state := map[string]string{
		"LOG_PATH":                     f.logPath,
		"ID_ROOT":                      f.idRoot,
		"MKTEMP_BASE":                  f.tmpDir,
		"SERVICE_USER":                 f.serviceUser,
		"SERVICE_GROUP":                f.serviceGroup,
		"USER_EXISTS":                  fmt.Sprintf("%t", f.userExists),
		"GROUP_EXISTS":                 fmt.Sprintf("%t", f.groupExists),
		"PRIMARY_GROUP":                f.userPrimaryGroup,
		"DOCKER_GROUPS":                f.dockerGroups,
		"GROUPADD_FAIL":                fmt.Sprintf("%t", f.groupAddFail),
		"USERADD_FAIL":                 fmt.Sprintf("%t", f.userAddFail),
		"SYSTEMCTL_DAEMON_RELOAD_FAIL": fmt.Sprintf("%t", f.daemonReloadFail),
		"SYSTEMCTL_ENABLE_FAIL":        fmt.Sprintf("%t", f.enableFail),
		"SYSTEMCTL_RESTART_FAIL":       fmt.Sprintf("%t", f.restartFail),
		"SYSTEMCTL_SWAP_SUMMARY_DIR":   fmt.Sprintf("%t", f.swapSummaryDir),
		"SUMMARY_DIR":                  f.summaryDir,
		"SUMMARY_MOVED":                f.summaryMoved,
		"VICTIM_DIR":                   f.victimDir,
		"CHMOD_REAL":                   "true",
		"CHMOD_FAIL_PATH":              f.chmodFailPath,
		"CHMOD_FAIL_MESSAGE":           f.chmodFailMessage,
		"CURL_HEALTH_STATUS":           f.healthStatus,
		"CURL_HEALTH_BODY":             f.healthBody,
		"CURL_PUBLISH_STATUS":          f.publishStatus,
		"CURL_PUBLISH_BODY":            f.publishBody,
		"STAT_OWNER":                   "root:" + f.serviceGroup,
	}
	for _, name := range []string{"ags", "ars", "egs", "es"} {
		svc := f.services[name]
		prefix := "SVC_" + strings.ToUpper(name)
		state[prefix+"_USER"] = svc.User
		state[prefix+"_GROUP"] = svc.Group
		state[prefix+"_EXEC_START"] = svc.ExecStart
		state[prefix+"_FRAGMENT_PATH"] = svc.FragmentPath
		state[prefix+"_ACTIVE_STATE"] = svc.ActiveState
		state[prefix+"_SUB_STATE"] = svc.SubState
		state[prefix+"_ENABLED"] = fmt.Sprintf("%t", svc.Enabled)
	}
	AGSHardeningRulesWriteState(t, f.statePath, state)
}

func AGSHardeningRulesMainEnv(f *AGSHardeningRulesFixture, extra ...string) []string {
	base := []string{
		"REMOTE_ALPHA_SUMMARY_PATH=" + f.summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"TMPDIR=" + f.tmpDir,
		"AGSHARDENING_STATE_FILE=" + f.statePath,
	}
	base = append(base, extra...)
	return envWithPath(f.fakeBin, base...)
}

func AGSHardeningRulesMinimalEnv(fakeBin string, extra ...string) []string {
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	values["PATH"] = fakeBin
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

func AGSHardeningRulesMainBody(f *AGSHardeningRulesFixture, beforeMain string) string {
	body := agsHardeningExpectedSliceShell(f.binaryPath, f.configPath, f.healthcheckEnvPath, f.unitPath, f.dropInDir, f.dropInPath)
	beforeMain = strings.TrimSpace(beforeMain)
	if beforeMain == "" {
		return body + "remote_alpha_ags_hardening_main"
	}
	return body + beforeMain + "\nremote_alpha_ags_hardening_main"
}

func AGSHardeningRulesStubFunctions(t *testing.T, f *AGSHardeningRulesFixture, keepApply, keepDropin bool) string {
	t.Helper()
	AGSHardeningRulesStubJSON := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal stub JSON: %v", err)
		}
		return string(data)
	}
	runtimeMeta := AGSHardeningRulesStubJSON(map[string]any{
		"status":       "pass",
		"error":        "",
		"binary_path":  f.binaryPath,
		"config_path":  f.configPath,
		"bind_address": "10.0.0.10",
		"port":         8444,
		"health_url":   "https://10.0.0.10:8444/health",
		"publish_url":  "https://10.0.0.10:8444/v1/artifacts:publish",
		"tls": map[string]any{
			"cert_file":      f.tlsCert,
			"key_file":       f.tlsKey,
			"client_ca_file": f.tlsCA,
		},
		"artifact_registry": map[string]any{
			"base_url":         "https://127.0.0.1:8442",
			"client_cert_file": f.arsCert,
			"client_key_file":  f.arsKey,
			"root_ca_file":     f.arsCA,
			"server_name":      "server.artifact-registry.internal",
		},
		"signer":            map[string]any{"material_location": f.configPath},
		"local_state_paths": []any{},
		"log_sink":          "journald",
		"dependencies":      map[string]any{"ars": true, "egs": false, "es": false},
	})
	healthEnv := AGSHardeningRulesStubJSON(map[string]any{
		"status":        "pass",
		"error":         "",
		"ca_cert":       f.tlsCA,
		"operator_cert": f.operatorCert,
		"operator_key":  f.operatorKey,
	})
	healthProbe := AGSHardeningRulesStubJSON(map[string]any{
		"status":                       f.healthMetaStatus,
		"url":                          "https://10.0.0.10:8444/health",
		"ready":                        f.healthMetaStatus == "pass",
		"service":                      "artifact-governance",
		"dependency_artifact_registry": "healthy",
	})
	publishProbe := AGSHardeningRulesStubJSON(map[string]any{
		"status":          f.publishMetaStatus,
		"url":             "https://10.0.0.10:8444/v1/artifacts:publish",
		"published":       f.publishMetaStatus == "pass",
		"artifact_digest": "sha256:test-artifact",
	})
	AGSHardeningRulesPostureJSON := func(name string) string {
		svc := f.services[name]
		effectiveUser := svc.User
		if effectiveUser == "" {
			effectiveUser = "root(default)"
		}
		effectiveGroup := svc.Group
		if effectiveGroup == "" {
			effectiveGroup = "root(default)"
		}
		return AGSHardeningRulesStubJSON(map[string]any{
			"service": name, "user": svc.User, "group": svc.Group,
			"exec_start": svc.ExecStart, "fragment_path": svc.FragmentPath,
			"active": svc.ActiveState == "active", "enabled": svc.Enabled,
			"sub_state": svc.SubState, "effective_user": effectiveUser,
			"effective_group": effectiveGroup,
		})
	}
	var b strings.Builder
	b.WriteString("remote_alpha_ags_hardening_runtime_meta() {\n")
	b.WriteString("  printf '%s\\n' " + AGSHardeningRulesShellQuote(runtimeMeta) + "\n}\n")
	b.WriteString("remote_alpha_ags_hardening_health_env_meta() {\n")
	b.WriteString("  printf '%s\\n' " + AGSHardeningRulesShellQuote(healthEnv) + "\n}\n")
	b.WriteString("remote_alpha_ags_hardening_verify_runtime_paths() {\n  return 0\n}\n")
	b.WriteString("remote_alpha_ags_hardening_assert_unit_execstart() {\n  return 0\n}\n")
	b.WriteString("remote_alpha_ags_hardening_ensure_group() {\n  return 0\n}\n")
	b.WriteString("remote_alpha_ags_hardening_ensure_user() {\n  return 0\n}\n")
	if !keepApply {
		b.WriteString("remote_alpha_ags_hardening_apply_permissions() {\n  return 0\n}\n")
	}
	if !keepDropin {
		b.WriteString("remote_alpha_ags_hardening_write_dropin() {\n")
		b.WriteString("  mkdir -p \"${REMOTE_ALPHA_SERVICE_DROPIN_DIR}\" || return 1\n")
		b.WriteString("  dropin_user=${REMOTE_ALPHA_SERVICE_USER}\n")
		b.WriteString("  dropin_group=${REMOTE_ALPHA_SERVICE_GROUP}\n")
		b.WriteString("  printf '[Service]\\nUser=%s\\nGroup=%s\\n' \"$dropin_user\" \"$dropin_group\" > \"${REMOTE_ALPHA_SERVICE_DROPIN_PATH}\" || return 1\n")
		b.WriteString("}\n")
	}
	b.WriteString("remote_alpha_ags_hardening_service_meta() {\n  case \"$1\" in\n")
	postures := map[string]string{}
	for _, name := range []string{"ags", "ars", "egs", "es"} {
		postures[name] = AGSHardeningRulesPostureJSON(name)
		b.WriteString("    " + name + ") printf '%s\\n' " + AGSHardeningRulesShellQuote(postures[name]) + " ;;\n")
	}
	b.WriteString("    *) return 1 ;;\n  esac\n}\n")
	b.WriteString("remote_alpha_ags_hardening_health_probe_meta() {\n")
	b.WriteString("  printf '%s\\n' " + AGSHardeningRulesShellQuote(healthProbe) + "\n  return 0\n}\n")
	b.WriteString("remote_alpha_ags_hardening_publish_probe_meta() {\n")
	b.WriteString("  printf '%s\\n' " + AGSHardeningRulesShellQuote(publishProbe) + "\n  return 0\n}\n")
	b.WriteString("remote_alpha_ags_hardening_json_field() {\n")
	b.WriteString("  case \"${1##*/}:$2\" in\n")
	AGSHardeningRulesFieldStub := func(pattern, value string) {
		b.WriteString("    " + pattern + ") printf '%s' " + AGSHardeningRulesShellQuote(value) + " ;;\n")
	}
	AGSHardeningRulesFieldStub("runtime.json:status", "pass")
	AGSHardeningRulesFieldStub("runtime.json:config_path", f.configPath)
	AGSHardeningRulesFieldStub("runtime.json:tls.cert_file", f.tlsCert)
	AGSHardeningRulesFieldStub("runtime.json:tls.key_file", f.tlsKey)
	AGSHardeningRulesFieldStub("runtime.json:tls.client_ca_file", f.tlsCA)
	AGSHardeningRulesFieldStub("runtime.json:artifact_registry.client_cert_file", f.arsCert)
	AGSHardeningRulesFieldStub("runtime.json:artifact_registry.client_key_file", f.arsKey)
	AGSHardeningRulesFieldStub("runtime.json:artifact_registry.root_ca_file", f.arsCA)
	AGSHardeningRulesFieldStub("health-env.json:status", "pass")
	AGSHardeningRulesFieldStub("health-meta.json:status", f.healthMetaStatus)
	AGSHardeningRulesFieldStub("publish-meta.json:status", f.publishMetaStatus)
	AGSHardeningRulesFieldStub("ownership.json:status", "pass")
	for _, name := range []string{"ags", "ars", "egs", "es"} {
		svc := f.services[name]
		effectiveUser := svc.User
		if effectiveUser == "" {
			effectiveUser = "root(default)"
		}
		effectiveGroup := svc.Group
		if effectiveGroup == "" {
			effectiveGroup = "root(default)"
		}
		base := name + "-service.json:"
		AGSHardeningRulesFieldStub(base+"effective_user", effectiveUser)
		AGSHardeningRulesFieldStub(base+"effective_group", effectiveGroup)
		AGSHardeningRulesFieldStub(base+"active", fmt.Sprintf("%t", svc.ActiveState == "active"))
		AGSHardeningRulesFieldStub(base+"enabled", fmt.Sprintf("%t", svc.Enabled))
	}
	b.WriteString("    *) return 1 ;;\n  esac\n}\n")
	return b.String()
}

func runAGSHardeningRulesCommand(t *testing.T, env []string, shellBody string) (string, string, int) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_harden_ags_service.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	childEnv := make([]string, 0, len(env)+1)
	hasRepoRoot := false
	for _, entry := range env {
		if strings.HasPrefix(entry, "REPO_ROOT=") {
			hasRepoRoot = true
		}
		childEnv = append(childEnv, entry)
	}
	if !hasRepoRoot {
		childEnv = append(childEnv, "REPO_ROOT="+executionSubstrateRepoRoot)
	}
	cmd.Env = childEnv
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run AGS hardening shell: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func AGSHardeningRulesLogLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read log %s: %v", path, err)
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func AGSHardeningRulesAssertLogHasNone(t *testing.T, log string, tokens ...string) {
	t.Helper()
	for _, token := range tokens {
		if strings.Contains(log, token) {
			t.Fatalf("command log unexpectedly contains %q:\n%s", token, log)
		}
	}
}

func AGSHardeningRulesLabeledDigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func AGSHardeningRulesLabeledDigestJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal digest input: %v", err)
	}
	return AGSHardeningRulesLabeledDigestBytes(encoded)
}

func AGSHardeningRulesLogArgAfter(t *testing.T, lines []string, option string) string {
	t.Helper()
	for index, line := range lines {
		if line == option && index+1 < len(lines) {
			return lines[index+1]
		}
	}
	t.Fatalf("no %s option in curl arguments %v", option, lines)
	return ""
}

func TestRemoteAlphaAGSHardeningRulesDefaultsFollowDocumentedSlice(t *testing.T) {
	t.Parallel()

	t.Run("documented defaults", func(t *testing.T) {
		t.Parallel()
		env := envWithPath(t.TempDir())
		body := "unset REMOTE_ALPHA_SUMMARY_PATH\n" +
			"remote_alpha_ags_hardening_defaults\n" +
			"printf '%s\\n' \"${REMOTE_ALPHA_SERVICE_NAME}\" \"${REMOTE_ALPHA_SERVICE_USER}\" " +
			"\"${REMOTE_ALPHA_SERVICE_GROUP}\" \"${REMOTE_ALPHA_BINARY_PATH}\" \"${REMOTE_ALPHA_CONFIG_PATH}\" " +
			"\"${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}\" \"${REMOTE_ALPHA_SERVICE_UNIT_PATH}\" " +
			"\"${REMOTE_ALPHA_SERVICE_DROPIN_DIR}\" \"${REMOTE_ALPHA_SERVICE_DROPIN_PATH}\" " +
			"\"${REMOTE_ALPHA_SUMMARY_PATH}\""
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 0 || stderr != "" {
			t.Fatalf("defaults exited %d, stderr %q", code, stderr)
		}
		want := []string{
			"ags",
			"ags",
			"ags",
			"/usr/local/lib/execution-substrate/bin/ags",
			"/etc/execution-substrate/ags.json",
			"/etc/execution-substrate/healthcheck.env",
			"/etc/systemd/system/ags.service",
			"/etc/systemd/system/ags.service.d",
			"/etc/systemd/system/ags.service.d/10-account.conf",
			"/var/tmp/execution-substrate-remote-alpha/ags-service-hardening-summary.json",
		}
		if got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n"); !slices.Equal(got, want) {
			t.Fatalf("documented defaults:\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("expected input overrides reach the defaults", func(t *testing.T) {
		t.Parallel()
		env := envWithPath(t.TempDir())
		lines := []string{
			"remote_alpha_ags_hardening_expected_service_name=svc-name",
			"remote_alpha_ags_hardening_expected_service_user=svc-user",
			"remote_alpha_ags_hardening_expected_service_group=svc-group",
			"remote_alpha_ags_hardening_expected_binary_path=/bin/svc-ags",
			"remote_alpha_ags_hardening_expected_config_path=/etc/svc-ags.json",
			"remote_alpha_ags_hardening_expected_healthcheck_env_path=/etc/svc-healthcheck.env",
			"remote_alpha_ags_hardening_expected_service_unit_path=/etc/systemd/system/svc.service",
			"remote_alpha_ags_hardening_expected_service_dropin_dir=/etc/systemd/system/svc.service.d",
			"remote_alpha_ags_hardening_expected_service_dropin_path=/etc/systemd/system/svc.service.d/10-account.conf",
			"unset REMOTE_ALPHA_SUMMARY_PATH",
			"remote_alpha_ags_hardening_defaults",
			"printf '%s\\n' \"${REMOTE_ALPHA_SERVICE_NAME}\" \"${REMOTE_ALPHA_SERVICE_USER}\" " +
				"\"${REMOTE_ALPHA_SERVICE_GROUP}\" \"${REMOTE_ALPHA_BINARY_PATH}\" \"${REMOTE_ALPHA_CONFIG_PATH}\" " +
				"\"${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}\" \"${REMOTE_ALPHA_SERVICE_UNIT_PATH}\" " +
				"\"${REMOTE_ALPHA_SERVICE_DROPIN_DIR}\" \"${REMOTE_ALPHA_SERVICE_DROPIN_PATH}\" " +
				"\"${REMOTE_ALPHA_SUMMARY_PATH}\"",
		}
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, strings.Join(lines, "\n"))
		if code != 0 || stderr != "" {
			t.Fatalf("defaults with expected overrides exited %d, stderr %q", code, stderr)
		}
		want := []string{
			"svc-name",
			"svc-user",
			"svc-group",
			"/bin/svc-ags",
			"/etc/svc-ags.json",
			"/etc/svc-healthcheck.env",
			"/etc/systemd/system/svc.service",
			"/etc/systemd/system/svc.service.d",
			"/etc/systemd/system/svc.service.d/10-account.conf",
			"/var/tmp/execution-substrate-remote-alpha/ags-service-hardening-summary.json",
		}
		if got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n"); !slices.Equal(got, want) {
			t.Fatalf("defaults from expected overrides:\ngot  %q\nwant %q", got, want)
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesHelpNamesCommandAndFlags(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{"--help", "-h"} {
		flag := flag
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			env := envWithPath(t.TempDir())
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_main "+flag)
			if code != 0 || stderr != "" {
				t.Fatalf("%s exited %d, stderr %q", flag, code, stderr)
			}
			for _, want := range []string{
				"Usage:",
				"sudo scripts/remote_alpha_harden_ags_service.sh",
				"--summary-path",
				"--help",
			} {
				if !strings.Contains(stdout, want) {
					t.Fatalf("%s usage missing %q:\n%s", flag, want, stdout)
				}
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesRejectsMutableSliceInputsBeforeHostChanges(t *testing.T) {
	t.Parallel()

	type row struct {
		name     string
		env      string
		args     string
		wantText string
		wantCode int
	}
	rows := []row{
		{"env service name", "REMOTE_ALPHA_SERVICE_NAME=es", "", "REMOTE_ALPHA_SERVICE_NAME", 1},
		{"env service user", "REMOTE_ALPHA_SERVICE_USER=root", "", "REMOTE_ALPHA_SERVICE_USER", 1},
		{"env service group", "REMOTE_ALPHA_SERVICE_GROUP=root", "", "REMOTE_ALPHA_SERVICE_GROUP", 1},
		{"env binary path", "REMOTE_ALPHA_BINARY_PATH=/tmp/not-ags", "", "REMOTE_ALPHA_BINARY_PATH", 1},
		{"env config path", "REMOTE_ALPHA_CONFIG_PATH=/tmp/not-ags.json", "", "REMOTE_ALPHA_CONFIG_PATH", 1},
		{"env healthcheck env", "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=/tmp/not.env", "", "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH", 1},
		{"env unit path", "REMOTE_ALPHA_SERVICE_UNIT_PATH=/tmp/not.service", "", "REMOTE_ALPHA_SERVICE_UNIT_PATH", 1},
		{"env dropin dir", "REMOTE_ALPHA_SERVICE_DROPIN_DIR=/tmp/not.d", "", "REMOTE_ALPHA_SERVICE_DROPIN_DIR", 1},
		{"env dropin path", "REMOTE_ALPHA_SERVICE_DROPIN_PATH=/tmp/not.d/10.conf", "", "REMOTE_ALPHA_SERVICE_DROPIN_PATH", 1},
		{"flag service name", "", "--service-name es", "--service-name", 2},
		{"flag service user", "", "--service-user root", "--service-user", 2},
		{"flag service group", "", "--service-group root", "--service-group", 2},
		{"flag binary path", "", "--binary-path /tmp/not-ags", "--binary-path", 2},
		{"flag config path", "", "--config-path /tmp/not.json", "--config-path", 2},
		{"flag healthcheck env", "", "--healthcheck-env-path /tmp/not.env", "--healthcheck-env-path", 2},
		{"flag unit path", "", "--service-unit-path /tmp/not.service", "--service-unit-path", 2},
		{"flag dropin dir", "", "--service-dropin-dir /tmp/not.d", "--service-dropin-dir", 2},
		{"flag dropin path", "", "--service-dropin-path /tmp/not.d/10.conf", "--service-dropin-path", 2},
		{"unknown option", "", "--no-such-option", "unknown argument: --no-such-option", 2},
	}
	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAGSHardeningRulesFixture(t)
			var envExtra []string
			if tc.env != "" {
				envExtra = append(envExtra, tc.env)
			}
			env := AGSHardeningRulesMainEnv(f, envExtra...)
			body := AGSHardeningRulesMainBody(f, "")
			if tc.args != "" {
				body = AGSHardeningRulesMainBody(f, "") + " " + tc.args
			}
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
			if code != tc.wantCode {
				t.Fatalf("%s exited %d, want %d\nstdout:\n%s\nstderr:\n%s", tc.name, code, tc.wantCode, stdout, stderr)
			}
			if !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("%s stderr lacks %q:\n%s", tc.name, tc.wantText, stderr)
			}
			if stdout != "" {
				t.Fatalf("%s wrote to stdout:\n%s", tc.name, stdout)
			}
			log := mustRead(t, f.logPath)
			AGSHardeningRulesAssertLogHasNone(t, log, "groupadd ", "useradd ", "chown ", "systemctl ", "curl ")
			if _, err := os.Stat(f.summaryPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s wrote summary or stat failed: %v", tc.name, err)
			}
			if _, err := os.Stat(f.dropInPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s wrote the drop-in or stat failed: %v", tc.name, err)
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesRefusesNonRootBeforeHostChanges(t *testing.T) {
	t.Parallel()
	f := newAGSHardeningRulesFixture(t)
	f.idRoot = "1000"
	f.writeAGSHardeningRulesFakeCommands(t)
	env := AGSHardeningRulesMainEnv(f)
	stdout, stderr, code := runAGSHardeningRulesCommand(t, env, AGSHardeningRulesMainBody(f, ""))
	if code != 1 {
		t.Fatalf("non-root main exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "must run as root") {
		t.Fatalf("non-root main stderr lacks root refusal:\n%s", stderr)
	}
	if stdout != "" {
		t.Fatalf("non-root main wrote to stdout:\n%s", stdout)
	}
	log := mustRead(t, f.logPath)
	AGSHardeningRulesAssertLogHasNone(t, log, "groupadd ", "useradd ", "chown ", "chmod ",
		"systemctl ", "curl ")
	if _, err := os.Stat(f.summaryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("non-root main wrote summary or stat failed: %v", err)
	}
	if _, err := os.Stat(f.dropInPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("non-root main wrote drop-in or stat failed: %v", err)
	}
}

func TestRemoteAlphaAGSHardeningRulesRequiresEveryCommandBeforeHostChanges(t *testing.T) {
	t.Parallel()

	for _, cmd := range []string{"python3", "curl", "systemctl", "getent", "groupadd", "useradd", "chown", "chmod", "mkdir"} {
		cmd := cmd
		t.Run(cmd, func(t *testing.T) {
			t.Parallel()
			f := newAGSHardeningRulesFixture(t)
			dispatcher := AGSHardeningRulesDispatcherCommand(t)
			pathBin := filepath.Join(t.TempDir(), "bin")
			if err := os.MkdirAll(pathBin, 0o755); err != nil {
				t.Fatalf("mkdir path bin: %v", err)
			}
			for _, required := range []string{"python3", "curl", "systemctl", "getent", "groupadd", "useradd", "chown", "chmod", "mkdir"} {
				if required == cmd {
					continue
				}
				target := dispatcher
				if required == "mkdir" {
					path, err := exec.LookPath("mkdir")
					if err != nil {
						t.Fatalf("find mkdir: %v", err)
					}
					target = path
				}
				if err := os.Symlink(target, filepath.Join(pathBin, required)); err != nil {
					t.Fatalf("symlink %s: %v", required, err)
				}
			}
			for name, target := range map[string]string{
				"dirname":  "dirname",
				"printenv": "printenv",
			} {
				path, err := exec.LookPath(target)
				if err != nil {
					t.Fatalf("find %s: %v", name, err)
				}
				if err := os.Symlink(path, filepath.Join(pathBin, name)); err != nil {
					t.Fatalf("symlink %s: %v", name, err)
				}
			}
			if err := os.Symlink(dispatcher, filepath.Join(pathBin, "id")); err != nil {
				t.Fatalf("symlink id: %v", err)
			}
			env := AGSHardeningRulesMinimalEnv(pathBin,
				"REMOTE_ALPHA_SUMMARY_PATH="+f.summaryPath,
				"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
				"TMPDIR="+f.tmpDir,
				"REPO_ROOT="+executionSubstrateRepoRoot,
				"AGSHARDENING_STATE_FILE="+f.statePath,
			)
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, AGSHardeningRulesMainBody(f, ""))
			if code != 1 {
				t.Fatalf("missing %s exited %d, want 1\nstdout:\n%s\nstderr:\n%s", cmd, code, stdout, stderr)
			}
			want := cmd + " is required\n"
			if stderr != want {
				t.Fatalf("missing %s stderr = %q, want %q\nstdout:\n%s", cmd, stderr, want, stdout)
			}
			if stdout != "" {
				t.Fatalf("missing %s wrote to stdout:\n%s", cmd, stdout)
			}
			log := mustRead(t, f.logPath)
			AGSHardeningRulesAssertLogHasNone(t, log, "groupadd ", "useradd ", "chown ", "systemctl ", "curl ")
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesRuntimeMetadata(t *testing.T) {
	t.Parallel()

	t.Run("carries documented fields and URLs", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		env := envWithPath(f.fakeBin,
			"REMOTE_ALPHA_CONFIG_PATH="+f.configPath,
			"REMOTE_ALPHA_BINARY_PATH="+f.binaryPath,
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_runtime_meta")
		if code != 0 || stderr != "" {
			t.Fatalf("runtime_meta exited %d, stderr %q", code, stderr)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Fatalf("runtime_meta output is not JSON: %v\n%s", err, stdout)
		}
		want := map[string]any{
			"status":       "pass",
			"error":        "",
			"binary_path":  f.binaryPath,
			"config_path":  f.configPath,
			"bind_address": "10.0.0.10",
			"port":         float64(8444),
			"health_url":   "https://10.0.0.10:8444/health",
			"publish_url":  "https://10.0.0.10:8444/v1/artifacts:publish",
			"tls": map[string]any{
				"cert_file":      f.tlsCert,
				"key_file":       f.tlsKey,
				"client_ca_file": f.tlsCA,
			},
			"artifact_registry": map[string]any{
				"base_url":         "https://127.0.0.1:8442",
				"client_cert_file": f.arsCert,
				"client_key_file":  f.arsKey,
				"root_ca_file":     f.arsCA,
				"server_name":      "server.artifact-registry.internal",
			},
			"signer":            map[string]any{"material_location": f.configPath},
			"local_state_paths": []any{},
			"log_sink":          "journald",
			"dependencies":      map[string]any{"ars": true, "egs": false, "es": false},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("runtime metadata:\ngot  %#v\nwant %#v", got, want)
		}
	})

	t.Run("no probe URL without a positive port", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		config := map[string]any{
			"http": map[string]any{"bind_address": "10.0.0.10", "port": 0},
			"tls": map[string]any{
				"cert_file": f.tlsCert, "key_file": f.tlsKey, "client_ca_file": f.tlsCA,
			},
			"dependencies": map[string]any{
				"artifact_registry": map[string]any{
					"base_url": "https://127.0.0.1:8442", "client_cert_file": f.arsCert,
					"client_key_file": f.arsKey, "root_ca_file": f.arsCA, "server_name": "server.artifact-registry.internal",
				},
			},
		}
		writeJSONFile(t, f.configPath, config)
		env := envWithPath(f.fakeBin,
			"REMOTE_ALPHA_CONFIG_PATH="+f.configPath,
			"REMOTE_ALPHA_BINARY_PATH="+f.binaryPath,
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_runtime_meta")
		if code != 0 || stderr != "" {
			t.Fatalf("runtime_meta with port zero exited %d, stderr %q", code, stderr)
		}
		payload := healthProbeResult(t, []byte(stdout))
		if payload["status"] != "pass" || payload["health_url"] != "" || payload["publish_url"] != "" {
			t.Fatalf("port zero runtime metadata: %v", payload)
		}
	})

	t.Run("missing or malformed config reports failure in JSON", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			prepare func(t *testing.T, f *AGSHardeningRulesFixture)
			want    string
		}{
			{"missing", func(t *testing.T, f *AGSHardeningRulesFixture) {
				if err := os.Remove(f.configPath); err != nil {
					t.Fatalf("remove config: %v", err)
				}
			}, "AGS config file does not exist"},
			{"malformed", func(t *testing.T, f *AGSHardeningRulesFixture) {
				if err := os.WriteFile(f.configPath, []byte("not json\n"), 0o600); err != nil {
					t.Fatalf("write malformed config: %v", err)
				}
			}, "read or decode AGS config"},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				f := newAGSHardeningRulesFixture(t)
				tc.prepare(t, f)
				env := envWithPath(f.fakeBin,
					"REMOTE_ALPHA_CONFIG_PATH="+f.configPath,
					"REMOTE_ALPHA_BINARY_PATH="+f.binaryPath,
				)
				stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_runtime_meta")
				if code != 0 || stderr != "" {
					t.Fatalf("runtime_meta %s exited %d, stderr %q", tc.name, code, stderr)
				}
				var got map[string]any
				if err := json.Unmarshal([]byte(stdout), &got); err != nil {
					t.Fatalf("runtime_meta %s output is not JSON: %v\n%s", tc.name, err, stdout)
				}
				if got["status"] != "fail" || !strings.Contains(fmt.Sprint(got["error"]), tc.want) {
					t.Fatalf("runtime_meta %s: %v", tc.name, got)
				}
			})
		}
	})

	t.Run("each required file path must be present", func(t *testing.T) {
		t.Parallel()
		fields := []string{
			"tls.cert_file", "tls.key_file", "tls.client_ca_file",
			"artifact_registry.client_cert_file", "artifact_registry.client_key_file", "artifact_registry.root_ca_file",
		}
		for _, field := range fields {
			field := field
			t.Run(field, func(t *testing.T) {
				t.Parallel()
				f := newAGSHardeningRulesFixture(t)
				var raw map[string]any
				data, err := os.ReadFile(f.configPath)
				if err != nil {
					t.Fatalf("read config: %v", err)
				}
				if err := json.Unmarshal(data, &raw); err != nil {
					t.Fatalf("decode config: %v", err)
				}
				if strings.HasPrefix(field, "artifact_registry.") {
					deps := raw["dependencies"].(map[string]any)
					target := deps["artifact_registry"].(map[string]any)
					delete(target, strings.TrimPrefix(field, "artifact_registry."))
				} else {
					parts := strings.Split(field, ".")
					target := raw
					for _, part := range parts[:len(parts)-1] {
						target = target[part].(map[string]any)
					}
					delete(target, parts[len(parts)-1])
				}
				writeJSONFile(t, f.configPath, raw)
				env := envWithPath(f.fakeBin,
					"REMOTE_ALPHA_CONFIG_PATH="+f.configPath,
					"REMOTE_ALPHA_BINARY_PATH="+f.binaryPath,
				)
				stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_runtime_meta")
				if code != 0 || stderr != "" {
					t.Fatalf("runtime_meta without %s exited %d, stderr %q", field, code, stderr)
				}
				var got map[string]any
				if err := json.Unmarshal([]byte(stdout), &got); err != nil {
					t.Fatalf("runtime_meta output is not JSON: %v\n%s", err, stdout)
				}
				if got["status"] != "fail" || !strings.Contains(fmt.Sprint(got["error"]), "missing required file paths") {
					t.Fatalf("runtime_meta without %s: %v", field, got)
				}
			})
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesHealthEnvMetadata(t *testing.T) {
	t.Parallel()

	t.Run("parses comments, spaces and equals in values", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		envPath := filepath.Join(dir, "healthcheck.env")
		content := strings.Join([]string{
			"# healthcheck certificate paths",
			"",
			"CA_CERT = /certs/ca.pem ",
			"OPERATOR_CERT=/certs/operator-cert.pem",
			"OPERATOR_KEY=/certs/operator-key=value.pem",
			"OTHER=/ignored",
			"line-without-equals",
		}, "\n") + "\n"
		if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write healthcheck env: %v", err)
		}
		env := envWithPath(dir, "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH="+envPath)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_health_env_meta")
		if code != 0 || stderr != "" {
			t.Fatalf("health_env_meta exited %d, stderr %q", code, stderr)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Fatalf("health_env_meta output is not JSON: %v\n%s", err, stdout)
		}
		want := map[string]any{
			"status":        "pass",
			"error":         "",
			"ca_cert":       "/certs/ca.pem",
			"operator_cert": "/certs/operator-cert.pem",
			"operator_key":  "/certs/operator-key=value.pem",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("healthcheck env metadata:\ngot  %#v\nwant %#v", got, want)
		}
	})

	t.Run("each healthcheck env field is required", func(t *testing.T) {
		t.Parallel()
		for _, missing := range []string{"CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"} {
			missing := missing
			t.Run(missing, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				envPath := filepath.Join(dir, "healthcheck.env")
				lines := []string{}
				for _, key := range []string{"CA_CERT", "OPERATOR_CERT", "OPERATOR_KEY"} {
					if key != missing {
						lines = append(lines, key+"=/certs/"+key+".pem")
					}
				}
				if err := os.WriteFile(envPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
					t.Fatalf("write healthcheck env: %v", err)
				}
				env := envWithPath(dir, "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH="+envPath)
				stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_health_env_meta")
				if code != 0 || stderr != "" {
					t.Fatalf("health_env_meta without %s exited %d, stderr %q", missing, code, stderr)
				}
				var got map[string]any
				if err := json.Unmarshal([]byte(stdout), &got); err != nil {
					t.Fatalf("health_env_meta output is not JSON: %v\n%s", err, stdout)
				}
				if got["status"] != "fail" || !strings.Contains(fmt.Sprint(got["error"]), "missing CA_CERT, OPERATOR_CERT, or OPERATOR_KEY") {
					t.Fatalf("health_env_meta without %s: %v", missing, got)
				}
			})
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesVerifyRuntimePathsChecksEveryField(t *testing.T) {
	t.Parallel()

	type fieldRow struct {
		name string
		meta string
		key  string
	}
	rows := []fieldRow{
		{"binary_path", "runtime", "binary_path"},
		{"config_path", "runtime", "config_path"},
		{"tls.cert_file", "runtime", "tls.cert_file"},
		{"tls.key_file", "runtime", "tls.key_file"},
		{"tls.client_ca_file", "runtime", "tls.client_ca_file"},
		{"artifact_registry.client_cert_file", "runtime", "artifact_registry.client_cert_file"},
		{"artifact_registry.client_key_file", "runtime", "artifact_registry.client_key_file"},
		{"artifact_registry.root_ca_file", "runtime", "artifact_registry.root_ca_file"},
		{"ca_cert", "health", "ca_cert"},
		{"operator_cert", "health", "operator_cert"},
		{"operator_key", "health", "operator_key"},
	}
	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			runtime := map[string]any{}
			health := map[string]any{}
			allFiles := map[string]string{
				"binary_path":                        filepath.Join(dir, "files", "binary"),
				"config_path":                        filepath.Join(dir, "files", "config"),
				"tls.cert_file":                      filepath.Join(dir, "files", "cert"),
				"tls.key_file":                       filepath.Join(dir, "files", "key"),
				"tls.client_ca_file":                 filepath.Join(dir, "files", "ca"),
				"artifact_registry.client_cert_file": filepath.Join(dir, "files", "ars-cert"),
				"artifact_registry.client_key_file":  filepath.Join(dir, "files", "ars-key"),
				"artifact_registry.root_ca_file":     filepath.Join(dir, "files", "ars-ca"),
				"ca_cert":                            filepath.Join(dir, "files", "health-ca"),
				"operator_cert":                      filepath.Join(dir, "files", "operator-cert"),
				"operator_key":                       filepath.Join(dir, "files", "operator-key"),
			}
			if err := os.MkdirAll(filepath.Join(dir, "files"), 0o755); err != nil {
				t.Fatalf("mkdir files: %v", err)
			}
			for _, path := range allFiles {
				if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
					t.Fatalf("write %s: %v", path, err)
				}
			}
			for key, path := range allFiles {
				switch {
				case strings.HasPrefix(key, "tls."):
					if runtime["tls"] == nil {
						runtime["tls"] = map[string]any{}
					}
					runtime["tls"].(map[string]any)[strings.TrimPrefix(key, "tls.")] = path
				case strings.HasPrefix(key, "artifact_registry."):
					if runtime["artifact_registry"] == nil {
						runtime["artifact_registry"] = map[string]any{}
					}
					short := strings.TrimPrefix(key, "artifact_registry.")
					runtime["artifact_registry"].(map[string]any)[short] = path
				case key == "binary_path" || key == "config_path":
					runtime[key] = path
				default:
					health[key] = path
				}
			}
			missingPath := filepath.Join(dir, "files", "missing-"+strings.ReplaceAll(tc.name, ".", "-"))
			switch {
			case strings.HasPrefix(tc.key, "tls."):
				runtime["tls"].(map[string]any)[strings.TrimPrefix(tc.key, "tls.")] = missingPath
			case strings.HasPrefix(tc.key, "artifact_registry."):
				deps := runtime["artifact_registry"].(map[string]any)
				deps[strings.TrimPrefix(tc.key, "artifact_registry.")] = missingPath
			case tc.meta == "runtime":
				runtime[tc.key] = missingPath
			default:
				health[tc.key] = missingPath
			}
			runtimePath := filepath.Join(dir, "runtime-meta.json")
			healthPath := filepath.Join(dir, "health-meta.json")
			writeJSONFile(t, runtimePath, runtime)
			writeJSONFile(t, healthPath, health)
			env := envWithPath(dir)
			body := fmt.Sprintf("remote_alpha_ags_hardening_verify_runtime_paths %q %q", runtimePath, healthPath)
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
			if code != 1 {
				t.Fatalf("missing %s exited %d, want 1\nstdout:\n%s\nstderr:\n%s", tc.name, code, stdout, stderr)
			}
			want := tc.name + " does not exist: " + missingPath
			if !strings.Contains(stderr, want) {
				t.Fatalf("missing %s stderr lacks %q:\n%s", tc.name, want, stderr)
			}
			if stdout != "" {
				t.Fatalf("missing %s wrote to stdout:\n%s", tc.name, stdout)
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesUnitExecStartCheck(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		execLine string
		service  string
		wantCode int
		wantText string
	}{
		{"matching binary and config", "", "ags", 0, ""},
		{"wrong binary", "wrong-binary", "ags", 1, "does not contain expected binary path"},
		{"wrong config", "wrong-config", "ags", 1, "does not contain expected config path"},
		{"missing unit output", "empty", "missing", 1, "failed to read ExecStart"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			binaryPath := "/usr/local/lib/execution-substrate/bin/ags"
			configPath := "/etc/execution-substrate/ags.json"
			execStart := binaryPath + " -config " + configPath
			switch tc.execLine {
			case "wrong-binary":
				execStart = "/usr/local/bin/other -config " + configPath
			case "wrong-config":
				execStart = binaryPath + " -config /etc/other.json"
			case "empty":
				execStart = ""
			}
			statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
				"LOG_PATH":              filepath.Join(dir, "calls.log"),
				"SVC_AGS_EXEC_START":    execStart,
				"SVC_AGS_USER":          "ags",
				"SVC_AGS_GROUP":         "ags",
				"SVC_AGS_FRAGMENT_PATH": "/etc/systemd/system/ags.service",
				"SVC_AGS_ACTIVE_STATE":  "active",
				"SVC_AGS_SUB_STATE":     "running",
				"SVC_AGS_ENABLED":       "true",
			})
			env := envWithPath(AGSHardeningRulesSharedBin(t),
				"AGSHARDENING_STATE_FILE="+statePath,
				"REMOTE_ALPHA_SERVICE_NAME="+tc.service,
				"REMOTE_ALPHA_BINARY_PATH="+binaryPath,
				"REMOTE_ALPHA_CONFIG_PATH="+configPath,
			)
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_assert_unit_execstart")
			if code != tc.wantCode {
				t.Fatalf("%s exited %d, want %d\nstdout:\n%s\nstderr:\n%s", tc.name, code, tc.wantCode, stdout, stderr)
			}
			if tc.wantText != "" && !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("%s stderr lacks %q:\n%s", tc.name, tc.wantText, stderr)
			}
			if tc.wantCode == 0 && stderr != "" {
				t.Fatalf("%s wrote stderr:\n%s", tc.name, stderr)
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesSetsOwnershipAndDropIn(t *testing.T) {
	t.Parallel()

	t.Run("apply permissions sets every documented owner and mode", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		logPath := filepath.Join(dir, "calls.log")
		statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
			"LOG_PATH":   logPath,
			"CHMOD_REAL": "false",
		})
		configDir := filepath.Join(dir, "config")
		tlsDir := filepath.Join(dir, "tls")
		arsDir := filepath.Join(dir, "ars")
		for _, d := range []string{configDir, tlsDir, arsDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}
		configPath := filepath.Join(configDir, "ags.json")
		tlsCert := filepath.Join(tlsDir, "ags-server-cert.pem")
		tlsKey := filepath.Join(tlsDir, "ags-server-key.pem")
		tlsCA := filepath.Join(tlsDir, "combined-service-ca-bundle.pem")
		arsCert := filepath.Join(arsDir, "ags-client-cert.pem")
		arsKey := filepath.Join(arsDir, "ags-client-key.pem")
		arsCA := filepath.Join(arsDir, "runtime-ca.pem")
		metaPath := filepath.Join(dir, "runtime.json")
		writeJSONFile(t, metaPath, map[string]any{
			"config_path": configPath,
			"tls": map[string]any{
				"cert_file": tlsCert, "key_file": tlsKey, "client_ca_file": tlsCA,
			},
			"artifact_registry": map[string]any{
				"client_cert_file": arsCert, "client_key_file": arsKey, "root_ca_file": arsCA,
			},
		})
		env := envWithPath(AGSHardeningRulesSharedBin(t),
			"AGSHARDENING_STATE_FILE="+statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		body := fmt.Sprintf("remote_alpha_ags_hardening_apply_permissions %q", metaPath)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("apply_permissions exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		want := []string{
			"chown root:svc-group " + configPath,
			"chmod 0640 " + configPath,
			"chown root:svc-group " + tlsDir,
			"chmod 0710 " + tlsDir,
			"chown root:svc-group " + tlsCert,
			"chmod 0640 " + tlsCert,
			"chown root:svc-group " + tlsKey,
			"chmod 0640 " + tlsKey,
			"chown root:svc-group " + tlsCA,
			"chmod 0640 " + tlsCA,
			"chown root:svc-group " + arsCert,
			"chmod 0640 " + arsCert,
			"chown root:svc-group " + arsKey,
			"chmod 0640 " + arsKey,
			"chown root:svc-group " + arsCA,
			"chmod 0640 " + arsCA,
		}
		got := AGSHardeningRulesLogLines(t, logPath)
		if !slices.Equal(got, want) {
			t.Fatalf("ownership commands:\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("write dropin creates, truncates and sets 0644", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		dropInDir := filepath.Join(dir, "ags.service.d")
		dropInPath := filepath.Join(dropInDir, "10-account.conf")
		env := envWithPath(dir,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
			"REMOTE_ALPHA_SERVICE_DROPIN_DIR="+dropInDir,
			"REMOTE_ALPHA_SERVICE_DROPIN_PATH="+dropInPath,
		)
		body := "umask 077\nremote_alpha_ags_hardening_write_dropin"
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("write_dropin exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		wantContent := "[Service]\nUser=svc-user\nGroup=svc-group\n"
		if got := mustRead(t, dropInPath); got != wantContent {
			t.Fatalf("drop-in content = %q, want %q", got, wantContent)
		}
		info, err := os.Stat(dropInPath)
		if err != nil {
			t.Fatalf("stat drop-in: %v", err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("drop-in mode = %04o, want 0644", info.Mode().Perm())
		}
		if err := os.WriteFile(dropInPath, []byte("stale\n"), 0o644); err != nil {
			t.Fatalf("seed stale drop-in: %v", err)
		}
		stdout, stderr, code = runAGSHardeningRulesCommand(t, env, body)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("write_dropin over existing dir exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if got := mustRead(t, dropInPath); got != wantContent {
			t.Fatalf("drop-in after overwrite = %q, want %q", got, wantContent)
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesEnsuresServiceGroupAndUser(t *testing.T) {
	t.Parallel()

	t.Run("existing group is left alone", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.serviceUser = "svc-user"
		f.serviceGroup = "svc-group"
		f.groupExists = true
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMinimalEnv(f.fakeBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+f.statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ensure_group")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("ensure_group existing exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if got := AGSHardeningRulesLogLines(t, f.logPath); len(got) != 0 {
			t.Fatalf("ensure_group created an existing group: %v", got)
		}
	})

	t.Run("missing group is created system-wide", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.serviceUser = "svc-user"
		f.serviceGroup = "svc-group"
		f.groupExists = false
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMinimalEnv(f.fakeBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+f.statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ensure_group")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("ensure_group missing exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		want := []string{"groupadd --system svc-group"}
		if got := AGSHardeningRulesLogLines(t, f.logPath); !slices.Equal(got, want) {
			t.Fatalf("groupadd calls:\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("existing user with the matching group is left alone", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.serviceUser = "svc-user"
		f.serviceGroup = "svc-group"
		f.userExists = true
		f.userPrimaryGroup = "svc-group"
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMinimalEnv(f.fakeBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+f.statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ensure_user")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("ensure_user existing exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if got := AGSHardeningRulesLogLines(t, f.logPath); len(got) != 0 {
			t.Fatalf("ensure_user recreated an existing user: %v", got)
		}
	})

	t.Run("existing user with another group is refused", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.serviceUser = "svc-user"
		f.serviceGroup = "svc-group"
		f.userExists = true
		f.userPrimaryGroup = "other-group"
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMinimalEnv(f.fakeBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+f.statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ensure_user")
		if code != 1 {
			t.Fatalf("ensure_user wrong group exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "does not use group") {
			t.Fatalf("ensure_user wrong group stderr lacks refusal:\n%s", stderr)
		}
		if got := AGSHardeningRulesLogLines(t, f.logPath); len(got) != 0 {
			t.Fatalf("ensure_user changed an unsuitable existing user: %v", got)
		}
	})

	t.Run("missing user is created with nologin shell", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.serviceUser = "svc-user"
		f.serviceGroup = "svc-group"
		f.userExists = false
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMinimalEnv(f.fakeBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+f.statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ensure_user")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("ensure_user missing exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		shellPath := filepath.Join(f.fakeBin, "nologin")
		want := []string{
			"useradd --system --gid svc-group --home-dir /nonexistent --no-create-home --shell " +
				shellPath + " svc-user",
		}
		if got := AGSHardeningRulesLogLines(t, f.logPath); !slices.Equal(got, want) {
			t.Fatalf("useradd calls:\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("missing user falls back to usr sbin nologin", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.serviceUser = "svc-user"
		f.serviceGroup = "svc-group"
		f.userExists = false
		f.writeAGSHardeningRulesFakeCommands(t)
		dispatcher := AGSHardeningRulesDispatcherCommand(t)
		pathBin := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(pathBin, 0o755); err != nil {
			t.Fatalf("mkdir fallback bin: %v", err)
		}
		for _, name := range []string{"id", "useradd"} {
			if err := os.Symlink(dispatcher, filepath.Join(pathBin, name)); err != nil {
				t.Fatalf("symlink %s: %v", name, err)
			}
		}
		env := AGSHardeningRulesMinimalEnv(pathBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+f.statePath,
			"REMOTE_ALPHA_SERVICE_USER=svc-user",
			"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ensure_user")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("ensure_user fallback exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		want := []string{
			"useradd --system --gid svc-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin svc-user",
		}
		if got := AGSHardeningRulesLogLines(t, f.logPath); !slices.Equal(got, want) {
			t.Fatalf("useradd fallback calls:\ngot  %q\nwant %q", got, want)
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesServiceMetaReportsPosture(t *testing.T) {
	t.Parallel()

	runAGSHardeningRulesServiceMeta := func(t *testing.T, f *AGSHardeningRulesFixture, service string) map[string]any {
		t.Helper()
		env := envWithPath(f.fakeBin, "AGSHARDENING_STATE_FILE="+f.statePath)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_service_meta "+service)
		if code != 0 || stderr != "" {
			t.Fatalf("service_meta %s exited %d, stderr %q", service, code, stderr)
		}
		return healthProbeResult(t, []byte(stdout))
	}

	t.Run("distinct user group and fields", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.services["ags"] = AGSHardeningRulesService{
			User: "svc-user", Group: "svc-group", ActiveState: "active", SubState: "running",
			FragmentPath: "/etc/systemd/system/ags.service",
			ExecStart:    f.binaryPath + " -config " + f.configPath, Enabled: true,
		}
		f.writeAGSHardeningRulesFakeCommands(t)
		got := runAGSHardeningRulesServiceMeta(t, f, "ags")
		want := map[string]any{
			"service":         "ags",
			"user":            "svc-user",
			"group":           "svc-group",
			"exec_start":      f.binaryPath + " -config " + f.configPath,
			"fragment_path":   "/etc/systemd/system/ags.service",
			"active":          true,
			"enabled":         true,
			"sub_state":       "running",
			"effective_user":  "svc-user",
			"effective_group": "svc-group",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("service metadata:\ngot  %#v\nwant %#v", got, want)
		}
	})

	t.Run("inactive and disabled service", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.services["ags"] = AGSHardeningRulesService{
			User: "ags", Group: "ags", ActiveState: "inactive", SubState: "dead",
			FragmentPath: "/etc/systemd/system/ags.service", ExecStart: f.binaryPath, Enabled: false,
		}
		f.writeAGSHardeningRulesFakeCommands(t)
		got := runAGSHardeningRulesServiceMeta(t, f, "ags")
		if got["active"] != false || got["enabled"] != false || got["sub_state"] != "dead" {
			t.Fatalf("inactive service metadata: %v", got)
		}
	})

	t.Run("missing user reports root default", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.services["ags"] = AGSHardeningRulesService{
			User: "", Group: "svc-group", ActiveState: "active", SubState: "running",
			FragmentPath: "/etc/systemd/system/ags.service", ExecStart: f.binaryPath, Enabled: true,
		}
		f.writeAGSHardeningRulesFakeCommands(t)
		got := runAGSHardeningRulesServiceMeta(t, f, "ags")
		if got["effective_user"] != "root(default)" || got["effective_group"] != "svc-group" {
			t.Fatalf("missing user metadata: %v", got)
		}
	})

	t.Run("missing group reports root default", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.services["ags"] = AGSHardeningRulesService{
			User: "svc-user", Group: "", ActiveState: "active", SubState: "running",
			FragmentPath: "/etc/systemd/system/ags.service", ExecStart: f.binaryPath, Enabled: true,
		}
		f.writeAGSHardeningRulesFakeCommands(t)
		got := runAGSHardeningRulesServiceMeta(t, f, "ags")
		if got["effective_user"] != "svc-user" || got["effective_group"] != "root(default)" {
			t.Fatalf("missing group metadata: %v", got)
		}
	})

	t.Run("service name that already ends in .service", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		got := runAGSHardeningRulesServiceMeta(t, f, "ags.service")
		if got["service"] != "ags.service" || got["effective_user"] != "ags" {
			t.Fatalf("service name with suffix metadata: %v", got)
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesPasswordlessSudoProbe(t *testing.T) {
	t.Parallel()

	t.Run("override is reported unchanged", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		env := AGSHardeningRulesMinimalEnv(dir,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=custom-value",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "custom-value" {
			t.Fatalf("sudo override exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	t.Run("non-root reports unknown without probing", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		logPath := filepath.Join(dir, "sudo.log")
		statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
			"ID_ROOT": "1000", "LOG_PATH": logPath,
		})
		env := AGSHardeningRulesMinimalEnv(AGSHardeningRulesSharedBin(t),
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+statePath,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "unknown" {
			t.Fatalf("non-root sudo probe exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if got := AGSHardeningRulesLogLines(t, logPath); len(got) != 0 {
			t.Fatalf("non-root sudo probe called sudo: %v", got)
		}
	})

	t.Run("missing sudo reports unknown", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pathBin := filepath.Join(dir, "bin")
		if err := os.MkdirAll(pathBin, 0o755); err != nil {
			t.Fatalf("mkdir path bin: %v", err)
		}
		if err := os.Symlink(AGSHardeningRulesDispatcherCommand(t), filepath.Join(pathBin, "id")); err != nil {
			t.Fatalf("symlink id: %v", err)
		}
		statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
			"ID_ROOT": "0", "LOG_PATH": filepath.Join(dir, "sudo.log"),
		})
		env := AGSHardeningRulesMinimalEnv(pathBin,
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+statePath,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "unknown" {
			t.Fatalf("missing sudo probe exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	t.Run("probe runs sudo as ds noninteractively", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		logPath := filepath.Join(dir, "sudo.log")
		statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
			"ID_ROOT": "0", "LOG_PATH": logPath, "SUDO_EXIT": "0",
		})
		env := AGSHardeningRulesMinimalEnv(AGSHardeningRulesSharedBin(t),
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+statePath,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "true" {
			t.Fatalf("sudo probe exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		want := []string{"sudo -u ds -H sh -lc sudo -n true >/dev/null 2>&1"}
		if got := AGSHardeningRulesLogLines(t, logPath); !slices.Equal(got, want) {
			t.Fatalf("sudo probe calls:\ngot  %q\nwant %q", got, want)
		}
	})

	t.Run("failed probe reports false", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
			"ID_ROOT": "0", "LOG_PATH": filepath.Join(dir, "sudo.log"), "SUDO_EXIT": "1",
		})
		env := AGSHardeningRulesMinimalEnv(AGSHardeningRulesSharedBin(t),
			"REPO_ROOT="+executionSubstrateRepoRoot,
			"AGSHARDENING_STATE_FILE="+statePath,
			"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_passwordless_sudo_for_ds")
		if code != 0 || stderr != "" || stdout != "false" {
			t.Fatalf("failed sudo probe exited %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesDockerGroupProbe(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		groups     string
		idExit     int
		wantResult string
	}{
		{"no docker group", "ds adm wheel", 0, "true"},
		{"member of docker", "ds docker", 0, "false"},
		{"group name contains docker", "ds dockerd", 0, "true"},
		{"only docker", "docker", 0, "false"},
		{"id fails", "", 1, "unknown"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			state := map[string]string{"DOCKER_GROUPS": tc.groups}
			if tc.idExit != 0 {
				state["DOCKER_GROUPS_FAIL"] = "true"
			}
			statePath := AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), state)
			env := envWithPath(AGSHardeningRulesSharedBin(t),
				"REPO_ROOT="+executionSubstrateRepoRoot,
				"AGSHARDENING_STATE_FILE="+statePath,
			)
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, "remote_alpha_ags_hardening_ds_not_in_docker_group")
			if code != 0 || stderr != "" || stdout != tc.wantResult {
				t.Fatalf("%s exited %d, stdout %q, stderr %q", tc.name, code, stdout, stderr)
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesPreflightFailuresStopBeforeHostChanges(t *testing.T) {
	t.Parallel()

	hostCalls := []string{
		"groupadd ", "useradd ", "chown ", "curl ",
		"systemctl daemon-reload", "systemctl enable ", "systemctl restart ",
	}
	type row struct {
		name       string
		setup      func(t *testing.T, f *AGSHardeningRulesFixture)
		wantStderr string
		wantLog    string
		forbidLog  []string
	}
	rows := []row{
		{
			name: "runtime config missing",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				if err := os.Remove(f.configPath); err != nil {
					t.Fatalf("remove config: %v", err)
				}
			},
			wantStderr: "AGS config file does not exist",
			forbidLog:  hostCalls,
		},
		{
			name: "runtime config malformed",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				if err := os.WriteFile(f.configPath, []byte("not json\n"), 0o600); err != nil {
					t.Fatalf("write malformed config: %v", err)
				}
			},
			wantStderr: "read or decode AGS config",
			forbidLog:  hostCalls,
		},
		{
			name: "runtime config missing required path",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				data, err := os.ReadFile(f.configPath)
				if err != nil {
					t.Fatalf("read config: %v", err)
				}
				var raw map[string]any
				if err := json.Unmarshal(data, &raw); err != nil {
					t.Fatalf("decode config: %v", err)
				}
				tls := raw["tls"].(map[string]any)
				delete(tls, "key_file")
				writeJSONFile(t, f.configPath, raw)
			},
			wantStderr: "missing required file paths",
			forbidLog:  hostCalls,
		},
		{
			name: "healthcheck env missing",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				if err := os.Remove(f.healthcheckEnvPath); err != nil {
					t.Fatalf("remove healthcheck env: %v", err)
				}
			},
			wantStderr: "healthcheck env file does not exist",
			forbidLog:  hostCalls,
		},
		{
			name: "healthcheck env incomplete",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				content := "CA_CERT=" + f.tlsCA + "\nOPERATOR_CERT=" + f.operatorCert + "\n"
				if err := os.WriteFile(f.healthcheckEnvPath, []byte(content), 0o600); err != nil {
					t.Fatalf("write incomplete healthcheck env: %v", err)
				}
			},
			wantStderr: "missing CA_CERT, OPERATOR_CERT, or OPERATOR_KEY",
			forbidLog:  hostCalls,
		},
		{
			name: "referenced TLS file missing",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				if err := os.Remove(f.tlsCA); err != nil {
					t.Fatalf("remove tls ca: %v", err)
				}
			},
			wantStderr: "tls.client_ca_file does not exist: ",
			forbidLog:  hostCalls,
		},
		{
			name: "unit ExecStart wrong binary",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				svc := f.services["ags"]
				svc.ExecStart = "/usr/local/bin/other -config " + f.configPath
				f.services["ags"] = svc
				f.writeAGSHardeningRulesFakeCommands(t)
			},
			wantStderr: "does not contain expected binary path",
			forbidLog:  hostCalls,
		},
		{
			name: "unit ExecStart wrong config",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				svc := f.services["ags"]
				svc.ExecStart = f.binaryPath + " -config /etc/other.json"
				f.services["ags"] = svc
				f.writeAGSHardeningRulesFakeCommands(t)
			},
			wantStderr: "does not contain expected config path",
			forbidLog:  hostCalls,
		},
		{
			name: "groupadd fails",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				f.groupExists = false
				f.groupAddFail = true
				f.writeAGSHardeningRulesFakeCommands(t)
			},
			wantStderr: "groupadd failed",
			wantLog:    "groupadd --system ags",
			forbidLog:  []string{"useradd ", "chown ", "curl ", "systemctl daemon-reload", "systemctl enable "},
		},
		{
			name: "existing user has wrong primary group",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				f.userExists = true
				f.userPrimaryGroup = "other-group"
				f.writeAGSHardeningRulesFakeCommands(t)
			},
			wantStderr: "does not use group",
			forbidLog:  hostCalls,
		},
		{
			name: "useradd fails",
			setup: func(t *testing.T, f *AGSHardeningRulesFixture) {
				f.userExists = false
				f.userAddFail = true
				f.writeAGSHardeningRulesFakeCommands(t)
			},
			wantStderr: "useradd failed",
			wantLog:    "useradd --system --gid ags",
			forbidLog:  []string{"chown ", "curl ", "systemctl daemon-reload", "systemctl enable "},
		},
	}
	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAGSHardeningRulesFixture(t)
			tc.setup(t, f)
			f.writeAGSHardeningRulesFakeCommands(t)
			env := AGSHardeningRulesMainEnv(f)
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, AGSHardeningRulesMainBody(f, ""))
			if code != 1 {
				t.Fatalf("%s exited %d, want 1\nstdout:\n%s\nstderr:\n%s", tc.name, code, stdout, stderr)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Fatalf("%s stderr lacks %q:\n%s", tc.name, tc.wantStderr, stderr)
			}
			if stdout != "" {
				t.Fatalf("%s wrote to stdout:\n%s", tc.name, stdout)
			}
			log := mustRead(t, f.logPath)
			if tc.wantLog != "" && !strings.Contains(log, tc.wantLog) {
				t.Fatalf("%s log lacks %q:\n%s", tc.name, tc.wantLog, log)
			}
			AGSHardeningRulesAssertLogHasNone(t, log, tc.forbidLog...)
			if _, err := os.Stat(f.summaryPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s wrote summary or stat failed: %v", tc.name, err)
			}
			if _, err := os.Stat(f.dropInPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s wrote drop-in or stat failed: %v", tc.name, err)
			}
			entries, err := os.ReadDir(f.tmpDir)
			if err != nil {
				t.Fatalf("%s read temp dir: %v", tc.name, err)
			}
			if len(entries) != 0 {
				t.Fatalf("%s left temporary entries: %v", tc.name, entries)
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesProbesUseMutualTLSRequest(t *testing.T) {
	t.Parallel()

	writeAGSHardeningRulesCurlState := func(t *testing.T, dir, logPath, body string, status string) string {
		t.Helper()
		return AGSHardeningRulesWriteState(t, filepath.Join(dir, "state.env"), map[string]string{
			"LOG_PATH":            logPath,
			"CURL_HEALTH_STATUS":  status,
			"CURL_HEALTH_BODY":    body,
			"CURL_PUBLISH_STATUS": status,
			"CURL_PUBLISH_BODY":   body,
		})
	}

	newAGSHardeningRulesProbeMeta := func(t *testing.T, dir string) (string, string) {
		t.Helper()
		runtimePath := filepath.Join(dir, "runtime.json")
		healthPath := filepath.Join(dir, "health-meta.json")
		writeJSONFile(t, runtimePath, map[string]any{
			"health_url":  "https://ags.example:8444/health",
			"publish_url": "https://ags.example:8444/v1/artifacts:publish",
		})
		writeJSONFile(t, healthPath, map[string]any{
			"ca_cert":       "/certs/ca.pem",
			"operator_cert": "/certs/operator-cert.pem",
			"operator_key":  "/certs/operator-key.pem",
		})
		return runtimePath, healthPath
	}

	t.Run("health probe sends ready answer with operator mTLS", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		logPath := filepath.Join(dir, "curl.log")
		body := `{"status":"healthy","ready":true,"service":"artifact-governance",` +
			`"additional_properties":{"dependencies":{"artifact_registry":"healthy"}}}`
		statePath := writeAGSHardeningRulesCurlState(t, dir, logPath, body, "200")
		runtimePath, healthPath := newAGSHardeningRulesProbeMeta(t, dir)
		env := envWithPath(AGSHardeningRulesSharedBin(t), "AGSHARDENING_STATE_FILE="+statePath)
		responsePath := filepath.Join(dir, "health.out")
		errorPath := filepath.Join(dir, "health.err")
		command := fmt.Sprintf("remote_alpha_ags_hardening_health_probe_meta %q %q %q %q", runtimePath, healthPath, responsePath, errorPath)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, command)
		if code != 0 || stderr != "" {
			t.Fatalf("health probe exited %d, stderr %q", code, stderr)
		}
		got := healthProbeResult(t, []byte(stdout))
		if got["status"] != "pass" || got["url"] != "https://ags.example:8444/health" {
			t.Fatalf("health probe metadata: %v", got)
		}
		if got["service"] != "artifact-governance" || got["dependency_artifact_registry"] != "healthy" {
			t.Fatalf("health probe service fields: %v", got)
		}
		lines := AGSHardeningRulesLogLines(t, logPath)
		for _, token := range []string{"--fail-with-body", "--silent", "--show-error"} {
			if !slices.Contains(lines, token) {
				t.Fatalf("health curl missing %s: %v", token, lines)
			}
		}
		for option, want := range map[string]string{
			"--cacert": "/certs/ca.pem",
			"--cert":   "/certs/operator-cert.pem",
			"--key":    "/certs/operator-key.pem",
		} {
			if gotArg := AGSHardeningRulesLogArgAfter(t, lines, option); gotArg != want {
				t.Fatalf("health curl %s = %q, want %q in %v", option, gotArg, want, lines)
			}
		}
		if !slices.Contains(lines, "https://ags.example:8444/health") {
			t.Fatalf("health curl URL missing: %v", lines)
		}
	})

	t.Run("publish probe sends request body with operator mTLS", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		logPath := filepath.Join(dir, "curl.log")
		statePath := writeAGSHardeningRulesCurlState(t, dir, logPath,
			`{"published":true,"artifact_digest":"sha256:test-artifact"}`, "200")
		runtimePath, healthPath := newAGSHardeningRulesProbeMeta(t, dir)
		env := envWithPath(AGSHardeningRulesSharedBin(t), "AGSHARDENING_STATE_FILE="+statePath)
		responsePath := filepath.Join(dir, "publish.out")
		errorPath := filepath.Join(dir, "publish.err")
		requestPath := filepath.Join(dir, "publish-request.json")
		command := fmt.Sprintf(
			"remote_alpha_ags_hardening_publish_probe_meta %q %q %q %q %q",
			runtimePath, healthPath, responsePath, errorPath, requestPath,
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, command)
		if code != 0 || stderr != "" {
			t.Fatalf("publish probe exited %d, stderr %q", code, stderr)
		}
		got := healthProbeResult(t, []byte(stdout))
		want := map[string]any{
			"status":          "pass",
			"url":             "https://ags.example:8444/v1/artifacts:publish",
			"published":       true,
			"artifact_digest": "sha256:test-artifact",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("publish probe metadata:\ngot  %#v\nwant %#v", got, want)
		}
		if _, err := os.Stat(requestPath); err != nil {
			t.Fatalf("publish request file missing: %v", err)
		}
		lines := AGSHardeningRulesLogLines(t, logPath)
		if !slices.Contains(lines, "--fail-with-body") {
			t.Fatalf("publish curl missing --fail-with-body: %v", lines)
		}
		for option, want := range map[string]string{
			"--cacert": "/certs/ca.pem",
			"--cert":   "/certs/operator-cert.pem",
			"--key":    "/certs/operator-key.pem",
			"--header": "content-type: application/json",
			"--data":   "@" + requestPath,
		} {
			if gotArg := AGSHardeningRulesLogArgAfter(t, lines, option); gotArg != want {
				t.Fatalf("publish curl %s = %q, want %q in %v", option, gotArg, want, lines)
			}
		}
		if !slices.Contains(lines, "https://ags.example:8444/v1/artifacts:publish") {
			t.Fatalf("publish curl URL missing: %v", lines)
		}
	})

	t.Run("publish probe fails unless published is boolean true", func(t *testing.T) {
		t.Parallel()
		for _, body := range []string{`{"published":false}`, `{"published":"true"}`} {
			body := body
			t.Run(body, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				fakeBinLog := filepath.Join(dir, "curl.log")
				statePath := writeAGSHardeningRulesCurlState(t, dir, fakeBinLog, body, "200")
				runtimePath, healthPath := newAGSHardeningRulesProbeMeta(t, dir)
				env := envWithPath(AGSHardeningRulesSharedBin(t), "AGSHARDENING_STATE_FILE="+statePath)
				command := fmt.Sprintf(
					"remote_alpha_ags_hardening_publish_probe_meta %q %q %q %q %q",
					runtimePath, healthPath, filepath.Join(dir, "out"), filepath.Join(dir, "err"),
					filepath.Join(dir, "request.json"),
				)
				stdout, stderr, code := runAGSHardeningRulesCommand(t, env, command)
				if code != 0 || stderr != "" {
					t.Fatalf("publish probe false exited %d, stderr %q", code, stderr)
				}
				got := healthProbeResult(t, []byte(stdout))
				if got["status"] != "fail" || got["published"] != false {
					t.Fatalf("publish probe answer %s: %v", body, got)
				}
			})
		}
	})

	t.Run("publish probe curl failure returns failure with error", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		logPath := filepath.Join(dir, "curl.log")
		statePath := writeAGSHardeningRulesCurlState(t, dir, logPath, `{}`, "503")
		runtimePath, healthPath := newAGSHardeningRulesProbeMeta(t, dir)
		env := envWithPath(AGSHardeningRulesSharedBin(t), "AGSHARDENING_STATE_FILE="+statePath)
		command := fmt.Sprintf(
			"remote_alpha_ags_hardening_publish_probe_meta %q %q %q %q %q",
			runtimePath, healthPath, filepath.Join(dir, "out"), filepath.Join(dir, "err"),
			filepath.Join(dir, "request.json"),
		)
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, command)
		if code != 1 {
			t.Fatalf("publish probe curl failure exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		got := healthProbeResult(t, []byte(stdout))
		if got["status"] != "fail" || !strings.Contains(fmt.Sprint(got["error"]), "curl: (22)") {
			t.Fatalf("publish probe curl failure metadata: %v", got)
		}
	})
}

func TestRemoteAlphaAGSHardeningRulesPublishRequestIsStable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	requestPath := filepath.Join(dir, "publish-request.json")
	env := envWithPath(dir)
	body := fmt.Sprintf("remote_alpha_ags_hardening_write_publish_request %q", requestPath)
	stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("write_publish_request exited %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	raw, err := os.ReadFile(requestPath)
	if err != nil {
		t.Fatalf("read publish request: %v", err)
	}
	intent := map[string]any{
		"kind":       "remote-alpha-ags-publish-probe-host-local",
		"entrypoint": "./entrypoint",
		"args":       []any{},
		"scope":      "remote-host-local-operator",
	}
	derivation := map[string]any{
		"kind":                "static-script",
		"platform":            "docker",
		"constraints_profile": "bounded-default",
	}
	payload := []byte("#!/bin/sh\necho remote-alpha-ags-publish-probe-host-local\n")
	buildLog := []byte("remote-alpha-ags-publish-probe-host-local\n")
	want := map[string]any{
		"artifact_payload_b64": base64.StdEncoding.EncodeToString(payload),
		"artifact": map[string]any{
			"artifact_type": "static-script",
			"intent_digest": AGSHardeningRulesLabeledDigestJSON(t, intent),
		},
		"publication": map[string]any{
			"policy_decisions": []any{map[string]any{"rule": "allow", "result": "applied"}},
			"build_log_digest": AGSHardeningRulesLabeledDigestBytes(buildLog),
		},
		"admission": map[string]any{
			"runtime": map[string]any{
				"environment_variables": []any{},
				"required_capabilities": []any{},
			},
			"access": map[string]any{"network_access": false},
			"derivation": map[string]any{
				"derivation_spec_digest": AGSHardeningRulesLabeledDigestJSON(t, derivation),
				"output_id":              "runtime",
			},
			"workload": map[string]any{"target_platform": "docker"},
		},
	}
	encoded, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatalf("marshal expected request: %v", err)
	}
	expectedRaw := append(encoded, '\n')
	if !bytes.Equal(raw, expectedRaw) {
		t.Fatalf("publish request raw body:\ngot:\n%s\nwant:\n%s", raw, expectedRaw)
	}
}

type agsHardeningRulesSummaryFixture struct {
	SummaryPath           string
	RuntimePath           string
	AGSPath               string
	ARSPath               string
	EGSPath               string
	ESPath                string
	HealthPath            string
	PublishPath           string
	OwnershipPath         string
	DropInPath            string
	DSNotInDockerGroup    string
	PasswordlessSudoForDS string
	OverallOK             string
}

func newAGSHardeningRulesSummaryFixture(t *testing.T) *agsHardeningRulesSummaryFixture {
	t.Helper()
	dir := t.TempDir()
	return &agsHardeningRulesSummaryFixture{
		SummaryPath:           filepath.Join(dir, "nested", "summary", "ags-service-hardening-summary.json"),
		RuntimePath:           filepath.Join(dir, "runtime.json"),
		AGSPath:               filepath.Join(dir, "ags.json"),
		ARSPath:               filepath.Join(dir, "ars.json"),
		EGSPath:               filepath.Join(dir, "egs.json"),
		ESPath:                filepath.Join(dir, "es.json"),
		HealthPath:            filepath.Join(dir, "health.json"),
		PublishPath:           filepath.Join(dir, "publish.json"),
		OwnershipPath:         filepath.Join(dir, "ownership.json"),
		DropInPath:            filepath.Join(dir, "ags.service.d", "10-account.conf"),
		DSNotInDockerGroup:    "true",
		PasswordlessSudoForDS: "false",
		OverallOK:             "true",
	}
}

func (f *agsHardeningRulesSummaryFixture) command() string {
	return fmt.Sprintf(
		"remote_alpha_ags_hardening_write_summary %q %q %q %q %q %q %q %q %q %q %q %q",
		f.SummaryPath,
		f.RuntimePath,
		f.AGSPath,
		f.ARSPath,
		f.EGSPath,
		f.ESPath,
		f.HealthPath,
		f.PublishPath,
		f.DSNotInDockerGroup,
		f.PasswordlessSudoForDS,
		f.OwnershipPath,
		f.OverallOK,
	)
}

func TestRemoteAlphaAGSHardeningRulesWriteSummaryRecordsSlice(t *testing.T) {
	t.Parallel()
	f := newAGSHardeningRulesSummaryFixture(t)
	f.DSNotInDockerGroup = "ds-custom"
	f.PasswordlessSudoForDS = "pass-custom"
	dir := filepath.Dir(f.SummaryPath)
	if err := os.MkdirAll(filepath.Dir(f.DropInPath), 0o755); err != nil {
		t.Fatalf("mkdir drop-in dir: %v", err)
	}
	if err := os.WriteFile(f.DropInPath, []byte("[Service]\nUser=svc-user\nGroup=svc-group\n"), 0o644); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	env := envWithPath(dir,
		"REMOTE_ALPHA_SERVICE_USER=svc-user",
		"REMOTE_ALPHA_SERVICE_GROUP=svc-group",
		"REMOTE_ALPHA_SERVICE_DROPIN_PATH="+f.DropInPath,
	)
	writeJSONFile(t, f.RuntimePath, map[string]any{
		"binary_path": "/usr/local/lib/execution-substrate/bin/ags",
		"config_path": "/etc/execution-substrate/ags.json",
		"health_url":  "https://10.0.0.10:8444/health",
		"publish_url": "https://10.0.0.10:8444/v1/artifacts:publish",
		"tls": map[string]any{
			"cert_file":      "/etc/execution-substrate/tls/ags-server-cert.pem",
			"key_file":       "/etc/execution-substrate/tls/ags-server-key.pem",
			"client_ca_file": "/etc/execution-substrate/tls/combined-service-ca-bundle.pem",
		},
		"artifact_registry": map[string]any{
			"base_url":         "https://127.0.0.1:8442",
			"client_cert_file": "/etc/execution-substrate/tls/ags-client-cert.pem",
			"client_key_file":  "/etc/execution-substrate/tls/ags-client-key.pem",
			"root_ca_file":     "/etc/execution-substrate/tls/runtime-ca.pem",
			"server_name":      "server.artifact-registry.internal",
		},
		"signer":            map[string]any{"material_location": "/etc/execution-substrate/ags.json"},
		"local_state_paths": []any{"/var/lib/ags/state"},
		"log_sink":          "journald",
		"dependencies":      map[string]any{"ars": true, "egs": false, "es": false},
	})
	writeAGSHardeningRulesSummaryMeta := func(path, name, user, group, active, enabled string) {
		writeJSONFile(t, path, map[string]any{
			"service": name, "user": user, "group": group, "exec_start": name + "-exec-start",
			"fragment_path": "/etc/systemd/system/" + name + ".service", "active": active == "true",
			"enabled": enabled == "true", "sub_state": "running",
			"effective_user": user, "effective_group": group,
		})
	}
	writeAGSHardeningRulesSummaryMeta(f.AGSPath, "ags", "svc-user", "svc-group", "true", "false")
	writeAGSHardeningRulesSummaryMeta(f.ARSPath, "ars", "ars", "ars", "true", "true")
	writeAGSHardeningRulesSummaryMeta(f.EGSPath, "egs", "egs", "egs", "true", "true")
	writeAGSHardeningRulesSummaryMeta(f.ESPath, "es", "es", "es", "true", "true")
	writeJSONFile(t, f.HealthPath, map[string]any{
		"status": "pass", "url": "https://10.0.0.10:8444/health", "ready": true, "service": "artifact-governance",
	})
	writeJSONFile(t, f.PublishPath, map[string]any{
		"status": "pass", "url": "https://10.0.0.10:8444/v1/artifacts:publish", "published": true,
		"artifact_digest": "sha256:test-artifact",
	})
	ownershipItem := func(path, owner, mode string) map[string]any {
		return map[string]any{
			"path": path, "expected_owner": owner, "expected_mode": mode,
			"actual_owner": owner, "actual_mode": mode, "status": "pass",
		}
	}
	ownership := map[string]any{
		"status": "pass",
		"items": []any{
			ownershipItem("/etc/execution-substrate/ags.json", "root:svc-group", "0640"),
			ownershipItem("/etc/execution-substrate/tls", "root:svc-group", "0710"),
			ownershipItem("/etc/execution-substrate/tls/ags-server-cert.pem", "root:svc-group", "0640"),
			ownershipItem("/etc/execution-substrate/tls/ags-server-key.pem", "root:svc-group", "0640"),
			ownershipItem("/etc/execution-substrate/tls/combined-service-ca-bundle.pem", "root:svc-group", "0640"),
			ownershipItem("/etc/execution-substrate/tls/ags-client-cert.pem", "root:svc-group", "0640"),
			ownershipItem("/etc/execution-substrate/tls/ags-client-key.pem", "root:svc-group", "0640"),
			ownershipItem("/etc/execution-substrate/tls/runtime-ca.pem", "root:svc-group", "0640"),
		},
	}
	writeJSONFile(t, f.OwnershipPath, ownership)
	stdout, stderr, code := runAGSHardeningRulesCommand(t, env, f.command())
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("write_summary exited %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	raw, err := os.ReadFile(f.SummaryPath)
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("summary is not JSON: %v\n%s", err, raw)
	}
	checkedAt, _ := got["checked_at"].(string)
	if !strings.HasSuffix(checkedAt, "Z") {
		t.Fatalf("checked_at %q does not end in Z", checkedAt)
	}
	if _, err := time.Parse(time.RFC3339, checkedAt); err != nil {
		t.Fatalf("checked_at %q is not RFC3339: %v", checkedAt, err)
	}
	delete(got, "checked_at")
	health := map[string]any{
		"status": "pass", "url": "https://10.0.0.10:8444/health", "ready": true, "service": "artifact-governance",
	}
	publish := map[string]any{
		"status": "pass", "url": "https://10.0.0.10:8444/v1/artifacts:publish", "published": true,
		"artifact_digest": "sha256:test-artifact",
	}
	tlsFiles := []any{
		map[string]any{"path": "/etc/execution-substrate/tls/ags-server-cert.pem", "owner": "root:svc-group", "mode": "0640"},
		map[string]any{"path": "/etc/execution-substrate/tls/ags-server-key.pem", "owner": "root:svc-group", "mode": "0640"},
		map[string]any{"path": "/etc/execution-substrate/tls/combined-service-ca-bundle.pem", "owner": "root:svc-group", "mode": "0640"},
		map[string]any{"path": "/etc/execution-substrate/tls/ags-client-cert.pem", "owner": "root:svc-group", "mode": "0640"},
		map[string]any{"path": "/etc/execution-substrate/tls/ags-client-key.pem", "owner": "root:svc-group", "mode": "0640"},
		map[string]any{"path": "/etc/execution-substrate/tls/runtime-ca.pem", "owner": "root:svc-group", "mode": "0640"},
	}
	want := map[string]any{
		"schema_version": "execution-substrate.remote-alpha.ags-service-hardening-summary.v1",
		"slice": map[string]any{
			"name":                       "remote-alpha-ags-service-hardening",
			"classification":             "hardening_slice",
			"not_a_new_happy_path_proof": true,
		},
		"service": map[string]any{
			"name": "ags", "user": "svc-user", "group": "svc-group",
			"binary_path": "/usr/local/lib/execution-substrate/bin/ags",
			"config_path": "/etc/execution-substrate/ags.json",
			"health_url":  "https://10.0.0.10:8444/health",
			"publish_url": "https://10.0.0.10:8444/v1/artifacts:publish",
			"active":      true, "enabled": false, "fragment_path": "/etc/systemd/system/ags.service",
			"exec_start": "ags-exec-start",
		},
		"dependencies": map[string]any{
			"artifact_registry": map[string]any{
				"base_url": "https://127.0.0.1:8442", "client_cert_file": "/etc/execution-substrate/tls/ags-client-cert.pem",
				"client_key_file": "/etc/execution-substrate/tls/ags-client-key.pem",
				"root_ca_file":    "/etc/execution-substrate/tls/runtime-ca.pem",
				"server_name":     "server.artifact-registry.internal",
			},
			"server_tls": map[string]any{
				"cert_file":      "/etc/execution-substrate/tls/ags-server-cert.pem",
				"key_file":       "/etc/execution-substrate/tls/ags-server-key.pem",
				"client_ca_file": "/etc/execution-substrate/tls/combined-service-ca-bundle.pem",
			},
			"signer":            map[string]any{"material_location": "/etc/execution-substrate/ags.json"},
			"local_state_paths": []any{"/var/lib/ags/state"},
			"log_sink":          "journald",
			"depends_on_ars":    true, "depends_on_egs": false, "depends_on_es": false,
		},
		"ownership_model": map[string]any{
			"account": map[string]any{"user": "svc-user", "group": "svc-group"},
			"config_file": map[string]any{
				"path": "/etc/execution-substrate/ags.json", "owner": "root:svc-group", "mode": "0640",
			},
			"tls_directory": map[string]any{
				"path": "/etc/execution-substrate/tls", "owner": "root:svc-group", "mode": "0710",
			},
			"tls_files": tlsFiles,
			"systemd_dropin": map[string]any{
				"path": f.DropInPath, "user": "svc-user", "group": "svc-group",
			},
		},
		"validation": map[string]any{
			"local_health": health, "local_publish_probe": publish,
			"ownership":           ownership,
			"ars_service_posture": readJSONFile(t, f.ARSPath),
			"egs_service_posture": readJSONFile(t, f.EGSPath),
			"es_service_posture":  readJSONFile(t, f.ESPath),
			"mac_health_probe":    "not_exercised", "mac_publish_probe": "not_exercised",
		},
		"preserved_remote_path": map[string]any{
			"direct_https_mtls": true, "no_bridge": true, "no_shared_filesystem": true,
			"ags_health_path":                       "https://10.0.0.10:8444/health",
			"ags_publish_path":                      "https://10.0.0.10:8444/v1/artifacts:publish",
			"current_cp_es_im_boundaries_preserved": true,
		},
		"security": map[string]any{
			"ds_not_in_docker_group": "ds-custom", "passwordless_sudo_for_ds": "pass-custom",
			"secret_material_in_summary": false,
		},
		"not_claimed": map[string]any{
			"es_runtime_hardening":           "not_claimed",
			"submit_runtime_profile_changes": "not_claimed",
			"spire_selector_model_changes":   "not_claimed",
			"new_remote_happy_path_proof":    "not_claimed",
		},
		"result": map[string]any{
			"status": "pass",
			"ok":     true,
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("summary:\ngot  %#v\nwant %#v", got, want)
	}
}

func TestRemoteAlphaAGSHardeningRulesMainPassOrdersStepsAndSetsSummaryMode(t *testing.T) {
	t.Parallel()
	f := newAGSHardeningRulesFixture(t)
	env := AGSHardeningRulesMainEnv(f)
	body := AGSHardeningRulesMainBody(f, "umask 077")
	stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
	if code != 0 || stderr != "" {
		t.Fatalf("main exited %d, stderr %q", code, stderr)
	}
	if got := strings.TrimSpace(stdout); got != f.summaryPath {
		t.Fatalf("main stdout = %q, want %q", got, f.summaryPath)
	}
	info, err := os.Stat(f.summaryPath)
	if err != nil {
		t.Fatalf("stat summary: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("summary mode = %04o, want 0644", info.Mode().Perm())
	}
	log := mustRead(t, f.logPath)
	var systemctlLines []string
	for _, line := range AGSHardeningRulesLogLines(t, f.logPath) {
		if strings.HasPrefix(line, "systemctl ") {
			systemctlLines = append(systemctlLines, line)
		}
	}
	wantSystemctl := []string{
		"systemctl show ags.service -p ExecStart",
		"systemctl daemon-reload",
		"systemctl enable ags.service",
		"systemctl restart ags.service",
		"systemctl show ags.service -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState",
		"systemctl is-enabled --quiet ags.service",
		"systemctl show ars.service -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState",
		"systemctl is-enabled --quiet ars.service",
		"systemctl show egs.service -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState",
		"systemctl is-enabled --quiet egs.service",
		"systemctl show es.service -p User -p Group -p ExecStart -p FragmentPath -p ActiveState -p SubState",
		"systemctl is-enabled --quiet es.service",
	}
	if !slices.Equal(systemctlLines, wantSystemctl) {
		t.Fatalf("systemctl calls:\ngot  %q\nwant %q", systemctlLines, wantSystemctl)
	}
	AGSHardeningRulesAssertLogHasNone(t, log, "groupadd ", "useradd ")
	if entries, err := os.ReadDir(f.tmpDir); err != nil || len(entries) != 0 {
		t.Fatalf("main left temp entries %v, err %v", entries, err)
	}
}

func TestRemoteAlphaAGSHardeningRulesMainFailsOnValidationFailure(t *testing.T) {
	t.Parallel()

	type row struct {
		name    string
		setup   func(t *testing.T, f *AGSHardeningRulesFixture) []string
		summary func(t *testing.T, summary map[string]any)
	}
	rows := []row{
		{"ags effective user", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["ags"]
			svc.User = "other-user"
			f.services["ags"] = svc
			return nil
		}, nil},
		{"ags effective group", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["ags"]
			svc.Group = "other-group"
			f.services["ags"] = svc
			return nil
		}, nil},
		{"ags inactive", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["ags"]
			svc.ActiveState = "inactive"
			f.services["ags"] = svc
			return nil
		}, nil},
		{"ags disabled", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["ags"]
			svc.Enabled = false
			f.services["ags"] = svc
			return nil
		}, nil},
		{"ars effective user", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["ars"]
			svc.User = "other-user"
			f.services["ars"] = svc
			return nil
		}, nil},
		{"ars effective group", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["ars"]
			svc.Group = "other-group"
			f.services["ars"] = svc
			return nil
		}, nil},
		{"egs effective user", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["egs"]
			svc.User = "other-user"
			f.services["egs"] = svc
			return nil
		}, nil},
		{"egs effective group", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["egs"]
			svc.Group = "other-group"
			f.services["egs"] = svc
			return nil
		}, nil},
		{"es effective user", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["es"]
			svc.User = "other-user"
			f.services["es"] = svc
			return nil
		}, nil},
		{"es effective group", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			svc := f.services["es"]
			svc.Group = "other-group"
			f.services["es"] = svc
			return nil
		}, nil},
		{"health answer not ready", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			f.healthMetaStatus = "fail"
			return nil
		}, func(t *testing.T, summary map[string]any) {
			validation := jsonMap(t, summary["validation"])
			if jsonMap(t, validation["local_health"])["status"] != "fail" {
				t.Fatalf("summary local_health did not record failure: %v", summary)
			}
		}},
		{"publish answer not published", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			f.publishMetaStatus = "fail"
			return nil
		}, func(t *testing.T, summary map[string]any) {
			validation := jsonMap(t, summary["validation"])
			if jsonMap(t, validation["local_publish_probe"])["status"] != "fail" {
				t.Fatalf("summary local_publish_probe did not record failure: %v", summary)
			}
		}},
		{"ds in docker group", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			f.dockerGroups = "ds docker"
			return nil
		}, func(t *testing.T, summary map[string]any) {
			security := jsonMap(t, summary["security"])
			if security["ds_not_in_docker_group"] != "false" {
				t.Fatalf("summary security did not record docker membership: %v", summary)
			}
		}},
		{"passwordless sudo true", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			return []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=true"}
		}, nil},
		{"passwordless sudo unknown", func(t *testing.T, f *AGSHardeningRulesFixture) []string {
			return []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=unknown"}
		}, nil},
	}
	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAGSHardeningRulesFixture(t)
			extra := tc.setup(t, f)
			f.writeAGSHardeningRulesFakeCommands(t)
			env := AGSHardeningRulesMainEnv(f, extra...)
			body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, false))
			stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
			if code != 1 {
				t.Fatalf("%s exited %d, want 1\nstdout:\n%s\nstderr:\n%s", tc.name, code, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("%s printed success on stdout:\n%s", tc.name, stdout)
			}
			if !strings.Contains(stderr, f.summaryPath) {
				t.Fatalf("%s stderr does not name summary %s:\n%s", tc.name, f.summaryPath, stderr)
			}
			if _, err := os.Stat(f.summaryPath); err != nil {
				t.Fatalf("%s did not write summary: %v", tc.name, err)
			}
			if tc.summary != nil {
				tc.summary(t, readJSONFile(t, f.summaryPath))
			}
		})
	}
}

func TestRemoteAlphaAGSHardeningRulesMainFailsOnChangedHostSteps(t *testing.T) {
	t.Parallel()

	t.Run("daemon reload failure stops the run", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.daemonReloadFail = true
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, false))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 1 {
			t.Fatalf("daemon-reload failure exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "daemon-reload failed") {
			t.Fatalf("daemon-reload failure stderr lacks refusal:\n%s", stderr)
		}
		if stdout != "" {
			t.Fatalf("daemon-reload failure printed to stdout:\n%s", stdout)
		}
		if _, err := os.Stat(f.summaryPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("daemon-reload failure wrote summary or stat failed: %v", err)
		}
		log := mustRead(t, f.logPath)
		AGSHardeningRulesAssertLogHasNone(t, log, "systemctl enable ", "systemctl restart ")
	})

	t.Run("enable failure fails the run", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.enableFail = true
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, false))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 1 {
			t.Fatalf("enable failure exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if stdout != "" || !strings.Contains(stderr, f.summaryPath) {
			t.Fatalf("enable failure stdout %q stderr %q", stdout, stderr)
		}
		if _, err := os.Stat(f.summaryPath); err != nil {
			t.Fatalf("enable failure did not write summary: %v", err)
		}
		log := mustRead(t, f.logPath)
		if !strings.Contains(log, "systemctl restart ags.service") {
			t.Fatalf("enable failure did not continue to restart:\n%s", log)
		}
	})

	t.Run("restart failure fails the run", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.restartFail = true
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, false))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 1 {
			t.Fatalf("restart failure exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if stdout != "" || !strings.Contains(stderr, f.summaryPath) {
			t.Fatalf("restart failure stdout %q stderr %q", stdout, stderr)
		}
		if !strings.Contains(stderr, "restart failed") {
			t.Fatalf("restart failure stderr lacks refusal:\n%s", stderr)
		}
		if _, err := os.Stat(f.summaryPath); err != nil {
			t.Fatalf("restart failure did not write summary: %v", err)
		}
	})

	t.Run("apply permissions failure stops before service commands", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.chmodFailPath = f.arsCA
		f.chmodFailMessage = "chmod failed"
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, true, false))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 1 {
			t.Fatalf("chmod failure exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "chmod failed") {
			t.Fatalf("chmod failure stderr lacks refusal:\n%s", stderr)
		}
		log := mustRead(t, f.logPath)
		AGSHardeningRulesAssertLogHasNone(t, log, "systemctl daemon-reload", "systemctl enable ",
			"systemctl restart ", "curl ")
		if _, err := os.Stat(f.dropInPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("chmod failure wrote drop-in or stat failed: %v", err)
		}
	})

	t.Run("write dropin failure stops before service commands", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		f.chmodFailPath = f.dropInPath
		f.chmodFailMessage = "dropin chmod failed"
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, true))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 1 {
			t.Fatalf("drop-in chmod failure exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "dropin chmod failed") {
			t.Fatalf("drop-in chmod failure stderr lacks refusal:\n%s", stderr)
		}
		log := mustRead(t, f.logPath)
		AGSHardeningRulesAssertLogHasNone(t, log, "systemctl daemon-reload", "systemctl enable ",
			"systemctl restart ", "curl ")
	})

	t.Run("summary write failure fails the run without claiming success", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		if err := os.Mkdir(f.summaryPath, 0o755); err != nil {
			t.Fatalf("make summary path a directory: %v", err)
		}
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, false))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code == 0 {
			t.Fatalf("summary write failure exited 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		if stdout != "" {
			t.Fatalf("summary write failure printed success path:\n%s", stdout)
		}
	})

	t.Run("summary directory recheck refuses later planted link", func(t *testing.T) {
		t.Parallel()
		f := newAGSHardeningRulesFixture(t)
		victimDir := filepath.Join(f.root, "victim")
		if err := os.Mkdir(victimDir, 0o755); err != nil {
			t.Fatalf("mkdir victim: %v", err)
		}
		f.swapSummaryDir = true
		f.summaryMoved = f.summaryDir + ".moved"
		f.victimDir = victimDir
		f.writeAGSHardeningRulesFakeCommands(t)
		env := AGSHardeningRulesMainEnv(f)
		body := AGSHardeningRulesMainBody(f, AGSHardeningRulesStubFunctions(t, f, false, false))
		stdout, stderr, code := runAGSHardeningRulesCommand(t, env, body)
		if code != 1 {
			t.Fatalf("planted summary dir exited %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "remote alpha output folder:") {
			t.Fatalf("planted summary dir stderr lacks output folder refusal:\n%s", stderr)
		}
		if stdout != "" {
			t.Fatalf("planted summary dir printed to stdout:\n%s", stdout)
		}
		entries, err := os.ReadDir(victimDir)
		if err != nil {
			t.Fatalf("read victim dir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("planted summary dir wrote into victim: %v", entries)
		}
	})
}
