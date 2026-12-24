package scripts_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var arsARSHardeningRulesPortCounter int32 = 18000

func arsARSHardeningRulesNextPort() int {
	return int(atomic.AddInt32(&arsARSHardeningRulesPortCounter, 1))
}

const (
	arsARSHardeningRulesARSHealthBody = "{\"status\":\"healthy\",\"ready\":true,\"service\":\"artifact-registry\"," +
		"\"additional_properties\":{\"dependencies\":{\"storage\":\"healthy\",\"index\":\"healthy\"}}}"
	arsARSHardeningRulesAGSHealthBody = "{\"status\":\"healthy\",\"ready\":true,\"service\":\"artifact-governance\"," +
		"\"additional_properties\":{\"dependencies\":{\"artifact_registry\":\"healthy\"}}}"
	arsARSHardeningRulesPublishBody = "{\"published\":true,\"artifact_digest\":\"sha256:ars-posture-test-artifact\"}"
)

type arsARSHardeningRulesFixture struct {
	base             string
	fakeBin          string
	runTmpDir        string
	commandLog       string
	publishCapture   string
	arsBinary        string
	agsBinary        string
	configPath       string
	agsConfigPath    string
	healthEnvPath    string
	sourceTLSDir     string
	tlsDir           string
	tlsCertPath      string
	tlsKeyPath       string
	tlsClientCAPath  string
	unitPath         string
	dropinDir        string
	dropinPath       string
	parentDir        string
	stateRoot        string
	storageRoot      string
	indexFile        string
	blobFile         string
	summaryDir       string
	summaryPath      string
	arsPort          int
	agsPort          int
	serviceUser      string
	serviceGroup     string
	serviceUID       int
	serviceGID       int
	distinctGID      bool
	realPython       string
	realChmod        string
	realCat          string
	userCreatedFlag  string
	groupCreatedFlag string
}

func newARSHardeningRulesFixture(t *testing.T) arsARSHardeningRulesFixture {
	t.Helper()
	base := t.TempDir()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	realChmod, err := exec.LookPath("chmod")
	if err != nil {
		t.Fatalf("find chmod: %v", err)
	}
	realCat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatalf("find cat: %v", err)
	}
	serviceUID := os.Geteuid()
	serviceGID := os.Getegid()
	distinctGID := false
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("list groups: %v", err)
	}
	for _, group := range groups {
		if group != serviceGID {
			serviceGID = group
			distinctGID = true
			break
		}
	}
	f := arsARSHardeningRulesFixture{
		base:             base,
		fakeBin:          filepath.Join(base, "bin"),
		runTmpDir:        filepath.Join(base, "run-tmp"),
		commandLog:       filepath.Join(base, "commands.log"),
		publishCapture:   filepath.Join(base, "publish-request-captured.json"),
		arsBinary:        filepath.Join(base, "install", "ars"),
		agsBinary:        filepath.Join(base, "install", "ags"),
		configPath:       filepath.Join(base, "etc", "ars.json"),
		agsConfigPath:    filepath.Join(base, "etc", "ags.json"),
		healthEnvPath:    filepath.Join(base, "etc", "healthcheck.env"),
		sourceTLSDir:     filepath.Join(base, "source-tls"),
		tlsDir:           filepath.Join(base, "ars-tls"),
		unitPath:         filepath.Join(base, "systemd", "ars.service"),
		dropinDir:        filepath.Join(base, "systemd", "ars.service.d"),
		parentDir:        filepath.Join(base, "lib"),
		summaryDir:       filepath.Join(base, "var", "tmp", "execution-substrate-remote-alpha"),
		arsPort:          arsARSHardeningRulesNextPort(),
		agsPort:          arsARSHardeningRulesNextPort(),
		serviceUser:      "ars",
		serviceGroup:     "ars",
		serviceUID:       serviceUID,
		serviceGID:       serviceGID,
		distinctGID:      distinctGID,
		realPython:       realPython,
		realChmod:        realChmod,
		realCat:          realCat,
		userCreatedFlag:  filepath.Join(base, "user-created"),
		groupCreatedFlag: filepath.Join(base, "group-created"),
	}
	f.tlsCertPath = filepath.Join(f.tlsDir, "ars-server-cert.pem")
	f.tlsKeyPath = filepath.Join(f.tlsDir, "ars-server-key.pem")
	f.tlsClientCAPath = filepath.Join(f.tlsDir, "runtime-ca.pem")
	f.dropinPath = filepath.Join(f.dropinDir, "10-account.conf")
	f.stateRoot = filepath.Join(f.parentDir, "ars")
	f.storageRoot = filepath.Join(f.stateRoot, "blobs")
	f.indexFile = filepath.Join(f.stateRoot, "index.json")
	f.blobFile = filepath.Join(f.storageRoot, "sha256", "ab", "cd", "sha256:abcd")
	f.summaryPath = filepath.Join(f.summaryDir, "ars-service-hardening-summary.json")
	for _, dir := range []string{
		f.fakeBin,
		f.runTmpDir,
		filepath.Dir(f.arsBinary),
		filepath.Dir(f.configPath),
		f.sourceTLSDir,
		filepath.Dir(f.unitPath),
		f.parentDir,
		filepath.Join(f.storageRoot, "sha256", "ab", "cd"),
		f.summaryDir,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	for path, mode := range map[string]os.FileMode{
		f.runTmpDir:   0o700,
		f.summaryDir:  0o700,
		f.parentDir:   0o755,
		f.stateRoot:   0o755,
		f.storageRoot: 0o755,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod %s: %v", path, err)
		}
	}
	if err := os.WriteFile(f.arsBinary, []byte("binary-ars\n"), 0o755); err != nil {
		t.Fatalf("write ars binary: %v", err)
	}
	if err := os.WriteFile(f.agsBinary, []byte("binary-ags\n"), 0o755); err != nil {
		t.Fatalf("write ags binary: %v", err)
	}
	if err := os.WriteFile(f.indexFile, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}
	if err := os.WriteFile(f.blobFile, []byte("blob\n"), 0o644); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	for name, content := range map[string]string{
		"ars-server-cert.pem":            "ARS-SOURCE-CERT-MARKER\n",
		"ars-server-key.pem":             "ARS-SOURCE-KEY-SECRET-MARKER\n",
		"runtime-ca.pem":                 "ARS-SOURCE-CA-MARKER\n",
		"combined-service-ca-bundle.pem": "ARS-COMBINED-CA-MARKER\n",
		"operator-client-cert.pem":       "ARS-OPERATOR-CERT-MARKER\n",
		"operator-client-key.pem":        "ARS-OPERATOR-KEY-SECRET-MARKER\n",
	} {
		path := filepath.Join(f.sourceTLSDir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write source tls %s: %v", name, err)
		}
	}
	if err := os.WriteFile(f.commandLog, nil, 0o644); err != nil {
		t.Fatalf("create command log: %v", err)
	}
	config := map[string]any{
		"http": map[string]any{
			"bind_address": "127.0.0.1",
			"port":         f.arsPort,
		},
		"tls": map[string]any{
			"cert_file":      filepath.Join(f.sourceTLSDir, "ars-server-cert.pem"),
			"key_file":       filepath.Join(f.sourceTLSDir, "ars-server-key.pem"),
			"client_ca_file": filepath.Join(f.sourceTLSDir, "runtime-ca.pem"),
		},
		"storage": map[string]any{
			"root_dir":   f.storageRoot,
			"index_file": f.indexFile,
		},
		"extra_preserved": map[string]any{"keep": true},
	}
	f.writeJSONARSHardeningRulesFile(t, f.configPath, config, 0o600)
	agsConfig := map[string]any{
		"http": map[string]any{
			"bind_address": "10.0.0.10",
			"port":         f.agsPort,
		},
	}
	f.writeJSONARSHardeningRulesFile(t, f.agsConfigPath, agsConfig, 0o600)
	healthEnv := strings.Join([]string{
		"CA_CERT=" + filepath.Join(f.sourceTLSDir, "combined-service-ca-bundle.pem"),
		"OPERATOR_CERT=" + filepath.Join(f.sourceTLSDir, "operator-client-cert.pem"),
		"OPERATOR_KEY=" + filepath.Join(f.sourceTLSDir, "operator-client-key.pem"),
		"",
	}, "\n")
	if err := os.WriteFile(f.healthEnvPath, []byte(healthEnv), 0o600); err != nil {
		t.Fatalf("write health env: %v", err)
	}
	unit := fmt.Sprintf("[Unit]\nDescription=test\n\n[Service]\nExecStart=%s -config %s\n", f.arsBinary, f.configPath)
	if err := os.WriteFile(f.unitPath, []byte(unit), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	f.writeARSHardeningRulesCommands(t)
	return f
}

func (f arsARSHardeningRulesFixture) writeJSONARSHardeningRulesFile(t *testing.T, path string, value any, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, append(data, '\n'), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func arsARSHardeningRulesLogLines(name string) string {
	return fmt.Sprintf(`{
  printf '%%s' %q
  for log_arg in "$@"
  do
    safe_log_arg="${log_arg//$'\n'/\\n}"
    printf '\t%%s' "$safe_log_arg"
  done
  printf '\n'
} >> "${FAKE_ARSHARDENING_RULES_LOG:-/dev/null}"
`, name)
}

func arsARSHardeningRulesPOSIXLogLines(name string) string {
	return fmt.Sprintf(`{
  printf '%%s' %q
  for log_arg in "$@"
  do
    printf '\t%%s' "$log_arg"
  done
  printf '\n'
} >> "${FAKE_ARSHARDENING_RULES_LOG:-/dev/null}"
`, name)
}

func (f arsARSHardeningRulesFixture) writeARSHardeningRulesCommands(t *testing.T) {
	t.Helper()
	idScript := fmt.Sprintf(`#!/bin/sh
%s
user_flag="${FAKE_ARSHARDENING_RULES_USER_FLAG:-/dev/null}"
user_exists="${FAKE_ARSHARDENING_RULES_USER_EXISTS:-1}"
if [ "$1" = "-u" ]
then
  if [ "$#" -eq 1 ]
  then
    printf '%%s\n' "${FAKE_ARSHARDENING_RULES_UID:-0}"
    exit 0
  fi
  if [ "$2" = "ars" ]
  then
    if [ "$user_exists" = "1" ] || [ -f "$user_flag" ]
    then
      printf '%%s\n' %d
      exit 0
    fi
    exit 1
  fi
  if [ "$2" = "ags" ]
  then
    echo 991
    exit 0
  fi
fi
if [ "$1" = "-gn" ]
then
  if [ "$2" = "ars" ]
  then
    printf '%%s\n' "${FAKE_ARSHARDENING_RULES_USER_GROUP:-ars}"
    exit 0
  fi
  if [ "$2" = "ags" ]
  then
    echo ags
    exit 0
  fi
fi
if [ "$1" = "-nG" ]
then
  if [ "$2" = "ds" ]
  then
    if [ "${FAKE_ARSHARDENING_RULES_DS_GROUPS_FAIL:-0}" = "1" ]
    then
      exit 1
    fi
    printf '%%s\n' "${FAKE_ARSHARDENING_RULES_DS_GROUPS:-ds adm wheel}"
    exit 0
  fi
fi
exec /usr/bin/id "$@"
`, arsARSHardeningRulesPOSIXLogLines("id"), f.serviceUID)
	writeExecutable(t, f.fakeBin, "id", idScript)
	getentScript := fmt.Sprintf(`#!/bin/sh
%s
group_flag="${FAKE_ARSHARDENING_RULES_GROUP_FLAG:-/dev/null}"
if [ "$1" = "group" ]
then
  if [ "$2" = "ars" ]
  then
    if [ "${FAKE_ARSHARDENING_RULES_GROUP_EXISTS:-1}" = "1" ] || [ -f "$group_flag" ]
    then
      printf 'ars:x:%%s:\n' %d
      exit 0
    fi
  fi
fi
exit 2
`, arsARSHardeningRulesPOSIXLogLines("getent"), f.serviceGID)
	writeExecutable(t, f.fakeBin, "getent", getentScript)
	groupaddScript := fmt.Sprintf(`#!/bin/sh
%s
code="${FAKE_ARSHARDENING_RULES_GROUPADD_EXIT:-0}"
if [ "$code" = "0" ]
then
  flag="${FAKE_ARSHARDENING_RULES_GROUP_FLAG:-/dev/null}"
  : > "$flag"
fi
exit "$code"
`, arsARSHardeningRulesPOSIXLogLines("groupadd"))
	writeExecutable(t, f.fakeBin, "groupadd", groupaddScript)
	useraddScript := fmt.Sprintf(`#!/bin/sh
%s
code="${FAKE_ARSHARDENING_RULES_USERADD_EXIT:-0}"
if [ "$code" = "0" ]
then
  flag="${FAKE_ARSHARDENING_RULES_USER_FLAG:-/dev/null}"
  : > "$flag"
fi
exit "$code"
`, arsARSHardeningRulesPOSIXLogLines("useradd"))
	writeExecutable(t, f.fakeBin, "useradd", useraddScript)
	chownScript := fmt.Sprintf(`#!/bin/sh
%s
exit "${FAKE_ARSHARDENING_RULES_CHOWN_EXIT:-0}"
`, arsARSHardeningRulesPOSIXLogLines("chown"))
	writeExecutable(t, f.fakeBin, "chown", chownScript)
	chmodScript := fmt.Sprintf(`#!/bin/sh
%s
fail_path="${FAKE_ARSHARDENING_RULES_CHMOD_FAIL_PATH:-}"
if [ -n "$fail_path" ] && [ "$2" = "$fail_path" ]
then
  printf '%%s\n' 'CHMOD-FAILED' >&2
  exit 1
fi
exec %q "$@"
`, arsARSHardeningRulesPOSIXLogLines("chmod"), f.realChmod)
	writeExecutable(t, f.fakeBin, "chmod", chmodScript)
	nologinScript := "#!/bin/sh\nexit 1\n"
	writeExecutable(t, f.fakeBin, "nologin", nologinScript)
	writeExecutable(t, f.fakeBin, "sudo", fmt.Sprintf(`#!/bin/sh
%s
if [ "$1" = "-u" ] && [ "$2" = "ds" ] && [ "$3" = "-H" ] && [ "$4" = "sh" ] && [ "$5" = "-lc" ] && [ "$#" -eq 6 ]
then
  exec /bin/sh -c "$6"
fi
if [ "$1" = "-n" ] && [ "$2" = "true" ] && [ "$#" -eq 2 ]
then
  printf 'SUDO-OUT\n'
  printf 'SUDO-ERR\n' >&2
  if [ "${FAKE_ARSHARDENING_RULES_PASSWORDLESS:-0}" = "1" ]
  then
    exit 0
  fi
  exit 1
fi
exit 1
`, arsARSHardeningRulesPOSIXLogLines("sudo")))
	f.writeARSHardeningRulesSystemctl(t)
	f.writeARSHardeningRulesCurl(t)
	f.writeARSHardeningRulesStat(t, arsARSHardeningRulesDefaultOwnerships(f))
}

func (f arsARSHardeningRulesFixture) writeARSHardeningRulesSystemctl(t *testing.T) {
	t.Helper()
	script := fmt.Sprintf(`#!/bin/sh
%s
case "$1" in
  daemon-reload)
    exit "${FAKE_ARSHARDENING_RULES_DAEMON_RELOAD_EXIT:-0}"
    ;;
  enable)
    exit "${FAKE_ARSHARDENING_RULES_ENABLE_EXIT:-0}"
    ;;
  restart)
    exit "${FAKE_ARSHARDENING_RULES_RESTART_EXIT:-0}"
    ;;
  is-active|is-enabled)
    if [ "$2" != "--quiet" ]
    then
      echo "unexpected systemctl state args: $*" >&2
      exit 2
    fi
    unit="$3"
    case "$unit" in
      ars.service)
        prefix=FAKE_ARSHARDENING_RULES_ARS
        ;;
      ags.service)
        prefix=FAKE_ARSHARDENING_RULES_AGS
        ;;
      egs.service)
        prefix=FAKE_ARSHARDENING_RULES_EGS
        ;;
      es.service)
        prefix=FAKE_ARSHARDENING_RULES_ES
        ;;
      *)
        exit 1
        ;;
    esac
    if [ "$1" = "is-enabled" ]
    then
      suffix=ENABLED_EXIT
    else
      suffix=ACTIVE_EXIT
    fi
    var="${prefix}_${suffix}"
    eval "code=\${$var-0}"
    exit "$code"
    ;;
  show)
    if [ "${FAKE_ARSHARDENING_RULES_SHOW_FAIL:-0}" = "1" ]
    then
      exit 1
    fi
    unit="$2"
    shift 2
    requested=" "
    while [ "$#" -gt 0 ]
    do
      if [ "$1" = "-p" ]
      then
        requested="$requested $2 "
        shift 2
      else
        shift
      fi
    done
    case "$unit" in
      ars.service)
        prefix=FAKE_ARSHARDENING_RULES_ARS
        ;;
      ags.service)
        prefix=FAKE_ARSHARDENING_RULES_AGS
        ;;
      egs.service)
        prefix=FAKE_ARSHARDENING_RULES_EGS
        ;;
      es.service)
        prefix=FAKE_ARSHARDENING_RULES_ES
        ;;
      *)
        exit 1
        ;;
    esac
    for prop in User Group ExecStart FragmentPath ActiveState SubState
    do
      case "$requested" in
        *" $prop "*)
          ;;
        *)
          continue
          ;;
      esac
      case "$prop" in
        User)
          suffix=USER
          ;;
        Group)
          suffix=GROUP
          ;;
        ExecStart)
          suffix=EXECSTART
          ;;
        FragmentPath)
          suffix=FRAGMENT
          ;;
        ActiveState)
          suffix=ACTIVE_STATE
          ;;
        SubState)
          suffix=SUB_STATE
          ;;
      esac
      var="${prefix}_${suffix}"
      eval "value=\${$var-__omit__}"
      if [ "$value" != "__omit__" ]
      then
        printf '%%s=%%s\n' "$prop" "$value"
      fi
    done
    exit 0
    ;;
esac
exit 1
`, arsARSHardeningRulesPOSIXLogLines("systemctl"))
	writeExecutable(t, f.fakeBin, "systemctl", script)
}

func (f arsARSHardeningRulesFixture) writeARSHardeningRulesCurl(t *testing.T) {
	t.Helper()
	script := fmt.Sprintf(`#!/bin/bash
%s
capture="${FAKE_ARSHARDENING_RULES_PUBLISH_CAPTURE:-}"
data_arg=""
wformat=""
prev=""
url=""
fail_flag=""
for arg in "$@"
do
  if [ "$prev" = "--write-out" ]
  then
    wformat="$arg"
    prev=""
    continue
  fi
  if [ "$prev" = "--data" ]
  then
    data_arg="$arg"
    prev=""
    continue
  fi
  case "$arg" in
    --write-out)
      prev=--write-out
      ;;
    --data)
      prev=--data
      ;;
    --fail-with-body)
      fail_flag=1
      ;;
    http://*|https://*)
      url="$arg"
      ;;
  esac
done
case "$url" in
  *":%d/health")
    kind=ars_health
    body="${FAKE_ARSHARDENING_RULES_ARSH_HEALTH_BODY-}"
    status="${FAKE_ARSHARDENING_RULES_ARSH_HEALTH_STATUS:-200}"
    omit_status="${FAKE_ARSHARDENING_RULES_ARSH_HEALTH_OMIT_STATUS:-0}"
    force_exit="${FAKE_ARSHARDENING_RULES_ARSH_HEALTH_EXIT:-0}"
    error_text="${FAKE_ARSHARDENING_RULES_ARSH_HEALTH_ERROR:-}"
    ;;
  *":%d/health")
    kind=ags_health
    body="${FAKE_ARSHARDENING_RULES_AGS_HEALTH_BODY-}"
    status="${FAKE_ARSHARDENING_RULES_AGS_HEALTH_STATUS:-200}"
    omit_status="${FAKE_ARSHARDENING_RULES_AGS_HEALTH_OMIT_STATUS:-0}"
    force_exit="${FAKE_ARSHARDENING_RULES_AGS_HEALTH_EXIT:-0}"
    error_text="${FAKE_ARSHARDENING_RULES_AGS_HEALTH_ERROR:-}"
    ;;
  *":%d/v1/artifacts:publish")
    kind=publish
    body="${FAKE_ARSHARDENING_RULES_PUBLISH_BODY-}"
    status="${FAKE_ARSHARDENING_RULES_PUBLISH_STATUS:-200}"
    omit_status=0
    force_exit="${FAKE_ARSHARDENING_RULES_PUBLISH_EXIT:-0}"
    error_text="${FAKE_ARSHARDENING_RULES_PUBLISH_ERROR:-}"
    ;;
  *)
    echo "unexpected curl url: $url" >&2
    exit 1
    ;;
esac
data_file="${data_arg#@}"
if [ -n "$capture" ] && [ "$data_file" != "$data_arg" ]
then
  if [ ! -r "$data_file" ]
  then
    echo "curl: (26) Failed to open/read local data from file/application" >&2
    exit 26
  fi
  %q "$data_file" > "$capture"
fi
printf '%%s\n' "$body"
if [ -n "$wformat" ]
then
  if [ "$omit_status" != "1" ]
  then
    http_code='%%{http_code}'
    status_value="${wformat//"$http_code"/$status}"
    printf '%%s' "$status_value"
  fi
fi
if [ "${force_exit:-0}" != "0" ]
then
  if [ -n "$error_text" ]
  then
    printf '%%s\n' "$error_text" >&2
  else
    printf 'curl: (%%s) forced failure\n' "$force_exit" >&2
  fi
  exit "$force_exit"
fi
case "$status" in
  [0-9]*)
    if [ "$status" -ge 400 ] && [ -n "$fail_flag" ]
    then
      printf 'curl: (22) The requested URL returned error: %%s\n' "$status" >&2
      exit 22
    fi
    ;;
esac
exit 0
`, arsARSHardeningRulesLogLines("curl"), f.arsPort, f.agsPort, f.agsPort, f.realCat)
	writeExecutable(t, f.fakeBin, "curl", script)
}

func arsARSHardeningRulesDefaultOwnerships(f arsARSHardeningRulesFixture) map[string]string {
	return map[string]string{
		f.configPath:      fmt.Sprintf("root:%s 640 %s", f.serviceGroup, f.configPath),
		f.tlsDir:          fmt.Sprintf("root:%s 710 %s", f.serviceGroup, f.tlsDir),
		f.tlsCertPath:     fmt.Sprintf("root:%s 640 %s", f.serviceGroup, f.tlsCertPath),
		f.tlsKeyPath:      fmt.Sprintf("root:%s 640 %s", f.serviceGroup, f.tlsKeyPath),
		f.tlsClientCAPath: fmt.Sprintf("root:%s 640 %s", f.serviceGroup, f.tlsClientCAPath),
		f.stateRoot:       fmt.Sprintf("%s:%s 750 %s", f.serviceUser, f.serviceGroup, f.stateRoot),
		f.storageRoot:     fmt.Sprintf("%s:%s 750 %s", f.serviceUser, f.serviceGroup, f.storageRoot),
		f.indexFile:       fmt.Sprintf("%s:%s 600 %s", f.serviceUser, f.serviceGroup, f.indexFile),
	}
}

func (f arsARSHardeningRulesFixture) writeARSHardeningRulesStat(t *testing.T, ownerships map[string]string) {
	t.Helper()
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" != "-c" ]
then
  echo "unexpected stat args: $*" >&2
  exit 1
fi
shift 2
for path in "$@"
do
  case "$path" in
%s
    *)
      echo "unknown stat path: $path" >&2
      exit 1
      ;;
  esac
done
`, formatFakeStatCases(ownerships))
	writeExecutable(t, f.fakeBin, "stat", script)
}

func (f arsARSHardeningRulesFixture) sliceInputsARSHardeningRulesShell() string {
	return fmt.Sprintf(`
remote_alpha_ars_hardening_expected_service_name=%q
remote_alpha_ars_hardening_expected_service_user=%q
remote_alpha_ars_hardening_expected_service_group=%q
remote_alpha_ars_hardening_expected_binary_path=%q
remote_alpha_ars_hardening_expected_config_path=%q
remote_alpha_ars_hardening_expected_healthcheck_env_path=%q
remote_alpha_ars_hardening_expected_user_identity_lock_path=%q
remote_alpha_ars_hardening_expected_service_unit_path=%q
remote_alpha_ars_hardening_expected_service_dropin_dir=%q
remote_alpha_ars_hardening_expected_service_dropin_path=%q
remote_alpha_ars_hardening_expected_shared_tls_dir=%q
remote_alpha_ars_hardening_expected_tls_dir=%q
remote_alpha_ars_hardening_expected_ags_config_path=%q
remote_alpha_ars_hardening_expected_bind_address=%q
remote_alpha_ars_hardening_expected_port=%q
remote_alpha_ars_hardening_expected_storage_root_dir=%q
remote_alpha_ars_hardening_expected_storage_index_file=%q
`, f.serviceUser, f.serviceUser, f.serviceGroup, f.arsBinary, f.configPath, f.healthEnvPath, serviceConfigLockPath(f.configPath), f.unitPath,
		f.dropinDir, f.dropinPath, f.sourceTLSDir, f.tlsDir, f.agsConfigPath, "127.0.0.1",
		strconv.Itoa(f.arsPort), f.storageRoot, f.indexFile)
}

func arsARSHardeningRulesDefaultExecStart(binary, config string) string {
	return fmt.Sprintf("{ path=%s ; argv[]=%s -config %s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }",
		binary, binary, config)
}

func (f arsARSHardeningRulesFixture) envARSHardeningRules(extra ...string) []string {
	base := []string{
		"REPO_ROOT=" + executionSubstrateRepoRoot,
		"TMPDIR=" + f.runTmpDir,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"FAKE_ARSHARDENING_RULES_LOG=" + f.commandLog,
		"FAKE_ARSHARDENING_RULES_PUBLISH_CAPTURE=" + f.publishCapture,
		"FAKE_ARSHARDENING_RULES_UID=0",
		"FAKE_ARSHARDENING_RULES_DS_GROUPS=ds adm wheel",
		"FAKE_ARSHARDENING_RULES_USER_GROUP=ars",
		"FAKE_ARSHARDENING_RULES_USER_EXISTS=1",
		"FAKE_ARSHARDENING_RULES_GROUP_EXISTS=1",
		"FAKE_ARSHARDENING_RULES_USER_FLAG=" + f.userCreatedFlag,
		"FAKE_ARSHARDENING_RULES_GROUP_FLAG=" + f.groupCreatedFlag,
		"FAKE_ARSHARDENING_RULES_ARS_USER=ars",
		"FAKE_ARSHARDENING_RULES_ARS_GROUP=ars",
		"FAKE_ARSHARDENING_RULES_ARS_EXECSTART=" + arsARSHardeningRulesDefaultExecStart(f.arsBinary, f.configPath),
		"FAKE_ARSHARDENING_RULES_ARS_FRAGMENT=" + f.unitPath,
		"FAKE_ARSHARDENING_RULES_ARS_ACTIVE_STATE=active",
		"FAKE_ARSHARDENING_RULES_ARS_SUB_STATE=running",
		"FAKE_ARSHARDENING_RULES_AGS_USER=ags",
		"FAKE_ARSHARDENING_RULES_AGS_GROUP=ags",
		"FAKE_ARSHARDENING_RULES_AGS_EXECSTART=" + arsARSHardeningRulesDefaultExecStart(f.agsBinary, f.agsConfigPath),
		"FAKE_ARSHARDENING_RULES_AGS_FRAGMENT=/etc/systemd/system/ags.service",
		"FAKE_ARSHARDENING_RULES_AGS_ACTIVE_STATE=active",
		"FAKE_ARSHARDENING_RULES_AGS_SUB_STATE=running",
		"FAKE_ARSHARDENING_RULES_EGS_USER=egs",
		"FAKE_ARSHARDENING_RULES_EGS_GROUP=egs",
		"FAKE_ARSHARDENING_RULES_EGS_EXECSTART=/tmp/fake-egs",
		"FAKE_ARSHARDENING_RULES_EGS_FRAGMENT=/etc/systemd/system/egs.service",
		"FAKE_ARSHARDENING_RULES_EGS_ACTIVE_STATE=active",
		"FAKE_ARSHARDENING_RULES_EGS_SUB_STATE=running",
		"FAKE_ARSHARDENING_RULES_ES_USER=es",
		"FAKE_ARSHARDENING_RULES_ES_GROUP=es",
		"FAKE_ARSHARDENING_RULES_ES_EXECSTART=/tmp/fake-es",
		"FAKE_ARSHARDENING_RULES_ES_FRAGMENT=/etc/systemd/system/es.service",
		"FAKE_ARSHARDENING_RULES_ES_ACTIVE_STATE=active",
		"FAKE_ARSHARDENING_RULES_ES_SUB_STATE=running",
		"FAKE_ARSHARDENING_RULES_ARSH_HEALTH_BODY=" + arsARSHardeningRulesARSHealthBody,
		"FAKE_ARSHARDENING_RULES_ARSH_HEALTH_STATUS=200",
		"FAKE_ARSHARDENING_RULES_AGS_HEALTH_BODY=" + arsARSHardeningRulesAGSHealthBody,
		"FAKE_ARSHARDENING_RULES_AGS_HEALTH_STATUS=200",
		"FAKE_ARSHARDENING_RULES_PUBLISH_BODY=" + arsARSHardeningRulesPublishBody,
		"FAKE_ARSHARDENING_RULES_PUBLISH_STATUS=200",
	}
	return envWithPath(f.fakeBin, append(base, extra...)...)
}

func (f arsARSHardeningRulesFixture) runARSHardeningRulesMain(t *testing.T, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	quotedArgs := make([]string, 0, len(args))
	for _, arg := range args {
		quotedArgs = append(quotedArgs, fmt.Sprintf("%q", arg))
	}
	body := "umask 077\n" + f.sliceInputsARSHardeningRulesShell() + "remote_alpha_ars_hardening_main " + strings.Join(quotedArgs, " ") + "\n"
	output, err := runSourcedARSHardeningHelper(t, f.envARSHardeningRules(extraEnv...), body)
	return string(output), err
}

func (f arsARSHardeningRulesFixture) runARSHardeningRulesShell(t *testing.T, extraEnv []string, body string) (string, error) {
	t.Helper()
	output, err := runSourcedARSHardeningHelper(t, f.envARSHardeningRules(extraEnv...), body)
	return string(output), err
}

type arsARSHardeningRulesSnap struct {
	Exists bool
	State  rootPathState
}

func snapshotARSHardeningRulesPaths(t *testing.T, paths ...string) map[string]arsARSHardeningRulesSnap {
	t.Helper()
	result := map[string]arsARSHardeningRulesSnap{}
	for _, path := range paths {
		_, err := os.Lstat(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("lstat %s: %v", path, err)
			}
			result[path] = arsARSHardeningRulesSnap{}
			continue
		}
		result[path] = arsARSHardeningRulesSnap{Exists: true, State: rootPathStat(t, path)}
	}
	return result
}

func requireARSHardeningRulesSameSnapshots(t *testing.T, before, after map[string]arsARSHardeningRulesSnap) {
	t.Helper()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("host state changed:\nbefore: %#v\nafter: %#v", before, after)
	}
}

func requireARSHardeningRulesNoPath(t *testing.T, path string) {
	t.Helper()
	_, err := os.Lstat(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s should not exist (err %v)", path, err)
	}
}

func readARSHardeningRulesCalls(t *testing.T, logPath string) [][]string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read call log %s: %v", logPath, err)
	}
	var calls [][]string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		calls = append(calls, strings.Split(line, "\t"))
	}
	return calls
}

func findARSHardeningRulesCalls(calls [][]string, name string) [][]string {
	var result [][]string
	for _, call := range calls {
		if len(call) > 0 && call[0] == name {
			result = append(result, call)
		}
	}
	return result
}

func requireARSHardeningRulesNoCalls(t *testing.T, calls [][]string, names ...string) {
	t.Helper()
	for _, name := range names {
		if found := findARSHardeningRulesCalls(calls, name); len(found) != 0 {
			t.Fatalf("unexpected %s calls: %v", name, found)
		}
	}
}

func arsARSHardeningRulesValueAfter(call []string, flag string) string {
	for i := 0; i+1 < len(call); i++ {
		if call[i] == flag {
			return call[i+1]
		}
	}
	return ""
}

func arsARSHardeningRulesValueIndex(call []string, value string) int {
	for i, item := range call {
		if item == value {
			return i
		}
	}
	return -1
}

func requireARSHardeningRulesExitCode(t *testing.T, err error, want int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected exit code %d, got success", want)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected exit code %d, got %v", want, err)
	}
	if exitErr.ExitCode() != want {
		t.Fatalf("exit code %d, want %d", exitErr.ExitCode(), want)
	}
}

func requireARSHardeningRulesRefusalOnce(t *testing.T, output, phrase string) {
	t.Helper()
	if got := strings.Count(output, phrase); got != 1 {
		t.Fatalf("output has %q %d times, want once:\n%s", phrase, got, output)
	}
}

func writeARSHardeningRulesCertificate(t *testing.T, path string, dnsNames []string, ips []net.IP) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ars-hardening-rules-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write certificate %s: %v", path, err)
	}
}

func parseARSHardeningRulesJSON(t *testing.T, output []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output), &payload); err != nil {
		t.Fatalf("parse JSON output %q: %v", output, err)
	}
	return payload
}

func snapshotARSHardeningRulesFixtureHost(t *testing.T, f arsARSHardeningRulesFixture) map[string]arsARSHardeningRulesSnap {
	t.Helper()
	return snapshotARSHardeningRulesPaths(t,
		f.configPath,
		f.tlsDir,
		f.tlsCertPath,
		f.tlsKeyPath,
		f.tlsClientCAPath,
		f.stateRoot,
		f.storageRoot,
		f.indexFile,
		f.blobFile,
		f.dropinDir,
		f.dropinPath,
		f.summaryPath,
	)
}

func arsARSHardeningRulesMustMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func arsARSHardeningRulesMustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func arsARSHardeningRulesMustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func arsARSHardeningRulesMustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func arsARSHardeningRulesMustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
}

func arsARSHardeningRulesMustMkfifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
}

func arsARSHardeningRulesEnvPathOnly(bin string, extra ...string) []string {
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	values["PATH"] = bin
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	var env []string
	for key, value := range values {
		env = append(env, key+"="+value)
	}
	return env
}

func arsARSHardeningRulesEnvWithPath(fakeBin string, extra ...string) []string {
	entries := append([]string{"REPO_ROOT=" + executionSubstrateRepoRoot}, extra...)
	return envWithPath(fakeBin, entries...)
}

func arsARSHardeningRulesFileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func arsARSHardeningRulesString(value any) string {
	return fmt.Sprint(value)
}

func arsARSHardeningRulesMap(t *testing.T, value any) map[string]any {
	t.Helper()
	result, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected object, got %T: %#v", value, value)
	}
	return result
}

func arsARSHardeningRulesSlice(t *testing.T, value any) []any {
	t.Helper()
	result, ok := value.([]any)
	if !ok {
		t.Fatalf("expected list, got %T: %#v", value, value)
	}
	return result
}

func arsARSHardeningRulesCallContains(call []string, value string) bool {
	return arsARSHardeningRulesValueIndex(call, value) >= 0
}

func arsARSHardeningRulesCallAfterFlag(call []string, flag, want string) bool {
	return arsARSHardeningRulesValueAfter(call, flag) == want
}

func arsARSHardeningRulesLogCalls(t *testing.T, f arsARSHardeningRulesFixture) [][]string {
	t.Helper()
	return readARSHardeningRulesCalls(t, f.commandLog)
}

func arsARSHardeningRulesRequireEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("%s is not empty after cleanup: %v", dir, entries)
	}
}

func arsARSHardeningRulesRequireArgPair(t *testing.T, call []string, flag, want string) {
	t.Helper()
	if !arsARSHardeningRulesCallAfterFlag(call, flag, want) {
		t.Fatalf("call %v has %s=%q, want %q", call, flag, arsARSHardeningRulesValueAfter(call, flag), want)
	}
}

func requireARSHardeningRulesCurlTimeLimits(t *testing.T, call []string) {
	t.Helper()
	arsARSHardeningRulesRequireArgPair(t, call, "--connect-timeout", "5")
	arsARSHardeningRulesRequireArgPair(t, call, "--max-time", "20")
}

func arsARSHardeningRulesReadReachable(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func arsARSHardeningRulesRequireUnixMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if got := info.Mode() & os.ModePerm; got != want {
		t.Fatalf("%s mode %04o, want %04o", path, got, want)
	}
}

func arsARSHardeningRulesRequireGID(t *testing.T, path string, want int) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no stat data for %s", path)
	}
	if int(sys.Gid) != want {
		t.Fatalf("%s gid %d, want %d", path, int(sys.Gid), want)
	}
	if int(sys.Uid) != os.Geteuid() {
		t.Fatalf("%s uid %d, want %d", path, int(sys.Uid), os.Geteuid())
	}
}

func arsARSHardeningRulesRequireModeAndGID(t *testing.T, path string, mode os.FileMode, gid int) {
	t.Helper()
	arsARSHardeningRulesRequireUnixMode(t, path, mode)
	arsARSHardeningRulesRequireGID(t, path, gid)
}

func arsARSHardeningRulesWithRestrictedPath(env []string, path string) []string {
	result := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			continue
		}
		result = append(result, entry)
	}
	result = append(result, "PATH="+path)
	return result
}

func arsARSHardeningRulesMainShell(f arsARSHardeningRulesFixture, args ...string) string {
	quotedArgs := make([]string, 0, len(args))
	for _, arg := range args {
		quotedArgs = append(quotedArgs, fmt.Sprintf("%q", arg))
	}
	return "umask 077\n" + f.sliceInputsARSHardeningRulesShell() + "remote_alpha_ars_hardening_main " + strings.Join(quotedArgs, " ") + "\n"
}

func TestRemoteAlphaARSHardeningRulesDefaultsMatchDocumentedInputs(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
	output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), `
unset REMOTE_ALPHA_SERVICE_NAME
unset REMOTE_ALPHA_SERVICE_USER
unset REMOTE_ALPHA_SERVICE_GROUP
unset REMOTE_ALPHA_BINARY_PATH
unset REMOTE_ALPHA_CONFIG_PATH
unset REMOTE_ALPHA_HEALTHCHECK_ENV_PATH
unset REMOTE_ALPHA_SERVICE_UNIT_PATH
unset REMOTE_ALPHA_SERVICE_DROPIN_DIR
unset REMOTE_ALPHA_SERVICE_DROPIN_PATH
unset REMOTE_ALPHA_TLS_DIR
unset REMOTE_ALPHA_AGS_CONFIG_PATH
unset REMOTE_ALPHA_SUMMARY_PATH
unset remote_alpha_ars_hardening_expected_service_name
unset remote_alpha_ars_hardening_expected_service_user
unset remote_alpha_ars_hardening_expected_service_group
unset remote_alpha_ars_hardening_expected_binary_path
unset remote_alpha_ars_hardening_expected_config_path
unset remote_alpha_ars_hardening_expected_healthcheck_env_path
unset remote_alpha_ars_hardening_expected_service_unit_path
unset remote_alpha_ars_hardening_expected_service_dropin_dir
unset remote_alpha_ars_hardening_expected_service_dropin_path
unset remote_alpha_ars_hardening_expected_tls_dir
unset remote_alpha_ars_hardening_expected_shared_tls_dir
unset remote_alpha_ars_hardening_expected_ags_config_path
unset remote_alpha_ars_hardening_expected_bind_address
unset remote_alpha_ars_hardening_expected_port
unset remote_alpha_ars_hardening_expected_storage_root_dir
unset remote_alpha_ars_hardening_expected_storage_index_file
remote_alpha_ars_hardening_defaults
printf '%s\n' "service_name=${REMOTE_ALPHA_SERVICE_NAME}"
printf '%s\n' "service_user=${REMOTE_ALPHA_SERVICE_USER}"
printf '%s\n' "service_group=${REMOTE_ALPHA_SERVICE_GROUP}"
printf '%s\n' "binary_path=${REMOTE_ALPHA_BINARY_PATH}"
printf '%s\n' "config_path=${REMOTE_ALPHA_CONFIG_PATH}"
printf '%s\n' "healthcheck_env_path=${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}"
printf '%s\n' "service_unit_path=${REMOTE_ALPHA_SERVICE_UNIT_PATH}"
printf '%s\n' "service_dropin_dir=${REMOTE_ALPHA_SERVICE_DROPIN_DIR}"
printf '%s\n' "service_dropin_path=${REMOTE_ALPHA_SERVICE_DROPIN_PATH}"
printf '%s\n' "tls_dir=${REMOTE_ALPHA_TLS_DIR}"
printf '%s\n' "tls_cert_path=${REMOTE_ALPHA_TLS_CERT_PATH}"
printf '%s\n' "tls_key_path=${REMOTE_ALPHA_TLS_KEY_PATH}"
printf '%s\n' "tls_client_ca_path=${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}"
printf '%s\n' "ags_config_path=${REMOTE_ALPHA_AGS_CONFIG_PATH}"
printf '%s\n' "summary_path=${REMOTE_ALPHA_SUMMARY_PATH}"
printf '%s\n' "summary_dir=${REMOTE_ALPHA_SUMMARY_DIR}"
printf '%s\n' "bind_address=${remote_alpha_ars_hardening_expected_bind_address}"
printf '%s\n' "port=${remote_alpha_ars_hardening_expected_port}"
printf '%s\n' "storage_root_dir=${remote_alpha_ars_hardening_expected_storage_root_dir}"
printf '%s\n' "storage_index_file=${remote_alpha_ars_hardening_expected_storage_index_file}"
printf '%s\n' "shared_tls_dir=${remote_alpha_ars_hardening_expected_shared_tls_dir}"
`)
	if err != nil {
		t.Fatalf("defaults failed: %v\n%s", err, output)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("unexpected defaults line %q", line)
		}
		got[key] = value
	}
	want := map[string]string{
		"service_name":         "ars",
		"service_user":         "ars",
		"service_group":        "ars",
		"binary_path":          "/usr/local/lib/execution-substrate/bin/ars",
		"config_path":          "/etc/execution-substrate/ars.json",
		"healthcheck_env_path": "/etc/execution-substrate/healthcheck.env",
		"service_unit_path":    "/etc/systemd/system/ars.service",
		"service_dropin_dir":   "/etc/systemd/system/ars.service.d",
		"service_dropin_path":  "/etc/systemd/system/ars.service.d/10-account.conf",
		"tls_dir":              "/etc/execution-substrate/ars-tls",
		"tls_cert_path":        "/etc/execution-substrate/ars-tls/ars-server-cert.pem",
		"tls_key_path":         "/etc/execution-substrate/ars-tls/ars-server-key.pem",
		"tls_client_ca_path":   "/etc/execution-substrate/ars-tls/runtime-ca.pem",
		"ags_config_path":      "/etc/execution-substrate/ags.json",
		"summary_path":         "/var/tmp/execution-substrate-remote-alpha/ars-service-hardening-summary.json",
		"summary_dir":          "/var/tmp/execution-substrate-remote-alpha",
		"bind_address":         "127.0.0.1",
		"port":                 "8442",
		"storage_root_dir":     "/var/lib/execution-substrate/ars/blobs",
		"storage_index_file":   "/var/lib/execution-substrate/ars/index.json",
		"shared_tls_dir":       "/etc/execution-substrate/tls",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults differ:\n got: %#v\nwant: %#v", got, want)
	}

	base := t.TempDir()
	expected := map[string]string{
		"service_name":         "ars-svc",
		"service_user":         "ars-usr",
		"service_group":        "ars-grp",
		"binary_path":          filepath.Join(base, "bin-ars"),
		"config_path":          filepath.Join(base, "ars.json"),
		"healthcheck_env_path": filepath.Join(base, "health.env"),
		"service_unit_path":    filepath.Join(base, "ars.service"),
		"service_dropin_dir":   filepath.Join(base, "ars.service.d"),
		"service_dropin_path":  filepath.Join(base, "ars.service.d", "10-account.conf"),
		"tls_dir":              filepath.Join(base, "tls"),
		"tls_cert_path":        filepath.Join(base, "tls", "ars-server-cert.pem"),
		"tls_key_path":         filepath.Join(base, "tls", "ars-server-key.pem"),
		"tls_client_ca_path":   filepath.Join(base, "tls", "runtime-ca.pem"),
		"ags_config_path":      filepath.Join(base, "ags.json"),
		"summary_path":         "/var/tmp/execution-substrate-remote-alpha/ars-service-hardening-summary.json",
		"summary_dir":          "/var/tmp/execution-substrate-remote-alpha",
		"bind_address":         "192.0.2.10",
		"port":                 "18442",
		"storage_root_dir":     filepath.Join(base, "state", "blobs"),
		"storage_index_file":   filepath.Join(base, "state", "index.json"),
		"shared_tls_dir":       filepath.Join(base, "shared-tls"),
	}
	body := fmt.Sprintf(`
unset REMOTE_ALPHA_SUMMARY_PATH
remote_alpha_ars_hardening_expected_service_name=%q
remote_alpha_ars_hardening_expected_service_user=%q
remote_alpha_ars_hardening_expected_service_group=%q
remote_alpha_ars_hardening_expected_binary_path=%q
remote_alpha_ars_hardening_expected_config_path=%q
remote_alpha_ars_hardening_expected_healthcheck_env_path=%q
remote_alpha_ars_hardening_expected_service_unit_path=%q
remote_alpha_ars_hardening_expected_service_dropin_dir=%q
remote_alpha_ars_hardening_expected_service_dropin_path=%q
remote_alpha_ars_hardening_expected_tls_dir=%q
remote_alpha_ars_hardening_expected_shared_tls_dir=%q
remote_alpha_ars_hardening_expected_ags_config_path=%q
remote_alpha_ars_hardening_expected_bind_address=%q
remote_alpha_ars_hardening_expected_port=%q
remote_alpha_ars_hardening_expected_storage_root_dir=%q
remote_alpha_ars_hardening_expected_storage_index_file=%q
remote_alpha_ars_hardening_defaults
printf '%%s\n' "service_name=${REMOTE_ALPHA_SERVICE_NAME}"
printf '%%s\n' "service_user=${REMOTE_ALPHA_SERVICE_USER}"
printf '%%s\n' "service_group=${REMOTE_ALPHA_SERVICE_GROUP}"
printf '%%s\n' "binary_path=${REMOTE_ALPHA_BINARY_PATH}"
printf '%%s\n' "config_path=${REMOTE_ALPHA_CONFIG_PATH}"
printf '%%s\n' "healthcheck_env_path=${REMOTE_ALPHA_HEALTHCHECK_ENV_PATH}"
printf '%%s\n' "service_unit_path=${REMOTE_ALPHA_SERVICE_UNIT_PATH}"
printf '%%s\n' "service_dropin_dir=${REMOTE_ALPHA_SERVICE_DROPIN_DIR}"
printf '%%s\n' "service_dropin_path=${REMOTE_ALPHA_SERVICE_DROPIN_PATH}"
printf '%%s\n' "tls_dir=${REMOTE_ALPHA_TLS_DIR}"
printf '%%s\n' "tls_cert_path=${REMOTE_ALPHA_TLS_CERT_PATH}"
printf '%%s\n' "tls_key_path=${REMOTE_ALPHA_TLS_KEY_PATH}"
printf '%%s\n' "tls_client_ca_path=${REMOTE_ALPHA_TLS_CLIENT_CA_PATH}"
printf '%%s\n' "ags_config_path=${REMOTE_ALPHA_AGS_CONFIG_PATH}"
printf '%%s\n' "summary_path=${REMOTE_ALPHA_SUMMARY_PATH}"
printf '%%s\n' "summary_dir=${REMOTE_ALPHA_SUMMARY_DIR}"
printf '%%s\n' "bind_address=${remote_alpha_ars_hardening_expected_bind_address}"
printf '%%s\n' "port=${remote_alpha_ars_hardening_expected_port}"
printf '%%s\n' "storage_root_dir=${remote_alpha_ars_hardening_expected_storage_root_dir}"
printf '%%s\n' "storage_index_file=${remote_alpha_ars_hardening_expected_storage_index_file}"
printf '%%s\n' "shared_tls_dir=${remote_alpha_ars_hardening_expected_shared_tls_dir}"
`,
		expected["service_name"], expected["service_user"], expected["service_group"],
		expected["binary_path"], expected["config_path"], expected["healthcheck_env_path"],
		expected["service_unit_path"], expected["service_dropin_dir"], expected["service_dropin_path"],
		expected["tls_dir"], filepath.Join(base, "shared-tls"), expected["ags_config_path"],
		expected["bind_address"], expected["port"], expected["storage_root_dir"],
		expected["storage_index_file"])
	output, err = runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), body)
	if err != nil {
		t.Fatalf("configured defaults failed: %v\n%s", err, output)
	}
	got = map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("unexpected configured defaults line %q", line)
		}
		got[key] = value
	}
	expected["tls_cert_path"] = filepath.Join(expected["tls_dir"], "ars-server-cert.pem")
	expected["tls_key_path"] = filepath.Join(expected["tls_dir"], "ars-server-key.pem")
	expected["tls_client_ca_path"] = filepath.Join(expected["tls_dir"], "runtime-ca.pem")
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("configured defaults differ:\n got: %#v\nwant: %#v", got, expected)
	}
}

func TestRemoteAlphaARSHardeningRulesSliceInputsArePinned(t *testing.T) {
	t.Parallel()

	t.Run("matching values are accepted", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		fakeBin := filepath.Join(base, "bin")
		arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
		values := map[string]string{
			"REMOTE_ALPHA_SERVICE_NAME":         "ars",
			"REMOTE_ALPHA_SERVICE_USER":         "ars",
			"REMOTE_ALPHA_SERVICE_GROUP":        "ars",
			"REMOTE_ALPHA_BINARY_PATH":          filepath.Join(base, "ars"),
			"REMOTE_ALPHA_CONFIG_PATH":          filepath.Join(base, "ars.json"),
			"REMOTE_ALPHA_HEALTHCHECK_ENV_PATH": filepath.Join(base, "health.env"),
			"REMOTE_ALPHA_SERVICE_UNIT_PATH":    filepath.Join(base, "ars.service"),
			"REMOTE_ALPHA_SERVICE_DROPIN_DIR":   filepath.Join(base, "ars.service.d"),
			"REMOTE_ALPHA_SERVICE_DROPIN_PATH":  filepath.Join(base, "ars.service.d", "10-account.conf"),
		}
		expectedNames := map[string]string{
			"REMOTE_ALPHA_SERVICE_NAME":         "remote_alpha_ars_hardening_expected_service_name",
			"REMOTE_ALPHA_SERVICE_USER":         "remote_alpha_ars_hardening_expected_service_user",
			"REMOTE_ALPHA_SERVICE_GROUP":        "remote_alpha_ars_hardening_expected_service_group",
			"REMOTE_ALPHA_BINARY_PATH":          "remote_alpha_ars_hardening_expected_binary_path",
			"REMOTE_ALPHA_CONFIG_PATH":          "remote_alpha_ars_hardening_expected_config_path",
			"REMOTE_ALPHA_HEALTHCHECK_ENV_PATH": "remote_alpha_ars_hardening_expected_healthcheck_env_path",
			"REMOTE_ALPHA_SERVICE_UNIT_PATH":    "remote_alpha_ars_hardening_expected_service_unit_path",
			"REMOTE_ALPHA_SERVICE_DROPIN_DIR":   "remote_alpha_ars_hardening_expected_service_dropin_dir",
			"REMOTE_ALPHA_SERVICE_DROPIN_PATH":  "remote_alpha_ars_hardening_expected_service_dropin_path",
		}
		var body strings.Builder
		body.WriteString("set -euo pipefail\n")
		body.WriteString("source \"${REPO_ROOT}/scripts/internal/remote_alpha_ars_hardening_service.sh\"\n")
		body.Reset()
		body.WriteString("set -euo pipefail\n")
		scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_harden_ars_service.sh")
		body.WriteString(fmt.Sprintf("source %q\n", scriptPath))
		for envName, expectedName := range expectedNames {
			body.WriteString(fmt.Sprintf("%s=%q\n", expectedName, values[envName]))
		}
		for envName, value := range values {
			body.WriteString(fmt.Sprintf("export %s=%q\n", envName, value))
		}
		body.WriteString("remote_alpha_ars_hardening_require_pinned_slice_inputs\n")
		body.WriteString("printf 'accepted\\n'\n")
		output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), body.String())
		if err != nil || strings.TrimSpace(string(output)) != "accepted" {
			t.Fatalf("matching slice values were refused: %v\n%s", err, output)
		}
	})

	overrides := []struct {
		name  string
		env   string
		value string
	}{
		{"service name", "REMOTE_ALPHA_SERVICE_NAME", "ags"},
		{"service user", "REMOTE_ALPHA_SERVICE_USER", "root"},
		{"service group", "REMOTE_ALPHA_SERVICE_GROUP", "root"},
		{"binary path", "REMOTE_ALPHA_BINARY_PATH", "other-binary"},
		{"config path", "REMOTE_ALPHA_CONFIG_PATH", "other-config.json"},
		{"healthcheck env path", "REMOTE_ALPHA_HEALTHCHECK_ENV_PATH", "other-health.env"},
		{"service unit path", "REMOTE_ALPHA_SERVICE_UNIT_PATH", "other.service"},
		{"service dropin dir", "REMOTE_ALPHA_SERVICE_DROPIN_DIR", "other.service.d"},
		{"service dropin path", "REMOTE_ALPHA_SERVICE_DROPIN_PATH", "other.service.d/20-account.conf"},
	}
	for _, row := range overrides {
		row := row
		t.Run("override env "+row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			value := row.value
			if strings.Contains(row.env, "PATH") {
				if row.name == "service unit path" {
					value = filepath.Join(f.base, value)
				} else if row.name == "service dropin path" {
					value = filepath.Join(f.base, "other.service.d", "20-account.conf")
				} else if row.name == "service dropin dir" {
					value = filepath.Join(f.base, value)
				} else {
					value = filepath.Join(f.base, value)
				}
			}
			before := snapshotARSHardeningRulesFixtureHost(t, f)
			output, err := f.runARSHardeningRulesMain(t, []string{row.env + "=" + value}, "--summary-path", f.summaryPath)
			requireARSHardeningRulesExitCode(t, err, 1)
			requireARSHardeningRulesRefusalOnce(t, output, "does not accept "+row.env)
			if got := len(arsARSHardeningRulesLogCalls(t, f)); got != 0 {
				t.Fatalf("refusal for %s still called %v", row.env, arsARSHardeningRulesLogCalls(t, f))
			}
			requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
			requireARSHardeningRulesNoPath(t, f.summaryPath)
		})
	}

	flags := []string{
		"--service-name",
		"--service-user",
		"--service-group",
		"--binary-path",
		"--config-path",
		"--healthcheck-env-path",
		"--service-unit-path",
		"--service-dropin-dir",
		"--service-dropin-path",
	}
	for _, flag := range flags {
		flag := flag
		t.Run("override flag "+flag, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			before := snapshotARSHardeningRulesFixtureHost(t, f)
			output, err := f.runARSHardeningRulesMain(t, nil, flag, "other", "--summary-path", f.summaryPath)
			requireARSHardeningRulesExitCode(t, err, 2)
			requireARSHardeningRulesRefusalOnce(t, output, flag)
			if got := len(arsARSHardeningRulesLogCalls(t, f)); got != 0 {
				t.Fatalf("flag refusal for %s still called %v", flag, arsARSHardeningRulesLogCalls(t, f))
			}
			requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
			requireARSHardeningRulesNoPath(t, f.summaryPath)
		})
	}

	t.Run("unknown flag exits 2 before host changes", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		before := snapshotARSHardeningRulesFixtureHost(t, f)
		output, err := f.runARSHardeningRulesMain(t, nil, "--no-such-option")
		requireARSHardeningRulesExitCode(t, err, 2)
		requireARSHardeningRulesRefusalOnce(t, output, "unknown argument: --no-such-option")
		if got := len(arsARSHardeningRulesLogCalls(t, f)); got != 0 {
			t.Fatalf("unknown flag still called %v", arsARSHardeningRulesLogCalls(t, f))
		}
		requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
	})

	t.Run("summary path without value fails before host changes", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		before := snapshotARSHardeningRulesFixtureHost(t, f)
		output, err := f.runARSHardeningRulesMain(t, nil, "--summary-path")
		if err == nil {
			t.Fatalf("--summary-path without a value succeeded:\n%s", output)
		}
		if got := len(arsARSHardeningRulesLogCalls(t, f)); got != 0 {
			t.Fatalf("missing --summary-path value still called %v", arsARSHardeningRulesLogCalls(t, f))
		}
		requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
	})
}

func writeARSHardeningRulesRestrictedBin(t *testing.T, f arsARSHardeningRulesFixture, omit string) string {
	t.Helper()
	dir := filepath.Join(f.base, "restricted-bin-"+omit)
	arsARSHardeningRulesMustMkdir(t, dir, 0o755)
	for _, name := range []string{"id", "getent", "groupadd", "useradd", "chown", "chmod", "systemctl", "curl", "stat", "sudo", "nologin"} {
		if name == omit {
			continue
		}
		target := filepath.Join(f.fakeBin, name)
		link := filepath.Join(dir, name)
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink %s: %v", link, err)
		}
	}
	if omit != "python3" {
		link := filepath.Join(dir, "python3")
		if err := os.Symlink(f.realPython, link); err != nil {
			t.Fatalf("symlink %s: %v", link, err)
		}
	}
	realMkdir, err := exec.LookPath("mkdir")
	if err != nil {
		t.Fatalf("find mkdir: %v", err)
	}
	realDirname, err := exec.LookPath("dirname")
	if err != nil {
		t.Fatalf("find dirname: %v", err)
	}
	for name, target := range map[string]string{"mkdir": realMkdir, "dirname": realDirname} {
		if name == omit {
			continue
		}
		link := filepath.Join(dir, name)
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink %s: %v", link, err)
		}
	}
	return dir
}

func TestRemoteAlphaARSHardeningRulesStopsBeforeHostChangesWithoutPrivilegeOrCommand(t *testing.T) {
	t.Parallel()

	t.Run("non-root run changes nothing", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		before := snapshotARSHardeningRulesFixtureHost(t, f)
		output, err := f.runARSHardeningRulesMain(t, []string{"FAKE_ARSHARDENING_RULES_UID=1000"}, "--summary-path", f.summaryPath)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, output, "must run as root")
		calls := arsARSHardeningRulesLogCalls(t, f)
		requireARSHardeningRulesNoCalls(t, calls, "python3", "systemctl", "chown", "chmod", "curl", "groupadd", "useradd", "stat")
		requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
		requireARSHardeningRulesNoPath(t, f.summaryPath)
	})

	for _, command := range []string{"python3", "curl", "systemctl", "getent", "groupadd", "useradd", "chown", "chmod", "mkdir", "stat"} {
		command := command
		t.Run("missing command "+command, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			restricted := writeARSHardeningRulesRestrictedBin(t, f, command)
			before := snapshotARSHardeningRulesFixtureHost(t, f)
			env := arsARSHardeningRulesWithRestrictedPath(f.envARSHardeningRules("REPO_ROOT="+executionSubstrateRepoRoot), restricted)
			body := arsARSHardeningRulesMainShell(f, "--summary-path", f.summaryPath)
			output, err := runSourcedARSHardeningHelper(t, env, body)
			requireARSHardeningRulesExitCode(t, err, 1)
			if got := strings.TrimSpace(string(output)); got != command+" is required" {
				t.Fatalf("missing %s output %q, want %q", command, got, command+" is required")
			}
			calls := arsARSHardeningRulesLogCalls(t, f)
			requireARSHardeningRulesNoCalls(t, calls, "systemctl", "chown", "chmod", "curl", "groupadd", "useradd", "stat")
			requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
			requireARSHardeningRulesNoPath(t, f.summaryPath)
		})
	}
}

func arsARSHardeningRulesRewriteJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestRemoteAlphaARSHardeningRulesHealthProbeRequiresReady200(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name         string
		body         string
		status       string
		resolve      string
		cutOff       bool
		wantStatus   string
		wantReady    string
		wantService  string
		wantDepKey   string
		wantDepValue string
		wantError    string
	}{
		{
			name:         "ready answer with service and dependency",
			body:         arsARSHardeningRulesARSHealthBody,
			status:       "200",
			wantStatus:   "pass",
			wantReady:    "true",
			wantService:  "artifact-registry",
			wantDepKey:   "dependency_storage",
			wantDepValue: "healthy",
		},
		{
			name:         "missing dependency is reported empty",
			body:         `{"status":"healthy","ready":true,"service":"artifact-registry"}`,
			status:       "200",
			wantStatus:   "pass",
			wantReady:    "true",
			wantService:  "artifact-registry",
			wantDepKey:   "dependency_storage",
			wantDepValue: "",
		},
		{name: "ready but unhealthy", body: `{"status":"unhealthy","ready":true}`, status: "200", wantStatus: "fail", wantReady: "true"},
		{name: "ready as number one", body: `{"status":"healthy","ready":1}`, status: "200", wantStatus: "fail", wantReady: "false"},
		{name: "status 000 is not a status", body: `{"status":"healthy","ready":true}`, status: "000", wantStatus: "fail", wantError: "status missing"},
		{name: "status letters are not a status", body: `{"status":"healthy","ready":true}`, status: "abc", wantStatus: "fail", wantError: "status missing"},
		{
			name:       "failed curl with status 000 reports curl error",
			body:       `{"status":"healthy","ready":true}`,
			status:     "000",
			resolve:    "server.artifact-registry.internal:18111:127.0.0.1",
			cutOff:     true,
			wantStatus: "fail",
			wantError:  "curl: (18)",
		},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
			writeHealthProbeCurlStandIn(t, fakeBin)
			healthEnvMetaPath := filepath.Join(tmpDir, "health-env-meta.json")
			writeHealthEnvMeta(t, healthEnvMetaPath, tmpDir)
			url := fmt.Sprintf("https://server.artifact-registry.internal:%d/health", arsARSHardeningRulesNextPort())
			env := envWithPath(fakeBin,
				"REPO_ROOT="+executionSubstrateRepoRoot,
				"FAKE_CURL_HEALTH_STATUS="+row.status,
				"FAKE_CURL_HEALTH_BODY="+row.body,
			)
			if row.cutOff {
				env = append(env, "FAKE_CURL_HEALTH_CUT_OFF=1")
			}
			body := fmt.Sprintf(
				"remote_alpha_ars_hardening_health_probe_meta %q %q %q %q %q %q %q || exit $?\n",
				url,
				row.resolve,
				healthEnvMetaPath,
				filepath.Join(tmpDir, "health.out"),
				filepath.Join(tmpDir, "health.err"),
				"artifact-registry",
				"storage",
			)
			raw, err := runSourcedARSHardeningHelper(t, env, body)
			payload := healthProbeResult(t, raw)
			if row.wantError == "" && err != nil {
				t.Fatalf("probe exited %v, want 0:\n%s", err, raw)
			}
			if got := arsARSHardeningRulesString(payload["status"]); got != row.wantStatus {
				t.Fatalf("probe status %q, want %q (err %v)\n%s", got, row.wantStatus, err, raw)
			}
			if row.wantReady != "" && arsARSHardeningRulesString(payload["ready"]) != row.wantReady {
				t.Fatalf("probe ready %v, want %s\n%s", payload["ready"], row.wantReady, raw)
			}
			if row.wantService != "" {
				if got := arsARSHardeningRulesString(payload["service"]); got != row.wantService {
					t.Fatalf("probe service %q, want %q\n%s", got, row.wantService, raw)
				}
			}
			if row.wantDepKey != "" {
				if got := arsARSHardeningRulesString(payload[row.wantDepKey]); got != row.wantDepValue {
					t.Fatalf("probe %s %q, want %q\n%s", row.wantDepKey, got, row.wantDepValue, raw)
				}
			}
			if row.wantError != "" {
				if err == nil {
					t.Fatalf("status %s was accepted:\n%s", row.status, raw)
				}
				if got := arsARSHardeningRulesString(payload["error"]); !strings.Contains(got, row.wantError) {
					t.Fatalf("probe error %q does not contain %q\n%s", got, row.wantError, raw)
				}
			}
		})
	}
}

func TestRemoteAlphaARSHardeningRulesHealthProbePassesMTLSAndResolve(t *testing.T) {
	t.Parallel()
	for _, resolve := range []struct {
		name  string
		value string
	}{
		{name: "without resolve", value: ""},
		{name: "with resolve", value: "server.artifact-registry.internal:18111:127.0.0.1"},
	} {
		resolve := resolve
		t.Run(resolve.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			url := fmt.Sprintf("https://server.artifact-registry.internal:%d/health", f.arsPort)
			if resolve.name == "with resolve" {
				resolve.value = fmt.Sprintf("server.artifact-registry.internal:%d:127.0.0.1", f.arsPort)
			}
			healthMeta := filepath.Join(f.base, "health-env-meta.json")
			caPath := filepath.Join(f.sourceTLSDir, "ca.pem")
			certPath := filepath.Join(f.sourceTLSDir, "operator.pem")
			keyPath := filepath.Join(f.sourceTLSDir, "operator.key")
			f.writeJSONARSHardeningRulesFile(t, healthMeta, map[string]any{
				"ca_cert":       caPath,
				"operator_cert": certPath,
				"operator_key":  keyPath,
			}, 0o600)
			body := fmt.Sprintf(
				"remote_alpha_ars_hardening_health_probe_meta %q %q %q %q %q %q %q || exit $?\n",
				url,
				resolve.value,
				healthMeta,
				filepath.Join(f.base, "health.out"),
				filepath.Join(f.base, "health.err"),
				"artifact-registry",
				"storage",
			)
			output, err := f.runARSHardeningRulesShell(t, nil, body)
			if err != nil {
				t.Fatalf("health probe failed: %v\n%s", err, output)
			}
			payload := healthProbeResult(t, []byte(output))
			if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
				t.Fatalf("probe status %q\n%s", got, output)
			}
			calls := findARSHardeningRulesCalls(arsARSHardeningRulesLogCalls(t, f), "curl")
			if len(calls) != 1 {
				t.Fatalf("curl calls %v", calls)
			}
			call := calls[0]
			if !arsARSHardeningRulesCallContains(call, "--fail-with-body") {
				t.Fatalf("health probe lacks --fail-with-body: %v", call)
			}
			if !arsARSHardeningRulesCallContains(call, "--silent") || !arsARSHardeningRulesCallContains(call, "--show-error") {
				t.Fatalf("health probe lacks silent/show-error: %v", call)
			}
			arsARSHardeningRulesRequireArgPair(t, call, "--cacert", caPath)
			arsARSHardeningRulesRequireArgPair(t, call, "--cert", certPath)
			arsARSHardeningRulesRequireArgPair(t, call, "--key", keyPath)
			requireARSHardeningRulesCurlTimeLimits(t, call)
			writeOut := arsARSHardeningRulesValueAfter(call, "--write-out")
			if !strings.Contains(writeOut, "%{http_code}") || !strings.HasPrefix(writeOut, "\\n") {
				t.Fatalf("health probe write-out %q", writeOut)
			}
			if resolve.value == "" {
				if arsARSHardeningRulesCallContains(call, "--resolve") {
					t.Fatalf("health probe without resolve passed --resolve: %v", call)
				}
			} else {
				arsARSHardeningRulesRequireArgPair(t, call, "--resolve", resolve.value)
			}
			if got := arsARSHardeningRulesValueIndex(call, url); got < 0 {
				t.Fatalf("health probe did not request %s: %v", url, call)
			}
		})
	}

	t.Run("curl failure does not answer with the body", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		healthMeta := filepath.Join(f.base, "health-env-meta.json")
		f.writeJSONARSHardeningRulesFile(t, healthMeta, map[string]any{
			"ca_cert":       filepath.Join(f.sourceTLSDir, "ca.pem"),
			"operator_cert": filepath.Join(f.sourceTLSDir, "operator.pem"),
			"operator_key":  filepath.Join(f.sourceTLSDir, "operator.key"),
		}, 0o600)
		url := fmt.Sprintf("https://127.0.0.1:%d/health", f.arsPort)
		body := fmt.Sprintf(
			"remote_alpha_ars_hardening_health_probe_meta %q \"\" %q %q %q %q %q || exit $?\n",
			url,
			healthMeta,
			filepath.Join(f.base, "health.out"),
			filepath.Join(f.base, "health.err"),
			"artifact-registry",
			"storage",
		)
		extra := []string{
			"FAKE_ARSHARDENING_RULES_ARSH_HEALTH_STATUS=503",
			"FAKE_ARSHARDENING_RULES_ARSH_HEALTH_BODY={\"status\":\"healthy\",\"ready\":true,\"service\":\"HEALTH-BODY-SENTINEL\"}",
		}
		output, err := f.runARSHardeningRulesShell(t, extra, body)
		if err == nil {
			t.Fatalf("health probe accepted a 503 answer:\n%s", output)
		}
		payload := healthProbeResult(t, []byte(output))
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("probe status %q\n%s", got, output)
		}
		if got := arsARSHardeningRulesString(payload["error"]); !strings.Contains(got, "HTTP 503") {
			t.Fatalf("probe error %q, want HTTP 503\n%s", got, output)
		}
		if strings.Contains(output, "HEALTH-BODY-SENTINEL") {
			t.Fatalf("failed health probe used the response body:\n%s", output)
		}
	})
}

func TestRemoteAlphaARSHardeningRulesPublishProbeRequiresPublishedTrueAndReportsFailure(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name          string
		body          string
		extra         []string
		wantStatus    string
		wantPublished string
		wantDigest    string
		wantError     string
		wantFailure   bool
		noSentinel    string
	}{
		{
			name:          "published true",
			body:          arsARSHardeningRulesPublishBody,
			wantStatus:    "pass",
			wantPublished: "true",
			wantDigest:    "sha256:ars-posture-test-artifact",
		},
		{
			name:          "published false",
			body:          `{"published":false,"artifact_digest":"sha256:ignored"}`,
			wantStatus:    "fail",
			wantPublished: "false",
		},
		{
			name:          "published as number one",
			body:          `{"published":1,"artifact_digest":"sha256:ignored"}`,
			wantStatus:    "fail",
			wantPublished: "false",
		},
		{
			name:          "published true without digest",
			body:          `{"published":true}`,
			wantStatus:    "pass",
			wantPublished: "true",
		},
		{
			name: "curl failure",
			body: `{"published":true,"artifact_digest":"PUBLISH-BODY-SENTINEL"}`,
			extra: []string{
				"FAKE_ARSHARDENING_RULES_PUBLISH_EXIT=22",
				"FAKE_ARSHARDENING_RULES_PUBLISH_ERROR=curl: (22) PUBLISH-STDERR-MARKER",
			},
			wantStatus:  "fail",
			wantError:   "PUBLISH-STDERR-MARKER",
			wantFailure: true,
			noSentinel:  "PUBLISH-BODY-SENTINEL",
		},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			healthMeta := filepath.Join(f.base, "health-env-meta.json")
			caPath := filepath.Join(f.sourceTLSDir, "ca.pem")
			certPath := filepath.Join(f.sourceTLSDir, "operator.pem")
			keyPath := filepath.Join(f.sourceTLSDir, "operator.key")
			f.writeJSONARSHardeningRulesFile(t, healthMeta, map[string]any{
				"ca_cert":       caPath,
				"operator_cert": certPath,
				"operator_key":  keyPath,
			}, 0o600)
			healthURL := fmt.Sprintf("https://10.0.0.10:%d/health", f.agsPort)
			publishURL := fmt.Sprintf("https://10.0.0.10:%d/v1/artifacts:publish", f.agsPort)
			agsMeta := filepath.Join(f.base, "ags-meta.json")
			f.writeJSONARSHardeningRulesFile(t, agsMeta, map[string]any{
				"status":      "pass",
				"error":       "",
				"config_path": f.agsConfigPath,
				"health_url":  healthURL,
				"publish_url": publishURL,
			}, 0o600)
			requestPath := filepath.Join(f.base, "publish-request.json")
			responsePath := filepath.Join(f.base, "publish-response.json")
			errorPath := filepath.Join(f.base, "publish-error.txt")
			body := fmt.Sprintf(
				"remote_alpha_ars_hardening_publish_probe_meta %q %q %q %q %q || exit $?\n",
				agsMeta,
				healthMeta,
				responsePath,
				errorPath,
				requestPath,
			)
			env := append([]string{"FAKE_ARSHARDENING_RULES_PUBLISH_BODY=" + row.body}, row.extra...)
			output, err := f.runARSHardeningRulesShell(t, env, body)
			if row.wantFailure {
				requireARSHardeningRulesExitCode(t, err, 1)
			} else if err != nil {
				t.Fatalf("publish probe failed: %v\n%s", err, output)
			}
			payload := healthProbeResult(t, []byte(output))
			if got := arsARSHardeningRulesString(payload["status"]); got != row.wantStatus {
				t.Fatalf("publish status %q, want %q\n%s", got, row.wantStatus, output)
			}
			if row.wantPublished != "" && arsARSHardeningRulesString(payload["published"]) != row.wantPublished {
				t.Fatalf("published %v, want %s\n%s", payload["published"], row.wantPublished, output)
			}
			if row.wantDigest != "" {
				if got := arsARSHardeningRulesString(payload["artifact_digest"]); got != row.wantDigest {
					t.Fatalf("artifact_digest %q, want %q\n%s", got, row.wantDigest, output)
				}
			}
			if row.wantError != "" {
				if got := arsARSHardeningRulesString(payload["error"]); !strings.Contains(got, row.wantError) {
					t.Fatalf("publish error %q, want %q\n%s", got, row.wantError, output)
				}
			}
			if row.noSentinel != "" && strings.Contains(output, row.noSentinel) {
				t.Fatalf("failed publish probe used response body:\n%s", output)
			}
			calls := findARSHardeningRulesCalls(arsARSHardeningRulesLogCalls(t, f), "curl")
			if len(calls) != 1 {
				t.Fatalf("publish probe curl calls %v", calls)
			}
			call := calls[0]
			if !arsARSHardeningRulesCallContains(call, "--fail-with-body") {
				t.Fatalf("publish probe lacks --fail-with-body: %v", call)
			}
			arsARSHardeningRulesRequireArgPair(t, call, "--cacert", caPath)
			arsARSHardeningRulesRequireArgPair(t, call, "--cert", certPath)
			arsARSHardeningRulesRequireArgPair(t, call, "--key", keyPath)
			requireARSHardeningRulesCurlTimeLimits(t, call)
			arsARSHardeningRulesRequireArgPair(t, call, "--header", "content-type: application/json")
			arsARSHardeningRulesRequireArgPair(t, call, "--data", "@"+requestPath)
			if got := arsARSHardeningRulesValueIndex(call, publishURL); got < 0 {
				t.Fatalf("publish probe did not call %s: %v", publishURL, call)
			}
			if !row.wantFailure {
				requestBytes, err := os.ReadFile(requestPath)
				if err != nil {
					t.Fatalf("read request: %v", err)
				}
				capturedBytes, err := os.ReadFile(f.publishCapture)
				if err != nil {
					t.Fatalf("read captured request: %v", err)
				}
				if !bytes.Equal(requestBytes, capturedBytes) {
					t.Fatalf("curl sent other request contents than %s", requestPath)
				}
				if !json.Valid(capturedBytes) {
					t.Fatalf("captured publish request is not JSON: %s", capturedBytes)
				}
			}
		})
	}
}

func TestRemoteAlphaARSHardeningRulesPublishRequestMatchesContract(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
	requestPath := filepath.Join(tmpDir, "request.json")
	output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin),
		fmt.Sprintf("remote_alpha_ars_hardening_write_publish_request %q\n", requestPath))
	if err != nil {
		t.Fatalf("write publish request failed: %v\n%s", err, output)
	}
	raw, err := os.ReadFile(requestPath)
	if err != nil {
		t.Fatalf("read request: %v", err)
	}
	if !json.Valid(raw) {
		t.Fatalf("request is not JSON: %s", raw)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	payload := []byte("#!/bin/sh\necho remote-alpha-ars-posture-publish-probe-host-local\n")
	buildLog := []byte("remote-alpha-ars-posture-publish-probe-host-local\n")
	intentCanonical := `{"args":[],"entrypoint":"./entrypoint","kind":"remote-alpha-ars-posture-publish-probe-host-local","scope":"remote-host-local-operator"}`
	derivationCanonical := `{"constraints_profile":"bounded-default","kind":"static-script","platform":"docker"}`
	digest := func(data []byte) string {
		return "sha256:" + fmt.Sprintf("%x", sha256.Sum256(data))
	}
	expected := map[string]any{
		"artifact_payload_b64": base64.StdEncoding.EncodeToString(payload),
		"artifact": map[string]any{
			"artifact_type": "static-script",
			"intent_digest": digest([]byte(intentCanonical)),
		},
		"publication": map[string]any{
			"policy_decisions": []any{
				map[string]any{"rule": "allow", "result": "applied"},
			},
			"build_log_digest": digest(buildLog),
		},
		"admission": map[string]any{
			"runtime": map[string]any{
				"environment_variables": []any{},
				"required_capabilities": []any{},
			},
			"access": map[string]any{
				"network_access": false,
			},
			"derivation": map[string]any{
				"derivation_spec_digest": digest([]byte(derivationCanonical)),
				"output_id":              "runtime",
			},
			"workload": map[string]any{
				"target_platform": "docker",
			},
		},
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("publish request\n got: %#v\nwant: %#v", got, expected)
	}
	if !bytes.Contains(raw, []byte(`"artifact_payload_b64"`)) {
		t.Fatalf("raw request does not name artifact_payload_b64:\n%s", raw)
	}
}

func TestRemoteAlphaARSHardeningRulesStateTreeDepthBoundary(t *testing.T) {
	t.Parallel()
	t.Run("depth sixteen is accepted", func(t *testing.T) {
		t.Parallel()
		f := newARSStateFixture(t)
		deep := f.blobs
		for i := 0; i < 15; i++ {
			deep = filepath.Join(deep, "d")
		}
		arsARSHardeningRulesMustMkdir(t, deep, 0o755)
		output, err := f.run(t)
		if err != nil {
			t.Fatalf("state step refused a tree sixteen directories deep: %v\n%s", err, output)
		}
		if got := rootPathStat(t, f.state); got.mode != 0o750 || got.uid != f.owner.uid || got.gid != f.owner.gid {
			t.Fatalf("state root after deep tree: %+v", got)
		}
		if got := rootPathStat(t, deep); got.uid != f.owner.uid || got.gid != f.owner.gid {
			t.Fatalf("deep directory owner %+v, want %+v", got, f.owner)
		}
	})
	t.Run("depth seventeen is refused without changes", func(t *testing.T) {
		t.Parallel()
		f := newARSStateFixture(t)
		deep := f.blobs
		for i := 0; i < 16; i++ {
			deep = filepath.Join(deep, "d")
		}
		arsARSHardeningRulesMustMkdir(t, deep, 0o755)
		paths := []string{f.state, f.blobs, deep, f.index, f.blob}
		before := snapshotARSHardeningRulesPaths(t, paths...)
		output, err := f.run(t)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, output, "is more than 16 directories below the state root")
		requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesPaths(t, paths...))
	})
}

func arsARSHardeningRulesSetStateServiceIDs(t *testing.T, fakeBin string, uid, gid int) {
	t.Helper()
	idScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-u" ]
then
  if [ "$2" = "ars" ]
  then
    echo %d
    exit 0
  fi
fi
exit 2
`, uid)
	writeExecutable(t, fakeBin, "id", idScript)
	getentScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "group" ]
then
  if [ "$2" = "ars" ]
  then
    echo "ars:x:%d:"
    exit 0
  fi
fi
exit 2
`, gid)
	writeExecutable(t, fakeBin, "getent", getentScript)
}

func arsARSHardeningRulesDistinctGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("list groups: %v", err)
	}
	for _, group := range groups {
		if group != os.Getegid() {
			return group
		}
	}
	return os.Getegid()
}

func TestRemoteAlphaARSHardeningRulesStateOwnershipAppliesGroupAndModes(t *testing.T) {
	t.Parallel()
	targetGID := os.Getegid()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("list groups: %v", err)
	}
	for _, group := range groups {
		if group != targetGID {
			targetGID = group
			break
		}
	}
	t.Run("existing state tree gets service owner and modes", func(t *testing.T) {
		t.Parallel()
		f := newARSStateFixture(t)
		arsARSHardeningRulesSetStateServiceIDs(t, f.fakeBin, os.Geteuid(), targetGID)
		arsARSHardeningRulesMustChmod(t, f.index, 0o644)
		output, err := f.run(t)
		if err != nil {
			t.Fatalf("state step failed: %v\n%s", err, output)
		}
		for path, wantMode := range map[string]os.FileMode{
			f.state: 0o750,
			f.blobs: 0o750,
			f.index: 0o600,
			f.blob:  0o644,
		} {
			got := rootPathStat(t, path)
			if got.uid != os.Geteuid() || got.gid != targetGID || got.mode != wantMode {
				t.Fatalf("%s is %d:%d %o, want %d:%d %o", path, got.uid, got.gid, got.mode, os.Geteuid(), targetGID, wantMode)
			}
		}
	})
	t.Run("missing blob root is created with service owner and mode", func(t *testing.T) {
		t.Parallel()
		f := newARSStateFixture(t)
		arsARSHardeningRulesSetStateServiceIDs(t, f.fakeBin, os.Geteuid(), targetGID)
		arsARSHardeningRulesMustRemove(t, f.blobs)
		realPython, err := exec.LookPath("python3")
		if err != nil {
			t.Fatalf("find python3: %v", err)
		}
		mkdirLog := filepath.Join(t.TempDir(), "mkdir-modes.log")
		standin := filepath.Join(t.TempDir(), "mkdir-mode.py")
		standinSource := fmt.Sprintf(`import os
import stat
import sys

log = open(%q, "a", encoding="utf-8")
real_mkdir = os.mkdir

def mkdir(name, mode=0o777, *, dir_fd=None):
    result = real_mkdir(name, mode, dir_fd=dir_fd)
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    log.write(f"%%s %%04o\n" %% (name, stat.S_IMODE(info.st_mode)))
    log.flush()
    return result

os.mkdir = mkdir
program = sys.stdin.read()
exec(compile(program, "<program>", "exec"), {"__name__": "__main__"})
`, mkdirLog)
		if err := os.WriteFile(standin, []byte(standinSource), 0o600); err != nil {
			t.Fatalf("write python stand-in: %v", err)
		}
		writeExecutable(t, f.fakeBin, "python3", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-I" ] && [ "$2" = "-" ] && [ "$#" -eq 7 ]; then
  shift 2
  exec %q -I %q "$@"
fi
exec %q "$@"
`, realPython, standin, realPython))
		body := fmt.Sprintf(`umask 022
REMOTE_ALPHA_SERVICE_USER=ars
REMOTE_ALPHA_SERVICE_GROUP=ars
remote_alpha_ars_hardening_apply_state_permissions %q
`, f.meta)
		output, err := runSourcedARSHardeningHelper(t, envWithPath(f.fakeBin), body)
		if err != nil {
			t.Fatalf("state step could not create missing blob root: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesMustRead(t, mkdirLog); got != "blobs 0750\n" {
			t.Fatalf("created folders had modes %q, want %q", got, "blobs 0750\n")
		}
		for path, wantMode := range map[string]os.FileMode{f.state: 0o750, f.blobs: 0o750, f.index: 0o600} {
			got := rootPathStat(t, path)
			if got.uid != os.Geteuid() || got.gid != targetGID || got.mode != wantMode {
				t.Fatalf("%s is %d:%d %o, want %d:%d %o", path, got.uid, got.gid, got.mode, os.Geteuid(), targetGID, wantMode)
			}
		}
	})
}

func TestRemoteAlphaARSHardeningRulesStateRefusedTreeIsUnchanged(t *testing.T) {
	t.Parallel()
	t.Run("late special file keeps index mode and all owners", func(t *testing.T) {
		t.Parallel()
		f := newARSStateFixture(t)
		targetGID := arsARSHardeningRulesDistinctGroup(t)
		arsARSHardeningRulesSetStateServiceIDs(t, f.fakeBin, os.Geteuid(), targetGID)
		arsARSHardeningRulesMustChmod(t, f.index, 0o644)
		pipe := filepath.Join(f.blobs, "zz-pipe")
		arsARSHardeningRulesMustMkfifo(t, pipe)
		paths := []string{f.state, f.blobs, filepath.Join(f.blobs, "sha256"), f.blob, f.index, pipe}
		before := snapshotARSHardeningRulesPaths(t, paths...)
		output, err := f.run(t)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, output, "blobs/zz-pipe is not a directory or a regular file")
		requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesPaths(t, paths...))
	})
	t.Run("missing index is refused without changes", func(t *testing.T) {
		t.Parallel()
		f := newARSStateFixture(t)
		arsARSHardeningRulesMustRemove(t, f.index)
		paths := []string{f.state, f.blobs, filepath.Join(f.blobs, "sha256"), f.blob}
		before := snapshotARSHardeningRulesPaths(t, paths...)
		output, err := f.run(t)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, output, "index.json is missing, is not a regular file or is a symbolic link")
		requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesPaths(t, paths...))
	})
}

func TestRemoteAlphaARSHardeningRulesStatePathsAndAccountsAreValidated(t *testing.T) {
	t.Parallel()
	type row struct {
		name   string
		meta   func(t *testing.T, f arsStateFixture) map[string]any
		phrase string
		after  func(t *testing.T, f arsStateFixture)
		prep   func(t *testing.T, f arsStateFixture)
	}
	storage := func(f arsStateFixture, root, index string) map[string]any {
		return map[string]any{
			"storage": map[string]any{
				"state_root_dir": f.state,
				"root_dir":       root,
				"index_file":     index,
			},
		}
	}
	rows := []row{
		{
			name: "blob root outside state root",
			meta: func(t *testing.T, f arsStateFixture) map[string]any {
				return storage(f, filepath.Join(filepath.Dir(f.parent), "outside-blobs"), f.index)
			},
			phrase: "storage.root_dir must be directly under",
			after: func(t *testing.T, f arsStateFixture) {
				requireARSHardeningRulesNoPath(t, filepath.Join(filepath.Dir(f.parent), "outside-blobs"))
			},
		},
		{
			name: "non-canonical blob root",
			meta: func(t *testing.T, f arsStateFixture) map[string]any {
				return storage(f, f.state+"//blobs", f.index)
			},
			phrase: "storage.root_dir must be directly under",
		},
		{
			name: "blob root and index name the same entry",
			meta: func(t *testing.T, f arsStateFixture) map[string]any {
				return storage(f, f.blobs, f.blobs)
			},
			phrase: "storage.root_dir and storage.index_file name the same entry",
		},
		{
			name: "non-numeric service uid",
			prep: func(t *testing.T, f arsStateFixture) {
				writeExecutable(t, f.fakeBin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ] && [ \"$2\" = \"ars\" ]\nthen\necho abc\nexit 0\nfi\nexit 2\n")
			},
			phrase: "the ARS service account or group has no numeric ID",
		},
		{
			name: "non-numeric service gid",
			prep: func(t *testing.T, f arsStateFixture) {
				writeExecutable(t, f.fakeBin, "getent", "#!/bin/sh\nif [ \"$1\" = \"group\" ] && [ \"$2\" = \"ars\" ]\nthen\necho \"ars:x:abc:\"\nexit 0\nfi\nexit 2\n")
			},
			phrase: "the ARS service account or group has no numeric ID",
		},
		{
			name: "parent writable by others only",
			prep: func(t *testing.T, f arsStateFixture) {
				arsARSHardeningRulesMustChmod(t, f.parent, 0o757)
			},
			phrase: "must belong to the user running this step and must not be writable by group or others",
		},
	}
	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newARSStateFixture(t)
			if tc.prep != nil {
				tc.prep(t, f)
			}
			if tc.meta != nil {
				arsARSHardeningRulesRewriteJSONFile(t, f.meta, tc.meta(t, f))
			}
			paths := []string{f.state, f.blobs, f.index, f.blob}
			before := snapshotARSHardeningRulesPaths(t, paths...)
			output, err := f.run(t)
			requireARSHardeningRulesExitCode(t, err, 1)
			requireARSHardeningRulesRefusalOnce(t, output, tc.phrase)
			if strings.Contains(output, "Traceback") {
				t.Fatalf("refusal printed a Python traceback:\n%s", output)
			}
			if tc.after != nil {
				tc.after(t, f)
			} else {
				requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesPaths(t, paths...))
			}
		})
	}
}

func TestRemoteAlphaARSHardeningRulesStateParentOwnedByAnotherAccount(t *testing.T) {
	t.Parallel()
	f := newARSStateFixture(t)
	parent := arsARSHardeningRulesOtherOwnerParent(t)
	state := filepath.Join(parent, fmt.Sprintf(".ars-hardening-rules-%d-%d", os.Getpid(), arsARSHardeningRulesNextPort()))
	meta := map[string]any{
		"storage": map[string]any{
			"state_root_dir": state,
			"root_dir":       filepath.Join(state, "blobs"),
			"index_file":     filepath.Join(state, "index.json"),
		},
	}
	arsARSHardeningRulesRewriteJSONFile(t, f.meta, meta)
	output, err := f.run(t)
	requireARSHardeningRulesExitCode(t, err, 1)
	requireARSHardeningRulesRefusalOnce(t, output, "must belong to the user running this step and must not be writable by group or others")
	requireARSHardeningRulesNoPath(t, state)
}

func arsARSHardeningRulesOtherOwnerParent(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		base := t.TempDir()
		parent := filepath.Join(base, "other-parent")
		arsARSHardeningRulesMustMkdir(t, parent, 0o755)
		if err := os.Chown(parent, 65534, 65534); err != nil {
			t.Fatalf("chown parent: %v", err)
		}
		arsARSHardeningRulesMustChmod(t, parent, 0o755)
		return parent
	}
	dir := t.TempDir()
	for parent := filepath.Dir(dir); ; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil {
			if parent == filepath.Dir(parent) {
				break
			}
			continue
		}
		sys, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			if parent == filepath.Dir(parent) {
				break
			}
			continue
		}
		if int(sys.Uid) != os.Geteuid() && info.Mode().Perm()&0o022 == 0 && info.Mode().Perm()&0o111 != 0 {
			return parent
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	t.Fatalf("no parent directory owned by another account was found above %s", dir)
	return ""
}

func TestRemoteAlphaARSHardeningRulesStateOSErrorIsClean(t *testing.T) {
	t.Parallel()
	f := newARSStateFixture(t)
	parentFile := filepath.Join(filepath.Dir(f.parent), "parent-file")
	arsARSHardeningRulesMustWrite(t, parentFile, "not a directory\n", 0o644)
	meta := map[string]any{
		"storage": map[string]any{
			"state_root_dir": filepath.Join(parentFile, "ars"),
			"root_dir":       filepath.Join(parentFile, "ars", "blobs"),
			"index_file":     filepath.Join(parentFile, "ars", "index.json"),
		},
	}
	arsARSHardeningRulesRewriteJSONFile(t, f.meta, meta)
	before := snapshotARSHardeningRulesPaths(t, parentFile)
	output, err := f.run(t)
	requireARSHardeningRulesExitCode(t, err, 1)
	if !strings.Contains(output, "could not set the ARS state owners and modes") {
		t.Fatalf("state OSError was not reported cleanly:\n%s", output)
	}
	if strings.Contains(output, "Traceback") {
		t.Fatalf("state OSError printed a traceback:\n%s", output)
	}
	requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesPaths(t, parentFile))
}

func TestRemoteAlphaARSHardeningRulesEnsureUserUsesSystemNoLoginAccount(t *testing.T) {
	t.Parallel()
	for _, withNologin := range []bool{true, false} {
		withNologin := withNologin
		name := "without nologin command fallback"
		if withNologin {
			name = "with nologin command"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := t.TempDir()
			bin := filepath.Join(base, "bin")
			arsARSHardeningRulesMustMkdir(t, bin, 0o755)
			if withNologin {
				writeExecutable(t, bin, "nologin", "#!/bin/sh\nexit 1\n")
			}
			writeExecutable(t, bin, "id", "#!/bin/sh\nif [ \"$1\" = \"-u\" ]\nthen\nexit 1\nfi\nexit 2\n")
			logPath := filepath.Join(base, "useradd.log")
			useraddScript := fmt.Sprintf(`#!/bin/sh
{
  printf 'useradd'
  for arg in "$@"
  do
    printf '\t%%s' "$arg"
  done
  printf '\n'
} >> %q
exit 0
`, logPath)
			writeExecutable(t, bin, "useradd", useraddScript)
			env := arsARSHardeningRulesEnvPathOnly(bin, "REPO_ROOT="+executionSubstrateRepoRoot)
			body := "REMOTE_ALPHA_SERVICE_USER=ars\nREMOTE_ALPHA_SERVICE_GROUP=ars\nremote_alpha_ars_hardening_ensure_user\nprintf 'done\\n'\n"
			output, err := runSourcedARSHardeningHelper(t, env, body)
			if err != nil {
				t.Fatalf("ensure_user failed: %v\n%s", err, output)
			}
			if got := strings.TrimSpace(string(output)); got != "done" {
				t.Fatalf("ensure_user output %q", got)
			}
			calls := readARSHardeningRulesCalls(t, logPath)
			wantShell := "/usr/sbin/nologin"
			if withNologin {
				wantShell = filepath.Join(bin, "nologin")
			}
			want := []string{"useradd", "--system", "--gid", "ars", "--home-dir", "/nonexistent", "--no-create-home", "--shell", wantShell, "ars"}
			if len(calls) != 1 || !reflect.DeepEqual(calls[0], want) {
				t.Fatalf("useradd calls %v, want %v", calls, want)
			}
		})
	}
	t.Run("existing user with wrong primary group is refused", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		bin := filepath.Join(base, "bin")
		arsARSHardeningRulesMustMkdir(t, bin, 0o755)
		writeExecutable(t, bin, "id", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "-u" ] && [ "$2" = "ars" ]
then
  echo %d
  exit 0
fi
if [ "$1" = "-gn" ] && [ "$2" = "ars" ]
then
  echo othergroup
  exit 0
fi
exit 2
`, os.Geteuid()))
		env := arsARSHardeningRulesEnvPathOnly(bin, "REPO_ROOT="+executionSubstrateRepoRoot)
		output, err := runSourcedARSHardeningHelper(t, env, "REMOTE_ALPHA_SERVICE_USER=ars\nREMOTE_ALPHA_SERVICE_GROUP=ars\nremote_alpha_ars_hardening_ensure_user\n")
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, string(output), "does not use group ars")
	})
}

func TestRemoteAlphaARSHardeningRulesPasswordlessSudoProbe(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name     string
		extra    []string
		restrict bool
		want     string
		wantSudo bool
	}{
		{name: "override false", extra: []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false"}, want: "false"},
		{name: "override true", extra: []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=true"}, want: "true"},
		{
			name: "root sudo probe succeeds",
			extra: []string{
				"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
				"FAKE_ARSHARDENING_RULES_PASSWORDLESS=1",
			},
			want:     "true",
			wantSudo: true,
		},
		{
			name: "root sudo probe fails",
			extra: []string{
				"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=",
				"FAKE_ARSHARDENING_RULES_PASSWORDLESS=0",
			},
			want:     "false",
			wantSudo: true,
		},
		{name: "non-root run is unknown", extra: []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=", "FAKE_ARSHARDENING_RULES_UID=1000"}, want: "unknown"},
		{name: "missing sudo command is unknown", extra: []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS="}, restrict: true, want: "unknown"},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			body := "remote_alpha_ars_hardening_passwordless_sudo_for_ds\n"
			if row.restrict {
				restricted := writeARSHardeningRulesRestrictedBin(t, f, "sudo")
				env := arsARSHardeningRulesWithRestrictedPath(f.envARSHardeningRules(row.extra...), restricted)
				output, err := runSourcedARSHardeningHelper(t, env, body)
				if err != nil {
					t.Fatalf("passwordless helper failed: %v\n%s", err, output)
				}
				if got := strings.TrimSpace(string(output)); got != row.want {
					t.Fatalf("passwordless helper output %q, want %q", got, row.want)
				}
				return
			}
			output, err := f.runARSHardeningRulesShell(t, row.extra, body)
			if err != nil {
				t.Fatalf("passwordless helper failed: %v\n%s", err, output)
			}
			if got := strings.TrimSpace(string(output)); got != row.want {
				t.Fatalf("passwordless helper output %q, want %q", got, row.want)
			}
			sudoCalls := findARSHardeningRulesCalls(arsARSHardeningRulesLogCalls(t, f), "sudo")
			if row.wantSudo {
				if len(sudoCalls) != 2 {
					t.Fatalf("sudo calls %v, want two", sudoCalls)
				}
				wantOuter := []string{
					"sudo", "-u", "ds", "-H", "sh", "-lc", "sudo -n true >/dev/null 2>&1",
				}
				wantInner := []string{"sudo", "-n", "true"}
				if !reflect.DeepEqual(sudoCalls[0], wantOuter) {
					t.Fatalf("sudo outer call %v, want %v", sudoCalls[0], wantOuter)
				}
				if !reflect.DeepEqual(sudoCalls[1], wantInner) {
					t.Fatalf("sudo inner call %v, want %v", sudoCalls[1], wantInner)
				}
			} else if len(sudoCalls) != 0 {
				t.Fatalf("unexpected sudo calls %v", sudoCalls)
			}
		})
	}
}

func arsARSHardeningRulesRequireNoSystemctlMutation(t *testing.T, calls [][]string) {
	t.Helper()
	for _, call := range findARSHardeningRulesCalls(calls, "systemctl") {
		if len(call) > 1 {
			switch call[1] {
			case "daemon-reload", "enable", "restart":
				t.Fatalf("unexpected systemctl mutation call %v", call)
			}
		}
	}
}

func arsARSHardeningRulesOwnershipItem(path, owner, mode, status string) map[string]any {
	return map[string]any{
		"path":           path,
		"expected_owner": owner,
		"expected_mode":  mode,
		"actual_owner":   owner,
		"actual_mode":    mode,
		"status":         status,
	}
}

func arsARSHardeningRulesExpectedOwnershipItems(f arsARSHardeningRulesFixture) []any {
	return []any{
		arsARSHardeningRulesOwnershipItem(f.configPath, "root:ars", "0640", "pass"),
		arsARSHardeningRulesOwnershipItem(f.tlsDir, "root:ars", "0710", "pass"),
		arsARSHardeningRulesOwnershipItem(f.tlsCertPath, "root:ars", "0640", "pass"),
		arsARSHardeningRulesOwnershipItem(f.tlsKeyPath, "root:ars", "0640", "pass"),
		arsARSHardeningRulesOwnershipItem(f.tlsClientCAPath, "root:ars", "0640", "pass"),
		arsARSHardeningRulesOwnershipItem(f.stateRoot, "ars:ars", "0750", "pass"),
		arsARSHardeningRulesOwnershipItem(f.storageRoot, "ars:ars", "0750", "pass"),
		arsARSHardeningRulesOwnershipItem(f.indexFile, "ars:ars", "0600", "pass"),
	}
}

func TestRemoteAlphaARSHardeningRulesStateOwnershipReportsOwnerAndModeFailures(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, f arsARSHardeningRulesFixture, ownerships map[string]string) map[string]any {
		t.Helper()
		f.writeARSHardeningRulesStat(t, ownerships)
		runtimeMeta := filepath.Join(f.base, "runtime-state.json")
		f.writeJSONARSHardeningRulesFile(t, runtimeMeta, map[string]any{
			"config_path": f.configPath,
			"storage": map[string]any{
				"state_root_dir": f.stateRoot,
				"root_dir":       f.storageRoot,
				"index_file":     f.indexFile,
			},
		}, 0o600)
		body := fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=ars
REMOTE_ALPHA_SERVICE_GROUP=ars
REMOTE_ALPHA_TLS_DIR=%q
REMOTE_ALPHA_TLS_CERT_PATH=%q
REMOTE_ALPHA_TLS_KEY_PATH=%q
REMOTE_ALPHA_TLS_CLIENT_CA_PATH=%q
remote_alpha_ars_hardening_state_ownership_meta %q
`, f.tlsDir, f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath, runtimeMeta)
		output, err := f.runARSHardeningRulesShell(t, nil, body)
		if err != nil {
			t.Fatalf("state ownership meta failed: %v\n%s", err, output)
		}
		return parseARSHardeningRulesJSON(t, []byte(output))
	}

	t.Run("all ownerships pass", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		payload := run(t, f, arsARSHardeningRulesDefaultOwnerships(f))
		if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
			t.Fatalf("state ownership status %q\n%v", got, payload)
		}
		items := arsARSHardeningRulesSlice(t, payload["items"])
		if !reflect.DeepEqual(items, arsARSHardeningRulesExpectedOwnershipItems(f)) {
			t.Fatalf("state ownership items %#v", items)
		}
	})

	rows := []struct {
		name string
		set  func(f arsARSHardeningRulesFixture, ownerships map[string]string)
	}{
		{"wrong owner user only", func(f arsARSHardeningRulesFixture, ownerships map[string]string) {
			ownerships[f.configPath] = fmt.Sprintf("ars:ars 640 %s", f.configPath)
		}},
		{"wrong owner group only", func(f arsARSHardeningRulesFixture, ownerships map[string]string) {
			ownerships[f.configPath] = fmt.Sprintf("root:root 640 %s", f.configPath)
		}},
		{"wrong mode only", func(f arsARSHardeningRulesFixture, ownerships map[string]string) {
			ownerships[f.configPath] = fmt.Sprintf("root:ars 644 %s", f.configPath)
		}},
		{"missing stat output", func(f arsARSHardeningRulesFixture, ownerships map[string]string) {
			delete(ownerships, f.configPath)
		}},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			ownerships := arsARSHardeningRulesDefaultOwnerships(f)
			row.set(f, ownerships)
			payload := run(t, f, ownerships)
			if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
				t.Fatalf("state ownership status %q, want fail\n%v", got, payload)
			}
			items := arsARSHardeningRulesSlice(t, payload["items"])
			if len(items) != 8 {
				t.Fatalf("state ownership items count %d: %v", len(items), items)
			}
			first := arsARSHardeningRulesMap(t, items[0])
			if got := arsARSHardeningRulesString(first["status"]); got != "fail" {
				t.Fatalf("config item status %q: %v", got, first)
			}
			for i := 1; i < len(items); i++ {
				item := arsARSHardeningRulesMap(t, items[i])
				if got := arsARSHardeningRulesString(item["status"]); got != "pass" {
					t.Fatalf("item %d status %q should pass: %v", i, got, item)
				}
			}
		})
	}
}

type arsARSHardeningRulesSummaryInputs struct {
	runtime        map[string]any
	arsMeta        map[string]any
	agsMeta        map[string]any
	egsMeta        map[string]any
	esMeta         map[string]any
	arsHealth      map[string]any
	agsHealth      map[string]any
	agsPublish     map[string]any
	stateOwnership map[string]any
	serviceUser    string
	serviceGroup   string
	dropinPath     string
	dsNotDocker    string
	passwordless   string
	overallOK      string
}

func newARSHardeningRulesSummaryInputs(t *testing.T) arsARSHardeningRulesSummaryInputs {
	t.Helper()
	base := t.TempDir()
	port := arsARSHardeningRulesNextPort()
	tlsDir := filepath.Join(base, "ars-tls")
	configPath := filepath.Join(base, "ars.json")
	binaryPath := filepath.Join(base, "ars")
	stateRoot := filepath.Join(base, "state")
	storageRoot := filepath.Join(stateRoot, "blobs")
	indexFile := filepath.Join(stateRoot, "index.json")
	certPath := filepath.Join(tlsDir, "ars-server-cert.pem")
	keyPath := filepath.Join(tlsDir, "ars-server-key.pem")
	caPath := filepath.Join(tlsDir, "runtime-ca.pem")
	dropinPath := filepath.Join(base, "ars.service.d", "10-account.conf")
	arsARSHardeningRulesMustMkdir(t, tlsDir, 0o755)
	arsARSHardeningRulesMustWrite(t, keyPath, "SUMMARY-SECRET-KEY-MARKER\n", 0o600)
	arsARSHardeningRulesMustMkdir(t, filepath.Dir(dropinPath), 0o755)
	arsARSHardeningRulesMustWrite(t, dropinPath, "[Service]\nUser=ars\nGroup=ars\nUMask=0027\n", 0o644)
	baseURL := fmt.Sprintf("https://127.0.0.1:%d", port)
	agsURL := fmt.Sprintf("https://10.0.0.10:%d", port+1)
	runtime := map[string]any{
		"status":               "pass",
		"error":                "",
		"binary_path":          binaryPath,
		"config_path":          configPath,
		"bind_address":         "0.0.0.0",
		"port":                 port,
		"health_url":           baseURL + "/health",
		"health_probe_url":     baseURL + "/health",
		"health_probe_resolve": "",
		"tls": map[string]any{
			"cert_file":      certPath,
			"key_file":       keyPath,
			"client_ca_file": caPath,
		},
		"storage": map[string]any{
			"root_dir":       storageRoot,
			"index_file":     indexFile,
			"state_root_dir": stateRoot,
		},
		"local_state_paths": []any{storageRoot, indexFile},
		"log_sink":          "journald",
		"dependencies": map[string]any{
			"ags": false,
			"egs": false,
			"es":  false,
		},
	}
	arsMeta := map[string]any{
		"active":          false,
		"enabled":         false,
		"fragment_path":   "/etc/systemd/system/ars.service",
		"exec_start":      "ExecStart",
		"effective_user":  "ars",
		"effective_group": "ars",
	}
	agsMeta := map[string]any{
		"active":          true,
		"enabled":         true,
		"fragment_path":   "/etc/systemd/system/ags.service",
		"exec_start":      "ExecStart",
		"effective_user":  "ags",
		"effective_group": "other",
	}
	egsMeta := map[string]any{"effective_user": "egs", "effective_group": "egs"}
	esMeta := map[string]any{"effective_user": "es", "effective_group": "es"}
	arsHealth := map[string]any{
		"status":             "pass",
		"url":                baseURL + "/health",
		"ready":              true,
		"service":            "artifact-registry",
		"dependency_storage": "healthy",
	}
	agsHealth := map[string]any{
		"status":                       "pass",
		"url":                          agsURL + "/health",
		"ready":                        true,
		"service":                      "artifact-governance",
		"dependency_artifact_registry": "healthy",
	}
	agsPublish := map[string]any{
		"status":          "pass",
		"url":             agsURL + "/v1/artifacts:publish",
		"published":       true,
		"artifact_digest": "sha256:direct-summary-test",
	}
	summarizedOwnershipItem := func(path, owner, mode string) map[string]any {
		return map[string]any{
			"path":           path,
			"expected_owner": owner,
			"expected_mode":  mode,
			"actual_owner":   owner,
			"actual_mode":    mode,
			"status":         "pass",
		}
	}
	stateOwnership := map[string]any{
		"status": "pass",
		"items": []any{
			summarizedOwnershipItem(configPath, "root:ars", "0640"),
			summarizedOwnershipItem(tlsDir, "root:ars", "0710"),
			summarizedOwnershipItem(certPath, "root:ars", "0640"),
			summarizedOwnershipItem(keyPath, "root:ars", "0640"),
			summarizedOwnershipItem(caPath, "root:ars", "0640"),
			summarizedOwnershipItem(stateRoot, "ars:ars", "0750"),
			summarizedOwnershipItem(storageRoot, "ars:ars", "0750"),
			summarizedOwnershipItem(indexFile, "ars:ars", "0600"),
		},
	}
	return arsARSHardeningRulesSummaryInputs{
		runtime:        runtime,
		arsMeta:        arsMeta,
		agsMeta:        agsMeta,
		egsMeta:        egsMeta,
		esMeta:         esMeta,
		arsHealth:      arsHealth,
		agsHealth:      agsHealth,
		agsPublish:     agsPublish,
		stateOwnership: stateOwnership,
		serviceUser:    "ars",
		serviceGroup:   "ars",
		dropinPath:     dropinPath,
		dsNotDocker:    "true",
		passwordless:   "false",
		overallOK:      "true",
	}
}

type arsARSHardeningRulesWriteSummaryCall struct {
	SummaryPath           string
	RuntimePath           string
	ARSPath               string
	AGSPath               string
	EGSPath               string
	ESPath                string
	ARSHealthPath         string
	AGSHealthPath         string
	AGSPublishPath        string
	StateOwnershipPath    string
	DSNotInDockerGroup    string
	PasswordlessSudoForDS string
	OverallOK             string
}

func (call *arsARSHardeningRulesWriteSummaryCall) command() string {
	return fmt.Sprintf(
		"remote_alpha_ars_hardening_write_summary %q %q %q %q %q %q %q %q %q %q %q %q %q",
		call.SummaryPath,
		call.RuntimePath,
		call.ARSPath,
		call.AGSPath,
		call.EGSPath,
		call.ESPath,
		call.ARSHealthPath,
		call.AGSHealthPath,
		call.AGSPublishPath,
		call.StateOwnershipPath,
		call.DSNotInDockerGroup,
		call.PasswordlessSudoForDS,
		call.OverallOK,
	)
}

func runARSHardeningRulesWriteSummary(t *testing.T, inputs arsARSHardeningRulesSummaryInputs) (map[string]any, []byte, error) {
	t.Helper()
	base := t.TempDir()
	fakeBin := filepath.Join(base, "bin")
	arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
	names := []string{"runtime", "ars", "ags", "egs", "es", "ars-health", "ags-health", "ags-publish", "state-ownership"}
	maps := []any{
		inputs.runtime,
		inputs.arsMeta,
		inputs.agsMeta,
		inputs.egsMeta,
		inputs.esMeta,
		inputs.arsHealth,
		inputs.agsHealth,
		inputs.agsPublish,
		inputs.stateOwnership,
	}
	paths := make([]string, 0, len(names))
	for i, name := range names {
		path := filepath.Join(base, name+".json")
		arsARSHardeningRulesRewriteJSONFile(t, path, maps[i])
		paths = append(paths, path)
	}
	summaryPath := filepath.Join(base, "var", "tmp", "summary.json")
	call := &arsARSHardeningRulesWriteSummaryCall{
		SummaryPath:           summaryPath,
		RuntimePath:           paths[0],
		ARSPath:               paths[1],
		AGSPath:               paths[2],
		EGSPath:               paths[3],
		ESPath:                paths[4],
		ARSHealthPath:         paths[5],
		AGSHealthPath:         paths[6],
		AGSPublishPath:        paths[7],
		StateOwnershipPath:    paths[8],
		DSNotInDockerGroup:    inputs.dsNotDocker,
		PasswordlessSudoForDS: inputs.passwordless,
		OverallOK:             inputs.overallOK,
	}
	body := fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=%q
REMOTE_ALPHA_SERVICE_GROUP=%q
REMOTE_ALPHA_SERVICE_DROPIN_PATH=%q
%s
`,
		inputs.serviceUser,
		inputs.serviceGroup,
		inputs.dropinPath,
		call.command(),
	)
	output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), body)
	if err != nil {
		t.Fatalf("write summary failed: %v\n%s", err, output)
	}
	raw, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	payload := parseARSHardeningRulesJSON(t, raw)
	return payload, raw, nil
}

func TestRemoteAlphaARSHardeningRulesWriteSummaryMapsAllFieldsAndClaims(t *testing.T) {
	t.Parallel()
	inputs := newARSHardeningRulesSummaryInputs(t)
	summary, raw, err := runARSHardeningRulesWriteSummary(t, inputs)
	if err != nil {
		t.Fatalf("write summary: %v", err)
	}
	wantRaw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatalf("marshal summary for raw bytes: %v", err)
	}
	wantRaw = append(wantRaw, '\n')
	if !bytes.Equal(raw, wantRaw) {
		t.Fatalf("summary raw bytes differ:\n got: %q\nwant: %q", raw, wantRaw)
	}
	checkedAt, ok := summary["checked_at"].(string)
	if !ok || !strings.HasSuffix(checkedAt, "Z") {
		t.Fatalf("checked_at %v is not UTC Z", summary["checked_at"])
	}
	if _, err := time.Parse(time.RFC3339Nano, checkedAt); err != nil {
		t.Fatalf("checked_at %q: %v", checkedAt, err)
	}
	assertJSONPathEquals(t, summary, "slice.name", "remote-alpha-ars-service-hardening")
	assertJSONPathEquals(t, summary, "slice.classification", "hardening_slice")
	assertJSONPathEquals(t, summary, "service.name", "ars")
	assertJSONPathEquals(t, summary, "service.user", "ars")
	assertJSONPathEquals(t, summary, "service.group", "ars")
	assertJSONPathEquals(t, summary, "service.binary_path", arsARSHardeningRulesString(inputs.runtime["binary_path"]))
	assertJSONPathEquals(t, summary, "service.config_path", arsARSHardeningRulesString(inputs.runtime["config_path"]))
	assertJSONPathEquals(t, summary, "service.health_url", arsARSHardeningRulesString(inputs.runtime["health_url"]))
	assertJSONPathEquals(t, summary, "service.active", false)
	assertJSONPathEquals(t, summary, "service.enabled", false)
	assertJSONPathEquals(t, summary, "dependencies.log_sink", "journald")
	assertJSONPathEquals(t, summary, "dependencies.runtime_dependency_on_ags", false)
	assertJSONPathEquals(t, summary, "dependencies.runtime_dependency_on_egs", false)
	assertJSONPathEquals(t, summary, "dependencies.runtime_dependency_on_es", false)
	assertJSONPathEquals(t, summary, "dependencies.ags_runtime_dependency_preserved", true)
	assertJSONPathEquals(t, summary, "ownership_model.systemd_dropin.path", inputs.dropinPath)
	assertJSONPathEquals(t, summary, "ownership_model.systemd_dropin.user", "ars")
	assertJSONPathEquals(t, summary, "ownership_model.systemd_dropin.group", "ars")
	assertJSONPathEquals(t, summary, "ownership_model.systemd_dropin.umask", "0027")
	assertJSONPathEquals(t, summary, "preserved_remote_path.ars_loopback_only", false)
	assertJSONPathEquals(t, summary, "preserved_remote_path.direct_https_mtls", true)
	assertJSONPathEquals(t, summary, "preserved_remote_path.no_bridge", true)
	assertJSONPathEquals(t, summary, "preserved_remote_path.no_shared_filesystem", true)
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_health_path", arsARSHardeningRulesString(inputs.agsHealth["url"]))
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_publish_path", arsARSHardeningRulesString(inputs.agsPublish["url"]))
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_posture_preserved", false)
	assertJSONPathEquals(t, summary, "security.ds_not_in_docker_group", "true")
	assertJSONPathEquals(t, summary, "security.passwordless_sudo_for_ds", "false")
	assertJSONPathEquals(t, summary, "security.secret_material_in_summary", false)
	assertJSONPathEquals(t, summary, "not_claimed.es_or_egs_hardening", "not_claimed")
	assertJSONPathEquals(t, summary, "not_claimed.es_public_contract_changes", "not_claimed")
	assertJSONPathEquals(t, summary, "not_claimed.spire_selector_model_changes", "not_claimed")
	assertJSONPathEquals(t, summary, "not_claimed.new_remote_happy_path_proof", "not_claimed")
	rt := inputs.runtime
	tls := rt["tls"].(map[string]any)
	storage := rt["storage"].(map[string]any)
	assertJSONPathEquals(t, summary, "dependencies.server_tls.cert_file", tls["cert_file"])
	assertJSONPathEquals(t, summary, "dependencies.server_tls.key_file", tls["key_file"])
	assertJSONPathEquals(t, summary, "dependencies.server_tls.client_ca_file", tls["client_ca_file"])
	assertJSONPathEquals(t, summary, "dependencies.blob_root", storage["root_dir"])
	assertJSONPathEquals(t, summary, "dependencies.index_file", storage["index_file"])
	if got := summary["dependencies"].(map[string]any)["local_state_paths"]; !reflect.DeepEqual(got, []any{storage["root_dir"], storage["index_file"]}) {
		t.Fatalf("local_state_paths %#v", got)
	}
	assertJSONPathEquals(t, summary, "ownership_model.account.user", inputs.serviceUser)
	assertJSONPathEquals(t, summary, "ownership_model.account.group", inputs.serviceGroup)
	assertJSONPathEquals(t, summary, "ownership_model.config_file.path", rt["config_path"])
	assertJSONPathEquals(t, summary, "ownership_model.config_file.owner", "root:ars")
	assertJSONPathEquals(t, summary, "ownership_model.config_file.mode", "0640")
	assertJSONPathEquals(t, summary, "ownership_model.tls_directory.path", filepath.Dir(tls["cert_file"].(string)))
	assertJSONPathEquals(t, summary, "ownership_model.tls_directory.owner", "root:ars")
	assertJSONPathEquals(t, summary, "ownership_model.tls_directory.mode", "0710")
	wantTLSFiles := []any{
		map[string]any{"path": tls["cert_file"], "owner": "root:ars", "mode": "0640"},
		map[string]any{"path": tls["key_file"], "owner": "root:ars", "mode": "0640"},
		map[string]any{"path": tls["client_ca_file"], "owner": "root:ars", "mode": "0640"},
	}
	if got := summary["ownership_model"].(map[string]any)["tls_files"]; !reflect.DeepEqual(got, wantTLSFiles) {
		t.Fatalf("tls_files %#v", got)
	}
	assertJSONPathEquals(t, summary, "ownership_model.state_root.path", storage["state_root_dir"])
	assertJSONPathEquals(t, summary, "ownership_model.state_root.owner", "ars:ars")
	assertJSONPathEquals(t, summary, "ownership_model.state_root.mode", "0750")
	assertJSONPathEquals(t, summary, "ownership_model.blob_root.path", storage["root_dir"])
	assertJSONPathEquals(t, summary, "ownership_model.blob_root.owner", "ars:ars")
	assertJSONPathEquals(t, summary, "ownership_model.blob_root.mode", "0750")
	assertJSONPathEquals(t, summary, "ownership_model.index_file.path", storage["index_file"])
	assertJSONPathEquals(t, summary, "ownership_model.index_file.owner", "ars:ars")
	assertJSONPathEquals(t, summary, "ownership_model.index_file.mode", "0600")
	assertJSONPathEquals(t, summary, "validation.local_ars_health.status", "pass")
	assertJSONPathEquals(t, summary, "validation.local_ars_health.url", inputs.arsHealth["url"])
	assertJSONPathEquals(t, summary, "validation.local_ars_health.service", "artifact-registry")
	assertJSONPathEquals(t, summary, "validation.local_ags_health.status", "pass")
	assertJSONPathEquals(t, summary, "validation.local_ags_health.url", inputs.agsHealth["url"])
	assertJSONPathEquals(t, summary, "validation.local_ags_health.service", "artifact-governance")
	assertJSONPathEquals(t, summary, "validation.local_ags_publish_probe.status", "pass")
	assertJSONPathEquals(t, summary, "validation.local_ags_publish_probe.url", inputs.agsPublish["url"])
	assertJSONPathEquals(t, summary, "validation.local_ags_publish_probe.artifact_digest", "sha256:direct-summary-test")
	assertJSONPathEquals(t, summary, "validation.state_ownership.status", "pass")
	assertJSONPathEquals(t, summary, "validation.ags_service_posture.effective_user", "ags")
	assertJSONPathEquals(t, summary, "validation.ags_service_posture.effective_group", "other")
	assertJSONPathEquals(t, summary, "validation.egs_service_posture.effective_user", "egs")
	assertJSONPathEquals(t, summary, "validation.es_service_posture.effective_user", "es")
	assertJSONPathEquals(t, summary, "validation.mac_ags_health_probe", "not_exercised")
	assertJSONPathEquals(t, summary, "validation.mac_ags_publish_probe", "not_exercised")
	assertJSONPathEquals(t, summary, "result.status", "pass")
	assertJSONPathEquals(t, summary, "result.ok", true)
	if strings.Contains(string(raw), "SUMMARY-SECRET-KEY-MARKER") {
		t.Fatalf("summary leaked key bytes:\n%s", raw)
	}

	inputs.agsMeta["effective_user"] = "other"
	inputs.agsMeta["effective_group"] = "ags"
	summary, _, err = runARSHardeningRulesWriteSummary(t, inputs)
	if err != nil {
		t.Fatalf("write summary with wrong ags user: %v", err)
	}
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_posture_preserved", false)

	inputs.agsMeta["effective_user"] = "ags"
	inputs.agsMeta["effective_group"] = "ags"
	summary, _, err = runARSHardeningRulesWriteSummary(t, inputs)
	if err != nil {
		t.Fatalf("write summary with good ags posture: %v", err)
	}
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_posture_preserved", true)

	for _, tc := range []struct {
		name    string
		active  bool
		enabled bool
	}{
		{"inactive but enabled", false, true},
		{"active but disabled", true, false},
	} {
		inputs.arsMeta["active"] = tc.active
		inputs.arsMeta["enabled"] = tc.enabled
		summary, _, err = runARSHardeningRulesWriteSummary(t, inputs)
		if err != nil {
			t.Fatalf("%s: write summary: %v", tc.name, err)
		}
		assertJSONPathEquals(t, summary, "service.active", tc.active)
		assertJSONPathEquals(t, summary, "service.enabled", tc.enabled)
	}
}

func TestRemoteAlphaARSHardeningRulesWriteDropInUsesServiceAccountAndMode(t *testing.T) {
	t.Parallel()
	for _, existingDir := range []bool{true, false} {
		existingDir := existingDir
		name := "missing drop-in dir"
		if existingDir {
			name = "existing drop-in dir"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := t.TempDir()
			fakeBin := filepath.Join(base, "bin")
			arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
			dropinDir := filepath.Join(base, "ars.service.d")
			dropinPath := filepath.Join(dropinDir, "10-account.conf")
			if existingDir {
				arsARSHardeningRulesMustMkdir(t, dropinDir, 0o700)
				arsARSHardeningRulesMustWrite(t, dropinPath, "stale\n", 0o600)
			}
			body := fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=svcuser
REMOTE_ALPHA_SERVICE_GROUP=svcgroup
REMOTE_ALPHA_SERVICE_DROPIN_DIR=%q
REMOTE_ALPHA_SERVICE_DROPIN_PATH=%q
remote_alpha_ars_hardening_write_dropin
`, dropinDir, dropinPath)
			output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), body)
			if err != nil {
				t.Fatalf("write drop-in failed: %v\n%s", err, output)
			}
			if got := arsARSHardeningRulesReadReachable(t, dropinPath); got != "[Service]\nUser=svcuser\nGroup=svcgroup\nUMask=0027\n" {
				t.Fatalf("drop-in content %q", got)
			}
			arsARSHardeningRulesRequireUnixMode(t, dropinPath, 0o644)
		})
	}
}

func TestRemoteAlphaARSHardeningRulesVerifyRuntimePathsRefusesMissingPaths(t *testing.T) {
	t.Parallel()
	type pathField struct {
		label string
		path  string
	}
	labels := []string{
		"binary_path",
		"config_path",
		"tls.cert_file",
		"tls.key_file",
		"tls.client_ca_file",
		"storage.root_dir",
		"storage.index_file",
		"ags.config_path",
		"ca_cert",
		"operator_cert",
		"operator_key",
	}
	for _, label := range labels {
		label := label
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			base := t.TempDir()
			fakeBin := filepath.Join(base, "bin")
			arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
			fields := map[string]pathField{}
			for _, item := range labels {
				path := filepath.Join(base, strings.ReplaceAll(item, ".", "-"))
				arsARSHardeningRulesMustWrite(t, path, "x\n", 0o600)
				fields[item] = pathField{label: item, path: path}
			}
			runtimeMeta := map[string]any{
				"binary_path": fields["binary_path"].path,
				"config_path": fields["config_path"].path,
				"tls": map[string]any{
					"cert_file":      fields["tls.cert_file"].path,
					"key_file":       fields["tls.key_file"].path,
					"client_ca_file": fields["tls.client_ca_file"].path,
				},
				"storage": map[string]any{
					"root_dir":   fields["storage.root_dir"].path,
					"index_file": fields["storage.index_file"].path,
				},
			}
			agsMeta := map[string]any{"config_path": fields["ags.config_path"].path}
			healthMeta := map[string]any{
				"ca_cert":       fields["ca_cert"].path,
				"operator_cert": fields["operator_cert"].path,
				"operator_key":  fields["operator_key"].path,
			}
			runtimePath := filepath.Join(base, "runtime.json")
			agsPath := filepath.Join(base, "ags.json")
			healthPath := filepath.Join(base, "health.json")
			arsARSHardeningRulesRewriteJSONFile(t, runtimePath, runtimeMeta)
			arsARSHardeningRulesRewriteJSONFile(t, agsPath, agsMeta)
			arsARSHardeningRulesRewriteJSONFile(t, healthPath, healthMeta)
			body := fmt.Sprintf("remote_alpha_ars_hardening_verify_runtime_paths %q %q %q || exit $?\n", runtimePath, healthPath, agsPath)
			output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), body)
			if err != nil || strings.TrimSpace(string(output)) != "" {
				t.Fatalf("verify paths with all files failed: %v\n%s", err, output)
			}
			arsARSHardeningRulesMustRemove(t, fields[label].path)
			output, err = runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin), body)
			requireARSHardeningRulesExitCode(t, err, 1)
			want := label + " does not exist: " + fields[label].path
			if got := strings.TrimSpace(string(output)); got != want {
				t.Fatalf("missing %s refusal %q, want %q", label, got, want)
			}
		})
	}
}

func arsARSHardeningRulesEncodeJSON(value any) string {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(data)
}

func arsARSHardeningRulesServiceMetaMap(user, group string, active, enabled bool) map[string]any {
	return map[string]any{
		"active":          active,
		"enabled":         enabled,
		"fragment_path":   "/etc/systemd/system/" + user + ".service",
		"exec_start":      "ExecStart",
		"sub_state":       "running",
		"effective_user":  user,
		"effective_group": group,
	}
}

func arsARSHardeningRulesFastStateOwnership(f arsARSHardeningRulesFixture) map[string]any {
	item := func(path, owner, mode string) map[string]any {
		return map[string]any{
			"path":           path,
			"expected_owner": owner,
			"expected_mode":  mode,
			"actual_owner":   owner,
			"actual_mode":    mode,
			"status":         "pass",
		}
	}
	group := "root:" + f.serviceGroup
	stateOwner := f.serviceUser + ":" + f.serviceGroup
	return map[string]any{
		"status": "pass",
		"items": []any{
			item(f.configPath, group, "0640"),
			item(f.tlsDir, group, "0710"),
			item(f.tlsCertPath, group, "0640"),
			item(f.tlsKeyPath, group, "0640"),
			item(f.tlsClientCAPath, group, "0640"),
			item(f.stateRoot, stateOwner, "0750"),
			item(f.storageRoot, stateOwner, "0750"),
			item(f.indexFile, stateOwner, "0600"),
		},
	}
}

func arsARSHardeningRulesFastDefaultEnv(t *testing.T, f arsARSHardeningRulesFixture) []string {
	t.Helper()
	arsURL := fmt.Sprintf("https://127.0.0.1:%d/health", f.arsPort)
	agsURL := fmt.Sprintf("https://10.0.0.10:%d/health", f.agsPort)
	publishURL := fmt.Sprintf("https://10.0.0.10:%d/v1/artifacts:publish", f.agsPort)
	runtimeJSON := arsARSHardeningRulesEncodeJSON(map[string]any{
		"status":               "pass",
		"error":                "",
		"binary_path":          f.arsBinary,
		"config_path":          f.configPath,
		"bind_address":         "127.0.0.1",
		"port":                 f.arsPort,
		"health_url":           arsURL,
		"health_probe_url":     fmt.Sprintf("https://server.artifact-registry.internal:%d/health", f.arsPort),
		"health_probe_resolve": fmt.Sprintf("server.artifact-registry.internal:%d:127.0.0.1", f.arsPort),
		"tls": map[string]any{
			"cert_file":      f.tlsCertPath,
			"key_file":       f.tlsKeyPath,
			"client_ca_file": f.tlsClientCAPath,
		},
		"storage": map[string]any{
			"root_dir":       f.storageRoot,
			"index_file":     f.indexFile,
			"state_root_dir": f.stateRoot,
		},
		"local_state_paths": []string{f.storageRoot, f.indexFile},
		"log_sink":          "journald",
		"dependencies":      map[string]any{"ags": false, "egs": false, "es": false},
	})
	agsMetaJSON := arsARSHardeningRulesEncodeJSON(map[string]any{
		"status":      "pass",
		"error":       "",
		"config_path": f.agsConfigPath,
		"health_url":  agsURL,
		"publish_url": publishURL,
	})
	healthEnvJSON := arsARSHardeningRulesEncodeJSON(map[string]any{
		"status":        "pass",
		"error":         "",
		"ca_cert":       filepath.Join(f.sourceTLSDir, "combined-service-ca-bundle.pem"),
		"operator_cert": filepath.Join(f.sourceTLSDir, "operator-client-cert.pem"),
		"operator_key":  filepath.Join(f.sourceTLSDir, "operator-client-key.pem"),
	})
	arsHealthJSON := arsARSHardeningRulesEncodeJSON(map[string]any{
		"status":             "pass",
		"url":                arsURL,
		"ready":              true,
		"service":            "artifact-registry",
		"dependency_storage": "healthy",
	})
	agsHealthJSON := arsARSHardeningRulesEncodeJSON(map[string]any{
		"status":                       "pass",
		"url":                          agsURL,
		"ready":                        true,
		"service":                      "artifact-governance",
		"dependency_artifact_registry": "healthy",
	})
	publishMetaJSON := arsARSHardeningRulesEncodeJSON(map[string]any{
		"status":          "pass",
		"url":             publishURL,
		"published":       true,
		"artifact_digest": "sha256:ars-posture-test-artifact",
	})
	stateOwnershipJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesFastStateOwnership(f))
	return []string{
		"REMOTE_ALPHA_SUMMARY_PATH=" + f.summaryPath,
		"FAKE_ARSHARDENING_RULES_RUNTIME_FIRST_JSON=" + runtimeJSON,
		"FAKE_ARSHARDENING_RULES_RUNTIME_SECOND_JSON=" + runtimeJSON,
		"FAKE_ARSHARDENING_RULES_AGS_META_JSON=" + agsMetaJSON,
		"FAKE_ARSHARDENING_RULES_HEALTH_ENV_META_JSON=" + healthEnvJSON,
		"FAKE_ARSHARDENING_RULES_ARS_META_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("ars", "ars", true, true)),
		"FAKE_ARSHARDENING_RULES_AGS_META_SERVICE_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("ags", "ags", true, true)),
		"FAKE_ARSHARDENING_RULES_EGS_META_SERVICE_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("egs", "egs", true, true)),
		"FAKE_ARSHARDENING_RULES_ES_META_SERVICE_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("es", "es", true, true)),
		"FAKE_ARSHARDENING_RULES_ARS_HEALTH_META_JSON=" + arsHealthJSON,
		"FAKE_ARSHARDENING_RULES_AGS_HEALTH_META_JSON=" + agsHealthJSON,
		"FAKE_ARSHARDENING_RULES_PUBLISH_META_JSON=" + publishMetaJSON,
		"FAKE_ARSHARDENING_RULES_STATE_OWNERSHIP_JSON=" + stateOwnershipJSON,
		"FAKE_ARSHARDENING_RULES_DS_VALUE=true",
		"FAKE_ARSHARDENING_RULES_PASSWORDLESS_VALUE=false",
	}
}

func arsARSHardeningRulesFastStubs() string {
	return `ars_hardening_rules_stub_args() {
  stub_name=$1
  shift
  {
    printf '%s' "$stub_name"
    for stub_arg in "$@"
    do
      printf '\t%s' "$stub_arg"
    done
    printf '\n'
  } >> "$FAKE_ARSHARDENING_RULES_STUB_LOG"
}
ars_hardening_rules_stub_refusal() {
  stub_code=$1
  stub_what=$2
  if [ "$stub_code" != "0" ]
  then
    printf 'FAKE-STUB-FAILURE %s\n' "$stub_what" >&2
  fi
  return "$stub_code"
}
systemctl() {
  ars_hardening_rules_stub_args systemctl "$@"
  case "$1" in
    daemon-reload)
      return "${FAKE_ARSHARDENING_RULES_DAEMON_RELOAD_EXIT:-0}"
      ;;
    enable)
      return "${FAKE_ARSHARDENING_RULES_ENABLE_EXIT:-0}"
      ;;
    restart)
      return "${FAKE_ARSHARDENING_RULES_RESTART_EXIT:-0}"
      ;;
  esac
  return 1
}
chmod() {
  ars_hardening_rules_stub_args chmod "$@"
  return 0
}
mktemp() {
  ars_hardening_rules_stub_args mktemp "$@"
  printf '%s\n' "$FAKE_ARSHARDENING_RULES_MAIN_TMP"
}
dirname() {
  dir_path=$1
  case "$dir_path" in
    */*)
      dir_path=${dir_path%/*}
      if [ -z "$dir_path" ]
      then
        dir_path=/
      fi
      ;;
    *)
      dir_path=.
      ;;
  esac
  printf '%s\n' "$dir_path"
}
remote_alpha_ars_hardening_json_field() {
  json_file=$1
  json_path=$2
  json_leaf=${json_path##*.}
  while IFS= read -r json_line || [ -n "$json_line" ]
  do
    case "$json_line" in
      *"\"$json_leaf\":"*)
        json_value=${json_line#*:}
        json_value=${json_value# }
        json_value=${json_value%,}
        case "$json_value" in
          \"*\")
            json_value=${json_value#\"}
            json_value=${json_value%\"}
            ;;
        esac
        printf '%s' "$json_value"
        return 0
        ;;
    esac
  done < "$json_file"
  return 1
}
runtime_stub_calls=0
remote_alpha_ars_hardening_runtime_meta() {
  ars_hardening_rules_stub_args runtime_meta
  runtime_stub_calls=$((runtime_stub_calls + 1))
  if [ "$runtime_stub_calls" -eq 1 ]
  then
    printf '%s\n' "$FAKE_ARSHARDENING_RULES_RUNTIME_FIRST_JSON"
  else
    printf '%s\n' "$FAKE_ARSHARDENING_RULES_RUNTIME_SECOND_JSON"
  fi
}
remote_alpha_ars_hardening_ags_runtime_meta() {
  ars_hardening_rules_stub_args ags_runtime_meta
  printf '%s\n' "$FAKE_ARSHARDENING_RULES_AGS_META_JSON"
}
remote_alpha_ars_hardening_health_env_meta() {
  ars_hardening_rules_stub_args health_env_meta
  printf '%s\n' "$FAKE_ARSHARDENING_RULES_HEALTH_ENV_META_JSON"
}
remote_alpha_ars_hardening_require_pinned_slice_inputs() {
  ars_hardening_rules_stub_args require_pinned_slice_inputs
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_PINNED_EXIT:-0}" require_pinned_slice_inputs
}
remote_alpha_ars_hardening_require_root() {
  ars_hardening_rules_stub_args require_root
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_ROOT_EXIT:-0}" require_root
}
remote_alpha_ars_hardening_require_command() {
  ars_hardening_rules_stub_args require_command "$1"
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_COMMAND_EXIT:-0}" require_command
}
output_dir_call_count=0
remote_alpha_prepare_output_dir() {
  ars_hardening_rules_stub_args prepare_output_dir "$@"
  output_dir_call_count=$((output_dir_call_count + 1))
  if [ "$output_dir_call_count" -eq 1 ]
  then
    ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_OUTPUT_DIR_FIRST_EXIT:-0}" prepare_output_dir
  else
    ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_OUTPUT_DIR_SECOND_EXIT:-0}" prepare_output_dir
  fi
}
remote_alpha_ars_hardening_assert_runtime_shape() {
  ars_hardening_rules_stub_args assert_runtime_shape "$@"
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_ASSERT_SHAPE_EXIT:-0}" assert_runtime_shape
}
remote_alpha_ars_hardening_verify_runtime_paths() {
  ars_hardening_rules_stub_args verify_runtime_paths "$@"
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_VERIFY_PATHS_EXIT:-0}" verify_runtime_paths
}
remote_alpha_ars_hardening_assert_unit_execstart() {
  ars_hardening_rules_stub_args assert_unit_execstart
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_ASSERT_UNIT_EXIT:-0}" assert_unit_execstart
}
remote_alpha_ars_hardening_ensure_group() {
  ars_hardening_rules_stub_args ensure_group
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_ENSURE_GROUP_EXIT:-0}" ensure_group
}
remote_alpha_ars_hardening_ensure_user() {
  ars_hardening_rules_stub_args ensure_user
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_ENSURE_USER_EXIT:-0}" ensure_user
}
remote_alpha_ars_hardening_prepare_tls_material() {
  ars_hardening_rules_stub_args prepare_tls_material "$@"
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_PREPARE_TLS_EXIT:-0}" prepare_tls_material
}
remote_alpha_ars_hardening_rewrite_config() {
  ars_hardening_rules_stub_args rewrite_config
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_REWRITE_CONFIG_EXIT:-0}" rewrite_config
}
remote_alpha_ars_hardening_apply_state_permissions() {
  ars_hardening_rules_stub_args apply_state_permissions "$@"
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_APPLY_STATE_EXIT:-0}" apply_state_permissions
}
remote_alpha_ars_hardening_write_dropin() {
  ars_hardening_rules_stub_args write_dropin
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_WRITE_DROPIN_EXIT:-0}" write_dropin || return 1
  mkdir -p "$REMOTE_ALPHA_SERVICE_DROPIN_DIR" || return 1
  dropin_user="$REMOTE_ALPHA_SERVICE_USER"
  dropin_group="$REMOTE_ALPHA_SERVICE_GROUP"
  printf '[Service]\nUser=%s\nGroup=%s\nUMask=0027\n' "$dropin_user" "$dropin_group" > "$REMOTE_ALPHA_SERVICE_DROPIN_PATH" || return 1
}
remote_alpha_ars_hardening_service_meta() {
  ars_hardening_rules_stub_args service_meta "$1"
  case "$1" in
    ars)
      printf '%s\n' "$FAKE_ARSHARDENING_RULES_ARS_META_JSON"
      ;;
    ags)
      printf '%s\n' "$FAKE_ARSHARDENING_RULES_AGS_META_SERVICE_JSON"
      ;;
    egs)
      printf '%s\n' "$FAKE_ARSHARDENING_RULES_EGS_META_SERVICE_JSON"
      ;;
    es)
      printf '%s\n' "$FAKE_ARSHARDENING_RULES_ES_META_SERVICE_JSON"
      ;;
    *)
      return 1
      ;;
  esac
}
remote_alpha_ars_hardening_health_probe_meta() {
  ars_hardening_rules_stub_args health_probe_meta "$@"
  case "$6" in
    artifact-registry)
      printf '%s\n' "$FAKE_ARSHARDENING_RULES_ARS_HEALTH_META_JSON"
      ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_ARS_HEALTH_PROBE_EXIT:-0}" health_probe_meta
      ;;
    artifact-governance)
      printf '%s\n' "$FAKE_ARSHARDENING_RULES_AGS_HEALTH_META_JSON"
      ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_AGS_HEALTH_PROBE_EXIT:-0}" health_probe_meta
      ;;
    *)
      return 1
      ;;
  esac
}
remote_alpha_ars_hardening_publish_probe_meta() {
  ars_hardening_rules_stub_args publish_probe_meta "$@"
  printf '%s\n' "$FAKE_ARSHARDENING_RULES_PUBLISH_META_JSON"
  ars_hardening_rules_stub_refusal "${FAKE_ARSHARDENING_RULES_PUBLISH_PROBE_EXIT:-0}" publish_probe_meta
}
remote_alpha_ars_hardening_state_ownership_meta() {
  ars_hardening_rules_stub_args state_ownership_meta "$@"
  printf '%s\n' "$FAKE_ARSHARDENING_RULES_STATE_OWNERSHIP_JSON"
}
remote_alpha_ars_hardening_ds_not_in_docker_group() {
  printf '%s' "${FAKE_ARSHARDENING_RULES_DS_VALUE:-true}"
}
remote_alpha_ars_hardening_passwordless_sudo_for_ds() {
  printf '%s' "${FAKE_ARSHARDENING_RULES_PASSWORDLESS_VALUE:-false}"
}
`
}

func runARSHardeningRulesFastMain(t *testing.T, f arsARSHardeningRulesFixture, extraEnv []string, args ...string) (string, [][]string, error) {
	t.Helper()
	stubLog := filepath.Join(f.base, "fast-stub.log")
	if err := os.WriteFile(stubLog, nil, 0o644); err != nil {
		t.Fatalf("create stub log: %v", err)
	}
	mainTmp := filepath.Join(f.base, "main-tmp")
	if err := os.MkdirAll(mainTmp, 0o755); err != nil {
		t.Fatalf("create main tmp: %v", err)
	}
	envEntries := append(arsARSHardeningRulesFastDefaultEnv(t, f), "FAKE_ARSHARDENING_RULES_STUB_LOG="+stubLog)
	envEntries = append(envEntries, "FAKE_ARSHARDENING_RULES_MAIN_TMP="+mainTmp)
	envEntries = append(envEntries, extraEnv...)
	body := "umask 077\n" + f.sliceInputsARSHardeningRulesShell() + arsARSHardeningRulesFastStubs()
	body += arsARSHardeningRulesMainCall(f, args...)
	output, err := runSourcedARSHardeningHelper(t, f.envARSHardeningRules(envEntries...), body)
	calls := readARSHardeningRulesCalls(t, stubLog)
	return string(output), calls, err
}

func arsARSHardeningRulesMainCall(f arsARSHardeningRulesFixture, args ...string) string {
	quotedArgs := make([]string, 0, len(args))
	for _, arg := range args {
		quotedArgs = append(quotedArgs, fmt.Sprintf("%q", arg))
	}
	return "remote_alpha_ars_hardening_main " + strings.Join(quotedArgs, " ") + "\n"
}

func arsARSHardeningRulesRequireNoStubCalls(t *testing.T, calls [][]string, names ...string) {
	t.Helper()
	for _, name := range names {
		if found := findARSHardeningRulesCalls(calls, name); len(found) != 0 {
			t.Fatalf("unexpected %s stub calls: %v", name, found)
		}
	}
}

func arsARSHardeningRulesFastRuntimeMap(f arsARSHardeningRulesFixture) map[string]any {
	arsURL := fmt.Sprintf("https://127.0.0.1:%d/health", f.arsPort)
	return map[string]any{
		"status":               "pass",
		"error":                "",
		"binary_path":          f.arsBinary,
		"config_path":          f.configPath,
		"bind_address":         "127.0.0.1",
		"port":                 f.arsPort,
		"health_url":           arsURL,
		"health_probe_url":     fmt.Sprintf("https://server.artifact-registry.internal:%d/health", f.arsPort),
		"health_probe_resolve": fmt.Sprintf("server.artifact-registry.internal:%d:127.0.0.1", f.arsPort),
		"tls": map[string]any{
			"cert_file":      f.tlsCertPath,
			"key_file":       f.tlsKeyPath,
			"client_ca_file": f.tlsClientCAPath,
		},
		"storage": map[string]any{
			"root_dir":       f.storageRoot,
			"index_file":     f.indexFile,
			"state_root_dir": f.stateRoot,
		},
		"local_state_paths": []string{f.storageRoot, f.indexFile},
		"log_sink":          "journald",
		"dependencies":      map[string]any{"ags": false, "egs": false, "es": false},
	}
}

func arsARSHardeningRulesWriteRuntimeMetaFile(t *testing.T, path string, value map[string]any) {
	t.Helper()
	arsARSHardeningRulesRewriteJSONFile(t, path, value)
}

func TestRemoteAlphaARSHardeningRulesRuntimeMetaReadsConfigAndCertificateNames(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, f arsARSHardeningRulesFixture) map[string]any {
		t.Helper()
		body := fmt.Sprintf(`
REMOTE_ALPHA_CONFIG_PATH=%q
REMOTE_ALPHA_BINARY_PATH=%q
remote_alpha_ars_hardening_runtime_meta
`, f.configPath, f.arsBinary)
		output, err := f.runARSHardeningRulesShell(t, nil, body)
		if err != nil {
			t.Fatalf("runtime meta failed: %v\n%s", err, output)
		}
		return parseARSHardeningRulesJSON(t, []byte(output))
	}
	t.Run("valid config and storage fields", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		payload := run(t, f)
		if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
			t.Fatalf("status %q\n%v", got, payload)
		}
		arsURL := fmt.Sprintf("https://127.0.0.1:%d/health", f.arsPort)
		if got := arsARSHardeningRulesString(payload["bind_address"]); got != "127.0.0.1" {
			t.Fatalf("bind_address %q", got)
		}
		if payload["port"] != float64(f.arsPort) {
			t.Fatalf("port %v, want %d", payload["port"], f.arsPort)
		}
		if got := arsARSHardeningRulesString(payload["health_url"]); got != arsURL {
			t.Fatalf("health_url %q, want %q", got, arsURL)
		}
		tls := arsARSHardeningRulesMap(t, payload["tls"])
		if got := arsARSHardeningRulesString(tls["cert_file"]); got != filepath.Join(f.sourceTLSDir, "ars-server-cert.pem") {
			t.Fatalf("cert_file %q", got)
		}
		if got := arsARSHardeningRulesString(tls["key_file"]); got != filepath.Join(f.sourceTLSDir, "ars-server-key.pem") {
			t.Fatalf("key_file %q", got)
		}
		if got := arsARSHardeningRulesString(tls["client_ca_file"]); got != filepath.Join(f.sourceTLSDir, "runtime-ca.pem") {
			t.Fatalf("client_ca_file %q", got)
		}
		storage := arsARSHardeningRulesMap(t, payload["storage"])
		if got := arsARSHardeningRulesString(storage["root_dir"]); got != f.storageRoot {
			t.Fatalf("root_dir %q", got)
		}
		if got := arsARSHardeningRulesString(storage["index_file"]); got != f.indexFile {
			t.Fatalf("index_file %q", got)
		}
		if got := arsARSHardeningRulesString(storage["state_root_dir"]); got != f.stateRoot {
			t.Fatalf("state_root_dir %q", got)
		}
		if got := payload["local_state_paths"]; !reflect.DeepEqual(got, []any{f.storageRoot, f.indexFile}) {
			t.Fatalf("local_state_paths %#v", got)
		}
		deps := arsARSHardeningRulesMap(t, payload["dependencies"])
		if deps["ags"] != false || deps["egs"] != false || deps["es"] != false {
			t.Fatalf("dependencies %#v", deps)
		}
	})
	t.Run("bind address is trimmed", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		config := readJSONMap(t, f.configPath)
		http := arsARSHardeningRulesMap(t, config["http"])
		http["bind_address"] = "  127.0.0.1  "
		arsARSHardeningRulesRewriteJSONFile(t, f.configPath, config)
		payload := run(t, f)
		if got := arsARSHardeningRulesString(payload["bind_address"]); got != "127.0.0.1" {
			t.Fatalf("bind_address %q", got)
		}
	})
	t.Run("missing config returns fail status", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		arsARSHardeningRulesMustRemove(t, f.configPath)
		payload := run(t, f)
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); got != "ARS config file does not exist" {
			t.Fatalf("error %q", got)
		}
	})
	t.Run("malformed config returns fail status", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		arsARSHardeningRulesMustWrite(t, f.configPath, "{not json", 0o600)
		payload := run(t, f)
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); !strings.Contains(got, "read or decode ARS config") {
			t.Fatalf("error %q", got)
		}
	})
	t.Run("missing required path fails", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		config := readJSONMap(t, f.configPath)
		tls := arsARSHardeningRulesMap(t, config["tls"])
		tls["key_file"] = ""
		arsARSHardeningRulesRewriteJSONFile(t, f.configPath, config)
		payload := run(t, f)
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); got != "ARS runtime metadata is missing required file paths" {
			t.Fatalf("error %q", got)
		}
	})
	t.Run("certificate SAN selects probe URL and resolve", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name          string
			bind          string
			dnsNames      []string
			ips           []net.IP
			wantProbeHost string
			wantResolve   string
		}{
			{
				name:          "IP SAN matching bind wins over DNS SAN",
				bind:          "127.0.0.1",
				dnsNames:      []string{"server.artifact-registry.internal"},
				ips:           []net.IP{net.ParseIP("127.0.0.1")},
				wantProbeHost: "127.0.0.1",
				wantResolve:   "",
			},
			{
				name:          "DNS SAN with another bind address resolves it",
				bind:          "192.0.2.10",
				dnsNames:      []string{"server.artifact-registry.internal"},
				ips:           nil,
				wantProbeHost: "server.artifact-registry.internal",
				wantResolve:   "server.artifact-registry.internal:PORT:192.0.2.10",
			},
			{
				name:          "DNS SAN equal to bind needs no resolve",
				bind:          "server.artifact-registry.internal",
				dnsNames:      []string{"server.artifact-registry.internal"},
				ips:           nil,
				wantProbeHost: "server.artifact-registry.internal",
				wantResolve:   "",
			},
			{
				name:          "IP SAN without DNS SAN is the probe host",
				bind:          "127.0.0.1",
				dnsNames:      nil,
				ips:           []net.IP{net.ParseIP("192.0.2.10")},
				wantProbeHost: "192.0.2.10",
				wantResolve:   "",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				f := newARSHardeningRulesFixture(t)
				config := readJSONMap(t, f.configPath)
				http := arsARSHardeningRulesMap(t, config["http"])
				http["bind_address"] = tc.bind
				arsARSHardeningRulesRewriteJSONFile(t, f.configPath, config)
				certPath := filepath.Join(f.sourceTLSDir, "ars-server-cert.pem")
				writeARSHardeningRulesCertificate(t, certPath, tc.dnsNames, tc.ips)
				payload := run(t, f)
				if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
					t.Fatalf("status %q\n%v", got, payload)
				}
				wantURL := fmt.Sprintf("https://%s:%d/health", tc.wantProbeHost, f.arsPort)
				if got := arsARSHardeningRulesString(payload["health_probe_url"]); got != wantURL {
					t.Fatalf("health_probe_url %q, want %q", got, wantURL)
				}
				wantResolve := strings.ReplaceAll(tc.wantResolve, "PORT", strconv.Itoa(f.arsPort))
				if got := arsARSHardeningRulesString(payload["health_probe_resolve"]); got != wantResolve {
					t.Fatalf("health_probe_resolve %q, want %q", got, wantResolve)
				}
			})
		}
	})
}

func TestRemoteAlphaARSHardeningRulesAssertRuntimeShapeValidatesExpectedShape(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name   string
		mutate func(f arsARSHardeningRulesFixture, meta map[string]any)
		wantOK bool
		phrase string
	}{
		{name: "shared TLS paths are accepted", wantOK: true},
		{
			name: "dedicated TLS paths are accepted",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["cert_file"] = f.tlsCertPath
				tls["key_file"] = f.tlsKeyPath
				tls["client_ca_file"] = f.tlsClientCAPath
			},
			wantOK: true,
		},
		{
			name: "wrong bind address",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				meta["bind_address"] = "0.0.0.0"
			},
			phrase: "expected bind_address",
		},
		{
			name: "wrong port",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				meta["port"] = f.arsPort + 1
			},
			phrase: "expected port",
		},
		{
			name: "wrong storage root",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				storage := meta["storage"].(map[string]any)
				storage["root_dir"] = filepath.Join(f.base, "other-blobs")
			},
			phrase: "expected storage.root_dir",
		},
		{
			name: "wrong index file",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				storage := meta["storage"].(map[string]any)
				storage["index_file"] = filepath.Join(f.stateRoot, "other-index.json")
			},
			phrase: "expected storage.index_file",
		},
		{
			name: "wrong shared cert filename",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["cert_file"] = filepath.Join(f.sourceTLSDir, "ars-server-cert2.pem")
			},
			phrase: "expected ars server cert under",
		},
		{
			name: "cert outside both TLS directories",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["cert_file"] = filepath.Join(f.base, "other", "ars-server-cert.pem")
			},
			phrase: "expected ars server cert under",
		},
		{
			name: "wrong shared key filename",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["key_file"] = filepath.Join(f.sourceTLSDir, "ars-server-key2.pem")
			},
			phrase: "expected ars server key under",
		},
		{
			name: "key outside both TLS directories",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["key_file"] = filepath.Join(f.base, "other", "ars-server-key.pem")
			},
			phrase: "expected ars server key under",
		},
		{
			name: "wrong shared CA filename",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["client_ca_file"] = filepath.Join(f.sourceTLSDir, "runtime-ca2.pem")
			},
			phrase: "expected ars client CA / runtime root CA under",
		},
		{
			name: "client CA outside both TLS directories",
			mutate: func(f arsARSHardeningRulesFixture, meta map[string]any) {
				tls := meta["tls"].(map[string]any)
				tls["client_ca_file"] = filepath.Join(f.base, "other", "runtime-ca.pem")
			},
			phrase: "expected ars client CA / runtime root CA under",
		},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			meta := map[string]any{
				"bind_address": "127.0.0.1",
				"port":         f.arsPort,
				"tls": map[string]any{
					"cert_file":      filepath.Join(f.sourceTLSDir, "ars-server-cert.pem"),
					"key_file":       filepath.Join(f.sourceTLSDir, "ars-server-key.pem"),
					"client_ca_file": filepath.Join(f.sourceTLSDir, "runtime-ca.pem"),
				},
				"storage": map[string]any{
					"root_dir":   f.storageRoot,
					"index_file": f.indexFile,
				},
			}
			if row.mutate != nil {
				row.mutate(f, meta)
			}
			metaPath := filepath.Join(f.base, "shape-meta.json")
			arsARSHardeningRulesWriteRuntimeMetaFile(t, metaPath, meta)
			body := f.sliceInputsARSHardeningRulesShell()
			body += fmt.Sprintf("remote_alpha_ars_hardening_assert_runtime_shape %q || exit $?\n", metaPath)
			output, err := f.runARSHardeningRulesShell(t, nil, body)
			if row.wantOK {
				if err != nil || strings.TrimSpace(output) != "" {
					t.Fatalf("expected shape acceptance, got %v\n%s", err, output)
				}
				return
			}
			requireARSHardeningRulesExitCode(t, err, 1)
			requireARSHardeningRulesRefusalOnce(t, output, row.phrase)
		})
	}
}

func TestRemoteAlphaARSHardeningRulesAGSRuntimeMetaRequiresHTTPInputs(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, path string) (map[string]any, error, string) {
		t.Helper()
		body := fmt.Sprintf("REMOTE_ALPHA_AGS_CONFIG_PATH=%q\nremote_alpha_ars_hardening_ags_runtime_meta\n", path)
		output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(t.TempDir()), body)
		var payload map[string]any
		if err == nil {
			payload = parseARSHardeningRulesJSON(t, output)
		}
		return payload, err, string(output)
	}
	t.Run("valid config builds health and publish URLs", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		port := arsARSHardeningRulesNextPort()
		path := filepath.Join(base, "ags.json")
		arsARSHardeningRulesRewriteJSONFile(t, path, map[string]any{
			"http": map[string]any{"bind_address": "10.0.0.10", "port": port},
		})
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("ags runtime meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
			t.Fatalf("status %q", got)
		}
		wantHealth := fmt.Sprintf("https://10.0.0.10:%d/health", port)
		wantPublish := fmt.Sprintf("https://10.0.0.10:%d/v1/artifacts:publish", port)
		if got := arsARSHardeningRulesString(payload["health_url"]); got != wantHealth {
			t.Fatalf("health_url %q, want %q", got, wantHealth)
		}
		if got := arsARSHardeningRulesString(payload["publish_url"]); got != wantPublish {
			t.Fatalf("publish_url %q, want %q", got, wantPublish)
		}
	})
	t.Run("port zero is refused", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		path := filepath.Join(base, "ags.json")
		arsARSHardeningRulesRewriteJSONFile(t, path, map[string]any{
			"http": map[string]any{"bind_address": "10.0.0.10", "port": 0},
		})
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("ags runtime meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); got != "AGS runtime metadata is missing health or publish URL inputs" {
			t.Fatalf("error %q", got)
		}
	})
	t.Run("missing config file reports its name", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "missing-ags.json")
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("ags runtime meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); got != "AGS config file does not exist" {
			t.Fatalf("error %q", got)
		}
	})
	t.Run("malformed config is reported", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		path := filepath.Join(base, "ags.json")
		arsARSHardeningRulesMustWrite(t, path, "{not json", 0o600)
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("ags runtime meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); !strings.Contains(got, "read or decode AGS config") {
			t.Fatalf("error %q", got)
		}
	})
}

func TestRemoteAlphaARSHardeningRulesHealthEnvMetaParsesKeys(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, path string) (map[string]any, error, string) {
		t.Helper()
		body := fmt.Sprintf("REMOTE_ALPHA_HEALTHCHECK_ENV_PATH=%q\nremote_alpha_ars_hardening_health_env_meta\n", path)
		output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(t.TempDir()), body)
		var payload map[string]any
		if err == nil {
			payload = parseARSHardeningRulesJSON(t, output)
		}
		return payload, err, string(output)
	}
	t.Run("valid env ignores blank and malformed lines", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "health.env")
		content := "# comment\nCA_CERT=/ca.pem\nMALFORMED LINE\n\nOPERATOR_CERT=/cert.pem\nOPERATOR_KEY=/key.pem\n"
		arsARSHardeningRulesMustWrite(t, path, content, 0o600)
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("health env meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["ca_cert"]); got != "/ca.pem" {
			t.Fatalf("ca_cert %q", got)
		}
		if got := arsARSHardeningRulesString(payload["operator_cert"]); got != "/cert.pem" {
			t.Fatalf("operator_cert %q", got)
		}
		if got := arsARSHardeningRulesString(payload["operator_key"]); got != "/key.pem" {
			t.Fatalf("operator_key %q", got)
		}
	})
	t.Run("value containing equals is kept", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "health.env")
		content := "CA_CERT=/ca=x.pem\nOPERATOR_CERT=/cert.pem\nOPERATOR_KEY=/key.pem\n"
		arsARSHardeningRulesMustWrite(t, path, content, 0o600)
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("health env meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "pass" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["ca_cert"]); got != "/ca=x.pem" {
			t.Fatalf("ca_cert %q", got)
		}
	})
	t.Run("missing one key fails without exiting nonzero", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "health.env")
		arsARSHardeningRulesMustWrite(t, path, "CA_CERT=/ca.pem\nOPERATOR_CERT=/cert.pem\n", 0o600)
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("health env meta unexpectedly exited nonzero: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); got != "healthcheck env is missing CA_CERT, OPERATOR_CERT, or OPERATOR_KEY" {
			t.Fatalf("error %q", got)
		}
	})
	t.Run("missing env file returns fail status", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "missing.env")
		payload, err, output := run(t, path)
		if err != nil {
			t.Fatalf("health env meta failed: %v\n%s", err, output)
		}
		if got := arsARSHardeningRulesString(payload["status"]); got != "fail" {
			t.Fatalf("status %q", got)
		}
		if got := arsARSHardeningRulesString(payload["error"]); got != "healthcheck env file does not exist" {
			t.Fatalf("error %q", got)
		}
	})
}

func TestRemoteAlphaARSHardeningRulesAssertUnitExecStartRequiresBinaryAndConfig(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name   string
		extra  func(f arsARSHardeningRulesFixture) []string
		wantOK bool
		phrase string
	}{
		{name: "valid exec start", wantOK: true},
		{
			name: "exec start missing binary",
			extra: func(f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_EXECSTART=/bin/true -config " + f.configPath}
			},
			phrase: "ExecStart does not contain expected binary path",
		},
		{
			name: "exec start missing config",
			extra: func(f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_EXECSTART=" + f.arsBinary + " --help"}
			},
			phrase: "ExecStart does not contain expected config path",
		},
		{
			name: "exec start absent",
			extra: func(f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_EXECSTART=__omit__"}
			},
			phrase: "failed to read ExecStart",
		},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			var extra []string
			if row.extra != nil {
				extra = row.extra(f)
			}
			body := fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_NAME=ars
REMOTE_ALPHA_BINARY_PATH=%q
REMOTE_ALPHA_CONFIG_PATH=%q
remote_alpha_ars_hardening_assert_unit_execstart || exit $?
`, f.arsBinary, f.configPath)
			output, err := f.runARSHardeningRulesShell(t, extra, body)
			if row.wantOK {
				if err != nil || strings.TrimSpace(output) != "" {
					t.Fatalf("expected valid ExecStart, got %v\n%s", err, output)
				}
				return
			}
			requireARSHardeningRulesExitCode(t, err, 1)
			requireARSHardeningRulesRefusalOnce(t, output, row.phrase)
		})
	}
}

func TestRemoteAlphaARSHardeningRulesEnsureGroupCreatesSystemGroupOnlyWhenMissing(t *testing.T) {
	t.Parallel()
	t.Run("existing group is not created again", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		body := "REMOTE_ALPHA_SERVICE_GROUP=ars\nremote_alpha_ars_hardening_ensure_group\n"
		output, err := f.runARSHardeningRulesShell(t, nil, body)
		if err != nil {
			t.Fatalf("ensure_group failed: %v\n%s", err, output)
		}
		requireARSHardeningRulesNoCalls(t, arsARSHardeningRulesLogCalls(t, f), "groupadd")
	})
	t.Run("missing group is created as system group", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		body := "REMOTE_ALPHA_SERVICE_GROUP=ars\nremote_alpha_ars_hardening_ensure_group\n"
		output, err := f.runARSHardeningRulesShell(t, []string{"FAKE_ARSHARDENING_RULES_GROUP_EXISTS=0"}, body)
		if err != nil {
			t.Fatalf("ensure_group failed: %v\n%s", err, output)
		}
		calls := findARSHardeningRulesCalls(arsARSHardeningRulesLogCalls(t, f), "groupadd")
		want := []string{"groupadd", "--system", "ars"}
		if len(calls) != 1 || !reflect.DeepEqual(calls[0], want) {
			t.Fatalf("groupadd calls %v, want %v", calls, want)
		}
	})
}

func TestRemoteAlphaARSHardeningRulesFastMainWiringAndCleanup(t *testing.T) {
	t.Parallel()
	f := newARSHardeningRulesFixture(t)
	output, calls, err := runARSHardeningRulesFastMain(t, f, nil, "--summary-path", f.summaryPath)
	if err != nil {
		t.Fatalf("fast main failed: %v\n%s", err, output)
	}
	if got := strings.TrimSpace(output); got != f.summaryPath {
		t.Fatalf("output %q, want %q", got, f.summaryPath)
	}
	arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
	wantCounts := map[string]int{
		"require_pinned_slice_inputs": 1,
		"require_root":                1,
		"require_command":             10,
		"runtime_meta":                2,
		"ags_runtime_meta":            1,
		"health_env_meta":             1,
		"assert_runtime_shape":        1,
		"verify_runtime_paths":        1,
		"assert_unit_execstart":       1,
		"ensure_group":                1,
		"ensure_user":                 1,
		"prepare_tls_material":        1,
		"rewrite_config":              1,
		"apply_state_permissions":     1,
		"write_dropin":                1,
		"prepare_output_dir":          2,
		"service_meta":                4,
		"health_probe_meta":           2,
		"publish_probe_meta":          1,
		"state_ownership_meta":        1,
		"systemctl":                   3,
	}
	for name, want := range wantCounts {
		if got := len(findARSHardeningRulesCalls(calls, name)); got != want {
			t.Fatalf("%s stub calls %d, want %d: %v", name, got, want, calls)
		}
	}
	serviceCalls := findARSHardeningRulesCalls(calls, "service_meta")
	for i, service := range []string{"ars", "ags", "egs", "es"} {
		if len(serviceCalls[i]) < 2 || serviceCalls[i][1] != service {
			t.Fatalf("service_meta call %d %v, want %s", i, serviceCalls[i], service)
		}
	}
	healthCalls := findARSHardeningRulesCalls(calls, "health_probe_meta")
	arsProbe := healthCalls[0]
	if len(arsProbe) != 8 {
		t.Fatalf("ARS health probe call %v", arsProbe)
	}
	arsProbeURL := fmt.Sprintf("https://server.artifact-registry.internal:%d/health", f.arsPort)
	arsResolve := fmt.Sprintf("server.artifact-registry.internal:%d:127.0.0.1", f.arsPort)
	if arsProbe[1] != arsProbeURL || arsProbe[2] != arsResolve || arsProbe[6] != "artifact-registry" || arsProbe[7] != "storage" {
		t.Fatalf("ARS health probe args %v", arsProbe)
	}
	if filepath.Base(arsProbe[3]) != "health-env.json" {
		t.Fatalf("ARS health probe health meta arg %q", arsProbe[3])
	}
	agsProbe := healthCalls[1]
	agsHealthURL := fmt.Sprintf("https://10.0.0.10:%d/health", f.agsPort)
	if agsProbe[1] != agsHealthURL || agsProbe[2] != "" || agsProbe[6] != "artifact-governance" || agsProbe[7] != "artifact_registry" {
		t.Fatalf("AGS health probe args %v", agsProbe)
	}
	if filepath.Base(agsProbe[3]) != "health-env.json" {
		t.Fatalf("AGS health probe health meta arg %q", agsProbe[3])
	}
	publishCalls := findARSHardeningRulesCalls(calls, "publish_probe_meta")
	publishCall := publishCalls[0]
	if len(publishCall) != 6 {
		t.Fatalf("publish probe call %v", publishCall)
	}
	wantPublishBases := []string{"ags-runtime.json", "health-env.json", "ags-publish-response.json", "ags-publish-error.txt", "ags-publish-request.json"}
	for i, base := range wantPublishBases {
		if got := filepath.Base(publishCall[i+1]); got != base {
			t.Fatalf("publish probe arg %d is %q, want %q: %v", i+1, got, base, publishCall)
		}
	}
	stateCall := findARSHardeningRulesCalls(calls, "state_ownership_meta")[0]
	if len(stateCall) != 2 || filepath.Base(stateCall[1]) != "runtime.json" {
		t.Fatalf("state ownership call %v", stateCall)
	}
	systemctl := findARSHardeningRulesCalls(calls, "systemctl")
	var daemon, enable, restart int = -1, -1, -1
	for i, call := range systemctl {
		if len(call) < 2 {
			continue
		}
		switch call[1] {
		case "daemon-reload":
			daemon = i
		case "enable":
			enable = i
		case "restart":
			restart = i
		}
	}
	if daemon < 0 || enable < 0 || restart < 0 || daemon >= enable || enable >= restart {
		t.Fatalf("systemctl calls %v", systemctl)
	}
	summaryRaw := arsARSHardeningRulesMustRead(t, f.summaryPath)
	summary := parseARSHardeningRulesJSON(t, []byte(summaryRaw))
	assertJSONPathEquals(t, summary, "service.name", "ars")
	assertJSONPathEquals(t, summary, "service.user", "ars")
	assertJSONPathEquals(t, summary, "validation.local_ars_health.service", "artifact-registry")
	assertJSONPathEquals(t, summary, "validation.local_ags_health.service", "artifact-governance")
	assertJSONPathEquals(t, summary, "validation.local_ags_publish_probe.published", true)
	assertJSONPathEquals(t, summary, "validation.state_ownership.status", "pass")
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_health_path", agsHealthURL)
	assertJSONPathEquals(t, summary, "preserved_remote_path.ags_publish_path", fmt.Sprintf("https://10.0.0.10:%d/v1/artifacts:publish", f.agsPort))
	assertJSONPathEquals(t, summary, "security.ds_not_in_docker_group", "true")
	assertJSONPathEquals(t, summary, "security.passwordless_sudo_for_ds", "false")
	assertJSONPathEquals(t, summary, "not_claimed.spire_selector_model_changes", "not_claimed")
	assertJSONPathEquals(t, summary, "not_claimed.new_remote_happy_path_proof", "not_claimed")
	requireARSHardeningRulesNoPath(t, filepath.Join(f.base, "main-tmp"))
}

func TestRemoteAlphaARSHardeningRulesFastMainRefusalsBeforeLaterSteps(t *testing.T) {
	t.Parallel()
	type row struct {
		name               string
		configure          func(t *testing.T, f arsARSHardeningRulesFixture) []string
		args               func(f arsARSHardeningRulesFixture) []string
		wantExit           int
		phrase             string
		forbidStubs        []string
		skipSystemctlCheck bool
		checkRuntimeCalls  int
	}
	commonLate := []string{
		"service_meta",
		"health_probe_meta",
		"publish_probe_meta",
		"state_ownership_meta",
		"apply_state_permissions",
		"write_dropin",
		"rewrite_config",
		"prepare_tls_material",
		"ensure_group",
		"ensure_user",
	}
	rows := []row{
		{
			name: "pinned slice inputs refusal",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_PINNED_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE require_pinned_slice_inputs",
			forbidStubs: append([]string{"require_root", "require_command", "runtime_meta"}, commonLate...),
		},
		{
			name:        "argument parser refusal",
			args:        func(f arsARSHardeningRulesFixture) []string { return []string{"--no-such-option"} },
			phrase:      "unknown argument: --no-such-option",
			wantExit:    2,
			forbidStubs: append([]string{"require_root", "require_command", "runtime_meta"}, commonLate...),
		},
		{
			name: "root refusal",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ROOT_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE require_root",
			forbidStubs: append([]string{"require_command", "runtime_meta"}, commonLate...),
		},
		{
			name: "runtime shape refusal",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ASSERT_SHAPE_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE assert_runtime_shape",
			forbidStubs: append([]string{"ags_runtime_meta", "health_env_meta", "verify_runtime_paths"}, commonLate...),
		},
		{
			name: "AGS runtime metadata failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_AGS_META_JSON=" + arsARSHardeningRulesEncodeJSON(map[string]any{
					"status":      "fail",
					"error":       "AGS-RUNTIME-FAIL-MARKER",
					"config_path": f.agsConfigPath,
					"health_url":  "",
					"publish_url": "",
				})}
			},
			phrase:      "AGS-RUNTIME-FAIL-MARKER",
			forbidStubs: append([]string{"health_env_meta", "verify_runtime_paths"}, commonLate...),
		},
		{
			name: "health env metadata failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_HEALTH_ENV_META_JSON=" + arsARSHardeningRulesEncodeJSON(map[string]any{
					"status":        "fail",
					"error":         "HEALTH-ENV-FAIL-MARKER",
					"ca_cert":       "",
					"operator_cert": "",
					"operator_key":  "",
				})}
			},
			phrase:      "HEALTH-ENV-FAIL-MARKER",
			forbidStubs: append([]string{"verify_runtime_paths"}, commonLate...),
		},
		{
			name: "runtime path refusal",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_VERIFY_PATHS_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE verify_runtime_paths",
			forbidStubs: append([]string{"assert_unit_execstart", "ensure_group"}, commonLate...),
		},
		{
			name: "unit ExecStart refusal",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ASSERT_UNIT_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE assert_unit_execstart",
			forbidStubs: append([]string{"ensure_group"}, commonLate...),
		},
		{
			name: "ensure group failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ENSURE_GROUP_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE ensure_group",
			forbidStubs: []string{"ensure_user", "prepare_tls_material", "rewrite_config", "apply_state_permissions", "write_dropin", "service_meta"},
		},
		{
			name: "ensure user failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ENSURE_USER_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE ensure_user",
			forbidStubs: []string{"prepare_tls_material", "rewrite_config", "apply_state_permissions", "write_dropin", "service_meta"},
		},
		{
			name: "TLS preparation failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_PREPARE_TLS_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE prepare_tls_material",
			forbidStubs: []string{"rewrite_config", "apply_state_permissions", "write_dropin", "service_meta"},
		},
		{
			name: "config rewrite failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_REWRITE_CONFIG_EXIT=1"}
			},
			phrase:            "FAKE-STUB-FAILURE rewrite_config",
			forbidStubs:       []string{"apply_state_permissions", "write_dropin", "service_meta"},
			checkRuntimeCalls: 1,
		},
		{
			name: "post-rewrite runtime metadata failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_RUNTIME_SECOND_JSON=" + arsARSHardeningRulesEncodeJSON(map[string]any{
					"status": "fail",
					"error":  "POST-REWRITE-RUNTIME-MARKER",
					"tls": map[string]any{
						"cert_file":      f.tlsCertPath,
						"key_file":       f.tlsKeyPath,
						"client_ca_file": f.tlsClientCAPath,
					},
				})}
			},
			phrase:            "POST-REWRITE-RUNTIME-MARKER",
			forbidStubs:       []string{"apply_state_permissions", "write_dropin", "service_meta"},
			checkRuntimeCalls: 2,
		},
		{
			name: "post-rewrite cert path wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				meta := arsARSHardeningRulesFastRuntimeMap(f)
				meta["tls"].(map[string]any)["cert_file"] = filepath.Join(f.sourceTLSDir, "ars-server-cert.pem")
				return []string{"FAKE_ARSHARDENING_RULES_RUNTIME_SECOND_JSON=" + arsARSHardeningRulesEncodeJSON(meta)}
			},
			phrase:            "ARS config did not switch to dedicated cert path",
			forbidStubs:       []string{"apply_state_permissions", "write_dropin", "service_meta"},
			checkRuntimeCalls: 2,
		},
		{
			name: "post-rewrite key path wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				meta := arsARSHardeningRulesFastRuntimeMap(f)
				meta["tls"].(map[string]any)["key_file"] = filepath.Join(f.sourceTLSDir, "ars-server-key.pem")
				return []string{"FAKE_ARSHARDENING_RULES_RUNTIME_SECOND_JSON=" + arsARSHardeningRulesEncodeJSON(meta)}
			},
			phrase:            "ARS config did not switch to dedicated key path",
			forbidStubs:       []string{"apply_state_permissions", "write_dropin", "service_meta"},
			checkRuntimeCalls: 2,
		},
		{
			name: "post-rewrite client CA path wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				meta := arsARSHardeningRulesFastRuntimeMap(f)
				meta["tls"].(map[string]any)["client_ca_file"] = filepath.Join(f.sourceTLSDir, "runtime-ca.pem")
				return []string{"FAKE_ARSHARDENING_RULES_RUNTIME_SECOND_JSON=" + arsARSHardeningRulesEncodeJSON(meta)}
			},
			phrase:            "ARS config did not switch to dedicated client CA path",
			forbidStubs:       []string{"apply_state_permissions", "write_dropin", "service_meta"},
			checkRuntimeCalls: 2,
		},
		{
			name: "state ownership refusal",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_APPLY_STATE_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE apply_state_permissions",
			forbidStubs: []string{"write_dropin", "service_meta"},
		},
		{
			name: "drop-in write failure",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_WRITE_DROPIN_EXIT=1"}
			},
			phrase:      "FAKE-STUB-FAILURE write_dropin",
			forbidStubs: []string{"service_meta"},
		},
		{
			name: "second output folder check refuses",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_OUTPUT_DIR_SECOND_EXIT=1"}
			},
			phrase:             "FAKE-STUB-FAILURE prepare_output_dir",
			skipSystemctlCheck: true,
		},
	}
	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			var extra []string
			if tc.configure != nil {
				extra = tc.configure(t, f)
			}
			args := []string{"--summary-path", f.summaryPath}
			if tc.args != nil {
				args = tc.args(f)
			}
			output, calls, err := runARSHardeningRulesFastMain(t, f, extra, args...)
			wantExit := tc.wantExit
			if wantExit == 0 {
				wantExit = 1
			}
			requireARSHardeningRulesExitCode(t, err, wantExit)
			requireARSHardeningRulesRefusalOnce(t, output, tc.phrase)
			if len(tc.forbidStubs) != 0 {
				arsARSHardeningRulesRequireNoStubCalls(t, calls, tc.forbidStubs...)
			}
			if tc.checkRuntimeCalls != 0 {
				if got := len(findARSHardeningRulesCalls(calls, "runtime_meta")); got != tc.checkRuntimeCalls {
					t.Fatalf("runtime_meta calls %d, want %d: %v", got, tc.checkRuntimeCalls, calls)
				}
			}
			if !tc.skipSystemctlCheck {
				arsARSHardeningRulesRequireNoSystemctlMutation(t, calls)
			}
			requireARSHardeningRulesNoPath(t, f.summaryPath)
			arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
		})
	}
}

func TestRemoteAlphaARSHardeningRulesFastMainSystemctlFailures(t *testing.T) {
	t.Parallel()
	t.Run("daemon-reload fails", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		output, calls, err := runARSHardeningRulesFastMain(
			t, f, []string{"FAKE_ARSHARDENING_RULES_DAEMON_RELOAD_EXIT=1"}, "--summary-path", f.summaryPath)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesNoPath(t, f.summaryPath)
		arsARSHardeningRulesRequireNoStubCalls(t, calls, "service_meta")
		systemctl := findARSHardeningRulesCalls(calls, "systemctl")
		daemon := 0
		for _, call := range systemctl {
			if len(call) < 2 {
				continue
			}
			if call[1] == "daemon-reload" {
				daemon++
			}
			if call[1] == "enable" || call[1] == "restart" {
				t.Fatalf("systemctl mutation called after daemon-reload failure: %v\n%s", call, output)
			}
		}
		if daemon != 1 {
			t.Fatalf("daemon-reload calls %d, want 1: %v", daemon, systemctl)
		}
		arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
	})
	t.Run("enable fails and run reports failure", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		output, calls, err := runARSHardeningRulesFastMain(
			t, f, []string{"FAKE_ARSHARDENING_RULES_ENABLE_EXIT=1"}, "--summary-path", f.summaryPath)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, output, "finished with validation failures")
		if !arsARSHardeningRulesFileExists(f.summaryPath) {
			t.Fatalf("enable failure did not write summary:\n%s", output)
		}
		systemctl := findARSHardeningRulesCalls(calls, "systemctl")
		enable, restart := 0, 0
		for _, call := range systemctl {
			if len(call) < 2 {
				continue
			}
			if call[1] == "enable" {
				enable++
			}
			if call[1] == "restart" {
				restart++
			}
		}
		if enable != 1 || restart != 1 {
			t.Fatalf("enable=%d restart=%d calls=%v", enable, restart, systemctl)
		}
		arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
	})
	t.Run("restart fails and run reports failure", func(t *testing.T) {
		t.Parallel()
		f := newARSHardeningRulesFixture(t)
		output, calls, err := runARSHardeningRulesFastMain(
			t, f, []string{"FAKE_ARSHARDENING_RULES_RESTART_EXIT=1"}, "--summary-path", f.summaryPath)
		requireARSHardeningRulesExitCode(t, err, 1)
		requireARSHardeningRulesRefusalOnce(t, output, "finished with validation failures")
		if !arsARSHardeningRulesFileExists(f.summaryPath) {
			t.Fatalf("restart failure did not write summary:\n%s", output)
		}
		systemctl := findARSHardeningRulesCalls(calls, "systemctl")
		restart := 0
		for _, call := range systemctl {
			if len(call) >= 2 && call[1] == "restart" {
				restart++
			}
		}
		if restart != 1 {
			t.Fatalf("restart calls %d, want 1: %v", restart, systemctl)
		}
		arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
	})
}

func TestRemoteAlphaARSHardeningRulesFastMainPostureAndValidationChecks(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name      string
		configure func(t *testing.T, f arsARSHardeningRulesFixture) []string
		wantPath  string
		wantValue any
	}{
		{
			name: "ARS effective user wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_META_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("other", "ars", true, true))}
			},
		},
		{
			name: "ARS effective group wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_META_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("ars", "other", true, true))}
			},
		},
		{
			name: "ARS inactive",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_META_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("ars", "ars", false, true))}
			},
		},
		{
			name: "ARS not enabled",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_META_JSON=" + arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("ars", "ars", true, false))}
			},
			wantPath:  "service.enabled",
			wantValue: false,
		},
		{
			name: "AGS user wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				metaJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("other", "ags", true, true))
				return []string{"FAKE_ARSHARDENING_RULES_AGS_META_SERVICE_JSON=" + metaJSON}
			},
			wantPath:  "validation.ags_service_posture.effective_user",
			wantValue: "other",
		},
		{
			name: "AGS group wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				metaJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("ags", "other", true, true))
				return []string{"FAKE_ARSHARDENING_RULES_AGS_META_SERVICE_JSON=" + metaJSON}
			},
			wantPath:  "validation.ags_service_posture.effective_group",
			wantValue: "other",
		},
		{
			name: "EGS user wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				metaJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("other", "egs", true, true))
				return []string{"FAKE_ARSHARDENING_RULES_EGS_META_SERVICE_JSON=" + metaJSON}
			},
			wantPath:  "validation.egs_service_posture.effective_user",
			wantValue: "other",
		},
		{
			name: "EGS group wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				metaJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("egs", "other", true, true))
				return []string{"FAKE_ARSHARDENING_RULES_EGS_META_SERVICE_JSON=" + metaJSON}
			},
			wantPath:  "validation.egs_service_posture.effective_group",
			wantValue: "other",
		},
		{
			name: "ES user wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				metaJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("other", "es", true, true))
				return []string{"FAKE_ARSHARDENING_RULES_ES_META_SERVICE_JSON=" + metaJSON}
			},
			wantPath:  "validation.es_service_posture.effective_user",
			wantValue: "other",
		},
		{
			name: "ES group wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				metaJSON := arsARSHardeningRulesEncodeJSON(arsARSHardeningRulesServiceMetaMap("es", "other", true, true))
				return []string{"FAKE_ARSHARDENING_RULES_ES_META_SERVICE_JSON=" + metaJSON}
			},
			wantPath:  "validation.es_service_posture.effective_group",
			wantValue: "other",
		},
		{
			name: "ARS health not ready",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_HEALTH_META_JSON=" + arsARSHardeningRulesEncodeJSON(map[string]any{
					"status":  "fail",
					"url":     fmt.Sprintf("https://127.0.0.1:%d/health", f.arsPort),
					"ready":   false,
					"service": "artifact-registry",
				})}
			},
			wantPath:  "validation.local_ars_health.status",
			wantValue: "fail",
		},
		{
			name: "AGS health not ready",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_AGS_HEALTH_META_JSON=" + arsARSHardeningRulesEncodeJSON(map[string]any{
					"status":  "fail",
					"url":     fmt.Sprintf("https://10.0.0.10:%d/health", f.agsPort),
					"ready":   false,
					"service": "artifact-governance",
				})}
			},
			wantPath:  "validation.local_ags_health.status",
			wantValue: "fail",
		},
		{
			name: "publish probe not published",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_PUBLISH_META_JSON=" + arsARSHardeningRulesEncodeJSON(map[string]any{
					"status":    "fail",
					"url":       fmt.Sprintf("https://10.0.0.10:%d/v1/artifacts:publish", f.agsPort),
					"published": false,
				})}
			},
			wantPath:  "validation.local_ags_publish_probe.status",
			wantValue: "fail",
		},
		{
			name: "state ownership wrong",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				ownership := arsARSHardeningRulesFastStateOwnership(f)
				ownership["status"] = "fail"
				items := ownership["items"].([]any)
				item := items[0].(map[string]any)
				item["actual_owner"] = "root:other"
				item["status"] = "fail"
				return []string{"FAKE_ARSHARDENING_RULES_STATE_OWNERSHIP_JSON=" + arsARSHardeningRulesEncodeJSON(ownership)}
			},
			wantPath:  "validation.state_ownership.status",
			wantValue: "fail",
		},
		{
			name: "ds in docker group",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_DS_VALUE=false"}
			},
			wantPath:  "security.ds_not_in_docker_group",
			wantValue: "false",
		},
		{
			name: "ds group lookup unknown",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_DS_VALUE=unknown"}
			},
			wantPath:  "security.ds_not_in_docker_group",
			wantValue: "unknown",
		},
		{
			name: "passwordless sudo true",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_PASSWORDLESS_VALUE=true"}
			},
			wantPath:  "security.passwordless_sudo_for_ds",
			wantValue: "true",
		},
		{
			name: "passwordless sudo unknown",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_PASSWORDLESS_VALUE=unknown"}
			},
			wantPath:  "security.passwordless_sudo_for_ds",
			wantValue: "unknown",
		},
		{
			name: "ARS health probe returns nonzero",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_ARS_HEALTH_PROBE_EXIT=1"}
			},
		},
		{
			name: "publish probe returns nonzero",
			configure: func(t *testing.T, f arsARSHardeningRulesFixture) []string {
				return []string{"FAKE_ARSHARDENING_RULES_PUBLISH_PROBE_EXIT=1"}
			},
		},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			extra := row.configure(t, f)
			output, _, err := runARSHardeningRulesFastMain(t, f, extra, "--summary-path", f.summaryPath)
			requireARSHardeningRulesExitCode(t, err, 1)
			requireARSHardeningRulesRefusalOnce(t, output, "finished with validation failures")
			if !arsARSHardeningRulesFileExists(f.summaryPath) {
				t.Fatalf("validation failure did not write summary:\n%s", output)
			}
			if row.wantPath != "" {
				summary := readJSONMap(t, f.summaryPath)
				assertJSONPathEquals(t, summary, row.wantPath, row.wantValue)
			}
			arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
			requireARSHardeningRulesNoPath(t, filepath.Join(f.base, "main-tmp"))
		})
	}
}

func TestRemoteAlphaARSHardeningRulesPrepareTLSMaterialCopiesBytesAndSetsOwnership(t *testing.T) {
	t.Parallel()
	f := newARSHardeningRulesFixture(t)
	body := fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=ars
REMOTE_ALPHA_SERVICE_GROUP=ars
REMOTE_ALPHA_TLS_DIR=%q
REMOTE_ALPHA_TLS_CERT_PATH=%q
REMOTE_ALPHA_TLS_KEY_PATH=%q
REMOTE_ALPHA_TLS_CLIENT_CA_PATH=%q
remote_alpha_ars_hardening_prepare_tls_material %q
remote_alpha_ars_hardening_prepare_tls_material %q
`, f.tlsDir, f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath, f.configPath, f.configPath)
	output, err := f.runARSHardeningRulesShell(t, nil, body)
	if err != nil {
		t.Fatalf("prepare TLS material failed: %v\n%s", err, output)
	}
	if got := arsARSHardeningRulesReadReachable(t, f.tlsCertPath); got != "ARS-SOURCE-CERT-MARKER\n" {
		t.Fatalf("cert bytes %q", got)
	}
	if got := arsARSHardeningRulesReadReachable(t, f.tlsKeyPath); got != "ARS-SOURCE-KEY-SECRET-MARKER\n" {
		t.Fatalf("key bytes %q", got)
	}
	if got := arsARSHardeningRulesReadReachable(t, f.tlsClientCAPath); got != "ARS-SOURCE-CA-MARKER\n" {
		t.Fatalf("client CA bytes %q", got)
	}
	arsARSHardeningRulesRequireUnixMode(t, f.tlsDir, 0o710)
	arsARSHardeningRulesRequireModeAndGID(t, f.tlsCertPath, 0o640, f.serviceGID)
	arsARSHardeningRulesRequireModeAndGID(t, f.tlsKeyPath, 0o640, f.serviceGID)
	arsARSHardeningRulesRequireModeAndGID(t, f.tlsClientCAPath, 0o640, f.serviceGID)
	requireFolderHolds(t, f.tlsDir, "ars-server-cert.pem", "ars-server-key.pem", "runtime-ca.pem")
	chownCalls := findARSHardeningRulesCalls(arsARSHardeningRulesLogCalls(t, f), "chown")
	want := []string{"chown", "root:ars", f.tlsDir}
	for _, call := range chownCalls {
		if !reflect.DeepEqual(call, want) {
			t.Fatalf("chown call %v, want %v", call, want)
		}
	}
	if len(chownCalls) != 2 {
		t.Fatalf("chown calls %v, want two calls for the TLS folder", chownCalls)
	}
}

func TestRemoteAlphaARSHardeningRulesRewriteConfigPreservesFieldsAndSetsOwnership(t *testing.T) {
	t.Parallel()
	f := newARSHardeningRulesFixture(t)
	oldConfig := arsARSHardeningRulesMustRead(t, f.configPath)
	body := fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=ars
REMOTE_ALPHA_SERVICE_GROUP=ars
REMOTE_ALPHA_CONFIG_PATH=%q
REMOTE_ALPHA_TLS_CERT_PATH=%q
REMOTE_ALPHA_TLS_KEY_PATH=%q
REMOTE_ALPHA_TLS_CLIENT_CA_PATH=%q
remote_alpha_ars_hardening_rewrite_config
`, f.configPath, f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath)
	output, err := f.runARSHardeningRulesShell(t, nil, body)
	if err != nil {
		t.Fatalf("rewrite_config failed: %v\n%s", err, output)
	}
	newConfig := arsARSHardeningRulesMustRead(t, f.configPath)
	if newConfig == oldConfig {
		t.Fatalf("config was not rewritten")
	}
	rewritten := readJSONMap(t, f.configPath)
	if !reflect.DeepEqual(rewritten["extra_preserved"], map[string]any{"keep": true}) {
		t.Fatalf("extra field lost: %#v", rewritten)
	}
	http := arsARSHardeningRulesMap(t, rewritten["http"])
	if got := arsARSHardeningRulesString(http["bind_address"]); got != "127.0.0.1" {
		t.Fatalf("bind_address %q", got)
	}
	tls := arsARSHardeningRulesMap(t, rewritten["tls"])
	if got := arsARSHardeningRulesString(tls["cert_file"]); got != f.tlsCertPath {
		t.Fatalf("cert_file %q", got)
	}
	if got := arsARSHardeningRulesString(tls["key_file"]); got != f.tlsKeyPath {
		t.Fatalf("key_file %q", got)
	}
	if got := arsARSHardeningRulesString(tls["client_ca_file"]); got != f.tlsClientCAPath {
		t.Fatalf("client_ca_file %q", got)
	}
	storage := arsARSHardeningRulesMap(t, rewritten["storage"])
	if got := arsARSHardeningRulesString(storage["root_dir"]); got != f.storageRoot {
		t.Fatalf("storage.root_dir %q", got)
	}
	requireARSHardeningRulesNoPath(t, f.configPath+".tmp")
	arsARSHardeningRulesRequireModeAndGID(t, f.configPath, 0o640, f.serviceGID)
	left, err := filepath.Glob(filepath.Join(filepath.Dir(f.configPath), ".ars.json.*.tmp"))
	if err != nil {
		t.Fatalf("glob config temp: %v", err)
	}
	if len(left) != 0 {
		t.Fatalf("leftover config temp files %v", left)
	}
}

func TestRemoteAlphaARSHardeningRulesServiceMetaReadsAllSystemctlProperties(t *testing.T) {
	t.Parallel()
	f := newARSHardeningRulesFixture(t)
	body := fmt.Sprintf("remote_alpha_ars_hardening_service_meta %q\n", "ars")
	output, err := f.runARSHardeningRulesShell(t, nil, body)
	if err != nil {
		t.Fatalf("service_meta failed: %v\n%s", err, output)
	}
	meta := parseARSHardeningRulesJSON(t, []byte(output))
	assertJSONPathEquals(t, meta, "effective_user", "ars")
	assertJSONPathEquals(t, meta, "effective_group", "ars")
	assertJSONPathEquals(t, meta, "active", true)
	assertJSONPathEquals(t, meta, "enabled", true)
	assertJSONPathEquals(t, meta, "fragment_path", f.unitPath)
	assertJSONPathEquals(t, meta, "exec_start", arsARSHardeningRulesDefaultExecStart(f.arsBinary, f.configPath))
	assertJSONPathEquals(t, meta, "sub_state", "running")
	wantCalls := [][]string{
		{
			"systemctl", "show", "ars.service", "-p", "User", "-p", "Group", "-p", "ExecStart",
			"-p", "FragmentPath", "-p", "ActiveState", "-p", "SubState",
		},
		{"systemctl", "is-enabled", "--quiet", "ars.service"},
	}
	if calls := arsARSHardeningRulesLogCalls(t, f); !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("systemctl calls %v, want %v", calls, wantCalls)
	}
}

func TestRemoteAlphaARSHardeningRulesUnknownGroupStopsAndKeepsOldFiles(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"prepare tls", "rewrite config"} {
		step := step
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			if err := os.MkdirAll(f.tlsDir, 0o710); err != nil {
				t.Fatalf("mkdir tls dir: %v", err)
			}
			arsARSHardeningRulesMustChmod(t, f.tlsDir, 0o710)
			writeHardeningRulesFileWithGroup(t, f.tlsCertPath, "OLD-CERT\n", 0o640, f.serviceGID)
			writeHardeningRulesFileWithGroup(t, f.tlsKeyPath, "OLD-KEY\n", 0o640, f.serviceGID)
			writeHardeningRulesFileWithGroup(t, f.tlsClientCAPath, "OLD-CA\n", 0o640, f.serviceGID)
			paths := []string{f.configPath, f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath}
			before := snapshotARSHardeningRulesPaths(t, paths...)
			writeExecutable(t, f.fakeBin, "getent", "#!/bin/sh\nexit 2\n")
			var body string
			var target string
			if step == "prepare tls" {
				target = f.tlsCertPath
				body = fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=ars
REMOTE_ALPHA_SERVICE_GROUP=ars
REMOTE_ALPHA_TLS_DIR=%q
REMOTE_ALPHA_TLS_CERT_PATH=%q
REMOTE_ALPHA_TLS_KEY_PATH=%q
REMOTE_ALPHA_TLS_CLIENT_CA_PATH=%q
remote_alpha_ars_hardening_prepare_tls_material %q || exit $?
`, f.tlsDir, f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath, f.configPath)
			} else {
				target = f.configPath
				body = fmt.Sprintf(`
REMOTE_ALPHA_SERVICE_USER=ars
REMOTE_ALPHA_SERVICE_GROUP=ars
REMOTE_ALPHA_CONFIG_PATH=%q
REMOTE_ALPHA_TLS_CERT_PATH=%q
REMOTE_ALPHA_TLS_KEY_PATH=%q
REMOTE_ALPHA_TLS_CLIENT_CA_PATH=%q
remote_alpha_ars_hardening_rewrite_config || exit $?
`, f.configPath, f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath)
			}
			output, err := f.runARSHardeningRulesShell(t, nil, body)
			requireARSHardeningRulesExitCode(t, err, 1)
			phrase := "remote alpha service file: the group for " + target +
				" does not exist or has no numeric ID; the file was not changed"
			requireARSHardeningRulesRefusalOnce(t, output, phrase)
			if strings.Contains(output, "Traceback") {
				t.Fatalf("refusal printed a Python traceback:\n%s", output)
			}
			requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesPaths(t, paths...))
			for _, dir := range []string{f.tlsDir, filepath.Dir(f.configPath)} {
				left, err := filepath.Glob(filepath.Join(dir, ".*.tmp"))
				if err != nil {
					t.Fatalf("glob %s: %v", dir, err)
				}
				if len(left) != 0 {
					t.Fatalf("temp files left in %s: %v", dir, left)
				}
			}
		})
	}
}

func TestRemoteAlphaARSHardeningRulesMainStopsWhenFileWriteFails(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name      string
		target    func(f arsARSHardeningRulesFixture) string
		rewritten func(f arsARSHardeningRulesFixture) []string
	}{
		{"tls cert", func(f arsARSHardeningRulesFixture) string { return f.tlsCertPath },
			func(arsARSHardeningRulesFixture) []string { return nil }},
		{"tls key", func(f arsARSHardeningRulesFixture) string { return f.tlsKeyPath },
			func(f arsARSHardeningRulesFixture) []string { return []string{f.tlsCertPath} }},
		{"tls ca", func(f arsARSHardeningRulesFixture) string { return f.tlsClientCAPath },
			func(f arsARSHardeningRulesFixture) []string { return []string{f.tlsCertPath, f.tlsKeyPath} }},
		{"config", func(f arsARSHardeningRulesFixture) string { return f.configPath },
			func(f arsARSHardeningRulesFixture) []string {
				return []string{f.tlsCertPath, f.tlsKeyPath, f.tlsClientCAPath}
			}},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			f := newARSHardeningRulesFixture(t)
			if err := os.MkdirAll(f.tlsDir, 0o710); err != nil {
				t.Fatalf("mkdir tls dir: %v", err)
			}
			arsARSHardeningRulesMustChmod(t, f.tlsDir, 0o710)
			writeHardeningRulesFileWithGroup(t, f.tlsCertPath, "OLD-CERT\n", 0o640, f.serviceGID)
			writeHardeningRulesFileWithGroup(t, f.tlsKeyPath, "OLD-KEY\n", 0o640, f.serviceGID)
			writeHardeningRulesFileWithGroup(t, f.tlsClientCAPath, "OLD-CA\n", 0o640, f.serviceGID)
			target := row.target(f)
			writeHardeningRulesWriteFailPython(t, f.fakeBin, target, f.serviceGID)
			want := snapshotARSHardeningRulesFixtureHost(t, f)
			newBodies := map[string]string{
				f.tlsCertPath:     "ARS-SOURCE-CERT-MARKER\n",
				f.tlsKeyPath:      "ARS-SOURCE-KEY-SECRET-MARKER\n",
				f.tlsClientCAPath: "ARS-SOURCE-CA-MARKER\n",
			}
			for _, path := range row.rewritten(f) {
				state := want[path].State
				state.bytes = newBodies[path]
				want[path] = arsARSHardeningRulesSnap{Exists: true, State: state}
			}
			output, err := f.runARSHardeningRulesMain(t, nil, "--summary-path", f.summaryPath)
			requireARSHardeningRulesExitCode(t, err, 1)
			phrase := "remote alpha service file: cannot write " + target + ":"
			requireARSHardeningRulesRefusalOnce(t, output, phrase)
			requireARSHardeningRulesRefusalOnce(t, output, "the file was not changed")
			if lines := strings.Split(strings.TrimSpace(output), "\n"); len(lines) != 1 {
				t.Fatalf("main output has %d lines, want only the write refusal:\n%s", len(lines), output)
			}
			if strings.Contains(output, "Traceback") {
				t.Fatalf("refusal printed a Python traceback:\n%s", output)
			}
			requireARSHardeningRulesSameSnapshots(t, want, snapshotARSHardeningRulesFixtureHost(t, f))
			requireARSHardeningRulesNoPath(t, f.summaryPath)
			requireARSHardeningRulesNoPath(t, f.dropinPath)
			arsARSHardeningRulesRequireNoSystemctlMutation(t, arsARSHardeningRulesLogCalls(t, f))
			arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
			for _, dir := range []string{f.tlsDir, filepath.Dir(f.configPath)} {
				left, err := filepath.Glob(filepath.Join(dir, ".*.tmp"))
				if err != nil {
					t.Fatalf("glob %s: %v", dir, err)
				}
				if len(left) != 0 {
					t.Fatalf("temp files left in %s: %v", dir, left)
				}
			}
		})
	}
}

func TestRemoteAlphaARSHardeningRulesLockRefusalChangesNothing(t *testing.T) {
	t.Parallel()
	f := newARSHardeningRulesFixture(t)
	lock := serviceConfigLockPath(f.configPath)
	holdServiceConfigLock(t, lock, syscall.LOCK_EX)
	before := snapshotARSHardeningRulesFixtureHost(t, f)
	output, err := f.runARSHardeningRulesMain(t, nil, "--summary-path", f.summaryPath)
	requireARSHardeningRulesExitCode(t, err, 1)
	if output != serviceConfigLockBusy(lock) {
		t.Fatalf("lock refusal output %q, want %q", output, serviceConfigLockBusy(lock))
	}
	requireARSHardeningRulesSameSnapshots(t, before, snapshotARSHardeningRulesFixtureHost(t, f))
	requireARSHardeningRulesNoPath(t, f.summaryPath)
	calls := arsARSHardeningRulesLogCalls(t, f)
	requireARSHardeningRulesNoCalls(t, calls, "systemctl", "getent", "groupadd", "useradd", "chown", "chmod", "curl", "stat")
	arsARSHardeningRulesRequireEmptyDir(t, f.runTmpDir)
}

func TestRemoteAlphaARSHardeningRulesDSNotInDockerGroup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		groups   string
		exitCode int
		want     string
	}{
		{"not in docker group", "ds adm wheel", 0, "true"},
		{"in docker group", "ds docker", 0, "false"},
		{"docker prefix is not docker", "ds dockerish", 0, "true"},
		{"id failure is unknown", "", 1, "unknown"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			fakeBin := filepath.Join(tmpDir, "bin")
			arsARSHardeningRulesMustMkdir(t, fakeBin, 0o755)
			logPath := filepath.Join(tmpDir, "id.log")
			writeExecutable(t, fakeBin, "id", fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
if [ %d -ne 0 ]; then
  exit %d
fi
printf '%%s\n' %q
`, logPath, tc.exitCode, tc.exitCode, tc.groups))
			output, err := runSourcedARSHardeningHelper(t, arsARSHardeningRulesEnvWithPath(fakeBin),
				"remote_alpha_ars_hardening_ds_not_in_docker_group\n")
			if err != nil {
				t.Fatalf("helper failed: %v\n%s", err, output)
			}
			if got := strings.TrimSpace(string(output)); got != tc.want {
				t.Fatalf("output %q, want %q", got, tc.want)
			}
			if got := strings.TrimSpace(arsARSHardeningRulesMustRead(t, logPath)); got != "-nG ds" {
				t.Fatalf("id call %q, want %q", got, "-nG ds")
			}
		})
	}
}
