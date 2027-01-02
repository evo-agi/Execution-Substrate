package scripts_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const remoteAlphaIdentityHelperRulesStandInScript = `#!/bin/sh
name=${0##*/}
if [ "$name" = "python3" ]
then
  if [ "${IHR_PYTHON_WRAPPER:-0}" != "1" ] || [ "$#" -ne 1 ] || [ "$1" != "-I" ]
  then
    exec "$IHR_REAL_PYTHON" "$@"
  fi
  exec "$IHR_REAL_PYTHON" -I -c '
import os
import sys
prelude_path = os.environ.get("IHR_PYTHON_PREAMBLE_PATH", "")
if prelude_path:
    with open(prelude_path, "r", encoding="utf-8") as handle:
        prelude = handle.read()
    exec(compile(prelude, prelude_path, "exec"), globals())
source = sys.stdin.read()
exec(compile(source, "<stdin>", "exec"), {"__name__": "__main__"})
'
fi
state=${IHR_STATE_DIR:?}
printf '%s' "$name" >> "$state/calls.log"
for arg in "$@"
do
  printf ' %s' "$arg" >> "$state/calls.log"
done
printf '\n' >> "$state/calls.log"
. "$IHR_BEHAVIOR"
exit 1
`

const remoteAlphaIdentityHelperRulesBehaviorScript = `reply_group() {
  prefix=$1
  default_out=$2
  default_err=$3
  default_exit=$4
  eval "is_set=\${${prefix}_STDOUT+x}"
  if [ -n "$is_set" ]
  then
    eval "value=\${${prefix}_STDOUT}"
  else
    value=$default_out
  fi
  printf '%s' "$value"
  eval "is_set=\${${prefix}_STDERR+x}"
  if [ -n "$is_set" ]
  then
    eval "value=\${${prefix}_STDERR}"
  else
    value=$default_err
  fi
  printf '%s' "$value" >&2
  eval "code=\${${prefix}_EXIT:-$default_exit}"
  exit "$code"
}
entry_reply() {
  prefix=$1
  eval "is_set=\${${prefix}_STDOUT+x}"
  if [ -n "$is_set" ]
  then
    eval "value=\${${prefix}_STDOUT}"
    printf '%s' "$value"
  else
    printf 'Entry ID : test-entry\n'
    printf 'SPIFFE ID : %s\n' "$REMOTE_ALPHA_WORKLOAD_SPIFFE_ID"
    printf 'Parent ID : spiffe://execution.internal/spire-agent\n'
    printf 'Selector : unix:uid:0\n'
    printf 'Selector : unix:gid:0\n'
  fi
  eval "is_set=\${${prefix}_STDERR+x}"
  if [ -n "$is_set" ]
  then
    eval "value=\${${prefix}_STDERR}"
    printf '%s' "$value" >&2
  fi
  eval "code=\${${prefix}_EXIT:-0}"
  exit "$code"
}
case "$name" in
es-runtime-support)
  reply_group IHR_RUNTIME "" "usage: es-runtime-support <supervisor|helper|exec-workload> [...]" 1
  ;;
systemctl)
  case "$2" in
  spire-server)
    reply_group IHR_SYSTEMCTL_SPIRE_SERVER active "" 0
    ;;
  spire-agent)
    reply_group IHR_SYSTEMCTL_SPIRE_AGENT active "" 0
    ;;
  docker)
    reply_group IHR_SYSTEMCTL_DOCKER active "" 0
    ;;
  nomad)
    reply_group IHR_SYSTEMCTL_NOMAD active "" 0
    ;;
  *)
    reply_group IHR_SYSTEMCTL_OTHER active "" 0
    ;;
  esac
  ;;
spire-agent)
  if [ "$1" = "healthcheck" ]
  then
    if [ -n "${IHR_AGENT_HEALTH_NUL+x}" ]
    then
      printf 'a\000b'
      exit 0
    fi
    reply_group IHR_AGENT_HEALTH "Agent is healthy." "" 0
  fi
  if [ "$1" = "api" ]
  then
    fetch_kind=first
    for arg in "$@"
    do
      if [ "$arg" = "-output" ]
      then
        fetch_kind=second
      fi
      if [ "$arg" = "-write" ]
      then
        fetch_kind=third
      fi
    done
    case "$fetch_kind" in
    first)
      reply_group IHR_AGENT_FETCH_FIRST "" "" 1
      ;;
    second)
      reply_group IHR_AGENT_FETCH_SECOND "" "" 1
      ;;
    *)
      reply_group IHR_AGENT_FETCH_THIRD "" "" 1
      ;;
    esac
  fi
  exit 1
  ;;
spire-server)
  has_socket=0
  for arg in "$@"
  do
    if [ "$arg" = "-socketPath" ]
    then
      has_socket=1
    fi
  done
  if [ "$1" = "healthcheck" ]
  then
    if [ "$has_socket" = "1" ]
    then
      reply_group IHR_SERVER_HEALTH_SOCKET "Server is healthy." "" 0
    else
      reply_group IHR_SERVER_HEALTH_PLAIN "Server is healthy." "" 0
    fi
  fi
  if [ "$1" = "entry" ]
  then
    if [ "$has_socket" = "1" ]
    then
      entry_reply IHR_SERVER_ENTRY_SOCKET
    else
      entry_reply IHR_SERVER_ENTRY_PLAIN
    fi
  fi
  exit 1
  ;;
docker)
  if [ "$1" = "info" ]
  then
    reply_group IHR_DOCKER "{}" "" 0
  fi
  exit 1
  ;;
nomad)
  if [ "$1" = "node" ] && [ "$2" = "status" ] && [ "$3" = "-json" ]
  then
    reply_group IHR_NOMAD '[{"Status":"ready"}]' "" 0
  fi
  exit 1
  ;;
dirname)
  if [ -n "${IHR_DIRNAME_FAIL+x}" ]
  then
    exit 1
  fi
  case "$1" in
  */*)
    parent=${1%/*}
    if [ -z "$parent" ]
    then
      parent=/
    fi
    ;;
  *)
    parent=.
    ;;
  esac
  printf '%s\n' "$parent"
  exit 0
  ;;
esac
exit 1
`

const remoteAlphaIdentityHelperRulesPreamble = `import builtins
import ctypes
import errno
import grp
import io
import json
import os
import pathlib
import pwd
import socket
import subprocess
import types

cfg = json.loads(os.environ.get("IHR_SIM_JSON", "{}"))
calls_path = os.environ.get("IHR_CALLS_PATH", "")
orig_run = subprocess.run
sim_log = os.environ.get("IHR_SIM_LOG", "")


def note(kind, value=""):
    if not sim_log:
        return
    line = kind if value == "" else kind + " " + str(value)
    with open(sim_log, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def log_call(cmd, kwargs):
    if not calls_path:
        return
    if isinstance(cmd, (list, tuple)):
        argv = [str(item) for item in cmd]
    else:
        argv = [str(cmd)]
    record = {"args": argv, "timeout": kwargs.get("timeout")}
    if "stdout" in kwargs:
        record["stdout_devnull"] = kwargs["stdout"] == subprocess.DEVNULL
    record["stdin_devnull"] = kwargs.get("stdin") == subprocess.DEVNULL
    with open(calls_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def wrapped_run(cmd, *args, **kwargs):
    log_call(cmd, kwargs)
    if isinstance(cmd, (list, tuple)) and cmd:
        argv = [str(item) for item in cmd]
    else:
        argv = [str(cmd)]
    base = os.path.basename(argv[0]) if argv else ""
    if base in cfg.get("missing_commands", []):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), argv[0])
    if base in cfg.get("timeout_commands", []):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))
    if base == "sudo":
        if kwargs.get("preexec_fn") is not None:
            try:
                kwargs["preexec_fn"]()
            except Exception:
                raise subprocess.SubprocessError("Exception occurred in preexec_fn.")
        note("sudo")
        out = cfg.get("sudo_stdout", "")
        err = cfg.get("sudo_stderr", "")
        return subprocess.CompletedProcess(cmd, int(cfg.get("sudo_exit", 0)), out, err)
    return orig_run(cmd, *args, **kwargs)


subprocess.run = wrapped_run

if "replace_fail_target" in cfg:
    orig_replace = os.replace
    fail_target = cfg["replace_fail_target"]

    def simulated_replace(src, dst):
        if str(dst) == fail_target:
            raise OSError(errno.EIO, "simulated replace failure")
        return orig_replace(src, dst)

    os.replace = simulated_replace

if "euid" in cfg:
    sim_euid = int(cfg["euid"])
    os.geteuid = lambda: sim_euid
    # Only Linux has session keyrings. This kernel has them on every host.
    os.uname = lambda: types.SimpleNamespace(sysname="Linux", machine="x86_64")

    class SimLibrary:
        def __init__(self, name, use_errno=False):
            assert name is None
            self.use_errno = use_errno

        def syscall(self, number, operation, name):
            assert (self.use_errno, number.value, operation.value, name) == (True, 250, 1, None)
            if "no_new_keyring" in cfg:
                ctypes.set_errno(getattr(errno, cfg["no_new_keyring"]))
                return -1
            note("new session keyring")
            return 7

        def capget(self, header, sets):
            assert list(header) == [0x20080522, 0]
            sets[:] = [1, 2, 3, 4, 5, 6]

        def capset(self, header, sets):
            assert list(header) == [0x20080522, 0]
            note("capset", list(sets))

    ctypes.CDLL = SimLibrary

if "sudo_paths" in cfg:
    allowed_sudo = set(cfg["sudo_paths"])
    orig_exists = pathlib.Path.exists

    def sim_exists(self):
        text = str(self)
        if text in ("/usr/bin/sudo", "/bin/sudo"):
            return text in allowed_sudo
        return orig_exists(self)

    pathlib.Path.exists = sim_exists

if "identity" in cfg:
    ident = cfg["identity"]
    orig_getpwnam = pwd.getpwnam

    def sim_getpwnam(name):
        if name == "ds":
            if not ident.get("ds_present", True):
                raise KeyError(name)
            return type("SimPasswd", (), {
                "pw_name": name,
                "pw_uid": int(ident.get("ds_uid", 501)),
                "pw_gid": int(ident.get("ds_gid", 20)),
            })()
        return orig_getpwnam(name)

    pwd.getpwnam = sim_getpwnam
    groups = ident.get("groups", [])

    def sim_group(item):
        return type("SimGroup", (), {
            "gr_name": item["name"],
            "gr_mem": list(item.get("members", [])),
        })()

    def sim_getgrall():
        return [sim_group(item) for item in groups]

    def sim_getgrgid(gid):
        for item in groups:
            if int(item.get("gid", -1)) == int(gid):
                return sim_group(item)
        raise KeyError(gid)

    def sim_getgrnam(name):
        for item in groups:
            if item["name"] == name:
                return sim_group(item)
        raise KeyError(name)

    def sim_getgrouplist(name, gid):
        return [gid] + [int(item["gid"]) for item in groups if name in item.get("members", [])]

    os.getgrouplist = sim_getgrouplist
    grp.getgrall = sim_getgrall
    grp.getgrgid = sim_getgrgid
    grp.getgrnam = sim_getgrnam

if "socket_access" in cfg:
    access = cfg["socket_access"]
    sim_state = {"uid": None}
    orig_open = builtins.open

    def sim_open(path, *args, **kwargs):
        if path != "/proc/self/status":
            return orig_open(path, *args, **kwargs)
        note("look at the account")
        capabilities = "".join(f"{name}: {0:016}\n" for name in ("CapInh", "CapPrm", "CapEff", "CapAmb"))
        return io.StringIO("Uid: {uid}\nGid: {gid}\nGroups: {groups}\n".format(**sim_state) + capabilities)

    builtins.open = sim_open

    def sim_setgroups(groups):
        sim_state["groups"] = " ".join(map(str, groups))
        note("setgroups", repr(list(groups)))

    os.setgroups = sim_setgroups

    def sim_setgid(gid):
        sim_state["gid"] = str(gid)
        note("setgid", gid)

    os.setgid = sim_setgid

    def sim_setuid(uid):
        sim_state["uid"] = str(uid)
        note("setuid", uid)

    os.setuid = sim_setuid

    class SimSocket:
        def __init__(self, family=None, type=None):
            self.family = family
            self.type = type

        def settimeout(self, value):
            note("settimeout", value)

        def connect(self, path):
            note("connect", path)
            if not access.get(sim_state["uid"], False) and str(cfg.get("socket_group")) not in sim_state["groups"].split():
                raise OSError("simulated socket access denied")

        def close(self):
            note("close")

    socket.socket = SimSocket

if "fork_status" in cfg:
    raw_status = int(cfg["fork_status"])
    os.fork = lambda: 424242
    os.waitpid = lambda pid, options: (pid, raw_status)
`

type remoteAlphaIdentityHelperRulesFixture struct {
	repoRoot          string
	scriptPath        string
	binDir            string
	noPythonBin       string
	behaviorPath      string
	preamblePath      string
	realPython        string
	defaultAgentPath  string
	defaultServerPath string
}

type remoteAlphaIdentityHelperRulesSubprocessCall struct {
	Args          []string `json:"args"`
	Timeout       *float64 `json:"timeout"`
	StdoutDevnull bool     `json:"stdout_devnull"`
	StdinDevnull  bool     `json:"stdin_devnull"`
}

type remoteAlphaIdentityHelperRulesResult struct {
	stdout   string
	stderr   string
	exitCode int
	runDir   string
	calls    []string
	subCalls []remoteAlphaIdentityHelperRulesSubprocessCall
	simLog   []string
}

func remoteAlphaIdentityHelperRulesNewFixture(t *testing.T) *remoteAlphaIdentityHelperRulesFixture {
	t.Helper()
	repoRoot := executionSubstrateRepoRoot
	scriptPath := filepath.Join(repoRoot, "scripts", "remote_alpha_runtime_identity_helper_summary.sh")
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("look up python3: %v", err)
	}
	realPython, err = filepath.Abs(realPython)
	if err != nil {
		t.Fatalf("absolute python3 path: %v", err)
	}
	catPath, err := exec.LookPath("cat")
	if err != nil {
		t.Fatalf("look up cat: %v", err)
	}
	catPath, err = filepath.Abs(catPath)
	if err != nil {
		t.Fatalf("absolute cat path: %v", err)
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	primary := filepath.Join(binDir, "es-runtime-support")
	writeExecutable(t, binDir, "es-runtime-support", remoteAlphaIdentityHelperRulesStandInScript)
	for _, name := range []string{"systemctl", "spire-agent", "spire-server", "docker", "nomad", "dirname", "python3"} {
		if err := os.Link(primary, filepath.Join(binDir, name)); err != nil {
			t.Fatalf("link %s: %v", name, err)
		}
	}
	noPythonBin := filepath.Join(root, "no-python")
	if err := os.Mkdir(noPythonBin, 0o755); err != nil {
		t.Fatalf("mkdir no-python bin: %v", err)
	}
	if err := os.Symlink(catPath, filepath.Join(noPythonBin, "cat")); err != nil {
		t.Fatalf("symlink cat: %v", err)
	}
	behaviorPath := filepath.Join(root, "behavior.sh")
	if err := os.WriteFile(behaviorPath, []byte(remoteAlphaIdentityHelperRulesBehaviorScript), 0o600); err != nil {
		t.Fatalf("write behavior: %v", err)
	}
	preamblePath := filepath.Join(root, "preamble.py")
	if err := os.WriteFile(preamblePath, []byte(remoteAlphaIdentityHelperRulesPreamble), 0o600); err != nil {
		t.Fatalf("write preamble: %v", err)
	}
	return &remoteAlphaIdentityHelperRulesFixture{
		repoRoot:          repoRoot,
		scriptPath:        scriptPath,
		binDir:            binDir,
		noPythonBin:       noPythonBin,
		behaviorPath:      behaviorPath,
		preamblePath:      preamblePath,
		realPython:        realPython,
		defaultAgentPath:  filepath.Join(root, "agent.sock"),
		defaultServerPath: filepath.Join(root, "server.sock"),
	}
}

func remoteAlphaIdentityHelperRulesEnv(fixture *remoteAlphaIdentityHelperRulesFixture, stateDir string, extra map[string]string) []string {
	env := []string{
		"PATH=" + fixture.binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IHR_STATE_DIR=" + stateDir,
		"IHR_BEHAVIOR=" + fixture.behaviorPath,
		"IHR_REAL_PYTHON=" + fixture.realPython,
		"IHR_PYTHON_PREAMBLE_PATH=" + fixture.preamblePath,
		"IHR_PYTHON_WRAPPER=1",
		"IHR_CALLS_PATH=" + filepath.Join(stateDir, "subprocess.log"),
		"IHR_SIM_LOG=" + filepath.Join(stateDir, "sim.log"),
		"IHR_SIM_JSON={}",
	}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "IHR_") || strings.HasPrefix(entry, "REMOTE_ALPHA_") {
			continue
		}
		if strings.HasPrefix(entry, "SUDO_UID=") {
			continue
		}
		if strings.HasPrefix(entry, "PATH=") {
			continue
		}
		env = append(env, entry)
	}
	for _, key := range remoteAlphaIdentityHelperRulesSortedKeys(extra) {
		filtered := env[:0]
		prefix := key + "="
		for _, entry := range env {
			if !strings.HasPrefix(entry, prefix) {
				filtered = append(filtered, entry)
			}
		}
		env = append(filtered, key+"="+extra[key])
	}
	return env
}

func remoteAlphaIdentityHelperRulesSortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func remoteAlphaIdentityHelperRulesReadLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read %s: %v", path, err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func runRemoteAlphaIdentityHelperRules(
	t *testing.T,
	fixture *remoteAlphaIdentityHelperRulesFixture,
	args []string,
	extraEnv map[string]string,
	sim map[string]any,
) remoteAlphaIdentityHelperRulesResult {
	t.Helper()
	runDir := t.TempDir()
	stateDir := filepath.Join(runDir, "state")
	if err := os.Mkdir(stateDir, 0o755); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	merged := map[string]string{}
	for key, value := range extraEnv {
		merged[key] = value
	}
	if sim != nil {
		encoded, err := json.Marshal(sim)
		if err != nil {
			t.Fatalf("marshal sim config: %v", err)
		}
		merged["IHR_SIM_JSON"] = string(encoded)
	}
	env := remoteAlphaIdentityHelperRulesEnv(fixture, stateDir, merged)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{fixture.scriptPath}, args...)...)
	cmd.Dir = fixture.repoRoot
	cmd.Env = env
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("helper script timed out: %v", ctx.Err())
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("start helper script: %v", err)
		}
	}
	result := remoteAlphaIdentityHelperRulesResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		exitCode: exitCode,
		runDir:   runDir,
		calls:    remoteAlphaIdentityHelperRulesReadLines(t, filepath.Join(stateDir, "calls.log")),
		simLog:   remoteAlphaIdentityHelperRulesReadLines(t, filepath.Join(stateDir, "sim.log")),
	}
	subprocessLines := remoteAlphaIdentityHelperRulesReadLines(t, filepath.Join(stateDir, "subprocess.log"))
	for _, line := range subprocessLines {
		var call remoteAlphaIdentityHelperRulesSubprocessCall
		if err := json.Unmarshal([]byte(line), &call); err != nil {
			t.Fatalf("decode subprocess log %q: %v", line, err)
		}
		result.subCalls = append(result.subCalls, call)
	}
	return result
}

func remoteAlphaIdentityHelperRulesArgs(
	fixture *remoteAlphaIdentityHelperRulesFixture,
	outputPath string,
	extra ...string,
) []string {
	args := []string{
		"--output", outputPath,
		"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
		"--spire-agent-socket-path", fixture.defaultAgentPath,
		"--spire-server-socket-path", fixture.defaultServerPath,
	}
	return append(args, extra...)
}

func remoteAlphaIdentityHelperRulesDecode(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("decode summary JSON: %v\n%s", err, data)
	}
	return payload
}

func remoteAlphaIdentityHelperRulesObject(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object in %#v", key, m)
	}
	return value
}

func remoteAlphaIdentityHelperRulesSlice(t *testing.T, m map[string]any, key string) []any {
	t.Helper()
	value, ok := m[key].([]any)
	if !ok {
		t.Fatalf("%s is not an array in %#v", key, m)
	}
	return value
}

func remoteAlphaIdentityHelperRulesString(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	value, ok := m[key].(string)
	if !ok {
		t.Fatalf("%s is not a string in %#v", key, m)
	}
	return value
}

func remoteAlphaIdentityHelperRulesStringList(t *testing.T, values []any) []string {
	t.Helper()
	result := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("array item is not a string: %#v", values)
		}
		result = append(result, text)
	}
	return result
}

func remoteAlphaIdentityHelperRulesStrings(t *testing.T, m map[string]any, key string) []string {
	t.Helper()
	return remoteAlphaIdentityHelperRulesStringList(t, remoteAlphaIdentityHelperRulesSlice(t, m, key))
}

func remoteAlphaIdentityHelperRulesJWT(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	spire := remoteAlphaIdentityHelperRulesObject(t, payload, "spire")
	fetch := remoteAlphaIdentityHelperRulesObject(t, spire, "fetch_smoke")
	return remoteAlphaIdentityHelperRulesObject(t, fetch, "jwt")
}

func remoteAlphaIdentityHelperRulesWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func remoteAlphaIdentityHelperRulesCurrentUser(t *testing.T) string {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	return current.Username
}

func remoteAlphaIdentityHelperRulesCurrentGroup(t *testing.T) string {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	group, err := user.LookupGroupId(current.Gid)
	if err != nil {
		t.Fatalf("lookup current group: %v", err)
	}
	return group.Name
}

func remoteAlphaIdentityHelperRulesSimBase() map[string]any {
	return map[string]any{
		"euid": 501,
	}
}

func remoteAlphaIdentityHelperRulesRootSim() map[string]any {
	return map[string]any{
		"euid": 0,
		"identity": map[string]any{
			"ds_present": true,
			"ds_uid":     501,
			"ds_gid":     20,
			"groups": []any{
				map[string]any{"name": "staff", "gid": 20, "members": []any{}},
				map[string]any{"name": "docker", "gid": 999, "members": []any{"alice"}},
			},
		},
		"socket_access": map[string]any{"501": false, "10000": false},
		"sudo_paths":    []any{},
	}
}

func TestRemoteAlphaRuntimeIdentityHelperRules(t *testing.T) {
	fixture := remoteAlphaIdentityHelperRulesNewFixture(t)

	t.Run("CommandLineHelpUnknownAndPythonCheck", func(t *testing.T) {
		t.Parallel()
		for _, flag := range []string{"--help", "-h"} {
			result := runRemoteAlphaIdentityHelperRules(t, fixture, []string{flag}, map[string]string{
				"PATH": fixture.noPythonBin,
			}, nil)
			if result.exitCode != 0 {
				t.Fatalf("%s exit code = %d, stderr: %s", flag, result.exitCode, result.stderr)
			}
			if result.stderr != "" {
				t.Fatalf("%s wrote stderr: %q", flag, result.stderr)
			}
			for _, required := range []string{
				"Usage:",
				"sudo scripts/remote_alpha_runtime_identity_helper_summary.sh",
				"--output <runtime-identity-helper-summary.json>",
				"--runtime-support-path </usr/local/bin/es-runtime-support>",
				"--spire-agent-socket-path </run/spire/sockets/agent.sock>",
				"--spire-server-socket-path </run/spire/server/private/api.sock>",
				"--workload-spiffe-id <spiffe://execution.internal/workload>",
				"--audience <vault>",
				"persist JWT-SVID bodies",
				"the SPIRE JWT fetch smoke",
			} {
				if !strings.Contains(result.stdout, required) {
					t.Fatalf("%s usage missing %q:\n%s", flag, required, result.stdout)
				}
			}
		}
		unknown := runRemoteAlphaIdentityHelperRules(t, fixture, []string{"--not-an-option"}, map[string]string{
			"PATH": fixture.noPythonBin,
		}, nil)
		if unknown.exitCode != 2 {
			t.Fatalf("unknown option exit code = %d, want 2, stderr: %s", unknown.exitCode, unknown.stderr)
		}
		if unknown.stdout != "" {
			t.Fatalf("unknown option wrote stdout: %q", unknown.stdout)
		}
		for _, required := range []string{"unknown argument: --not-an-option", "Usage:"} {
			if !strings.Contains(unknown.stderr, required) {
				t.Fatalf("unknown option stderr missing %q: %s", required, unknown.stderr)
			}
		}
		missing := runRemoteAlphaIdentityHelperRules(t, fixture, []string{"--dry-run"}, map[string]string{
			"PATH": fixture.noPythonBin,
		}, nil)
		if missing.exitCode != 1 {
			t.Fatalf("missing python3 exit code = %d, want 1, stderr: %s", missing.exitCode, missing.stderr)
		}
		if missing.stdout != "" {
			t.Fatalf("missing python3 wrote stdout: %q", missing.stdout)
		}
		if !strings.Contains(missing.stderr, "python3 is required") {
			t.Fatalf("missing python3 stderr missing message: %s", missing.stderr)
		}
		outputPath := filepath.Join(t.TempDir(), "summary.json")
		missingOutput := runRemoteAlphaIdentityHelperRules(t, fixture, []string{"--dry-run", "--output", outputPath}, map[string]string{
			"PATH": fixture.noPythonBin,
		}, nil)
		if missingOutput.exitCode != 1 {
			t.Fatalf("missing python3 with output exit code = %d", missingOutput.exitCode)
		}
		if _, err := os.Stat(outputPath); !os.IsNotExist(err) {
			t.Fatalf("missing python3 wrote output path: %v", err)
		}
		noValue := runRemoteAlphaIdentityHelperRules(t, fixture, []string{"--output"}, map[string]string{
			"PATH": fixture.noPythonBin,
		}, nil)
		if noValue.exitCode == 0 {
			t.Fatalf("option without value exited zero")
		}
	})

	t.Run("DryRunSkipsPrepareAndCheckOnlyMatches", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		dotted := base + string(os.PathSeparator) + "missing" + string(os.PathSeparator) + ".." +
			string(os.PathSeparator) + "summary.json"
		dry := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, dotted, "--dry-run"),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if dry.exitCode != 0 {
			t.Fatalf("dry-run with dotted output failed: %d\n%s%s", dry.exitCode, dry.stdout, dry.stderr)
		}
		if _, err := os.Stat(filepath.Join(base, "missing")); !os.IsNotExist(err) {
			t.Fatalf("dry-run created output directory: %v", err)
		}
		if _, err := os.Stat(dotted); !os.IsNotExist(err) {
			t.Fatalf("dry-run wrote dotted output: %v", err)
		}
		for _, call := range dry.calls {
			if strings.HasPrefix(call, "dirname ") {
				t.Fatalf("dry-run prepared output directory: %s", call)
			}
		}
		payload := remoteAlphaIdentityHelperRulesDecode(t, []byte(dry.stdout))
		if payload["mode"] != "dry_run" {
			t.Fatalf("dry-run mode = %v", payload["mode"])
		}
		checkOnly := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(base, "check-only.json"), "--check-only"),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if checkOnly.exitCode != 0 {
			t.Fatalf("check-only failed: %d\n%s%s", checkOnly.exitCode, checkOnly.stdout, checkOnly.stderr)
		}
		checkPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(checkOnly.stdout))
		if checkPayload["mode"] != "dry_run" {
			t.Fatalf("check-only mode = %v", checkPayload["mode"])
		}
		checkFetch := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, checkPayload, "spire"), "fetch_smoke")
		checkJWT := remoteAlphaIdentityHelperRulesObject(t, checkFetch, "jwt")
		if checkJWT["reason"] != "dry_run_skips_jwt_svid_fetch" {
			t.Fatalf("check-only fetch reason = %v", checkJWT["reason"])
		}
		if _, err := os.Stat(filepath.Join(base, "check-only.json")); !os.IsNotExist(err) {
			t.Fatalf("check-only wrote output: %v", err)
		}
	})

	t.Run("DefaultAndOverriddenPathsAndOptions", func(t *testing.T) {
		t.Parallel()
		defaultRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if defaultRun.exitCode != 0 {
			t.Fatalf("default dry-run failed: %d\n%s%s", defaultRun.exitCode, defaultRun.stdout, defaultRun.stderr)
		}
		defaultPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(defaultRun.stdout))
		defaultSpire := remoteAlphaIdentityHelperRulesObject(t, defaultPayload, "spire")
		if defaultSpire["workload_spiffe_id"] != "spiffe://execution.internal/workload" {
			t.Fatalf("default workload id = %v", defaultSpire["workload_spiffe_id"])
		}
		if defaultSpire["trust_domain"] != "execution.internal" {
			t.Fatalf("default trust domain = %v", defaultSpire["trust_domain"])
		}
		defaultSocket := remoteAlphaIdentityHelperRulesObject(t, defaultSpire, "workload_api_socket")
		if defaultSocket["path"] != "/run/spire/sockets/agent.sock" {
			t.Fatalf("default agent socket path = %v", defaultSocket["path"])
		}
		defaultHelper := remoteAlphaIdentityHelperRulesObject(t, defaultPayload, "helper_binary")
		if defaultHelper["path"] != "/usr/local/bin/es-runtime-support" {
			t.Fatalf("default runtime support path = %v", defaultHelper["path"])
		}
		var agentHealthCall string
		var serverHealthCall string
		var entryCall string
		for _, call := range defaultRun.calls {
			if strings.HasPrefix(call, "spire-agent healthcheck ") {
				agentHealthCall = call
			}
			if strings.HasPrefix(call, "spire-server healthcheck ") {
				serverHealthCall = call
			}
			if strings.HasPrefix(call, "spire-server entry show ") {
				entryCall = call
			}
		}
		if agentHealthCall != "spire-agent healthcheck -socketPath /run/spire/sockets/agent.sock" {
			t.Fatalf("default agent healthcheck call = %q", agentHealthCall)
		}
		wantServer := "spire-server healthcheck -socketPath /run/spire/server/private/api.sock"
		if serverHealthCall != wantServer {
			t.Fatalf("default server healthcheck call = %q", serverHealthCall)
		}
		wantEntry := "spire-server entry show -spiffeID spiffe://execution.internal/workload -socketPath /run/spire/server/private/api.sock"
		if entryCall != wantEntry {
			t.Fatalf("default registration call = %q", entryCall)
		}
		envPath := filepath.Join(t.TempDir(), "from-env.json")
		cliPath := filepath.Join(t.TempDir(), "from-cli.json")
		envOutput := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
		}, map[string]string{
			"IHR_DIRNAME_FAIL": "1",
			"REMOTE_ALPHA_RUNTIME_IDENTITY_HELPER_SUMMARY_PATH": envPath,
		}, remoteAlphaIdentityHelperRulesSimBase())
		if envOutput.exitCode != 1 {
			t.Fatalf("env output preparation failure exit code = %d, want 1", envOutput.exitCode)
		}
		if !slices.Contains(envOutput.calls, "dirname "+envPath) {
			t.Fatalf("env output path not passed to dirname: %v", envOutput.calls)
		}
		cliOutput := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--output", cliPath,
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
		}, map[string]string{
			"IHR_DIRNAME_FAIL": "1",
			"REMOTE_ALPHA_RUNTIME_IDENTITY_HELPER_SUMMARY_PATH": envPath,
		}, remoteAlphaIdentityHelperRulesSimBase())
		if cliOutput.exitCode != 1 {
			t.Fatalf("cli output preparation failure exit code = %d, want 1", cliOutput.exitCode)
		}
		if !slices.Contains(cliOutput.calls, "dirname "+cliPath) {
			t.Fatalf("cli output path not passed to dirname: %v", cliOutput.calls)
		}
		defaultOutput := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
		}, map[string]string{
			"IHR_DIRNAME_FAIL": "1",
		}, remoteAlphaIdentityHelperRulesSimBase())
		if defaultOutput.exitCode != 1 {
			t.Fatalf("default output preparation failure exit code = %d, want 1", defaultOutput.exitCode)
		}
		wantDefault := "dirname /var/tmp/execution-substrate-remote-alpha/runtime-identity-helper-summary.json"
		if !slices.Contains(defaultOutput.calls, wantDefault) {
			t.Fatalf("default output path not passed to dirname: %v", defaultOutput.calls)
		}
		customRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", filepath.Join(t.TempDir(), "custom-agent.sock"),
			"--spire-server-socket-path", filepath.Join(t.TempDir(), "custom-server.sock"),
			"--workload-spiffe-id", "spiffe://custom.test/team/workload",
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if customRun.exitCode != 0 {
			t.Fatalf("custom flags dry-run failed: %d\n%s%s", customRun.exitCode, customRun.stdout, customRun.stderr)
		}
		customPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(customRun.stdout))
		customSpire := remoteAlphaIdentityHelperRulesObject(t, customPayload, "spire")
		if customSpire["workload_spiffe_id"] != "spiffe://custom.test/team/workload" {
			t.Fatalf("custom workload id = %v", customSpire["workload_spiffe_id"])
		}
		if customSpire["trust_domain"] != "custom.test" {
			t.Fatalf("custom trust domain = %v", customSpire["trust_domain"])
		}
		customSocket := remoteAlphaIdentityHelperRulesObject(t, customSpire, "workload_api_socket")
		if !strings.HasSuffix(customSocket["path"].(string), "custom-agent.sock") {
			t.Fatalf("custom agent socket path = %v", customSocket["path"])
		}
		foundCustomServer := false
		for _, call := range customRun.calls {
			if strings.HasPrefix(call, "spire-server healthcheck ") && strings.HasSuffix(call, "custom-server.sock") {
				foundCustomServer = true
			}
		}
		if !foundCustomServer {
			t.Fatalf("custom server socket not used: %v", customRun.calls)
		}
	})

	t.Run("DryRunPayloadFormatAndDates", func(t *testing.T) {
		t.Parallel()
		outputPath := filepath.Join(t.TempDir(), "compact.json")
		compact := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, outputPath, "--dry-run"),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if compact.exitCode != 0 {
			t.Fatalf("compact dry-run failed: %d\n%s%s", compact.exitCode, compact.stdout, compact.stderr)
		}
		if compact.stderr != "" {
			t.Fatalf("compact dry-run wrote stderr: %q", compact.stderr)
		}
		if !strings.HasSuffix(compact.stdout, "\n") || strings.HasSuffix(compact.stdout, "\n\n") {
			t.Fatalf("compact output does not end with exactly one newline: %q", compact.stdout[len(compact.stdout)-4:])
		}
		body := strings.TrimSuffix(compact.stdout, "\n")
		if strings.Contains(body, "\n") {
			t.Fatalf("compact output has multiple lines: %s", compact.stdout)
		}
		if !strings.HasPrefix(compact.stdout, `{"checked_at":`) {
			t.Fatalf("compact output keys are not sorted: %s", compact.stdout[:min(80, len(compact.stdout))])
		}
		payload := remoteAlphaIdentityHelperRulesDecode(t, []byte(compact.stdout))
		if payload["schema"] != "execution-substrate.remote-runtime-identity-helper-summary.v1alpha1" {
			t.Fatalf("schema = %v", payload["schema"])
		}
		if payload["mode"] != "dry_run" || payload["overall_status"] != "dry_run" {
			t.Fatalf("dry-run mode/status = %v/%v", payload["mode"], payload["overall_status"])
		}
		if payload["runtime_identity_helper_local_fetch"] != "not_proven" {
			t.Fatalf("dry-run local fetch = %v", payload["runtime_identity_helper_local_fetch"])
		}
		generated := remoteAlphaIdentityHelperRulesString(t, payload, "generated_at")
		checked := remoteAlphaIdentityHelperRulesString(t, payload, "checked_at")
		if generated != checked {
			t.Fatalf("generated_at %q != checked_at %q", generated, checked)
		}
		if !strings.HasSuffix(generated, "Z") || strings.Contains(generated, ".") {
			t.Fatalf("timestamp format is wrong: %q", generated)
		}
		if _, err := time.Parse(time.RFC3339, generated); err != nil {
			t.Fatalf("timestamp is not RFC3339: %v", err)
		}
		host := remoteAlphaIdentityHelperRulesObject(t, payload, "host")
		hostname, err := os.Hostname()
		if err != nil {
			t.Fatalf("hostname: %v", err)
		}
		if host["hostname"] != hostname {
			t.Fatalf("hostname = %v, want %s", host["hostname"], hostname)
		}
		if host["effective_user"] != remoteAlphaIdentityHelperRulesCurrentUser(t) {
			t.Fatalf("effective_user = %v", host["effective_user"])
		}
		if host["effective_uid"] != float64(501) {
			t.Fatalf("effective_uid = %v, want 501", host["effective_uid"])
		}
		wantReadiness := []string{
			"submit_ready",
			"runtime_profile_ready",
			"control_plane_proof",
			"vault_readiness",
		}
		if got := remoteAlphaIdentityHelperRulesStrings(t, payload, "readiness_not_claimed"); !slices.Equal(got, wantReadiness) {
			t.Fatalf("readiness_not_claimed = %v", got)
		}
		wantLabels := []string{
			"evidence_only",
			"not_cp_run_control",
			"not_es_submit_authority",
			"not_runtime_profile_readiness",
			"not_milestone_3_proof",
			"not_production_readiness",
		}
		if got := remoteAlphaIdentityHelperRulesStrings(t, payload, "non_authority_labels"); !slices.Equal(got, wantLabels) {
			t.Fatalf("non_authority_labels = %v", got)
		}
		redaction := remoteAlphaIdentityHelperRulesObject(t, payload, "redaction")
		wantRedactionKeys := []string{"jwt_svid_bodies", "x509_svid_bodies", "private_keys", "vault_tokens", "api_keys", "raw_prompts"}
		if len(redaction) != len(wantRedactionKeys) {
			t.Fatalf("redaction keys = %#v", redaction)
		}
		for _, key := range wantRedactionKeys {
			if redaction[key] != "not_recorded" {
				t.Fatalf("redaction %s = %v", key, redaction[key])
			}
		}
		wantReasons := []string{
			"helper_local_jwt_fetch_not_proven",
			"ds_raw_spire_socket_access_not_proven_absent",
			"uid_10000_raw_spire_socket_access_not_proven_absent",
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, payload, "reasons")
		if !slices.Equal(got, wantReasons) {
			t.Fatalf("baseline reasons = %v, want %v", got, wantReasons)
		}
		fetch := remoteAlphaIdentityHelperRulesJWT(t, payload)
		if fetch["status"] != "not_proven" || fetch["reason"] != "dry_run_skips_jwt_svid_fetch" || fetch["output_discarded"] != true {
			t.Fatalf("dry-run fetch payload = %v", fetch)
		}
		health := remoteAlphaIdentityHelperRulesObject(t, payload, "health")
		if health["spire_server_health"] != true || health["spire_agent_health"] != true ||
			health["spire_server_active"] != "active" || health["spire_agent_active"] != "active" ||
			health["docker_active"] != "active" || health["nomad_active"] != "active" ||
			health["nomad_node_ready"] != true {
			t.Fatalf("baseline health mapping = %v", health)
		}
		spire := remoteAlphaIdentityHelperRulesObject(t, payload, "spire")
		if spire["trust_domain"] != "execution.internal" || spire["workload_spiffe_id"] != "spiffe://execution.internal/workload" {
			t.Fatalf("baseline spire identity = %v", spire)
		}
		spireServerHealth := remoteAlphaIdentityHelperRulesObject(t, spire, "server_healthcheck")
		if spireServerHealth["status"] != "pass" || spireServerHealth["detail"] != "Server is healthy." || spireServerHealth["returncode"] != float64(0) {
			t.Fatalf("baseline server healthcheck = %v", spireServerHealth)
		}
		spireAgentHealth := remoteAlphaIdentityHelperRulesObject(t, spire, "agent_healthcheck")
		if spireAgentHealth["status"] != "pass" || spireAgentHealth["detail"] != "Agent is healthy." || spireAgentHealth["returncode"] != float64(0) {
			t.Fatalf("baseline agent healthcheck = %v", spireAgentHealth)
		}
		registration := remoteAlphaIdentityHelperRulesObject(t, spire, "registration")
		if registration["status"] != "pass" || registration["command_status"] != "pass" ||
			registration["spiffe_id"] != "spiffe://execution.internal/workload" ||
			registration["alpha_root_selectors_present"] != true {
			t.Fatalf("baseline registration = %v", registration)
		}
		helper := remoteAlphaIdentityHelperRulesObject(t, payload, "helper_binary")
		helperScriptPath := filepath.Join(fixture.binDir, "es-runtime-support")
		helperData, err := os.ReadFile(helperScriptPath)
		if err != nil {
			t.Fatalf("read helper stand-in: %v", err)
		}
		digest := sha256.Sum256(helperData)
		if helper["path"] != helperScriptPath || helper["exists"] != true || helper["executable"] != true ||
			helper["is_socket"] != false || helper["mode"] != "-rwxr-xr-x" ||
			helper["size_bytes"] != float64(len(helperData)) || helper["sha256"] != hex.EncodeToString(digest[:]) ||
			helper["status"] != "pass" {
			t.Fatalf("baseline helper metadata = %v", helper)
		}
		if got, ok := helper["help_excerpt"].([]any); !ok || len(got) != 1 || got[0] != "usage: es-runtime-support <supervisor|helper|exec-workload> [...]" {
			t.Fatalf("baseline helper help_excerpt = %#v", helper["help_excerpt"])
		}
		if helper["owner"] != remoteAlphaIdentityHelperRulesCurrentUser(t) || helper["group"] != remoteAlphaIdentityHelperRulesCurrentGroup(t) {
			t.Fatalf("baseline helper owner/group = %v/%v", helper["owner"], helper["group"])
		}
		prettyOutput := filepath.Join(t.TempDir(), "pretty.json")
		pretty := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, prettyOutput, "--dry-run", "--pretty"),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if pretty.exitCode != 0 {
			t.Fatalf("pretty dry-run failed: %d\n%s%s", pretty.exitCode, pretty.stdout, pretty.stderr)
		}
		if !strings.HasPrefix(pretty.stdout, "{\n  \"checked_at\": ") {
			t.Fatalf("pretty output is not sorted two-space indented JSON: %s", pretty.stdout[:min(100, len(pretty.stdout))])
		}
		if strings.Count(strings.TrimSuffix(pretty.stdout, "\n"), "\n") < 5 {
			t.Fatalf("pretty output does not have indented lines: %s", pretty.stdout)
		}
		remoteAlphaIdentityHelperRulesDecode(t, []byte(pretty.stdout))
	})

	t.Run("NonDryRunWritesSummaryAtomicallyAndExitsOne", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		outputPath := filepath.Join(dir, "runtime-identity-summary.json")
		remoteAlphaIdentityHelperRulesWriteFile(t, outputPath, []byte("old summary\n"), 0o600)
		result := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, outputPath),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if result.exitCode != 1 {
			t.Fatalf("failing generate exit code = %d, want 1\n%s%s", result.exitCode, result.stdout, result.stderr)
		}
		if !strings.Contains(result.stdout, "wrote "+outputPath) {
			t.Fatalf("generate stdout does not name output path: %q", result.stdout)
		}
		if !strings.Contains(result.stderr, "did not pass all checks") {
			t.Fatalf("generate stderr missing failure message: %q", result.stderr)
		}
		if strings.Contains(result.stdout, `"schema"`) {
			t.Fatalf("generate dumped summary JSON to stdout: %q", result.stdout)
		}
		info, err := os.Lstat(outputPath)
		if err != nil {
			t.Fatalf("stat output: %v", err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("output mode = %o, want 644", info.Mode().Perm())
		}
		if owner := info.Sys().(*syscall.Stat_t).Uid; int(owner) != os.Geteuid() {
			t.Fatalf("output owner = %d, want %d", owner, os.Geteuid())
		}
		data, err := os.ReadFile(outputPath)
		if err != nil {
			t.Fatalf("read output: %v", err)
		}
		if string(data) == "old summary\n" {
			t.Fatalf("old summary was not replaced")
		}
		if !strings.HasSuffix(string(data), "\n") || strings.HasSuffix(string(data), "\n\n") {
			t.Fatalf("summary file does not end with one newline")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read output dir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != filepath.Base(outputPath) {
			t.Fatalf("output dir holds leftover files: %v", entries)
		}
		payload := remoteAlphaIdentityHelperRulesDecode(t, data)
		if payload["mode"] != "generate" || payload["overall_status"] != "fail" {
			t.Fatalf("generate mode/status = %v/%v", payload["mode"], payload["overall_status"])
		}
		wantReasons := []string{
			"helper_local_jwt_fetch_not_proven",
			"ds_raw_spire_socket_access_not_proven_absent",
			"uid_10000_raw_spire_socket_access_not_proven_absent",
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, payload, "reasons")
		if !slices.Equal(got, wantReasons) {
			t.Fatalf("generate reasons = %v, want %v", got, wantReasons)
		}
		if payload["runtime_identity_helper_local_fetch"] != "not_proven" {
			t.Fatalf("generate local fetch = %v", payload["runtime_identity_helper_local_fetch"])
		}
		createdParent := filepath.Join(t.TempDir(), "new-parent")
		createdOutput := filepath.Join(createdParent, "summary.json")
		created := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, createdOutput),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if created.exitCode != 1 {
			t.Fatalf("generate into new parent exit code = %d", created.exitCode)
		}
		parentInfo, err := os.Lstat(createdParent)
		if err != nil {
			t.Fatalf("stat created parent: %v", err)
		}
		if parentInfo.Mode().Perm() != 0o700 {
			t.Fatalf("created parent mode = %o, want 700", parentInfo.Mode().Perm())
		}
	})

	t.Run("FailedReplaceReportsErrorAndKeepsOldSummary", func(t *testing.T) {
		t.Parallel()
		outputPath := filepath.Join(t.TempDir(), "runtime-identity-summary.json")
		oldData := []byte("old summary bytes\n")
		remoteAlphaIdentityHelperRulesWriteFile(t, outputPath, oldData, 0o600)
		sim := remoteAlphaIdentityHelperRulesSimBase()
		sim["replace_fail_target"] = outputPath
		result := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, outputPath),
			map[string]string{}, sim)
		if result.exitCode != 1 || result.stdout != "" ||
			!strings.Contains(result.stderr, "OSError") ||
			!strings.Contains(result.stderr, "simulated replace failure") {
			t.Fatalf("failed replace exit=%d stdout=%q stderr:\n%s", result.exitCode, result.stdout, result.stderr)
		}
		data, err := os.ReadFile(outputPath)
		if err != nil {
			t.Fatalf("read old summary: %v", err)
		}
		if !bytes.Equal(data, oldData) {
			t.Fatalf("old summary bytes changed: %q", data)
		}
		info, err := os.Lstat(outputPath)
		if err != nil {
			t.Fatalf("lstat old summary: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("old summary mode = %o, want 600", info.Mode().Perm())
		}
	})

	t.Run("NonASCIIOutputIsWrittenAsUTF8", func(t *testing.T) {
		t.Parallel()
		outputPath := filepath.Join(t.TempDir(), "unicode.json")
		result := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, outputPath),
			map[string]string{"IHR_AGENT_HEALTH_STDOUT": "healthy caf\u00e9"},
			remoteAlphaIdentityHelperRulesSimBase())
		if result.exitCode != 1 {
			t.Fatalf("unicode generate exit code = %d\n%s%s", result.exitCode, result.stdout, result.stderr)
		}
		data, err := os.ReadFile(outputPath)
		if err != nil {
			t.Fatalf("read unicode summary: %v", err)
		}
		payload := remoteAlphaIdentityHelperRulesDecode(t, data)
		spire := remoteAlphaIdentityHelperRulesObject(t, payload, "spire")
		health := remoteAlphaIdentityHelperRulesObject(t, spire, "agent_healthcheck")
		if health["detail"] != "healthy caf\u00e9" {
			t.Fatalf("unicode detail = %v", health["detail"])
		}
	})

	t.Run("HelperBinaryRules", func(t *testing.T) {
		t.Parallel()
		missingPath := filepath.Join(t.TempDir(), "missing-runtime-support")
		missing := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "missing.json"),
			"--runtime-support-path", missingPath,
			"--spire-agent-socket-path", fixture.defaultAgentPath,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if missing.exitCode != 0 {
			t.Fatalf("missing helper dry-run failed: %d\n%s%s", missing.exitCode, missing.stdout, missing.stderr)
		}
		missingPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(missing.stdout))
		helper := remoteAlphaIdentityHelperRulesObject(t, missingPayload, "helper_binary")
		if helper["path"] != missingPath || helper["exists"] != false || helper["executable"] != false ||
			helper["is_socket"] != false || helper["mode"] != "" || helper["size_bytes"] != nil ||
			helper["sha256"] != "" || helper["status"] != "fail" || helper["error"] == "" {
			t.Fatalf("missing helper payload = %v", helper)
		}
		if excerpt, ok := helper["help_excerpt"].([]any); !ok || len(excerpt) != 0 {
			t.Fatalf("missing helper help_excerpt = %#v", helper["help_excerpt"])
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, missingPayload, "reasons")
		if !slices.Contains(got, "runtime_support_binary_missing_or_not_executable") {
			t.Fatalf("missing helper reasons = %v", got)
		}
		nonExecPath := filepath.Join(t.TempDir(), "not-executable")
		marker := filepath.Join(t.TempDir(), "ran-marker")
		remoteAlphaIdentityHelperRulesWriteFile(t, nonExecPath, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o654)
		nonExec := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "nonexec.json"),
			"--runtime-support-path", nonExecPath,
			"--spire-agent-socket-path", fixture.defaultAgentPath,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if nonExec.exitCode != 0 {
			t.Fatalf("non-executable helper dry-run failed: %d\n%s%s", nonExec.exitCode, nonExec.stdout, nonExec.stderr)
		}
		nonExecPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(nonExec.stdout))
		nonExecHelper := remoteAlphaIdentityHelperRulesObject(t, nonExecPayload, "helper_binary")
		if nonExecHelper["exists"] != true || nonExecHelper["executable"] != false ||
			nonExecHelper["mode"] != "-rw-r-xr--" || nonExecHelper["status"] != "fail" ||
			nonExecHelper["path"] != nonExecPath {
			t.Fatalf("non-executable helper payload = %v", nonExecHelper)
		}
		if excerpt, ok := nonExecHelper["help_excerpt"].([]any); !ok || len(excerpt) != 0 {
			t.Fatalf("non-executable helper help_excerpt = %#v", nonExecHelper["help_excerpt"])
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("non-executable helper was run: %v", err)
		}
		reasonGone := remoteAlphaIdentityHelperRulesStrings(t, nonExecPayload, "reasons")
		if !slices.Contains(reasonGone, "runtime_support_binary_missing_or_not_executable") {
			t.Fatalf("non-executable helper reasons = %v", reasonGone)
		}
		multi := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "multi.json"), "--dry-run"),
			map[string]string{
				"IHR_RUNTIME_STDOUT": "first line\nsecond line\n",
				"IHR_RUNTIME_STDERR": "usage line\n",
				"IHR_RUNTIME_EXIT":   "7",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if multi.exitCode != 0 {
			t.Fatalf("helper multi-line dry-run failed: %d\n%s%s", multi.exitCode, multi.stdout, multi.stderr)
		}
		multiPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(multi.stdout))
		multiHelper := remoteAlphaIdentityHelperRulesObject(t, multiPayload, "helper_binary")
		helperData, err := os.ReadFile(filepath.Join(fixture.binDir, "es-runtime-support"))
		if err != nil {
			t.Fatalf("read helper script: %v", err)
		}
		digest := sha256.Sum256(helperData)
		if multiHelper["status"] != "pass" || multiHelper["executable"] != true ||
			multiHelper["size_bytes"] != float64(len(helperData)) ||
			multiHelper["sha256"] != hex.EncodeToString(digest[:]) ||
			multiHelper["owner"] != remoteAlphaIdentityHelperRulesCurrentUser(t) ||
			multiHelper["group"] != remoteAlphaIdentityHelperRulesCurrentGroup(t) {
			t.Fatalf("multi-line helper payload = %v", multiHelper)
		}
		if excerpt, ok := multiHelper["help_excerpt"].([]any); !ok || len(excerpt) != 1 || excerpt[0] != "first line" {
			t.Fatalf("multi-line helper help_excerpt = %#v", multiHelper["help_excerpt"])
		}
		empty := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "empty.json"), "--dry-run"),
			map[string]string{
				"IHR_RUNTIME_STDOUT": "",
				"IHR_RUNTIME_STDERR": "",
				"IHR_RUNTIME_EXIT":   "0",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if empty.exitCode != 0 {
			t.Fatalf("empty helper output dry-run failed: %d\n%s%s", empty.exitCode, empty.stdout, empty.stderr)
		}
		emptyHelper := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(empty.stdout)), "helper_binary")
		if excerpt, ok := emptyHelper["help_excerpt"].([]any); !ok || len(excerpt) != 0 {
			t.Fatalf("empty helper help_excerpt = %#v", emptyHelper["help_excerpt"])
		}
	})

	t.Run("StatPayloadRegularSocketDirectorySymlinkAndErrors", func(t *testing.T) {
		t.Parallel()
		bigPath := filepath.Join(t.TempDir(), "big.bin")
		chunk := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
		bigData := bytes.Repeat(chunk, 2)
		bigData = append(bigData, chunk[:1000]...)
		remoteAlphaIdentityHelperRulesWriteFile(t, bigPath, bigData, 0o744)
		bigDigest := sha256.Sum256(bigData)
		bigRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "big.json"),
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", bigPath,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if bigRun.exitCode != 0 {
			t.Fatalf("big stat dry-run failed: %d\n%s%s", bigRun.exitCode, bigRun.stdout, bigRun.stderr)
		}
		bigPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(bigRun.stdout))
		bigSocket := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, bigPayload, "spire"), "workload_api_socket")
		if bigSocket["path"] != bigPath || bigSocket["exists"] != true || bigSocket["is_socket"] != false ||
			bigSocket["executable"] != true || bigSocket["mode"] != "-rwxr--r--" ||
			bigSocket["size_bytes"] != float64(len(bigData)) ||
			bigSocket["sha256"] != hex.EncodeToString(bigDigest[:]) ||
			bigSocket["owner"] != remoteAlphaIdentityHelperRulesCurrentUser(t) ||
			bigSocket["group"] != remoteAlphaIdentityHelperRulesCurrentGroup(t) {
			t.Fatalf("big regular stat payload = %v", bigSocket)
		}
		if _, present := bigSocket["sha256_error"]; present {
			t.Fatalf("big regular stat has sha256_error: %v", bigSocket)
		}
		socketDir, err := os.MkdirTemp("/tmp", "ihs-socket-")
		if err != nil {
			t.Fatalf("mkdir short socket dir: %v", err)
		}
		listener, err := net.Listen("unix", filepath.Join(socketDir, "spire.sock"))
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		t.Cleanup(func() {
			if err := listener.Close(); err != nil {
				t.Errorf("close unix listener: %v", err)
			}
			if err := os.RemoveAll(socketDir); err != nil {
				t.Errorf("remove socket dir: %v", err)
			}
		})
		socketPath := listener.Addr().String()
		socketInfo, err := os.Lstat(socketPath)
		if err != nil {
			t.Fatalf("lstat socket: %v", err)
		}
		socketRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "socket.json"),
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", socketPath,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if socketRun.exitCode != 0 {
			t.Fatalf("socket stat dry-run failed: %d\n%s%s", socketRun.exitCode, socketRun.stdout, socketRun.stderr)
		}
		socketPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(socketRun.stdout))
		socketStat := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, socketPayload, "spire"), "workload_api_socket")
		if socketStat["is_socket"] != true || !strings.HasPrefix(remoteAlphaIdentityHelperRulesString(t, socketStat, "mode"), "s") ||
			socketStat["sha256"] != "" || socketStat["size_bytes"] != float64(socketInfo.Size()) {
			t.Fatalf("socket stat payload = %v", socketStat)
		}
		if _, present := socketStat["sha256_error"]; present {
			t.Fatalf("socket stat has sha256_error: %v", socketStat)
		}
		dirPath := t.TempDir()
		dirInfo, err := os.Lstat(dirPath)
		if err != nil {
			t.Fatalf("lstat dir: %v", err)
		}
		dirRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "dir.json"),
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", dirPath,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if dirRun.exitCode != 0 {
			t.Fatalf("dir stat dry-run failed: %d\n%s%s", dirRun.exitCode, dirRun.stdout, dirRun.stderr)
		}
		dirPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(dirRun.stdout))
		dirStat := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, dirPayload, "spire"), "workload_api_socket")
		if dirStat["is_socket"] != false || !strings.HasPrefix(remoteAlphaIdentityHelperRulesString(t, dirStat, "mode"), "d") ||
			dirStat["sha256"] != "" || dirStat["size_bytes"] != float64(dirInfo.Size()) {
			t.Fatalf("directory stat payload = %v", dirStat)
		}
		if _, present := dirStat["sha256_error"]; present {
			t.Fatalf("directory stat has sha256_error: %v", dirStat)
		}
		target := filepath.Join(t.TempDir(), "target")
		remoteAlphaIdentityHelperRulesWriteFile(t, target, []byte("target data"), 0o644)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		linkInfo, err := os.Lstat(link)
		if err != nil {
			t.Fatalf("lstat symlink: %v", err)
		}
		linkRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "link.json"),
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", link,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if linkRun.exitCode != 0 {
			t.Fatalf("symlink stat dry-run failed: %d\n%s%s", linkRun.exitCode, linkRun.stdout, linkRun.stderr)
		}
		linkPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(linkRun.stdout))
		linkStat := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, linkPayload, "spire"), "workload_api_socket")
		if linkStat["is_socket"] != false || !strings.HasPrefix(remoteAlphaIdentityHelperRulesString(t, linkStat, "mode"), "l") ||
			linkStat["sha256"] != "" || linkStat["size_bytes"] != float64(linkInfo.Size()) {
			t.Fatalf("symlink stat payload = %v", linkStat)
		}
		longMissing := filepath.Join(t.TempDir(), "missing-"+strings.Repeat("x", 300))
		longRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "long.json"),
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", longMissing,
			"--spire-server-socket-path", fixture.defaultServerPath,
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if longRun.exitCode != 0 {
			t.Fatalf("long missing stat dry-run failed: %d\n%s%s", longRun.exitCode, longRun.stdout, longRun.stderr)
		}
		longPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(longRun.stdout))
		longStat := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, longPayload, "spire"), "workload_api_socket")
		longError := remoteAlphaIdentityHelperRulesString(t, longStat, "error")
		if longStat["exists"] != false || len(longError) > 240 || !strings.HasSuffix(longError, "...") {
			t.Fatalf("long missing stat payload = %v", longStat)
		}
		if os.Geteuid() != 0 {
			unreadable := filepath.Join(t.TempDir(), "unreadable")
			remoteAlphaIdentityHelperRulesWriteFile(t, unreadable, []byte("secret data"), 0o000)
			unreadableRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
				"--dry-run",
				"--output", filepath.Join(t.TempDir(), "unreadable.json"),
				"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
				"--spire-agent-socket-path", unreadable,
				"--spire-server-socket-path", fixture.defaultServerPath,
			}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
			if unreadableRun.exitCode != 0 {
				t.Fatalf("unreadable stat dry-run failed: %d\n%s%s", unreadableRun.exitCode, unreadableRun.stdout, unreadableRun.stderr)
			}
			unreadablePayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(unreadableRun.stdout))
			unreadableStat := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, unreadablePayload, "spire"), "workload_api_socket")
			if unreadableStat["sha256"] != "" || unreadableStat["sha256_error"] == "" {
				t.Fatalf("unreadable stat payload = %v", unreadableStat)
			}
			blockedDir := filepath.Join(t.TempDir(), "blocked")
			if err := os.Mkdir(blockedDir, 0o000); err != nil {
				t.Fatalf("mkdir blocked: %v", err)
			}
			t.Cleanup(func() {
				if err := os.Chmod(blockedDir, 0o700); err != nil {
					t.Errorf("restore blocked dir mode: %v", err)
				}
			})
			blockedRun := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
				"--dry-run",
				"--output", filepath.Join(t.TempDir(), "blocked.json"),
				"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
				"--spire-agent-socket-path", filepath.Join(blockedDir, "sock"),
				"--spire-server-socket-path", fixture.defaultServerPath,
			}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
			if blockedRun.exitCode != 0 {
				t.Fatalf("blocked stat dry-run failed: %d\n%s%s", blockedRun.exitCode, blockedRun.stdout, blockedRun.stderr)
			}
			blockedPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(blockedRun.stdout))
			blockedStat := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, blockedPayload, "spire"), "workload_api_socket")
			if blockedStat["exists"] != false || blockedStat["error"] == "" {
				t.Fatalf("blocked stat payload = %v", blockedStat)
			}
		}
	})

	t.Run("RedactionAndValidateRefusal", func(t *testing.T) {
		t.Parallel()
		patternRuns := []struct {
			name    string
			output  string
			secrets []string
		}{
			{
				name:    "jwt",
				output:  "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln end",
				secrets: []string{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"},
			},
			{
				name:    "prefixed",
				output:  "a hvs.abcdefghijklmnop b s.abcdefghijklmnop c b.abcdefghijklmnop d",
				secrets: []string{"hvs.abcdefghijklmnop", "s.abcdefghijklmnop", "b.abcdefghijklmnop"},
			},
			{
				name:    "sk",
				output:  "key sk-1234567890abcdefghij end",
				secrets: []string{"sk-1234567890abcdefghij"},
			},
			{
				name:    "pem",
				output:  "one -----BEGIN PRIVATE KEY----- two -----BEGIN RSA PRIVATE KEY----- end",
				secrets: []string{"-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----"},
			},
			{
				name:    "unseal",
				output:  "a Unseal Key: abcdefgh b ROOT_TOKEN=ijklmnop c client-token : qrstuvwx d",
				secrets: []string{"Unseal Key: abcdefgh", "ROOT_TOKEN=ijklmnop", "client-token : qrstuvwx"},
			},
			{
				name:    "api",
				output:  "a api_key=abcdefgh b Credential: ijklmnop c raw-secret-payload=qrstuvwx d",
				secrets: []string{"api_key=abcdefgh", "Credential: ijklmnop", "raw-secret-payload=qrstuvwx"},
			},
		}
		for _, tc := range patternRuns {
			t.Run("Redact/"+tc.name, func(t *testing.T) {
				result := runRemoteAlphaIdentityHelperRules(t, fixture,
					remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "redacted.json"), "--dry-run"),
					map[string]string{"IHR_AGENT_HEALTH_STDOUT": tc.output},
					remoteAlphaIdentityHelperRulesSimBase())
				if result.exitCode != 0 {
					t.Fatalf("redaction dry-run failed: %d\n%s%s", result.exitCode, result.stdout, result.stderr)
				}
				if !strings.Contains(result.stdout, "<redacted>") {
					t.Fatalf("redacted output missing marker: %s", result.stdout)
				}
				for _, secret := range tc.secrets {
					if strings.Contains(result.stdout, secret) {
						t.Fatalf("output contains raw secret %q: %s", secret, result.stdout)
					}
				}
			})
		}
		t.Run("Redact/Stderr", func(t *testing.T) {
			result := runRemoteAlphaIdentityHelperRules(t, fixture,
				remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "stderr.json"), "--dry-run"),
				map[string]string{
					"IHR_AGENT_HEALTH_STDOUT": "",
					"IHR_AGENT_HEALTH_STDERR": "warn sk-1234567890abcdefghij end\n",
					"IHR_AGENT_HEALTH_EXIT":   "1",
				},
				remoteAlphaIdentityHelperRulesSimBase())
			if result.exitCode != 0 {
				t.Fatalf("stderr redaction dry-run failed: %d\n%s%s", result.exitCode, result.stdout, result.stderr)
			}
			if strings.Contains(result.stdout, "sk-1234567890abcdefghij") || !strings.Contains(result.stdout, "<redacted>") {
				t.Fatalf("stderr secret not redacted: %s", result.stdout)
			}
		})
		refusalSamples := []struct {
			name   string
			secret string
		}{
			{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"},
			{"prefixed", "hvs.abcdefghijklmnop"},
			{"sk", "sk-1234567890abcdefghij"},
			{"pem", "-----BEGIN PRIVATE KEY-----"},
			{"unseal", "root_token=abcdefgh"},
			{"api", "api_key=abcdefgh"},
		}
		for _, tc := range refusalSamples {
			t.Run("Refuse/"+tc.name, func(t *testing.T) {
				secretPath := filepath.Join(t.TempDir(), tc.secret)
				result := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
					"--dry-run",
					"--output", filepath.Join(t.TempDir(), "refused.json"),
					"--runtime-support-path", secretPath,
					"--spire-agent-socket-path", fixture.defaultAgentPath,
					"--spire-server-socket-path", fixture.defaultServerPath,
				}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
				if result.exitCode != 1 {
					t.Fatalf("secret refusal exit code = %d, stderr: %s", result.exitCode, result.stderr)
				}
				if result.stdout != "" {
					t.Fatalf("secret refusal wrote stdout: %q", result.stdout)
				}
				if !strings.Contains(result.stderr, "refusing to write summary") {
					t.Fatalf("secret refusal stderr missing message: %s", result.stderr)
				}
				if strings.Contains(result.stderr, tc.secret) {
					t.Fatalf("secret refusal leaked secret in stderr: %s", result.stderr)
				}
			})
		}
		t.Run("RefusePreservesExistingOutput", func(t *testing.T) {
			dir := t.TempDir()
			outputPath := filepath.Join(dir, "summary.json")
			old := []byte("old summary\n")
			remoteAlphaIdentityHelperRulesWriteFile(t, outputPath, old, 0o600)
			secretPath := filepath.Join(t.TempDir(), "sk-1234567890abcdefghij")
			result := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
				"--output", outputPath,
				"--runtime-support-path", secretPath,
				"--spire-agent-socket-path", fixture.defaultAgentPath,
				"--spire-server-socket-path", fixture.defaultServerPath,
			}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
			if result.exitCode != 1 {
				t.Fatalf("non-dry secret refusal exit code = %d, stderr: %s", result.exitCode, result.stderr)
			}
			data, err := os.ReadFile(outputPath)
			if err != nil {
				t.Fatalf("read old output: %v", err)
			}
			if string(data) != string(old) {
				t.Fatalf("old output changed on refusal: %q", data)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read output dir: %v", err)
			}
			if len(entries) != 1 {
				t.Fatalf("refusal left temporary files: %v", entries)
			}
		})
	})

	t.Run("SanitizeTruncationNULAndCommandDetail", func(t *testing.T) {
		t.Parallel()
		exact := strings.Repeat("a", 240)
		run := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "len240.json"), "--dry-run"),
			map[string]string{"IHR_AGENT_HEALTH_STDOUT": exact},
			remoteAlphaIdentityHelperRulesSimBase())
		if run.exitCode != 0 {
			t.Fatalf("240-char dry-run failed: %d\n%s%s", run.exitCode, run.stdout, run.stderr)
		}
		runPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(run.stdout))
		runHealth := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, runPayload, "spire"), "agent_healthcheck")
		detail := remoteAlphaIdentityHelperRulesString(t, runHealth, "detail")
		if detail != exact {
			t.Fatalf("240-char detail length = %d, want 240", len(detail))
		}
		over := strings.Repeat("b", 241)
		runOver := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "len241.json"), "--dry-run"),
			map[string]string{"IHR_AGENT_HEALTH_STDOUT": over},
			remoteAlphaIdentityHelperRulesSimBase())
		if runOver.exitCode != 0 {
			t.Fatalf("241-char dry-run failed: %d\n%s%s", runOver.exitCode, runOver.stdout, runOver.stderr)
		}
		wantOver := strings.Repeat("b", 237) + "..."
		overPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(runOver.stdout))
		overHealth := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, overPayload, "spire"), "agent_healthcheck")
		overDetail := remoteAlphaIdentityHelperRulesString(t, overHealth, "detail")
		if overDetail != wantOver {
			t.Fatalf("241-char detail = %q, want length 240 ending ...", overDetail)
		}
		nul := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "nul.json"), "--dry-run"),
			map[string]string{"IHR_AGENT_HEALTH_NUL": "1"},
			remoteAlphaIdentityHelperRulesSimBase())
		if nul.exitCode != 0 {
			t.Fatalf("NUL dry-run failed: %d\n%s%s", nul.exitCode, nul.stdout, nul.stderr)
		}
		nulPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(nul.stdout))
		nulHealth := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, nulPayload, "spire"), "agent_healthcheck")
		nulDetail := remoteAlphaIdentityHelperRulesString(t, nulHealth, "detail")
		if nulDetail != "ab" {
			t.Fatalf("NUL detail = %q, want ab", nulDetail)
		}
		empty := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "empty-detail.json"), "--dry-run"),
			map[string]string{
				"IHR_AGENT_HEALTH_STDOUT": "",
				"IHR_AGENT_HEALTH_STDERR": "",
				"IHR_AGENT_HEALTH_EXIT":   "0",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if empty.exitCode != 0 {
			t.Fatalf("empty detail dry-run failed: %d\n%s%s", empty.exitCode, empty.stdout, empty.stderr)
		}
		emptyHealth := remoteAlphaIdentityHelperRulesObject(t,
			remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(empty.stdout)), "spire"),
			"agent_healthcheck")
		if emptyHealth["detail"] != "" || emptyHealth["status"] != "pass" {
			t.Fatalf("empty healthcheck detail = %v", emptyHealth)
		}
		multi := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "multi-detail.json"), "--dry-run"),
			map[string]string{
				"IHR_AGENT_HEALTH_STDOUT": "  first line  \nsecond line\n",
				"IHR_AGENT_HEALTH_STDERR": "other\n",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if multi.exitCode != 0 {
			t.Fatalf("multi detail dry-run failed: %d\n%s%s", multi.exitCode, multi.stdout, multi.stderr)
		}
		multiHealth := remoteAlphaIdentityHelperRulesObject(t,
			remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(multi.stdout)), "spire"),
			"agent_healthcheck")
		if multiHealth["detail"] != "first line  " {
			t.Fatalf("multi detail = %q", multiHealth["detail"])
		}
		failed := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "failed-agent.json"), "--dry-run"),
			map[string]string{
				"IHR_AGENT_HEALTH_STDOUT": "",
				"IHR_AGENT_HEALTH_STDERR": "agent failed line\nsecond\n",
				"IHR_AGENT_HEALTH_EXIT":   "7",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if failed.exitCode != 0 {
			t.Fatalf("failed agent dry-run failed: %d\n%s%s", failed.exitCode, failed.stdout, failed.stderr)
		}
		failedPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(failed.stdout))
		failedHealth := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, failedPayload, "spire"), "agent_healthcheck")
		if failedHealth["status"] != "fail" || failedHealth["returncode"] != float64(7) || failedHealth["detail"] != "agent failed line" {
			t.Fatalf("failed agent healthcheck = %v", failedHealth)
		}
		if health := remoteAlphaIdentityHelperRulesObject(t, failedPayload, "health"); health["spire_agent_health"] != false {
			t.Fatalf("failed agent health bool = %v", health["spire_agent_health"])
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, failedPayload, "reasons")
		if !slices.Contains(got, "spire_agent_health_failed") {
			t.Fatalf("failed agent reasons = %v", got)
		}
	})

	t.Run("SpireHealthServerFallbackAndSystemctl", func(t *testing.T) {
		t.Parallel()
		success := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "server-success.json"), "--dry-run"),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if success.exitCode != 0 {
			t.Fatalf("server success dry-run failed: %d\n%s%s", success.exitCode, success.stdout, success.stderr)
		}
		agentLine := "spire-agent healthcheck -socketPath " + fixture.defaultAgentPath
		serverLine := "spire-server healthcheck -socketPath " + fixture.defaultServerPath
		entryLine := "spire-server entry show -spiffeID spiffe://execution.internal/workload -socketPath " + fixture.defaultServerPath
		if got := strings.Count(strings.Join(success.calls, "\n"), serverLine); got != 1 {
			t.Fatalf("server healthcheck with socket count = %d, calls: %v", got, success.calls)
		}
		if !slices.Contains(success.calls, agentLine) || !slices.Contains(success.calls, entryLine) {
			t.Fatalf("health or registration call args wrong: %v", success.calls)
		}
		fallback := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "server-fallback.json"), "--dry-run"),
			map[string]string{
				"IHR_SERVER_HEALTH_SOCKET_EXIT": "3",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if fallback.exitCode != 0 {
			t.Fatalf("server fallback dry-run failed: %d\n%s%s", fallback.exitCode, fallback.stdout, fallback.stderr)
		}
		fallbackPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(fallback.stdout))
		fallbackHealth := remoteAlphaIdentityHelperRulesObject(t, fallbackPayload, "health")
		if fallbackHealth["spire_server_health"] != true {
			t.Fatalf("fallback server health = %v", fallbackHealth)
		}
		fallbackCheck := remoteAlphaIdentityHelperRulesObject(t,
			remoteAlphaIdentityHelperRulesObject(t, fallbackPayload, "spire"), "server_healthcheck")
		if fallbackCheck["status"] != "pass" || fallbackCheck["detail"] != "Server is healthy." ||
			fallbackCheck["returncode"] != float64(0) {
			t.Fatalf("fallback server healthcheck = %v", fallbackCheck)
		}
		plainLine := "spire-server healthcheck -socketPath " + fixture.defaultServerPath
		fallbackCalls := 0
		sawPlain := false
		for _, call := range fallback.calls {
			if call == plainLine {
				fallbackCalls++
			}
			if call == "spire-server healthcheck" {
				sawPlain = true
			}
		}
		if fallbackCalls != 1 || !sawPlain {
			t.Fatalf("fallback server healthcheck calls = %v", fallback.calls)
		}
		bothFail := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "server-fail.json"), "--dry-run"),
			map[string]string{
				"IHR_SERVER_HEALTH_SOCKET_STDOUT": "",
				"IHR_SERVER_HEALTH_SOCKET_EXIT":   "3",
				"IHR_SERVER_HEALTH_SOCKET_STDERR": "socket failed first\nsecond\n",
				"IHR_SERVER_HEALTH_PLAIN_STDOUT":  "",
				"IHR_SERVER_HEALTH_PLAIN_EXIT":    "4",
				"IHR_SERVER_HEALTH_PLAIN_STDERR":  "plain failed first\nsecond\n",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if bothFail.exitCode != 0 {
			t.Fatalf("both server fail dry-run failed: %d\n%s%s", bothFail.exitCode, bothFail.stdout, bothFail.stderr)
		}
		bothFailPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(bothFail.stdout))
		failHealth := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, bothFailPayload, "spire"), "server_healthcheck")
		if failHealth["status"] != "fail" || failHealth["returncode"] != float64(4) || failHealth["detail"] != "plain failed first" {
			t.Fatalf("both-fail server healthcheck = %v", failHealth)
		}
		if remoteAlphaIdentityHelperRulesObject(t, bothFailPayload, "health")["spire_server_health"] != false {
			t.Fatalf("both-fail server health bool true")
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, bothFailPayload, "reasons")
		if !slices.Contains(got, "spire_server_health_failed") {
			t.Fatalf("both-fail server reasons = %v", got)
		}
		bothStreams := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "server-streams.json"), "--dry-run"),
			map[string]string{
				"IHR_SERVER_HEALTH_SOCKET_STDOUT": "Server stdout first\nsecond\n",
				"IHR_SERVER_HEALTH_SOCKET_STDERR": "Server stderr first\n",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if bothStreams.exitCode != 0 {
			t.Fatalf("server streams dry-run failed: %d\n%s%s", bothStreams.exitCode, bothStreams.stdout, bothStreams.stderr)
		}
		streamsCheck := remoteAlphaIdentityHelperRulesObject(t,
			remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(bothStreams.stdout)), "spire"),
			"server_healthcheck")
		if streamsCheck["detail"] != "Server stdout first" {
			t.Fatalf("server streams detail = %v", streamsCheck["detail"])
		}
		emptySocket := runRemoteAlphaIdentityHelperRules(t, fixture, []string{
			"--dry-run",
			"--output", filepath.Join(t.TempDir(), "empty-socket.json"),
			"--runtime-support-path", filepath.Join(fixture.binDir, "es-runtime-support"),
			"--spire-agent-socket-path", fixture.defaultAgentPath,
			"--spire-server-socket-path", "",
		}, map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if emptySocket.exitCode != 0 {
			t.Fatalf("empty server socket dry-run failed: %d\n%s%s", emptySocket.exitCode, emptySocket.stdout, emptySocket.stderr)
		}
		for _, call := range emptySocket.calls {
			if strings.HasPrefix(call, "spire-server ") && strings.Contains(call, "-socketPath") {
				t.Fatalf("empty server socket still passed -socketPath: %v", emptySocket.calls)
			}
		}
		semantics := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "systemctl-semantics.json"), "--dry-run"),
			map[string]string{
				"IHR_SYSTEMCTL_SPIRE_SERVER_STDOUT": "  active",
				"IHR_SYSTEMCTL_SPIRE_SERVER_EXIT":   "0",
				"IHR_SYSTEMCTL_SPIRE_AGENT_STDOUT":  "",
				"IHR_SYSTEMCTL_SPIRE_AGENT_STDERR":  "",
				"IHR_SYSTEMCTL_SPIRE_AGENT_EXIT":    "0",
				"IHR_SYSTEMCTL_DOCKER_STDOUT":       "inactive",
				"IHR_SYSTEMCTL_DOCKER_STDERR":       "other",
				"IHR_SYSTEMCTL_DOCKER_EXIT":         "0",
				"IHR_SYSTEMCTL_NOMAD_STDOUT":        "",
				"IHR_SYSTEMCTL_NOMAD_STDERR":        "",
				"IHR_SYSTEMCTL_NOMAD_EXIT":          "3",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if semantics.exitCode != 0 {
			t.Fatalf("systemctl semantics dry-run failed: %d\n%s%s", semantics.exitCode, semantics.stdout, semantics.stderr)
		}
		semanticsPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(semantics.stdout))
		semanticsHealth := remoteAlphaIdentityHelperRulesObject(t, semanticsPayload, "health")
		if semanticsHealth["spire_server_active"] != "active" ||
			semanticsHealth["spire_agent_active"] != "active" ||
			semanticsHealth["docker_active"] != "inactive" ||
			semanticsHealth["nomad_active"] != "unknown" {
			t.Fatalf("systemctl semantics health = %v", semanticsHealth)
		}
		agentFail := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "agent-fail.json"), "--dry-run"),
			map[string]string{
				"IHR_AGENT_HEALTH_EXIT":             "7",
				"IHR_AGENT_HEALTH_STDOUT":           "",
				"IHR_AGENT_HEALTH_STDERR":           "agent failed line\nsecond\n",
				"IHR_SYSTEMCTL_SPIRE_SERVER_STDOUT": "active",
				"IHR_SYSTEMCTL_SPIRE_AGENT_STDOUT":  "inactive",
				"IHR_SYSTEMCTL_DOCKER_STDOUT":       "docker-active",
				"IHR_SYSTEMCTL_NOMAD_STDOUT":        "nomad-active",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if agentFail.exitCode != 0 {
			t.Fatalf("agent fail/health mapping dry-run failed: %d\n%s%s", agentFail.exitCode, agentFail.stdout, agentFail.stderr)
		}
		agentFailPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(agentFail.stdout))
		agentFailHealth := remoteAlphaIdentityHelperRulesObject(t, agentFailPayload, "health")
		if agentFailHealth["spire_server_health"] != true || agentFailHealth["spire_agent_health"] != false ||
			agentFailHealth["spire_server_active"] != "active" || agentFailHealth["spire_agent_active"] != "inactive" ||
			agentFailHealth["docker_active"] != "docker-active" || agentFailHealth["nomad_active"] != "nomad-active" {
			t.Fatalf("agent fail health mapping = %v", agentFailHealth)
		}
		if remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, agentFailPayload, "spire"), "agent_healthcheck")["status"] != "fail" {
			t.Fatalf("agent fail nested healthcheck not fail")
		}
		got = remoteAlphaIdentityHelperRulesStrings(t, agentFailPayload, "reasons")
		if !slices.Contains(got, "spire_agent_health_failed") {
			t.Fatalf("agent fail reasons = %v", got)
		}
	})

	t.Run("RegistrationAndTrustDomain", func(t *testing.T) {
		t.Parallel()
		canonicalEntry := strings.Join([]string{
			"",
			"  Not a field",
			"  SPIFFE-ID   :   spiffe://custom.test/team/workload   ",
			"Entry-ID : entry-123",
			"Parent ID : spiffe://custom.test/spire-agent:extra",
			"Selector : z:last",
			"Selector : unix:uid:0",
			"Selector : unix:uid:0",
			"Selector : unix:gid:0",
			"Selector : a:first",
			"Entry-Expiry : 2030-01-01T00:00:00Z",
			"X509-SVID-TTL-SECONDS : 3600",
			"JWT-SVID-TTL : 600",
			"",
		}, "\n")
		canonical := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture,
				filepath.Join(t.TempDir(), "canonical.json"),
				"--dry-run",
				"--workload-spiffe-id", "spiffe://custom.test/team/workload",
			),
			map[string]string{
				"IHR_SERVER_ENTRY_SOCKET_STDOUT": canonicalEntry,
				"IHR_SERVER_ENTRY_SOCKET_STDERR": "SPIFFE ID : spiffe://custom.test/wrong",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if canonical.exitCode != 0 {
			t.Fatalf("canonical registration dry-run failed: %d\n%s%s", canonical.exitCode, canonical.stdout, canonical.stderr)
		}
		canonicalPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(canonical.stdout))
		registration := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, canonicalPayload, "spire"), "registration")
		if registration["status"] != "pass" || registration["command_status"] != "pass" ||
			registration["spiffe_id"] != "spiffe://custom.test/team/workload" ||
			registration["parent_id"] != "spiffe://custom.test/spire-agent:extra" ||
			registration["entry_id"] != "entry-123" ||
			registration["entry_expires_at"] != "2030-01-01T00:00:00Z" ||
			registration["x509_svid_ttl"] != "3600" || registration["jwt_svid_ttl"] != "600" ||
			registration["alpha_root_selectors_present"] != true {
			t.Fatalf("canonical registration = %v", registration)
		}
		wantSelectors := []string{"a:first", "unix:gid:0", "unix:uid:0", "z:last"}
		if got := remoteAlphaIdentityHelperRulesStringList(t, remoteAlphaIdentityHelperRulesSlice(t, registration, "selectors")); !slices.Equal(got, wantSelectors) {
			t.Fatalf("canonical selectors = %v, want %v", got, wantSelectors)
		}
		if _, present := registration["error"]; present {
			t.Fatalf("successful registration has error: %v", registration)
		}
		aliasEntry := strings.Join([]string{
			"SPIFFE ID : spiffe://alias.test/workload",
			"Entry Expires At :    ",
			"Selector : unix:uid:0",
			"X509-SVID-TTL : 120",
			"JWT SVID TTL SECONDS : 240",
		}, "\n")
		alias := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "alias.json"), "--dry-run", "--workload-spiffe-id", "spiffe://alias.test/workload"),
			map[string]string{"IHR_SERVER_ENTRY_SOCKET_STDOUT": aliasEntry},
			remoteAlphaIdentityHelperRulesSimBase())
		if alias.exitCode != 0 {
			t.Fatalf("alias registration dry-run failed: %d\n%s%s", alias.exitCode, alias.stdout, alias.stderr)
		}
		aliasPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(alias.stdout))
		aliasRegistration := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, aliasPayload, "spire"), "registration")
		if aliasRegistration["status"] != "pass" || aliasRegistration["entry_expires_at"] != nil ||
			aliasRegistration["x509_svid_ttl"] != "120" || aliasRegistration["jwt_svid_ttl"] != "240" ||
			aliasRegistration["alpha_root_selectors_present"] != false {
			t.Fatalf("alias registration = %v", aliasRegistration)
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, aliasPayload, "reasons")
		if !slices.Contains(got, "alpha_root_selectors_not_observed") {
			t.Fatalf("alias reasons = %v", got)
		}
		mismatch := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture,
				filepath.Join(t.TempDir(), "mismatch.json"),
				"--dry-run",
				"--workload-spiffe-id", "spiffe://alias.test/workload",
			),
			map[string]string{"IHR_SERVER_ENTRY_SOCKET_STDOUT": "SPIFFE ID : spiffe://other.test/workload\nSelector : unix:uid:0\nSelector : unix:gid:0\n"},
			remoteAlphaIdentityHelperRulesSimBase())
		if mismatch.exitCode != 0 {
			t.Fatalf("mismatch registration dry-run failed: %d\n%s%s", mismatch.exitCode, mismatch.stdout, mismatch.stderr)
		}
		mismatchPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(mismatch.stdout))
		mismatchRegistration := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, mismatchPayload, "spire"), "registration")
		if mismatchRegistration["status"] != "not_found" || mismatchRegistration["alpha_root_selectors_present"] != true {
			t.Fatalf("mismatch registration = %v", mismatchRegistration)
		}
		got = remoteAlphaIdentityHelperRulesStrings(t, mismatchPayload, "reasons")
		if !slices.Contains(got, "workload_registration_missing") {
			t.Fatalf("mismatch reasons = %v", got)
		}
		emptyEntry := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture,
				filepath.Join(t.TempDir(), "empty-entry.json"),
				"--dry-run",
				"--workload-spiffe-id", "spiffe://alias.test/workload",
			),
			map[string]string{"IHR_SERVER_ENTRY_SOCKET_STDOUT": ""},
			remoteAlphaIdentityHelperRulesSimBase())
		if emptyEntry.exitCode != 0 {
			t.Fatalf("empty entry dry-run failed: %d\n%s%s", emptyEntry.exitCode, emptyEntry.stdout, emptyEntry.stderr)
		}
		emptyPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(emptyEntry.stdout))
		emptyRegistration := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, emptyPayload, "spire"), "registration")
		if emptyRegistration["status"] != "not_found" || emptyRegistration["spiffe_id"] != "" ||
			emptyRegistration["parent_id"] != "" || emptyRegistration["entry_id"] != "" ||
			emptyRegistration["alpha_root_selectors_present"] != false ||
			len(remoteAlphaIdentityHelperRulesSlice(t, emptyRegistration, "selectors")) != 0 ||
			emptyRegistration["entry_expires_at"] != nil || emptyRegistration["x509_svid_ttl"] != "" ||
			emptyRegistration["jwt_svid_ttl"] != "" {
			t.Fatalf("empty registration = %v", emptyRegistration)
		}
		failedEntry := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "failed-entry.json"), "--dry-run"),
			map[string]string{
				"IHR_SERVER_ENTRY_SOCKET_STDOUT": "",
				"IHR_SERVER_ENTRY_SOCKET_EXIT":   "7",
				"IHR_SERVER_ENTRY_SOCKET_STDERR": "socket entry first\nsecond\n",
				"IHR_SERVER_ENTRY_PLAIN_STDOUT":  "",
				"IHR_SERVER_ENTRY_PLAIN_EXIT":    "7",
				"IHR_SERVER_ENTRY_PLAIN_STDERR":  "plain entry first\nsecond\n",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if failedEntry.exitCode != 0 {
			t.Fatalf("failed entry dry-run failed: %d\n%s%s", failedEntry.exitCode, failedEntry.stdout, failedEntry.stderr)
		}
		failedEntryPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(failedEntry.stdout))
		failedRegistration := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, failedEntryPayload, "spire"), "registration")
		if failedRegistration["status"] != "not_found" || failedRegistration["command_status"] != "fail" ||
			failedRegistration["error"] != "plain entry first" {
			t.Fatalf("failed registration = %v", failedRegistration)
		}
		got = remoteAlphaIdentityHelperRulesStrings(t, failedEntryPayload, "reasons")
		if !slices.Contains(got, "workload_registration_missing") {
			t.Fatalf("failed entry reasons = %v", got)
		}
		longEntryID := strings.Repeat("e", 300)
		fallbackEntryText := "SPIFFE ID : spiffe://fallback.test/workload\nEntry ID : " + longEntryID +
			"\nSelector : unix:uid:0\nSelector : unix:gid:0\n"
		fallbackEntry := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture,
				filepath.Join(t.TempDir(), "fallback-entry.json"),
				"--dry-run",
				"--workload-spiffe-id", "spiffe://fallback.test/workload",
			),
			map[string]string{
				"IHR_SERVER_ENTRY_SOCKET_STDOUT": "",
				"IHR_SERVER_ENTRY_SOCKET_EXIT":   "3",
				"IHR_SERVER_ENTRY_SOCKET_STDERR": "socket entry failed\n",
				"IHR_SERVER_ENTRY_PLAIN_STDOUT":  fallbackEntryText,
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if fallbackEntry.exitCode != 0 {
			t.Fatalf("fallback registration dry-run failed: %d\n%s%s", fallbackEntry.exitCode, fallbackEntry.stdout, fallbackEntry.stderr)
		}
		fallbackRegistration := remoteAlphaIdentityHelperRulesObject(t,
			remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(fallbackEntry.stdout)), "spire"),
			"registration")
		if fallbackRegistration["status"] != "pass" || fallbackRegistration["entry_id"] != longEntryID {
			t.Fatalf("fallback registration = %v", fallbackRegistration)
		}
		trustCases := []struct {
			workloadID string
			want       string
		}{
			{"spiffe://execution.internal/workload", "execution.internal"},
			{"spiffe://other.test/team/workload", "other.test"},
			{"spiffe://td", "td"},
			{"http://not-spiffe/td", ""},
			{"SPIFFE://upper/td", ""},
			{"spiffe://", ""},
		}
		for _, tc := range trustCases {
			t.Run("TrustDomain/"+tc.workloadID, func(t *testing.T) {
				result := runRemoteAlphaIdentityHelperRules(t, fixture,
					remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "trust.json"), "--dry-run", "--workload-spiffe-id", tc.workloadID),
					map[string]string{"IHR_SERVER_ENTRY_SOCKET_STDOUT": "SPIFFE ID : " + tc.workloadID + "\n"},
					remoteAlphaIdentityHelperRulesSimBase())
				if result.exitCode != 0 {
					t.Fatalf("trust domain dry-run failed: %d\n%s%s", result.exitCode, result.stdout, result.stderr)
				}
				payload := remoteAlphaIdentityHelperRulesDecode(t, []byte(result.stdout))
				spire := remoteAlphaIdentityHelperRulesObject(t, payload, "spire")
				if spire["trust_domain"] != tc.want {
					t.Fatalf("trust_domain for %q = %v, want %q", tc.workloadID, spire["trust_domain"], tc.want)
				}
			})
		}
	})

	t.Run("DockerAndNomadReadiness", func(t *testing.T) {
		t.Parallel()
		dockerFail := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "docker-fail.json"), "--dry-run"),
			map[string]string{
				"IHR_SYSTEMCTL_DOCKER_STDOUT": "inactive",
				"IHR_SYSTEMCTL_DOCKER_EXIT":   "0",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if dockerFail.exitCode != 0 {
			t.Fatalf("docker inactive dry-run failed: %d\n%s%s", dockerFail.exitCode, dockerFail.stdout, dockerFail.stderr)
		}
		dockerFailPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(dockerFail.stdout))
		docker := remoteAlphaIdentityHelperRulesObject(t, dockerFailPayload, "docker_readiness")
		if docker["service_active"] != "inactive" || docker["docker_info"] != "pass" || docker["ready"] != false {
			t.Fatalf("docker inactive readiness = %v", docker)
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, dockerFailPayload, "reasons")
		if !slices.Contains(got, "docker_readiness_not_proven") {
			t.Fatalf("docker inactive reasons = %v", got)
		}
		dockerInfoFail := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "docker-info-fail.json"), "--dry-run"),
			map[string]string{
				"IHR_DOCKER_EXIT":   "7",
				"IHR_DOCKER_STDERR": "docker refused\n",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if dockerInfoFail.exitCode != 0 {
			t.Fatalf("docker info fail dry-run failed: %d\n%s%s", dockerInfoFail.exitCode, dockerInfoFail.stdout, dockerInfoFail.stderr)
		}
		dockerInfoPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(dockerInfoFail.stdout))
		dockerInfo := remoteAlphaIdentityHelperRulesObject(t, dockerInfoPayload, "docker_readiness")
		if dockerInfo["docker_info"] != "fail" || dockerInfo["ready"] != false {
			t.Fatalf("docker info fail readiness = %v", dockerInfo)
		}
		dockerReady := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "docker-ready.json"), "--dry-run"),
			map[string]string{
				"IHR_SYSTEMCTL_DOCKER_STDOUT": "active",
				"IHR_DOCKER_EXIT":             "0",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if dockerReady.exitCode != 0 {
			t.Fatalf("docker ready dry-run failed: %d\n%s%s", dockerReady.exitCode, dockerReady.stdout, dockerReady.stderr)
		}
		readyPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(dockerReady.stdout))
		readyDocker := remoteAlphaIdentityHelperRulesObject(t, readyPayload, "docker_readiness")
		if readyDocker["ready"] != true || readyDocker["docker_info"] != "pass" || readyDocker["service_active"] != "active" {
			t.Fatalf("docker ready readiness = %v", readyDocker)
		}
		got = remoteAlphaIdentityHelperRulesStrings(t, readyPayload, "reasons")
		if slices.Contains(got, "docker_readiness_not_proven") {
			t.Fatalf("docker ready reasons = %v", got)
		}
		longName := strings.Repeat("n", 300)
		nomadList := `[{"Status":"ready"},{"Status":"READY"},{"Status":"Ready"},{"Status":"other"},` +
			`{"no":"status"},null,"x",{"Status":"ready","Name":"` + longName + `"}]`
		nomadReady := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "nomad-ready.json"), "--dry-run"),
			map[string]string{
				"IHR_NOMAD_STDOUT": nomadList,
				"IHR_NOMAD_EXIT":   "0",
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if nomadReady.exitCode != 0 {
			t.Fatalf("nomad ready dry-run failed: %d\n%s%s", nomadReady.exitCode, nomadReady.stdout, nomadReady.stderr)
		}
		nomadReadyPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(nomadReady.stdout))
		nomad := remoteAlphaIdentityHelperRulesObject(t, nomadReadyPayload, "nomad_readiness")
		if nomad["node_status"] != "pass" || nomad["node_count"] != float64(8) || nomad["node_ready"] != true || nomad["ready"] != true {
			t.Fatalf("nomad ready readiness = %v", nomad)
		}
		got = remoteAlphaIdentityHelperRulesStrings(t, nomadReadyPayload, "reasons")
		if slices.Contains(got, "nomad_readiness_not_proven") {
			t.Fatalf("nomad ready reasons = %v", got)
		}
		nomadCases := []struct {
			name        string
			stdout      string
			exit        string
			wantStatus  string
			wantCount   float64
			wantReady   bool
			wantNodeOK  bool
			wantService string
			reason      bool
		}{
			{"non-list", `{"Status":"ready"}`, "0", "pass", 0, false, false, "active", true},
			{"invalid-json", "not json", "0", "pass", 0, false, false, "active", true},
			{"non-ready", `[{"Status":"inactive"}]`, "0", "pass", 1, false, false, "active", true},
			{"uppercase-ready-only", `[{"Status":"READY"}]`, "0", "pass", 1, true, true, "active", false},
			{"null-status-with-ready", `[{"Status":null},{"Status":"ready"}]`, "0", "pass", 2, true, true, "active", false},
			{"empty", "", "0", "pass", 0, false, false, "active", true},
			{"failed-with-ready-json", `[{"Status":"ready"}]`, "7", "fail", 0, false, false, "active", true},
		}
		for _, tc := range nomadCases {
			t.Run("Nomad/"+tc.name, func(t *testing.T) {
				result := runRemoteAlphaIdentityHelperRules(t, fixture,
					remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "nomad.json"), "--dry-run"),
					map[string]string{"IHR_NOMAD_STDOUT": tc.stdout, "IHR_NOMAD_EXIT": tc.exit},
					remoteAlphaIdentityHelperRulesSimBase())
				if result.exitCode != 0 {
					t.Fatalf("nomad dry-run failed: %d\n%s%s", result.exitCode, result.stdout, result.stderr)
				}
				payload := remoteAlphaIdentityHelperRulesDecode(t, []byte(result.stdout))
				readiness := remoteAlphaIdentityHelperRulesObject(t, payload, "nomad_readiness")
				if readiness["node_status"] != tc.wantStatus || readiness["node_count"] != tc.wantCount ||
					readiness["node_ready"] != tc.wantNodeOK || readiness["ready"] != tc.wantReady ||
					readiness["service_active"] != tc.wantService {
					t.Fatalf("nomad readiness = %v, want %+v", readiness, tc)
				}
				reasons := remoteAlphaIdentityHelperRulesStringList(t, remoteAlphaIdentityHelperRulesSlice(t, payload, "reasons"))
				if got := slices.Contains(reasons, "nomad_readiness_not_proven"); got != tc.reason {
					t.Fatalf("nomad reason presence = %v, want %v: %v", got, tc.reason, reasons)
				}
			})
		}
		nomadInactive := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "nomad-inactive.json"), "--dry-run"),
			map[string]string{
				"IHR_SYSTEMCTL_NOMAD_STDOUT": "inactive",
				"IHR_NOMAD_STDOUT":           `[{"Status":"ready"}]`,
			},
			remoteAlphaIdentityHelperRulesSimBase())
		if nomadInactive.exitCode != 0 {
			t.Fatalf("nomad inactive dry-run failed: %d\n%s%s", nomadInactive.exitCode, nomadInactive.stdout, nomadInactive.stderr)
		}
		inactivePayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(nomadInactive.stdout))
		inactiveReadiness := remoteAlphaIdentityHelperRulesObject(t, inactivePayload, "nomad_readiness")
		if inactiveReadiness["service_active"] != "inactive" || inactiveReadiness["node_ready"] != true || inactiveReadiness["ready"] != false {
			t.Fatalf("nomad inactive readiness = %v", inactiveReadiness)
		}
		if health := remoteAlphaIdentityHelperRulesObject(t, inactivePayload, "health"); health["nomad_node_ready"] != true || health["nomad_active"] != "inactive" {
			t.Fatalf("nomad inactive health mapping = %v", health)
		}
	})

	t.Run("RootFetchSmokeAndExposureChecks", func(t *testing.T) {
		t.Parallel()
		rootSim := remoteAlphaIdentityHelperRulesRootSim()
		outputPath := filepath.Join(t.TempDir(), "root-pass.json")
		rootPass := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, outputPath, "--audience", "custom-aud"),
			map[string]string{
				"IHR_AGENT_FETCH_FIRST_EXIT":   "0",
				"IHR_AGENT_FETCH_FIRST_STDOUT": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
			},
			rootSim)
		if rootPass.exitCode != 0 {
			t.Fatalf("root passing generate exit code = %d\n%s%s", rootPass.exitCode, rootPass.stdout, rootPass.stderr)
		}
		if rootPass.stderr != "" {
			t.Fatalf("root passing generate wrote stderr: %q", rootPass.stderr)
		}
		if !strings.Contains(rootPass.stdout, "wrote "+outputPath) {
			t.Fatalf("root passing stdout = %q", rootPass.stdout)
		}
		data, err := os.ReadFile(outputPath)
		if err != nil {
			t.Fatalf("read root passing summary: %v", err)
		}
		if strings.Contains(string(data), "eyJhbGciOiJIUzI1NiJ9") || strings.Contains(rootPass.stdout, "eyJhbGciOiJIUzI1NiJ9") {
			t.Fatalf("root passing summary recorded fetch output")
		}
		passPayload := remoteAlphaIdentityHelperRulesDecode(t, data)
		if passPayload["overall_status"] != "pass" || passPayload["mode"] != "generate" ||
			passPayload["runtime_identity_helper_local_fetch"] != "pass" {
			t.Fatalf("root pass status/mode/local fetch = %v/%v/%v",
				passPayload["overall_status"], passPayload["mode"], passPayload["runtime_identity_helper_local_fetch"])
		}
		if reasons := remoteAlphaIdentityHelperRulesSlice(t, passPayload, "reasons"); len(reasons) != 0 {
			t.Fatalf("root pass reasons = %v", reasons)
		}
		fetch := remoteAlphaIdentityHelperRulesJWT(t, passPayload)
		if fetch["status"] != "pass" || fetch["audience"] != "custom-aud" || fetch["output_discarded"] != true {
			t.Fatalf("root fetch success payload = %v", fetch)
		}
		if _, present := fetch["error"]; present {
			t.Fatalf("root fetch success has error: %v", fetch)
		}
		wantFetchLine := "spire-agent api fetch jwt -socketPath " + fixture.defaultAgentPath + " -audience custom-aud"
		fetchCalls := 0
		for _, call := range rootPass.calls {
			if strings.HasPrefix(call, "spire-agent api fetch ") {
				fetchCalls++
				if call != wantFetchLine {
					t.Fatalf("first fetch call = %q, want %q", call, wantFetchLine)
				}
			}
		}
		if fetchCalls != 1 {
			t.Fatalf("first-attempt success made %d fetch calls: %v", fetchCalls, rootPass.calls)
		}
		foundFetchSubprocess := false
		for _, call := range rootPass.subCalls {
			if len(call.Args) > 3 && call.Args[0] == "spire-agent" && call.Args[1] == "api" && call.Args[2] == "fetch" {
				foundFetchSubprocess = true
				if call.Timeout == nil || *call.Timeout != 10 {
					t.Fatalf("fetch subprocess timeout = %v", call.Timeout)
				}
				if !call.StdoutDevnull {
					t.Fatalf("fetch subprocess captured stdout")
				}
			}
		}
		if !foundFetchSubprocess {
			t.Fatalf("no fetch subprocess recorded: %v", rootPass.subCalls)
		}
		fallbackSecond := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "fallback-second.json"), "--audience", "second-aud"),
			map[string]string{
				"IHR_AGENT_FETCH_FIRST_EXIT":  "1",
				"IHR_AGENT_FETCH_SECOND_EXIT": "0",
			},
			rootSim)
		if fallbackSecond.exitCode != 0 {
			t.Fatalf("second-attempt fetch exit code = %d\n%s%s", fallbackSecond.exitCode, fallbackSecond.stdout, fallbackSecond.stderr)
		}
		secondLine := "spire-agent api fetch jwt -socketPath " + fixture.defaultAgentPath + " -audience second-aud -output json"
		var apiCalls []string
		for _, call := range fallbackSecond.calls {
			if strings.HasPrefix(call, "spire-agent api fetch ") {
				apiCalls = append(apiCalls, call)
			}
		}
		wantSecondCalls := []string{
			"spire-agent api fetch jwt -socketPath " + fixture.defaultAgentPath + " -audience second-aud",
			secondLine,
		}
		if !slices.Equal(apiCalls, wantSecondCalls) {
			t.Fatalf("second-attempt fetch calls = %v, want %v", apiCalls, wantSecondCalls)
		}
		fallbackThird := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "fallback-third.json")),
			map[string]string{
				"IHR_AGENT_FETCH_FIRST_EXIT":  "1",
				"IHR_AGENT_FETCH_SECOND_EXIT": "1",
				"IHR_AGENT_FETCH_THIRD_EXIT":  "0",
			},
			rootSim)
		if fallbackThird.exitCode != 0 {
			t.Fatalf("third-attempt fetch exit code = %d\n%s%s", fallbackThird.exitCode, fallbackThird.stdout, fallbackThird.stderr)
		}
		thirdApi := []string{}
		for _, call := range fallbackThird.calls {
			if strings.HasPrefix(call, "spire-agent api fetch ") {
				thirdApi = append(thirdApi, call)
			}
		}
		wantThirdCalls := []string{
			"spire-agent api fetch jwt -socketPath " + fixture.defaultAgentPath + " -audience vault",
			"spire-agent api fetch jwt -socketPath " + fixture.defaultAgentPath + " -audience vault -output json",
			"spire-agent api fetch jwt -socketPath " + fixture.defaultAgentPath + " -audience vault -write /dev/stdout",
		}
		if !slices.Equal(thirdApi, wantThirdCalls) {
			t.Fatalf("third-attempt fetch calls = %v, want %v", thirdApi, wantThirdCalls)
		}
		allFailOutput := filepath.Join(t.TempDir(), "all-fail.json")
		allFail := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, allFailOutput),
			map[string]string{
				"IHR_AGENT_FETCH_FIRST_EXIT":  "2",
				"IHR_AGENT_FETCH_SECOND_EXIT": "3",
				"IHR_AGENT_FETCH_THIRD_EXIT":  "4",
			},
			rootSim)
		if allFail.exitCode != 1 {
			t.Fatalf("all-failed fetch exit code = %d, want 1\n%s%s", allFail.exitCode, allFail.stdout, allFail.stderr)
		}
		failBytes, err := os.ReadFile(allFailOutput)
		if err != nil {
			t.Fatalf("read all-fail summary: %v", err)
		}
		allFailPayload := remoteAlphaIdentityHelperRulesDecode(t, failBytes)
		failFetch := remoteAlphaIdentityHelperRulesJWT(t, allFailPayload)
		if failFetch["status"] != "fail" || failFetch["audience"] != "vault" || failFetch["output_discarded"] != true ||
			failFetch["error"] == "" {
			t.Fatalf("all-failed fetch payload = %v", failFetch)
		}
		if allFailPayload["overall_status"] != "fail" || allFailPayload["runtime_identity_helper_local_fetch"] != "not_proven" {
			t.Fatalf("all-failed status/local fetch = %v/%v", allFailPayload["overall_status"], allFailPayload["runtime_identity_helper_local_fetch"])
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, allFailPayload, "reasons")
		if !slices.Contains(got, "helper_local_jwt_fetch_not_proven") {
			t.Fatalf("all-failed reasons = %v", got)
		}
		if failCalls := len(allFail.calls); failCalls < 3 {
			t.Fatalf("all-failed fetch calls too few: %v", allFail.calls)
		}
		nonRootFetchSim := map[string]any{
			"euid": 501,
		}
		nonRootFetchOutput := filepath.Join(t.TempDir(), "nonroot-fetch.json")
		nonRootFetch := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, nonRootFetchOutput),
			map[string]string{"IHR_AGENT_FETCH_FIRST_EXIT": "0"},
			nonRootFetchSim)
		if nonRootFetch.exitCode != 1 {
			t.Fatalf("non-root fetch exit code = %d\n%s%s", nonRootFetch.exitCode, nonRootFetch.stdout, nonRootFetch.stderr)
		}
		nonRootData, err := os.ReadFile(nonRootFetchOutput)
		if err != nil {
			t.Fatalf("read non-root fetch summary: %v", err)
		}
		nonRootPayload := remoteAlphaIdentityHelperRulesDecode(t, nonRootData)
		nonRootJWT := remoteAlphaIdentityHelperRulesJWT(t, nonRootPayload)
		if nonRootJWT["status"] != "not_proven" || nonRootJWT["reason"] != "root_required_for_helper_local_spire_fetch_smoke" ||
			nonRootJWT["output_discarded"] != true {
			t.Fatalf("non-root fetch payload = %v", nonRootJWT)
		}
		for _, call := range nonRootFetch.calls {
			if strings.HasPrefix(call, "spire-agent api fetch ") {
				t.Fatalf("non-root fetch ran fetch attempt: %s", call)
			}
		}
		exposurePassSim := map[string]any{
			"euid": 0,
			"identity": map[string]any{
				"ds_present": true,
				"ds_uid":     501,
				"ds_gid":     20,
				"groups": []any{
					map[string]any{"name": "staff", "gid": 20, "members": []any{}},
					map[string]any{"name": "docker", "gid": 999, "members": []any{"zoe", "ds", "alice"}},
				},
			},
			// Only a group of ds opens the socket, not ds itself.
			"socket_access": map[string]any{"501": false, "10000": false},
			"socket_group":  999,
			"sudo_paths":    []any{"/usr/bin/sudo"},
			"sudo_exit":     0,
		}
		exposure := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "exposure.json"), "--dry-run"),
			map[string]string{}, exposurePassSim)
		if exposure.exitCode != 0 {
			t.Fatalf("root exposure dry-run failed: %d\n%s%s", exposure.exitCode, exposure.stdout, exposure.stderr)
		}
		exposurePayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(exposure.stdout))
		exposureChecks := remoteAlphaIdentityHelperRulesObject(t, exposurePayload, "exposure_checks")
		groupMembers := remoteAlphaIdentityHelperRulesStrings(t, exposureChecks, "docker_group_members")
		if exposureChecks["ds_in_docker_group"] != true ||
			!slices.Equal(groupMembers, []string{"alice", "ds", "zoe"}) ||
			exposureChecks["passwordless_sudo_for_ds"] != "true" ||
			exposureChecks["ds_direct_socket_access"] != "true" ||
			exposureChecks["uid_10000_direct_socket_access"] != "false" {
			t.Fatalf("root exposure checks = %v", exposureChecks)
		}
		wantSimLog := []string{
			"new session keyring",
			"capset [1, 2, 0, 4, 5, 0]",
			"setgroups []",
			"setgid 10000",
			"setuid 10000",
			"look at the account",
			"settimeout 1",
			"connect " + fixture.defaultAgentPath,
			"close",
			"new session keyring",
			"capset [1, 2, 0, 4, 5, 0]",
			"sudo",
			"new session keyring",
			"capset [1, 2, 0, 4, 5, 0]",
			"setgroups [20, 999]",
			"setgid 20",
			"setuid 501",
			"look at the account",
			"settimeout 1",
			"connect " + fixture.defaultAgentPath,
			"close",
		}
		if !slices.Equal(exposure.simLog, wantSimLog) {
			t.Fatalf("root socket probe log = %v, want %v", exposure.simLog, wantSimLog)
		}
		foundSudo := false
		for _, call := range exposure.subCalls {
			if len(call.Args) > 0 && strings.HasSuffix(call.Args[0], "sudo") {
				foundSudo = true
				wantSudo := []string{"sudo", "-u", "ds", "-H", "PYTHON", "-I", "-c", onlyThisAccount, "501", "20", "/bin/sh", "-lc", `sudo -n true >/dev/null 2>&1 || { grep -q "^NoNewPrivs:.0" /proc/self/status && exit 3; exit 4; }`}
				if len(call.Args) > 4 && filepath.IsAbs(call.Args[4]) {
					call.Args[4] = "PYTHON"
				}
				if !slices.Equal(call.Args, wantSudo) || call.Timeout == nil || *call.Timeout != 5 || !call.StdinDevnull {
					t.Fatalf("sudo subprocess call = %+v", call)
				}
			}
		}
		if !foundSudo {
			t.Fatalf("no sudo probe recorded: %v", exposure.subCalls)
		}
		// The program of ds ends with 0 or 3 when it knows the answer. Every other
		// number is of a program that didn't get that far, and -1 stands for one
		// that took too long.
		for exit, want := range map[int]string{3: "false", 1: "unknown", 4: "unknown", 127: "unknown", -1: "unknown"} {
			sim := map[string]any{
				"euid":          0,
				"identity":      exposurePassSim["identity"],
				"socket_access": map[string]any{"501": false, "10000": false},
				"sudo_paths":    []any{"/usr/bin/sudo"},
				"sudo_exit":     exit,
			}
			if exit == -1 {
				sim["timeout_commands"] = []any{"sudo"}
			}
			sudoFail := runRemoteAlphaIdentityHelperRules(t, fixture,
				remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "sudo-fail.json"), "--dry-run"),
				map[string]string{}, sim)
			if sudoFail.exitCode != 0 {
				t.Fatalf("sudo fail dry-run failed: %d\n%s%s", sudoFail.exitCode, sudoFail.stdout, sudoFail.stderr)
			}
			sudoFailChecks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(sudoFail.stdout)), "exposure_checks")
			if sudoFailChecks["passwordless_sudo_for_ds"] != want {
				t.Errorf("sudo ended with %d: %v, want %s", exit, sudoFailChecks, want)
			}
		}
		// "No such call" is a refusal too: a system-call filter can say so.
		for _, answer := range []string{"EPERM", "ENOSYS"} {
			noKeyring := runRemoteAlphaIdentityHelperRules(t, fixture,
				remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "no-keyring.json"), "--dry-run"),
				map[string]string{}, map[string]any{
					"euid":           0,
					"identity":       exposurePassSim["identity"],
					"socket_access":  map[string]any{"501": true, "10000": true},
					"sudo_paths":     []any{"/usr/bin/sudo"},
					"sudo_exit":      0,
					"no_new_keyring": answer,
				})
			if noKeyring.exitCode != 0 {
				t.Fatalf("%s: dry-run without a new keyring failed: %d\n%s%s", answer, noKeyring.exitCode, noKeyring.stdout, noKeyring.stderr)
			}
			noKeyringChecks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(noKeyring.stdout)), "exposure_checks")
			for _, check := range []string{"uid_10000_direct_socket_access", "passwordless_sudo_for_ds", "ds_direct_socket_access"} {
				if noKeyringChecks[check] != "unknown" {
					t.Errorf("%s: without a new keyring %s = %v, want unknown", answer, check, noKeyringChecks[check])
				}
			}
			if len(noKeyring.simLog) != 0 {
				t.Errorf("%s: without a new keyring this ran: %v", answer, noKeyring.simLog)
			}
		}
		sudoNoPathSim := map[string]any{
			"euid":          0,
			"identity":      exposurePassSim["identity"],
			"socket_access": map[string]any{"501": false, "10000": false},
			"sudo_paths":    []any{},
		}
		sudoNoPath := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "sudo-nopath.json"), "--dry-run"),
			map[string]string{}, sudoNoPathSim)
		if sudoNoPath.exitCode != 0 {
			t.Fatalf("sudo no-path dry-run failed: %d\n%s%s", sudoNoPath.exitCode, sudoNoPath.stdout, sudoNoPath.stderr)
		}
		sudoNoPathChecks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(sudoNoPath.stdout)), "exposure_checks")
		if sudoNoPathChecks["passwordless_sudo_for_ds"] != "unknown" {
			t.Fatalf("sudo no-path result = %v", sudoNoPathChecks)
		}
		missingDockerSim := map[string]any{
			"euid": 0,
			"identity": map[string]any{
				"ds_present": true,
				"ds_uid":     501,
				"ds_gid":     20,
				"groups":     []any{map[string]any{"name": "staff", "gid": 20, "members": []any{}}},
			},
			"socket_access": map[string]any{"501": false, "10000": false},
			"sudo_paths":    []any{},
		}
		missingDocker := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "no-docker-group.json"), "--dry-run"),
			map[string]string{}, missingDockerSim)
		if missingDocker.exitCode != 0 {
			t.Fatalf("missing docker group dry-run failed: %d\n%s%s", missingDocker.exitCode, missingDocker.stdout, missingDocker.stderr)
		}
		missingDockerChecks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(missingDocker.stdout)), "exposure_checks")
		if len(remoteAlphaIdentityHelperRulesSlice(t, missingDockerChecks, "docker_group_members")) != 0 ||
			missingDockerChecks["ds_in_docker_group"] != false {
			t.Fatalf("missing docker group checks = %v", missingDockerChecks)
		}
		missingDSSim := map[string]any{
			"euid": 0,
			"identity": map[string]any{
				"ds_present": false,
				"ds_uid":     501,
				"ds_gid":     20,
				"groups":     []any{map[string]any{"name": "staff", "gid": 20, "members": []any{}}},
			},
			"socket_access": map[string]any{"501": false, "10000": false},
			"sudo_paths":    []any{"/usr/bin/sudo"},
		}
		missingDS := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "no-ds.json"), "--dry-run"),
			map[string]string{}, missingDSSim)
		if missingDS.exitCode != 0 {
			t.Fatalf("missing ds dry-run failed: %d\n%s%s", missingDS.exitCode, missingDS.stdout, missingDS.stderr)
		}
		missingDSChecks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(missingDS.stdout)), "exposure_checks")
		if missingDSChecks["ds_in_docker_group"] != "unknown" ||
			missingDSChecks["passwordless_sudo_for_ds"] != "unknown" ||
			missingDSChecks["ds_direct_socket_access"] != "unknown" {
			t.Fatalf("missing ds checks = %v", missingDSChecks)
		}
		nonRootExposureSim := map[string]any{
			"euid": 501,
			"identity": map[string]any{
				"ds_present": true,
				"ds_uid":     501,
				"ds_gid":     20,
				"groups":     []any{map[string]any{"name": "staff", "gid": 20, "members": []any{}}},
			},
			"sudo_paths": []any{"/usr/bin/sudo"},
		}
		nonRootExposure := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "nonroot-exposure.json"), "--dry-run"),
			map[string]string{}, nonRootExposureSim)
		if nonRootExposure.exitCode != 0 {
			t.Fatalf("non-root exposure dry-run failed: %d\n%s%s", nonRootExposure.exitCode, nonRootExposure.stdout, nonRootExposure.stderr)
		}
		nonRootChecks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(nonRootExposure.stdout)), "exposure_checks")
		if nonRootChecks["ds_direct_socket_access"] != "unknown" ||
			nonRootChecks["uid_10000_direct_socket_access"] != "unknown" ||
			nonRootChecks["passwordless_sudo_for_ds"] != "unknown" {
			t.Fatalf("non-root exposure checks = %v", nonRootChecks)
		}
		forkCases := []struct {
			name   string
			status int
			want   string
		}{
			{"exit-ten", 10 << 8, "true"},
			{"exit-eleven", 11 << 8, "false"},
			{"exit-twelve", 12 << 8, "unknown"},
			{"signaled-with-exit-ten-bits", (10 << 8) | 1, "unknown"},
			{"signaled-with-exit-eleven-bits", (11 << 8) | 1, "unknown"},
			{"signaled", 15, "unknown"},
		}
		for _, tc := range forkCases {
			t.Run("ForkStatus/"+tc.name, func(t *testing.T) {
				sim := map[string]any{
					"euid":        0,
					"fork_status": tc.status,
					"identity": map[string]any{
						"ds_present": true,
						"ds_uid":     501,
						"ds_gid":     20,
						"groups":     []any{},
					},
				}
				result := runRemoteAlphaIdentityHelperRules(t, fixture,
					remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "fork.json"), "--dry-run"),
					map[string]string{}, sim)
				if result.exitCode != 0 {
					t.Fatalf("fork status dry-run failed: %d\n%s%s", result.exitCode, result.stdout, result.stderr)
				}
				checks := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesDecode(t, []byte(result.stdout)), "exposure_checks")
				if checks["ds_direct_socket_access"] != tc.want || checks["uid_10000_direct_socket_access"] != tc.want {
					t.Fatalf("fork status %d checks = %v, want %s", tc.status, checks, tc.want)
				}
			})
		}
	})

	t.Run("FaultsTimeoutsAndCallOrder", func(t *testing.T) {
		t.Parallel()
		missingSim := map[string]any{
			"missing_commands": []any{"spire-agent", "spire-server", "systemctl", "docker", "nomad"},
		}
		missing := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "missing.json"), "--dry-run"),
			map[string]string{}, missingSim)
		if missing.exitCode != 0 {
			t.Fatalf("missing commands dry-run failed: %d\n%s%s", missing.exitCode, missing.stdout, missing.stderr)
		}
		missingPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(missing.stdout))
		missingHealth := remoteAlphaIdentityHelperRulesObject(t, missingPayload, "health")
		if missingHealth["spire_server_health"] != false || missingHealth["spire_agent_health"] != false ||
			missingHealth["spire_server_active"] != "unknown" || missingHealth["spire_agent_active"] != "unknown" ||
			missingHealth["docker_active"] != "unknown" || missingHealth["nomad_active"] != "unknown" {
			t.Fatalf("missing commands health = %v", missingHealth)
		}
		missingSpire := remoteAlphaIdentityHelperRulesObject(t, missingPayload, "spire")
		missingServer := remoteAlphaIdentityHelperRulesObject(t, missingSpire, "server_healthcheck")
		if missingServer["status"] != "fail" || missingServer["returncode"] != nil || missingServer["detail"] != "command not found: spire-server" {
			t.Fatalf("missing server healthcheck = %v", missingServer)
		}
		missingAgent := remoteAlphaIdentityHelperRulesObject(t, missingSpire, "agent_healthcheck")
		if missingAgent["status"] != "fail" || missingAgent["returncode"] != nil || missingAgent["detail"] != "command not found: spire-agent" {
			t.Fatalf("missing agent healthcheck = %v", missingAgent)
		}
		missingReg := remoteAlphaIdentityHelperRulesObject(t, missingSpire, "registration")
		if missingReg["status"] != "not_found" || missingReg["command_status"] != "fail" ||
			missingReg["error"] != "command not found: spire-server" {
			t.Fatalf("missing registration = %v", missingReg)
		}
		missingDocker := remoteAlphaIdentityHelperRulesObject(t, missingPayload, "docker_readiness")
		if missingDocker["service_active"] != "unknown" || missingDocker["docker_info"] != "fail" || missingDocker["ready"] != false {
			t.Fatalf("missing docker readiness = %v", missingDocker)
		}
		missingNomad := remoteAlphaIdentityHelperRulesObject(t, missingPayload, "nomad_readiness")
		if missingNomad["service_active"] != "unknown" || missingNomad["node_status"] != "fail" ||
			missingNomad["node_count"] != float64(0) || missingNomad["node_ready"] != false || missingNomad["ready"] != false {
			t.Fatalf("missing nomad readiness = %v", missingNomad)
		}
		missingReasons := remoteAlphaIdentityHelperRulesStringList(t, remoteAlphaIdentityHelperRulesSlice(t, missingPayload, "reasons"))
		for _, reason := range []string{
			"spire_server_health_failed",
			"spire_agent_health_failed",
			"workload_registration_missing",
			"alpha_root_selectors_not_observed",
			"docker_readiness_not_proven",
			"nomad_readiness_not_proven",
		} {
			if !slices.Contains(missingReasons, reason) {
				t.Fatalf("missing reasons lack %q: %v", reason, missingReasons)
			}
		}
		timeoutSim := map[string]any{
			"timeout_commands": []any{"es-runtime-support", "spire-agent"},
		}
		timeoutRun := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "timeout.json"), "--dry-run"),
			map[string]string{}, timeoutSim)
		if timeoutRun.exitCode != 0 {
			t.Fatalf("timeout dry-run failed: %d\n%s%s", timeoutRun.exitCode, timeoutRun.stdout, timeoutRun.stderr)
		}
		timeoutPayload := remoteAlphaIdentityHelperRulesDecode(t, []byte(timeoutRun.stdout))
		timeoutHelper := remoteAlphaIdentityHelperRulesObject(t, timeoutPayload, "helper_binary")
		wantHelperTimeout := "command timed out: " + filepath.Join(fixture.binDir, "es-runtime-support")
		if timeoutHelper["status"] != "pass" {
			t.Fatalf("timeout helper status = %v", timeoutHelper["status"])
		}
		if excerpt, ok := timeoutHelper["help_excerpt"].([]any); !ok || len(excerpt) != 1 || excerpt[0] != wantHelperTimeout {
			t.Fatalf("timeout helper help_excerpt = %#v, want %q", timeoutHelper["help_excerpt"], wantHelperTimeout)
		}
		timeoutAgent := remoteAlphaIdentityHelperRulesObject(t, remoteAlphaIdentityHelperRulesObject(t, timeoutPayload, "spire"), "agent_healthcheck")
		if timeoutAgent["status"] != "fail" || timeoutAgent["returncode"] != nil || timeoutAgent["detail"] != "command timed out: spire-agent" {
			t.Fatalf("timeout agent healthcheck = %v", timeoutAgent)
		}
		got := remoteAlphaIdentityHelperRulesStrings(t, timeoutPayload, "reasons")
		if !slices.Contains(got, "spire_agent_health_failed") {
			t.Fatalf("timeout reasons = %v", got)
		}
		orderRun := runRemoteAlphaIdentityHelperRules(t, fixture,
			remoteAlphaIdentityHelperRulesArgs(fixture, filepath.Join(t.TempDir(), "order.json"), "--dry-run"),
			map[string]string{}, remoteAlphaIdentityHelperRulesSimBase())
		if orderRun.exitCode != 0 {
			t.Fatalf("order dry-run failed: %d\n%s%s", orderRun.exitCode, orderRun.stdout, orderRun.stderr)
		}
		type remoteAlphaIdentityHelperRulesWantCall struct {
			args    []string
			timeout float64
		}
		wantCalls := []remoteAlphaIdentityHelperRulesWantCall{
			{[]string{filepath.Join(fixture.binDir, "es-runtime-support")}, 5},
			{[]string{"spire-agent", "healthcheck", "-socketPath", fixture.defaultAgentPath}, 10},
			{[]string{"spire-server", "healthcheck", "-socketPath", fixture.defaultServerPath}, 10},
			{[]string{"systemctl", "is-active", "spire-server"}, 5},
			{[]string{"systemctl", "is-active", "spire-agent"}, 5},
			{[]string{"spire-server", "entry", "show", "-spiffeID", "spiffe://execution.internal/workload", "-socketPath", fixture.defaultServerPath}, 10},
			{[]string{"systemctl", "is-active", "docker"}, 5},
			{[]string{"docker", "info"}, 10},
			{[]string{"systemctl", "is-active", "nomad"}, 5},
			{[]string{"nomad", "node", "status", "-json"}, 10},
		}
		if len(orderRun.subCalls) != len(wantCalls) {
			t.Fatalf("subprocess call count = %d, want %d: %+v", len(orderRun.subCalls), len(wantCalls), orderRun.subCalls)
		}
		for index, want := range wantCalls {
			got := orderRun.subCalls[index]
			if !slices.Equal(got.Args, want.args) {
				t.Fatalf("subprocess call %d args = %v, want %v", index, got.Args, want.args)
			}
			if got.Timeout == nil || *got.Timeout != want.timeout {
				t.Fatalf("subprocess call %d timeout = %v, want %v", index, got.Timeout, want.timeout)
			}
		}
	})
}
