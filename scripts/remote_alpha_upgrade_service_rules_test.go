package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

const serviceUpgradeRulesStatWrapper = `
import importlib.util, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
target = os.path.abspath(sys.argv[2])
field = sys.argv[3]
value = int(sys.argv[4])
orig_stat = os.stat
orig_lstat = os.lstat
orig_fstat = os.fstat
orig_open = os.open
fd_paths = {}

def same(path):
    if not isinstance(path, (str, bytes, os.PathLike)):
        return False
    try:
        return os.path.abspath(os.fspath(path)) == target
    except Exception:
        return False

def fix(st):
    if st is None:
        return st
    values = list(st)
    if field == "uid":
        values[4] = value
    elif field == "gid":
        values[5] = value
    elif field == "mode":
        values[0] = (st.st_mode & ~0o7777) | value
    return os.stat_result(tuple(values))

def stat(path, *args, **kwargs):
    st = orig_stat(path, *args, **kwargs)
    return fix(st) if same(path) else st

def lstat(path, *args, **kwargs):
    st = orig_lstat(path, *args, **kwargs)
    return fix(st) if same(path) else st

def fstat(fd):
    st = orig_fstat(fd)
    return fix(st) if fd_paths.get(fd) == target else st

def open_(path, *args, **kwargs):
    fd = orig_open(path, *args, **kwargs)
    if same(path):
        fd_paths[fd] = target
    return fd

os.stat = stat
os.lstat = lstat
os.fstat = fstat
os.open = open_
sys.exit(upgrade.main(sys.argv[5:]))
`

const serviceUpgradeRulesHTTPSGetScript = `
import importlib.util, json, subprocess, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
seen = {}

def fake_run(args, timeout=60, **kwargs):
    seen["args"] = list(args)
    seen["timeout"] = timeout
    return subprocess.CompletedProcess(args, 0, b'{"status":"healthy","ready":true}\n200', b"")

upgrade.run = fake_run
caller = upgrade.Caller("/ca.pem", "/cert.pem", "/key.pem", "server.ars.internal")
status = upgrade.https_get(caller, "10.0.0.10", 8442, "/health")
print(json.dumps({"args": seen["args"], "timeout": seen["timeout"], "status": status}))
`

const serviceUpgradeRulesSyncWaitScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
os.environ.pop("SERVICE_UPGRADE_TEST_WAIT_SECONDS", None)
clock = [0.0]
upgrade.run_mark = lambda: None
upgrade.runtime_record = lambda: ("under way", b'{"sync_under_way":"x"}', "file")
upgrade.time.monotonic = lambda: clock[0]

def sleep(seconds):
    clock[0] += 1.0

upgrade.time.sleep = sleep
message = upgrade.failed_sync()
print(json.dumps({"elapsed": clock[0], "message": message}))
`

const serviceUpgradeRulesStartFailSystemctl = `#!/usr/bin/env bash
set -u
s=%q
if [[ "$1" == "--no-block" && "$2" == "start" && "$3" == "es" && ! -e "$s/start-failed-once" ]]; then
  touch "$s/start-failed-once"
  echo "Job for es.service failed" >&2
  exit 1
fi
exec "$(dirname "$0")/systemctl.real" "$@"
`

const serviceUpgradeRulesRuntimeRecordScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
folder = os.path.join(sys.argv[2], "run", "ars")
os.makedirs(folder, 0o700)
record = os.path.join(folder, "ars-sync-state")
with open(record, "wb") as handle:
    handle.write(b" " * 4096)
real = upgrade.read_regular_file
calls = {"count": 0}

def fake(*args, **kwargs):
    calls["count"] += 1
    if calls["count"] > 2:
        raise FileNotFoundError("record gone after two reads")
    return real(*args, **kwargs)

upgrade.read_regular_file = fake
state, data, file = upgrade.runtime_record()
print(json.dumps({"state": state, "calls": calls["count"]}))
`

const serviceUpgradeRulesLeftBehindScript = `
import errno
import importlib.util
import json
import os
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
scenario = sys.argv[3]
target = "/var/lib/execution-substrate/ars/blobs/.ars-running"
boot_id_path = os.path.join(sys.argv[2], "proc", "sys", "kernel", "random", "boot_id")
os.makedirs(os.path.dirname(boot_id_path), exist_ok=True)
with open(boot_id_path, "w", encoding="ascii") as handle:
    handle.write("0b1c2d3e-4f50-4a61-8b72-9c83ad94be05\\n")
path = upgrade.host(target)
os.makedirs(os.path.dirname(path), exist_ok=True)
real_lstat = os.lstat
real_open = os.open
removed = [False]

def write_mark():
    content = '{"boot_id":"0b1c2d3e-4f50-4a61-8b72-9c83ad94be05","runtime_record":"/run/ars/ars-sync-state"}'
    with open(path, "w", encoding="ascii") as handle:
        handle.write(content)
    os.chmod(path, 0o600)

def unlink_after_lstat(file_path, *args, **kwargs):
    st = real_lstat(file_path, *args, **kwargs)
    if removed[0] is False and os.path.abspath(os.fspath(file_path)) == os.path.abspath(path):
        removed[0] = True
        os.unlink(file_path)
    return st

def refuse_open(file_path, *args, **kwargs):
    if os.path.abspath(os.fspath(file_path)) == os.path.abspath(path):
        raise PermissionError(errno.EACCES, "Permission denied", file_path)
    return real_open(file_path, *args, **kwargs)

if scenario == "removed":
    write_mark()
    os.lstat = unlink_after_lstat
elif scenario == "missing":
    pass
elif scenario == "link":
    os.symlink("/nowhere", path)
elif scenario == "folder":
    os.mkdir(path)
elif scenario == "unreadable":
    write_mark()
    os.open = refuse_open
else:
    raise ValueError(scenario)
when, content = upgrade.left_behind(target)
print(json.dumps({"when": when, "content": content, "removed": removed[0]}))
`

const serviceUpgradeRulesCleanupScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
upgrade.remove_copies({"/gone/file": ".tmp"})
print(json.dumps({"ok": True}))
`

const serviceUpgradeRulesHoldPathScript = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
upgrade.replace_host_file = lambda *args, **kwargs: None
upgrade.systemctl = lambda *args, **kwargs: ""
upgrade.unit_properties = lambda *names: {"DropInPaths": "/run/systemd/system/ars.service.d/90-reboot-first.conf.old"}
try:
    upgrade.hold_until_reboot()
    print(json.dumps({"refused": False}))
except upgrade.Refusal as exc:
    print(json.dumps({"refused": True, "error": str(exc)}))
`

const serviceUpgradeRulesNoteSyncScript = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
answers = iter(["first", "second"])
upgrade.failed_sync = lambda kept=None: next(answers)
report = {}
upgrade.note_failed_sync(report)
upgrade.note_failed_sync(report)
print(json.dumps(report))
`

const serviceUpgradeRulesRanBeforeScript = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
print(json.dumps(upgrade.ran_before({})))
`

const serviceUpgradeRulesRestoreFailureScript = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("egs")
upgrade.set_host_root(sys.argv[2])
upgrade.restore_files = lambda report, steps, entries: (False, True)
upgrade.restart_service = lambda: None
upgrade.failed_sync = lambda kept=None: "ARS failed to sync"
report = {"schema": "x"}
upgrade.restore(report, {}, [], [], [])
print(json.dumps({"failed_sync": report.get("failed_sync")}))
`

func serviceUpgradeRulesEditConfig(t *testing.T, h *agsHost, change func(map[string]any)) {
	t.Helper()
	doc := agsConfigDoc(t, h.read(h.config()))
	change(doc)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h.write(h.config(), append(data, '\n'), 0o640)
}

func serviceUpgradeRulesNestedKeys(t *testing.T, data []byte, wanted string) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		t.Fatalf("not a JSON object: %v %v", token, err)
	}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		key, ok := token.(string)
		if !ok {
			t.Fatalf("token %v is not an object key", token)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		if key == wanted {
			return topLevelKeys(t, raw)
		}
	}
	t.Fatalf("no object key %q", wanted)
	return nil
}

func serviceUpgradeRulesTrustModel(t *testing.T, sequence int) string {
	t.Helper()
	doc := agsConfigDoc(t, []byte(egsTrustModel(t, egsBoxTrust(), nil)))
	doc["trust_model"].(map[string]any)["sequence"] = sequence
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func serviceUpgradeRulesEditManifest(t *testing.T, h *agsHost, dir string, change func(map[string]any)) {
	t.Helper()
	manifest := h.record(dir, "manifest.json")
	change(manifest)
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func serviceUpgradeRulesWriteJSON(t *testing.T, path string, doc any) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func serviceUpgradeRulesRunWithStat(t *testing.T, h *agsHost, target, field string, value int, args ...string) (string, string, int) {
	t.Helper()
	base := h.command(args...)
	cmdArgs := []string{"-I", "-B", "-c", serviceUpgradeRulesStatWrapper, repoPath(upgradeServicePython)}
	cmdArgs = append(cmdArgs, target, field, fmt.Sprint(value))
	cmdArgs = append(cmdArgs, base.Args[4:]...)
	cmd := exec.Command(base.Args[0], cmdArgs...)
	cmd.Dir = base.Dir
	cmd.Env = base.Env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run statement wrapper: %v", err)
		}
		code = exitErr.ExitCode()
	}
	h.noKey("output of wrapped "+strings.Join(args, " "), stdout.String()+stderr.String())
	return stdout.String(), stderr.String(), code
}

func TestServiceUpgradeRulesHealthAnswerNeedsHealthyStatusAndBoolReady(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	for _, tc := range []struct {
		name string
		body string
	}{
		{"ServiceUpgradeRules status healthy but ready false", `{"status":"healthy","ready":false}`},
		{"ServiceUpgradeRules status unhealthy but ready true", `{"status":"unhealthy","ready":true}`},
		{"ServiceUpgradeRules ready is a number", `{"status":"healthy","ready":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			h.mark("answer-ars", tc.body)
			before := h.tree()
			report, _, code := h.check()
			if code != 1 || !strings.Contains(strings.Join(problemsOf(report), "\n"),
				"ARS must run and answer /health as ready before the upgrade") {
				t.Fatalf("check: exit %d problems %q", code, problemsOf(report))
			}
			requireSameTree(t, "a refused check", before, h.tree())
		})
	}
}

func TestServiceUpgradeRulesConfigAddressRefusesBadShapeAndPortLimits(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"ServiceUpgradeRules http is a list", func(doc map[string]any) { doc["http"] = []any{1} }},
		{"ServiceUpgradeRules bind_address is empty", func(doc map[string]any) {
			doc["http"].(map[string]any)["bind_address"] = ""
		}},
		{"ServiceUpgradeRules bind_address has a port", func(doc map[string]any) {
			doc["http"].(map[string]any)["bind_address"] = "127.0.0.1:8442"
		}},
		{"ServiceUpgradeRules port is a string", func(doc map[string]any) { doc["http"].(map[string]any)["port"] = "8442" }},
		{"ServiceUpgradeRules port is boolean", func(doc map[string]any) { doc["http"].(map[string]any)["port"] = true }},
		{"ServiceUpgradeRules port above the range", func(doc map[string]any) { doc["http"].(map[string]any)["port"] = 65536 }},
		{"ServiceUpgradeRules port zero", func(doc map[string]any) { doc["http"].(map[string]any)["port"] = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			serviceUpgradeRulesEditConfig(t, h, tc.change)
			before := h.tree()
			report, _, code := h.check()
			if code != 1 || !strings.Contains(strings.Join(problemsOf(report), "\n"), "http.bind_address") {
				t.Fatalf("check: exit %d problems %q", code, problemsOf(report))
			}
			requireSameTree(t, "a refused check", before, h.tree())
		})
	}
	t.Run("ServiceUpgradeRules highest valid port is accepted", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		serviceUpgradeRulesEditConfig(t, h, func(doc map[string]any) { doc["http"].(map[string]any)["port"] = 65535 })
		h.mark("port-65535", "ars")
		report, _, code := h.check()
		if code != 0 || report["result"] != "ready" {
			t.Fatalf("check: exit %d result %v problems %q", code, report["result"], problemsOf(report))
		}
	})
}

func TestServiceUpgradeRulesAddsRuntimeDirAsLastStorageField(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	old := h.read(h.config())
	h.upgrade()
	now := h.read(h.config())
	want := []string{"root_dir", "index_file", "runtime_dir"}
	if got := serviceUpgradeRulesNestedKeys(t, now, "storage"); !reflect.DeepEqual(got, want) {
		t.Fatalf("storage keys %v, want %v (old %v)", got, want, serviceUpgradeRulesNestedKeys(t, old, "storage"))
	}
}

func TestServiceUpgradeRulesRefusesWrongTypeStorage(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	for _, value := range []any{[]any{}, "storage", 7} {
		t.Run(fmt.Sprintf("ServiceUpgradeRules storage %T", value), func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			serviceUpgradeRulesEditConfig(t, h, func(doc map[string]any) { doc["storage"] = value })
			before := h.tree()
			report, _, code := h.check()
			if code != 1 || !strings.Contains(strings.Join(problemsOf(report), "\n"), "ars.json has no storage object") {
				t.Fatalf("storage %v: exit %d problems %q", value, code, problemsOf(report))
			}
			requireSameTree(t, "a refused check", before, h.tree())
		})
	}
}

func TestServiceUpgradeRulesEGSBackupNamesItsFilesInRefusal(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheckBeforePathRule(t, "egsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	serviceUpgradeRulesEditManifest(t, h, dir, func(manifest map[string]any) {
		manifest["files"] = manifest["files"].([]any)[:1]
	})
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	if code != 1 || !strings.Contains(stderr, "refused: the backup manifest does not list the binary and egs.json\n") {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesTrustModelSequenceComesFromEGSConfig(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheckBeforePathRule(t, "egsconfigcheck"))
	serviceUpgradeRulesEditConfig(t, h, func(doc map[string]any) {
		doc["publication"].(map[string]any)["update_revision"] = 11
	})
	h.mark("trust-model", serviceUpgradeRulesTrustModel(t, 11))
	report := h.upgrade()
	got := report["after"].(map[string]any)["trust_model"].(map[string]any)["sequence"]
	if got != float64(11) {
		t.Fatalf("trust model sequence %v, want 11", got)
	}
}

func TestServiceUpgradeRulesRollbackRefusesHiddenBackupFolder(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	hidden := filepath.Join(filepath.Dir(dir), ".hidden")
	if err := os.Rename(dir, hidden); err != nil {
		t.Fatal(err)
	}
	before := h.tree()
	_, stderr, code := h.rollback(hidden)
	if code != 1 || !strings.Contains(stderr, "is not a folder directly under /var/backups/execution-substrate-ars-upgrade") {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesRollbackRefusesWritableBackupFolder(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	if code != 1 || !strings.Contains(stderr, "refused: the backup folder must be a 0700 folder root owns\n") {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesRollbackChecksBackupOwnersAndCopy(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	t.Run("ServiceUpgradeRules backup folder owner", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		before := h.tree()
		_, stderr, code := serviceUpgradeRulesRunWithStat(t, h, dir, "uid", os.Getuid()+1,
			"rollback", "--backup-dir", dir)
		if code != 1 || !strings.Contains(stderr, "refused: the backup folder must be a 0700 folder root owns\n") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("ServiceUpgradeRules backup root owner", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		root := h.path(h.backupRoot())
		before := h.tree()
		_, stderr, code := serviceUpgradeRulesRunWithStat(t, h, root, "uid", os.Getuid()+1,
			"rollback", "--backup-dir", dir)
		if code != 1 || !strings.Contains(stderr, "refused: /"+h.backupRoot()+" must be a folder root owns\n") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("ServiceUpgradeRules manifest owner uid", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		serviceUpgradeRulesEditManifest(t, h, dir, func(manifest map[string]any) {
			entry := manifest["files"].([]any)[0].(map[string]any)
			entry["uid"] = int(entry["uid"].(float64)) + 1
		})
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "the backup manifest gives /usr/local/lib/execution-substrate/bin/ars another owner or mode") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("ServiceUpgradeRules manifest owner gid", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		serviceUpgradeRulesEditManifest(t, h, dir, func(manifest map[string]any) {
			entry := manifest["files"].([]any)[0].(map[string]any)
			entry["gid"] = int(entry["gid"].(float64)) + 1
		})
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "the backup manifest gives /usr/local/lib/execution-substrate/bin/ars another owner or mode") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("ServiceUpgradeRules changed backup copy bytes", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		path := filepath.Join(dir, "ars.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data[0] ^= 1
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "the backup copy of /etc/execution-substrate/ars.json does not match its manifest") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("ServiceUpgradeRules backup copy size in manifest", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		serviceUpgradeRulesEditManifest(t, h, dir, func(manifest map[string]any) {
			entry := manifest["files"].([]any)[1].(map[string]any)
			entry["size"] = int(entry["size"].(float64)) + 1
		})
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "the backup copy of /etc/execution-substrate/ars.json does not match its manifest") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("ServiceUpgradeRules invalid backup commit", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		serviceUpgradeRulesEditManifest(t, h, dir, func(manifest map[string]any) { manifest["commit"] = "not-a-commit" })
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "refused: the backup manifest is not one of this upgrade\n") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
}

func TestServiceUpgradeRulesApplyReportsSummaryWriteFailure(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=write-summary.json")
	report, stderr, code := h.apply()
	h.env = h.env[:len(h.env)-1]
	if code != 1 || report["result"] != "upgraded" || !strings.Contains(stderr, "could not be written") ||
		!strings.Contains(stderr, "No space left on device") || strings.Contains(stderr, "Traceback") {
		t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
	}
	dir := h.onlyBackup()
	if _, err := os.Lstat(filepath.Join(dir, "summary.json")); !os.IsNotExist(err) {
		t.Fatalf("summary.json exists after a failed write (%v)", err)
	}
	check, _, code := h.check()
	if code != 1 || !strings.Contains(strings.Join(problemsOf(check), "\n"), "an upgrade did not finish") {
		t.Fatalf("check: exit %d problems %q", code, problemsOf(check))
	}
	rollbackReport, stderr, code := h.rollback(dir)
	if code != 0 || rollbackReport["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, rollbackReport["result"], stderr)
	}
	h.requireOldARS(oldConfig)
}

func TestServiceUpgradeRulesCheckReportsUnreadableUnfinishedBackup(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	if err := os.Remove(filepath.Join(dir, "summary.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	shown := strings.TrimPrefix(dir, h.root)
	report, _, code := h.check()
	if code != 1 {
		t.Fatalf("check: exit %d", code)
	}
	requireProblem(t, report, "a rollback cannot read that backup (the backup manifest")
	requireProblem(t, report, "once the host is settled by hand, move "+shown+" out of /var/backups/execution-substrate-ars-upgrade")
}

func TestServiceUpgradeRulesCheckNamesRollbackStartedWithDifferentID(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.upgrade()
	dir := h.onlyBackup()
	serviceUpgradeRulesWriteJSON(t, filepath.Join(dir, "rollback-started.json"), map[string]any{"rollback_id": "first"})
	serviceUpgradeRulesWriteJSON(t, filepath.Join(dir, "rollback.json"), map[string]any{"rollback_id": "second", "result": "rolled_back"})
	shown := strings.TrimPrefix(dir, h.root)
	report, _, code := h.check()
	if code != 1 {
		t.Fatalf("check: exit %d", code)
	}
	requireProblem(t, report, "a rollback of "+shown+" did not finish")
	rollbackReport, stderr, code := h.rollback(dir)
	if code != 0 || rollbackReport["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, rollbackReport["result"], stderr)
	}
	h.requireOldARS(oldConfig)
}

func TestServiceUpgradeRulesRollbackRecordsSignalAndContinues(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.upgrade()
	dir := h.onlyBackup()
	process, resume := h.pausedProcess("write-rollback-started.json", "rollback", "--backup-dir", dir)
	if err := process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	out, code := resume()
	if code != 0 {
		t.Fatalf("rollback: exit %d\n%s", code, out)
	}
	report := h.record(dir, "rollback.json")
	if report["result"] != "rolled_back" {
		t.Fatalf("rollback result %v, want rolled_back", report["result"])
	}
	requireStrings(t, "signals received", stringsOf(report["signals_received"]), []string{"SIGTERM"})
	h.requireOldARS(oldConfig)
}

func TestServiceUpgradeRulesAsksHealthOverHTTPSWithFixedTimeout(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesHTTPSGetScript, repoPath(upgradeServicePython))
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("https_get: %v\n%s", err, out)
	}
	var got struct {
		Args    []string
		Timeout int
		Status  []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("https_get output %q: %v", out, err)
	}
	wantArgs := []string{
		"/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https", "-sS", "-m", "10", "-w", "\n%{http_code}",
		"--cacert", "/ca.pem", "--cert", "/cert.pem", "--key", "/key.pem", "--connect-to",
		"server.ars.internal:8442:10.0.0.10:8442", "https://server.ars.internal:8442/health",
	}
	if !reflect.DeepEqual(got.Args, wantArgs) || got.Timeout != 15 {
		t.Fatalf("https_get ran %v with timeout %d; want %v with 15", got.Args, got.Timeout, wantArgs)
	}
	requireStrings(t, "https_get status", got.Status, []string{"200", `{"status":"healthy","ready":true}`})
}

func TestServiceUpgradeRulesBackupFolderAndCopiesArePrivate(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheckBeforePathRule(t, "egsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	if mode := fileMode(t, dir).Perm(); mode != 0o700 {
		t.Fatalf("backup folder mode %v, want 0700", mode)
	}
	if mode := fileMode(t, h.path(h.backupRoot())).Perm(); mode != 0o700 {
		t.Fatalf("backup root mode %v, want 0700", mode)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		if mode := fileMode(t, filepath.Join(dir, entry.Name())).Perm(); mode != 0o600 {
			t.Fatalf("backup file %s mode %v, want 0600", entry.Name(), mode)
		}
	}
}

func TestServiceUpgradeRulesESDependencyNamesAbsolutePathsAndObjectConfig(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheckBeforePathRule(t, "arsconfigcheck")
	t.Run("ServiceUpgradeRules relative CA starting with a dot", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.editES(func(doc map[string]any) {
			settings := doc["dependencies"].(map[string]any)["artifact_registry"].(map[string]any)
			settings["root_ca_file"] = "./ca.pem"
		})
		before := h.tree()
		report, _, code := h.check()
		if code != 1 || !strings.Contains(strings.Join(problemsOf(report), "\n"), "has no root_ca_file with an absolute path") {
			t.Fatalf("check: exit %d problems %q", code, problemsOf(report))
		}
		requireSameTree(t, "a refused check", before, h.tree())
	})
	t.Run("ServiceUpgradeRules es.json is a string", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.write("etc/execution-substrate/es.json", []byte(`"not an object"`), 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 || !strings.Contains(strings.Join(problemsOf(report), "\n"), "es.json is not a JSON object") {
			t.Fatalf("check: exit %d problems %q", code, problemsOf(report))
		}
		requireSameTree(t, "a refused check", before, h.tree())
	})
	t.Run("ServiceUpgradeRules ags.json is a number", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.write("etc/execution-substrate/ags.json", []byte(`7`), 0o640)
		before := h.tree()
		report, _, code := h.check()
		if code != 1 || !strings.Contains(strings.Join(problemsOf(report), "\n"), "ags.json is not a JSON object") {
			t.Fatalf("check: exit %d problems %q", code, problemsOf(report))
		}
		requireSameTree(t, "a refused check", before, h.tree())
	})
}

func TestServiceUpgradeRulesSyncWaitLastsThirtySecondsByDefault(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesSyncWaitScript,
		repoPath(upgradeServicePython), t.TempDir())
	cmd.Dir = t.TempDir()
	cmd.Env = nil
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "SERVICE_UPGRADE_TEST_WAIT_SECONDS=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed_sync: %v\n%s", err, out)
	}
	var got struct {
		Elapsed float64
		Message string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("failed_sync output %q: %v", out, err)
	}
	if got.Elapsed != 30 || !strings.Contains(got.Message, "did not end the sync") {
		t.Fatalf("sync wait ended after %v seconds: %q, want 30 and the did-not-end refusal", got.Elapsed, got.Message)
	}
}

func TestServiceUpgradeRulesRollbackDoesNotFailWhenServiceHasNoMainProcess(t *testing.T) {
	t.Parallel()
	h := newEGSHost(t, buildConfigCheckBeforePathRule(t, "egsconfigcheck"))
	oldConfig := h.read(h.config())
	h.upgrade()
	h.mark("fail-restart-egs-once", "")
	report, stderr, code := h.rollback(h.onlyBackup())
	if code != 1 || report["result"] != "rolled_back_unhealthy" {
		t.Fatalf("rollback: exit %d result %v failure %v\n%s", code, report["result"], report["rollback_failure"], stderr)
	}
	if _, there := report["rollback_failure"]; there {
		t.Fatalf("rollback failed instead of being unhealthy: %v", report["rollback_failure"])
	}
	h.requireOldEGS(oldConfig)
}

func TestServiceUpgradeRulesRejectsUppercaseBootIDInMarker(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	h.put(arsIndexMarker, syncMarker(strings.ToUpper(earlierBoot)))
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	want := undatedMarkerProblem(arsIndexMarker) + ": reboot the host first; nothing was changed"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesRunMarkInSameFolderAsStorageRoot(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	serviceUpgradeRulesEditConfig(t, h, func(doc map[string]any) {
		doc["storage"].(map[string]any)["root_dir"] = "/var/lib/execution-substrate/ars"
	})
	h.upgrade()
	dir := h.onlyBackup()
	if err := os.RemoveAll(h.path("run/ars")); err != nil {
		t.Fatal(err)
	}
	h.put("var/lib/execution-substrate/ars/.ars-running", runMark(thisBoot, "/"+arsRuntimeRecord))
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	want := "upgrade refused: ARS did not end in order (/var/lib/execution-substrate/ars/.ars-running is there), and /run/ars/ars-sync-state " +
		"is gone, so a sync may have failed unseen, and ARS must not write again before the host reboots: reboot the host first; nothing was changed\n"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesRefusesIncompleteBackupOwnedByAnotherUser(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.killAt("backup-written", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	dir := h.onlyBackup()
	before := h.tree()
	_, stderr, code := serviceUpgradeRulesRunWithStat(t, h, dir, "uid", os.Getuid()+1,
		"rollback", "--backup-dir", dir)
	if code != 1 || !strings.Contains(stderr, "is not a folder root owns") {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesRollbackFailsWhenReportCannotBeWritten(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.upgrade()
	dir := h.onlyBackup()
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=write-rollback.json")
	report, stderr, code := h.rollback(dir)
	h.env = h.env[:len(h.env)-1]
	if code != 1 || report["result"] != "rolled_back" || !strings.Contains(stderr, "could not be written") {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireOldARS(oldConfig)
}

func TestServiceUpgradeRulesApplyFailureNamesOutcomeAndLostSummary(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.mark("unhealthy-ars-after-restart-1", "")
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=write-summary.json")
	report, stderr, code := h.apply()
	h.env = h.env[:len(h.env)-1]
	if code != 1 || report["result"] != "rolled_back" || !strings.Contains(stderr, "apply failed:") ||
		!strings.Contains(stderr, "result rolled_back") || !strings.Contains(stderr, "could not be written") {
		t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
	}
}

func TestServiceUpgradeRulesApplyOwnRollbackRemovesLeftovers(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	oldConfig := h.read(h.config())
	h.mark("unhealthy-ars-after-restart-1", "")
	resume := h.pausedRun("backup-written", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	leftover := "etc/execution-substrate/.ars.json.ars-upgrade.0123"
	h.write(leftover, []byte("{}"), 0o600)
	_, code := resume()
	if code != 1 {
		t.Fatalf("apply: exit %d", code)
	}
	if _, err := os.Lstat(h.path(leftover)); !os.IsNotExist(err) {
		t.Fatalf("leftover temporary file remains (%v)", err)
	}
	h.requireOldARS(oldConfig)
}

func TestServiceUpgradeRulesRollbackReportsRestoredBuild(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	report, stderr, code := h.rollback(h.onlyBackup())
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	want := map[string]any{"go_version": "go1.26.1", "main": "execution-substrate/cmd/ars",
		"revision": agsBoxCommit, "modified": "false"}
	if !reflect.DeepEqual(report["restoring"], want) {
		t.Fatalf("restoring %v, want %v", report["restoring"], want)
	}
}

func TestServiceUpgradeRulesRollbackRefusesDoubleRollback(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	if code != 1 || !strings.Contains(stderr, "was rolled back already (result rolled_back): its files are back, so nothing was changed\n") {
		t.Fatalf("second rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused second rollback", before, h.tree())
}

func TestServiceUpgradeRulesCheckReportsUnreadableRecords(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	if err := os.WriteFile(filepath.Join(dir, "rollback.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	shown := strings.TrimPrefix(dir, h.root)
	report, _, code := h.check()
	if code != 1 {
		t.Fatalf("check: exit %d", code)
	}
	requireProblem(t, report, "cannot read the records of "+shown)
}

func TestServiceUpgradeRulesCheckDoesNotCallRolledBackBackupUnfinished(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	if err := os.Remove(filepath.Join(dir, "summary.json")); err != nil {
		t.Fatal(err)
	}
	serviceUpgradeRulesWriteJSON(t, filepath.Join(dir, "rollback-started.json"), map[string]any{"rollback_id": "same"})
	serviceUpgradeRulesWriteJSON(t, filepath.Join(dir, "rollback.json"), map[string]any{"rollback_id": "same", "result": "rolled_back"})
	report, _, code := h.check()
	if code != 0 || report["result"] != "nothing to do" {
		t.Fatalf("check: exit %d result %v problems %q", code, report["result"], problemsOf(report))
	}
}

func TestServiceUpgradeRulesWaitEndsWhenReadyWithoutWaitingOutLimit(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_WAIT_SECONDS=60")
	start := time.Now()
	report, stderr, code := h.apply()
	elapsed := time.Since(start)
	if code != 0 || report["result"] != "upgraded" {
		t.Fatalf("apply: exit %d result %v\n%s", code, report["result"], stderr)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("apply waited %v for a ready service with a 60 second limit", elapsed)
	}
}

func TestServiceUpgradeRulesStartDependentFailureStillWaitsForDependency(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.tool("systemctl.real", fmt.Sprintf(serviceFakeSystemctl, h.state, h.root, agsBoxCommit))
	h.tool("systemctl", fmt.Sprintf(serviceUpgradeRulesStartFailSystemctl, h.state))
	h.mark("down-es-at-restart-1", "failed")
	report, stderr, code := h.apply()
	if code != 1 || report["result"] != "rolled_back" ||
		!strings.Contains(fmt.Sprint(report["failure"]), "ES was ready before and is not now") {
		t.Fatalf("apply: exit %d result %v failure %v\n%s", code, report["result"], report["failure"], stderr)
	}
}

func TestServiceUpgradeRulesFailedRollbackReportsRecordWriteFailure(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	h.mark("fail-stop-ars-once", "")
	_, resume := h.pausedProcess("write-rollback.json", "rollback", "--backup-dir", dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	out, code := resume()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code != 1 || !strings.Contains(out, "could not be written") {
		t.Fatalf("rollback: exit %d\n%s", code, out)
	}
}

func TestServiceUpgradeRulesApplyRollbackReportsException(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.mark("unhealthy-ars-after-restart-1", "")
	resume := h.pausedRun("temp-written:ars", "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	if err := os.RemoveAll(h.path(arsUpgradeDropInDir)); err != nil {
		t.Fatal(err)
	}
	out, code := resume()
	if code != 1 || !strings.Contains(out, "No such file or directory") || !strings.Contains(out, "rollback_failed") {
		t.Fatalf("apply: exit %d\n%s", code, out)
	}
}

func TestServiceUpgradeRulesRollbackReportsUnreadableBackupBuild(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	copyPath := filepath.Join(dir, "ars")
	broken := []byte("not a Go binary")
	if err := os.WriteFile(copyPath, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	serviceUpgradeRulesEditManifest(t, h, dir, func(manifest map[string]any) {
		entry := manifest["files"].([]any)[0].(map[string]any)
		entry["sha256"] = sha256Hex(broken)
		entry["size"] = len(broken)
	})
	report, _, _ := h.rollback(dir)
	if !strings.Contains(fmt.Sprint(report["restoring"]), "the backup copy of /usr/local/lib/execution-substrate/bin/ars") {
		t.Fatalf("restoring %v, want the backup build's error", report["restoring"])
	}
}

func TestServiceUpgradeRulesMarkerNamedBeforeLostRunMark(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	h.put(arsIndexMarker, syncMarker(thisBoot))
	if err := os.RemoveAll(h.path("run/ars")); err != nil {
		t.Fatal(err)
	}
	h.put(arsRunMark, runMark(thisBoot, "/"+arsRuntimeRecord))
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	want := markerProblem(arsIndexMarker) + ": reboot the host first; nothing was changed"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesHoldFailureNamesDropIn(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	h.mark("sync-fails-at-stop", arsFailedSyncRecord)
	h.mark("ignores-run", "")
	report, stderr, code := h.rollback(h.onlyBackup())
	if code != 1 || report["result"] != "rollback_failed" ||
		!strings.Contains(stderr, "/run/systemd/system/ars.service.d/90-reboot-first.conf") {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
}

func TestServiceUpgradeRulesRuntimeRecordReadsTwiceOnly(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesRuntimeRecordScript,
		repoPath(upgradeServicePython), t.TempDir())
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("runtime_record: %v\n%s", err, out)
	}
	var got struct {
		State string
		Calls int
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("runtime_record output %q: %v", out, err)
	}
	if got.State != "blank" || got.Calls != 2 {
		t.Fatalf("runtime_record read %d times and returned %q, want 2 and blank", got.Calls, got.State)
	}
}

func TestServiceUpgradeRulesRunMarkRemovedWhileReadIsNone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		scenario string
		want     string
		removed  bool
	}{
		{"removed after lstat", "removed", "none", true},
		{"missing", "missing", "none", false},
		{"symbolic link", "link", "unknown", false},
		{"folder", "folder", "unknown", false},
		{"unreadable", "unreadable", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmdArgs := []string{"-I", "-B", "-c", serviceUpgradeRulesLeftBehindScript, repoPath(upgradeServicePython),
				t.TempDir(), tc.scenario}
			cmd := exec.CommandContext(ctx, "python3", cmdArgs...)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("left_behind: %v\n%s", err, out)
			}
			var got struct {
				When    string
				Content map[string]any
				Removed bool
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("left_behind output %q: %v", out, err)
			}
			if got.When != tc.want || len(got.Content) != 0 || got.Removed != tc.removed {
				t.Fatalf("left_behind: when %q, content %v, removed %v; want when %q, empty content, removed %v",
					got.When, got.Content, got.Removed, tc.want, tc.removed)
			}
		})
	}
}

func TestServiceUpgradeRulesReportsLostOutput(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := h.command("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	cmd.Stdout = writeEnd
	cmd.Stderr = writeEnd
	runErr := cmd.Run()
	if err := writeEnd.Close(); err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Fatalf("apply with closed output: %v", runErr)
	}
	report := h.record(h.onlyBackup(), "summary.json")
	if report["result"] != "upgraded" || report["output_lost"] != true {
		t.Fatalf("summary %v", report)
	}
}

func TestServiceUpgradeRulesFailedRollbackReportsExceptionAndRecordFailure(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=write-rollback.json")
	resume := h.pausedRun("write-rollback-started.json", "rollback", "--backup-dir", dir)
	if err := os.RemoveAll(h.path(arsUpgradeDropInDir)); err != nil {
		t.Fatal(err)
	}
	out, code := resume()
	if code != 1 || !strings.Contains(out, "No such file or directory") || !strings.Contains(out, "could not be written") {
		t.Fatalf("rollback: exit %d\n%s", code, out)
	}
}

func TestServiceUpgradeRulesWaitPollsOnceASecondNotContinuously(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.mark("unhealthy-es-after-restart-1", "")
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_WAIT_SECONDS=2")
	if _, _, code := h.apply(); code != 1 {
		t.Fatalf("apply: exit %d, want failure", code)
	}
	if calls := len(h.calls("curl")); calls > 80 {
		t.Fatalf("apply made %d curl calls while waiting 2 seconds", calls)
	}
}

func TestServiceUpgradeRulesRollbackCleanupIgnoresMissingFolder(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesCleanupScript,
		repoPath(upgradeServicePython), t.TempDir())
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("remove_copies: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != `{"ok": true}` {
		t.Fatalf("remove_copies output %q", out)
	}
}

func TestServiceUpgradeRulesHoldDropInMustBeListedAsItsOwnPath(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesHoldPathScript,
		repoPath(upgradeServicePython), t.TempDir())
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hold_until_reboot: %v\n%s", err, out)
	}
	var got struct {
		Refused bool
		Error   string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("hold_until_reboot output %q: %v", out, err)
	}
	if !got.Refused || !strings.Contains(got.Error, "/run/systemd/system/ars.service.d/90-reboot-first.conf") {
		t.Fatalf("hold_until_reboot %v, want refusal naming the hold drop-in", got)
	}
}

func TestServiceUpgradeRulesNoteFailedSyncKeepsFirstFinding(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesNoteSyncScript,
		repoPath(upgradeServicePython))
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("note_failed_sync: %v\n%s", err, out)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("note_failed_sync output %q: %v", out, err)
	}
	if got["failed_sync"] != "first" {
		t.Fatalf("report failed_sync %v, want first", got["failed_sync"])
	}
}

func TestServiceUpgradeRulesRanBeforeIsEmptyWithoutReport(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesRanBeforeScript,
		repoPath(upgradeServicePython), t.TempDir())
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ran_before: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "[]" {
		t.Fatalf("ran_before without report gave %q, want []", out)
	}
}

func TestServiceUpgradeRulesRestoreFailureRecordsFailedSync(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("python3", "-I", "-B", "-c", serviceUpgradeRulesRestoreFailureScript,
		repoPath(upgradeServicePython), t.TempDir())
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	var got struct {
		FailedSync string `json:"failed_sync"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("restore output %q: %v", out, err)
	}
	if got.FailedSync != "ARS failed to sync" {
		t.Fatalf("restore failed_sync %q, want ARS failed to sync", got.FailedSync)
	}
}

const serviceUpgradeRulesHoldsNoCopyScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
path = "/etc/execution-substrate/ars.json"
full = os.path.join(sys.argv[2], path.lstrip("/"))
os.makedirs(os.path.dirname(full), exist_ok=True)
entry = {"path": path, "uid": os.getuid(), "gid": os.getgid(), "mode": "0640"}
absent = upgrade.holds_copy(entry, None)
with open(full, "wb") as handle:
    handle.write(b"x")
os.chmod(full, 0o640)
present = upgrade.holds_copy(entry, None)
print(json.dumps({"absent": absent, "present": present}))
`

const serviceUpgradeRulesHoldsLimitScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
path = "/etc/execution-substrate/ars.json"
full = os.path.join(sys.argv[2], path.lstrip("/"))
os.makedirs(os.path.dirname(full), exist_ok=True)
entry = {"path": path, "uid": os.getuid(), "gid": os.getgid(), "mode": "0640"}
limit = 1024 * 1024
data = b"a" * limit
with open(full, "wb") as handle:
    handle.write(data)
os.chmod(full, 0o640)
reads = []
limits = []
real = upgrade.read_open_file

def wrapped(fd, shown, lim):
    limits.append(lim)
    result = real(fd, shown, lim)
    reads.append(len(result[0]))
    return result

upgrade.read_open_file = wrapped
exact = upgrade.holds_copy(entry, data)
exact_result = {"result": exact, "read": reads[:], "limit": limits[:]}
reads.clear()
limits.clear()
with open(full, "wb") as handle:
    handle.write(data + b"b")
os.chmod(full, 0o640)
over = upgrade.holds_copy(entry, data)
over_result = {"result": over, "read": reads[:], "limit": limits[:]}
print(json.dumps({"exact": exact_result, "over": over_result}))
`

const serviceUpgradeRulesKeepChangedProblemScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ags")
upgrade.set_host_root(sys.argv[2])
path = "/etc/execution-substrate/ags.json"
full = os.path.join(sys.argv[2], path.lstrip("/"))
os.makedirs(os.path.dirname(full), exist_ok=True)
with open(full, "wb") as handle:
    handle.write(b"by hand")
os.chmod(full, 0o640)

def run():
    report = {}
    notes = []
    kept = upgrade.keep_changed_file(report, {"path": path}, b"apply", None, os.path.dirname(full), notes.append)
    return {"kept": kept, "report": report, "notes": notes}

def with_lstat_error():
    real = upgrade.os.lstat
    def bad(path, *args, **kwargs):
        if os.path.abspath(os.fspath(path)) == full:
            raise OSError(5, "Input/output error")
        return real(path, *args, **kwargs)
    upgrade.os.lstat = bad
    try:
        return run()
    finally:
        upgrade.os.lstat = real

def with_read_error():
    real = upgrade.read_regular_file
    def bad(*args, **kwargs):
        raise OSError(5, "Input/output error")
    upgrade.read_regular_file = bad
    try:
        return run()
    finally:
        upgrade.read_regular_file = real

print(json.dumps({"lstat": with_lstat_error(), "read": with_read_error()}))
`

const serviceUpgradeRulesKnownFailedSyncScript = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
report = {"failed_sync": "earlier"}
steps = []
result = upgrade.hold_after_failed_sync(report, steps)
print(json.dumps({"result": result, "report": report, "steps": steps}))
`

const serviceUpgradeRulesFilesBackNoRestartScript = `
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("egs")
upgrade.set_host_root(sys.argv[2])
upgrade.restore_files = lambda report, steps, entries: (True, False)
upgrade.failed_sync = lambda kept=None: None
upgrade.view_problems = lambda *args, **kwargs: []
report = {}
error = ""
try:
    upgrade.restore(report, {}, [], [], [])
except Exception as exc:
    error = type(exc).__name__ + ": " + str(exc)
print(json.dumps({"error": error, "report": report, "host_files": os.listdir(sys.argv[2])}))
`

const serviceUpgradeRulesEmptyBackupNameScript = `
import argparse, importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.host = lambda path: "/"

def reached():
    raise upgrade.Refusal("REACHED_LOCK")

upgrade.take_user_identity_lock = reached
error = ""
try:
    upgrade.cmd_rollback(argparse.Namespace(backup_dir="/"))
except upgrade.Refusal as exc:
    error = str(exc)
print(json.dumps({"error": error}))
`

func serviceUpgradeRulesRunPython(t *testing.T, script string, args ...string) []byte {
	t.Helper()
	cmdArgs := append([]string{"-I", "-B", "-c", script, repoPath(upgradeServicePython)}, args...)
	cmd := exec.Command("python3", cmdArgs...)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python script: %v\n%s", err, out)
	}
	return out
}

func TestServiceUpgradeRulesMarkerInStorageRootStopsRollback(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheckBeforePathRule(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	h.put(arsBlobMarker, syncMarker(thisBoot))
	before := h.tree()
	_, stderr, code := h.rollback(dir)
	want := markerProblem(arsBlobMarker) + ": reboot the host first; nothing was changed"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("rollback: exit %d\n%s", code, stderr)
	}
	requireSameTree(t, "a refused rollback", before, h.tree())
}

func TestServiceUpgradeRulesHoldsCopyRequiresAbsentFileWhenNoCopy(t *testing.T) {
	t.Parallel()
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeRulesHoldsNoCopyScript, t.TempDir())
	var got struct {
		Absent  bool
		Present bool
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("holds_copy output %q: %v", out, err)
	}
	if !got.Absent || got.Present {
		t.Fatalf("holds_copy without a copy: absent %v, present %v; want true, false", got.Absent, got.Present)
	}
}

func TestServiceUpgradeRulesHoldsCopyReadsUpToLimit(t *testing.T) {
	t.Parallel()
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeRulesHoldsLimitScript, t.TempDir())
	var got struct {
		Exact struct {
			Result bool
			Read   []int
			Limit  []int
		}
		Over struct {
			Result bool
			Read   []int
			Limit  []int
		}
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("holds_copy output %q: %v", out, err)
	}
	limit := 1024 * 1024
	if !got.Exact.Result || !reflect.DeepEqual(got.Exact.Read, []int{limit}) ||
		!reflect.DeepEqual(got.Exact.Limit, []int{limit}) {
		t.Fatalf("holds_copy at the limit: %+v, want result true, read [%d], limit [%d]", got.Exact, limit, limit)
	}
	if got.Over.Result || len(got.Over.Read) != 0 || !reflect.DeepEqual(got.Over.Limit, []int{limit}) {
		t.Fatalf("holds_copy over the limit: %+v, want result false, nothing read, limit [%d]", got.Over, limit)
	}
}

func TestServiceUpgradeRulesKeepChangedFileNamesAReadError(t *testing.T) {
	t.Parallel()
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeRulesKeepChangedProblemScript, t.TempDir())
	var got map[string]struct {
		Kept   bool
		Report map[string]any
		Notes  []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("keep_changed_file output %q: %v", out, err)
	}
	const path = "/etc/execution-substrate/ags.json"
	const wantProblem = "[Errno 5] Input/output error"
	wantLine := path + " changed after apply wrote it and could not be copied (" + wantProblem +
		"); the rollback replaces it"
	if len(got) != 2 {
		t.Fatalf("keep_changed_file ran %d cases, want 2", len(got))
	}
	for _, name := range []string{"lstat", "read"} {
		result, ok := got[name]
		if !ok {
			t.Fatalf("missing %s result in %v", name, got)
		}
		list, ok := result.Report["replaced_files_kept"].([]any)
		if result.Kept || !ok || len(list) != 1 {
			t.Fatalf("%s: kept %v report %v, want one unkept entry", name, result.Kept, result.Report)
		}
		item, ok := list[0].(map[string]any)
		if !ok || item["path"] != path || item["copy"] != nil || item["problem"] != wantProblem {
			t.Fatalf("%s: report entry %v, want copy null and problem %q", name, item, wantProblem)
		}
		if len(result.Notes) != 1 || result.Notes[0] != wantLine {
			t.Fatalf("%s: notes %q, want [%q]", name, result.Notes, wantLine)
		}
	}
}

func TestServiceUpgradeRulesKnownFailedSyncNeedsNoHold(t *testing.T) {
	t.Parallel()
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeRulesKnownFailedSyncScript)
	var got struct {
		Result bool
		Report map[string]any
		Steps  []any
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("hold_after_failed_sync output %q: %v", out, err)
	}
	if !got.Result || got.Report["failed_sync"] != "earlier" || len(got.Steps) != 0 {
		t.Fatalf("hold_after_failed_sync on a known failed sync: %+v, want true and no changes", got)
	}
}

func TestServiceUpgradeRulesRestoreFailureWhenFilesBackButNotRestartable(t *testing.T) {
	t.Parallel()
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeRulesFilesBackNoRestartScript, t.TempDir())
	var got struct {
		Error    string
		Report   map[string]any
		HostFile []string `json:"host_files"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("restore output %q: %v", out, err)
	}
	if got.Error != "" || got.Report["result"] != "rollback_failed" ||
		got.Report["rollback_failure"] != "egs was not restarted" || len(got.HostFile) != 0 {
		t.Fatalf("restore with files back and no restart: %+v, want rollback_failed and egs was not restarted", got)
	}
}

func TestServiceUpgradeRulesRollbackRefusesEmptyBackupName(t *testing.T) {
	t.Parallel()
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeRulesEmptyBackupNameScript)
	var got struct {
		Error string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("cmd_rollback output %q: %v", out, err)
	}
	want := "/ is not a folder directly under /var/backups/execution-substrate-ars-upgrade"
	t.Logf("empty backup name refusal: %s", got.Error)
	if got.Error != want {
		t.Fatalf("cmd_rollback with empty backup name refused with %q, want %q", got.Error, want)
	}
}

const serviceUpgradeConfigCheckEnvironmentsScript = `
import importlib.util, json, os, subprocess, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.set_host_root(sys.argv[2])
uid, gid = sys.argv[3], sys.argv[4]
results = {}
for name in ("ars", "ags", "egs"):
    upgrade.choose_service(name)
    upper = name.upper()
    os.environ["SERVICE_UPGRADE_TEST_UID_" + upper] = uid
    os.environ["SERVICE_UPGRADE_TEST_GID_" + upper] = gid
    starts = []

    def fake_run(args, timeout=60, env=None, **kwargs):
        started = dict(upgrade.CHILD_ENV if env is None else env)
        starts.append({"args": [str(a) for a in args], "env": started})
        return subprocess.CompletedProcess(args, 0, b"checked", b"")

    upgrade.run = fake_run
    upgrade.config_checks(b"#!/bin/sh\n", b"{}\n", "etc/execution-substrate/" + name + ".json")
    results[name] = starts
print(json.dumps(results, sort_keys=True))
`

func TestServiceUpgradeConfigCheckEnvironments(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, dir := range []string{"run", "usr/local/lib/execution-substrate"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	uid := os.Getuid() + 1111
	gid := os.Getgid() + 2222
	out := serviceUpgradeRulesRunPython(t, serviceUpgradeConfigCheckEnvironmentsScript,
		root, fmt.Sprint(uid), fmt.Sprint(gid))
	var got map[string][]struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("config_checks output %q: %v", out, err)
	}
	for _, service := range []string{"ars", "ags", "egs"} {
		starts := got[service]
		if len(starts) != 2 {
			t.Fatalf("%s config checks started %d programs, want candidate and live: %+v", service, len(starts), starts)
		}
		for i, start := range starts {
			label := "live"
			if i == 0 {
				label = "candidate"
			}
			wantMarker := service == "ars" && i == 0
			value, present := start.Env["ARS_CONFIG_CHECK_RUNTIME_DIR_MADE"]
			if present != wantMarker {
				t.Fatalf("%s %s config check environment %v has the runtime-dir marker %v, want %v",
					service, label, start.Env, present, wantMarker)
			}
			if wantMarker && value != "1" {
				t.Fatalf("%s %s config check environment %v has marker %q, want \"1\"",
					service, label, start.Env, value)
			}
			wantKeys := 2
			if wantMarker {
				wantKeys = 3
			}
			if start.Env["PATH"] != "/usr/bin:/bin" || start.Env["LC_ALL"] != "C" || len(start.Env) != wantKeys {
				t.Fatalf("%s %s config check environment %v, want only PATH, LC_ALL and the marker when made",
					service, label, start.Env)
			}
			if i == 0 && !strings.Contains(start.Args[1], "execution-substrate-"+service+"-upgrade-check.") {
				t.Fatalf("%s candidate config check judged %q, want a copied config", service, start.Args[1])
			}
			if i == 1 && start.Args[1] != filepath.Join(root, "etc", "execution-substrate", service+".json") {
				t.Fatalf("%s live config check judged %q, want the live config", service, start.Args[1])
			}
		}
	}
}
