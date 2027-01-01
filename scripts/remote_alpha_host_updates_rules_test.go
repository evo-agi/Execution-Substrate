package scripts_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const HostUpdatesRulesDurabilityScript = `
import importlib.util, os, stat, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
root = sys.argv[2]
tool.HOST_ROOT = root
calls = []
real_fsync = os.fsync
real_rename = os.rename
real_stat = os.stat

def classify(fd):
    mode = os.fstat(fd).st_mode
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    return "other"

def fsync(fd):
    calls.append("fsync-" + classify(fd))
    return real_fsync(fd)

def rename(source, target):
    calls.append("rename")
    return real_rename(source, target)

os.fsync = fsync
os.rename = rename
tool.put("/target", b"first", 0o640)
with open(root + "/target", "rb") as handle:
    first = handle.read()
print("put", first == b"first", oct(real_stat(root + "/target").st_mode & 0o777),
      calls == ["fsync-file", "rename", "fsync-dir"])
print("put-temp-gone", not os.path.lexists(root + "/target" + tool.NEW))

def broken_rename(source, target):
    raise OSError(5, "injected")

os.rename = broken_rename
try:
    tool.put("/target", b"second", 0o640)
except OSError:
    pass
os.rename = rename
with open(root + "/target", "rb") as handle:
    kept = handle.read()
print("failed-put-keeps-old", kept == b"first")
print("failed-put-no-temp", not os.path.lexists(root + "/target" + tool.NEW))
target = root + "/gone"
with open(target, "wb") as handle:
    handle.write(b"x")
with open(target + tool.NEW, "wb") as handle:
    handle.write(b"half")
calls.clear()
tool.remove("/gone")
print("remove", not os.path.lexists(target), not os.path.lexists(target + tool.NEW),
      calls == ["fsync-dir"])
dangling = root + "/dangling"
os.symlink(root + "/nowhere", dangling)
tool.clear(dangling)
print("clear-dangling", not os.path.lexists(dangling))
outside = root + "/outside"
os.mkdir(outside)
with open(outside + "/keep", "wb") as handle:
    handle.write(b"keep")
top = root + "/top"
os.mkdir(top)
os.symlink(outside, top + "/link")
os.mkdir(top + "/child")
with open(top + "/child/file", "wb") as handle:
    handle.write(b"file")
tool.remove_tree(top)
print("tree-link", os.path.lexists(outside + "/keep") and not os.path.lexists(top))
linkonly = root + "/linkonly"
os.symlink(outside, linkonly)
failed = None
try:
    tool.remove_tree(linkonly)
except OSError as exc:
    failed = exc
print("tree-top-link", failed is not None, os.path.lexists(outside + "/keep"))
`

const HostUpdatesRulesOwnershipScript = `
import fcntl, importlib.util, os, stat, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
root = sys.argv[2]
tool.HOST_ROOT = root
file_path = "/file"
with open(root + file_path, "w") as handle:
    handle.write("x")
os.chmod(root + file_path, 0o644)
real_lstat = os.lstat

def lstat_changed(field, value):
    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if path == root + file_path:
            values = list(st)
            values[4 if field == "uid" else 5] = value
            st = os.stat_result(tuple(values))
        return st
    return lstat

uid = os.geteuid() + 7
gid = os.getgid() + 7
os.lstat = lstat_changed("uid", uid)
uid_problem = tool.entry_problem(file_path, "file")
print("uid-refused", uid_problem is not None and ("uid %d" % uid) in uid_problem
      and "someone other than root can change" in uid_problem)
os.lstat = lstat_changed("gid", gid)
gid_problem = tool.entry_problem(file_path, "file")
print("gid-ok", gid_problem is None)
os.lstat = real_lstat
os.chmod(root + file_path, 0o660)
print("group-write", tool.entry_problem(file_path, "file") is not None)
os.chmod(root + file_path, 0o606)
print("other-write", tool.entry_problem(file_path, "file") is not None)
os.chmod(root + file_path, 0o644)
real_listxattr = getattr(os, "listxattr", None)
os.listxattr = lambda path, follow_symlinks=True: ["system.posix_acl_access"]
acl_problem = tool.entry_problem(file_path, "file")
print("acl-refused", acl_problem is not None and "with an ACL" in acl_problem)
if real_listxattr is None:
    del os.listxattr
else:
    os.listxattr = real_listxattr
real_ioctl = fcntl.ioctl

def flags_ioctl(fd, request, flags):
    return (0x10).to_bytes(8, sys.byteorder)

fcntl.ioctl = flags_ioctl
immutable_problem = tool.entry_problem(file_path, "file")
print("immutable-refused", immutable_problem is not None
      and "immutable or append-only" in immutable_problem and "chattr -i -a" in immutable_problem)

def append_ioctl(fd, request, flags):
    return (0x20).to_bytes(8, sys.byteorder)

fcntl.ioctl = append_ioctl
append_problem = tool.entry_problem(file_path, "file")
print("append-refused", append_problem is not None
      and "immutable or append-only" in append_problem and "chattr -i -a" in append_problem)
fcntl.ioctl = real_ioctl
with open(root + "/parent", "w") as handle:
    handle.write("x")
try:
    child_problem = tool.entry_problem("/parent/child", "file")
    print("missing-parent-file-ok", child_problem is None)
except OSError:
    print("missing-parent-file-ok", False)
os.makedirs(root + "/run", exist_ok=True)
lock_path = root + tool.LOCK
with open(lock_path, "w") as handle:
    handle.write("")
os.chmod(lock_path, 0o600)
open_fds = {}
captured = {}
real_open = os.open
real_fstat = os.fstat

def open_watch(path, *args, **kwargs):
    fd = real_open(path, *args, **kwargs)
    if isinstance(path, str) and path.endswith(tool.LOCK):
        open_fds[fd] = True
        captured["fd"] = fd
    return fd

def fstat_changed(field, value):
    def fstat(fd):
        st = real_fstat(fd)
        if open_fds.get(fd):
            values = list(st)
            values[4 if field == "uid" else 5] = value
            st = os.stat_result(tuple(values))
        return st
    return fstat

os.open = open_watch
os.fstat = fstat_changed("uid", uid)
try:
    tool.take_user_identity_lock()
except tool.Refusal as exc:
    print("lock-uid-refused", type(exc).__name__, str(exc))
else:
    print("lock-uid-refused", "accepted")
finally:
    os.close(captured["fd"])
os.fstat = fstat_changed("gid", gid)
try:
    tool.take_user_identity_lock()
    print("lock-gid-ok", True)
except tool.Refusal as exc:
    print("lock-gid-ok", str(exc))
finally:
    os.close(captured["fd"])
os.open = real_open
os.fstat = real_fstat
os.unlink(lock_path)
os.open = open_watch
tool.take_user_identity_lock()
flag = fcntl.fcntl(captured["fd"], fcntl.F_GETFD)
mode = stat.S_IMODE(os.stat(lock_path).st_mode)
print("lock-cloexec", bool(flag & fcntl.FD_CLOEXEC))
print("lock-mode-600", mode == 0o600)
os.close(captured["fd"])
os.open = real_open
`

const HostUpdatesRulesRollbackOSErrorScript = `
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)

def broken_restore(backup, manifest, es):
    raise OSError(28, "No space left on device")

tool.restore_nomad = broken_restore
sys.exit(tool.main(["--host-root", sys.argv[2], "rollback-nomad", "--backup-dir", sys.argv[3]]))
`

const HostUpdatesRulesPassedFailureScript = `
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
real_finish = tool.finish

def finish(backup, result, problems=()):
    if result == "passed":
        raise OSError(28, "No space left on device")
    return real_finish(backup, result, problems)

tool.finish = finish
sys.exit(tool.main(["--host-root", sys.argv[2], "upgrade-nomad"]))
`

func HostUpdatesRulesPinnedUnit(t *testing.T) string {
	t.Helper()
	unit, err := setupHarness(t, t.TempDir(), nomadReleaseBlock(t), "nomad_service_unit\n")
	if err != nil {
		t.Fatalf("the setup's unit: %v: %s", err, unit)
	}
	return unit
}

func TestHostUpdatesRulesWritesAndRemovesDurably(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	script := HostUpdatesRulesDurabilityScript
	output, code := runHostUpdatesPython(t, root, script, repoPath(hostUpdatesTool), root)
	want := strings.Join([]string{
		"put True 0o640 True",
		"put-temp-gone True",
		"failed-put-keeps-old True",
		"failed-put-no-temp True",
		"remove True True True",
		"clear-dangling True",
		"tree-link True",
		"tree-top-link True True",
	}, "\n") + "\n"
	if code != 0 || output != want {
		t.Fatalf("durable writes: exit %d\n%s\nwant\n%s", code, output, want)
	}
}

func TestHostUpdatesRulesChecksOwnerACLAttributesAndLock(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	script := HostUpdatesRulesOwnershipScript
	output, code := runHostUpdatesPython(t, root, script, repoPath(hostUpdatesTool), root)
	if code != 0 {
		t.Fatalf("ownership script: exit %d\n%s", code, output)
	}
	for _, line := range []string{
		"uid-refused True",
		"gid-ok True",
		"group-write True",
		"other-write True",
		"acl-refused True",
		"immutable-refused True",
		"append-refused True",
		"missing-parent-file-ok True",
		"lock-uid-refused Refusal " + hostUpdatesLock + " is not a file that only root can open",
		"lock-gid-ok True",
		"lock-cloexec True",
		"lock-mode-600 True",
	} {
		if !strings.Contains(output, line) {
			t.Fatalf("the output lacks %q: %s", line, output)
		}
	}
	if strings.Contains(output, "Traceback") {
		t.Fatalf("the script printed a traceback: %s", output)
	}
	if strings.Count(output, "lock-uid-refused") != 1 {
		t.Fatalf("the lock owner refusal was not printed once: %s", output)
	}
}

func TestHostUpdatesRulesLockRefusesSymlinkAndOtherModes(t *testing.T) {
	t.Parallel()
	t.Run("HostUpdatesRules the lock path is a link", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		target := "/run/lock-target"
		h.write(target, "", 0o600)
		h.link(hostUpdatesLock, h.path(target))
		before := h.files()
		output, code, log := h.run("run-window")
		wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: cannot open "+hostUpdatesLock+": ")
		if strings.Count(output, "host updates: refused") != 1 {
			t.Fatalf("the refusal was printed more than once: %s", output)
		}
		h.wantLog(log)
		if after := h.files(); after != before {
			t.Fatalf("the refused command changed the host from\n%s\nto\n%s", before, after)
		}
	})
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602} {
		mode := mode
		t.Run(fmt.Sprintf("HostUpdatesRules the lock has mode %04o", mode), func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write(hostUpdatesLock, "", 0o600)
			if err := os.Chmod(h.path(hostUpdatesLock), mode); err != nil {
				t.Fatal(err)
			}
			before := h.files()
			output, code, log := h.run("run-window")
			wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+hostUpdatesLock+" is not a file that only root can open")
			if strings.Count(output, "host updates: refused") != 1 {
				t.Fatalf("the refusal was printed more than once: %s", output)
			}
			h.wantLog(log)
			if after := h.files(); after != before {
				t.Fatalf("the refused command changed the host from\n%s\nto\n%s", before, after)
			}
		})
	}
	t.Run("HostUpdatesRules the lock is created private", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		output, code, _ := h.run("run-window")
		wantHostUpdates(t, output, code, 0, "nothing to do")
		info, err := os.Stat(h.path(hostUpdatesLock))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("the lock has mode %04o, want 0600", info.Mode().Perm())
		}
	})
}

func TestHostUpdatesRulesCheckReportsItsPartsInOrder(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	note := `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": []}`
	h.write(unfinishedNote, note, 0o600)
	h.write("/fake/units/docker.service/ActiveState", "failed\n", 0o644)
	h.nomadStarted(time.Now().Unix() - 10)
	h.write("/etc/nomad.d/nomad.hcl", h.read("/etc/nomad.d/nomad.hcl"), 0o640)
	h.replaced("vault", "10", replacedLibrary, "/usr/bin/vault")
	h.write("/var/lib/dpkg/updates/0001", "", 0o644)
	h.write("/run/reboot-required", "", 0o644)
	output, code, _ := h.run("check")
	wantHostUpdates(t, output, code, 1)
	markers := []string{
		"run-window of 2026-12-27T04:00:00-05:00 did not bring back",
		"docker is failed",
		"Nomad 2.0.0; upgrade-nomad moves it",
		"Nomad has not read its configuration since it changed",
		"the update window is not installed as this version installs it",
		"vault runs files that an update replaced",
		"dpkg was cut off",
		"an update waits for a reboot",
	}
	last := -1
	for _, marker := range markers {
		index := strings.Index(output, marker)
		if index < 0 {
			t.Fatalf("check lacks %q: %s", marker, output)
		}
		if index <= last {
			t.Fatalf("check reports %q before an earlier part: %s", marker, output)
		}
		last = index
	}
	layout := newUpdatesHost(t)
	layout.write(unfinishedNote, note, 0o600)
	layout.write("/etc/nomad.d/extra.hcl", "", 0o640)
	output, code, _ = layout.run("check")
	wantHostUpdates(t, output, code, 1)
	layoutAt := strings.Index(output, "/etc/nomad.d/extra.hcl is nothing that the setup or Nomad makes")
	unfinishedAt := strings.Index(output, "run-window of 2026-12-27T04:00:00-05:00 did not bring back")
	if layoutAt < 0 || unfinishedAt < 0 || layoutAt >= unfinishedAt {
		t.Fatalf("check does not report the layout before the unfinished run: %s", output)
	}
}

func TestHostUpdatesRulesCheckBoundsItsPlacementWait(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/nomad_acl-says", "nomad placement: ok (host-mode network)\n", 0o644)
	output, code, _ := h.run("check")
	wantHostUpdates(t, output, code, 1, "ok         nomad placement: ok (host-mode network)")
	args := h.read("/fake/nomad_acl-placement")
	if !strings.Contains(args, "--wait-seconds 10") {
		t.Fatalf("check asked Nomad to place jobs with %q, want a ten-second wait", args)
	}
}

func TestHostUpdatesRulesRefusalNamesNoMoreThanFiveDifferences(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for i := range 5 {
		h.write(fmt.Sprintf("/etc/nomad.d/%d.hcl", i), "", 0o644)
	}
	output, code, _ := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+anotherLayout)
	if strings.Count(output, "host updates: refused") != 1 {
		t.Fatalf("the refusal was printed more than once: %s", output)
	}
	if strings.Contains(output, "more, which check names") {
		t.Fatalf("a refusal with five differences names more: %s", output)
	}
	if count := strings.Count(output, "is nothing that the setup or Nomad makes"); count != 5 {
		t.Fatalf("the refusal names %d differences: %s", count, output)
	}
}

func TestHostUpdatesRulesStoppedNomadHasNoUnreadConfiguration(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.nomadStarted(time.Now().Unix() - 10)
	h.write("/etc/nomad.d/nomad.hcl", h.read("/etc/nomad.d/nomad.hcl"), 0o640)
	h.write("/fake/units/nomad.service/ActiveState", "failed\n", 0o644)
	output, code, _ := h.run("check")
	wantHostUpdates(t, output, code, 1, "nomad is failed")
	if strings.Contains(output, "has not read its configuration") || strings.Contains(output, "cannot tell whether Nomad has read") {
		t.Fatalf("check calls a stopped Nomad's configuration unread: %s", output)
	}
}

func TestHostUpdatesRulesUnreadConfigurationInStartSecond(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	future := time.Now().Add(2 * time.Hour)
	config := "/etc/nomad.d/nomad.hcl"
	if err := os.Chtimes(h.path(config), future, future); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(h.path(config))
	if err != nil {
		t.Fatal(err)
	}
	h.nomadStarted(info.ModTime().Unix())
	output, code, _ := h.run("check")
	wantHostUpdates(t, output, code, 1, "Nomad has not read its configuration since it changed: "+config)
}

func TestHostUpdatesRulesUnreadConfigurationPathThroughAFile(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/srv/notdir", "", 0o644)
	h.write("/fake/units/nomad.service/DropInPaths", "/srv/notdir/child\n", 0o644)
	h.nomadStarted(time.Now().Unix() + 100)
	output, code, _ := h.run("check")
	if code != 1 || strings.Contains(output, "Not a directory") || strings.Contains(output, "[Errno 20]") {
		t.Fatalf("a configuration path through a file was not ignored: exit %d %s", code, output)
	}
}

func TestHostUpdatesRulesVersionWithSuffixIsRefused(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	program := strings.Replace(updatesHostNomad("2.1.1"), "Nomad v2.1.1", "Nomad v2.1.1-beta", 1)
	h.write(nomadProgram, program, 0o755)
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: ", "Nomad v2.1.1-beta")
	if strings.Count(output, "host updates: refused") != 1 {
		t.Fatalf("the refusal was printed more than once: %s", output)
	}
	if strings.Contains(output, "Nomad 2.1.1 runs") {
		t.Fatalf("a version with a suffix counts as the pinned release: %s", output)
	}
	h.wantLog(log)
}

func TestHostUpdatesRulesUpgradeNeedsBothVersionAndUnit(t *testing.T) {
	pinned := HostUpdatesRulesPinnedUnit(t)
	t.Run("HostUpdatesRules a pinned version with another unit is replaced", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		h.write(nomadProgram, updatesHostNomad("2.1.1"), 0o755)
		h.write(nomadUnit, oldNomadUnit, 0o644)
		h.nomadStarted(time.Now().Unix() + 60)
		output, code, log := h.run("upgrade-nomad")
		wantHostUpdates(t, output, code, 0, "Nomad 2.1.1 runs")
		h.wantLog(log, updatesHostUpgrade...)
		if got := h.read(nomadUnit); got != pinned {
			t.Fatalf("the unit is not the pinned one: %s", got)
		}
	})
	t.Run("HostUpdatesRules an older program with the pinned unit is replaced", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		h.write(nomadUnit, pinned, 0o644)
		h.nomadStarted(time.Now().Unix() + 60)
		output, code, log := h.run("upgrade-nomad")
		wantHostUpdates(t, output, code, 0, "Nomad 2.1.1 runs")
		h.wantLog(log, updatesHostUpgrade...)
		if got := h.read(nomadProgram); got != updatesHostNomad("2.1.1") {
			t.Fatalf("the program is not the pinned one: %s", got)
		}
	})
}

func TestHostUpdatesRulesUpgradeRefusesASetupWithoutTheReleaseBlock(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	clone := h.ownClone()
	if err := os.WriteFile(filepath.Join(clone, "70_linux_setup.sh"), []byte("# no nomad_release block\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: ",
		"with its nomad_release block is not here; run this from the clone")
	if strings.Count(output, "host updates: refused") != 1 {
		t.Fatalf("the refusal was printed more than once: %s", output)
	}
	if strings.Contains(output, "Traceback") {
		t.Fatalf("the refusal printed a traceback: %s", output)
	}
	h.wantLog(log)
}

func TestHostUpdatesRulesBackupManifestUsesSHA256AndChecksItsFields(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	backup := h.backup()
	original := h.read(backup + "/manifest.json")
	var manifest map[string]any
	if err := json.Unmarshal([]byte(original), &manifest); err != nil {
		t.Fatal(err)
	}
	contents, ok := manifest["contents"].(map[string]any)
	if !ok {
		t.Fatalf("the manifest has no contents: %s", original)
	}
	sum := sha256.Sum256([]byte(h.read(backup + "/files/nomad")))
	if want := fmt.Sprintf("%x", sum); contents["files/nomad"] != want {
		t.Fatalf("the manifest records %v for files/nomad, want SHA-256 %s", contents["files/nomad"], want)
	}
	for _, field := range []string{"to", "es"} {
		t.Run("HostUpdatesRules a manifest without "+field, func(t *testing.T) {
			var damaged map[string]any
			if err := json.Unmarshal([]byte(original), &damaged); err != nil {
				t.Fatal(err)
			}
			delete(damaged, field)
			data, err := json.MarshalIndent(damaged, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			h.write(backup+"/manifest.json", string(data), 0o600)
			output, code, log := h.run("rollback-nomad", "--backup-dir", backup)
			wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+backup+
				" is damaged, so it cannot be put back: its manifest.json does not say what it should hold")
			if strings.Count(output, "host updates: refused") != 1 {
				t.Fatalf("the refusal was printed more than once: %s", output)
			}
			if strings.Contains(output, "Traceback") {
				t.Fatalf("the damaged manifest was not refused: %s", output)
			}
			h.wantLog(log)
			h.write(backup+"/manifest.json", original, 0o600)
		})
	}
}

func TestHostUpdatesRulesRollbackStartsESAndAcceptsTrailingSlash(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	backup := h.backup()
	h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
	output, code, log := h.run("rollback-nomad", "--backup-dir", backup)
	wantHostUpdates(t, output, code, 0, "ES is ready", "the rollback is complete")
	h.wantLog(log, append([]string{"systemctl stop nomad"}, updatesHostRestore...)...)
	if got := h.read("/fake/units/es.service/ActiveState"); got != "active\n" {
		t.Fatalf("ES is %q after the rollback, want active", strings.TrimSpace(got))
	}
	output, code, _ = h.run("rollback-nomad", "--backup-dir", backup+"/")
	wantHostUpdates(t, output, code, 0, "the rollback is complete")
}

func TestHostUpdatesRulesRollbackOSErrorNamesTheRepeatCommand(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	backup := h.backup()
	output, code := runHostUpdatesPython(t, h.root, HostUpdatesRulesRollbackOSErrorScript,
		repoPath(hostUpdatesTool), h.root, backup)
	wantHostUpdates(t, output, code, 1, "host updates: failed: putting the Nomad of "+backup+
		" back failed: [Errno 28] No space left on device. Repeat it: rollback-nomad --backup-dir "+backup)
}

func TestHostUpdatesRulesPassedUpgradeFailureIsNotARefusal(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	output, code := runHostUpdatesPython(t, h.root, HostUpdatesRulesPassedFailureScript,
		repoPath(hostUpdatesTool), h.root)
	wantHostUpdates(t, output, code, 1, "host updates: failed: Nomad 2.1.1 passed, but the end of the upgrade failed: [Errno 28] No space left on device")
	if strings.Contains(output, "nothing was changed") {
		t.Fatalf("a passed upgrade whose last write failed is called a refusal: %s", output)
	}
}

const HostUpdatesRulesUnreadableNoteScript = `
import builtins, importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
root = sys.argv[2]
note = root + "/var/lib/execution-substrate-update-window/unfinished"
real_open = builtins.open

def opened(path, *args, **kwargs):
    if isinstance(path, str) and path == note:
        raise PermissionError(13, "Permission denied", path)
    return real_open(path, *args, **kwargs)

builtins.open = opened
sys.exit(tool.main(["--host-root", root, "check"]))
`

const HostUpdatesRulesStopAndBringBackScript = `
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
written = {}
tool.refuse_unfinished_runs = lambda: None
tool.stopped = lambda name: False
tool.es_problem = lambda: "ES is not ready"
tool.signal.signal = lambda signum, handler: None
tool.unfinished_work = lambda: {"command": "run-window", "since": "x", "es": "ready", "running": [], "earlier": None}
tool.active = lambda name: False
tool.write_note = lambda note: written.update(note)
tool.stop = lambda *names: None
was = tool.stop_es("upgrade-nomad")
print("stopped", was, written.get("es"))
active = [True]
calls = []
tool.start = lambda name: calls.append("start " + name)
tool.start_es = lambda was="ready": calls.append("es")
tool.active = lambda name: active[0]
tool.unfinished_work = lambda: {"earlier": None}
tool.write_note = lambda note: calls.append("write note")
tool.remove = lambda path: calls.append("remove")

def attempt():
    try:
        tool.bring_back("reason", "ready", "nomad")
    except tool.NotBack as exc:
        return "NotBack " + str(exc)
    return "returned"

active[0] = False
print("not-active", attempt(), calls)
active[0] = True
calls.clear()
print("active", attempt(), calls)
`

const HostUpdatesRulesStartESWaitScript = `
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
calls = []
tool.start = lambda name: calls.append("start " + name)
tool.wait_for_es = lambda: calls.append("wait")
for was in ("", "running", "ready"):
    calls.clear()
    tool.start_es(was)
    print(repr(was), calls)
`

const HostUpdatesRulesDockerNewScript = `
import importlib.util, sys, types
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
stamps = {}
stopped_nomad = [False]

def unit(name, prop):
    if prop == "ExecMainStartTimestampMonotonic":
        return str(int(stamps[name] * 1000000))
    return ""

def case(nomad, docker, containerd, stopped=False):
    stamps.update({"nomad": nomad, "docker": docker, "containerd": containerd})
    stopped_nomad[0] = stopped
    return tool.docker_is_new_to_nomad()

tool.unit = unit
tool.stopped = lambda name: stopped_nomad[0]
tool.time = types.SimpleNamespace(monotonic=lambda: 1000.0)
print("after", case(900, 950, 950))
print("equal", case(900, 900, 900))
print("older", case(800, 879, 879))
print("within-two-minutes", case(800, 910, 900))
print("stopped", case(900, 950, 950, True))
print("microseconds-far", case(500, 800, 800))
`

const HostUpdatesRulesBelowScript = `
import importlib.util, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
root = sys.argv[2]
tool.HOST_ROOT = root
os.makedirs(root + "/base")
os.makedirs(root + "/outside")
with open(root + "/outside/child", "w") as handle:
    handle.write("x")
os.symlink(root + "/outside", root + "/base/link")
found = list(tool.below("/base"))
print(len(found), "child" in "\n".join(found))
`

const HostUpdatesRulesRecordOrderScript = `
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
sys.modules["tool"] = tool
spec.loader.exec_module(tool)
real_remove = tool.remove

def fail_remove(path):
    if path == tool.UNFINISHED:
        raise OSError(5, "Input/output error (injected)")
    return real_remove(path)

tool.remove = fail_remove
sys.exit(tool.main(["--host-root", sys.argv[2], "run-window"]))
`

func TestHostUpdatesRulesRefusesRunningAllocationAndUnaskableRuntime(t *testing.T) {
	t.Parallel()
	t.Run("HostUpdatesRules an allocation that runs is a run in progress", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		h.write("/fake/allocations", `[{"ID": "0123456789", "ClientStatus": "running"}]`, 0o644)
		output, code, log := h.run("upgrade-nomad")
		wantHostUpdates(t, output, code, 1,
			"host updates: refused, nothing was changed: a run is not finished: allocation 01234567 (running)")
		if strings.Count(output, "host updates: refused") != 1 {
			t.Fatalf("the refusal was printed more than once: %s", output)
		}
		h.wantLog(log)
	})
	t.Run("HostUpdatesRules a runtime that cannot be asked is unknown", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		h.write("/fake/on/health", "#!/bin/bash\nrm -f '"+h.path("/usr/bin/curl")+"'\n", 0o755)
		output, code, log := h.run("upgrade-nomad")
		wantHostUpdates(t, output, code, 1,
			"host updates: refused, nothing was changed: it is unknown whether a run is finished, because Docker did not say: ")
		if strings.Count(output, "host updates: refused") != 1 {
			t.Fatalf("the refusal was printed more than once: %s", output)
		}
		h.wantLog(log)
	})
}

func TestHostUpdatesRulesDamagedUnfinishedNote(t *testing.T) {
	t.Parallel()
	for _, note := range []string{"[]", "{}"} {
		note := note
		t.Run("HostUpdatesRules a note of "+note, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write(unfinishedNote, note, 0o600)
			output, code, _ := h.run("check")
			wantHostUpdates(t, output, code, 1,
				"is damaged, so it does not say what that run stopped")
			if strings.Count(output, "is damaged, so it does not say what that run stopped") != 1 {
				t.Fatalf("the damaged note was not reported once: %s", output)
			}
			if strings.Contains(output, "Traceback") {
				t.Fatalf("a damaged note printed a traceback: %s", output)
			}
		})
	}
	t.Run("HostUpdatesRules an unreadable note", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		note := `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": []}`
		h.write(unfinishedNote, note, 0o600)
		output, code := runHostUpdatesPython(t, h.root, HostUpdatesRulesUnreadableNoteScript,
			repoPath(hostUpdatesTool), h.root)
		wantHostUpdates(t, output, code, 1, "is damaged, so it does not say what that run stopped")
		if strings.Count(output, "is damaged, so it does not say what that run stopped") != 1 {
			t.Fatalf("the unreadable note was not reported once: %s", output)
		}
		if strings.Contains(output, "Traceback") {
			t.Fatalf("an unreadable note printed a traceback: %s", output)
		}
	})
}

func TestHostUpdatesRulesUnfinishedNoteRecordsESTimeAndMode(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/health", `{"status": "healthy", "ready": false}`, 0o644)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	h.write("/fake/fails/restart-docker.service", "job failed", 0o644)
	output, code, _ := h.runBriefly("run-window")
	wantHostUpdates(t, output, code, 1, "job failed")
	raw := h.read(unfinishedNote)
	var note map[string]any
	if err := json.Unmarshal([]byte(raw), &note); err != nil {
		t.Fatal(err)
	}
	if note["es"] != "running" {
		t.Fatalf("the note says ES was %v, want running: %s", note["es"], raw)
	}
	since, ok := note["since"].(string)
	if !ok {
		t.Fatalf("the note has no start time: %s", raw)
	}
	if _, err := time.Parse(time.RFC3339, since); err != nil {
		t.Fatalf("the note's time %q is not one with seconds: %v", since, err)
	}
	info, err := os.Stat(h.path(unfinishedNote))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the note has mode %04o, want 0600", info.Mode().Perm())
	}
}

func TestHostUpdatesRulesStopAndBringBackState(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	output, code := runHostUpdatesPython(t, root, HostUpdatesRulesStopAndBringBackScript,
		repoPath(hostUpdatesTool))
	want := strings.Join([]string{
		"stopped ready ready",
		"not-active NotBack reason; then nomad did not keep running ['start nomad', 'es']",
		"active returned ['start nomad', 'es', 'remove']",
	}, "\n") + "\n"
	if code != 0 || output != want {
		t.Fatalf("stop and bring back: exit %d\n%s\nwant\n%s", code, output, want)
	}
}

func TestHostUpdatesRulesStartESWaitsOnlyWhenReadyBefore(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	output, code := runHostUpdatesPython(t, root, HostUpdatesRulesStartESWaitScript, repoPath(hostUpdatesTool))
	want := "'' []\n'running' ['start es']\n'ready' ['start es', 'wait']\n"
	if code != 0 || output != want {
		t.Fatalf("start_es: exit %d\n%s\nwant\n%s", code, output, want)
	}
}

func TestHostUpdatesRulesESReadyMustBeBoolean(t *testing.T) {
	t.Parallel()
	for _, ready := range []string{"1", `"true"`} {
		ready := ready
		t.Run("HostUpdatesRules ES answers ready as "+ready, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/health", `{"status": "healthy", "ready": `+ready+`}`, 0o644)
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: ES is not ready: ")
			if strings.Count(output, "host updates: refused") != 1 {
				t.Fatalf("the refusal was printed more than once: %s", output)
			}
			h.wantLog(log)
		})
	}
}

func TestHostUpdatesRulesNomadACLDefaultsToRoot(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/nomad_acl-says", "nomad placement: ok (host-mode network)\n", 0o644)
	output, code, _ := h.run("check")
	wantHostUpdates(t, output, code, 1, "ok         nomad placement: ok (host-mode network)")
	args := h.read("/fake/nomad_acl-placement")
	if !strings.Contains(args, "--es-token-owner 0:0") {
		t.Fatalf("ES's token owner defaults to %q, want root 0:0", args)
	}
}

func TestHostUpdatesRulesWindowRefusesUnreadConfigWhenContainerdRunsReplacedFiles(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.nomadStarted(time.Now().Unix() - 10)
	h.write("/etc/nomad.d/nomad.hcl", h.read("/etc/nomad.d/nomad.hcl"), 0o640)
	h.replaced("containerd", "12", replacedLibrary, "/usr/bin/containerd")
	output, code, log := h.runBriefly("run-window")
	wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: ",
		"Nomad has not read its configuration since it changed: /etc/nomad.d/nomad.hcl")
	if strings.Count(output, "host updates: refused") != 1 {
		t.Fatalf("the refusal was printed more than once: %s", output)
	}
	h.wantLog(log)
}

func TestHostUpdatesRulesCheckIgnoresBackupNameWithSuffix(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	backup := nomadBackups + "/20260101T000000Z-2.0.0-to-2.1.1.old"
	h.write(backup+"/manifest.json", "{}", 0o600)
	output, code, _ := h.run("check")
	wantHostUpdates(t, output, code, 1, backup+" is nothing that the setup or Nomad makes; move it away")
	if strings.Contains(output, "an upgrade or its rollback was cut off") || strings.Contains(output, "rollback-nomad --backup-dir "+backup) {
		t.Fatalf("check calls a suffix backup cut off: %s", output)
	}
}

func TestHostUpdatesRulesDailyUpdateChecks(t *testing.T) {
	t.Parallel()
	t.Run("HostUpdatesRules missing Enable stays on", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		h.write("/fake/apt-config", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n", 0o644)
		output, code, _ := h.run("check")
		wantHostUpdates(t, output, code, 1)
		if strings.Contains(output, "daily security updates are off") {
			t.Fatalf("check calls daily updates off without an Enable setting: %s", output)
		}
	})
	t.Run("HostUpdatesRules an inactive apt-daily.timer is off", func(t *testing.T) {
		t.Parallel()
		h := newUpdatesHost(t)
		h.write("/fake/units/apt-daily.timer/ActiveState", "inactive\n", 0o644)
		output, code, _ := h.run("check")
		wantHostUpdates(t, output, code, 1, "the daily security updates are off: apt-daily.timer is not active")
	})
}

func TestHostUpdatesRulesWindowDoesNotRunDryRunWithoutHeldUpdate(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/packages/docker.io", "29.1", 0o644)
	h.write("/fake/apt-simulation", "Inst libc6 [1] (2)\n", 0o644)
	h.write("/fake/fails/dry-run", "no lock", 0o644)
	output, code, _ := h.run("run-window")
	wantHostUpdates(t, output, code, 0, "nothing to do")
	if strings.Contains(output, "no lock") || !h.exists(windowRecord) {
		t.Fatalf("the window asked the dry-run without a held update: %s", output)
	}
}

func TestHostUpdatesRulesWindowDoesNotStartStoppedNomad(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/units/nomad.service/ActiveState", "inactive\n", 0o644)
	h.write("/fake/units/nomad.service/ExecMainStartTimestampMonotonic", "800000000000000000\n", 0o644)
	h.write("/fake/units/docker.service/ExecMainStartTimestampMonotonic", "900000000000000000\n", 0o644)
	h.write("/fake/units/containerd.service/ExecMainStartTimestampMonotonic", "900000000000000000\n", 0o644)
	output, code, log := h.run("run-window")
	wantHostUpdates(t, output, code, 1, "failed: nothing to do, but nomad is inactive; start it with: sudo systemctl start nomad")
	h.wantLog(log)
	if h.exists(windowRecord) {
		t.Fatalf("the window started a stopped Nomad: %s", output)
	}
}

func TestHostUpdatesRulesDockerIsNewToNomad(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	output, code := runHostUpdatesPython(t, root, HostUpdatesRulesDockerNewScript, repoPath(hostUpdatesTool))
	want := "after True\nequal False\nolder False\nwithin-two-minutes True\nstopped False\nmicroseconds-far False\n"
	if code != 0 || output != want {
		t.Fatalf("docker new to Nomad: exit %d\n%s\nwant\n%s", code, output, want)
	}
}

func TestHostUpdatesRulesWindowWaitsForESOnce(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	output, code, _ := h.run("run-window")
	wantHostUpdates(t, output, code, 0, "restarted docker")
	if count := strings.Count(output, "ES is ready\n"); count != 1 {
		t.Fatalf("the window waited for ES and said it is ready %d times: %s", count, output)
	}
}

func TestHostUpdatesRulesRecordWrittenAfterNoteRemoved(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	output, code := runHostUpdatesPython(t, h.root, HostUpdatesRulesRecordOrderScript,
		repoPath(hostUpdatesTool), h.root)
	wantHostUpdates(t, output, code, 1, "host updates: failed: ")
	if h.exists(windowRecord) {
		t.Fatalf("a failed window recorded a success: %s", output)
	}
}

func TestHostUpdatesRulesBelowDoesNotFollowLinks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	output, code := runHostUpdatesPython(t, root, HostUpdatesRulesBelowScript, repoPath(hostUpdatesTool), root)
	if code != 0 || output != "2 False\n" {
		t.Fatalf("below: exit %d %s, want 2 False", code, output)
	}
}

func TestHostUpdatesRulesUnitMarkMustEndWithNewline(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	unit := "# Managed by Execution Substrate scripts/70_linux_setup.sh. extra\n[Unit]\n[Service]\nExecStart=/usr/local/bin/nomad\n"
	h.write(nomadUnit, unit, 0o644)
	h.nomadStarted(time.Now().Unix() + 60)
	before := h.files()
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+anotherLayout+
		nomadUnit+" is not the one that the setup writes")
	if strings.Count(output, "host updates: refused") != 1 {
		t.Fatalf("the refusal was printed more than once: %s", output)
	}
	h.wantLog(log)
	if after := h.files(); after != before {
		t.Fatalf("the refused upgrade changed the host from\n%s\nto\n%s", before, after)
	}
}

func TestHostUpdatesRulesMalformedDockerAnswerReportedFully(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	answer := strings.Repeat("x", 150)
	h.write("/fake/containers", answer, 0o644)
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: ",
		"its list of containers is '"+answer+"'")
	if strings.Count(output, "host updates: refused") != 1 {
		t.Fatalf("the refusal was printed more than once: %s", output)
	}
	h.wantLog(log)
}
