package scripts_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// insideProbe and insideAnswer are the parts of a probe for upgradeProbe that
// asks the check of the last argument about the tree of insideTree.
const (
	insideProbe = `
base, inside, check = sys.argv[2:]
auto, me = base + "/way/auto", os.geteuid()
m.HOST_ROOT = base
`
	insideAnswer = `
import types
def said(ask, *given):
    try:
        ask(*given)
    except (m.Refusal, OSError) as exc:
        return [str(exc)]
    return []
def upgrade(root, building=".building-"):
    """Gives an upgrade's script this backup folder."""
    m.BACKUP_ROOT, m.INCOMPLETE_PREFIX = root, building
    m.SERVICE = types.SimpleNamespace(backup_root=root, schema="test")
    m.catch_signals = m.take_user_identity_lock = m.say = lambda *given: None
def backup_root():
    upgrade("/way/auto")
    return said(m.backup_root_ready) or [f"{os.stat(auto + '/.').st_mode & 0o7777:04o}"]
def read(ask):
    os.chmod(auto, 0o700)
    return said(ask, auto)
def rollback(root, backup, building=".building-"):
    upgrade(root, building)
    return said(m.cmd_rollback, types.SimpleNamespace(backup_dir=base + backup))
def helper_copy():
    m.resolve_ids, m.describe = lambda *names: (me, 0), lambda st: f"{st.st_uid} {st.st_mode & 0o7777:04o}"
    return m.helper_copy_dirs(types.SimpleNamespace(file_owner="root", file_group="root", installed_helper_dirs=(auto, auto + "/deep")))[1]
print(json.dumps("; ".join(eval(check)).replace(base, "")))
`
)

func insideTree(t *testing.T) (base string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range []struct {
		name string
		mode uint32
	}{{".", 0o755}, {"way", 0o755}, {"way/auto", 0o755}, {"way/auto/deep", 0o755}, {"open", 0o777}, {"sticky", 0o1777}} {
		path := filepath.Join(base, folder.name)
		if err := errors.Join(os.MkdirAll(path, 0o755), syscall.Chmod(path, folder.mode)); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

// The checks of the scripts judge a folder from inside, by its entry ".", as
// its user finds it. Here whoever goes into way/auto comes into the folder
// "open" or "sticky", into one of another account, or gets an error. "mounted"
// is "open" on another file system, where it has way/auto's inode number. For
// "down", whatever goes through way/auto gets another error. Last, way/auto
// itself is another account's, and what is inside is not.
func TestScriptsJudgeAFolderFromInside(t *testing.T) {
	t.Parallel()

	const probe = insideProbe + `
import errno
real, by_name, change = os.stat, os.lstat, os.chmod
def entered(name):
    if os.fspath(name) == auto + "/.":
        if inside == "error":
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)
        return os.path.join(base, {"open": "open", "sticky": "sticky", "mounted": "open", "theirs": "way/auto/deep"}.get(inside, "way/auto"))
    return name
def but(st, place, value):
    return os.stat_result([value if at == place else field for at, field in enumerate(st)][:10])
def go_in(name, *given, **named):
    st = real(entered(name), *given, **named)
    if os.fspath(name) == auto + "/.":
        if inside == "mounted":
            return but(but(st, 1, by_name(auto).st_ino), 2, st.st_dev + 1)
        if inside == "theirs":
            return but(st, 4, me + 4242)
    return st
def look(name, *given, **named):
    st = by_name(name, *given, **named)
    return but(st, 4, me + 4242) if inside == "theirs by name" and os.fspath(name) == auto else st
os.stat, os.lstat, os.chmod = go_in, look, lambda name, *given, **named: change(entered(name), *given, **named)
def down(ask):
    def asked(name, *given, **named):
        if os.fspath(name).startswith(auto + "/") or ask is through["scandir"] and os.fspath(name) == auto:
            raise OSError(errno.EHOSTDOWN, os.strerror(errno.EHOSTDOWN), name)
        return ask(name, *given, **named)
    return asked
if inside == "down":
    through = {name: getattr(os, name) for name in ("stat", "lstat", "scandir", "open")}
    for name, ask in through.items():
        setattr(os, name, down(ask))
` + insideAnswer
	const (
		writable = "/way/auto is writable by its group or others "
		missing  = "/way/auto/.: No such file or directory"
		payload  = "the payload directory must be a directory that root owns (root:root) and group and others cannot write"
	)
	type judged struct {
		name, check                           string
		asItIs, open, sticky, failing, theirs string
	}
	owner, group := os.Geteuid()+4242, fileGroup(t, t.TempDir())
	owned := fmt.Sprintf("/way/auto belongs to uid %d", owner)
	build := []judged{
		{"on the way", `m.build_path_problems(auto + "/deep", me)`, "", writable + "(0777)", "", missing, owned},
		{"the path itself", `m.build_path_problems(auto, me)`, "", writable + "(0777)", writable + "(1777)", missing, owned},
		{"the path itself, which may be sticky", `m.build_path_problems(auto, me, sticky_ok=True)`, "", writable + "(0777)", "", missing, owned},
		{"in a walk", `m.build_path_problems(base + "/way", me, walk=True)`, "", writable + "(0777)", writable + "(1777)", "/way/auto: No such file or directory", owned},
		{"above what is not there yet", `m.build_path_problems(auto + "/new", me)`, "", writable + "(0777)",
			"/way/auto/new does not exist, and another account could make it first in /way/auto", missing, owned},
	}
	chain := judged{"on the way of the host", `m.folder_chain_problems("/way/auto/deep")`, "",
		"the folder " + writable + "(0777)", "the folder " + writable + "(1777)", "/way/auto: No such file or directory",
		"the folder /way/auto does not belong to root"}
	open := fmt.Sprintf("someone other than root can change /way/auto (uid %d, gid %d, mode ", os.Geteuid(), group)
	layout := judged{"a folder of the layout", `[m.entry_problem("/way/auto", "folder") or ""]`, "",
		open + "0777); make it root's alone, or set the host up again if you do not trust that someone",
		open + "1777); make it root's alone, or set the host up again if you do not trust that someone",
		"/way/auto cannot be entered; repair or end what mounts a file system there",
		fmt.Sprintf("someone other than root can change /way/auto (uid %d, gid %d, mode 0755); make it root's alone, or set the host up again if you do not trust that someone", owner, group)}
	either := layout
	either.name, either.check = "a folder where the layout may have a file", `[m.entry_problem("/way/auto", "file", "folder") or ""]`
	const shut = "/way/auto cannot be entered: No such file or directory"
	// What an upgrade backs up into, and what it restores from.
	backups := func(ask, asItIs, backup, root string) []judged {
		return []judged{
			{"the backups' folder", `backup_root()`, "0700", "0700", "0700", shut, "/way/auto must be a " + root},
			{"a backup", `read(m.` + ask + `)`, asItIs, backup, backup, shut, backup},
		}
	}
	rollbacks := append(backups("read_backup", "cannot open /way/auto/manifest.json: No such file or directory", "the backup folder must be a 0700 folder root owns", "folder root owns"),
		judged{"a rollback's backups' folder", `rollback("/way/auto", "/way/auto/none")`, "cannot read /way/auto/none: No such file or directory",
			"cannot read /way/auto/none: No such file or directory", "cannot read /way/auto/none: No such file or directory", shut, "/way/auto must be a folder root owns"},
		judged{"a backup that was not finished", `rollback("/way", "/way/auto", "auto")`, "", "", "", shut, "/way/auto is not a folder root owns"})
	helperCopy := func(what string) string {
		return "/way/auto is " + what + "; the refresh timer's helper copy needs directories owned by root that no one else can write"
	}
	boxOwned := fmt.Sprintf("/way/auto must be owned by UID %d and not writable by group or others", os.Geteuid())
	for script, checks := range map[string][]judged{
		deployBuildPython:       build,
		upgradeServicePython:    append(append([]judged{chain}, build...), rollbacks...),
		rotateSigningKeysPython: append([]judged{chain}, rollbacks...),
		upgradeESPython: append(append([]judged{{"the payload", `said(m.load_payload, auto, "a" * 40)`,
			"[Errno 2] No such file or directory: '/way/auto/provenance.json'", payload, payload,
			"[Errno 2] No such file or directory: '/way/auto/.'", payload}}, build...),
			backups("load_backup", "[Errno 2] No such file or directory: '/way/auto/manifest.json'", "the backup directory must be a 0700 directory owned by the user running the restore", "directory root owns")...),
		hostUpdatesTool: {layout, either},
		"scripts/internal/remote_alpha_spire_agent.py": {{"the refresh timer's helper copy", `helper_copy()`, "",
			helperCopy(fmt.Sprintf("%d 0777", os.Geteuid())), helperCopy(fmt.Sprintf("%d 1777", os.Geteuid())), shut, helperCopy(fmt.Sprintf("%d 0755", owner))}},
		"scripts/internal/remote_alpha_user_identity.py": {{"the folder of a config", `said(m.require_box_dir, types.SimpleNamespace(box_owner_uid=me), auto)`, "",
			boxOwned, boxOwned, shut, boxOwned}},
	} {
		for _, check := range checks {
			t.Run(filepath.Base(script)+", "+check.name, func(t *testing.T) {
				t.Parallel()

				down := strings.NewReplacer("Errno 2]", fmt.Sprintf("Errno %d]", syscall.EHOSTDOWN), "No such file or directory", "Host is down").Replace(check.failing)
				for inside, want := range map[string]string{"": check.asItIs, "open": check.open, "mounted": check.open, "sticky": check.sticky,
					"error": check.failing, "down": down, "theirs": check.theirs, "theirs by name": check.theirs} {
					var got string
					upgradeProbe(t, script, probe, &got, nil, insideTree(t), inside, check.check)
					if got != want {
						t.Errorf("inside %q: %q, want %q", inside, got, want)
					}
				}
			})
		}
	}
}

// They judge it by its name first: nobody else can replace a folder that passed
// so. Here way/auto fails, and after one of the looks at it, a link to a good
// folder has its name.
func TestScriptsJudgeAFolderBeforeTheyGoIn(t *testing.T) {
	t.Parallel()

	const probe = insideProbe + `
real, good, looks = os.lstat, base + "/good", []
mode, last = inside.split()
def replaced(name, *given, **named):
    st = real(name, *given, **named)
    if os.fspath(name) == auto:
        looks.append(name)
        if len(looks) == int(last):
            os.rename(auto, good)
            os.chmod(good, 0o755)
            os.symlink(good, auto)
    return st
os.lstat = replaced
os.chmod(auto, int(mode, 8))
` + insideAnswer
	const (
		build   = "/way/auto is writable by its group or others (%s)"
		chain   = "the folder " + build
		payload = "the payload directory must be a directory that root owns (root:root) and group and others cannot write"
	)
	type judged struct {
		name, check string
		mode        string // of way/auto
		look        int    // the one after which it is replaced
		want        string
	}
	builds := []judged{
		{"on the way", `m.build_path_problems(auto + "/deep", me)`, "0777", 1, fmt.Sprintf(build, "0777")},
		{"the path itself", `m.build_path_problems(auto, me)`, "1777", 2, fmt.Sprintf(build, "1777")},
		{"in a walk", `m.build_path_problems(base + "/way", me, walk=True)`, "0777", 1, fmt.Sprintf(build, "0777")},
	}
	chains := judged{"on the way of the host", `m.folder_chain_problems("/way/auto/deep")`, "0777", 1, fmt.Sprintf(chain, "0777")}
	for script, checks := range map[string][]judged{
		deployBuildPython:       builds,
		upgradeServicePython:    append([]judged{chains}, builds...),
		rotateSigningKeysPython: {chains},
		upgradeESPython:         append([]judged{{"the payload", `said(m.load_payload, auto, "a" * 40)`, "0777", 1, payload}}, builds...),
		hostUpdatesTool: {{"a folder of the layout", `[(m.entry_problem("/way/auto", "folder") or "").partition(" (")[0]]`, "0777", 1,
			"someone other than root can change /way/auto"}},
	} {
		for _, check := range checks {
			t.Run(filepath.Base(script)+", "+check.name, func(t *testing.T) {
				t.Parallel()

				var got string
				upgradeProbe(t, script, probe, &got, nil, insideTree(t), fmt.Sprint(check.mode, " ", check.look), check.check)
				if got != check.want {
					t.Errorf("%q, want %q", got, check.want)
				}
			})
		}
	}
}

// A file on the way is no folder, and a folder that is bad by its name and from
// inside is named once.
func TestUpgradesNameEachFolderProblemOnce(t *testing.T) {
	t.Parallel()

	for _, script := range []string{upgradeServicePython, rotateSigningKeysPython} {
		for check, want := range map[string]string{
			`m.folder_chain_problems("/open")`:          "the folder /open is writable by its group or others (0777)",
			`m.folder_chain_problems("/way/file/deep")`: "/way/file is not a folder",
		} {
			var got string
			upgradeProbe(t, script, insideProbe+`
open(base + "/way/file", "w").close()
`+insideAnswer, &got, nil, insideTree(t), "", check)
			if got != want {
				t.Errorf("%s, %s: %q, want %q", filepath.Base(script), check, got, want)
			}
		}
	}
}

// Only a folder that went away is "nothing there" for the host updates. One
// that is there and cannot be entered is named, whatever the error, also when
// the look that asks whether it went away fails too ("down"), or already the
// first look at it ("dead").
func TestHostUpdatesNameAFolderThatCannotBeEntered(t *testing.T) {
	t.Parallel()

	const probe = insideProbe + `
import errno
real = os.stat
def go_in(name, *given, **named):
    if os.fspath(name) == auto + "/.":
        if inside == "gone":
            os.rename(auto, base + "/gone")
        else:
            down.append(inside == "down")
            code = getattr(errno, inside, errno.EHOSTDOWN)
            raise OSError(code, os.strerror(code), name)
    return real(name, *given, **named)
by_name, down = os.lstat, [inside == "dead"]
def look(name, *given, **named):
    if any(down) and os.fspath(name) == auto:
        raise OSError(errno.EHOSTDOWN, os.strerror(errno.EHOSTDOWN), name)
    return by_name(name, *given, **named)
os.stat, os.lstat = go_in, look
` + insideAnswer
	const shut = "/way/auto cannot be entered; repair or end what mounts a file system there"
	for inside, want := range map[string]string{"gone": "", "ENOENT": shut, "ENOTDIR": shut, "ENODEV": shut, "EACCES": shut, "down": shut, "dead": shut} {
		var got string
		upgradeProbe(t, hostUpdatesTool, probe, &got, nil, insideTree(t), inside, `[m.entry_problem("/way/auto", "folder") or ""]`)
		if got != want {
			t.Errorf("%s: %q, want %q", inside, got, want)
		}
	}
	// Where the layout has a file, a folder is wrong, whether it can be entered or not.
	for inside, want := range map[string]string{"gone": "", "ENOENT": "/way/auto is a folder; put the file itself there", "EACCES": "/way/auto is a folder; put the file itself there",
		"dead": fmt.Sprintf("[Errno %d] Host is down: '/way/auto'", syscall.EHOSTDOWN)} {
		var got string
		upgradeProbe(t, hostUpdatesTool, probe, &got, nil, insideTree(t), inside, `said(lambda: m.entry_problem("/way/auto", "file")) or [m.entry_problem("/way/auto", "file") or ""]`)
		if got != want {
			t.Errorf("%s, in the place of a file: %q, want %q", inside, got, want)
		}
	}
}

// failingAt has the tool answer as on a host where whatever goes through folder
// fails with code, and with itself also the look at the folder's name.
const failingAt = `
import errno, importlib.util, os, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
root = sys.argv[2]
def failing(ask, itself):
    def asked(path, *given, **named):
        if os.fspath(path).startswith(root + folder + "/") or itself and os.fspath(path) == root + folder:
            raise OSError(code, os.strerror(code), path)
        return ask(path, *given, **named)
    return asked
real = {name: getattr(os, name) for name in ("stat", "lstat", "listdir", "open")}
`

// Each command names the folder that cannot be entered, never one below it, on
// a host that has the layout otherwise. Whatever goes through the folder fails,
// and for ENOTCONN, as at a dead FUSE mount, also the look at its name.
func TestHostUpdatesStopAtAFolderThatCannotBeEntered(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	folders := []string{"/usr/local", "/usr/local/libexec", "/etc/systemd", "/etc/systemd/system", "/opt", "/opt/nomad", "/opt/nomad/data", "/var/backups", nomadBackups,
		"/etc/nomad.d/tls", "/var/lib", "/opt/nomad/data/server"} // the last is one that a listing finds
	before := h.files()
	cmd := exec.Command("python3", append([]string{"-I", "-B", "-u", "-c", failingAt + `
tool.take_user_identity_lock = lambda: None  # this process runs more than one command
for folder in sys.argv[3:]:
    for code in errno.EHOSTDOWN, errno.EACCES, errno.ENOENT, errno.ENOTCONN:
        for name, ask in real.items():
            setattr(os, name, failing(ask, name == "listdir" or code == errno.ENOTCONN))
        for command in "run-window", "check":
            print(folder, errno.errorcode[code], command)
            print("exit", tool.main(["--host-root", root, command]))
`, h.tool, h.root}, folders...)...)
	cmd.Dir = h.root
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	rest := string(output)
	for _, folder := range folders {
		shut := folder + " cannot be entered; repair or end what mounts a file system there"
		for _, code := range []string{"EHOSTDOWN", "EACCES", "ENOENT", "ENOTCONN"} {
			start := folder + " " + code + " "
			if want := start + "run-window\nhost updates: refused, nothing was changed: " + anotherLayout + shut + "\nexit 1\n"; !strings.HasPrefix(rest, want) {
				t.Fatalf("got\n%.1500s\nwant\n%s", rest, want)
			} else {
				rest = strings.TrimPrefix(rest, want)
			}
			check, after, _ := strings.Cut(rest, "exit 1\n")
			rest = after
			if first := start + "check\nattention  " + shut + "\n"; !strings.HasPrefix(check, first) || strings.Contains(check, "rrno") ||
				strings.Count(check, "cannot be entered") != strings.Count(check, shut) || strings.Contains(check, "someone other than root") {
				t.Errorf("got\n%s\nwant it to start with\n%s\nto name no other folder that cannot be entered, and to blame nobody", check, first)
			}
		}
	}
	if h.files() != before {
		t.Error("a command changed the host")
	}
}

// The folders on the way to the time stamp of the daily updates are not all of
// the layout. check names one that cannot be entered too, and says that another
// account could write the stamp only if one could. A stamp that cannot be looked
// at is no folder, so there the system's error says what is wrong.
func TestHostUpdatesCheckNamesAFolderOnTheWayToAStamp(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	const folder, stamp = "/var/lib/apt/periodic", "/var/lib/apt/periodic/upgrade-stamp"
	const shut = " cannot be entered; repair or end what mounts a file system there"
	for _, at := range []struct{ path, code, want string }{
		{"/var/lib/apt", "EHOSTDOWN", "/var/lib/apt" + shut},
		{folder, "EHOSTDOWN", folder + shut},
		{folder, "ENOENT", folder + shut},
		{folder, "ENOTCONN", folder + shut},
		{stamp, "ENOTCONN", "'" + h.root + stamp + "'"},
	} {
		cmd := exec.Command("python3", "-I", "-B", "-u", "-c", failingAt+`
folder, code = sys.argv[3], getattr(errno, sys.argv[4])
for name, ask in real.items():
    setattr(os, name, failing(ask, name == "listdir" or code == errno.ENOTCONN))
print("exit", tool.main(["--host-root", root, "check"]))
`, h.tool, h.root, at.path, at.code)
		cmd.Dir = h.root
		output, err := cmd.CombinedOutput()
		var wrong []string
		for _, line := range strings.Split(string(output), "\n") {
			if strings.HasPrefix(line, "attention  ") {
				wrong = append(wrong, line)
			}
		}
		if err != nil || len(wrong) != 1 || !strings.HasSuffix(wrong[0], at.want) || strings.Contains(wrong[0], "someone") || !strings.HasSuffix(string(output), "\nexit 1\n") {
			t.Errorf("%s, %s: %v, got\n%s\nwant one line of attention, which ends in %q", at.path, at.code, err, output, at.want)
		}
	}
}

// Files that nobody can look at are not gone: remove-window refuses, and leaves
// the window as it is, while a folder that leads to one of them cannot be entered.
func TestHostUpdatesRemoveWindowRefusesAFolderThatCannotBeEntered(t *testing.T) {
	t.Parallel()
	h := newInstalledHost(t)
	h.write(windowStamp, "", 0o644) // systemd makes it once the window has run
	folders := []string{"/etc/apt", "/etc/needrestart/conf.d", "/etc/systemd/system/apt-daily-upgrade.service.d", "/usr/local/libexec", "/var/lib/systemd/timers"}
	before := h.files()
	cmd := exec.Command("python3", append([]string{"-I", "-B", "-u", "-c", failingAt + `
tool.take_user_identity_lock = lambda: None  # this process runs more than one command
tool.systemctl = lambda *args, **named: print("systemctl", *args)
for folder in sys.argv[3:]:
    for code in errno.EHOSTDOWN, errno.ENOENT, errno.ENOTCONN:
        for name, ask in real.items():
            setattr(os, name, failing(ask, name == "listdir" or code == errno.ENOTCONN))
        print("exit", tool.main(["--host-root", root, "remove-window"]))
`, h.tool, h.root}, folders...)...)
	cmd.Dir = h.root
	output, err := cmd.CombinedOutput()
	var want strings.Builder
	for _, folder := range folders {
		want.WriteString(strings.Repeat("host updates: refused, nothing was changed: "+folder+" cannot be entered; repair or end what mounts a file system there\nexit 1\n", 3))
	}
	if err != nil || string(output) != want.String() {
		t.Errorf("%v, got\n%s\nwant\n%s", err, output, want.String())
	}
	if h.files() != before {
		t.Error("remove-window changed the host")
	}
}

// Only "nothing is there" lets the host updates take a file as removed.
func TestHostUpdatesRemoveFailsWhereItCannotLook(t *testing.T) {
	t.Parallel()
	const probe = `
import errno
base = m.HOST_ROOT = sys.argv[2]
def failing(ask):
    def asked(path, *given, **named):
        if os.fspath(path) == base + at:
            raise OSError(code, os.strerror(code), path)
        return ask(path, *given, **named)
    return asked
lstat, unlink, answers = os.lstat, os.unlink, []
for at in "/file", "/file" + m.NEW:
    for code in errno.EHOSTDOWN, errno.ENOENT, errno.ENOTDIR:
        for name in "/file", "/file" + m.NEW:
            open(base + name, "w").close()
        os.lstat, os.unlink = failing(lstat), failing(unlink)
        try:
            m.remove("/file")
            answers.append("removed")
        except OSError as exc:
            answers.append(errno.errorcode[exc.errno])
        os.lstat, os.unlink = lstat, unlink
open(base + "/file", "w").close()
m.remove("/none")
m.remove("/file/below")
m.remove("/file")
m.clear(base + "/way")
answers += sorted(os.listdir(base))
print(json.dumps(answers))
`
	var got []string
	upgradeProbe(t, hostUpdatesTool, probe, &got, nil, insideTree(t))
	want := []string{"EHOSTDOWN", "removed", "removed", "EHOSTDOWN", "removed", "removed", "open", "sticky"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func fileGroup(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Gid
}

// The same for the folder in which the client helpers make their own.
func TestClientOutputFolderCheckJudgesAFolderFromInside(t *testing.T) {
	const python = `#!/bin/sh
PATH=${PATH#*:}
exec python3 -I -c '
import os, sys
code, real, by_name = sys.stdin.read(), os.stat, os.lstat
auto, replaced, after = os.environ["AUTO"], os.environ.get("REPLACED"), os.environ.get("AFTER")
def go_in(path, *rest, **more):
    if os.fspath(path) == auto + "/." and not replaced:
        path = os.environ["INSIDE"]
    return real(path, *rest, **more)
steps = []
def reached(step):
    steps.append(step)
    if step == after and steps.count(step) == 1:
        os.rename(auto, replaced)
        os.chmod(replaced, 0o700)
        os.symlink(replaced, auto)
def look(path, *rest, **more):
    st = by_name(path, *rest, **more)
    if steps and os.fspath(path) == auto:
        reached("a look")
    return st
resolve = os.path.realpath
def path_of(path, *rest, **more):
    real_path = resolve(path, *rest, **more)
    reached("its path")
    return real_path
os.stat, os.lstat, os.path.realpath = go_in, look, path_of
exec(compile(code, "check", "exec"))
' "$3"
`
	dir := clientPrivateTempDir(t)
	bin, auto, open := filepath.Join(dir, "bin"), filepath.Join(dir, "auto"), filepath.Join(dir, "open")
	if err := errors.Join(
		os.Mkdir(bin, 0o700), os.MkdirAll(filepath.Join(auto, "deep"), 0o700), os.Mkdir(open, 0o700), syscall.Chmod(open, 0o777),
		os.WriteFile(filepath.Join(bin, "python3"), []byte(python), 0o700),
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("AUTO", auto)
	for _, folder := range []string{auto, filepath.Join(auto, "deep")} {
		for inside, want := range map[string]string{
			auto:                         "",
			open:                         "message: the output folder " + folder + " is refused: " + auto + " can be changed by every account\n",
			filepath.Join(dir, "nobody"): "message: cannot check the output folder " + folder + "\n",
		} {
			t.Run(strings.TrimPrefix(folder, dir)+" shows "+filepath.Base(inside), func(t *testing.T) {
				t.Setenv("INSIDE", inside)
				output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", folder, "run")
				if want == "" {
					if err != nil || filepath.Dir(output) != folder {
						t.Errorf("made %q (%v), want a folder in %s", output, err, folder)
					}
				} else if err == nil || !strings.Contains(output, want) {
					t.Errorf("the check ended with %v, want %q:\n%s", err, want, output)
				}
			})
		}
	}
	for name, tc := range map[string]struct {
		mode   uint32
		inside string
	}{
		"its name is judged first":       {0o777, filepath.Join(dir, "nobody")},
		"a sticky folder is entered too": {0o1777, open},
	} {
		t.Run(name, func(t *testing.T) {
			folder := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
			if err := errors.Join(os.Mkdir(folder, 0o700), syscall.Chmod(folder, tc.mode)); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AUTO", folder)
			t.Setenv("INSIDE", tc.inside)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", folder, "run")
			if want := "message: the output folder " + folder + " is refused: " + folder + " can be changed by every account\n"; err == nil || !strings.Contains(output, want) {
				t.Errorf("the check ended with %v, want %q:\n%s", err, want, output)
			}
		})
	}
	for after, problem := range map[string]string{"its path": "is not a folder", "a look": "can be changed by every account"} {
		t.Run("replaced after "+after, func(t *testing.T) {
			folder := filepath.Join(dir, strings.ReplaceAll(after, " ", "-"))
			if err := errors.Join(os.Mkdir(folder, 0o700), syscall.Chmod(folder, 0o777)); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AUTO", folder)
			t.Setenv("REPLACED", folder+"-good")
			t.Setenv("AFTER", after)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", folder, "run")
			if want := "message: the output folder " + folder + " is refused: " + folder + " " + problem + "\n"; err == nil || !strings.Contains(output, want) {
				t.Errorf("the check ended with %v, want %q:\n%s", err, want, output)
			}
		})
	}
}
