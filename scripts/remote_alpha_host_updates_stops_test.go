package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// hostUpdatesStops runs one command of the tool again and again on copies of
// a host, and stops it at every step that changes something: the tool is
// killed there, gets a signal, or the step fails before or after it takes
// effect. Python's audit hook sees each change of a file before it happens,
// also one that is new in the tool, and host_run stands in for the programs
// the tool starts. After each stop it asks check, does once what check says,
// and wants the host whole again.
const hostUpdatesStops = `
import builtins, contextlib, importlib.util, io, os, re, shutil, signal, subprocess, sys, time
path, base, what, mode = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("tool", path)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.WAIT_SECONDS = 0
tool.HOST_ROOT = base  # for its bash: macOS has none in /usr/bin
# The stops end this process, not the power: syncing only slows the copies.
os.sync = lambda: None
os.fsync = lambda fd: None
pin = tool.pinned_release()
tool.pinned_release = lambda: pin
new_tag = "Nomad v" + ".".join(str(part) for part in pin["version"])
new_version = ".".join(str(part) for part in pin["version"])
failing = what == "upgrade-nomad whose new Nomad does not pass"
SIGNALS = ("SIGTERM", "SIGHUP", "SIGINT")
root = base
steps = stop_at = quiet = 0
pending = None
in_makedirs = 0
ignores = False
tool_write_note = tool.write_note

def mark_note(note):
    global ignores
    ignores = True
    return tool_write_note(note)

tool.write_note = mark_note

def hit(what):
    global steps
    if quiet:
        return False
    steps += 1
    return steps == stop_at

def mark(what):
    place = what.replace(root, "")
    with silence():
        with open(root + "/fake/stopped", "w") as handle:
            handle.write(place)
    return place

def step(what):
    global steps, pending
    if quiet:
        return
    steps += 1
    if mode == "locate":
        if what.replace(root, "") == "before /usr/bin/systemctl daemon-reload":
            with silence():
                write("/fake/stopped", str(steps))
        return
    if steps != stop_at:
        return
    place = mark(what)
    if mode == "killed":
        os._exit(137)
    if mode in SIGNALS:
        with silence():
            write("/fake/ignored", "1" if ignores else "0")
        os.kill(os.getpid(), getattr(signal, mode))
        return
    if mode == "failed after":
        pending = OSError(5, "Input/output error (injected)", place)
        return
    raise OSError(5, "Input/output error (injected)", place)

@contextlib.contextmanager
def silence():
    global quiet
    quiet += 1
    try:
        yield
    finally:
        quiet -= 1

def wrap_changes():
    global pending, in_makedirs
    close = os.close

    def after(result, error):
        if isinstance(result, int):
            with contextlib.suppress(OSError):
                close(result)
        elif hasattr(result, "close"):
            with contextlib.suppress(OSError):
                result.close()
        with silence():
            write("/fake/after", "1")
        raise error

    def wrap(name):
        original = getattr(os, name, None)
        if original is None:
            return

        def called(*args, **kwargs):
            global pending
            try:
                result = original(*args, **kwargs)
            except BaseException:
                pending = None
                raise
            if pending is not None:
                error, pending = pending, None
                after(result, error)
            return result

        setattr(os, name, called)

    for name in ("rename", "replace", "remove", "unlink", "rmdir", "chmod", "fchmod", "chown", "fchown", "symlink", "link",
                 "removexattr", "setxattr", "truncate", "ftruncate", "utime", "open"):
        wrap(name)
    original_mkdir = os.mkdir

    def mkdir(*args, **kwargs):
        global pending
        try:
            result = original_mkdir(*args, **kwargs)
        except BaseException:
            if not in_makedirs:
                pending = None
            raise
        if pending is not None and not in_makedirs:
            error, pending = pending, None
            after(result, error)
        return result

    os.mkdir = mkdir
    original_makedirs = os.makedirs

    def makedirs(*args, **kwargs):
        global pending, in_makedirs
        in_makedirs += 1
        try:
            result = original_makedirs(*args, **kwargs)
        except BaseException:
            pending = None
            raise
        finally:
            in_makedirs -= 1
        if pending is not None:
            error, pending = pending, None
            after(result, error)
        return result

    os.makedirs = makedirs
    original_open = builtins.open

    def opened(*args, **kwargs):
        global pending
        try:
            result = original_open(*args, **kwargs)
        except BaseException:
            pending = None
            raise
        if pending is not None:
            error, pending = pending, None
            after(result, error)
        return result

    builtins.open = opened

CHANGES = {"os.rename", "os.remove", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.symlink", "os.link", "os.removexattr", "os.setxattr", "os.truncate", "os.utime"}

def hook(event, args):
    if event in CHANGES or event == "open" and isinstance(args[2], int) and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) and args[0] != os.devnull:
        step(f"{event} {args[0]}")

def text(name, default=""):
    try:
        with open(root + name) as handle:
            return handle.read().strip()
    except OSError:
        return default

def write(name, data):
    os.makedirs(os.path.dirname(root + name), exist_ok=True)
    with open(root + name, "w") as handle:
        handle.write(data + "\n")

def state(name):
    return text(f"/fake/units/{name}/ActiveState")

def loaded(name):
    record = f"/fake/loaded/{name}"
    if not os.path.exists(root + record):
        file = "/etc/systemd/system/" + name if os.path.exists(root + "/etc/systemd/system/" + name) else ""
        program = re.search(r"^ExecStart=(\S+)", text(file), re.M) if file else None
        write(record, f"{file} {program.group(1) if program else ''}")
    return (text(record) + " ").split(" ")[:2]

def host_change(args):
    """Do what one of the host's programs that changes something does; return its error."""
    if args[0].endswith("systemctl"):
        names = [name if "." in name else name + ".service" for name in args[2:] if not name.startswith("--")]
        if args[1] in ("daemon-reload", "reenable", "enable", "disable"):
            shutil.rmtree(root + "/fake/loaded", ignore_errors=True)
        if args[1] in ("start", "restart", "stop", "enable", "disable"):
            program = loaded(names[0])[1]
            if args[1] in ("start", "restart"):
                os.unlink(f"{root}/fake/reset/{names[0]}")  # as in the stand-in systemctl
            if args[1] in ("start", "restart") and program and not os.path.exists(root + program):
                return "no such program"
            if args[1] == "start" and state(names[0]) == "active":
                return ""
            write(f"/fake/units/{names[0]}/ActiveState", "inactive" if args[1] in ("stop", "disable") else "active")
            if args[1] != "enable":
                write(f"/fake/units/{names[0]}/MainPID", "0")
            if args[1] in ("start", "restart"):
                # In the clock of systemd, now is far away, so each start is a recent one.
                count = int(text("/fake/starts", "0")) + 1
                write("/fake/starts", str(count))
                write(f"/fake/units/{names[0]}/ExecMainStartTimestampMonotonic", str(10**15 + count * 10**6))
            if args[1] in ("start", "restart") and names[0] == "nomad.service":
                write(f"/fake/units/{names[0]}/ExecMainStartTimestamp", "@" + str(int(time.time()) + 3600))
                data = "".join(re.findall(r'^data_dir = "(.*)"$', text("/etc/nomad.d/nomad.hcl"), re.M))
                write(f"/fake/units/{names[0]}/MainPID", str(4242 + count))
                write(f"/proc/{4242 + count}/maps", "")
                os.makedirs(f"{root}/proc/{4242 + count}/fd")
                for name, target in ("exe", program), ("fd/3", f"{data}/server/raft/raft.db"), ("fd/4", f"{data}/client/state.db"):
                    os.symlink(target, f"{root}/proc/{4242 + count}/{name}")
    elif "nomad_release_fetch" in args[-1]:
        shutil.copy(root + "/fake/archive-nomad", args[-1].split("'")[-2] + "/nomad")
    elif args[0].endswith("unattended-upgrade"):
        write("/fake/apt-simulation", "")
    else:
        raise AssertionError(args)
    return ""

def host_answer(args):
    """What one of the host's programs that only answers says, or None for one that changes something."""
    line = " ".join(args)
    if args[1:] == ("show", "-p", "UnitPath", "--value"):
        return "/etc/systemd/system /run/systemd/system /usr/lib/systemd/system"
    if args[1] == "show":
        name, prop = args[2], args[4]
        file, program = loaded(name)
        return {"FragmentPath": file, "ExecStart": f"{{ path={program} ; argv }}" if program else "", "MainPID": text(f"/fake/units/{name}/MainPID", "0"),
                "LoadState": "loaded" if file or state(name) else "not-found"}.get(prop, text(f"/fake/units/{name}/{prop}"))
    if args[1:] == ("version",):
        with open(root + args[0]) as handle:
            return re.search(r"Nomad v[\d.]+", handle.read()).group(0) + "\n"
    if args[0].endswith("dpkg-query"):
        version = text("/fake/packages/" + args[-1])
        return f"installed {version}" if version else None
    if "/run/docker.sock" in line:
        return text("/fake/containers") if state("docker.service") == "active" else None
    if line.endswith("/health"):
        return text("/fake/health") + "\n200\n" if state("es.service") == "active" else None
    if "/v1/allocations" in line or "nomad_acl.py" in line:
        if failing and "nomad_acl.py" in line and " placement " in line and new_tag in text(tool.NOMAD_PROGRAM):
            return None
        return "[]" if state("nomad.service") == "active" and state("docker.service") == "active" else None
    if args[0].endswith("apt-get"):
        return text("/fake/apt-simulation")
    if "--dry-run" in args:
        return text("/fake/dry-run")
    if args[0].endswith("apt-config"):
        return text("/fake/apt-config")
    if args[1:3] == ("config", "validate"):
        return "valid"
    raise AssertionError(args)

def host_run(*args, timeout=120, env=None, check=True):
    if args[1] == "reset-failed":
        with silence():
            write(f"/fake/reset/{args[2]}.service", "")
        return subprocess.CompletedProcess(args, 0, "", "")
    changes = args[0].endswith("systemctl") and args[1] != "show" or "nomad_release_fetch" in args[-1] \
        or args[0].endswith("unattended-upgrade") and "--dry-run" not in args
    name = " ".join(args[:3])
    if changes:
        # Two places to stop: before the program does it, and after.
        try:
            if mode == "failed after":
                before = hit("before " + name)
                with silence():
                    problem = host_change(args)
                if before or hit("after " + name):
                    place = mark("before " + name if before else "after " + name)
                    with silence():
                        write("/fake/after", "1")
                        if not check:
                            write("/fake/silent", "1")
                    raise OSError(5, "Input/output error (injected)", place)
            else:
                step("before " + name)
                with silence():
                    problem = host_change(args)
                step("after " + name)
        except OSError as exc:
            problem = str(exc)
        if problem and check:
            raise tool.Failed(f"{name} failed: {problem}")
        return subprocess.CompletedProcess(args, 1 if problem else 0, problem)
    with silence():
        answer = host_answer(args)
    if answer is None and check:
        raise tool.Failed(f"{name} failed: no answer")
    return subprocess.CompletedProcess(args, 1 if answer is None else 0, answer or "")

tool.run = host_run

def run(host_root, at, *args):
    """Run the tool in a child that stops before step number at, if any, and return its exit code, its output and its number of steps."""
    out, down = os.pipe(), os.pipe()
    sys.stdout.flush()
    child = os.fork()
    if child == 0:
        global root, stop_at
        root, stop_at = host_root, at
        os.dup2(out[1], 1)
        os.dup2(out[1], 2)
        code = 70
        try:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            signal.signal(signal.SIGHUP, signal.SIG_DFL)
            signal.signal(signal.SIGINT, signal.default_int_handler)
            if mode == "failed after":
                wrap_changes()
            sys.addaudithook(hook)
            code = tool.main(["--host-root", host_root, *args])
        except BaseException:
            import traceback
            with silence():
                traceback.print_exc()
        with silence():
            sys.stdout.flush()
            os.write(down[1], str(steps).encode())
        os._exit(code)
    os.close(out[1])
    os.close(down[1])
    with os.fdopen(out[0]) as handle:
        output = handle.read().replace(host_root, "")
    with os.fdopen(down[0]) as handle:
        count = handle.read()
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), output, int(count or 0)

def files(host_root):
    """The host's own files, and Nomad's folders: contents, modes and links."""
    found = {}
    for top in ("/etc", "/usr/local", "/opt", "/var/lib/execution-substrate-update-window"):
        for folder, folders, names in os.walk(host_root + top):
            for name in names + folders:
                full = os.path.join(folder, name)
                if os.path.lexists(full) and (name in names or full.startswith((host_root + "/etc/nomad.d", host_root + "/opt"))):
                    data = os.readlink(full) if os.path.islink(full) else "" if os.path.isdir(full) else open(full).read()
                    found[full.replace(host_root, "")] = f"{os.lstat(full).st_mode:o} {data}"
    record = "/var/lib/execution-substrate-update-window/last-success"
    if record in found:
        found[record] = "a success"
    return found

UNITS = ("containerd", "docker", "nomad", "es")

def down(host_root):
    names = []
    for name in UNITS:
        with open(f"{host_root}/fake/units/{name}.service/ActiveState") as handle:
            if handle.read().strip() != "active":
                names.append(name)
    return names

def copy(name):
    shutil.rmtree(name, ignore_errors=True)
    shutil.copytree(base, name, symlinks=True)
    # Copying gave the files new ctimes, so say Nomad started long after them.
    with open(f"{name}/fake/units/nomad.service/ExecMainStartTimestamp", "w") as handle:
        handle.write(f"@{int(time.time()) + 3600}\n")
    return name

work = base + "-work"
BACKUPS = "/var/backups/execution-substrate-nomad-upgrade"
before = [files(base)]
args = [what.split(" ")[0]]
if args == ["rollback-nomad"]:
    if what == "rollback-nomad after a kill":
        # In the middle of the upgrade: the new program and unit are there, and
        # systemd still has the old unit loaded.
        wanted, mode = mode, "locate"
        _, _, _ = run(copy(work), 0, "upgrade-nomad")
        if not os.path.exists(work + "/fake/stopped"):
            raise AssertionError("the upgrade never wrote the unit")
        with open(work + "/fake/stopped") as handle:
            number = int(handle.read())
        mode = "killed"
        run(copy(work), number, "upgrade-nomad")
        mode = wanted
        shutil.rmtree(base)
        shutil.copytree(work, base, symlinks=True)
        before = []  # half an upgrade is no state to end in
    else:
        code, output, _ = run(base, 0, "upgrade-nomad")
        assert code == 0, output
        before = [files(base)]
    args += ["--backup-dir", BACKUPS + "/" + os.listdir(base + BACKUPS)[0]]
code, output, total = run(copy(work), 0, *args)
if failing:
    assert code == 1 and "the upgrade failed:" in output and " did not pass, and Nomad " in output and "is back" in output, output
else:
    assert code == 0, output
assert not down(work), output
after = files(work)
minimum = {"upgrade-nomad": 75, "rollback-nomad": 56, "rollback-nomad after a kill": 53, "run-window": 26,
           "install-window": 49, "remove-window": 14, "upgrade-nomad whose new Nomad does not pass": 114}
assert total >= minimum[what], total

def completed(code, output):
    if failing:
        return code == 1 and "the upgrade failed:" in output and " did not pass, and Nomad " in output and "is back" in output
    if args[0] == "upgrade-nomad":
        return code == 0 and new_version + " runs" in output
    if args[0] == "rollback-nomad":
        return code == 0 and "the rollback is complete" in output
    if args[0] == "run-window":
        return code == 0 and "ES is ready" in output
    if args[0] == "install-window":
        return code == 0 and "the update window is installed" in output
    return code == 0 and "the update window is removed" in output

window_cmd = args[0] in ("install-window", "remove-window")
wrong = 0
for number in range(1, total + 1):
    code, output, _ = run(copy(work), number, *args)
    problems = []
    with open(work + "/fake/stopped") as handle:
        place = handle.read()
    if mode in SIGNALS:
        with open(work + "/fake/ignored") as handle:
            ignored = handle.read().strip()
        if ignored == "1" and not completed(code, output):
            problems.append(f"a signal {mode} after ES stopped ended the run: {code} {output}")
        elif ignored == "0" and completed(code, output):
            problems.append(f"a signal {mode} before ES stopped did not end the run")
    if mode in ("failed", "failed after"):
        if "Traceback" in output:
            problems.append("it ends in a traceback")
        if mode == "failed after":
            if not os.path.exists(work + "/fake/after"):
                problems.append("the failed step was not let through")
            elif not os.path.exists(work + "/fake/silent") and ("Input/output error (injected)" not in output or code == 0):
                problems.append(f"the failed step did not end the run: {code} {output}")
        if "nothing was changed:" in output and down(work) and before:
            problems.append("it says that nothing was changed")
        unnamed = [name for name in down(work) if f"this run stopped {name}: it is inactive" not in output and code]
        if before and unnamed or down(work) and not code:
            problems.append(f"it does not say that {unnamed or down(work)} is down")
        left = [name for name in files(work) if name.endswith(tool.NEW)]
        if left:
            problems.append(f"the failed step leaves {left}")
    checked, report, _ = run(work, 0, "check")
    if checked not in (0, 1) or "host updates: " in report or "update window" not in report:
        problems.append("check does not get to its end: " + report)
    way = re.search(r"rollback-nomad (--backup-dir) (\S+)$", report, re.M)
    if way or "run-window finishes it" in report or window_cmd and "run install-window" in report:
        if way:
            advice = ["rollback-nomad", *way.groups()]
        elif "run-window finishes it" in report:
            advice = ["run-window"]
        else:
            advice = ["install-window"]
        again, told, _ = run(work, 0, *advice)
        if again:
            problems.append(f"{advice[0]}, which check names, fails: {told}")
    elif down(work):
        problems.append(f"{down(work)} is down, and check names no way back: {report}")
    if down(work):
        problems.append(f"{down(work)} is down at the end")
    if any(os.path.exists(work + name + tool.NEW) for name in (tool.UNFINISHED, tool.WINDOW_RECORD)):
        # It was killed before it stopped a service, or after all of them ran
        # again. The next window clears this.
        run(work, 0, "run-window")
    left = [name for name in files(work) if name.endswith(tool.NEW) or name.endswith("/unfinished")]
    if left:
        problems.append(f"it leaves {left}")
    record = "/var/lib/execution-substrate-update-window/last-success"
    end, *known = ({name: data for name, data in one.items() if name != record} for one in (files(work), after, *before))
    if end not in known:
        problems.append("the host is neither as before nor as after: " + str([sorted(name for name in {**end, **one} if end.get(name) != one.get(name)) for one in known]))
    checked, report, _ = run(work, 0, "check")
    if "cut off" in report or "did not bring back" in report or " is inactive" in report:
        problems.append("check still complains: " + report)
    if problems:
        wrong += 1
        if wrong <= 5:
            print(f"{what}, {mode} at step {number} of {total}, {place}:\n  " + "\n  ".join(problems) + "\n  it said: " + output)
shutil.rmtree(work)
print(f"{what}, {mode}: {total} steps, {wrong} wrong")
sys.exit(1 if wrong else 0)
`

func TestHostUpdatesSurvivesAStopAtEveryStep(t *testing.T) {
	t.Parallel()
	all := os.Getenv("ES_HOST_UPDATES_STOP_ALL") == "1"
	for _, what := range []string{"upgrade-nomad", "rollback-nomad", "rollback-nomad after a kill", "run-window", "install-window",
		"remove-window", "upgrade-nomad whose new Nomad does not pass"} {
		for _, mode := range []string{"killed", "failed", "failed after", "SIGTERM", "SIGHUP", "SIGINT"} {
			// Every command runs killed and failed, except the window commands
			// and the failing upgrade, which run failed; the remaining modes run
			// on one case each, unless ES_HOST_UPDATES_STOP_ALL=1 asks for all.
			if !all && !hostUpdatesStopDefaultCase(what, mode) {
				continue
			}
			t.Run(what+" "+mode, func(t *testing.T) {
				t.Parallel()
				h := newUpdatesHost(t)
				if what == "run-window" {
					h.write("/fake/packages/docker.io", "29.1", 0o644)
					h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
					h.write("/fake/dry-run", "Packages that will be upgraded: docker.io\n", 0o644)
					for i, name := range []string{"containerd", "docker", "nomad"} {
						h.replaced(name, fmt.Sprint(10+i), replacedLibrary, map[bool]string{true: nomadProgram, false: "/usr/bin/" + name}[name == "nomad"])
					}
				}
				if what == "install-window" {
					h.write(windowStamp, "", 0o644)
				}
				if what == "remove-window" {
					output, code, _ := h.run("install-window")
					if code != 0 {
						t.Fatalf("install-window: exit %d: %s", code, output)
					}
					h.write(windowStamp, "", 0o644)
				}
				cmd := exec.Command("python3", "-I", "-B", "-c", hostUpdatesStops, repoPath(hostUpdatesTool), h.root, what, mode)
				cmd.Dir = h.root
				output, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%v\n%s", err, output)
				}
				t.Log(strings.TrimSpace(string(output)))
			})
		}
	}
}

func hostUpdatesStopDefaultCase(what, mode string) bool {
	if mode == "killed" || mode == "failed" {
		if what == "install-window" || what == "remove-window" || what == "upgrade-nomad whose new Nomad does not pass" {
			return mode == "failed"
		}
		return true
	}
	if (what == "upgrade-nomad" || what == "rollback-nomad") && mode == "failed after" {
		return true
	}
	return what == "run-window" && (mode == "SIGTERM" || mode == "SIGHUP" || mode == "SIGINT")
}
