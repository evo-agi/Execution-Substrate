package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// hostUpdatesStops runs one command of the tool again and again on copies of
// a host, and stops it before every step that changes something: the tool is
// killed there, or the step fails. Python's audit hook sees each change of a
// file before it happens, also one that is new in the tool, and host_run
// stands in for the programs the tool starts. After each stop it asks check,
// does once what check says, and wants the host whole again.
const hostUpdatesStops = `
import contextlib, importlib.util, io, os, re, shutil, subprocess, sys
path, base, what, mode = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("tool", path)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.WAIT_SECONDS = 0
pin = tool.pinned_release()
tool.pinned_release = lambda: pin
root = base
steps = stop_at = quiet = 0

def step(what):
    global steps
    if quiet:
        return
    steps += 1
    if steps == stop_at:
        with silence():
            with open(root + "/fake/stopped", "w") as handle:
                handle.write(what.replace(root, ""))
        if mode == "killed":
            os._exit(137)
        raise OSError(5, "Input/output error (injected)", what.replace(root, ""))

@contextlib.contextmanager
def silence():
    global quiet
    quiet += 1
    try:
        yield
    finally:
        quiet -= 1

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
        file = next((folder + name for folder in ("/etc/systemd/system/", "/usr/lib/systemd/system/") if os.path.exists(root + folder + name)), "")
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
                data = "".join(re.findall(r'^data_dir = "(.*)"$', text("/etc/nomad.d/nomad.hcl"), re.M))
                write(f"/fake/units/{names[0]}/MainPID", str(4242 + count))
                write(f"/proc/{4242 + count}/maps", "")
                os.makedirs(f"{root}/proc/{4242 + count}/fd")
                for name, target in ("exe", program), ("fd/3", f"{data}/server/raft/raft.db"), ("fd/4", f"{data}/client/state.db"):
                    os.symlink(target, f"{root}/proc/{4242 + count}/{name}")
    elif args[1:] == ("--purge", "nomad"):
        for name in ("/fake/packages/nomad", "/usr/bin/nomad", "/usr/lib/systemd/system/nomad.service", "/etc/nomad.d/nomad.hcl", "/etc/nomad.d/nomad.env"):
            if os.path.exists(root + name):
                os.unlink(root + name)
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
    changes = args[0].endswith("systemctl") and args[1] != "show" or args[0].endswith("dpkg") or "nomad_release_fetch" in args[-1] \
        or args[0].endswith("unattended-upgrade") and "--dry-run" not in args
    name = " ".join(args[:3])
    if changes:
        # Two places to stop: before the program does it, and after.
        try:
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
    for top in ("/etc", "/usr/bin/nomad", "/usr/local", "/usr/lib", "/opt", "/var/lib/execution-substrate-update-window"):
        for folder, folders, names in os.walk(host_root + top) if os.path.isdir(host_root + top) else [(host_root + os.path.dirname(top), [], [os.path.basename(top)])]:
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
    return name

work = base + "-work"
BACKUPS = "/var/backups/execution-substrate-nomad-upgrade"
before = [files(base)]
args = [what.split(" ")[0]]
if args == ["rollback-nomad"]:
    if what == "rollback-nomad after a kill":
        # In the middle of the upgrade: the old program is gone, and systemd
        # still has the old unit loaded.
        wanted, mode = mode, "killed"
        _, _, total = run(copy(work), 0, "upgrade-nomad")
        for number in range(1, total + 1):
            run(copy(work), number, "upgrade-nomad")
            with open(work + "/fake/stopped") as handle:
                if handle.read() == "after /usr/bin/dpkg --purge nomad":
                    break
        else:
            raise AssertionError("the upgrade never purged the package")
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
assert code == 0 and not down(work), output
after = files(work)
assert total > 20, total
wrong = 0
for number in range(1, total + 1):
    code, output, _ = run(copy(work), number, *args)
    problems = []
    with open(work + "/fake/stopped") as handle:
        place = handle.read()
    if mode == "failed":
        if "Traceback" in output:
            problems.append("it ends in a traceback")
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
    if what == "take-back" and "run take-back" not in report and {name: data for name, data in files(work).items() if not name.endswith(tool.NEW)} != after:
        problems.append("check does not say that others can still change something: " + report)
    if way or "run-window finishes it" in report or what == "take-back":
        advice = ["rollback-nomad", *way.groups()] if way else ["run-window"] if what != "take-back" else [what]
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
	for _, what := range []string{"upgrade-nomad", "upgrade-nomad in place", "rollback-nomad", "rollback-nomad after a kill", "run-window", "take-back"} {
		for _, mode := range []string{"killed", "failed"} {
			t.Run(what+" "+mode, func(t *testing.T) {
				t.Parallel()
				h := newUpdatesHost(t)
				if what == "upgrade-nomad in place" {
					// The old release is where the pinned one goes, as at every later pin.
					for _, name := range []string{"/fake/packages/nomad", "/usr/bin/nomad", "/usr/lib/systemd/system/nomad.service"} {
						if err := os.Remove(h.path(name)); err != nil {
							t.Fatal(err)
						}
					}
					h.write("/usr/local/bin/nomad", updatesHostNomad("2.0.0"), 0o755)
					h.write("/etc/systemd/system/nomad.service", strings.Replace(packagedNomadUnit, "/usr/bin/", "/usr/local/bin/", 1), 0o644)
					h.nomadRuns("1235", "/usr/local/bin/nomad", "/opt/nomad/data")
				}
				if what == "take-back" {
					for _, command := range []string{"upgrade-nomad", "install-window"} {
						if output, code, _ := h.run(command); code != 0 {
							t.Fatal(output)
						}
					}
					for _, name := range []string{"/usr/local/bin", "/usr/local/bin/nomad", "/etc/nomad.d", "/etc/nomad.d/nomad.env", windowLibexec, windowLibexec + "/nomad_acl.py", "/opt/nomad"} {
						if err := os.Chmod(h.path(name), 0o777); err != nil {
							t.Fatal(err)
						}
					}
				}
				if what == "run-window" {
					h.write("/fake/packages/docker.io", "29.1", 0o644)
					h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
					h.write("/fake/dry-run", "Packages that will be upgraded: docker.io\n", 0o644)
					for i, name := range []string{"containerd", "docker", "nomad"} {
						h.replaced(name, fmt.Sprint(10+i), replacedLibrary, "/usr/bin/"+name)
					}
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
