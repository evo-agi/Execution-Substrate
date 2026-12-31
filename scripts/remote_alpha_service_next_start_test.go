package scripts_test

// Tests for the look at what a restart of the host makes of a service. The
// AGS, ARS and EGS hardening helpers each carry a copy of it, and refuse a
// service that systemd would load from other files, or not start.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	remoteAlphaNextStartDefinitionPath = "scripts/internal/remote_alpha_service_next_start.py"
	systemdBinary                      = "/usr/lib/systemd/systemd"
)

func TestRemoteAlphaNextStartCopiesMatch(t *testing.T) {
	_, want, found := strings.Cut(mustRead(t, remoteAlphaNextStartDefinitionPath), "\"\"\"\nimport json\n")
	if !found {
		t.Fatalf("%s does not begin as expected", remoteAlphaNextStartDefinitionPath)
	}
	for _, helper := range serviceDropinHelpers {
		path := "scripts/internal/remote_alpha_harden_" + helper.service + "_service.sh"
		_, copied, _ := strings.Cut(mustRead(t, path), " <<'REMOTE_ALPHA_NEXT_START_PY'\nimport json\n")
		copied, _, _ = strings.Cut(copied, "REMOTE_ALPHA_NEXT_START_PY\n")
		if copied != want {
			t.Errorf("%s holds no copy of %s, or one that differs; change it there and copy it here", path, remoteAlphaNextStartDefinitionPath)
		}
	}
}

// nextStartSystemctl stands in for systemctl show. It asks the real systemd,
// in its test mode, what it loads for the unit while run/ is there. That does
// not print the flags of a command, so they come from flags/. systemd refuses
// its test mode to root.
const nextStartSystemctl = `#!/usr/bin/env python3
import os, re, subprocess, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0])))
assert sys.argv[1:-2] == ["show", "--property=FragmentPath", "--property=DropInPaths", "--property=NeedDaemonReload", "--property=ExecStartEx"], sys.argv
assert sys.argv[-2] == "--"
unit = sys.argv[-1]
if os.path.exists(f"{root}/unreadable"):
    sys.exit("Failed to connect to bus")
shown = subprocess.run([` + "\"" + systemdBinary + "\"" + `, "--test", "--system", f"--unit={unit}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8",
    user=None if os.geteuid() else 65534, env={"SYSTEMD_UNIT_PATH": f"{root}/run/control:{root}/etc:{root}/run/system:{root}/lib", "XDG_RUNTIME_DIR": root}).stdout
block = re.split(r"\n(?=\t*-> Unit |-> )", shown.partition(f"-> Unit {unit}:")[2])[0]
says = lambda name: re.findall(rf"\t{name}: (.*)", block)
command = (says("Command Line") or ["?"])[0]
flags = open(f"{root}/flags/{unit}").read() if os.path.exists(f"{root}/flags/{unit}") else "flags= ; "
print(f"ExecStartEx={{ path={command.split(' ')[0]} ; argv[]={command} ; {flags}start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}")
if not os.path.exists(f"{root}/silent/{unit}"):
    print("FragmentPath=" + "".join(says("Fragment Path")))
print("DropInPaths=" + " ".join(says("DropIn Path")))
print("NeedDaemonReload=" + ("yes" if os.path.exists(f"{root}/changed/{unit}") else "no"))
`

// nextStartUnshare stands in for the command that leaves out what is in memory
// or mounted, which needs root. It takes run/ away, puts each file of under/ in
// the place of the one that is mounted over it, and asks the real systemd. In
// other-words/ is a systemd that does not name a command as this one does.
const nextStartUnshare = `#!/usr/bin/env python3
import os, subprocess, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0])))
assert sys.argv[1:6] == ["--mount", "--propagation", "private", "sh", "-c"] and sys.argv[7] == "sh", sys.argv
if os.path.exists(f"{root}/refused"):
    sys.exit("unshare: unshare failed: Operation not permitted")
os.rename(f"{root}/run", f"{root}/gone")
under = [os.path.join(folder, name) for folder, _, names in os.walk(f"{root}/under") for name in names]
for path in under:
    mounted = path.replace("/under/", "/")
    if os.path.exists(mounted):
        os.rename(mounted, f"{path}.mounted")
    os.rename(path, mounted)
for path in sys.argv[8:]:
    try:
        found = os.stat(path)
        print(f"{found.st_dev}:{found.st_ino}", flush=True)
    except OSError:
        print("gone", flush=True)
shown = subprocess.run([` + "\"" + systemdBinary + "\"" + `, "--test", "--system"], stdout=subprocess.PIPE, encoding="utf-8",
    user=None if os.geteuid() else 65534, env={"SYSTEMD_UNIT_PATH": f"{root}/etc:{root}/lib", "SYSTEMD_LOG_TARGET": "console", "XDG_RUNTIME_DIR": root})
os.rename(f"{root}/gone", f"{root}/run")
for path in under:
    os.rename(path.replace("/under/", "/"), path)
    if os.path.exists(f"{path}.mounted"):
        os.rename(f"{path}.mounted", path.replace("/under/", "/"))
print(shown.stdout.replace("Command Line:", "Command:") if os.path.exists(f"{root}/other-words") else shown.stdout)
sys.exit(shown.returncode)
`

// nextStartHost is a host whose unit folders are etc/ and lib/, and in memory
// run/system/ and run/control/. Its services are right.
type nextStartHost struct{ root string }

func newNextStartHost(t *testing.T) nextStartHost {
	t.Helper()
	// The folder of t.TempDir has the name of the test, with signs that a shell
	// quotes.
	root, err := os.MkdirTemp("", "next-start")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	host := nextStartHost{root}
	host.plant(t,
		"lib/default.target", "-> multi-user.target",
		"lib/multi-user.target", "[Unit]\nRequires=basic.target\nAfter=basic.target\n",
		"lib/basic.target", "[Unit]\nRequires=sysinit.target\nWants=sockets.target timers.target\nAfter=sysinit.target sockets.target\n",
		"lib/sysinit.target", "[Unit]\nDescription=first\n",
		"lib/sockets.target", "[Unit]\nDescription=sockets\n",
		"lib/timers.target", "[Unit]\nDescription=timers\n",
		"lib/shutdown.target", "[Unit]\nDefaultDependencies=no\n",
		"run/system/", "",
		"run/control/", "",
	)
	for _, service := range []string{"ags", "ars", "egs", "es"} {
		host.plant(t,
			"bin/"+service, "the program",
			"etc/"+service+".json", "{}",
			"etc/"+service+".service", nextStartUnit(service),
			"etc/"+service+".service.d/10-account.conf", nextStartAccount,
			"etc/multi-user.target.wants/"+service+".service", "-> ../"+service+".service",
		)
	}
	writeExecutable(t, filepath.Join(host.root, "bin"), "systemctl", nextStartSystemctl)
	writeExecutable(t, filepath.Join(host.root, "bin"), "unshare", nextStartUnshare)
	return host
}

const nextStartAccount = "[Service]\nUser=root\nUMask=0027\n"

// nextStartUnit is the unit file of the service. The settings go before its
// command.
func nextStartUnit(service string, settings ...string) string {
	return strings.Join(settings, "") + fmt.Sprintf("[Service]\nExecStart=ROOT/bin/%[1]s -config ROOT/etc/%[1]s.json\n", service)
}

// plant makes files, each a name and its content, one after another. A name
// that ends in / is a folder, "-> target" is a link, "<- other" moves the other
// file there, and "gone" takes a file away. ROOT is the host's folder.
func (host nextStartHost) plant(t *testing.T, files ...string) {
	t.Helper()
	for pair := range slices.Chunk(files, 2) {
		path := filepath.Join(host.root, pair[0])
		content := strings.ReplaceAll(pair[1], "ROOT", host.root)
		folder := filepath.Dir(path)
		if strings.HasSuffix(pair[0], "/") {
			folder = path
		}
		err := os.MkdirAll(folder, 0o755)
		target, link := strings.CutPrefix(content, "-> ")
		other, move := strings.CutPrefix(content, "<- ")
		switch {
		case err != nil || folder == path:
		case link:
			err = os.Symlink(target, path)
		case move:
			err = os.Rename(filepath.Join(host.root, other), path)
		case content == "gone":
			err = os.RemoveAll(path)
		default:
			err = os.WriteFile(path, []byte(content), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (host nextStartHost) check(t *testing.T) (string, error) {
	t.Helper()
	cmd := exec.Command("python3", "-I", filepath.Join(executionSubstrateRepoRoot, remoteAlphaNextStartDefinitionPath), "ags", host.root+"/bin/ags", host.root+"/etc/ags.json", "ars", "egs", "es")
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = envWithPath(filepath.Join(host.root, "bin"))
	output, err := cmd.CombinedOutput()
	return strings.ReplaceAll(string(output), host.root, "ROOT"), err
}

// nextStartRow is what the check says of a host, "" when nothing, and what is
// planted there.
type nextStartRow struct {
	want  string
	files []string
}

func TestRemoteAlphaNextStartIsWhatSystemdSays(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat(systemdBinary); err != nil {
		t.Skip("needs systemd, which says itself what it would load")
	}
	const (
		wants   = "etc/multi-user.target.wants/"
		notSame = " is not the same file after a restart of the host, because it, or a folder or a link on the way to it, is only under /run or /tmp"
		noStart = "a restart of the host does not start ags.service; let a target that starts with the host want it"
		second  = "second.service starts with the host too, and runs the same program with the same config file as ags.service; run systemctl disable --now second.service"
		ring    = "the units of this host wait for each other in a ring, and systemd leaves one of them out to start the host: "
		exactly = "ags.service does not start exactly ROOT/bin/ags -config ROOT/etc/ags.json; make that its only ExecStart= line"
		mask    = "-> /dev/null"
		target  = "[Unit]\nWants=ags.service\n"
	)
	rows := map[string]nextStartRow{
		"right": {"", nil},
		"right, with links that stay on the disk": {"", []string{
			"opt/ags.service", "<- etc/ags.service", "etc/ags.service", "-> ../opt/ags.service",
			"opt/es.conf", "<- etc/es.service.d/10-account.conf", "etc/es.service.d/10-account.conf", "-> ../../opt/es.conf",
		}},
		"right, with a target of its own":      {"", []string{wants + "ags.service", "gone", "etc/own.target", target, wants + "own.target", "-> ../own.target"}},
		"right, with something else in memory": {"", []string{"run/system/cron.service.d/x.conf", "[Service]\nNice=1\n", "run/x/ags.service", "[Service]\n"}},
		"right, after a second unit that nothing starts": {"", []string{
			"etc/second.service", nextStartUnit("ags"), "etc/ags.service.d/20-after.conf", "[Unit]\nAfter=second.service\n",
		}},
		"right, with a unit of a longer name": {"", []string{
			"etc/second.service", "[Service]\nExecStart=ROOT/bin/ags -config ROOT/etc/ags.json.old\n", wants + "second.service", "-> ../second.service",
		}},
		"right, with another service that does not start with the host": {"", []string{wants + "es.service", "gone"}},

		"the unit file is a link through memory": {"ROOT/etc/ags.service" + notSame, []string{
			"opt/ags.service", "<- etc/ags.service", "run/x/ags.service", "-> ROOT/opt/ags.service", "etc/ags.service", "-> ROOT/run/x/ags.service",
		}},
		"a folder on the way to the unit file is in memory": {"ROOT/etc/ags.service" + notSame, []string{
			"opt/ags.service", "<- etc/ags.service", "run/x", "-> ROOT/opt", "etc/ags.service", "-> ROOT/run/x/ags.service",
		}},
		"the unit file is in memory": {"ROOT/run/system/ags.service" + notSame, []string{
			"run/system/ags.service", "<- etc/ags.service", wants + "ags.service", "gone", wants + "ags.service", "-> ROOT/run/system/ags.service",
		}},
		"another unit file in memory comes first": {"ROOT/run/control/ags.service" + notSame, []string{"run/control/ags.service", nextStartUnit("ags")}},
		"the account of another service is a link through memory": {"ROOT/etc/es.service.d/10-account.conf" + notSame, []string{
			"opt/es.conf", "<- etc/es.service.d/10-account.conf", "run/x/es.conf", "-> ROOT/opt/es.conf",
			"etc/es.service.d/10-account.conf", "-> ROOT/run/x/es.conf",
		}},
		"the same for one that does not start with the host": {"ROOT/etc/es.service.d/10-account.conf" + notSame, []string{
			wants + "es.service", "gone", "opt/es.conf", "<- etc/es.service.d/10-account.conf", "run/x/es.conf", "-> ROOT/opt/es.conf",
			"etc/es.service.d/10-account.conf", "-> ROOT/run/x/es.conf",
		}},
		"the folder with the account of another service is a link through memory": {"after a restart of the host systemd loads es.service without ROOT/opt/es/10-account.conf; look for a link,", []string{
			"opt/es", "<- etc/es.service.d", "run/x/es", "-> ROOT/opt/es", "etc/es.service.d", "-> ROOT/run/x/es",
		}},
		"the account of another service is in memory": {"ROOT/run/system/es.service.d/10-account.conf" + notSame, []string{
			"run/system/es.service.d/10-account.conf", "<- etc/es.service.d/10-account.conf",
		}},
		"a mask in memory hides a drop-in": {"ROOT/run/control/es.service.d/99-root.conf" + notSame, []string{
			"etc/es.service.d/99-root.conf", "[Service]\nUser=\n", "run/control/es.service.d/99-root.conf", mask,
		}},
		"the folder with the account hides another one": {
			"after a restart of the host systemd loads es.service without ROOT/opt/es/10-account.conf and with ROOT/lib/es.service.d/10-account.conf; look for a link,",
			[]string{
				"opt/es", "<- etc/es.service.d", "run/x/es", "-> ROOT/opt/es", "etc/es.service.d", "-> ROOT/run/x/es",
				"lib/es.service.d/10-account.conf", "[Service]\nUser=\n",
			},
		},
		"another drop-in is under a mount": {"after a restart of the host systemd loads es.service with ROOT/etc/es.service.d/99-root.conf; look for a link,", []string{
			"under/etc/es.service.d/99-root.conf", "[Service]\nUser=\n",
		}},
		"another file is under the mounted account": {"ROOT/etc/es.service.d/10-account.conf" + notSame, []string{
			"under/etc/es.service.d/10-account.conf", "[Service]\nUser=\n",
		}},
		"another file is under the mounted program": {"ROOT/bin/ags" + notSame, []string{"under/bin/ags", "another program"}},
		"systemd has not loaded what the files say": {"the files of es.service have changed since systemd loaded them; run systemctl daemon-reload", []string{
			"changed/es.service", "",
		}},
		"another service has no unit file": {"systemd has no unit file for es.service; put it back", []string{"etc/es.service", "gone", wants + "es.service", "gone"}},

		"the program is a link through memory": {"ROOT/bin/ags" + notSame, []string{
			"opt/ags", "<- bin/ags", "run/x/ags", "-> ROOT/opt/ags", "bin/ags", "-> ROOT/run/x/ags",
		}},
		"the config is a link through memory": {"ROOT/etc/ags.json" + notSame, []string{
			"opt/ags.json", "<- etc/ags.json", "run/x/ags.json", "-> ROOT/opt/ags.json", "etc/ags.json", "-> ROOT/run/x/ags.json",
		}},
		"a second config":         {exactly, []string{"etc/ags.service", "[Service]\nExecStart=ROOT/bin/ags -config ROOT/etc/ags.json -config /etc/b.json\n"}},
		"a program before it":     {exactly, []string{"etc/ags.service", "[Service]\nExecStart=/usr/bin/env ROOT/bin/ags -config ROOT/etc/ags.json\n"}},
		"a + before the program":  {exactly, []string{"flags/ags.service", "flags=privileged ; "}},
		"a + of another service":  {"es.service has a + or a ! before its program", []string{"flags/es.service", "flags=privileged ; "}},
		"a ! of another service":  {"es.service has a + or a ! before its program", []string{"flags/es.service", "flags=no-setuid ; "}},
		"a !! of another service": {"es.service has a + or a ! before its program", []string{"flags/es.service", "flags=ambient ; "}},
		"it is not said whether another service has a +": {"systemctl does not say whether es.service has a + or a ! before its program; find out why", []string{
			"flags/es.service", "x",
		}},
		"right, with another program for its config": {"", []string{
			"etc/second.service", "[Service]\nExecStart=ROOT/bin/look -config ROOT/etc/ags.json\n", wants + "second.service", "-> ../second.service",
		}},
		"right, with --config":               {"", []string{"etc/ags.service", "[Service]\nExecStart=ROOT/bin/ags --config ROOT/etc/ags.json\n"}},
		"right, with -config=":               {"", []string{"etc/ags.service", "[Service]\nExecStart=ROOT/bin/ags -config=ROOT/etc/ags.json\n"}},
		"right, with --config=":              {"", []string{"etc/ags.service", "[Service]\nExecStart=ROOT/bin/ags --config=ROOT/etc/ags.json\n"}},
		"right, with a - of another service": {"", []string{"flags/es.service", "flags=ignore-failure ; "}},

		"nothing wants the service": {noStart, []string{wants + "ags.service", "gone"}},
		"another unit only asks whether the service runs": {noStart, []string{
			wants + "ags.service", "gone", "etc/es.service.d/20-ask.conf", "[Unit]\nRequisite=ags.service\nAfter=ags.service\n",
		}},
		"the service is enabled in memory only": {noStart, []string{
			wants + "ags.service", "gone", "run/system/multi-user.target.wants/ags.service", "-> ROOT/etc/ags.service",
		}},
		"the folder of what a target wants is a link through memory": {noStart, []string{
			"opt/wants", "<- etc/multi-user.target.wants", "run/x/wants", "-> ROOT/opt/wants", "etc/multi-user.target.wants", "-> ROOT/run/x/wants",
		}},
		"the target that wants the service is a link through memory": {noStart, []string{
			wants + "ags.service", "gone", "opt/own.target", target, "run/x/own.target", "-> ROOT/opt/own.target",
			"etc/own.target", "-> ROOT/run/x/own.target", wants + "own.target", "-> ROOT/etc/own.target",
		}},
		"the target that wants the service is masked on the disk": {noStart, []string{
			wants + "ags.service", "gone", "etc/own.target", mask, "run/control/own.target", target, wants + "own.target", "-> ROOT/etc/own.target",
		}},
		"the host starts with another target": {noStart, []string{
			"etc/rescue.target", "[Unit]\nDescription=rescue\n", "etc/default.target", "-> rescue.target", "run/control/default.target", "-> ROOT/lib/multi-user.target",
		}},
		"a unit that starts with the host conflicts with the service": {noStart, []string{
			"etc/other.service", "[Unit]\nConflicts=ags.service\n[Service]\nExecStart=/bin/true\n", wants + "other.service", "-> ../other.service",
		}},
		"a target that starts before the service wants it": {ring, []string{
			wants + "ags.service", "gone", "etc/sockets.target.wants/ags.service", "-> ../ags.service",
			"etc/ags.service.d/20-after.conf", "[Unit]\nAfter=basic.target\n[Unit]\nBefore=sockets.target\n",
		}},

		"a second unit": {second, []string{"etc/second.service", nextStartUnit("ags"), wants + "second.service", "-> ../second.service"}},
		"a second unit with other words around": {second, []string{
			"etc/second.service", "[Service]\nExecStart=/usr/bin/env X=1 ROOT/bin/ags \"-config=ROOT/etc/ags.json\"\n", wants + "second.service", "-> ../second.service",
		}},
		"a second unit that a mask in memory hides": {second, []string{
			"lib/second.service", nextStartUnit("ags"), wants + "second.service", "-> ROOT/lib/second.service", "run/control/second.service", mask,
		}},
		"a timer starts a second unit": {second, []string{
			"etc/second.service", nextStartUnit("ags"), "etc/second.timer", "[Timer]\nOnBootSec=1\n",
			"etc/timers.target.wants/second.timer", "-> ../second.timer", "run/control/second.timer", mask,
		}},
		"a second unit starts when another one fails": {second, []string{
			"etc/second.service", nextStartUnit("ags"), "etc/bad.service", "[Unit]\nOnFailure=second.service\n[Service]\nExecStart=/bin/false\n",
			wants + "bad.service", "-> ../bad.service",
		}},
		"a second unit starts when another one ends": {second, []string{
			"etc/second.service", nextStartUnit("ags"), "etc/ars.service.d/20-end.conf", "[Unit]\nOnSuccess=second.service\n",
		}},

		"systemd says it in other words": {"systemd does not say what ags.service runs after a restart of the host", []string{"other-words/", ""}},
		"systemctl leaves a setting out": {"systemctl does not say what ars.service is made of; repair that", []string{"silent/ars.service", ""}},
		"systemd does not answer":        {"systemctl failed: Failed to connect to bus; repair that", []string{"unreadable", ""}},
		"the folders in memory cannot be left out": {
			"cannot find out what a restart of the host makes of ags, ars, egs, es: unshare failed: unshare: unshare failed: Operation not permitted; repair that",
			[]string{"refused", ""},
		},
		"systemd cannot start a host like this": {"cannot find out what a restart of the host makes of ags, ars, egs, es: unshare failed: Unit rescue.target not found.; repair that", []string{"etc/default.target", mask}},
	}
	for _, asks := range []string{"Requires", "Wants", "BindsTo", "Upholds"} {
		rows["a timer starts a unit with a second unit in its "+asks+"="] = nextStartRow{second, []string{
			"etc/second.service", nextStartUnit("ags"), "etc/more.service", "[Unit]\n" + asks + "=second.service\n[Service]\nExecStart=/bin/true\n",
			"etc/more.timer", "[Timer]\nOnBootSec=1\n", "etc/timers.target.wants/more.timer", "-> ../more.timer",
		}}
	}
	for name, row := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host := newNextStartHost(t)
			for i := 0; i < len(row.files); i += 2 {
				// A file of the right host gives way to the planted one.
				if path := filepath.Join(host.root, row.files[i]); !strings.HasSuffix(row.files[i], "/") {
					if err := os.RemoveAll(path); err != nil {
						t.Fatal(err)
					}
				}
				host.plant(t, row.files[i:i+2]...)
			}
			output, err := host.check(t)
			if row.want == "" {
				if err != nil || output != "" {
					t.Errorf("the check ended with %v and said %q, want a silent pass", err, output)
				}
				return
			}
			if err == nil || strings.Count(output, "\n") != 1 || !strings.Contains(output, row.want) || !strings.HasSuffix(output, ", and run this tool again\n") {
				t.Errorf("the check ended with %v and said:\n%swant one line with:\n%s", err, output, row.want)
			}
		})
	}
}

// TestRemoteAlphaNextStartLeavesOutWhatIsInMemoryAsRoot runs the look itself on
// the machine of the test, in the machine's own systemd.
func TestRemoteAlphaNextStartLeavesOutWhatIsInMemoryAsRoot(t *testing.T) {
	may := exec.Command("unshare", "--mount", "true")
	may.Dir = executionSubstrateRepoRoot
	if output, err := may.CombinedOutput(); err != nil {
		t.Skipf("needs root to empty the folders in memory: %v: %s", err, output)
	}
	definition, _, _ := strings.Cut(mustRead(t, remoteAlphaNextStartDefinitionPath), "\nproblems = ")
	cmd := exec.Command("unshare", "--mount", "--propagation", "private", "sh", "-c", `
mkdir "$0/usr"
touch "$0/usr/marker"
mount -t overlay -o "lowerdir=$0/usr:/usr" none /usr
mount --bind /etc/group /etc/passwd
exec python3 -I - "$0"`, t.TempDir())
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Stdin = strings.NewReader(definition + `
import tempfile

says = lambda path: "{0.st_dev}:{0.st_ino}".format(os.stat(path))
mounts, in_run = open("/proc/self/mountinfo").read(), sorted(os.listdir("/run"))
# The disk's own /dev is under the one in memory.
disk = f"{sys.argv[1]}/disk"
os.mkdir(disk)
in_dev = lambda: subprocess.run(["unshare", "--mount", "sh", "-c", 'mount --bind / "$0" && ls "$0/dev"', disk], check=True, stdout=subprocess.PIPE).stdout
devices = in_dev()
memory = [tempfile.NamedTemporaryFile(dir=folder) for folder in ("/run", "/tmp", "/dev/shm")]
link = tempfile.mktemp(dir="/var/tmp")
name = os.path.basename(tempfile.mktemp(prefix="next-start-test-")) + ".service"
planted = (f"/etc/systemd/system/{name}", f"/etc/systemd/system/sysinit.target.wants/{name}")
os.makedirs(os.path.dirname(planted[1]), exist_ok=True)
kept = [systemd := "/usr/lib/systemd/systemd", "/usr/marker", "/etc/group"]
try:
    os.symlink(memory[0].name, link)
    # Only root can read this unit.
    with open(planted[0], "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as unit:
        unit.write("[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/bin/true\n")
    os.symlink(planted[0], planted[1])
    files, units, starts, ring = next_start([*kept, "/etc/passwd", link, *(file.name for file in memory)])
finally:
    for path in (link, *planted):
        if os.path.lexists(path):
            os.unlink(path)
    for file in memory:
        file.close()
assert files[:3] == [says(path) for path in kept], files
assert files[3] not in ("gone", says("/etc/passwd")), "a file that is mounted over /etc/passwd was not left out"
assert files[4:] == ["gone"] * 4, files
assert open("/proc/self/mountinfo").read() == mounts, "the look left a mount"
assert sorted(os.listdir("/run")) == in_run, "the look left something in /run"
assert in_dev() == devices, "the look left something in the disk's /dev"
assert not ring, ring
assert name in starts, sorted(starts)
assert values(units[name], "Fragment Path") == [planted[0]] and values(units[name], "Command Line") == ["/bin/true"], units[name]
if os.path.isdir("/run/systemd/system"):
    # systemd runs this machine.
    unit = "systemd-journald.service"
    shown = now(unit)
    assert file_problem(unit, shown, dict(zip(shown["files"], next_start(shown["files"])[0])), units) == "", shown

# Without the right to mount, the look ends before it has changed anything.
refused = subprocess.run(["setpriv", "--bounding-set=-sys_admin", "sh", "-c", NEXT_START, "sh"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8")
assert refused.returncode and refused.stderr.startswith("mount: ") and refused.stderr.count("\n") < 3, refused
assert sorted(os.listdir("/run")) == in_run, "a refused look left something in /run"
`)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v:\n%s", err, output)
	}
}

// fakeNextStart lets the stand-ins of a whole tool in dir answer the look at
// the next start too: each service is made of the file unit alone and starts
// with the host. The service that FAKE_NEXT_START_WITHOUT names does not start,
// and FAKE_NEXT_START_MORE is the end of the answer, after what it says of ES.
func fakeNextStart(t *testing.T, dir, service, unit, program, config string) {
	t.Helper()
	if err := os.Rename(filepath.Join(dir, "systemctl"), filepath.Join(dir, "systemctl-of-the-tool")); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, dir, "systemctl", fmt.Sprintf(`#!/bin/sh
if [ "$1 $2" = "show --property=FragmentPath" ]; then
  echo 'ExecStartEx={ path=%[1]s ; argv[]=%[1]s -config %[2]s ; flags= ; start_time=[n/a] }'
  echo 'FragmentPath=%[3]s'
  echo 'DropInPaths='
  echo 'NeedDaemonReload=no'
  exit
fi
exec "$0-of-the-tool" "$@"
`, program, config, unit))
	writeExecutable(t, dir, "unshare", fmt.Sprintf(`#!/bin/sh
shift 7
python3 -I -c 'import os, sys; [print("{0.st_dev}:{0.st_ino}".format(os.stat(path))) for path in sys.argv[1:]]' "$@"
for name in ags ars egs es; do
  echo "-> Unit ${name}.service:"
  echo 'Fragment Path: %[3]s'
  if [ "${name}" = %[4]s ]; then
    echo 'Command Line: %[1]s -config %[2]s'
  fi
  if [ "${name}" != "${FAKE_NEXT_START_WITHOUT:-}" ]; then
    echo "Action: ${name}.service -> start"
  fi
done
echo "${FAKE_NEXT_START_MORE:-}"
`, program, config, unit, service))
}
