package scripts_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// egressLanesDriver runs the tool, or one function of it, with places of its
// own. "open" makes networks without Docker's own walls, so that only the rules
// of the host are left.
const egressLanesDriver = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("egress_lanes", sys.argv[1])
sys.modules["egress_lanes"] = tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
places = json.loads(sys.argv[2]) or {}
if places.pop("open", False):
    run, tool.network_problem = tool.run, lambda L, endpoint: ""
    tool.network_options = lambda L, endpoint: {"com.docker.network.bridge.name": tool.bridge_name(L, endpoint)}
    tool.run = lambda argv, **more: run([part for part in argv if part != "--internal"], **more)
L = tool.Layout(**places)
if sys.argv[3] != "render":
    sys.exit(tool.main(sys.argv[3:], L))
try:
    if sys.argv[4] == "trusted":
        sys.exit(print(tool.read_trusted(L, sys.argv[5])))
    services = tool.parse(sys.stdin.read())
    sys.stdout.write({
        "network": lambda: tool.network_problem(L, services[0].endpoints[0]),
        "rules.nft": lambda: tool.rules_text(L, services),
        "execution-substrate-egress-lanes.service": lambda: tool.unit_text(L),
        "execution-substrate-egress-lanes.conf": lambda: tool.dropin_text(L),
    }[sys.argv[4]]())
except tool.Failure as e:
    sys.exit(str(e))
`

func egressLanes(t *testing.T, places map[string]any, stdin string, arguments ...string) (stdout, stderr string, code int) {
	t.Helper()
	encoded, err := json.Marshal(places)
	if err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(executionSubstrateRepoRoot, "scripts/internal/egress_lanes.py")
	command := exec.Command("/usr/bin/python3", append([]string{"-I", "-B", "-c", egressLanesDriver, tool, string(encoded)}, arguments...)...)
	command.Dir = t.TempDir()
	command.Stdin = strings.NewReader(stdin)
	var out, errs bytes.Buffer
	command.Stdout, command.Stderr = &out, &errs
	if err := command.Run(); err != nil && command.ProcessState == nil {
		t.Fatal(err)
	}
	return out.String(), errs.String(), command.ProcessState.ExitCode()
}

const egressLanesEndpoints = `[
    {"address": "10.231.0.1", "port": 8080, "subnet": "10.231.0.0/24"},
    {"address": "10.231.1.1", "port": 8081, "subnet": "10.231.1.0/24"}]`

const egressLanesSettings = `{"schema": {"name": "execution-substrate.egress-lanes", "version": "v1"}, "services": [
  {"account": "daemon", "local_ports": [8445, 8200], "endpoints": ` + egressLanesEndpoints + `}]}`

func TestEgressLanesFiles(t *testing.T) {
	t.Parallel()
	resolvers := filepath.Join(t.TempDir(), "resolv.conf")
	writeFile(t, resolvers, []byte("# nameserver 192.0.2.9\nsearch example.com\nnameserver\nnameserver 127.0.0.53\nnameserver 2001:db8::53\n"), 0o600)
	// The addition to nftables.service has to load the rules after each of its
	// three ways to empty the tables of the host.
	for _, name := range []string{"rules.nft", "execution-substrate-egress-lanes.service", "execution-substrate-egress-lanes.conf"} {
		stdout, stderr, code := egressLanes(t, map[string]any{"resolvers": resolvers}, egressLanesSettings, "render", name)
		want, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, "testdata/egress_lanes", name))
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 || stdout != string(want) {
			t.Errorf("%s: exit %d, %s\n%s", name, code, stderr, stdout)
		}
	}
}

func TestEgressLanesRefuseWrongSettings(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, old, new, want string }{
		{"no JSON", `{"schema"`, `"schema"`, "the settings are not JSON"},
		{"another version", `"v1"`, `"v2"`, "schema must be"},
		{"an unknown field", `"local_ports"`, `"ports"`, "services[0] must have exactly these fields"},
		{"one field more", `"local_ports"`, `"note": "", "local_ports"`, "services[0] must have exactly these fields"},
		{"an unknown account", `"daemon"`, `"no-such-account"`, `services[0].account: there is no account 'no-such-account'; create it first`},
		{"an account that is no text", `"daemon"`, `1`, "services[0].account: there is no account 1"},
		{"root", `"daemon"`, `"root"`, "services[0].account must not be root"},
		{"a port that is text", `[8445, 8200]`, `["8445"]`, "services[0].local_ports must be a list of port numbers"},
		{"a port that is true", `8081`, `true`, "services[0].endpoints[1].port must be a list of port numbers"},
		{"port 0", `8081`, `0`, "services[0].endpoints[1].port must be a list of port numbers"},
		{"a name for an address", `"10.231.1.1"`, `"endpoint.example.com"`, "services[0].endpoints[1]: "},
		{"a number for an address", `"10.231.1.1"`, `182911233`, "address and subnet must be text"},
		{"a public network", `"10.231.1.1", "port": 8081, "subnet": "10.231.1.0/24"`, `"203.0.113.1", "port": 8081, "subnet": "203.0.113.0/24"`, "services[0].endpoints[1].subnet must be a private network from /16 to /29"},
		{"a large network", `"10.231.1.0/24"`, `"10.224.0.0/12"`, "from /16 to /29"},
		{"a network with an address in it", `"10.231.1.0/24"`, `"10.231.1.1/24"`, "has host bits set"},
		{"an address of another network", `"10.231.1.1"`, `"10.231.2.1"`, "services[0].endpoints[1].address must be an address of a host in 10.231.1.0/24"},
		{"the address of the network", `"10.231.1.1"`, `"10.231.1.0"`, "must be an address of a host"},
		{"two services of one account", `"10.231.1.0/24"}]}`, `"10.231.1.0/24"}]}, {"account": "daemon", "local_ports": [], "endpoints": [{"address": "10.231.2.1", "port": 8080, "subnet": "10.231.2.0/24"}]}`, "two services have the same account"},
		{"no service", egressLanesSettings[strings.Index(egressLanesSettings, "[") : len(egressLanesSettings)-1], `[]`, "services must name at least one service"},
		{"services that are no list", egressLanesSettings[strings.Index(egressLanesSettings, "[") : len(egressLanesSettings)-1], `{"account": "daemon"}`, "services must name at least one service"},
		{"no endpoint", egressLanesEndpoints, `[]`, "services[0].endpoints must name at least one endpoint"},
		{"endpoints that are no list", egressLanesEndpoints, `{"address": "10.231.0.1"}`, "services[0].endpoints must name at least one endpoint"},
		{"networks that overlap", `"10.231.1.0/24"`, `"10.231.0.0/16"`, "overlaps another one"},
	} {
		if strings.Count(egressLanesSettings, test.old) != 1 {
			t.Fatalf("%s: the settings hold %q not once", test.name, test.old)
		}
		stdout, stderr, code := egressLanes(t, nil, strings.Replace(egressLanesSettings, test.old, test.new, 1), "render", "rules.nft")
		if code != 1 || stdout != "" || !strings.Contains(stderr, test.want) || strings.Count(stderr, "\n") != 1 {
			t.Errorf("%s: exit %d, %s%s; want %s", test.name, code, stdout, stderr, test.want)
		}
	}
}

// The script that the owner runs finds the tool from any folder, and hands on
// what it is told.
func TestEgressLanesStartScript(t *testing.T) {
	t.Parallel()
	for argument, want := range map[string]struct {
		code int
		text string
	}{"--help": {0, "usage: egress_lanes.sh [-h] {apply,check,remove}"}, "enable": {2, "invalid choice: 'enable'"}} {
		command := exec.Command("/usr/bin/env", "bash", filepath.Join(executionSubstrateRepoRoot, "scripts/egress_lanes.sh"), argument)
		command.Dir = t.TempDir()
		if output, err := command.CombinedOutput(); command.ProcessState == nil || command.ProcessState.ExitCode() != want.code || !strings.Contains(string(output), want.text) {
			t.Errorf("%s: %v\n%s", argument, err, output)
		}
	}
}

// Each of these is a part of the wall, so a network that differs in only one of
// them is not in place.
func TestEgressLanesKnowTheirNetwork(t *testing.T) {
	t.Parallel()
	const name, right = "egress-lane-10.231.0.1", `[{"Driver": "bridge", "Internal": true, "EnableIPv6": false,
		"Options": {"com.docker.network.bridge.enable_icc": "false", "com.docker.network.bridge.name": "esl0ae70001"},
		"Labels": {"execution-substrate.egress-lanes": "egress-lane-"}, "IPAM": {"Config": [{"Subnet": "10.231.0.0/24", "Gateway": "10.231.0.1"}]}}]`
	const differs = "the network " + name + " differs from the settings"
	for _, test := range []struct{ name, old, new, want string }{
		{"as it should be, before Docker makes its bridge", "", "", "the bridge of the network " + name + " is missing; restart Docker"},
		{"none", right, "[]", "the network " + name + " is missing"},
		{"another driver", `"Driver": "bridge"`, `"Driver": "macvlan"`, differs},
		{"a way out", `"Internal": true`, `"Internal": false`, differs},
		{"IPv6", `"EnableIPv6": false`, `"EnableIPv6": true`, differs},
		{"runs reach each other", `enable_icc": "false"`, `enable_icc": "true"`, differs},
		{"another bridge", `esl0ae70001`, `esl0ae70002`, differs},
		{"one option more", `"Options": {`, `"Options": {"com.docker.network.bridge.enable_ip_masquerade": "true", `, differs},
		{"of another tool", `"egress-lane-"}`, `"other"}`, differs},
		{"another range", `10.231.0.0/24`, `10.231.0.0/25`, differs},
		{"the host at another address", `"Gateway": "10.231.0.1"`, `"Gateway": "10.231.0.2"`, differs},
		{"one range more", `"Config": [`, `"Config": [{"Subnet": "10.231.9.0/24", "Gateway": "10.231.9.1"}, `, differs},
	} {
		answer := strings.Replace(right, test.old, test.new, 1)
		docker := filepath.Join(t.TempDir(), "docker")
		writeFile(t, docker, []byte("#!/bin/sh\n[ \"$*\" = 'network inspect "+name+"' ] && exec /bin/cat \"$0.json\"\n"), 0o700)
		writeFile(t, docker+".json", []byte(answer), 0o600)
		stdout, stderr, code := egressLanes(t, map[string]any{"docker": docker}, egressLanesSettings, "render", "network")
		if code != 0 || stdout != test.want || answer == right && test.old != "" {
			t.Errorf("%s: exit %d, %q, %s; want %q", test.name, code, stdout, stderr, test.want)
		}
	}
}

// Root runs what the settings say, so nobody else may have a hand in them.
func TestEgressLanesTrustOnlyTheirOwnersFiles(t *testing.T) {
	t.Parallel()
	place, err := filepath.EvalSymlinks(t.TempDir()) // on macOS, /var is a link
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(place, "etc")
	settings := filepath.Join(folder, "settings.json")
	rights := func(path string, mode os.FileMode) func() {
		return func() {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	link := func(path string) func() {
		return func() {
			if err := errors.Join(os.Rename(path, path+".real"), os.Symlink(path+".real", path)); err != nil {
				t.Fatal(err)
			}
		}
	}
	refuses := func(path string) string {
		return path + " must belong to root, be no link, and be writable by nobody else\n"
	}
	for _, test := range []struct {
		name   string
		change func()
		uid    int
		want   string // the refusal, or nothing
	}{
		{"as it should be", func() {}, os.Getuid(), ""},
		{"its group writes it", rights(settings, 0o660), os.Getuid(), refuses(settings)},
		{"everybody writes it", rights(settings, 0o602), os.Getuid(), refuses(settings)},
		{"a link", link(settings), os.Getuid(), refuses(settings)},
		{"everybody puts files there", rights(folder, 0o703), os.Getuid(), refuses(folder)},
		{"everybody puts files there and takes only their own away", rights(folder, 0o703|os.ModeSticky), os.Getuid(), ""},
		{"a folder that is a link", link(folder), os.Getuid(), refuses(folder)},
		{"none", func() { _ = os.Remove(settings) }, os.Getuid(), settings + " does not exist\n"},
		{"of another user", func() {}, os.Getuid() + 1, refuses(settings)},
	} {
		if test.uid != os.Getuid() && os.Getuid() == 0 {
			continue // root's files are good for everybody
		}
		if err := errors.Join(os.RemoveAll(folder), os.RemoveAll(folder+".real"), os.Mkdir(folder, 0o700)); err != nil {
			t.Fatal(err)
		}
		writeFile(t, settings, []byte("the settings"), 0o600)
		test.change()
		stdout, stderr, code := egressLanes(t, map[string]any{"uid": test.uid}, "", "render", "trusted", settings)
		if test.want == "" && (code != 0 || stdout != "the settings\n") || test.want != "" && (code != 1 || stdout != "" || stderr != test.want) {
			t.Errorf("%s: exit %d, %q, %q; want %q", test.name, code, stdout, stderr, test.want)
		}
	}
}

// ES checks a lane before each run, and two runs can start at the same moment.
func TestEgressLanesAreCheckedAtOnceAndChangedAlone(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	// Nothing here is a place or a program of the host.
	places := map[string]any{"uid": os.Getuid(), "settings": filepath.Join(folder, "none.json"), "rules": filepath.Join(folder, "rules.nft"), "unit_dir": folder,
		"nft": "/bin/false", "docker": "/bin/false", "systemctl": "/bin/false"}
	const busy = "egress_lanes: another run of this tool is not done; wait for it\n"
	for _, test := range []struct {
		command string
		held    int
		busy    bool
	}{
		{"check", syscall.LOCK_SH, false}, {"apply", syscall.LOCK_SH, true}, {"remove", syscall.LOCK_SH, true}, {"check", syscall.LOCK_EX, true},
	} {
		held, err := os.Open(folder)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(held.Fd()), test.held); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := egressLanes(t, places, "", test.command)
		if code != 1 || (stderr == busy) != test.busy {
			t.Errorf("%s while another one holds the lock %d: exit %d, %s", test.command, test.held, code, stderr)
		}
		if err := held.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// egressLab is a host with two lanes: a service listens at the endpoint of the
// first one and a stranger at that of the second one.
type egressLab struct {
	t                *testing.T
	places           map[string]any
	id               string
	lanes            [2]string // the first three numbers of their addresses
	hostPort, local  string
	runs             [3]string // containers, two on the first lane
	plain            string    // a container on Docker's ordinary network
	machine          []string  // what puts a command on another machine
	address          [3]string
	asked            string // the file with the packets that left a lane
	rules, docker    string
	python           string // without links, which a run may not have
	service, another uint32
}

// server answers every connection and every packet with its name.
const egressServer = `
import socket, sys, threading
address, port, name, asked = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4:]
def packets():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((address, port))
        while True:
            data, client = s.recvfrom(512)
            for path in asked:
                with open(path, "ab") as f: f.write(data)
            s.sendto(name, client)
threading.Thread(target=packets, daemon=True).start()
with socket.create_server((address, port)) as listener:
    print("ready", flush=True)
    while True:
        client, _ = listener.accept()
        try:
            client.sendall(name)
        except OSError: pass
        client.close()
`

const egressProbe = `
import socket, sys
kind, address, port = sys.argv[1:]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
s.settimeout(1)
try:
    s.connect((address, int(port)))
    if kind == "udp": s.send(b"x")
    print(s.recv(64).decode() or "cut")
except OSError:
    print("cut")
`

func hostCommand(name string, arguments ...string) *exec.Cmd {
	command := exec.Command(name, arguments...)
	command.Dir = "/"
	return command
}

func (l *egressLab) run(name string, arguments ...string) string {
	l.t.Helper()
	output, err := hostCommand(name, arguments...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s %s: %v: %s", name, strings.Join(arguments, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

// serve starts a server and waits until it listens.
func (l *egressLab) serve(uid uint32, prefix []string, arguments ...string) {
	l.t.Helper()
	argv := append(append(prefix, "/usr/bin/python3", "-I", "-c", egressServer), arguments...)
	command := hostCommand(argv[0], argv[1:]...)
	command.Stderr = os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	output, err := command.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	ready := make([]byte, 6)
	if _, err := output.Read(ready); err != nil {
		l.t.Fatalf("the server %v does not start: %v", arguments, err)
	}
}

// ask connects from somewhere: a container, an account of the host, or another
// machine.
func (l *egressLab) ask(from any, kind, address, port string) string {
	l.t.Helper()
	probe := []string{"-I", "-S", "-c", egressProbe, kind, address, port}
	command := hostCommand("/usr/bin/python3", probe...)
	switch from := from.(type) {
	case []string:
		command = hostCommand(from[0], append(append(from[1:len(from):len(from)], command.Args[0]), probe...)...)
	case string:
		command = hostCommand(l.docker, append([]string{"exec", from, l.python}, probe...)...)
	case uint32:
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: from, Gid: from}}
	}
	output, err := command.CombinedOutput()
	if err != nil {
		l.t.Errorf("%v to %s:%s: %v: %s", from, address, port, err, output)
	}
	return strings.TrimSpace(string(output))
}

const (
	egressInternet  = "198.51.100.2" // on no list of addresses that are not public
	egressHost      = "198.51.100.1" // the host as the internet sees it
	egressNeighbour = "10.251.213.2" // an address that the machine running the tests is unlikely to use itself
)

func newEgressLab(t *testing.T) *egressLab {
	t.Helper()
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux, with Docker and nftables")
	}
	folder := t.TempDir()
	number := os.Getpid()
	l := &egressLab{
		t: t, id: fmt.Sprintf("egl%d", number), docker: "/usr/bin/docker", service: 1, another: 2,
		hostPort: fmt.Sprint(20000 + number%5000), local: fmt.Sprint(25000 + number%5000),
		asked: filepath.Join(folder, "asked"), rules: filepath.Join(folder, "rules.nft"),
	}
	var err error
	if l.python, err = filepath.EvalSymlinks("/usr/bin/python3"); err != nil {
		t.Fatal(err)
	}
	for i := range l.lanes {
		l.lanes[i] = fmt.Sprintf("10.%d.%d", 200+number%50, number/50%120*2+i)
	}
	// The tests of a package share one host, and systemd may not run on it.
	// All that the tool needs from it is that the unit loads the rules.
	systemctl := filepath.Join(folder, "systemctl")
	// It says no once to a question for which there is a file.
	writeFile(t, systemctl, []byte("#!/bin/sh\nif [ -e \"$0.$1\" ]; then rm \"$0.$1\"; exit 3; fi\n[ \"$1\" != restart ] || exec /usr/sbin/nft -f '"+l.rules+"'\n"), 0o700)
	resolvers := filepath.Join(folder, "resolv.conf")
	writeFile(t, resolvers, []byte("nameserver "+egressInternet+"\n"), 0o600)
	settings := filepath.Join(folder, "settings.json")
	writeFile(t, settings, []byte(strings.NewReplacer("10.231.0", l.lanes[0], "10.231.1", l.lanes[1], "8081", "8080", "[8445, 8200]", "["+l.local+"]").Replace(egressLanesSettings)), 0o600)
	l.places = map[string]any{
		"settings": settings, "rules": l.rules, "unit_dir": folder, "resolvers": resolvers, "systemctl": systemctl,
		"table": "es_" + l.id, "bridge": fmt.Sprintf("e%x", number%0xffff), "network": l.id + "-",
	}
	t.Cleanup(func() {
		if t.Failed() { // what the machine brings along may be the reason
			for _, show := range [][]string{{"ip", "-4", "address"}, {"ip", "-4", "route"}, {"ip", "-4", "rule"}, {"/usr/sbin/nft", "list", "ruleset"}} {
				output, _ := hostCommand(show[0], show[1:]...).CombinedOutput()
				t.Logf("%s\n%s", strings.Join(show, " "), output)
			}
		}
		for _, run := range append(l.runs[:], l.plain) {
			_ = hostCommand(l.docker, "rm", "--force", run).Run()
		}
		if _, stderr, code := l.tool("remove"); code != 0 {
			t.Errorf("remove: %s", stderr)
		}
		_ = hostCommand("ip", "netns", "delete", l.id).Run()
		_ = hostCommand(l.docker, "image", "rm", l.id).Run()
	})

	// Another host, as the internet and as a neighbour.
	l.run("ip", "netns", "add", l.id)
	l.run("ip", "link", "add", l.id, "type", "veth", "peer", "name", "uplink", "netns", l.id)
	l.run("ip", "address", "add", egressHost+"/30", "dev", l.id)
	l.run("ip", "address", "add", "10.251.213.1/30", "dev", l.id)
	l.run("ip", "link", "set", l.id, "up")
	l.machine = []string{"ip", "netns", "exec", l.id}
	l.run("ip", "-n", l.id, "address", "add", egressInternet+"/30", "dev", "uplink")
	l.run("ip", "-n", l.id, "address", "add", egressNeighbour+"/30", "dev", "uplink")
	l.run("ip", "-n", l.id, "link", "set", "uplink", "up")
	l.run("ip", "-n", l.id, "route", "add", "default", "via", egressHost)
	for _, port := range []string{"443", "80", "53"} {
		l.serve(0, l.machine, egressInternet, port, "internet")
	}
	l.serve(0, l.machine, egressNeighbour, "443", "neighbour", l.asked)
	l.serve(0, nil, egressHost, "53", "resolver", l.asked)
	l.serve(l.another, nil, "0.0.0.0", l.hostPort, "host")
	l.serve(l.another, nil, "127.0.0.1", l.local, "local")

	// A run has the programs of this host and nothing else.
	importing := hostCommand(l.docker, "import", "-", l.id)
	importing.Stdin = bytes.NewReader(make([]byte, 1024)) // a tar archive without files
	if output, err := importing.CombinedOutput(); err != nil {
		t.Fatalf("docker import: %v: %s", err, output)
	}
	l.plain = l.id + "-plain"
	l.container(l.plain, "bridge")
	return l
}

func (l *egressLab) tool(arguments ...string) (stdout, stderr string, code int) {
	l.t.Helper()
	return egressLanes(l.t, l.places, "", arguments...)
}

func (l *egressLab) apply() {
	l.t.Helper()
	if stdout, stderr, code := l.tool("apply"); code != 0 || strings.Count(stdout, "ready: ") != 2 {
		l.t.Fatalf("apply: exit %d\n%s%s", code, stdout, stderr)
	}
}

// container starts one on a network of Docker and waits for its server.
func (l *egressLab) container(name, network string) {
	l.t.Helper()
	// The capabilities are those of es/admission/submit.go.
	arguments := []string{"run", "--detach", "--name", name, "--network", network, "--dns", egressHost, "--cap-drop", "all"}
	for _, capability := range []string{"chown", "dac_override", "fowner", "kill", "setgid", "setpcap", "setuid"} {
		arguments = append(arguments, "--cap-add", capability)
	}
	for _, folder := range []string{"/usr", "/bin", "/lib", "/lib64"} {
		if _, err := os.Stat(folder); err == nil {
			arguments = append(arguments, "--volume", folder+":"+folder+":ro")
		}
	}
	l.run(l.docker, append(arguments, l.id, l.python, "-I", "-c", egressServer, "0.0.0.0", "7000", "run")...)
	for range 50 {
		if logs, _ := hostCommand(l.docker, "logs", name).Output(); strings.Contains(string(logs), "ready") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// start puts the runs on their lanes.
func (l *egressLab) start() {
	l.t.Helper()
	for i := range l.runs {
		l.runs[i] = fmt.Sprintf("%s-run%d", l.id, i)
		l.container(l.runs[i], l.id+"-"+l.lanes[i/2]+".1")
		l.address[i] = l.run(l.docker, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", l.runs[i])
	}
}

// holds tries what a lane has to guarantee.
func (l *egressLab) holds(when string) {
	l.t.Helper()
	endpoint, other := l.lanes[0]+".1", l.lanes[1]+".1"
	var tries sync.WaitGroup
	for _, try := range []struct {
		what                string
		from                any
		kind, address, port string
		want                string
	}{
		{"a run reaches its endpoint", l.runs[0], "tcp", endpoint, "8080", "service"},
		{"another port of the host at the endpoint", l.runs[0], "tcp", endpoint, l.hostPort, "cut"},
		{"the same port by UDP", l.runs[0], "udp", endpoint, l.hostPort, "cut"},
		{"another address of the host", l.runs[0], "tcp", egressHost, l.hostPort, "cut"},
		{"the endpoint of another lane", l.runs[0], "tcp", other, "8080", "cut"},
		{"the internet", l.runs[0], "tcp", egressInternet, "443", "cut"},
		{"the internet by UDP", l.runs[0], "udp", egressInternet, "53", "cut"},
		{"a neighbour", l.runs[0], "tcp", egressNeighbour, "443", "cut"},
		{"a neighbour by UDP", l.runs[0], "udp", egressNeighbour, "443", "cut"},
		{"a run on the same lane", l.runs[0], "tcp", l.address[1], "7000", "cut"},
		{"a run on another lane", l.runs[0], "tcp", l.address[2], "7000", "cut"},
		{"an endpoint where a stranger listens", l.runs[2], "tcp", other, "8080", "cut"},
		{"the host's root to an endpoint", uint32(0), "tcp", endpoint, "8080", "cut"},
		{"a program of the host to an endpoint", l.another, "tcp", endpoint, "8080", "cut"},
		{"the service itself to its endpoint", l.service, "tcp", endpoint, "8080", "cut"},
		{"a container on no lane to an endpoint", l.plain, "tcp", endpoint, "8080", "cut"},
		{"a container on no lane to the host", l.plain, "tcp", endpoint, l.hostPort, "host"},
		{"another machine to an endpoint", l.machine, "tcp", endpoint, "8080", "cut"},
		{"another machine to the host", l.machine, "tcp", endpoint, l.hostPort, "host"},
		{"a program of the host to a run", uint32(0), "tcp", l.address[0], "7000", "cut"},
		{"the service to the internet", l.service, "tcp", egressInternet, "443", "internet"},
		{"the service to its resolver", l.service, "udp", egressInternet, "53", "internet"},
		{"the service to its local port", l.service, "tcp", "127.0.0.1", l.local, "local"},
		{"the service to another port of the internet", l.service, "tcp", egressInternet, "80", "cut"},
		{"the service to another local port", l.service, "tcp", "127.0.0.1", l.hostPort, "cut"},
		{"the service to a neighbour", l.service, "tcp", egressNeighbour, "443", "cut"},
		{"another program of the host to a neighbour", l.another, "tcp", egressNeighbour, "443", "neighbour"},
	} {
		tries.Go(func() {
			if got := l.ask(try.from, try.kind, try.address, try.port); got != try.want {
				l.t.Errorf("%s, %s: %s, want %s", when, try.what, got, try.want)
			}
		})
	}
	tries.Wait()
	lookup := hostCommand(l.docker, "exec", l.runs[0], l.python, "-I", "-c", "import socket; socket.gethostbyname('a-secret.example.com')")
	if output, err := lookup.CombinedOutput(); err == nil || !strings.Contains(string(output), "gaierror") {
		l.t.Errorf("%s, a lookup of a name: %v, %s", when, err, output)
	}
	if asked, err := os.ReadFile(l.asked); !os.IsNotExist(err) {
		l.t.Errorf("%s, a packet or a name left the lane: %q, %v", when, asked, err)
	}
}

// What a lane guarantees, .docs/system_overview/egress_lanes.md, section 4.
func TestEgressLanesHoldAsRoot(t *testing.T) {
	l := newEgressLab(t)
	l.apply()
	l.start()
	l.serve(l.service, nil, l.lanes[0]+".1", "8080", "service")
	l.serve(l.another, nil, l.lanes[1]+".1", "8080", "stranger")
	l.holds("with both walls")

	// A new process has no capability to change the lane.
	change := hostCommand(l.docker, "exec", l.runs[0], l.python, "-I", "-c", `
import fcntl, socket, struct
fcntl.ioctl(socket.socket(), 0x8916, struct.pack("16sH2s4s8x", b"eth0", socket.AF_INET, b"", socket.inet_aton("`+l.address[1]+`")))
`)
	if output, err := change.CombinedOutput(); err == nil || !strings.Contains(string(output), "PermissionError") {
		t.Errorf("a run takes the address of another: %v, %s", err, output)
	}

	l.seesWhatIsWrong()

	// Without the walls of Docker, the rules of the host hold alone.
	for _, run := range l.runs {
		l.run(l.docker, "rm", "--force", run)
	}
	if stdout, stderr, code := l.tool("remove"); code != 0 {
		t.Fatalf("remove: exit %d\n%s%s", code, stdout, stderr)
	}
	l.places["open"] = true
	l.apply()
	l.start()
	// The servers at the endpoints still listen: a new network with the same
	// address needs no restart of the service.
	l.holds("with the rules alone")

	// Each rule is the one that holds its promise.
	whole, err := os.ReadFile(l.rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, without := range []struct {
		rule          string // a regular expression
		from          any
		address, port string
		want          string
	}{
		{`(?m)^\t\tiifname \{.*\} drop\n`, l.runs[0], l.lanes[0] + ".1", l.hostPort, "host"},
		{`(?m)^\t\t[io]ifname \{.*\} drop\n`, l.runs[0], egressInternet, "443", "internet"},
		{`(?m)^\t\tip daddr \. tcp dport .* drop\n`, uint32(0), l.lanes[0] + ".1", "8080", "service"},
		{`(?m)^\t\tip daddr \. tcp dport .* drop\n`, l.plain, l.lanes[0] + ".1", "8080", "service"},
		{`(?m)^\t\tip daddr \. tcp dport .* drop\n`, l.machine, l.lanes[0] + ".1", "8080", "service"},
		{`(?m)^\t\tip saddr .* meta skuid != .* drop\n`, l.runs[2], l.lanes[1] + ".1", "8080", "stranger"},
		{`(?m)^\t\tip daddr \{.*\} drop\n`, l.service, egressNeighbour, "443", "neighbour"},
		{`(?m)^\t\tdrop\n`, l.service, egressInternet, "80", "internet"},
		// Where the kernel shows the frames of a bridge to the other rules too,
		// those of the table inet also hold this one.
		{`(?m)^\t\t(?:meta ibrname .*|[io]ifname \{.*\}) drop\n`, l.runs[0], l.address[1], "7000", "run"},
	} {
		rule := regexp.MustCompile(without.rule)
		if !rule.Match(whole) {
			t.Errorf("no rule is like %s", without.rule)
			continue
		}
		changed := filepath.Join(t.TempDir(), "changed.nft")
		writeFile(t, changed, rule.ReplaceAll(whole, nil), 0o600)
		l.run("/usr/sbin/nft", "-f", changed)
		if got := l.ask(without.from, "tcp", without.address, without.port); got != without.want {
			t.Errorf("without %s: %s, want %s", without.rule, got, without.want)
		}
	}
	if _, err := os.Stat(l.asked); !os.IsNotExist(err) {
		t.Fatalf("a packet left the lane: %v", err)
	}
	// A packet can leave although no answer comes back.
	changed := filepath.Join(t.TempDir(), "changed.nft")
	writeFile(t, changed, bytes.ReplaceAll(whole, []byte("\t\tiifname {"), []byte("\t\t# iifname {")), 0o600)
	l.run("/usr/sbin/nft", "-f", changed)
	l.ask(l.runs[0], "udp", egressNeighbour, "443")
	if _, err := os.Stat(l.asked); err != nil {
		t.Errorf("without the rule for what leaves a lane, nothing leaves it: %v", err)
	}
}

// seesWhatIsWrong changes one thing after another behind the tool's back.
func (l *egressLab) seesWhatIsWrong() {
	t := l.t
	t.Helper()
	table, unit := l.places["table"].(string), filepath.Join(l.places["unit_dir"].(string), "execution-substrate-egress-lanes.service")
	settings := l.places["settings"].(string)
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func()
		want   string
	}{
		{"all rules are gone", func() { l.run("/usr/sbin/nft", "delete", "table", "inet", table) }, "problem: the kernel does not hold the rules of the lanes\n"},
		{"the rules between runs are gone", func() { l.run("/usr/sbin/nft", "flush", "table", "bridge", table) }, "problem: the kernel does not hold the rules of the lanes\n"},
		{"one more rule", func() { l.run("/usr/sbin/nft", "insert", "rule", "inet", table, "input", "accept") }, "problem: the kernel does not hold the rules of the lanes\n"},
		{"another file of rules", func() { writeFile(t, l.rules, []byte("x"), 0o600) }, "problem: " + l.rules + " differs from the settings\n"},
		{"no unit", func() { _ = os.Remove(unit) }, "problem: execution-substrate-egress-lanes.service is missing\n"},
		{"another unit", func() { writeFile(t, unit, []byte("x"), 0o600) }, "problem: execution-substrate-egress-lanes.service differs from what this tool writes\n"},
		{"the unit is off at the next start", func() { writeFile(t, l.places["systemctl"].(string)+".is-enabled", nil, 0o600) }, "problem: execution-substrate-egress-lanes.service is not enabled\n"},
		{"the unit has not run", func() { writeFile(t, l.places["systemctl"].(string)+".is-active", nil, 0o600) }, "problem: execution-substrate-egress-lanes.service is not active\n"},
		{"nftables does not load the rules again", func() {
			_ = os.Remove(filepath.Join(l.places["unit_dir"].(string), "nftables.service.d/execution-substrate-egress-lanes.conf"))
		}, "problem: nftables.service.d/execution-substrate-egress-lanes.conf is missing\n"},
		{"another resolver", func() {
			writeFile(t, l.places["resolvers"].(string), []byte("nameserver 127.0.0.53\nnameserver "+egressInternet+"\n"), 0o600)
		}, "problem: " + l.rules + " differs from the settings\n"},
	} {
		test.change()
		stdout, stderr, code := l.tool("check")
		if code != 1 || stdout != test.want || stderr != "egress_lanes: the lanes are not in place; run apply\n" {
			t.Errorf("%s: exit %d\n%s%swant %s", test.name, code, stdout, stderr, test.want)
		}
		l.apply()
	}

	// A network that a run uses stays as it is, and so does everything else.
	writeFile(t, settings, bytes.ReplaceAll(original, []byte(l.lanes[0]+".0/24"), []byte(l.lanes[0]+".0/25")), 0o600)
	want := "problem: the network " + l.id + "-" + l.lanes[0] + ".1 differs from the settings\n"
	if stdout, _, code := l.tool("check"); code != 1 || !strings.Contains(stdout, want) {
		t.Errorf("another network: exit %d\n%s", code, stdout)
	}
	for _, command := range []string{"apply", "remove"} {
		if stdout, stderr, code := l.tool(command); code != 1 || stdout != "" || !strings.Contains(stderr, "cannot be removed, probably because a run uses it; wait for its end") {
			t.Errorf("%s while a run uses the network: exit %d\n%s%s", command, code, stdout, stderr)
		}
	}
	writeFile(t, settings, original, 0o600)
	if stdout, stderr, code := l.tool("check"); code != 0 {
		t.Errorf("after that: exit %d\n%s%s", code, stdout, stderr)
	}
}
