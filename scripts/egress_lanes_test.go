package scripts_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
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
import importlib.util, json, sys, types
spec = importlib.util.spec_from_file_location("egress_lanes", sys.argv[1])
sys.modules["egress_lanes"] = tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
# An account that no system has.
known = tool.pwd.getpwnam
tool.pwd = types.SimpleNamespace(getpwnam=lambda name: types.SimpleNamespace(pw_uid=300000) if name == "second-service" else known(name))
places = json.loads(sys.argv[2]) or {}
if places.pop("open", False):
    run, tool.network_problem = tool.run, lambda L, endpoint: ""
    # This mode also lets packets of other machines to the runs.
    tool.network_options = lambda L, endpoint: {
        "com.docker.network.bridge.name": tool.bridge_name(L, endpoint), "com.docker.network.bridge.gateway_mode_ipv4": "nat-unprotected"}
    tool.run = lambda argv, **more: run([part for part in argv if part != "--internal"], **more)
# What is wrong with every lane, and with the network of an address.
if wrong := places.pop("wrong", None):
    tool.shared_problems = lambda L, services: wrong["every"]
    tool.network_problem = lambda L, endpoint: wrong.get(str(endpoint.address), "")
# What each part of the check says by itself.
if (says := places.pop("says", None)) is not None:
    for part in ("docker", "kernel", "host", "unit", "account", "rules", "together", "network"):
        setattr(tool, part + "_problem", lambda L, *more, part=part: says.get(part, ""))
    tool.networks = lambda L, name=None: [{"Name": found} for found in says.get("networks", [])]
# A host on which nothing is wrong, and that only says what it is told to do.
if places.pop("calm", False):
    tool.docker_problem = tool.kernel_problem = tool.host_problem = tool.check = lambda L: ""
    tool.together_problem, tool.networks = lambda L, path: "", lambda L, name=None: []
    tool.unit_problem, tool.rules_problem, tool.network_problem = tool.host_problem, tool.together_problem, lambda L, endpoint: ""
    es = places.pop("es", "es-account")
    tool.es_account = lambda L: es
    tool.run = lambda argv, **more: print(*argv)
L = tool.Layout(**places)
if sys.argv[3] != "render":
    sys.exit(tool.main(sys.argv[3:], L))
try:
    if sys.argv[4] == "trusted":
        sys.exit(print(tool.read_trusted(L, sys.argv[5])))
    services = tool.parse(L, sys.stdin.read())
    sys.stdout.write({
        "docker": lambda: tool.docker_problem(L),
        "kernel": lambda: tool.kernel_problem(L),
        "host": lambda: tool.host_problem(L) or tool.together_problem(L, L.with_host),
        "units": lambda: tool.host_problem(L) or tool.unit_problem(L),
        "network": lambda: tool.network_problem(L, services[0].endpoints[0]),
        "rules.nft": lambda: tool.rules_text(L, services),
        "with-host.nft": lambda: tool.with_host_text(L, L.rules),
        "closed.nft": lambda: tool.closed_text(L, services),
        "closed-with-host.nft": lambda: tool.with_host_text(L, L.closed),
        "write": lambda: tool.write_rules(L, tool.rules_text(L, services), tool.closed_text(L, services)) or "",
        "execution-substrate-egress-lanes.service": lambda: tool.unit_text(L),
        "execution-substrate-egress-lanes.conf": lambda: tool.dropin_text(L),
        "execution-substrate-egress-lanes-state.socket": lambda: tool.ask_text(L),
        "execution-substrate-egress-lanes-state@.service": lambda: tool.answer_text(L),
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
  {"account": "daemon", "local_ports": [8445, 8200], "endpoints": ` + egressLanesEndpoints + `},
  {"account": "second-service", "local_ports": [], "endpoints": [{"address": "10.231.2.1", "port": 8082, "subnet": "10.231.2.0/24"}]}]}`

func TestEgressLanesFiles(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	resolvers, busctl := filepath.Join(folder, "resolv.conf"), filepath.Join(folder, "busctl")
	writeFile(t, busctl, []byte(egressBusctl), 0o700)
	writeFile(t, resolvers, []byte("# nameserver 192.0.2.9\nsearch example.com\nnameserver\nnameserver 127.0.0.53\nnameserver 2001:db8::53\n"), 0o600)
	// The addition to nftables.service has to bring the rules back in the same
	// step in which each of its three commands empties the tables of the host. Both
	// units close the lanes when the rules do not load.
	for _, name := range []string{"rules.nft", "with-host.nft", "closed.nft", "closed-with-host.nft", "execution-substrate-egress-lanes.service", "execution-substrate-egress-lanes.conf",
		"execution-substrate-egress-lanes-state.socket", "execution-substrate-egress-lanes-state@.service"} {
		stdout, stderr, code := egressLanes(t, map[string]any{"resolvers": resolvers, "busctl": busctl}, egressLanesSettings, "render", name)
		want, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, "testdata/egress_lanes", name))
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 || stdout != string(want) {
			t.Errorf("%s: exit %d, %s\n%s", name, code, stderr, stdout)
		}
	}
}

// Without an account of its own, ES runs as root, and then only root may ask.
func TestEgressLanesAnswerOnlyTheAccountOfES(t *testing.T) {
	t.Parallel()
	busctl := filepath.Join(t.TempDir(), "busctl")
	for shown, want := range map[string]string{`{"data": [{"User": {"data": "es-account"}}]}`: "es-account", `{"data": [{"User": {"data": ""}}]}`: "root", `{"data": [{}]}`: "root"} {
		writeFile(t, busctl, []byte("#!/bin/sh\necho '"+shown+"'\n"), 0o700)
		stdout, stderr, code := egressLanes(t, map[string]any{"busctl": busctl}, egressLanesSettings, "render", "execution-substrate-egress-lanes-state.socket")
		if code != 0 || !strings.Contains(stdout, "\nSocketUser="+want+"\nSocketMode=0600\n") {
			t.Errorf("when systemd shows %q: exit %d, %s%s", shown, code, stdout, stderr)
		}
	}
}

// What nft does not take replaces no file of before, so that the next start of
// the host still closes the lanes or brings them back.
func TestEgressLanesKeepTheirFilesWhenNftRefusesNewOnes(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	at := func(name string) string { return filepath.Join(folder, name) }
	places := map[string]any{"nft": at("nft"), "rules": at("rules.nft"), "with_host": at("with-host.nft"), "closed": at("closed.nft"), "closed_with_host": at("closed-with-host.nft")}
	for _, test := range []struct {
		refused string
		changed []string
	}{
		{"rules.nft", nil},
		{"closed.nft", []string{"rules.nft", "with-host.nft"}},
		{"none", []string{"rules.nft", "with-host.nft", "closed.nft", "closed-with-host.nft"}},
	} {
		for _, name := range []string{"rules.nft", "with-host.nft", "closed.nft", "closed-with-host.nft"} {
			writeFile(t, at(name), []byte("of before"), 0o600)
		}
		writeFile(t, at("nft"), []byte(`#!/bin/sh
[ "$*" != "-c -f `+at(test.refused)+`.new" ]
`), 0o700)
		_, stderr, code := egressLanes(t, places, egressLanesSettings, "render", "write")
		if (code == 0) != (test.refused == "none") {
			t.Errorf("nft refuses %s: exit %d, %s", test.refused, code, stderr)
		}
		for _, name := range []string{"rules.nft", "with-host.nft", "closed.nft", "closed-with-host.nft"} {
			got, err := os.ReadFile(at(name))
			if err != nil {
				t.Fatal(err)
			}
			want := "of before"
			if slices.Contains(test.changed, name) {
				want, _, _ = egressLanes(t, places, egressLanesSettings, "render", name)
			}
			if string(got) != want {
				t.Errorf("nft refuses %s: %s holds %q, want %q", test.refused, name, got, want)
			}
		}
	}
}

func TestEgressLanesRefuseWrongSettings(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, old, new, want string }{
		{"no JSON", `{"schema"`, `"schema"`, "the settings are not JSON"},
		{"another version", `"v1"`, `"v2"`, "schema must be"},
		{"an unknown field", `"local_ports": [8445`, `"ports": [8445`, "services[0] must have exactly these fields"},
		{"one field more", `"local_ports": [8445`, `"note": "", "local_ports": [8445`, "services[0] must have exactly these fields"},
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
		{"two services of one account", `"second-service"`, `"daemon"`, "two services have the same account"},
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

// The rules hold every program of the account, so ES would reach nothing, and no
// lane is ready when somebody gives ES the account later.
func TestEgressLanesRefuseTheAccountOfES(t *testing.T) {
	t.Parallel()
	folder, err := filepath.EvalSymlinks(t.TempDir()) // on macOS, /var is a link
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(folder, name) }
	writeFile(t, at("settings.json"), []byte(egressLanesSettings), 0o600)
	writeFile(t, at("resolv.conf"), nil, 0o600)
	for es, service := range map[string]string{"daemon": "daemon", "1": "daemon", "300000": "second-service", "second-service": "second-service", "2": "", "root": "", "no-such-account": ""} {
		rules := at("rules-" + es)
		places := map[string]any{"calm": true, "es": es, "uid": os.Getuid(), "lock": at("lock"), "settings": at("settings.json"), "resolvers": at("resolv.conf"),
			"rules": rules, "with_host": at("with-host.nft"), "closed": at("closed.nft"), "closed_with_host": at("closed-with-host.nft"), "unit_dir": folder, "tool": at("libexec/egress_lanes.py")}
		problem := ""
		if service != "" {
			problem = service + " is also the account of es.service, which the rules would cut off; give the service an account of its own"
		}
		_, stderr, code := egressLanes(t, places, "", "apply")
		if _, err := os.Stat(rules); problem != "" && (code != 1 || stderr != "egress_lanes: "+problem+"\n" || !os.IsNotExist(err)) || problem == "" && (code != 0 || err != nil) {
			t.Errorf("apply, when ES runs as %s: exit %d, %s; the rules: %v", es, code, stderr, err)
		}
		stdout, stderr, _ := egressLanes(t, places, "", "check", "--json")
		if want := fmt.Sprintf(`"ready": %t, "problem": "%s"}`, problem == "", problem); strings.Count(stdout, want) != 3 {
			t.Errorf("check, when ES runs as %s: %s%s, want %s for each of the three", es, stdout, stderr, want)
		}
	}
}

// The rules know the service by its user number. A program of the service that
// runs under another one would not be held, and another account that can take
// this one could answer in its place.
func TestEgressLanesRefuseAnAccountWithOtherUserNumbers(t *testing.T) {
	t.Parallel()
	for lines, want := range map[string]string{
		"": "", "daemons:100000:65536\n\nbin:2:2\n": "",
		"bin:100000:65536\ndaemon:165536:65536\n": "services[0].account can take other user numbers",
		"1:165536:65536\n":                        "services[0].account can take other user numbers", // daemon's own number
		"bin:2:100000\ngames:0:1\n":               "",
		"bin:100000:65536\ngames:0:2\n":           "services[0].account has the number 1, which games can take by its line in ",
		"bin:1:1\n":                               "services[0].account has the number 1, which bin can take by its line in ",
		"bin:100000\n":                            "has a line that is not name:number:count; repair it",
		"bin:first:65536\n":                       "has a line that is not name:number:count; repair it",
	} {
		subuid := filepath.Join(t.TempDir(), "subuid")
		writeFile(t, subuid, []byte(lines), 0o600)
		_, stderr, code := egressLanes(t, map[string]any{"subuid": subuid}, egressLanesSettings, "render", "execution-substrate-egress-lanes.conf")
		if (code == 0) != (want == "") || !strings.Contains(stderr, want) {
			t.Errorf("%q: exit %d, %s; want %q", lines, code, stderr, want)
		}
	}
}

// Before version 26, some releases of Docker asked the host's resolver for a run
// on a closed network.
func TestEgressLanesKnowWhichDockerKeepsNamesInside(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{
		"26.0.0": "", "29.10.2": "", "100.1.0": "",
		"25.0.13": "Docker 25.0.13 can look up a name outside a closed network; install version 26 or newer",
		"dev":     "Docker dev can look up a name outside a closed network; install version 26 or newer",
	} {
		docker := filepath.Join(t.TempDir(), "docker")
		writeFile(t, docker, []byte("#!/bin/sh\n[ \"$*\" = 'version --format {{.Server.Version}}' ] && echo "+version+"\n"), 0o700)
		if stdout, stderr, code := egressLanes(t, map[string]any{"docker": docker}, egressLanesSettings, "render", "docker"); code != 0 || stdout != want {
			t.Errorf("%s: exit %d, %q, %s; want %q", version, code, stdout, stderr, want)
		}
	}

	// Nothing is made with such a Docker, or while the kernel opens connections
	// that no rule holds, and what is there is not good enough.
	folder, err := filepath.EvalSymlinks(t.TempDir()) // on macOS, /var is a link
	if err != nil {
		t.Fatal(err)
	}
	docker, settings, rules := filepath.Join(folder, "docker"), filepath.Join(folder, "settings.json"), filepath.Join(folder, "rules.nft")
	writeFile(t, settings, []byte(egressLanesSettings), 0o600)
	if err := os.Mkdir(filepath.Join(folder, "ipv4"), 0o700); err != nil {
		t.Fatal(err)
	}
	places := map[string]any{"uid": os.Getuid(), "lock": filepath.Join(folder, "lock"), "settings": settings, "rules": rules, "unit_dir": folder,
		"nft": "/usr/bin/true", "docker": docker, "systemctl": "/usr/bin/true", "busctl": filepath.Join(folder, "busctl"), "kernel": folder}
	writeFile(t, filepath.Join(folder, "busctl"), []byte(egressBusctl), 0o700)
	for _, test := range []struct{ version, fastOpen, want string }{
		{"25.0.13", "1", "Docker 25.0.13 can look up a name outside a closed network; install version 26 or newer\n"},
		{"26.0.0", "3", "a server can get data before its answer opens the connection; set net.ipv4.tcp_fastopen to 1\n"},
	} {
		writeFile(t, docker, []byte("#!/bin/sh\ncase \"$1 $2\" in version*) echo "+test.version+" ;; 'network inspect') echo 'not found' >&2; exit 1 ;; esac\n"), 0o700)
		writeFile(t, filepath.Join(folder, "ipv4/tcp_fastopen"), []byte(test.fastOpen+"\n"), 0o600)
		if stdout, stderr, code := egressLanes(t, places, "", "check"); code != 1 || !strings.Contains(stdout, "problem: "+test.want) {
			t.Errorf("check: exit %d, %s%s", code, stdout, stderr)
		}
		_, stderr, code := egressLanes(t, places, "", "apply")
		if _, err := os.Stat(rules); code != 1 || stderr != "egress_lanes: "+test.want || !os.IsNotExist(err) {
			t.Errorf("apply: exit %d, %s; the rules: %v", code, stderr, err)
		}
	}
}

// Each of these settings opens a connection that no rule holds.
func TestEgressLanesKnowWhatTheKernelOpensByItself(t *testing.T) {
	t.Parallel()
	const fast = "a server can get data before its answer opens the connection; set net.ipv4.tcp_fastopen to 1"
	const further = "the host connects to addresses that the other side of an MPTCP connection names; set net.mptcp.enabled to 0"
	for _, test := range []struct {
		name, fastOpen, enabled, manager, limits, want string
	}{
		{"as Linux ships it", "1", "1", "0", "add_addr_accepted 0 subflows 2 ", ""},
		{"a kernel without MPTCP", "1", "", "", "fails", ""},
		{"a kernel without other path managers", "0", "1", "", "add_addr_accepted 0 subflows 2 ", ""},
		{"no MPTCP", "1", "0", "1", "add_addr_accepted 4 subflows 2 ", ""},
		{"fast open for servers", "2", "1", "0", "add_addr_accepted 0 subflows 2 ", fast},
		{"fast open for all", "1027", "", "", "", fast},
		{"further addresses", "1", "1", "0", "add_addr_accepted 4 subflows 2 ", further},
		{"another path manager", "1", "1", "1", "add_addr_accepted 0 subflows 2 ", further},
	} {
		folder := t.TempDir()
		for name, value := range map[string]string{"ipv4/tcp_fastopen": test.fastOpen, "mptcp/enabled": test.enabled, "mptcp/pm_type": test.manager} {
			if value != "" {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0o700); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(folder, name), []byte(value+"\n"), 0o600)
			}
		}
		ip := filepath.Join(folder, "ip")
		writeFile(t, ip, []byte("#!/bin/sh\n[ \"$*\" = 'mptcp limits show' ] && [ '"+test.limits+"' != fails ] && echo '"+test.limits+"'\n"), 0o700)
		if stdout, stderr, code := egressLanes(t, map[string]any{"kernel": folder, "ip": ip}, egressLanesSettings, "render", "kernel"); code != 0 || stdout != test.want {
			t.Errorf("%s: exit %d, %q, %s; want %q", test.name, code, stdout, stderr, test.want)
		}
	}
}

// The tool replaces the commands of nftables.service, so it has to know them.
func TestEgressLanesKnowTheFirewallOfTheHost(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	unit, busctl, nft := filepath.Join(folder, "nftables.service"), filepath.Join(folder, "busctl"), filepath.Join(folder, "nft")
	places := map[string]any{"busctl": busctl, "nft": nft, "with_host": "both.nft", "unit_dir": folder}
	writeFile(t, busctl, []byte(egressBusctl), 0o700)
	ubuntu := strings.ReplaceAll(egressHostUnit, "/usr/sbin/nft", nft)
	for _, test := range []struct{ name, unit, nft, want string }{
		{"Ubuntu's", ubuntu, "exit 0", ""},
		{"no such unit", "", "exit 1", ""},
		{"another file of rules", strings.ReplaceAll(ubuntu, "/etc/nftables.conf", "/etc/sysconfig/nftables.conf"), "exit 0",
			unit + " has other commands than on Ubuntu, which are the only ones this tool can replace; put those back"},
		{"one more command", ubuntu + " ExecStartPost=/bin/true\n", "exit 0",
			unit + " has other commands than on Ubuntu, which are the only ones this tool can replace; put those back"},
		{"rules that do not load together", ubuntu, `[ "$*" = "-c -f both.nft" ] && echo "In file included from both.nft:2:1-9:\na.nft:3:1-2: Error: no" >&2; exit 1`,
			"the rules in /etc/nftables.conf and those of the lanes do not load together; repair the file that nft names (a.nft:3:1-2: Error: no)"},
	} {
		_ = os.Remove(unit)
		if test.unit != "" {
			writeFile(t, unit, []byte(test.unit), 0o600)
		}
		writeFile(t, nft, []byte("#!/bin/sh\n"+test.nft+"\n"), 0o700)
		if stdout, stderr, code := egressLanes(t, places, egressLanesSettings, "render", "host"); code != 0 || stdout != test.want {
			t.Errorf("%s: exit %d, %q%s, want %q", test.name, code, stdout, stderr, test.want)
		}
	}
	writeFile(t, unit, []byte(ubuntu), 0o600)
	writeFile(t, busctl+".shown.nftables.service", []byte(`{"LoadState": "masked"}`), 0o600)
	want := "systemd has LoadState=\"masked\" for nftables.service in place of \"loaded\"; repair what systemctl status nftables.service names"
	if stdout, stderr, code := egressLanes(t, places, egressLanesSettings, "render", "host"); code != 0 || stdout != want {
		t.Errorf("masked: exit %d, %q%s, want %q", code, stdout, stderr, want)
	}
}

// A unit is as this tool leaves it only when nobody else has a file for it, and
// when systemd has each thing about it as it has to be. Anything else can take
// the rules of the lanes away at the next start, reload or stop of a unit.
func TestEgressLanesSeeWhatOthersMakeOfTheUnits(t *testing.T) {
	t.Parallel()
	const host, lanes = "nftables.service", "execution-substrate-egress-lanes.service"
	// The last is a name that the unit for an answer never runs under.
	const ask, answer, asked = "execution-substrate-egress-lanes-state.socket", "execution-substrate-egress-lanes-state@.service", "execution-substrate-egress-lanes-state@check.service"
	folder := t.TempDir()
	busctl, hostUnit, before := filepath.Join(folder, "busctl"), filepath.Join(folder, host), filepath.Join(folder, "before")
	places := map[string]any{"busctl": busctl, "unit_dir": folder, "uid": os.Getuid(), "tool": filepath.Join(folder, "tool.py")}
	writeFile(t, busctl, []byte(egressBusctl), 0o700)
	tool, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, "scripts/internal/egress_lanes.py"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, places["tool"].(string), tool, 0o600)
	writeFile(t, hostUnit, []byte(egressHostUnit), 0o600)
	put := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, []byte(text), 0o600)
	}
	gone := func(path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	addition := filepath.Join(folder, host+".d/execution-substrate-egress-lanes.conf")
	link := func(to, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
	}
	link("../"+lanes, filepath.Join(folder, "sysinit.target.wants", lanes))
	link("../"+ask, filepath.Join(folder, "sockets.target.wants", ask))
	texts := map[string]string{}
	for file, name := range map[string]string{filepath.Join(folder, lanes): lanes, filepath.Join(folder, ask): ask, filepath.Join(folder, answer): answer, addition: filepath.Base(addition)} {
		text, stderr, code := egressLanes(t, places, egressLanesSettings, "render", name)
		if code != 0 {
			t.Fatalf("%s: %s", name, stderr)
		}
		put(file, text)
		texts[name] = text
	}
	said := func(name, want string) {
		t.Helper()
		if stdout, stderr, code := egressLanes(t, places, egressLanesSettings, "render", "units"); code != 0 || stdout != want {
			t.Errorf("%s: exit %d, %q%s, want %q", name, code, stdout, stderr, want)
		}
	}
	said("nothing changed", "")

	// The files that this tool writes, and the program behind the socket.
	for _, name := range []string{lanes, ask, answer, host + ".d/" + filepath.Base(addition)} {
		file, text := filepath.Join(folder, name), texts[filepath.Base(name)]
		put(file, text+"# more\n")
		said("one more line in "+name, name+" differs from what this tool writes")
		gone(file)
		said("without "+name, name+" is missing")
		put(file, text)
	}
	copied := places["tool"].(string)
	put(copied, string(tool)+"# more\n")
	said("another version of the tool", copied+" is another version of this tool")
	gone(copied)
	said("without the tool", copied+" does not exist")
	put(copied, string(tool))

	// Files of others, whether systemd has read them or not.
	for name, unit := range map[string]string{
		host + ".d/more.conf": host, "service.d/more.conf": host, "before/" + host + ".d/more.conf": host,
		lanes + ".d/more.conf": lanes, "execution-.service.d/more.conf": lanes, "execution-substrate-.service.d/more.conf": lanes,
		"execution-substrate-egress-.service.d/more.conf": lanes, "before/" + lanes + ".d/more.conf": lanes, "before/" + lanes: lanes,
		"socket.d/more.conf": ask, ask + ".d/more.conf": ask, "execution-substrate-egress-lanes-.socket.d/more.conf": ask, "before/" + ask: ask,
		answer + ".d/more.conf": answer, "execution-substrate-egress-lanes-.service.d/more.conf": answer, "execution-@.service.d/more.conf": answer, "before/" + answer: answer,
	} {
		path := filepath.Join(folder, name)
		put(path, "[Service]\nExecStartPost=/bin/true\n")
		said("with "+path, path+" changes "+unit+"; delete it")
		gone(path)
	}
	// Links give a unit another one that it needs, or a second name.
	for name, unit := range map[string]string{
		host + ".wants/other.service": host, host + ".requires/other.service": host, host + ".upholds/other.service": host,
		lanes + ".wants/other.service": lanes, lanes + ".requires/other.service": lanes, "before/" + lanes + ".upholds/other.service": lanes,
		"execution-substrate-.service.requires/other.service": lanes, "service.wants/other.service": host,
		ask + ".wants/other.service": ask, "before/socket.requires/other.service": ask, answer + ".upholds/other.service": answer, "execution-substrate-@.service.wants/other.service": answer,
	} {
		path := filepath.Join(folder, name)
		link("../other.service", path)
		said("with "+path, path+" changes "+unit+"; delete it")
		gone(path)
	}
	for to, unit := range map[string]string{host: host, hostUnit: host, "/elsewhere/" + host: host, lanes: lanes, filepath.Join(folder, lanes): lanes, ask: ask, answer: answer} {
		other := "other" + filepath.Ext(to)
		for _, name := range []string{other, "before/" + other} {
			if path := filepath.Join(folder, name); name == other || filepath.IsAbs(to) {
				link(to, path)
				said(path+", a link to "+to, path+" changes "+unit+"; delete it")
				gone(path)
			}
		}
	}
	link("first.service", filepath.Join(folder, "second.service"))
	link("/dev/null", filepath.Join(folder, "masked.service"))
	said("with links that lead to other units", "")

	// The next start of the host goes by the links that are there then.
	for unit, wants := range map[string]string{lanes: "sysinit.target.wants", ask: "sockets.target.wants"} {
		wanted, until := filepath.Join(folder, wants, unit), filepath.Join(before, wants, unit)
		gone(wanted)
		missing := wanted + " is missing, so the next start of the host does not start " + unit + "; run apply"
		said("without the link to "+unit, missing)
		link("../"+unit, filepath.Join(folder, "rescue.target.wants", unit))
		said("with a link of another target", missing)
		link(filepath.Join(folder, unit), until)
		said("with a link that may be gone by then", missing)
		link("../"+unit, wanted)
		said("with two links", "")
		gone(until)
		link("/dev/null", until)
		said(until+", a link to nothing", until+" keeps the next start of the host from starting "+unit+"; delete it and run apply")
		gone(until)
		gone(wanted)
		link("../another.service", wanted)
		said(wanted+", a link to another unit", wanted+" keeps the next start of the host from starting "+unit+"; delete it and run apply")
		gone(wanted)
		link("../"+unit, wanted)
	}

	for _, name := range []string{host + ".d/more.conf.old", "timer.d/more.conf", "table-.service.d/more.conf", "execution-@.socket.d/more.conf", "another.service"} {
		path := filepath.Join(folder, name)
		put(path, "[Service]\nExecStartPost=/bin/true\n")
		said("with "+name+", which systemd does not read for the units", "")
		gone(path)
	}
	put(filepath.Join(before, host), egressHostUnit)
	said("with a newer file of the host's unit", "systemd has FragmentPath=\""+hostUnit+"\" for "+host+" in place of \""+filepath.Join(before, host)+"\"; run systemctl daemon-reload")
	gone(filepath.Join(before, host))

	// What systemd has.
	has := func(unit, state, want string) {
		t.Helper()
		path := busctl + ".shown." + unit
		put(path, state)
		said(unit+" with "+state, want)
		gone(path)
	}
	fault := func(unit, name string, value, wanted any, repair string) string {
		written := func(value any) string {
			text, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			return strings.ReplaceAll(string(text), `","`, `", "`)
		}
		return fmt.Sprintf("systemd has %s=%s for %s in place of %s; %s", name, written(value), unit, written(wanted), repair)
	}
	const reload, names = "run systemctl daemon-reload", "delete the other names"
	for unit, file := range map[string]string{host: host, lanes: lanes, ask: ask, asked: answer} {
		file = filepath.Join(folder, file)
		additions, status := []string{}, "repair what systemctl status "+unit+" names"
		if unit == host {
			additions = []string{addition}
		}
		for _, load := range []string{"masked", "bad-setting", "error", "not-found"} {
			has(unit, `{"LoadState": "`+load+`"}`, fault(unit, "LoadState", load, "loaded", status))
		}
		has(unit, `{"Names": ["`+unit+`", "other.service"]}`, fault(unit, "Names", []string{unit, "other.service"}, []string{unit}, names))
		has(unit, `{"FragmentPath": "/other/`+unit+`"}`, fault(unit, "FragmentPath", "/other/"+unit, file, reload))
		has(unit, `{"DropInPaths": ["/other/more.conf"]}`, fault(unit, "DropInPaths", []string{"/other/more.conf"}, additions, reload))
		has(unit, `{"NeedDaemonReload": true}`, fault(unit, "NeedDaemonReload", true, false, reload))
		for _, state := range [][3]string{
			{"UnitFileState", "disabled", "enabled"}, {"UnitFileState", "enabled-runtime", "enabled"},
			{"ActiveState", "inactive", "active"}, {"ActiveState", "failed", "active"},
		} {
			want := fault(unit, state[0], state[1], state[2], "run apply")
			if unit == host || unit == asked { // its owner may do without it, and systemd starts the other for a question
				want = ""
			}
			has(unit, `{"`+state[0]+`": "`+state[1]+`"}`, want)
		}
	}
	has(ask, `{"Listen": [["Stream", "/run/other.sock"]]}`, fault(ask, "Listen", [][]string{{"Stream", "/run/other.sock"}}, [][]string{{"Stream", "/run/execution-substrate-egress-lanes.sock"}}, reload))
	has(ask, `{"SocketUser": "bin"}`, fault(ask, "SocketUser", "bin", "es-account", reload))
	has(ask, `{"SocketMode": 438}`, fault(ask, "SocketMode", 0o666, 0o600, reload))
	// Several things at once: the first says what to do.
	has(host, `{"Names": ["a.service"], "DropInPaths": []}`, fault(host, "Names", []string{"a.service"}, []string{host}, names))
	has(host, `{"NeedDaemonReload": true, "LoadState": "bad-setting"}`, fault(host, "LoadState", "bad-setting", "loaded", "repair what systemctl status "+host+" names"))
	has(lanes, `{"ActiveState": "inactive", "NeedDaemonReload": true}`, fault(lanes, "NeedDaemonReload", true, false, reload))

	// The commands that systemd has, also when they are not those in the files.
	// The last kind stands for one that a later systemd brings along.
	for unit, text := range map[string]string{host: egressHostUnit + texts[filepath.Base(addition)], lanes: texts[lanes], asked: texts[answer]} {
		start := text[strings.LastIndex(text, "ExecStart="):]
		start = start[:strings.Index(start, "\n")+1]
		line, words := strings.TrimSuffix(start, "\n"), strings.TrimPrefix(start, "ExecStart=")
		changed := map[string]string{
			"a command less":                         strings.Replace(text, start, "", 1),
			"another program under the same name":    strings.Replace(text, start, "ExecStart=@/opt/other "+words, 1),
			"a command whose failure does not count": strings.Replace(text, start, "ExecStart=-"+words, 1),
			"a command of another kind":              strings.Replace(text, start, "ExecStartPre="+words, 1),
			"one more word":                          strings.Replace(text, start, line+" true\n", 1),
			"one more line in the last word":         strings.Replace(text, start, strings.TrimSuffix(line, "'")+"\\nflush ruleset"+line[len(strings.TrimSuffix(line, "'")):]+"\n", 1),
			"words joined":                           strings.Replace(text, start, regexp.MustCompile(" (-[fI]) ").ReplaceAllString(line, "' $1 '")+"\n", 1),
		}
		if unit == host {
			changed["the words of a command apart"] = strings.Replace(text, start, strings.ReplaceAll(start, "'", ""), 1)
		}
		for _, kind := range []string{"ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecReloadPost", "ExecStop", "ExecStopPost", "ExecLater"} {
			changed["one more "+kind] = text + kind + "=/bin/true\n"
		}
		for name, text := range changed {
			path := busctl + ".loaded." + unit
			put(path, text)
			said(unit+" with "+name, "systemd has other commands for "+unit+" than this tool gives it; "+reload)
			gone(path)
		}
	}

	for _, kind := range []string{"ExecStartPre", "ExecStartPost", "ExecStopPre", "ExecStopPost"} {
		put(busctl+".loaded."+ask, texts[ask]+kind+"=/bin/true\n")
		said(ask+" with one more "+kind, "systemd has other commands for "+ask+" than this tool gives it; "+reload)
	}
	gone(busctl + ".loaded." + ask)

	// A host without nftables.service.
	gone(hostUnit)
	said("no "+host, "")
	has(host, `{"FragmentPath": "`+hostUnit+`"}`, fault(host, "FragmentPath", hostUnit, "", reload))
	has(host, `{"ExecStop": [["/bin/true", ["/bin/true"], false]]}`, "systemd has other commands for "+host+" than this tool gives it; "+reload)
}

// The script that the owner runs finds the tool from any folder, and hands on
// what it is told.
func TestEgressLanesStartScript(t *testing.T) {
	t.Parallel()
	for argument, want := range map[string]struct {
		code int
		text string
	}{"--help": {0, "usage: egress_lanes.sh [-h] [--json] {apply,check,remove}"}, "enable": {2, "invalid choice: 'enable'"}, "apply --json": {2, "--json goes only with check"}} {
		command := exec.Command("/usr/bin/env", "bash", filepath.Join(executionSubstrateRepoRoot, "scripts/egress_lanes.sh"))
		command.Args = append(command.Args, strings.Fields(argument)...)
		command.Dir = t.TempDir()
		if output, err := command.CombinedOutput(); command.ProcessState == nil || command.ProcessState.ExitCode() != want.code || !strings.Contains(string(output), want.text) {
			t.Errorf("%s: %v\n%s", argument, err, output)
		}
	}
}

// Each of these is a part of the wall, so a network that differs in only one of
// them is not in place.
func TestEgressLanesPutTheirUnitsInPlaceAndAway(t *testing.T) {
	t.Parallel()
	folder, err := filepath.EvalSymlinks(t.TempDir()) // on macOS, /var is a link
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string { return filepath.Join(folder, name) }
	writeFile(t, at("settings.json"), []byte(egressLanesSettings), 0o600)
	writeFile(t, at("resolv.conf"), nil, 0o600)
	places := map[string]any{"calm": true, "uid": os.Getuid(), "lock": at("lock"), "settings": at("settings.json"), "resolvers": at("resolv.conf"),
		"rules": at("rules.nft"), "with_host": at("with-host.nft"), "closed": at("closed.nft"), "closed_with_host": at("closed-with-host.nft"), "unit_dir": folder, "tool": at("libexec/egress_lanes.py"), "nft": "nft", "systemctl": "systemctl", "docker": "docker"}
	const lanes, ask = "execution-substrate-egress-lanes.service", "execution-substrate-egress-lanes-state.socket"
	files := func() []string {
		var found []string
		if err := filepath.WalkDir(folder, func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				found = append(found, strings.TrimPrefix(path, folder+"/"))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	before := append([]string{"lock"}, files()...)
	says := func(command, want string) {
		t.Helper()
		stdout, stderr, code := egressLanes(t, places, "", command)
		var told []string
		for _, line := range strings.Split(stdout, "\n") {
			if !strings.HasPrefix(line, "docker ") {
				told = append(told, line)
			}
		}
		if got := strings.Join(told, "\n"); code != 0 || stderr != "" || got != want {
			t.Errorf("%s: exit %d, %s\n%s\nnot\n%s", command, code, stderr, got, want)
		}
	}
	says("apply", "nft -c -f "+at("rules.nft.new")+"\nnft -c -f "+at("closed.nft.new")+"\nsystemctl daemon-reload\nsystemctl enable --quiet "+lanes+" "+ask+"\nsystemctl restart "+lanes+" "+ask+"\n")
	tool, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, "scripts/internal/egress_lanes.py"))
	if err != nil {
		t.Fatal(err)
	}
	if written, err := os.ReadFile(at("libexec/egress_lanes.py")); err != nil || !bytes.Equal(written, tool) {
		t.Errorf("the unit runs a tool that is not this one: %v", err)
	}
	const gone = "systemctl daemon-reload\nnft table inet es_egress_lanes; delete table inet es_egress_lanes\nnft table bridge es_egress_lanes; delete table bridge es_egress_lanes\nremoved: the networks, the rules and the units\n"
	says("remove", "systemctl disable --now --quiet "+ask+"\nsystemctl disable --now --quiet "+lanes+"\n"+gone)
	says("remove", gone) // a unit that is not there is not stopped
	if left := files(); !slices.Equal(slices.Sorted(slices.Values(left)), slices.Sorted(slices.Values(before))) {
		t.Errorf("remove leaves %q, not %q", left, before)
	}
}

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
		{"everybody writes it and takes only their own away", rights(settings, 0o602|os.ModeSticky), os.Getuid(), refuses(settings)},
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
	lock := filepath.Join(folder, "lock")
	// Nothing here is a place or a program of the host.
	places := map[string]any{"uid": os.Getuid(), "lock": lock, "settings": filepath.Join(folder, "none.json"), "rules": filepath.Join(folder, "rules.nft"), "unit_dir": folder,
		"nft": "/bin/false", "docker": "/bin/false", "systemctl": "/bin/false"}
	const busy = "egress_lanes: another run of this tool is not done; wait for it\n"
	if _, stderr, code := egressLanes(t, places, "", "check"); code != 1 || stderr == busy {
		t.Errorf("the first run: exit %d, %s", code, stderr)
	}
	// ES hears why there is nothing to compare.
	nothing := func(problem string) {
		t.Helper()
		stdout, _, code := egressLanes(t, places, "", "check", "--json")
		want := `{"schema": {"name": "execution-substrate.egress-lanes-state", "version": "v1"}, "endpoints": [], "problem": "` + problem + `"}` + "\n"
		if code != 1 || stdout != want {
			t.Errorf("exit %d, %s, want %s", code, stdout, want)
		}
	}
	nothing(places["settings"].(string) + " does not exist")
	if info, err := os.Stat(lock); err != nil || info.Mode() != 0o600 {
		t.Fatalf("the lock that it made: %v, %v", info, err)
	}
	for _, test := range []struct {
		command string
		held    int
		busy    bool
	}{
		{"check", syscall.LOCK_SH, false}, {"apply", syscall.LOCK_SH, true}, {"remove", syscall.LOCK_SH, true}, {"check", syscall.LOCK_EX, true},
	} {
		held, err := os.Open(lock)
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
		if test.held == syscall.LOCK_EX {
			nothing("another run of this tool is not done; wait for it")
		}
		if err := held.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Whoever can open the lock can hold it, and so keep every run from its lane.
	for _, mode := range []os.FileMode{0o604, 0o640} {
		if err := os.Chmod(lock, mode); err != nil {
			t.Fatal(err)
		}
		if _, stderr, code := egressLanes(t, places, "", "check"); code != 1 || stderr != "egress_lanes: another account could hold "+lock+"; delete it once no other run of this tool is going\n" {
			t.Errorf("a lock with the rights %o: exit %d, %s", mode, code, stderr)
		}
	}
}

// A lane is in place only when each part of the check finds nothing wrong. What a
// part says after another one that it needs, is not asked while that one fails.
func TestEgressLanesAreInPlaceWhenEveryPartSaysSo(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	settings := filepath.Join(folder, "settings.json")
	writeFile(t, settings, []byte(egressLanesSettings), 0o600)
	known := []string{"egress-lane-10.231.0.1", "egress-lane-10.231.1.1", "egress-lane-10.231.2.1"}
	everything := map[string]any{"networks": append([]string{"egress-lane-10.9.9.1"}, known...)}
	for _, part := range []string{"docker", "kernel", "host", "unit", "account", "rules", "together", "network"} {
		everything[part] = part
	}
	stray := "the network egress-lane-10.9.9.1 is not in the settings"
	for _, test := range []struct {
		name string
		says map[string]any
		want []string
	}{
		{"nothing", map[string]any{"networks": known}, nil},
		{"docker", map[string]any{"docker": "docker"}, []string{"docker"}},
		{"kernel", map[string]any{"kernel": "kernel"}, []string{"kernel"}},
		{"host", map[string]any{"host": "host"}, []string{"host"}},
		{"unit", map[string]any{"unit": "unit"}, []string{"unit"}},
		{"account", map[string]any{"account": "account"}, []string{"account"}},
		{"rules", map[string]any{"rules": "rules"}, []string{"rules"}},
		{"together", map[string]any{"together": "together"}, []string{"together"}},
		{"a network that is not in the settings", map[string]any{"networks": everything["networks"]}, []string{stray}},
		{"network", map[string]any{"network": "network"}, []string{"network", "network", "network"}},
		{"everything", everything, []string{"docker", "kernel", "host", "account", "rules", stray, "network", "network", "network"}},
	} {
		want, wantCode := "", 0
		for _, problem := range test.want {
			want, wantCode = want+"problem: "+problem+"\n", 1
		}
		stdout, stderr, code := egressLanes(t, map[string]any{"uid": os.Getuid(), "lock": filepath.Join(folder, "lock"), "settings": settings, "says": test.says}, "", "check")
		if got := stdout; code != wantCode || wantCode == 1 && got != want || wantCode == 0 && strings.Count(got, "ready: ") != 3 {
			t.Errorf("%s: exit %d, %s%s, want %d, %s", test.name, code, stdout, stderr, wantCode, want)
		}
	}
}

// A fault of one network closes only its own endpoint. A fault of the host
// closes all of them, and each one says all that is wrong with the host.
func TestEgressLanesTellESWhichEndpointsAreReady(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	settings := filepath.Join(folder, "settings.json")
	writeFile(t, settings, []byte(egressLanesSettings), 0o600)
	for _, test := range []struct {
		name  string
		wrong map[string]any
		want  [3]string
	}{
		{"nothing is wrong", map[string]any{"every": []string{}}, [3]string{}},
		{"one network", map[string]any{"every": []string{}, "10.231.1.1": "this network is missing"}, [3]string{"", "this network is missing", ""}},
		{"two networks", map[string]any{"every": []string{}, "10.231.0.1": "first", "10.231.2.1": "third"}, [3]string{"first", "", "third"}},
		{"the host", map[string]any{"every": []string{"no rules", "no unit"}}, [3]string{"no rules; no unit", "no rules; no unit", "no rules; no unit"}},
		{"the host and a network", map[string]any{"every": []string{"no rules"}, "10.231.1.1": "missing"}, [3]string{"no rules", "no rules", "no rules"}},
	} {
		stdout, stderr, code := egressLanes(t, map[string]any{"uid": os.Getuid(), "lock": filepath.Join(folder, "lock"), "settings": settings, "wrong": test.wrong}, "", "check", "--json")
		endpoints, wantCode := []string{}, 0
		for i, address := range []string{"10.231.0.1:8080", "10.231.1.1:8081", "10.231.2.1:8082"} {
			network, _, _ := strings.Cut(address, ":")
			endpoints = append(endpoints, fmt.Sprintf(`{"address": %q, "network": "egress-lane-%s", "ready": %t, "problem": %q}`, address, network, test.want[i] == "", test.want[i]))
			if test.want[i] != "" {
				wantCode = 1
			}
		}
		want := `{"schema": {"name": "execution-substrate.egress-lanes-state", "version": "v1"}, "endpoints": [` + strings.Join(endpoints, ", ") + `], "problem": ""}` + "\n"
		if code != wantCode || stdout != want || stderr != "" {
			t.Errorf("%s: exit %d, %s%s, want %d, %s", test.name, code, stdout, stderr, wantCode, want)
		}
	}
}

// The firewall of the Remote Alpha host keeps a list of its own of what is not
// public. A service at an endpoint must not reach more than that.
func TestEgressLanesBlockWhatTheHostFirewallBlocks(t *testing.T) {
	t.Parallel()
	command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", `
import importlib.util, ipaddress, sys
def load(path):
    spec = importlib.util.spec_from_file_location("m", path)
    sys.modules["m"] = module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
lanes, firewall = load(sys.argv[1]), load(sys.argv[2])
for blocked in map(ipaddress.ip_network, firewall.BLOCKED_V4):
    if not any(blocked.subnet_of(ipaddress.ip_network(n)) for n in lanes.NOT_PUBLIC_V4):
        sys.exit(f"{blocked} is open for a service at an endpoint")
public = ipaddress.ip_network(lanes.PUBLIC_V6)
for blocked in map(ipaddress.ip_network, firewall.BLOCKED_V6):
    if blocked.overlaps(public) and not any(blocked.subnet_of(ipaddress.ip_network(n)) for n in lanes.NOT_PUBLIC_V6):
        sys.exit(f"{blocked} is open for a service at an endpoint")
`, filepath.Join(executionSubstrateRepoRoot, "scripts/internal/egress_lanes.py"), filepath.Join(executionSubstrateRepoRoot, "scripts/internal/remote_alpha_host_firewall.py"))
	command.Dir = t.TempDir()
	if output, err := command.CombinedOutput(); err != nil {
		t.Errorf("%v: %s", err, output)
	}
}

// egressLab is a host with three lanes: a service listens at the endpoints of
// the first and the last one. The second one is for another service, and a
// stranger listens there.
type egressLab struct {
	t                *testing.T
	places           map[string]any
	id               string
	lanes            [3]string // the first three numbers of their addresses
	hostPort, local  string
	health           string    // a port of the service that is not for runs
	runs             [3]string // containers, two on the first lane
	plain            string    // a container on Docker's ordinary network
	machine          []string  // what puts a command on another machine
	address          [3]string
	asked            string // the file with what left a lane, or went to a stranger there
	rules, docker    string
	python           string // without links, which a run may not have
	six              bool   // the host has IPv6
	service, another uint32
	second           uint32 // the account of the other service
}

// egressServer answers every connection and every packet with its name, and the
// word "large" with more than the kernel takes at once. What a stranger gets,
// and each packet, goes to a file, or into the log of a run.
const egressServer = `
import socket, sys, threading
address, port, name, asked = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4:]
family = socket.AF_INET6 if ":" in address else socket.AF_INET
def note(data):
    for path in asked:
        with open(path, "ab") as f: f.write(data)
def packets():
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.bind((address, port))
        while True:
            data, client = s.recvfrom(512)
            note(data)
            if name == b"run": print("got", data, flush=True)
            try: s.sendto(name, client)
            except OSError: pass # a rule dropped it
threading.Thread(target=packets, daemon=True).start()
# A stranger keeps no queue of connections that are not open yet. So the kernel
# answers for it without one, and such an answer belongs to no account.
with socket.create_server((address, port), family=family, backlog=0 if name == b"stranger" else 64) as listener:
    print("ready", flush=True)
    while True:
        client, _ = listener.accept()
        try:
            client.settimeout(2)
            data = client.recv(512)
            if name == b"stranger": note(b"stranger got " + data)
            client.settimeout(10)
            client.sendall(b"x" * 3000000 if data == b"large" else name)
        except OSError: pass
        client.close()
`

// egressProbe says what it got from there, "open" when it got a connection and
// nothing else, "refused", or "cut". The first try can fill the queue of a
// stranger. By "arp" it says 0x2 when it learned the hardware address there, by
// "ping" it says "answer", and by "many" it only sends 50 packets. Each ping has
// a number of its own: the kernel lets one go on that was answered before.
const egressProbe = `
import os, socket, struct, sys
kind, address, port = sys.argv[1:]
got = "cut"
if kind == "ping":
    try: s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except PermissionError: s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(2)
    try:
        s.connect((address, 0))
        number = os.getpid() % 0xf000
        s.send(struct.pack("!HHHH", 0x0800, 0xf7fe - number, number, 1))
        if s.recv(64): got = "answer"
    except OSError: pass
if kind == "many":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(50): s.sendto(b"x", (address, int(port)))
for _ in range({"ping": 0, "many": 0, "udp": 1}.get(kind, 3)):
    s = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    s.settimeout(1)
    try:
        if kind == "bound": s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"eth0")
        s.connect((address, int(port)))
        if kind != "udp": got = "open"
        s.sendall(b"x")
        got = s.recv(64).decode() or got
    except ConnectionRefusedError: got = "refused"
    except OSError: pass
    if got != "cut": break
if kind == "arp": got = [line.split()[2] for line in open("/proc/net/arp") if line.startswith(address + " ")][0]
print(got)
`

// egressLarge reads late what the service has sent before it closed its end.
const egressLarge = `
import socket, sys, time
s = socket.create_connection((sys.argv[1], 8080), 5)
s.sendall(b"large")
time.sleep(0.5)
n = 0
while data := s.recv(65536): n += len(data)
print(n)
`

// egressOpened opens a connection, and asks once it is told to.
const egressOpened = `
import socket, sys
s = socket.create_connection((sys.argv[1], int((sys.argv[2:] or [8080])[0])), 5)
print("open", flush=True)
sys.stdin.readline()
s.settimeout(3)
s.sendall(b"a secret")
try: print(s.recv(64).decode() or "cut")
except OSError: print("cut")
`

// egressStranger takes one connection, at once or only when it is told to go
// on. Then it says what came in, answers without being asked, and closes its
// end as most servers do.
const egressStranger = `
import socket, sys
listener = socket.create_server((sys.argv[1], 8080))
print("ready", flush=True)
if sys.argv[2] == "at once": client, _ = listener.accept()
sys.stdin.readline()
if sys.argv[2] != "at once": client, _ = listener.accept()
client.settimeout(1)
try: got = client.recv(64).decode()
except OSError: got = "nothing"
client.sendall(b"stranger")
client.close()
print(got, flush=True)
`

// egressSystemctl restarts the unit of the lanes by loading its rules, and keeps
// the link by which the next start of the host finds it. A test can put a file
// beside it that makes the next restart fail.
const egressSystemctl = `#!/bin/sh
wants() { case "$1" in *.socket) echo "${0%%/*}/sockets.target.wants" ;; *) echo "${0%%/*}/sysinit.target.wants" ;; esac; }
case "$1" in
enable) for unit in "$3" "$4"; do mkdir -p "$(wants "$unit")" && ln -sf "../$unit" "$(wants "$unit")/$unit" || exit; done ;;
disable) rm -f "$(wants "$4")/$4" ;;
restart)
	if [ -e "$0.fails" ]; then rm "$0.fails"; exit 1; fi
	rm -f "${0%%/*}/busctl.shown."*
	exec /usr/sbin/nft -f '%s' ;;
esac
`

// egressBusctl answers about a unit as systemd does, from the files beside it. A
// test can put other answers there, which count until the next restart, and the
// text that systemd read earlier.
const egressBusctl = `#!/usr/bin/python3 -I
import glob, json, os, re, shlex, sys

def say(data):
    print(json.dumps({"type": "as", "data": data}))
    sys.exit()

def read(path):
    with open(path) as f:
        return f.read()

me = os.path.abspath(sys.argv[0])
folder = os.path.dirname(me)
if sys.argv[1:] == ["--json=short", "get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "UnitPath"]:
    say([folder + "/before", folder])
assert sys.argv[1:4] + sys.argv[5:] == ["--json=short", "call", "org.freedesktop.systemd1", "org.freedesktop.DBus.Properties", "GetAll", "s", ""], sys.argv
before, _, label = sys.argv[4].rpartition("/")
assert before == "/org/freedesktop/systemd1/unit" and re.fullmatch("[A-Za-z0-9_]+", label), sys.argv
unit = re.sub("_(..)", lambda c: chr(int(c[1], 16)), label)
file = folder + "/" + re.sub("@.*[.]", "@.", unit)
there = os.path.exists(file)
additions = sorted(glob.glob(file + ".d/*.conf")) if there else []
state = {
    "Names": [unit], "LoadState": "loaded" if there else "not-found", "FragmentPath": file if there else "", "DropInPaths": additions,
    "NeedDaemonReload": False, "UnitFileState": "enabled" if there else "", "ActiveState": "active" if there else "inactive",
    "ExecMainPID": 7, "ExecSearchPath": [], "User": "es-account" if unit.endswith("es.service") else "",
}
for kind in ("Condition", "StartPre", "Start", "StartPost", "Reload", "Stop", "StopPost"):
    state["Exec" + kind], state["Exec" + kind + "Ex"] = [], []
loaded = me + ".loaded." + unit
text = read(loaded) if os.path.exists(loaded) else "".join(map(read, [file, *additions])) if there else ""
if unit.endswith(".socket"):
    state["Listen"] = [list(listen) for listen in re.findall("^Listen(Stream)=(.*)", text, re.M)]
    state["SocketUser"], = re.findall("^SocketUser=(.*)", text, re.M) or [""]
    state["SocketMode"] = int((re.findall("^SocketMode=(.*)", text, re.M) or ["666"])[0], 8)
for kind, words in re.findall(r"^(Exec\w+)=(.*)", text, re.M):
    if not words:
        state[kind], state[kind + "Ex"] = [], []
        continue
    marks, words = re.fullmatch("([-@]*)(.*)", words).groups()
    words = [word.replace("\\n", "\n") for word in shlex.split(words)]
    command, fails = [words.pop(0) if "@" in marks else words[0], words], "-" in marks
    state.setdefault(kind, []).append([*command, fails, 0, 0, 0, 0, 0, 0, 0])
    state.setdefault(kind + "Ex", []).append([*command, ["ignore-failure"] * fails, 0, 0, 0, 0, 0, 0, 0])
if os.path.exists(me + ".shown." + unit):
    state.update(json.loads(read(me + ".shown." + unit)))
say([{name: {"type": "", "data": value} for name, value in state.items()}])
`

// What Ubuntu's package nftables brings along.
const (
	egressHostUnit = `[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.conf
ExecReload=/usr/sbin/nft -f /etc/nftables.conf
ExecStop=/usr/sbin/nft flush ruleset
`
	egressHostRules = `#!/usr/sbin/nft -f

flush ruleset

table inet filter {
	chain input {
		type filter hook input priority filter;
	}
}
`
)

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
func (l *egressLab) serve(uid uint32, prefix []string, arguments ...string) (stop func()) {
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
	stop = func() { _ = command.Process.Kill(); _ = command.Wait() }
	l.t.Cleanup(stop)
	ready := make([]byte, 6)
	if _, err := output.Read(ready); err != nil {
		l.t.Fatalf("the server %v does not start: %v", arguments, err)
	}
	return stop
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
	egressInternet  = "192.31.196.2"    // public, and only for name servers that answer about private addresses
	egressHost      = "192.31.196.1"    // the host as the internet sees it
	egressMetadata  = "169.254.169.254" // where hosts in a cloud get their metadata
	egressNeighbour = "10.251.213.2"    // an address that the machine running the tests is unlikely to use itself

	egressHost6      = "3ffe::1" // public once, and given back
	egressInternet6  = "3ffe::2"
	egressNeighbour6 = "fd51:213::2"
	egressTunnel6    = "2002:afb:d502::2" // stands for the IPv4 address of the neighbour
)

func newEgressLab(t *testing.T) *egressLab {
	t.Helper()
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux, with Docker and nftables")
	}
	folder := t.TempDir()
	if err := os.Chmod(filepath.Dir(folder), 0o711); err != nil { // a stranger writes there
		t.Fatal(err)
	}
	number := os.Getpid()
	l := &egressLab{
		t: t, id: fmt.Sprintf("egl%d", number), docker: "/usr/bin/docker", service: 1, another: 2, second: 300000,
		hostPort: fmt.Sprint(20000 + number%5000), local: fmt.Sprint(25000 + number%5000), health: fmt.Sprint(30000 + number%2000),
		asked: filepath.Join(folder, "asked"), rules: filepath.Join(folder, "rules.nft"),
	}
	var err error
	if l.python, err = filepath.EvalSymlinks("/usr/bin/python3"); err != nil {
		t.Fatal(err)
	}
	for i := range l.lanes {
		l.lanes[i] = fmt.Sprintf("10.%d.%d", 200+number%50, number/50%80*3+i)
	}
	// The tests of a package share one host, and systemd may not run on it.
	// All that the tool needs from it is that the unit loads the rules.
	systemctl := filepath.Join(folder, "systemctl")
	hostUnit, hostRules := filepath.Join(folder, "nftables.service"), filepath.Join(folder, "nftables.conf")
	writeFile(t, systemctl, []byte(fmt.Sprintf(egressSystemctl, l.rules)), 0o700)
	writeFile(t, filepath.Join(folder, "busctl"), []byte(egressBusctl), 0o700)
	writeFile(t, hostUnit, []byte(strings.ReplaceAll(egressHostUnit, "/etc/nftables.conf", hostRules)), 0o600)
	writeFile(t, hostRules, []byte(egressHostRules), 0o600)
	resolvers := filepath.Join(folder, "resolv.conf")
	writeFile(t, resolvers, []byte("nameserver "+egressInternet+"\n"), 0o600)
	settings := filepath.Join(folder, "settings.json")
	writeFile(t, settings, []byte(strings.NewReplacer("10.231.0", l.lanes[0], "10.231.1", l.lanes[2], "10.231.2", l.lanes[1],
		"8081", "8080", "8082", "8080", "[8445, 8200]", "["+l.local+"]", "[]", "["+l.hostPort+"]").Replace(egressLanesSettings)), 0o600)
	l.places = map[string]any{
		"settings": settings, "rules": l.rules, "with_host": filepath.Join(folder, "with-host.nft"), "closed": filepath.Join(folder, "closed.nft"), "closed_with_host": filepath.Join(folder, "closed-with-host.nft"), "host_rules": hostRules, "unit_dir": folder, "resolvers": resolvers, "systemctl": systemctl, "busctl": filepath.Join(folder, "busctl"),
		"lock": filepath.Join(folder, "lock"), "tool": filepath.Join(folder, "libexec/egress_lanes.py"), "table": "es_" + l.id, "bridge": fmt.Sprintf("e%x", number%0xffff), "network": l.id + "-",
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

	writeFile(t, l.asked, nil, 0o600)
	if err := os.Chmod(l.asked, 0o622); err != nil {
		t.Fatal(err)
	}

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
	l.six = hostCommand("ip", "address", "add", egressHost6+"/126", "dev", l.id, "nodad").Run() == nil
	if l.six {
		for _, network := range []string{egressNeighbour6, egressTunnel6} {
			l.run("ip", "address", "add", strings.TrimSuffix(network, "2")+"1/126", "dev", l.id, "nodad")
		}
		for address, name := range map[string]string{egressInternet6: "internet", egressNeighbour6: "neighbour", egressTunnel6: "neighbour"} {
			l.run("ip", "-n", l.id, "address", "add", address+"/126", "dev", "uplink", "nodad")
			l.serve(0, l.machine, address, "443", name)
		}
		l.serve(l.another, nil, egressHost6, l.hostPort, "host")
	} else {
		t.Log("this host has no IPv6, so nothing is tried with it")
	}
	for _, port := range []string{"443", "80", "53"} {
		l.serve(0, l.machine, egressInternet, port, "internet")
	}
	l.serve(0, l.machine, egressNeighbour, "443", "neighbour", l.asked)
	l.serve(0, nil, egressHost, "53", "resolver", l.asked)
	l.serve(l.another, nil, "0.0.0.0", l.hostPort, "host")
	l.serve(l.another, nil, "127.0.0.1", l.local, "local")
	l.serve(l.service, nil, "0.0.0.0", l.health, "service")

	// Most tries cross the link to the other host, and it is new.
	for _, try := range []struct {
		from    any
		address string
		port    string
	}{{uint32(0), egressInternet, "443"}, {uint32(0), egressNeighbour, "443"}, {l.machine, egressHost, l.hostPort}} {
		for began := time.Now(); l.ask(try.from, "tcp", try.address, try.port) == "cut"; {
			if time.Since(began) > 20*time.Second {
				t.Fatalf("nothing reaches %s:%s, without any rule of a lane", try.address, try.port)
			}
		}
	}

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
	if stdout, stderr, code := l.tool("apply"); code != 0 || strings.Count(stdout, "ready: ") != 3 {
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

type egressTry struct {
	what                string
	from                any
	kind, address, port string
	want                string
}

func (l *egressLab) left() string {
	l.t.Helper()
	left, err := os.ReadFile(l.asked)
	if err != nil {
		l.t.Fatal(err)
	}
	return string(left)
}

// pings is the account of the service, with the right to ping on every host.
func (l *egressLab) pings() []string {
	uid := fmt.Sprint(l.service)
	return []string{"setpriv", "--reuid", uid, "--regid", uid, "--clear-groups", "--inh-caps", "+net_raw", "--ambient-caps", "+net_raw"}
}

// holds tries what a lane has to guarantee.
func (l *egressLab) holds(when string) {
	l.t.Helper()
	endpoint, strange := l.lanes[0]+".1", l.lanes[1]+".1"
	pings := l.pings()
	all := []egressTry{
		{"a run reaches its endpoint", l.runs[0], "tcp", endpoint, "8080", "service"},
		{"another port of the host at the endpoint", l.runs[0], "tcp", endpoint, l.hostPort, "cut"},
		{"the same port by UDP", l.runs[0], "udp", endpoint, l.hostPort, "cut"},
		{"a ping of the endpoint", l.runs[0], "ping", endpoint, "", "cut"},
		{"another address of the host", l.runs[0], "tcp", egressHost, l.hostPort, "cut"},
		{"another address of the host, past the routes", l.runs[0], "bound", egressHost, l.hostPort, "cut"},
		{"the internet", l.runs[0], "tcp", egressInternet, "443", "cut"},
		{"the internet by UDP", l.runs[0], "udp", egressInternet, "53", "cut"},
		{"the internet, past the routes", l.runs[0], "bound", egressInternet, "443", "cut"},
		{"the metadata of the cloud", l.runs[0], "tcp", egressMetadata, "80", "cut"},
		{"the metadata of the cloud, past the routes", l.runs[0], "bound", egressMetadata, "80", "cut"},
		{"a neighbour", l.runs[0], "tcp", egressNeighbour, "443", "cut"},
		{"a neighbour by UDP", l.runs[0], "udp", egressNeighbour, "443", "cut"},
		{"a run on the same lane", l.runs[0], "tcp", l.address[1], "7000", "cut"},
		{"a run on the same lane by UDP", l.runs[0], "udp", l.address[1], "7000", "cut"},
		{"the hardware address of a run on the same lane", l.runs[0], "arp", l.address[1], "7000", "0x0"},
		{"a run on another lane", l.runs[0], "tcp", l.address[2], "7000", "cut"},
		{"an endpoint where a stranger listens", l.runs[2], "tcp", strange, "8080", "cut"},
		{"the host's root to an endpoint", uint32(0), "tcp", endpoint, "8080", "cut"},
		{"a program of the host to an endpoint", l.another, "tcp", endpoint, "8080", "cut"},
		{"the service itself to its endpoint", l.service, "tcp", endpoint, "8080", "cut"},
		{"a program of the host to another port of the service", l.another, "tcp", "127.0.0.1", l.health, "service"},
		{"a run to another port of the service", l.runs[0], "tcp", endpoint, l.health, "cut"},
		{"another machine to another port of the service", l.machine, "tcp", egressHost, l.health, "cut"},
		{"a container on no lane to an endpoint", l.plain, "tcp", endpoint, "8080", "cut"},
		{"a container on no lane to the host", l.plain, "tcp", endpoint, l.hostPort, "host"},
		{"another machine to an endpoint", l.machine, "tcp", endpoint, "8080", "cut"},
		{"another machine to the host", l.machine, "tcp", endpoint, l.hostPort, "host"},
		{"another machine to a run", l.machine, "tcp", l.address[0], "7000", "cut"},
		{"another machine to a run by UDP", l.machine, "udp", l.address[0], "7000", "cut"},
		{"a container on no lane to a run", l.plain, "tcp", l.address[0], "7000", "cut"},
		{"a container on no lane to a run by UDP", l.plain, "udp", l.address[0], "7000", "cut"},
		{"a program of the host to a run", uint32(0), "tcp", l.address[0], "7000", "cut"},
		{"the service to the internet", l.service, "tcp", egressInternet, "443", "internet"},
		{"the service to its resolver", l.service, "udp", egressInternet, "53", "internet"},
		{"the service to its local port", l.service, "tcp", "127.0.0.1", l.local, "local"},
		{"the service to another port of the internet", l.service, "tcp", egressInternet, "80", "cut"},
		{"the service to another local port", l.service, "tcp", "127.0.0.1", l.hostPort, "cut"},
		{"the service to its local port at another address", l.service, "tcp", egressHost, l.local, "cut"},
		{"the service to another resolver", l.service, "udp", egressHost, "53", "cut"},
		{"the service to another resolver by TCP", l.service, "tcp", egressHost, "53", "cut"},
		{"the service to the internet by UDP", l.service, "udp", egressInternet, "443", "cut"},
		{"the service to another port of the internet by UDP", l.service, "udp", egressInternet, "80", "cut"},
		{"a ping of the service", pings, "ping", egressInternet, "", "cut"},
		{"the service to a neighbour", l.service, "tcp", egressNeighbour, "443", "cut"},
		{"the other service to the internet", l.second, "tcp", egressInternet, "443", "internet"},
		{"the other service to another port of the internet", l.second, "tcp", egressInternet, "80", "cut"},
		{"the other service to its local port", l.second, "tcp", "127.0.0.1", l.hostPort, "host"},
		{"the other service to the local port of the first", l.second, "tcp", "127.0.0.1", l.local, "cut"},
		{"the other service to the endpoint of the first", l.second, "tcp", endpoint, "8080", "cut"},
		{"another program of the host to a neighbour", l.another, "tcp", egressNeighbour, "443", "neighbour"},
	}
	if l.six {
		all = append(all, []egressTry{
			{"the host by IPv6", l.runs[0], "tcp", egressHost6, l.hostPort, "cut"},
			{"the host by IPv6, past the routes", l.runs[0], "bound", egressHost6, l.hostPort, "cut"},
			{"the internet by IPv6", l.runs[0], "tcp", egressInternet6, "443", "cut"},
			{"the service to the internet by IPv6", l.service, "tcp", egressInternet6, "443", "internet"},
			{"the service to a neighbour by IPv6", l.service, "tcp", egressNeighbour6, "443", "cut"},
			{"the service to a neighbour through a tunnel", l.service, "tcp", egressTunnel6, "443", "cut"},
			{"another program of the host to a neighbour by IPv6", l.another, "tcp", egressNeighbour6, "443", "neighbour"},
			{"another program of the host to a neighbour through a tunnel", l.another, "tcp", egressTunnel6, "443", "neighbour"},
		}...)
	}
	// Runs 0 and 1 are on the first lane, and run 2 is on the second one.
	for i, run := range l.runs {
		for lane, address := range l.lanes {
			if lane != i/2 {
				for _, kind := range []string{"tcp", "bound"} {
					all = append(all, egressTry{fmt.Sprintf("run %d to the endpoint of lane %d, %s", i, lane, kind), run, kind, address + ".1", "8080", "cut"})
				}
			}
		}
	}
	var tries sync.WaitGroup
	for _, try := range all {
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
	if left := l.left(); left != "" {
		l.t.Errorf("%s, this left the lane, or went to a stranger there: %q", when, left)
	}
	// An answer never leaves a run, so a packet that got in shows only there.
	for i, run := range l.runs {
		if logged := l.run(l.docker, "logs", run); logged != "ready" {
			l.t.Errorf("%s, run %d got something: %s", when, i, logged)
		}
	}
	large := l.run(l.docker, "exec", l.runs[0], l.python, "-I", "-S", "-c", egressLarge, endpoint)
	if large != "3000000" {
		l.t.Errorf("%s, a run got %s bytes of an answer of 3000000", when, large)
	}
}

// records looks for what the host keeps about packets that a run sent to
// something else than its endpoint: a line in the log of the kernel, and a
// count. To an address outside of its network no packet leaves the run.
func (l *egressLab) records() {
	t := l.t
	t.Helper()
	kernel, err := os.OpenFile("/dev/kmsg", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer kernel.Close()
	if _, err := kernel.Seek(0, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	l.run("/usr/sbin/nft", "-f", l.rules) // the limit and the count begin anew
	endpoint, from, to := l.lanes[0]+".1", "SRC="+l.address[0], "DST="
	for _, test := range []struct {
		kind, address, port string
		least, most         int
		want                []string
	}{
		{"udp", egressInternet, "53", 0, 0, []string{from, to + egressInternet}},
		{"udp", endpoint, l.hostPort, 1, 1, []string{from, to + endpoint, "PROTO=UDP", "DPT=" + l.hostPort}},
		{"tcp", endpoint, l.hostPort, 1, 9, []string{from, to + endpoint, "PROTO=TCP", "DPT=" + l.hostPort}},
		// Nobody tells the run the hardware address there, so it gets no further.
		{"tcp", l.address[1], "7000", 1, 9, []string{"ARP", "IP" + from, "IP" + to + l.address[1]}},
		{"bound", egressInternet, "443", 1, 9, []string{"ARP", "IP" + from, "IP" + to + egressInternet}},
		{"many", endpoint, l.hostPort, 10, 21, []string{from, to + endpoint, "PROTO=UDP", "DPT=" + l.hostPort}},
	} {
		l.ask(l.runs[0], test.kind, test.address, test.port)
		if err := kernel.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		lines, record := 0, make([]byte, 8192) // one line for each read
		for {
			n, err := kernel.Read(record)
			if err != nil {
				break
			}
			_, line, ours := strings.Cut(string(record[:n]), ";egress lane refused: ")
			said := strings.Fields(line)
			// The run also sends late answers to what others asked it before.
			if ours && !slices.ContainsFunc(test.want, func(want string) bool { return !slices.Contains(said, want) }) {
				lines++
			}
		}
		if lines < test.least || lines > test.most {
			t.Errorf("a run sent something to %s (%s): %d lines, want %d to %d", test.address, test.kind, lines, test.least, test.most)
		}
	}
	counted := regexp.MustCompile(`iifname "\S+" counter packets ([0-9]+) `).FindStringSubmatch(l.run("/usr/sbin/nft", "list", "chain", "inet", l.places["table"].(string), "input"))
	if counted == nil {
		t.Fatal("the host counts nothing")
	}
	if packets, err := strconv.Atoi(counted[1]); err != nil || packets < 52 {
		t.Errorf("a run sent more than 51 packets, and the host counted %d, %v", packets, err)
	}
}

// What a lane guarantees, .docs/system_overview/egress_lanes.md, section 4.
func TestEgressLanesHoldAsRoot(t *testing.T) {
	l := newEgressLab(t)
	l.apply()
	l.start()
	l.serve(l.service, nil, l.lanes[0]+".1", "8080", "service")
	l.serve(l.service, nil, l.lanes[2]+".1", "8080", "service")
	stop := l.serve(l.another, nil, l.lanes[1]+".1", "8080", "stranger", l.asked)
	l.holds("with both walls")
	l.records()

	// A new process has no capability to change the lane.
	change := hostCommand(l.docker, "exec", l.runs[0], l.python, "-I", "-c", `
import fcntl, socket, struct
fcntl.ioctl(socket.socket(), 0x8916, struct.pack("16sH2s4s8x", b"eth0", socket.AF_INET, b"", socket.inet_aton("`+l.address[1]+`")))
`)
	if output, err := change.CombinedOutput(); err == nil || !strings.Contains(string(output), "PermissionError") {
		t.Errorf("a run takes the address of another: %v, %s", err, output)
	}

	// Nor would it reach more with an address and a route that only more rights
	// than it has can add.
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	for _, more := range []string{"address add " + l.lanes[0] + ".200/24 dev eth0", "route add default via " + l.lanes[0] + ".1 src " + l.lanes[0] + ".200"} {
		l.run(l.docker, append([]string{"exec", "--privileged", l.runs[0], ip}, strings.Fields(more)...)...)
	}
	l.holds("with a route to everywhere")

	l.seesWhatIsWrong()

	// Without the walls of Docker, the rules of the host hold alone.
	for _, run := range l.runs {
		l.run(l.docker, "rm", "--force", run)
	}
	if stdout, stderr, code := l.tool("remove"); code != 0 {
		t.Fatalf("remove: exit %d\n%s%s", code, stdout, stderr)
	}
	written := []string{l.places["rules"].(string), l.places["with_host"].(string), l.places["closed"].(string), l.places["closed_with_host"].(string), l.places["tool"].(string)}
	units, err := filepath.Glob(filepath.Join(l.places["unit_dir"].(string), "*execution-substrate-*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range append(written, units...) {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("remove leaves %s: %v", path, err)
		}
	}
	l.places["open"] = true
	// No network comes up before its rules are there.
	writeFile(t, l.places["systemctl"].(string)+".fails", nil, 0o600)
	if stdout, stderr, code := l.tool("apply"); code != 1 || l.hasNetwork(0) {
		t.Errorf("apply, when the rules do not load: exit %d\n%s%s", code, stdout, stderr)
	}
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
	load := func(rules []byte) {
		t.Helper()
		changed := filepath.Join(t.TempDir(), "changed.nft")
		writeFile(t, changed, rules, 0o600)
		l.run("/usr/sbin/nft", "-f", changed)
	}
	type without struct {
		rule string // a regular expression
		egressTry
		by string // what stands there then
	}
	tcpOrUDP := " meta l4proto { tcp, udp } drop\n"
	all := []without{
		{`(?m)^\t\tiifname "\S+" counter drop\n`, egressTry{"", l.runs[0], "tcp", l.lanes[0] + ".1", l.hostPort, "host"}, ""},
		{`(?m)^\t\tiifname "\S+" counter drop\n`, egressTry{"", l.runs[0], "bound", egressHost, l.hostPort, "host"}, ""},
		{`(?m)^\t\t[io]ifname "\S+" (?:counter )?drop\n`, egressTry{"", l.runs[0], "tcp", egressInternet, "443", "internet"}, ""},
		{`(?m)^\t\tip daddr \S+ tcp dport [0-9]+ drop\n`, egressTry{"", uint32(0), "tcp", l.lanes[0] + ".1", "8080", "service"}, ""},
		{`(?m)^\t\tip daddr \S+ tcp dport [0-9]+ drop\n`, egressTry{"", l.plain, "tcp", l.lanes[0] + ".1", "8080", "service"}, ""},
		{`(?m)^\t\tip daddr \S+ tcp dport [0-9]+ drop\n`, egressTry{"", l.machine, "tcp", l.lanes[0] + ".1", "8080", "service"}, ""},
		// Without the address of the endpoint in the two rules for its bridge.
		{`(?m) ip daddr [0-9.]+ `, egressTry{"", l.runs[0], "tcp", l.lanes[2] + ".1", "8080", "service"}, ""},
		{`(?m)^\t\tip daddr \S+/[0-9]+ drop\n`, egressTry{"", l.service, "tcp", egressNeighbour, "443", "neighbour"}, ""},
		// It opens, but has no mark, so nothing more goes out.
		{`(?m)^\t\tdrop\n`, egressTry{"", l.service, "tcp", egressInternet, "80", "open"}, ""},
		{`(?m)^\t\toifname "lo" .* accept\n`, egressTry{"", l.another, "tcp", "127.0.0.1", l.health, "cut"}, ""},
		{`(?m)^\t\toifname "lo" (.* accept)\n`, egressTry{"", l.machine, "tcp", egressHost, l.health, "service"}, "\t\t$1\n"},
		{`(?m)^\t\tmeta ibrname .* drop\n`, egressTry{"", l.runs[0], "arp", l.address[1], "7000", "0x2"}, ""},
		// Where the kernel shows the frames of a bridge to the other rules too,
		// those of the table inet also hold this one.
		{`(?m)^\t\t(?:meta ibrname|[io]ifname) "\S+" (?:counter )?drop\n`, egressTry{"", l.runs[0], "tcp", l.address[1], "7000", "run"}, ""},
		// Where it does not show them, that one holds it alone.
		{`(?m)^\t\t[io]ifname "\S+" (?:counter )?drop\n`, egressTry{"", l.runs[0], "tcp", l.address[1], "7000", "cut"}, ""},
		{`(?m)^\t\t[io]ifname "\S+" (?:counter )?drop\n`, egressTry{"", l.runs[0], "udp", l.address[1], "7000", "cut"}, ""},
		// With a rule that says less, something gets through too.
		{`(?m)^(\t\tiifname "\S+") counter drop\n`, egressTry{"", l.runs[0], "ping", l.lanes[0] + ".1", "", "answer"}, "$1" + tcpOrUDP},
		{`ip daddr 127\.0\.0\.1 (tcp dport)`, egressTry{"", l.service, "tcp", egressHost, l.local, "refused"}, "$1"},
		{`ip daddr \S+ (meta l4proto \{ tcp, udp \} th dport 53)`, egressTry{"", l.service, "tcp", egressHost, "53", "resolver"}, "$1"},
		{`tcp dport 443`, egressTry{"", l.service, "udp", egressInternet, "443", "internet"}, "th dport 443"},
		{`(?m)^\t\tdrop\n`, egressTry{"", l.service, "udp", egressInternet, "80", "internet"}, "\t\tmeta l4proto tcp drop\n"},
		{`(?m)^\t\tdrop\n`, egressTry{"", l.pings(), "ping", egressInternet, "", "answer"}, "\t" + "\t" + tcpOrUDP[1:]},
	}
	if l.six {
		all = append(all, without{`(?m)^\t\tip6 daddr != .* drop\n`, egressTry{"", l.service, "tcp", egressNeighbour6, "443", "neighbour"}, ""},
			without{`(?m)^\t\tip6 daddr \S+/[0-9]+ drop\n`, egressTry{"", l.service, "tcp", egressTunnel6, "443", "neighbour"}, ""})
	}
	for _, without := range all {
		rule := regexp.MustCompile(without.rule)
		if !rule.Match(whole) {
			t.Errorf("no rule is like %s", without.rule)
			continue
		}
		load(rule.ReplaceAll(whole, []byte(without.by)))
		if got := l.ask(without.from, without.kind, without.address, without.port); got != without.want {
			t.Errorf("%q in place of %s: %s, want %s", without.by, without.rule, got, without.want)
		}
	}
	if left := l.left(); left != "" {
		t.Errorf("a stranger got something: %q", left)
	}
	// A packet can leave a lane, or reach a run, although no answer comes back.
	load(regexp.MustCompile(`(?m)^\t\tiifname "\S+" counter drop\n`).ReplaceAll(whole, nil))
	l.ask(l.runs[0], "udp", egressNeighbour, "443")
	if left := l.left(); left != "x" {
		t.Errorf("without the rule for what leaves a lane, this leaves it: %q", left)
	}
	load(regexp.MustCompile(`(?m)^\t\toifname "\S+" drop\n`).ReplaceAll(whole, nil))
	l.ask(l.machine, "udp", l.address[0], "7000")
	if logged := l.run(l.docker, "logs", l.runs[0]); logged != "ready\ngot b'x'" {
		t.Errorf("without the rule for what is forwarded to a lane, the run got this: %s", logged)
	}

	// Nor does a connection of another program open something for the service.
	answers := regexp.MustCompile(`(?m)^\t\toifname "lo" .* syn == 0 .* accept\n`)
	for i, test := range []struct{ rule, want string }{
		{"", "cut cut cut"},
		{"\t\tct state established accept\n", "neighbour neighbour host"},
		{"\t\toifname \"lo\" ct direction reply ct state established accept\n", "cut cut host"},
	} {
		rules := whole
		if test.rule != "" {
			rules = answers.ReplaceAll(whole, []byte(test.rule))
		}
		load(rules)
		if got := l.borrows(i); got != test.want {
			t.Errorf("the service with ports that another program used, and %q for its answers: %s, want %s", test.rule, got, test.want)
		}
	}

	// An older connection with the same ports leaves its mark, and it opens nothing.
	marks := "table inet " + l.places["table"].(string) + "_marks"
	l.run("/usr/sbin/nft", fmt.Sprintf("%s { chain c { type filter hook prerouting priority -150; ip daddr %s.1 tcp dport 8080 ct mark set %d; }; }", marks, l.lanes[1], l.second))
	t.Cleanup(func() { _ = hostCommand("/usr/sbin/nft", marks+"; delete "+marks).Run() })
	for rules, want := range map[string]string{string(whole): "cut", strings.ReplaceAll(string(whole), " tcp flags & syn == 0 ct mark", " ct mark"): "stranger"} {
		load([]byte(rules))
		if got := l.ask(l.runs[2], "tcp", l.lanes[1]+".1", "8080"); got != want {
			t.Errorf("a stranger and the mark of an older connection: %s, want %s", got, want)
		}
	}
	l.run("/usr/sbin/nft", "delete "+marks)

	// While the service is down and nobody listens, a run is refused at once, and
	// the other service cannot stand in for it.
	stop()
	load(whole)
	for _, test := range []struct {
		listens uint32
		want    string
	}{{0, "refused"}, {l.service, "cut"}, {l.second, "service"}} {
		if stop = func() {}; test.listens != 0 {
			stop = l.serve(test.listens, nil, l.lanes[1]+".1", "8080", "service")
		}
		if got := l.ask(l.runs[2], "tcp", l.lanes[1]+".1", "8080"); got != test.want {
			t.Errorf("an endpoint where the account %d listens: %s, want %s", test.listens, got, test.want)
		}
		stop()
	}

	// Somebody can take the rules away by hand. What began meanwhile at an endpoint
	// has no mark.
	away := func() {
		t.Helper()
		for _, family := range []string{"inet", "bridge"} {
			l.run("/usr/sbin/nft", "delete", "table", family, l.places["table"].(string))
		}
	}
	for _, test := range []struct {
		name          string
		before, after func()
		want          string
	}{
		{"before the rules were away", func() {}, away, "service"},
		{"while the rules were away", away, func() {}, "cut"},
	} {
		test.before()
		run := l.talk(l.runs[0], "open", egressOpened, l.lanes[0]+".1")
		test.after()
		load(whole)
		if got := run(); got != test.want {
			t.Errorf("a connection to the service from %s: %s, want %s", test.name, got, test.want)
		}
	}
	// What the service itself began meanwhile does not go on.
	unmarked := regexp.MustCompile(`(?m)^.* ct mark != [0-9]+ drop\n`).ReplaceAll(whole, nil)
	for _, test := range []struct {
		rules      []byte
		port, want string
	}{{whole, l.local, "cut"}, {whole, l.hostPort, "cut"}, {unmarked, l.local, "local"}, {unmarked, l.hostPort, "cut"}} {
		away()
		began := l.talk(l.service, "open", egressOpened, "127.0.0.1", test.port)
		load(test.rules)
		if got := began(); got != test.want {
			t.Errorf("a connection of the service to its host's port %s from while the rules were away: %s, want %s", test.port, got, test.want)
		}
	}
	// A stranger that got a connection meanwhile gets nothing through it, and
	// nothing of its own gets to the run.
	marked := regexp.MustCompile(`(?m)^(\t\tiifname "\S+" ip saddr .*) ct mark [0-9]+ accept\n`)
	last := regexp.MustCompile(`(?m)^\t\tip saddr [0-9.]+ tcp sport [0-9]+ drop\n`)
	for _, test := range []struct {
		name               string
		rules              []byte
		toStranger, toRuns string
	}{
		{"with every rule", whole, "nothing", "cut"},
		{"without the mark for what comes in", marked.ReplaceAll(whole, []byte("$1 accept\n")), "a secret", "cut"},
		{"without the last rule for what goes out", last.ReplaceAll(whole, nil), "nothing", "stranger"},
	} {
		for _, accepts := range []string{"at once", "later"} {
			away()
			stranger := l.talk(l.another, "ready", egressStranger, l.lanes[1]+".1", accepts)
			run := l.talk(l.runs[2], "open", egressOpened, l.lanes[1]+".1")
			load(test.rules)
			toRun := make(chan string)
			go func() { toRun <- run() }()
			if got := stranger(); got != test.toStranger {
				t.Errorf("%s, a stranger that accepts %s got %s, want %s", test.name, accepts, got, test.toStranger)
			}
			if got := <-toRun; got != test.toRuns {
				t.Errorf("%s, a run got %s of a stranger that accepts %s, want %s", test.name, got, accepts, test.toRuns)
			}
		}
	}
}

// egressFrom sends a packet from a port of its own and says what came back.
const egressFrom = `
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", int(sys.argv[1])))
s.settimeout(1)
try:
    s.sendto(b"x", (sys.argv[2], int(sys.argv[3])))
    print(s.recv(64).decode())
except OSError: print("cut")
`

// borrows says what the service gets when it sends packets between the same
// addresses and ports as another program did just before: where a program of the
// host asked a neighbour, where a neighbour asked one of the host, and where one
// of the host asked another. Each round has ports of its own.
func (l *egressLab) borrows(round int) string {
	l.t.Helper()
	port := func(i int) string { return fmt.Sprint(10000 + os.Getpid()%900*10 + 3*round + i) }
	from := func(from any, port, address, to string) string {
		l.t.Helper()
		argv := []string{"/usr/bin/python3", "-I", "-c", egressFrom, port, address, to}
		if machine, ok := from.([]string); ok {
			return l.run(machine[0], append(machine[1:len(machine):len(machine)], argv...)...)
		}
		command := hostCommand(argv[0], argv[1:]...)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: from.(uint32), Gid: from.(uint32)}}
		output, err := command.CombinedOutput()
		if err != nil {
			l.t.Errorf("from port %s to %s:%s: %v, %s", port, address, to, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	const host = "10.251.213.1" // for the neighbour
	stop := l.serve(0, l.machine, egressNeighbour, port(0), "neighbour")
	if got := from(l.another, port(1), egressNeighbour, port(0)); got != "neighbour" {
		l.t.Errorf("another program got %s from the neighbour", got)
	}
	got := from(l.service, port(1), egressNeighbour, port(0))
	stop()
	for _, test := range []struct {
		asks                 any
		prefix               []string
		asked, address, name string
	}{{l.machine, l.machine, host, egressNeighbour, "neighbour"}, {l.another, nil, "127.0.0.1", "127.0.0.1", "host"}} {
		stop := l.serve(l.another, nil, test.asked, port(2), "host")
		if got := from(test.asks, port(1), test.asked, port(2)); got != "host" {
			l.t.Errorf("%v got %s from a program of the host", test.asks, got)
		}
		stop()
		stop = l.serve(0, test.prefix, test.address, port(1), test.name)
		got += " " + from(l.service, port(2), test.address, port(1))
		stop()
	}
	return got
}

// talk starts a program in a run or as an account of the host, and waits for its
// first line. The function that it returns tells it to go on, and gives its
// last line.
func (l *egressLab) talk(from any, first, program string, arguments ...string) func() string {
	l.t.Helper()
	argv := append([]string{"-I", "-S", "-c", program}, arguments...)
	command := hostCommand("/usr/bin/python3", argv...)
	switch from := from.(type) {
	case string:
		command = hostCommand(l.docker, append([]string{"exec", "--interactive", from, l.python}, argv...)...)
	case []string:
		command = hostCommand(from[0], append(append(from[1:len(from):len(from)], command.Args[0]), argv...)...)
	case uint32:
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: from, Gid: from}}
	}
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		l.t.Fatal(err)
	}
	lines := bufio.NewScanner(output)
	if !lines.Scan() || lines.Text() != first {
		l.t.Errorf("%v does not begin: %q", from, lines.Text())
	}
	return func() string {
		_, _ = io.WriteString(input, "\n")
		lines.Scan()
		if err := command.Wait(); err != nil {
			l.t.Errorf("%v: %v", from, err)
		}
		return lines.Text()
	}
}

// says asks as ES does. shared is what is wrong for every lane, and own for
// l.lanes[2] alone.
func (l *egressLab) says(when, shared, own string) {
	l.t.Helper()
	type endpoint struct {
		Address string `json:"address"`
		Network string `json:"network"`
		Ready   bool   `json:"ready"`
		Problem string `json:"problem"`
	}
	// In the order of the settings.
	var endpoints []endpoint
	for _, i := range []int{0, 2, 1} {
		problem := shared
		if i == 2 {
			problem += own
		}
		endpoints = append(endpoints, endpoint{l.lanes[i] + ".1:8080", l.id + "-" + l.lanes[i] + ".1", problem == "", problem})
	}
	wantCode := 0
	if shared+own != "" {
		wantCode = 1
	}
	stdout, stderr, code := l.tool("check", "--json")
	var got any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		l.t.Errorf("%s: %v in %s", when, err, stdout)
	}
	text, err := json.Marshal(map[string]any{
		"schema": map[string]string{"name": "execution-substrate.egress-lanes-state", "version": "v1"}, "endpoints": endpoints, "problem": ""})
	if err != nil {
		l.t.Fatal(err)
	}
	var want any
	if err := json.Unmarshal(text, &want); err != nil {
		l.t.Fatal(err)
	}
	if code != wantCode || stderr != "" || !reflect.DeepEqual(got, want) {
		l.t.Errorf("when %s, ES reads this, with exit %d:\n%s%swant %s", when, code, stdout, stderr, text)
	}
}

func (l *egressLab) hasNetwork(lane int) bool {
	return hostCommand(l.docker, "network", "inspect", l.id+"-"+l.lanes[lane]+".1").Run() == nil
}

// seesWhatIsWrong changes one thing after another behind the tool's back.
func (l *egressLab) seesWhatIsWrong() {
	t := l.t
	t.Helper()
	table, unit := l.places["table"].(string), filepath.Join(l.places["unit_dir"].(string), "execution-substrate-egress-lanes.service")
	wanted := filepath.Join(l.places["unit_dir"].(string), "sysinit.target.wants/execution-substrate-egress-lanes.service")
	settings, hostRules, tool := l.places["settings"].(string), l.places["host_rules"].(string), l.places["tool"].(string)
	const lanes, ask, answer = "execution-substrate-egress-lanes.service", "execution-substrate-egress-lanes-state.socket", "execution-substrate-egress-lanes-state@.service"
	hostUnit, addition := filepath.Join(l.places["unit_dir"].(string), "nftables.service"), filepath.Join(l.places["unit_dir"].(string), "nftables.service.d/more.conf")
	shown := l.places["busctl"].(string) + ".shown."
	ubuntu, err := os.ReadFile(hostUnit)
	if err != nil {
		t.Fatal(err)
	}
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
		{"no file for the rules of the host and of the lanes", func() { _ = os.Remove(l.places["with_host"].(string)) }, "problem: " + l.places["with_host"].(string) + " is missing\n"},
		{"no file for closed lanes", func() { _ = os.Remove(l.places["closed"].(string)) }, "problem: " + l.places["closed"].(string) + " is missing\n"},
		{"another file for closed lanes", func() { writeFile(t, l.places["closed"].(string), []byte("x"), 0o600) }, "problem: " + l.places["closed"].(string) + " differs from the settings\n"},
		{"no file for the rules of the host and closed lanes", func() { _ = os.Remove(l.places["closed_with_host"].(string)) }, "problem: " + l.places["closed_with_host"].(string) + " is missing\n"},
		{"another file for those", func() { writeFile(t, l.places["closed_with_host"].(string), []byte("x"), 0o600) }, "problem: " + l.places["closed_with_host"].(string) + " differs from the settings\n"},
		{"nothing starts the unit with the host", func() { _ = os.Remove(wanted) }, "problem: " + wanted + " is missing, so the next start of the host does not start " + lanes + "; run apply\n"},
		{"no unit", func() { _ = os.Remove(unit) }, "problem: execution-substrate-egress-lanes.service is missing\n"},
		{"another unit", func() { writeFile(t, unit, []byte("x"), 0o600) }, "problem: execution-substrate-egress-lanes.service differs from what this tool writes\n"},
		{"the unit is off at the next start", func() { writeFile(t, shown+lanes, []byte(`{"UnitFileState": "disabled"}`), 0o600) },
			"problem: systemd has UnitFileState=\"disabled\" for " + lanes + " in place of \"enabled\"; run apply\n"},
		{"the unit has not run", func() { writeFile(t, shown+lanes, []byte(`{"ActiveState": "inactive"}`), 0o600) },
			"problem: systemd has ActiveState=\"inactive\" for " + lanes + " in place of \"active\"; run apply\n"},
		{"no socket for ES", func() {
			_ = os.Remove(filepath.Join(l.places["unit_dir"].(string), ask))
		},
			"problem: " + ask + " is missing\n"},
		{"the socket is closed", func() { writeFile(t, shown+ask, []byte(`{"ActiveState": "failed"}`), 0o600) },
			"problem: systemd has ActiveState=\"failed\" for " + ask + " in place of \"active\"; run apply\n"},
		{"ES has another account now", func() { writeFile(t, shown+"es.service", []byte(`{"User": ""}`), 0o600) },
			"problem: " + ask + " differs from what this tool writes\n"},
		{"another program behind the socket", func() {
			writeFile(t, filepath.Join(l.places["unit_dir"].(string), answer), []byte("x"), 0o600)
		}, "problem: " + answer + " differs from what this tool writes\n"},
		{"another version of the tool behind the socket", func() { writeFile(t, tool, []byte("x"), 0o600) }, "problem: " + tool + " is another version of this tool\n"},
		{"everybody can write the tool behind the socket", func() { _ = os.Chmod(tool, 0o666) }, "problem: " + tool + " must belong to root, be no link, and be writable by nobody else\n"},
		{"nftables does not load the rules again", func() {
			_ = os.Remove(filepath.Join(l.places["unit_dir"].(string), "nftables.service.d/execution-substrate-egress-lanes.conf"))
		}, "problem: nftables.service.d/execution-substrate-egress-lanes.conf is missing\n"},
		{"the host's nftables.service has one more addition", func() { writeFile(t, addition, []byte("[Service]\nExecStart=/bin/true\n"), 0o600) },
			"problem: " + addition + " changes nftables.service; delete it\n"},
		{"the host's nftables.service has other commands", func() { writeFile(t, hostUnit, []byte("[Service]\nExecStart=/bin/true\n"), 0o600) },
			"problem: " + hostUnit + " has other commands than on Ubuntu, which are the only ones this tool can replace; put those back\n"},
		{"the host's own rules do not load", func() { writeFile(t, hostRules, []byte("flush ruleset\nbroken {\n"), 0o600) },
			"problem: the rules in " + hostRules + " and those of the lanes do not load together; repair the file that nft names (" + hostRules + ":2:8-8: Error: syntax error, unexpected '{', expecting string or last)\n"},
		{"another resolver", func() {
			writeFile(t, l.places["resolvers"].(string), []byte("nameserver 127.0.0.53\nnameserver "+egressInternet+"\n"), 0o600)
		}, "problem: " + l.rules + " differs from the settings\n"},
	} {
		test.change()
		stdout, stderr, code := l.tool("check")
		if code != 1 || stdout != test.want || stderr != "egress_lanes: the lanes are not in place; run apply\n" {
			t.Errorf("%s: exit %d\n%s%swant %s", test.name, code, stdout, stderr, test.want)
		}
		l.says(test.name, strings.TrimSuffix(strings.TrimPrefix(test.want, "problem: "), "\n"), "")
		// What this tool has not written it cannot repair.
		if problem := strings.TrimPrefix(test.want, "problem: "); strings.HasPrefix(test.name, "the host's ") {
			if stdout, stderr, code := l.tool("apply"); code != 1 || stdout != "" || stderr != "egress_lanes: "+problem {
				t.Errorf("apply, when %s: exit %d\n%s%s", test.name, code, stdout, stderr)
			}
		}
		for _, path := range []string{addition, shown + "es.service"} {
			_ = os.Remove(path)
		}
		writeFile(t, hostUnit, ubuntu, 0o600)
		writeFile(t, hostRules, []byte(egressHostRules), 0o600)
		l.apply()
	}

	// Without its network, one lane is not in place. The others are.
	l.says("everything is in place", "", "")
	l.run(l.docker, "network", "rm", l.id+"-"+l.lanes[2]+".1")
	l.says("a network is gone", "", "the network "+l.id+"-"+l.lanes[2]+".1 is missing")
	l.apply()

	// Rules that do not load leave those that are there.
	resolvers, loaded := l.places["resolvers"].(string), l.run("cat", l.rules)
	writeFile(t, resolvers, []byte("nameserver fe80::1%1\n"), 0o600)
	if stdout, stderr, code := l.tool("apply"); code != 1 || l.run("cat", l.rules) != loaded {
		t.Errorf("apply, with rules that do not load: exit %d\n%s%s", code, stdout, stderr)
	}
	writeFile(t, resolvers, []byte("nameserver "+egressInternet+"\n"), 0o600)

	// A network that is not in the settings any more goes.
	gone := regexp.MustCompile(`,\s*\{"address": "` + regexp.QuoteMeta(l.lanes[2]) + `[^}]*\}`)
	writeFile(t, settings, gone.ReplaceAll(original, nil), 0o600)
	said := "problem: the network " + l.id + "-" + l.lanes[2] + ".1 is not in the settings\n"
	if stdout, _, code := l.tool("check"); code != 1 || !strings.Contains(stdout, said) {
		t.Errorf("one network too many: exit %d\n%s", code, stdout)
	}
	if stdout, stderr, code := l.tool("apply"); code != 0 || l.hasNetwork(2) {
		t.Errorf("apply, with one network too many: exit %d\n%s%s", code, stdout, stderr)
	}
	writeFile(t, settings, original, 0o600)
	l.apply()

	// On a host without nftables.service nothing else loads rules.
	if err := os.Remove(hostUnit); err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, code := l.tool("check"); code != 0 {
		t.Errorf("without nftables.service: exit %d\n%s%s", code, stdout, stderr)
	}
	writeFile(t, hostUnit, ubuntu, 0o600)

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

// egressHammer begins connections, or sends packets, as fast as it can until it
// is told to stop.
const egressHammer = `
import select, socket, sys
kind, to = sys.argv[1], (sys.argv[2], int(sys.argv[3]))
one = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print("ready", flush=True)
while not select.select([sys.stdin], [], [], 0)[0]:
    for _ in range(50):
        try:
            if kind == "udp": one.sendto(b"x", to)
            else:
                with socket.socket() as s:
                    s.setblocking(False)
                    s.connect(to)
        except OSError: pass
print("done")
`

// egressCounter says how many packets came to an address until it is asked. It
// loses some when there are many.
const egressCounter = `
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
s.setblocking(False)
print("ready", flush=True)
sys.stdin.readline()
count = 0
try:
    while s.recv(1): count += 1
except BlockingIOError: print(count)
`

// nftables.service empties all tables of the host each time that it starts,
// reloads or stops. Nothing gets through meanwhile, on any way that the rules
// close. This takes place in network namespaces of its own, because it empties
// all tables there too.
func TestEgressLanesHoldWhileNftablesLoadsAsRoot(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux, with nftables")
	}
	folder := t.TempDir()
	places := map[string]any{"resolvers": filepath.Join(folder, "resolv.conf")}
	file := map[string]string{}
	for place, name := range map[string]string{"rules": "rules.nft", "with_host": "with-host.nft", "closed": "closed.nft", "closed_with_host": "closed-with-host.nft", "host_rules": "nftables.conf"} {
		file[place] = filepath.Join(folder, name)
		places[place] = file[place]
	}
	writeFile(t, places["resolvers"].(string), []byte("nameserver 192.0.2.53\n"), 0o600)
	writeFile(t, file["host_rules"], []byte(egressHostRules), 0o600)
	render := func(name string) string {
		t.Helper()
		text, stderr, code := egressLanes(t, places, egressLanesSettings, "render", name)
		if code != 0 {
			t.Fatalf("%s: %s", name, stderr)
		}
		return text
	}
	rules := render("rules.nft")
	writeFile(t, file["rules"], []byte(rules), 0o600)
	writeFile(t, file["with_host"], []byte(render("with-host.nft")), 0o600)
	writeFile(t, file["closed"], []byte(render("closed.nft")), 0o600)
	writeFile(t, file["closed_with_host"], []byte(render("closed-with-host.nft")), 0o600)
	// What systemd runs at a start, a reload and a stop, with the addition.
	commands := map[string]string{}
	for line := range strings.Lines(strings.ReplaceAll(egressHostUnit, "/etc/nftables.conf", file["host_rules"]) + render("execution-substrate-egress-lanes.conf")) {
		when, command, _ := strings.Cut(strings.TrimSpace(line), "=")
		if when = strings.TrimSuffix(when, "Post"); command == "" || commands[when] == "" {
			commands[when] = command
		} else {
			commands[when] += " && " + command
		}
	}
	bridge := regexp.MustCompile(`iifname "(\S+)" ip saddr 10\.231\.0\.0/24`).FindStringSubmatch(rules)
	if bridge == nil {
		t.Fatal("the rules name no bridge for 10.231.0.0/24")
	}

	l := &egressLab{t: t, id: fmt.Sprintf("egm%d", os.Getpid())}
	host, machine := []string{"ip", "netns", "exec", l.id}, []string{"ip", "netns", "exec", l.id + "b"}
	run, otherRun := []string{"ip", "netns", "exec", l.id + "c"}, []string{"ip", "netns", "exec", l.id + "d"}
	for _, space := range [][]string{host, machine, run, otherRun} {
		l.run("ip", "netns", "add", space[3])
		t.Cleanup(func() { _ = hostCommand("ip", "netns", "delete", space[3]).Run() })
		l.run("ip", "-n", space[3], "link", "set", "lo", "up")
	}
	l.run("ip", "-n", l.id, "link", "add", bridge[1], "type", "bridge")
	l.run("ip", "-n", l.id, "address", "add", "10.231.0.1/24", "dev", bridge[1])
	l.run("ip", "-n", l.id, "link", "set", bridge[1], "up")
	for _, link := range []struct {
		to                      []string
		name, here, there, past string
	}{
		{machine, "uplink", "address add 10.251.213.1/30 dev uplink", egressNeighbour + "/30", "10.251.213.1"},
		{run, "run", "link set run master " + bridge[1], "10.231.0.2/24", "10.231.0.1"},
		{otherRun, "other", "link set other master " + bridge[1], "10.231.0.3/24", "10.231.0.1"},
	} {
		l.run("ip", "-n", l.id, "link", "add", link.name, "type", "veth", "peer", "name", "eth0", "netns", link.to[3])
		l.run("ip", append([]string{"-n", l.id}, strings.Fields(link.here)...)...)
		l.run("ip", "-n", l.id, "link", "set", link.name, "up")
		l.run("ip", "-n", link.to[3], "address", "add", link.there, "dev", "eth0")
		l.run("ip", "-n", link.to[3], "link", "set", "eth0", "up")
		l.run("ip", "-n", link.to[3], "route", "add", "default", "via", link.past)
	}
	// The rules drop the question for a hardware address too. So the run knows
	// the one of the other.
	l.run("ip", "-n", otherRun[3], "link", "set", "eth0", "address", "02:00:00:00:00:03")
	l.run("ip", "-n", run[3], "neighbour", "add", "10.231.0.3", "lladdr", "02:00:00:00:00:03", "dev", "eth0")
	// The host would forward, and its rules for IP packets do not see what one
	// run sends to another. So each way meets one chain.
	l.run(host[0], append(host[1:4:4], "/bin/sh", "-c", `echo 1 >/proc/sys/net/ipv4/ip_forward
for f in /proc/sys/net/bridge/bridge-nf-call-*; do [ ! -e "$f" ] || echo 0 >"$f"; done`)...)
	service := append(host[:4:4], "setpriv", "--reuid", "1", "--regid", "1", "--clear-groups")
	l.serve(0, service, "10.231.0.1", "8080", "service")

	ways := []struct {
		name          string
		from, to      []string
		address, port string
	}{
		{"a run to a neighbour", run, machine, egressNeighbour, "9000"},
		{"a run to the host", run, host, "10.231.0.1", "9000"},
		{"a run to another", run, otherRun, "10.231.0.3", "9000"},
		{"another machine to a run", machine, run, "10.231.0.2", "9000"},
	}
	names := []string{}
	for _, way := range ways {
		names = append(names, way.name)
	}
	// On these two ways, connections are begun. So the first one gets as far as
	// the rules for the addresses that are not public: the service may use port
	// 443 of the others.
	names = append(names, "the service to a neighbour", "the endpoint to another machine")
	// through says how many packets went each of these ways while the script ran.
	through := func(script string) (counts []string) {
		t.Helper()
		l.run(machine[0], append(machine[1:4:4], "/usr/sbin/nft", "flush ruleset; table inet t { chain c { type filter hook prerouting priority 0; tcp dport 443 counter; tcp sport 8080 counter; }; }")...)
		var counters, hammers []func() string
		for _, way := range ways {
			counters = append(counters, l.talk(way.to, "ready", egressCounter, way.address, way.port))
			hammers = append(hammers, l.talk(way.from, "ready", egressHammer, "udp", way.address, way.port))
		}
		hammers = append(hammers, l.talk(service, "ready", egressHammer, "tcp", egressNeighbour, "443"), l.talk(machine, "ready", egressHammer, "tcp", "10.231.0.1", "8080"))
		l.run(host[0], append(host[1:4:4], "/bin/sh", "-ec", script)...)
		for _, stop := range hammers {
			stop()
		}
		for _, count := range counters {
			counts = append(counts, count())
		}
		counted := regexp.MustCompile(`packets ([0-9]+)`).FindAllStringSubmatch(l.run(machine[0], append(machine[1:4:4], "/usr/sbin/nft", "list", "ruleset")...), -1)
		return append(counts, counted[0][1], counted[1][1])
	}
	again := func(commands ...string) string {
		return "end=$(($(date +%s) + 4)); while [ $(date +%s) -lt $end ]; do\n" + strings.Join(commands, "\n") + "\ndone"
	}
	// Another program's chains at the same place, in which a packet spends most
	// of its time. Made anew after each load, they stand between the chains of
	// the lanes and the new ones of the next load.
	other := &strings.Builder{}
	for _, chain := range []string{"inet input", "inet forward", "inet output", "bridge forward"} {
		family, hook, _ := strings.Cut(chain, " ")
		fmt.Fprintf(other, "table %s other_%s {\n\tchain long {\n%s\t}\n\tchain c {\n\t\ttype filter hook %[2]s priority filter - 20; policy accept;\n%[4]s\t}\n}\n",
			family, hook, strings.Repeat("\t\tmeta mark 1 accept\n", 200), strings.Repeat("\t\tjump long\n", 200))
	}
	writeFile(t, filepath.Join(folder, "other.nft"), []byte(other.String()), 0o600)
	between := "/usr/sbin/nft -f " + filepath.Join(folder, "other.nft")

	start, reload, stop := commands["ExecStart"], commands["ExecReload"], commands["ExecStop"]
	l.run(host[0], append(host[1:4:4], "/bin/sh", "-c", start)...)
	for _, round := range []struct{ name, script string }{
		{"nftables loaded its rules", again(start, reload, stop)},
		{"nftables loaded its rules, with another program's chains between", again(start, between, reload, between, stop, between)},
	} {
		for i, count := range through(round.script) {
			if count != "0" {
				t.Errorf("while %s, %s packets went from %s", round.name, count, names[i])
			}
		}
	}
	for _, table := range []string{"inet filter", "inet es_egress_lanes", "bridge es_egress_lanes"} {
		if tables := l.run(host[0], append(host[1:4:4], "/usr/sbin/nft", "list", "tables")...); strings.Contains(tables, "table "+table) == (table == "inet filter") {
			t.Errorf("after the stop: %s", tables)
		}
	}
	// What a restart leaves when one of the two files has a mistake, or is gone.
	for _, test := range []struct{ place, mistake, want string }{
		{"rules", "broken {\n", "starts: table inet filter table inet es_egress_lanes table bridge es_egress_lanes"},
		{"host_rules", "broken {\n", "fails: table inet es_egress_lanes table bridge es_egress_lanes"},
		{"rules", "", "starts: table inet filter table inet es_egress_lanes table bridge es_egress_lanes"},
		{"host_rules", "", "fails: table inet es_egress_lanes table bridge es_egress_lanes"},
	} {
		right, err := os.ReadFile(file[test.place])
		if err != nil {
			t.Fatal(err)
		}
		l.run(host[0], append(host[1:4:4], "/bin/sh", "-c", start)...)
		writeFile(t, file[test.place], append(right[:len(right):len(right)], test.mistake...), 0o600)
		_ = hostCommand(host[0], append(host[1:4:4], "/bin/sh", "-c", stop)...).Run()
		if test.mistake == "" {
			if err := os.Remove(file[test.place]); err != nil {
				t.Fatal(err)
			}
		}
		got := "starts:"
		if hostCommand(host[0], append(host[1:4:4], "/bin/sh", "-c", start)...).Run() != nil {
			got = "fails:"
		}
		for table := range strings.Lines(l.run(host[0], append(host[1:4:4], "/usr/sbin/nft", "list", "tables")...)) {
			got += " " + strings.TrimSpace(table)
		}
		if got != test.want {
			t.Errorf("with %q added to %s, or without that file, a restart %s, want %s", test.mistake, file[test.place], got, test.want)
		}
		writeFile(t, file[test.place], right, 0o600)
	}
	// One after the other, they let packets through. So this test can see it.
	for i, count := range through(again("/usr/sbin/nft -f "+file["host_rules"], "/usr/sbin/nft -f "+file["rules"])) {
		if count == "0" {
			t.Errorf("with two steps in place of one, no packet went from %s, so this test shows nothing", names[i])
		}
	}
	// When the rules of the lanes do not load, the host keeps its own, and no run
	// and no service reaches anything.
	writeFile(t, file["rules"], []byte("broken {"), 0o600)
	lanes := regexp.MustCompile(`(?m)^ExecStart=(.+)$`).FindStringSubmatch(render("execution-substrate-egress-lanes.service"))
	for _, unit := range []struct{ name, start, tables string }{
		{"nftables.service", start, "table inet filter\n"}, {"the unit of the lanes", "! " + lanes[1], ""},
	} {
		l.run(host[0], append(host[1:4:4], "/bin/sh", "-c", "/usr/sbin/nft flush ruleset; "+unit.start)...)
		if tables := l.run(host[0], append(host[1:4:4], "/usr/sbin/nft", "list", "tables")...); tables != unit.tables+"table inet es_egress_lanes\ntable bridge es_egress_lanes" {
			t.Errorf("when the rules do not load, %s leaves %q", unit.name, tables)
		}
		for i, count := range through("sleep 1") {
			if count != "0" {
				t.Errorf("when the rules do not load at a start of %s, %s packets went from %s", unit.name, count, names[i])
			}
		}
	}
}

// egressQuestion asks at the socket, as ES does. With one more argument it says
// something that nobody reads.
const egressQuestion = `
import socket, sys
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(20)
    try: s.connect(sys.argv[1])
    except PermissionError: sys.exit(print("refused"))
    answer = b""
    # What nobody reads makes an error of the end of the answer.
    if sys.argv[2:]: s.sendall(b"a question")
    try:
        while part := s.recv(65536): answer += part
    except ConnectionResetError:
        if not sys.argv[2:]: raise
print(answer.decode(), end="")
`

// systemd hands each question to a program of its own, which runs as root. Only
// root and the account of ES can ask.
func TestEgressLanesAnswerOverTheSocketAsRoot(t *testing.T) {
	if _, err := os.Stat("/run/systemd/system"); err != nil || os.Geteuid() != 0 {
		t.Skip("needs root on Linux, with systemd")
	}
	// What systemd may run has to be where nobody else can write.
	l := &egressLab{t: t, id: fmt.Sprintf("egs%d", os.Getpid())}
	folder := filepath.Join("/run", l.id)
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(folder) })
	places := map[string]any{"ask_unit": l.id + "-state.socket", "answer_unit": l.id + "-state@.service", "es_unit": l.id + "-es.service",
		"socket": filepath.Join(folder, "ask.sock"), "tool": filepath.Join(folder, "tool.py")}
	const unitFolder = "/run/systemd/system"
	t.Cleanup(func() {
		_ = hostCommand("systemctl", "stop", places["ask_unit"].(string)).Run()
		for _, unit := range []string{"ask_unit", "answer_unit", "es_unit"} {
			_ = os.Remove(filepath.Join(unitFolder, places[unit].(string)))
		}
		_ = hostCommand("systemctl", "daemon-reload").Run()
	})
	// The program says who it is and what it can read, in place of the real one.
	writeFile(t, places["tool"].(string), []byte("import os, sys\nprint(os.getuid(), sys.argv[1:], sys.stdin.read())\nsys.exit(1)\n"), 0o644)
	writeFile(t, filepath.Join(unitFolder, places["es_unit"].(string)), []byte("[Service]\nExecStart=/bin/true\nUser=daemon\n"), 0o644)
	l.run("systemctl", "daemon-reload")
	for place, name := range map[string]string{"ask_unit": "execution-substrate-egress-lanes-state.socket", "answer_unit": "execution-substrate-egress-lanes-state@.service"} {
		text, stderr, code := egressLanes(t, places, egressLanesSettings, "render", name)
		if code != 0 {
			t.Fatalf("%s: %s", name, stderr)
		}
		writeFile(t, filepath.Join(unitFolder, places[place].(string)), []byte(text), 0o644)
	}
	l.run("systemctl", "daemon-reload")
	l.run("systemctl", "start", places["ask_unit"].(string))
	ask := func(account string, more ...string) string {
		output, err := hostCommand("setpriv", append([]string{"--reuid", account, "--regid", account, "--clear-groups",
			"/usr/bin/python3", "-I", "-S", "-c", egressQuestion, places["socket"].(string)}, more...)...).CombinedOutput()
		return strings.TrimSpace(fmt.Sprint(string(output), err))
	}
	const answer = "0 ['check', '--json'] \n<nil>"
	for account, want := range map[string]string{"root": answer, "daemon": answer, "bin": "refused\n<nil>"} {
		if got := ask(account); got != want {
			t.Errorf("the account %s asks: %q, want %q", account, got, want)
		}
	}
	if got := ask("daemon", "says something"); got != answer {
		t.Errorf("somebody who says something: %q, want %q", got, answer)
	}
	// So many questions at once get their answers too, and the next one as well.
	var asked sync.WaitGroup
	for range 40 {
		asked.Go(func() {
			if got := ask("daemon"); got != answer {
				t.Errorf("one of many questions: %q, want %q", got, answer)
			}
		})
	}
	asked.Wait()
	if got := ask("daemon"); got != answer {
		t.Errorf("after many questions: %q, want %q", got, answer)
	}
}

// egressEnd is one end of a connection. Once it is told to, it takes its steps:
// it hears something, stays until the other end has gone, or says the word. Then
// it closes its end, and prints what it heard.
const egressEnd = `
import socket, sys
if sys.argv[1] == "takes":
    listener = socket.create_server((sys.argv[2], int(sys.argv[3])))
    print("ready", flush=True)
    s, _ = listener.accept()
else:
    s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 5)
    print("ready", flush=True)
sys.stdin.readline()
heard = "nothing"
for step in sys.argv[4:]:
    s.settimeout(10 if step == "stay" else 3)
    try:
        if step == "hear": heard = s.recv(64).decode() or "nothing"
        elif step == "stay":
            while s.recv(64): pass
        else: s.sendall(step.encode())
    except OSError: pass
s.close()
print(heard)
`

// egressFromPort asks from a port of its own and says what came back.
const egressFromPort = `
import socket, sys
kind, port, address, to = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
s.bind(("", int(port)))
s.settimeout(2)
try:
    s.connect((address, int(to)))
    s.sendall(b"x")
    print(s.recv(64).decode() or "cut")
except OSError: print("cut")
`

// The service answers the programs of the host and nobody else, and no
// connection that began without the rules carries anything of it. On this host
// only the rules make the kernel keep its list of connections, so the list goes
// when they go.
func TestEgressLanesKnowWhoOpenedAConnectionAsRoot(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux, with nftables")
	}
	folder := t.TempDir()
	resolvers := filepath.Join(folder, "resolv.conf")
	writeFile(t, resolvers, []byte("nameserver "+egressInternet+"\nnameserver "+egressInternet6+"\n"), 0o600)
	whole, stderr, code := egressLanes(t, map[string]any{"resolvers": resolvers}, egressLanesSettings, "render", "rules.nft")
	if code != 0 {
		t.Fatal(stderr)
	}
	l := &egressLab{t: t, id: fmt.Sprintf("egk%d", os.Getpid())}
	host, machine := []string{"ip", "netns", "exec", l.id}, []string{"ip", "netns", "exec", l.id + "b"}
	for _, space := range [][]string{host, machine} {
		l.run("ip", "netns", "add", space[3])
		t.Cleanup(func() { _ = hostCommand("ip", "netns", "delete", space[3]).Run() })
		l.run("ip", "-n", space[3], "link", "set", "lo", "up")
	}
	l.run("ip", "-n", l.id, "link", "add", "uplink", "type", "veth", "peer", "name", "uplink", "netns", machine[3])
	l.run("ip", "-n", l.id, "address", "add", egressHost+"/30", "dev", "uplink")
	l.run("ip", "-n", machine[3], "address", "add", egressInternet+"/30", "dev", "uplink")
	hosts := []string{egressHost}
	if hostCommand("ip", "-n", l.id, "address", "add", egressHost6+"/126", "dev", "uplink", "nodad").Run() == nil {
		l.run("ip", "-n", machine[3], "address", "add", egressInternet6+"/126", "dev", "uplink", "nodad")
		hosts = append(hosts, egressHost6)
	} else {
		t.Log("this host has no IPv6, so nothing is tried with it")
	}
	l.run("ip", "-n", l.id, "link", "set", "uplink", "up")
	l.run("ip", "-n", machine[3], "link", "set", "uplink", "up")

	as := func(account string) []string {
		return append(host[:4:4], "setpriv", "--reuid", account, "--regid", account, "--clear-groups")
	}
	service, another := as("1"), as("2")
	load := func(rules string) {
		t.Helper()
		file := filepath.Join(folder, "rules.nft")
		writeFile(t, file, []byte(rules), 0o600)
		l.run(host[0], append(host[1:4:4], "/usr/sbin/nft", "-f", file)...)
	}
	without := func(rules string, patterns ...string) string {
		t.Helper()
		for _, pattern := range patterns {
			rule := regexp.MustCompile(pattern)
			if !rule.MatchString(rules) {
				t.Fatalf("no rule is like %s", pattern)
			}
			rules = rule.ReplaceAllString(rules, "")
		}
		return rules
	}
	// Two rules hold that a connection began as it has to, and the two together
	// hold that nobody else gets an answer.
	const began, unmarked = ` ct direction original`, `(?m)^\t\ttcp flags & \(syn \| ack\) != syn ct mark != [0-9]+ drop\n`

	// Another machine can ask from the port of a server that the service may ask
	// itself, and the resolver is such a machine.
	anybody := without(whole, began, unmarked)
	for i, host := range hosts {
		for round, rules := range []string{whole, anybody} {
			// Each round asks at a port of its own, where no earlier try is left.
			to := fmt.Sprint(9000 + 10*i + round)
			l.serve(0, service, []string{"0.0.0.0", "::"}[i], to, "service")
			load(rules)
			for _, ask := range []struct{ kind, port, whole, anybody string }{
				{"tcp", "443", "cut", "service"}, {"tcp", "53", "cut", "service"}, {"udp", "53", "cut", "service"},
				{"tcp", "5000", "cut", "cut"}, {"udp", "443", "cut", "cut"},
			} {
				want := []string{ask.whole, ask.anybody}[round]
				if got := l.run(machine[0], append(machine[1:4:4], "/usr/bin/python3", "-I", "-c", egressFromPort, ask.kind, ask.port, host, to)...); got != want {
					t.Errorf("another machine from its port %s to %s, %s, in round %d: %s, want %s", ask.port, host, ask.kind, round, got, want)
				}
			}
			for _, address := range []string{host, []string{"127.0.0.1", "::1"}[i]} {
				if got := l.ask(another, "tcp", address, to); got != "service" {
					t.Errorf("a program of the host to %s in round %d: %s, want service", address, round, got)
				}
			}
		}
	}

	// The service on a connection with another program of the host. Either of them
	// began it, with the rules or without, and either speaks first. 8445 is a port
	// that the settings name.
	reply := regexp.MustCompile(`(?m)^(\t\toifname "lo" )tcp flags & syn == 0 (ct direction reply )ct mark [0-9]+ accept\n`)
	anyReply := reply.ReplaceAllString(without(whole, unmarked), "${1}${2}accept\n")
	for _, test := range []struct {
		rules, begins, port   string
		byService             bool
		service, other, heard string
	}{
		{"the rules", "without rules", "7000", true, "hear secret stay", "hello hear", "nothing"},
		{"the rules", "without rules", "7000", true, "secret stay", "hear", "nothing"},
		{"the rules", "without rules", "8445", true, "hear secret stay", "hello hear", "nothing"},
		{"the rules", "without rules", "8445", true, "secret stay", "hear", "nothing"},
		{"the rules", "without rules", "9100", false, "hear secret stay", "hello hear", "nothing"},
		{"the rules", "without rules", "9100", false, "secret stay", "hear", "nothing"},
		// The same rules are loaded again meanwhile.
		{"the rules", "with them", "8445", true, "hear secret stay", "hello hear", "secret"},
		{"the rules", "with them", "8445", true, "secret stay", "hear", "secret"},
		{"the rules", "with them", "9100", false, "hear secret stay", "hello hear", "secret"},
		// What is left to send when the service closes its end has no account.
		{"the rules", "without rules", "7000", true, "secret", "hear", "secret"},
		{"rules that let each answer out", "without rules", "7000", true, "hear secret stay", "hello hear", "secret"},
		{"rules that ask for no mark", "without rules", "8445", true, "secret stay", "hear", "secret"},
	} {
		rules := map[string]string{"the rules": whole, "rules that let each answer out": anyReply, "rules that ask for no mark": without(whole, unmarked)}[test.rules]
		if test.begins == "without rules" {
			l.run(host[0], append(host[1:4:4], "/usr/sbin/nft", "flush", "ruleset")...)
		} else {
			load(rules)
		}
		ends := []struct {
			as    []string
			steps string
		}{{another, test.other}, {service, test.service}}
		if !test.byService {
			slices.Reverse(ends)
		}
		takes := l.talk(ends[0].as, "ready", egressEnd, append([]string{"takes", "127.0.0.1", test.port}, strings.Fields(ends[0].steps)...)...)
		opens := l.talk(ends[1].as, "ready", egressEnd, append([]string{"opens", "127.0.0.1", test.port}, strings.Fields(ends[1].steps)...)...)
		load(rules)
		opened := make(chan string)
		go func() { opened <- opens() }()
		heard := []string{takes(), <-opened}
		if !test.byService {
			slices.Reverse(heard)
		}
		if heard[0] != test.heard {
			t.Errorf("with %s, on a connection to port %s that began %s, the service did %q, and the other program, which did %q, heard %s, want %s",
				test.rules, test.port, test.begins, test.service, test.other, heard[0], test.heard)
		}
	}
}
