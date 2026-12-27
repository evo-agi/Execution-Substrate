package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const identityServicesTimer = spireAgentHelperRefreshUnit + ".timer"

// identityServicesUnits are the services in the order off stops them.
var identityServicesUnits = []string{identityServicesTimer, "spire-agent.service", "spire-server.service"}

// identityServicesDriver runs main of the helper at the first argument with a
// Layout from the JSON file at the second, or prints the default Layout.
const identityServicesDriver = `import dataclasses, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("ra_identity_services", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
if sys.argv[2] == "--dump-layout":
    print(json.dumps({**dataclasses.asdict(mod.Layout()), "units": mod.Layout().units()}))
    sys.exit(0)
overrides = json.load(open(sys.argv[2]))
for key, value in list(overrides.items()):
    if isinstance(value, list):
        overrides[key] = tuple(value)
sys.exit(mod.main(sys.argv[3:], mod.Layout(**overrides)))
`

// The fake docker reads the running containers and their mounts from a file. A
// container with null for its mounts is gone once it was listed, and docker
// cannot inspect one with false.
const identityServicesFakeDocker = `import json, os, sys
containers = json.load(open(%[1]q))
args = sys.argv[1:]
if os.umask(0) != 0o077:
    sys.exit("fake docker: others may open what this helper's commands create")
if args == ["ps", "--quiet", "--no-trunc"]:
    print("\n".join(containers))
elif args[:3] == ["inspect", "--format", "{{range .Mounts}}{{println .Source}}{{end}}"] and len(args) == 4:
    mounts = containers[args[3]]
    if mounts is None:
        del containers[args[3]]
        json.dump(containers, open(%[1]q, "w"))
    if not isinstance(mounts, list):
        sys.exit("fake docker: cannot inspect " + args[3])
    print("\n".join(mounts))
else:
    sys.exit("fake docker: unexpected arguments " + repr(args))
`

// identityServicesESUnit is es.service as the box has it: the SPIRE agent
// among the units it requires.
const identityServicesESUnit = `[Unit]
Description=Execution Substrate
# Requires=spire-agent.service is what this helper removes
After=network-online.target spire-agent.service
Requires=ars.service spire-agent.service

[Service]
Environment=Requires=ars.service
ExecStart=/usr/local/bin/es

[Install]
WantedBy=multi-user.target
`

const identityServicesESUnitAfter = `[Unit]
Description=Execution Substrate
# Requires=spire-agent.service is what this helper removes
After=network-online.target
Requires=ars.service

[Service]
Environment=Requires=ars.service
ExecStart=/usr/local/bin/es

[Install]
WantedBy=multi-user.target
`

// spireProcess puts a process of root on the host itself with this command
// line into a fake /proc.
func spireProcess(t *testing.T, procDir string, pid int, argv ...string) {
	t.Helper()
	processOf(t, procDir, pid, "0\t0\t0\t0", "host", argv...)
}

// processOf is a process with these user IDs, the real one first, in this PID
// namespace. The fake /proc also gets the reader's own namespace, the host's.
func processOf(t *testing.T, procDir string, pid int, uids, namespace string, argv ...string) {
	t.Helper()
	for name, namespace := range map[string]string{strconv.Itoa(pid): namespace, "self": "host"} {
		link := filepath.Join(procDir, name, "ns", "pid")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("pid:["+namespace+"]", link); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(procDir, strconv.Itoa(pid))
	for name, text := range map[string]string{
		"cmdline": strings.Join(argv, "\x00") + "\x00",
		"status":  "Name:\tspire\nPid:\t" + strconv.Itoa(pid) + "\nUid:\t" + uids + "\nGid:\t0\t0\t0\t0\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// identityServicesBox is a box whose units are sleeping processes. Tests that
// switch the services on with a real SPIRE build theirs from
// newSPIREAgentHelperBox.
type identityServicesBox struct {
	*spireAgentHelperBox
	esUnit     string
	esConfig   string
	configLock string
	containers string
	backups    string
	proc       string
	vaultPID   int
}

func newIdentityServicesBox(t *testing.T) *identityServicesBox {
	t.Helper()
	needsIdentityServicesHost(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("needs sleep: %v", err)
	}
	root, err := os.MkdirTemp("", "ids") // short, for the names of the sockets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	b := &spireAgentHelperBox{t: t, root: root, python: python}
	b.stateDir = filepath.Join(b.root, "state")
	b.unitDir = filepath.Join(b.root, "etc/systemd/system")
	b.systemctl = filepath.Join(b.root, "bin/systemctl")
	b.layoutPath = filepath.Join(b.root, "layout.json")
	b.serverSock = filepath.Join(b.root, "run/spire/server/private/api.sock")
	b.agentSock = filepath.Join(b.root, "run/spire/sockets/agent.sock")
	for _, dir := range []string{b.stateDir, b.unitDir, filepath.Join(b.root, "bin"), filepath.Join(b.root, "run")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(b.stopAll)
	b.write(b.systemctl, "#!"+python+"\n"+fmt.Sprintf(spireAgentHelperFakeSystemctl, b.stateDir), 0o755)
	sleeping := func(requires ...string) map[string]any {
		return map[string]any{"argv": []string{sleepBin, "100000"}, "requires": append([]string{}, requires...)}
	}
	b.writeJSON(filepath.Join(b.stateDir, "units.json"), map[string]any{
		"spire-server.service": sleeping(),
		"spire-agent.service":  sleeping("spire-server.service"),
		identityServicesTimer:  map[string]any{"timer": true, "requires": []string{}},
	})
	b.writeJSON(b.layoutPath, map[string]any{
		"required_euid":                  os.Geteuid(),
		"server_socket":                  b.serverSock,
		"agent_socket":                   b.agentSock,
		"systemd_unit_dir":               b.unitDir,
		"lock_path":                      filepath.Join(b.root, "run/lock/lock"),
		"systemctl_bin":                  b.systemctl,
		"proc_dir":                       emptyProcDir(t, b.root),
		"unit_stop_timeout_seconds":      2,
		"dependent_unit_timeout_seconds": 2,
		"poll_interval_seconds":          0.05,
	})
	// on looks for these before anything else, but the tests with this box
	// never get as far as running them.
	for _, key := range []string{"spire_server_bin", "spire_agent_bin", "setpriv_bin", "openssl_bin", "tmpfiles_bin"} {
		b.setLayout(key, sleepBin)
	}
	box := withIdentityServices(b)
	for _, unit := range []string{"spire-server.service", "spire-agent.service"} {
		box.ctl("enable", "--now", unit)
	}
	box.ctl("enable", "--now", identityServicesTimer)
	box.ctl("enable", "--now", "es.service")
	return box
}

// needsIdentityServicesHost skips a test on a system other than the box's. The
// fake systemd finds out in /proc which services run.
func needsIdentityServicesHost(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the helper runs only on the box, which is Linux, and the fake systemd reads /proc")
	}
}

// withIdentityServices adds what the helper needs beside the SPIRE units: the
// helper itself, es.service with a unit file, ES's configuration and docker.
// It also starts a Vault, which the helper must leave alone.
func withIdentityServices(b *spireAgentHelperBox) *identityServicesBox {
	b.t.Helper()
	box := &identityServicesBox{
		spireAgentHelperBox: b,
		esUnit:              filepath.Join(b.unitDir, "es.service"),
		esConfig:            filepath.Join(b.root, "es.json"),
		configLock:          filepath.Join(b.root, "run/user-identity.lock"),
		containers:          filepath.Join(b.root, "containers.json"),
		backups:             filepath.Join(b.root, "backups"),
		proc:                filepath.Join(b.root, "proc"),
	}
	box.sleeping("vault.service", nil)
	box.es(nil)
	b.write(box.esUnit, identityServicesESUnit, 0o644)
	b.writeJSON(box.esConfig, map[string]any{"execution": map[string]any{}})
	b.writeJSON(box.containers, map[string][]string{"c0ffee0000000000": {"/srv/execution/staging/run-1", filepath.Dir(b.agentSock) + "-notes", strings.TrimSuffix(filepath.Dir(b.agentSock), "s")}})
	docker := filepath.Join(b.root, "bin", "docker")
	b.write(docker, "#!"+b.python+"\n"+fmt.Sprintf(identityServicesFakeDocker, box.containers), 0o755)
	source := filepath.Join(b.root, "src")
	if err := os.MkdirAll(source, 0o755); err != nil {
		b.t.Fatal(err)
	}
	for _, name := range []string{"remote_alpha_identity_services.py", "remote_alpha_spire_agent.py"} {
		b.write(filepath.Join(source, name), string(spireAgentHelperRead(b.t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", name))), 0o644)
	}
	b.setLayout("es_config", box.esConfig)
	b.setLayout("config_lock_path", box.configLock)
	b.setLayout("docker_bin", docker)
	b.setLayout("backup_root", box.backups)
	b.ctl("daemon-reload")
	b.ctl("enable", "--now", "vault.service")
	box.vaultPID = b.pid("vault.service")
	return box
}

// expectVaultUntouched checks that Vault runs on as it did from the start,
// and that the helper only asked systemd about it.
func (b *identityServicesBox) expectVaultUntouched() {
	b.t.Helper()
	_, err := os.Stat(filepath.Join(b.stateDir, "vault.service.enabled"))
	if pid := b.pid("vault.service"); pid != b.vaultPID || pid == 0 || err != nil {
		b.t.Errorf("Vault had pid %d and has %d, and it starts at boot: %v", b.vaultPID, pid, err == nil)
	}
	named := []string{}
	for _, line := range strings.Split(string(spireAgentHelperRead(b.t, filepath.Join(b.stateDir, "systemctl.log"))), "\n") {
		if strings.Contains(line, "vault") && !strings.HasPrefix(line, `["show", `) {
			named = append(named, line)
		}
	}
	if want := []string{`["enable", "--now", "vault.service"]`}; !slices.Equal(named, want) {
		b.t.Errorf("commands that name Vault: %v, want only the test's own %v", named, want)
	}
}

// servicesCommand is a run of the helper that has not started yet.
func (b *identityServicesBox) servicesCommand(args ...string) *exec.Cmd {
	b.t.Helper()
	driver := filepath.Join(b.root, "identity-services-driver.py")
	b.write(driver, identityServicesDriver, 0o644)
	full := append([]string{"-I", "-B", driver, filepath.Join(b.root, "src/remote_alpha_identity_services.py"), b.layoutPath}, args...)
	cmd := exec.Command(b.python, append(full, "--json")...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd
}

func (b *identityServicesBox) services(args ...string) spireAgentHelperRun {
	b.t.Helper()
	cmd := b.servicesCommand(args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	run := spireAgentHelperRun{}
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			b.t.Fatal(err)
		}
		run.code = exitErr.ExitCode()
	}
	run.stdout, run.stderr = stdout.String(), stderr.String()
	if err := json.Unmarshal(stdout.Bytes(), &run.report); err != nil {
		b.t.Fatalf("%v printed no report: %v\n%s", args, err, run)
	}
	return run
}

func (b *identityServicesBox) states() map[string]string {
	b.t.Helper()
	run := b.services("status")
	states := map[string]string{}
	for _, unit := range identityServicesUnits {
		states[unit], _ = run.check(unit)["detail"].(string)
	}
	return states
}

func (b *identityServicesBox) expectStates(want string) {
	b.t.Helper()
	for unit, state := range b.states() {
		if state != want {
			b.t.Errorf("%s is %q, want %q", unit, state, want)
		}
	}
}

// unit adds a unit to the fake systemd.
func (b *identityServicesBox) unit(name string, fields map[string]any) {
	b.t.Helper()
	path := filepath.Join(b.stateDir, "units.json")
	var units map[string]any
	if err := json.Unmarshal(spireAgentHelperRead(b.t, path), &units); err != nil {
		b.t.Fatal(err)
	}
	units[name] = fields
	b.writeJSON(path, units)
}

// sleeping makes the unit a sleeping process, with more fields.
func (b *identityServicesBox) sleeping(name string, more map[string]any) {
	b.t.Helper()
	fields := map[string]any{"argv": []string{"/bin/sleep", "100000"}, "requires": []string{}}
	maps.Copy(fields, more)
	b.unit(name, fields)
}

// es makes es.service a unit that takes what it requires from its files. It
// started after es.json last changed.
func (b *identityServicesBox) es(more map[string]any) {
	b.t.Helper()
	fields := map[string]any{"unit_file": b.esUnit, "reads_requires": true}
	maps.Copy(fields, more)
	props := map[string]string{"ExecMainStartTimestamp": "@9999999999"}
	if own, ok := fields["props"].(map[string]string); ok {
		maps.Copy(props, own)
	}
	fields["props"] = props
	b.sleeping("es.service", fields)
}

// listen makes a socket that no program uses any more, as a killed agent
// leaves it.
func (b *identityServicesBox) listen(path string) {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		b.t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		b.t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		b.t.Fatal(err)
	}
}

// newDropIn gives the unit a drop-in with one setting that ties it to another
// unit. systemd has not read it yet.
func (b *identityServicesBox) newDropIn(name, setting string) {
	b.t.Helper()
	unit := filepath.Join(b.unitDir, name)
	if name != "es.service" {
		b.write(unit, "[Unit]\n", 0o644)
		b.sleeping(name, map[string]any{"unit_file": unit, "reads_requires": true})
	}
	if err := os.MkdirAll(unit+".d", 0o755); err != nil {
		b.t.Fatal(err)
	}
	b.write(filepath.Join(unit+".d", "10-order.conf"), "[Unit]\n"+setting+"\n", 0o644)
}

// everything is all that off may not change without --apply.
func (b *identityServicesBox) everything() map[string]string {
	b.t.Helper()
	seen := map[string]string{}
	for _, unit := range append([]string{"es.service", "vault.service"}, identityServicesUnits...) {
		_, err := os.Stat(filepath.Join(b.stateDir, unit+".enabled"))
		seen[unit] = fmt.Sprintf("pid %d, enabled %v", b.pid(unit), err == nil)
	}
	seen[b.esUnit] = string(spireAgentHelperRead(b.t, b.esUnit))
	_, err := os.Stat(b.backups)
	seen[b.backups] = fmt.Sprint(err == nil)
	return seen
}

func identityServicesMessage(run spireAgentHelperRun) string {
	message, _ := run.report["message"].(string)
	return message
}

func TestRemoteAlphaIdentityServicesOff(t *testing.T) {
	b := newIdentityServicesBox(t)
	if err := os.Chmod(b.esUnit, 0o640); err != nil {
		t.Fatal(err)
	}
	b.ctl("daemon-reload")
	b.expectStates("on")
	esPID := b.pid("es.service")

	before := b.everything()
	plan := b.services("off")
	plan.expect(t, 0, "planned")
	if after := b.everything(); !reflect.DeepEqual(before, after) {
		t.Fatalf("off without --apply changed\n%v\nto\n%v", before, after)
	}
	for _, want := range append([]string{b.esUnit}, identityServicesUnits...) {
		if !strings.Contains(fmt.Sprint(plan.report["plan"]), want) {
			t.Errorf("the plan does not name %s: %s", want, plan)
		}
	}
	if edit := "take spire-agent.service, spire-server.service out of the [Unit] dependencies in " + b.esUnit; !strings.Contains(fmt.Sprint(plan.report["plan"]), edit) {
		t.Errorf("the plan does not say %q: %s", edit, plan)
	}

	off := b.services("off", "--apply")
	off.expect(t, 0, "off")
	if got := string(spireAgentHelperRead(t, b.esUnit)); got != identityServicesESUnitAfter {
		t.Errorf("es.service is now\n%s", got)
	}
	if info, err := os.Stat(b.esUnit); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("es.service has mode %v, want 0640 as before (%v)", info.Mode(), err)
	}
	if b.pid("es.service") != esPID || esPID == 0 {
		t.Errorf("ES had pid %d and has %d; it must keep running", esPID, b.pid("es.service"))
	}
	if off.check("es.service")["detail"] != "kept running" {
		t.Errorf("the report does not say that ES kept running: %s", off)
	}
	b.expectStates("off")
	stopped := []string{}
	for _, line := range strings.Split(string(spireAgentHelperRead(t, filepath.Join(b.stateDir, "systemctl.log"))), "\n") {
		if unit, ok := strings.CutPrefix(line, `["disable", "--now", "`); ok {
			stopped = append(stopped, strings.TrimSuffix(unit, `"]`))
		}
	}
	if !slices.Equal(stopped, identityServicesUnits) {
		t.Errorf("off stopped %v, want %v", stopped, identityServicesUnits)
	}
	b.expectVaultUntouched()
	kept := spireAgentHelperGlob(t, filepath.Join(b.backups, "*", "es.service"))
	if len(kept) != 1 || string(spireAgentHelperRead(t, kept[0])) != identityServicesESUnit {
		t.Fatalf("the old es.service is not kept: %v", kept)
	}
	for path, want := range map[string]os.FileMode{b.backups: 0o700, filepath.Dir(kept[0]): 0o700, kept[0]: 0o600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v (%v)", path, info.Mode().Perm(), want, err)
		}
	}

	status := b.services("status")
	status.expect(t, 0, "off")
	if !strings.Contains(identityServicesMessage(status), "switched off on purpose") {
		t.Errorf("status does not say that this is on purpose: %s", status)
	}
	again := b.services("off", "--apply")
	again.expect(t, 0, "off")
	if message := identityServicesMessage(again); message != "nothing to change" {
		t.Errorf("a second off says %q", message)
	}
	if len(spireAgentHelperGlob(t, filepath.Join(b.backups, "*"))) != 1 {
		t.Error("a second off made another backup")
	}
}

// A run that ended half way leaves some services on: status calls that a
// fault, and off finishes the job.
func TestRemoteAlphaIdentityServicesOffFinishesWhatIsLeft(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.ctl("disable", "--now", identityServicesTimer)
	half := b.services("status")
	half.expect(t, 1, "attention")
	for _, unit := range identityServicesUnits {
		if check := half.check(unit); check["state"] != "attention" {
			t.Errorf("with only the timer off, %s is reported as %v", unit, check)
		}
	}
	b.services("off", "--apply").expect(t, 0, "off")
	b.expectStates("off")

	// Someone started two of them again. ES's unit file needs no edit now.
	b.ctl("enable", "--now", "spire-server.service")
	b.ctl("enable", "--now", "spire-agent.service")
	b.services("off", "--apply").expect(t, 0, "off")
	b.expectStates("off")

	// ES's old unit file is back, as after a restore: off edits it again.
	b.write(b.esUnit, identityServicesESUnit, 0o644)
	b.ctl("daemon-reload")
	b.services("off", "--apply").expect(t, 0, "off")
	if got := string(spireAgentHelperRead(t, b.esUnit)); got != identityServicesESUnitAfter {
		t.Errorf("es.service is now\n%s", got)
	}
}

// Every way in which a unit file ties ES to one of the services goes, and only
// from the [Unit] section. What ties it to another unit stays, Vault included,
// and so do settings over several lines that name none of the services.
func TestRemoteAlphaIdentityServicesOffRemovesEveryKindOfDependency(t *testing.T) {
	b := newIdentityServicesBox(t)
	kinds := []string{"Requires", "Requisite", "BindsTo", "PartOf", "Upholds", "Wants", "StopPropagatedFrom", "After"}
	// Two backslashes at the end of a line do not join it with the next one.
	unit := "[Unit]\nDescription=two \\\\\n"
	want := unit
	for _, kind := range kinds {
		unit += kind + "=vault.service spire-server.service\n"
		want += kind + "=vault.service\n"
	}
	// systemd skips a section whose name starts with X-.
	const rest = "Documentation=man:es(8) \\\n# Requires=spire-agent.service\n  man:nomad(8)\nRequires=ars.service \\\n  nomad.service\n" +
		"# After= \\\n[X-Notes]\nAfter=spire-server.service\n"
	b.write(b.esUnit, unit+rest, 0o644)
	b.ctl("daemon-reload")
	b.services("off", "--apply").expect(t, 0, "off")
	if got := string(spireAgentHelperRead(t, b.esUnit)); got != want+rest {
		t.Errorf("es.service is now\n%s\nwant\n%s", got, want+rest)
	}
}

// Off refuses while any other unit is tied to one of the services, whichever
// way systemd reports the tie. Only a target that starts a service at boot is
// no user of it.
func TestRemoteAlphaIdentityServicesOffFindsEveryKindOfUser(t *testing.T) {
	b := newIdentityServicesBox(t)
	server := func(props map[string]string) {
		b.sleeping("spire-server.service", map[string]any{"props": props})
	}
	refused := func(what, user string) {
		t.Helper()
		run := b.services("off")
		run.expect(t, 1, "refused")
		if message := identityServicesMessage(run); message != user+" needs spire-server.service; this helper only takes es.service off it; nothing was changed" {
			t.Errorf("%s: the message is %q", what, message)
		}
	}
	for _, property := range []string{"RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "UpheldBy", "WantedBy", "PropagatesStopTo", "TriggeredBy", "OnSuccessOf", "OnFailureOf"} {
		server(map[string]string{property: "backup.service"})
		refused(property, "backup.service")
	}
	server(map[string]string{"RequiredBy": "identity.target"})
	refused("a target that requires the server", "identity.target")
	server(map[string]string{"WantedBy": "vault.service"})
	refused("a Vault that wants the server", "vault.service")

	server(map[string]string{"RequiredBy": "backup.service", "WantedBy": "backup.service multi-user.target"})
	users := []any{}
	checks, _ := b.services("status").report["checks"].([]any)
	for _, check := range checks {
		if check := check.(map[string]any); check["detail"] == "needs spire-server.service" {
			users = append(users, check["name"])
		}
	}
	if !reflect.DeepEqual(users, []any{"backup.service"}) {
		t.Errorf("status lists %v as the server's users, want backup.service once", users)
	}
}

// Off says so when a service does not stop, and when ES or Vault did not keep
// running.
func TestRemoteAlphaIdentityServicesOffFailures(t *testing.T) {
	needsIdentityServicesHost(t)
	// A tie to the SPIRE agent that systemd does not show from the agent's side.
	hidden := func(b *identityServicesBox) {
		b.sleeping("spire-agent.service", map[string]any{"requires": []string{"spire-server.service"}, "props": map[string]string{"RequiredBy": ""}})
	}
	for name, tc := range map[string]struct {
		change func(*identityServicesBox)
		want   string
	}{
		"the SPIRE server does not stop": {
			func(b *identityServicesBox) {
				b.sleeping("spire-server.service", map[string]any{"props": map[string]string{"ActiveState": "deactivating"}})
			}, "spire-server.service is deactivating and disabled after systemctl disable --now",
		},
		"ES stops with the SPIRE agent": {
			func(b *identityServicesBox) {
				b.es(map[string]any{"requires": []string{"spire-agent.service"}, "reads_requires": false})
				hidden(b)
			}, "es.service stopped or restarted during these steps; look at it with systemctl status es.service",
		},
		"Vault stops with the SPIRE agent": {
			func(b *identityServicesBox) {
				b.sleeping("vault.service", map[string]any{"requires": []string{"spire-agent.service"}})
				hidden(b)
			}, "vault.service stopped or restarted during these steps; look at it with systemctl status vault.service",
		},
		"the SPIRE server's unit leaves a server behind": {
			func(b *identityServicesBox) {
				away := filepath.Join(b.root, "away")
				spireProcess(b.t, away, 4242, "/usr/local/bin/spire-server", "run")
				spireProcess(b.t, b.proc, 1, "/sbin/init")
				b.sleeping("spire-server.service", map[string]any{"leaves": []string{filepath.Join(away, "4242"), filepath.Join(b.proc, "4242")}})
			}, "SPIRE is not off after these steps: process 4242 runs spire-server outside systemd's units; end it with sudo kill -9 4242",
		},
		"the timer is on again after the SPIRE server stopped": {
			func(b *identityServicesBox) {
				again := filepath.Join(b.root, "again")
				b.write(again, "", 0o644)
				b.sleeping("spire-server.service", map[string]any{"leaves": []string{again, filepath.Join(b.stateDir, identityServicesTimer+".enabled")}})
			}, "SPIRE is not off after these steps: " + identityServicesTimer + " is on, spire-agent.service is off, spire-server.service is off",
		},
		"systemd reads another setting of ES in a new way after the edit": {
			func(b *identityServicesBox) {
				b.es(map[string]any{"props": map[string]string{"Wants": "b.target a.target"}, "props_without_spire": map[string]string{"Wants": "a.target"}})
			}, "the edit changed the Wants= of es.service from a.target b.target to a.target",
		},
		"systemd cannot read the edited file": {
			func(b *identityServicesBox) {
				b.es(map[string]any{"props_without_spire": map[string]string{"LoadState": "bad-setting"}})
			}, "the edit changed the LoadState= of es.service from loaded to bad-setting",
		},
		"the lock of the ES configuration is a link": {
			func(b *identityServicesBox) {
				if err := os.Symlink(b.esConfig, b.configLock); err != nil {
					b.t.Fatal(err)
				}
			}, "Too many levels of symbolic links",
		},
		"docker cannot tell a container's folders": {
			func(b *identityServicesBox) { b.write(b.containers, `{"0123456789abcdef": false}`, 0o644) }, "cannot inspect 0123456789abcdef",
		},
		"others can open the folder for the old files": {
			func(b *identityServicesBox) {
				if err := os.Mkdir(b.backups, 0o755); err != nil {
					b.t.Fatal(err)
				}
			}, "it must be a folder of root that no one else can open",
		},
		"a file is in the way of that folder": {
			func(b *identityServicesBox) { b.write(b.backups, "", 0o600) }, "it must be a folder of root that no one else can open",
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newIdentityServicesBox(t)
			tc.change(b)
			run := b.services("off", "--apply")
			run.expect(t, 1, "failed")
			if message := identityServicesMessage(run); !strings.Contains(message, tc.want) {
				t.Errorf("the message is %q, want %q", message, tc.want)
			}
		})
	}
}

// Each mode looks for the commands it needs before it does anything.
func TestRemoteAlphaIdentityServicesMissingCommands(t *testing.T) {
	for _, tc := range []struct{ mode, key string }{{"status", "systemctl_bin"}, {"off", "docker_bin"}, {"on", "spire_server_bin"}} {
		b := newIdentityServicesBox(t)
		missing := filepath.Join(b.root, "missing")
		b.setLayout(tc.key, missing)
		run := b.services(tc.mode)
		run.expect(t, 1, "refused")
		if message := identityServicesMessage(run); message != "required command "+missing+" is missing or not executable; nothing was changed" {
			t.Errorf("%s without %s says %q", tc.mode, tc.key, message)
		}
	}
}

// A drop-in may hold the dependency too, and ES may be stopped.
func TestRemoteAlphaIdentityServicesOffEditsDropIns(t *testing.T) {
	b := newIdentityServicesBox(t)
	dropIn := filepath.Join(b.esUnit+".d", "10-account.conf")
	if err := os.Mkdir(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	b.write(dropIn, "[Unit]\nRequires=spire-server.service\n[Service]\nUser=es\n", 0o644)
	// Any line ends do in a file that names none of the services.
	b.write(filepath.Join(filepath.Dir(dropIn), "20-limits.conf"), "[Service]\r\nLimitNOFILE=1024\r\n", 0o644)
	b.ctl("daemon-reload")
	b.ctl("stop", "es.service")
	run := b.services("off", "--apply")
	run.expect(t, 0, "off")
	if got := string(spireAgentHelperRead(t, dropIn)); got != "[Unit]\n[Service]\nUser=es\n" {
		t.Errorf("the drop-in is now\n%s", got)
	}
	if run.check("es.service")["detail"] != "was not running before" {
		t.Errorf("the report is wrong about ES: %s", run)
	}
}

func TestRemoteAlphaIdentityServicesOffRefusals(t *testing.T) {
	needsIdentityServicesHost(t)
	for name, tc := range map[string]struct {
		change func(*identityServicesBox)
		want   string
	}{
		"ES's configuration names the SPIRE socket": {
			func(b *identityServicesBox) {
				b.writeJSON(b.esConfig, map[string]any{"execution": map[string]any{"spire_workload_api_socket_path": "/run/spire/sockets/agent.sock"}})
			}, "upgrade ES first with scripts/remote_alpha_upgrade_es.sh",
		},
		"an empty socket path is still an older ES": {
			func(b *identityServicesBox) {
				b.writeJSON(b.esConfig, map[string]any{"execution": map[string]any{"spire_workload_api_socket_path": ""}})
			}, "upgrade ES first with scripts/remote_alpha_upgrade_es.sh",
		},
		"ES may have started before its configuration changed": {
			func(b *identityServicesBox) {
				b.es(map[string]any{"props": map[string]string{"ExecMainStartTimestamp": "@1"}})
			},
			"es.service may have started before ",
		},
		"systemd does not say when ES started": {
			func(b *identityServicesBox) {
				b.es(map[string]any{"props": map[string]string{"ExecMainStartTimestamp": ""}})
			},
			"finish the ES binary deployment, which restarts ES, or restart it if it is up to date",
		},
		"another tool changes the ES configuration": {
			func(b *identityServicesBox) { b.hold(b.configLock) },
			"the ES upgrade (scripts/remote_alpha_upgrade_es.sh)",
		},
		"others can open the lock of the ES configuration": {
			func(b *identityServicesBox) { b.write(b.configLock, "", 0o644) },
			"it must be a file of root that no one else can open",
		},
		"the lock of the ES configuration is no regular file": {
			func(b *identityServicesBox) {
				if err := syscall.Mkfifo(b.configLock, 0o600); err != nil {
					b.t.Fatal(err)
				}
			}, "it must be a file of root that no one else can open",
		},
		"a SPIRE server runs that systemd does not know": {
			func(b *identityServicesBox) {
				spireProcess(b.t, b.proc, 4242, "/opt/spire-server", "run", "-config", "server.conf")
			}, "process 4242 runs spire-server outside systemd's units; end it with sudo kill -9 4242, then run this again",
		},
		"two SPIRE programs run that systemd does not know": {
			func(b *identityServicesBox) {
				spireProcess(b.t, b.proc, 4242, "spire-server", "run")
				spireProcess(b.t, b.proc, 977, "spire-agent", "run")
			}, "process 977 runs spire-agent, process 4242 runs spire-server outside systemd's units; end them with sudo kill -9 977 4242, then run this again",
		},
		"the SPIRE agent runs without a unit file": {
			func(b *identityServicesBox) {
				b.sleeping("spire-agent.service", map[string]any{"unit_file": filepath.Join(b.unitDir, "spire-agent.service")})
			}, "spire-agent.service is active without a unit file; run sudo systemctl stop spire-agent.service, then run this again",
		},
		"the SPIRE agent failed and has no unit file": {
			func(b *identityServicesBox) {
				b.sleeping("spire-agent.service", map[string]any{"unit_file": filepath.Join(b.unitDir, "spire-agent.service"), "props": map[string]string{"ActiveState": "failed"}})
			}, "spire-agent.service is failed without a unit file; run sudo systemctl reset-failed spire-agent.service, then run this again",
		},
		"no ES configuration": {
			func(b *identityServicesBox) { _ = os.Remove(b.esConfig) }, "cannot tell whether ES uses SPIRE",
		},
		"a broken ES configuration": {
			func(b *identityServicesBox) { b.write(b.esConfig, "{", 0o644) }, "is not an ES configuration",
		},
		"an ES configuration without the execution part": {
			func(b *identityServicesBox) { b.write(b.esConfig, "{}", 0o644) }, "is not an ES configuration",
		},
		"a run has the agent's folder": {
			func(b *identityServicesBox) {
				b.writeJSON(b.containers, map[string][]string{"0123456789abcdef": {"/srv", filepath.Dir(b.agentSock)}})
			}, "container 0123456789ab still has SPIRE's folder mounted",
		},
		"a run has the folder of both": {
			func(b *identityServicesBox) {
				b.writeJSON(b.containers, map[string][]string{"0123456789abcdef": {"/run/spire"}})
			}, "container 0123456789ab still has SPIRE's folder mounted",
		},
		"a run has a folder that holds SPIRE's": {
			func(b *identityServicesBox) {
				b.writeJSON(b.containers, map[string][]string{"0123456789abcdef": {"/srv", filepath.Join(b.root, "run")}})
			}, "container 0123456789ab still has SPIRE's folder mounted",
		},
		"a run has the agent's folder by another name": {
			func(b *identityServicesBox) {
				link := filepath.Join(b.root, "link")
				if err := os.Symlink(filepath.Join(b.root, "run"), link); err != nil {
					b.t.Fatal(err)
				}
				b.writeJSON(b.containers, map[string][]string{"0123456789abcdef": {filepath.Join(link, "spire/sockets")}})
			}, "container 0123456789ab still has SPIRE's folder mounted",
		},
		"SPIRE's own folder has another name": {
			func(b *identityServicesBox) {
				moved := filepath.Join(b.root, "moved")
				if err := os.MkdirAll(moved, 0o755); err != nil {
					b.t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(b.root, "run/spire"), 0o755); err != nil {
					b.t.Fatal(err)
				}
				if err := os.Symlink(moved, filepath.Dir(b.agentSock)); err != nil {
					b.t.Fatal(err)
				}
				b.writeJSON(b.containers, map[string][]string{"0123456789abcdef": {moved}})
			}, "container 0123456789ab still has SPIRE's folder mounted",
		},
		"a run has a file in the server's folder": {
			func(b *identityServicesBox) {
				b.writeJSON(b.containers, map[string][]string{"0123456789abcdef": {b.serverSock}, "fedcba9876543210": {b.agentSock}})
			}, "still have SPIRE's folder mounted",
		},
		"another unit needs the SPIRE server": {
			func(b *identityServicesBox) {
				b.unit("backup.service", map[string]any{"requires": []string{"spire-server.service"}})
			}, "backup.service needs spire-server.service",
		},
		"Vault needs the SPIRE server": {
			func(b *identityServicesBox) {
				b.sleeping("vault.service", map[string]any{"requires": []string{"spire-server.service"}})
			}, "vault.service needs spire-server.service",
		},
		"a dependency over several lines": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nRequires=spire-agent.service \\\n  ars.service\n", 0o644)
			}, "es.service breaks its Requires= over several lines, which this helper does not edit; put it on one line",
		},
		"the name on the second line": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nBindsTo=ars.service \\\n# a comment\n  spire-agent.service\n", 0o644)
			}, "es.service breaks its BindsTo= over several lines",
		},
		"the name after a backslash without a space": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nRequires=ars.service\\\nspire-agent.service", 0o644)
			}, "es.service breaks its Requires= over several lines",
		},
		"the file ends in a backslash": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nRequires=ars.service \\\n spire-agent.service \\", 0o644)
			}, "es.service breaks its Requires= over several lines",
		},
		"Windows line ends": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\r\nDescription=a \\\r\nRequires=spire-agent.service\r\nAfter=vault.service\r\n", 0o644)
			}, "es.service has other line ends than newlines, which this helper does not edit; take them out (cat -v ",
		},
		"a zero byte": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nDescription=a\x00Requires=spire-agent.service\n", 0o644)
			}, "es.service has other line ends than newlines",
		},
		"a backslash and a space at the end of the line": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nRequires=ars.service spire-agent.service \\ \n[Service]\nExecStart=/usr/local/bin/es\n", 0o644)
			}, "es.service has a backslash at the end of its Requires=, which would join it to the next line once the services are out; take the backslash out",
		},
		"ES waits for the agent's socket": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, identityServicesESUnitAfter+"[Service]\nExecStartPre=/usr/bin/test -S "+b.agentSock+"\n", 0o644)
			}, "es.service names SPIRE in its ExecStartPre=, so its unit may not start again without SPIRE; take that out by hand",
		},
		"ES has a folder of SPIRE's": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, identityServicesESUnitAfter+"[Service]\nBindReadOnlyPaths=\\\n /run/spire\n", 0o644)
			}, "es.service names SPIRE in its BindReadOnlyPaths=",
		},
		"ES asks for the server before it starts": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, identityServicesESUnitAfter+"[Service]\nExecStartPre=/usr/bin/systemctl is-active spire-server.service\n", 0o644)
			}, "es.service names SPIRE in its ExecStartPre=",
		},
		"ES asks for the agent by its short name": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, identityServicesESUnitAfter+"[Service]\nExecStartPre=/usr/bin/systemctl is-active spire-agent\n", 0o644)
			}, "es.service names SPIRE in its ExecStartPre=",
		},
		"ES waits for the socket with systemd's name for /run": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, identityServicesESUnitAfter+"[Service]\nExecStartPre=/usr/bin/test -S %t/spire/sockets/agent.sock\n", 0o644)
			}, "es.service names SPIRE in its ExecStartPre=",
		},
		"SPIRE in capital letters": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, identityServicesESUnitAfter+"[Service]\nEnvironment=NEEDS=SPIRE\n", 0o644)
			}, "es.service names SPIRE in its Environment=",
		},
		"another unit of SPIRE's beside the agent": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nAfter=spire-agent.service execution-substrate-spire-bundle-refresh.service\n", 0o644)
			}, "es.service names SPIRE in its After=",
		},
		"another spelling in a file with Windows line ends": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Service]\r\nEnvironment=NEEDS=SPIRE\r\n", 0o644)
			}, "es.service has other line ends than newlines",
		},
		"systemd has not read that Vault needs the SPIRE agent": {
			func(b *identityServicesBox) { b.newDropIn("vault.service", "Requires=spire-agent.service") },
			"vault.service needs spire-agent.service; this helper only takes es.service off it",
		},
		"the name on the second line of a drop-in": {
			func(b *identityServicesBox) {
				dropIn := filepath.Join(b.esUnit+".d", "10-order.conf")
				if err := os.Mkdir(filepath.Dir(dropIn), 0o755); err != nil {
					b.t.Fatal(err)
				}
				b.write(dropIn, "[Unit]\nRequires=ars.service \\\n  spire-agent.service\n", 0o644)
			}, "10-order.conf breaks its Requires= over several lines",
		},
		// Such as a link in es.service.requires.
		"no file of es.service names what it needs": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nAfter=spire-agent.service\nWants=spire-agent.service\n", 0o644)
				b.es(map[string]any{"requires": []string{"spire-agent.service"}, "reads_requires": false})
				b.ctl("daemon-reload")
			}, "es.service is in RequiredBy= of spire-agent.service, and no line of its unit file that this helper can edit says so; take it out by hand (systemctl cat es.service shows its files)",
		},
		"es.service is not where this helper edits": {
			func(b *identityServicesBox) { b.setLayout("systemd_unit_dir", filepath.Join(b.root, "elsewhere")) }, "does not edit it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newIdentityServicesBox(t)
			tc.change(b)
			before := b.everything()
			run := b.services("off", "--apply")
			run.expect(t, 1, "refused")
			if message := identityServicesMessage(run); !strings.Contains(message, tc.want) || !strings.HasSuffix(message, "; nothing was changed") {
				t.Errorf("the message is %q, want %q", message, tc.want)
			}
			if after := b.everything(); !reflect.DeepEqual(before, after) {
				t.Errorf("a refused off changed\n%v\nto\n%v", before, after)
			}
		})
	}
}

// systemd knows a unit as it was when it last read the files. So off --apply
// asks whether systemd can load es.service only after systemd has read them,
// and a plan, which changes nothing, goes by what systemd read last.
func TestRemoteAlphaIdentityServicesOffNeedsAnESUnitThatLoads(t *testing.T) {
	needsIdentityServicesHost(t)
	broken := strings.Replace(identityServicesESUnit, "ExecStart=/usr/local/bin/es", "ExecStart=./es", 1)
	const refusal = "systemd says bad-setting for es.service, so ES cannot start again; repair its unit file first (systemctl status es.service)"
	for name, tc := range map[string]struct {
		read, file string // the unit file as systemd read it last, and as it is now
		args       []string
		result     string
	}{
		"broken since systemd read it":                {identityServicesESUnit, broken, []string{"off", "--apply"}, "refused"},
		"repaired since systemd read it":              {broken, identityServicesESUnit, []string{"off", "--apply"}, "off"},
		"a plan, broken when systemd read it":         {broken, broken, []string{"off"}, "refused"},
		"a plan, broken only since systemd read it":   {identityServicesESUnit, broken, []string{"off"}, "planned"},
		"a plan, repaired only since systemd read it": {broken, identityServicesESUnit, []string{"off"}, "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newIdentityServicesBox(t)
			b.write(b.esUnit, tc.read, 0o644)
			b.ctl("daemon-reload")
			b.write(b.esUnit, tc.file, 0o644)
			before := b.everything()
			run := b.services(tc.args...)
			run.expect(t, map[string]int{"refused": 1}[tc.result], tc.result)
			if message := identityServicesMessage(run); tc.result == "refused" && message != refusal+"; nothing was changed" {
				t.Errorf("the message is %q, want %q", message, refusal)
			}
			if after := b.everything(); tc.result != "off" && !reflect.DeepEqual(before, after) {
				t.Errorf("an off that did nothing changed\n%v\nto\n%v", before, after)
			}
		})
	}
}

// When systemd still ties ES to SPIRE after the edit, the old file comes
// back and nothing is stopped.
func TestRemoteAlphaIdentityServicesOffPutsTheUnitFileBack(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.es(map[string]any{"requires": []string{"spire-agent.service"}, "reads_requires": false})
	before := b.everything()
	run := b.services("off", "--apply")
	run.expect(t, 1, "failed")
	if !strings.Contains(identityServicesMessage(run), "es.service still needs spire-agent.service after the edit") {
		t.Errorf("the message is %q", identityServicesMessage(run))
	}
	delete(before, b.backups)
	after := b.everything()
	delete(after, b.backups)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("a failed off changed\n%v\nto\n%v", before, after)
	}
	reloads := strings.Count(string(spireAgentHelperRead(t, filepath.Join(b.stateDir, "daemon-reloads"))), "reload")
	if reloads < 3 {
		t.Errorf("systemd read its files %d times; want once for the test, once after the edit and once after the old file is back", reloads)
	}
}

// A stop signal ends off, but not before the old file is back and systemd has
// read it: neither a second signal, nor a first one that comes while off puts
// the file back for another reason.
func TestRemoteAlphaIdentityServicesOffPutsTheUnitFileBackThroughASignal(t *testing.T) {
	needsIdentityServicesHost(t)
	for name, tc := range map[string]struct {
		tied   bool // systemd still ties ES to SPIRE after the edit
		signal bool // while systemd reads the edited file
	}{
		"a second signal":                {signal: true},
		"a first signal after a failure": {tied: true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newIdentityServicesBox(t)
			if tc.tied {
				b.es(map[string]any{"requires": []string{"spire-agent.service"}, "reads_requires": false})
			}
			before := b.everything()
			held := func(n int) func() bool {
				return func() bool {
					data, _ := os.ReadFile(filepath.Join(b.stateDir, "held-reloads"))
					return strings.Count(string(data), "\n") == n
				}
			}
			hold := filepath.Join(b.stateDir, "hold-reload")
			// The first reading, before off looks for ties, goes through.
			b.write(hold, map[bool]string{true: "1", false: "2"}[tc.signal], 0o644)
			cmd := b.servicesCommand("off", "--apply")
			var out bytes.Buffer
			cmd.Stdout = &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			n := 1
			if tc.signal {
				b.waitFor("systemd to read the edited file", 20*time.Second, held(n))
				if got := string(spireAgentHelperRead(t, b.esUnit)); got != identityServicesESUnitAfter {
					t.Fatalf("es.service is not edited yet:\n%s", got)
				}
				_ = cmd.Process.Signal(syscall.SIGTERM)
				n++
			}
			b.waitFor("systemd to read the old file", 20*time.Second, held(n))
			for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGHUP, os.Interrupt} {
				_ = cmd.Process.Signal(sig)
				time.Sleep(100 * time.Millisecond)
			}
			if err := os.Remove(hold); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			var report map[string]any
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || report["result"] != "failed" || !strings.HasPrefix(fmt.Sprint(report["message"]), "stopped by SIG") || !strings.Contains(fmt.Sprint(report["actions"]), "put "+b.esUnit+" back as before") {
				t.Errorf("the stopped off reports (%v) %s", err, out.String())
			}
			delete(before, b.backups)
			after := b.everything()
			delete(after, b.backups)
			if !reflect.DeepEqual(before, after) {
				t.Errorf("a stopped off changed\n%v\nto\n%v", before, after)
			}
			if loaded := string(spireAgentHelperRead(t, filepath.Join(b.stateDir, "es.service.loaded-definition"))); !strings.Contains(loaded, fmt.Sprintf("%x", identityServicesESUnit)) {
				t.Error("systemd has not read the old file")
			}
		})
	}
}

// An off that a SIGKILL ended between the edit and systemd's reading of it
// leaves a file that names no service and a systemd that still ties ES to
// them. The next off has systemd read the file first.
func TestRemoteAlphaIdentityServicesOffHasSystemdReadAnEditedFile(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.write(b.esUnit, identityServicesESUnitAfter, 0o644)
	esPID := b.pid("es.service")
	plan := b.services("off")
	plan.expect(t, 0, "planned")
	if !strings.Contains(fmt.Sprint(plan.report["plan"]), "have systemd read every unit file again") {
		t.Errorf("the plan is %v", plan.report["plan"])
	}
	off := b.services("off", "--apply")
	off.expect(t, 0, "off")
	if detail := off.check("unit files")["detail"]; detail != "systemd has read them again" {
		t.Errorf("the report says %q about the unit files", detail)
	}
	b.expectStates("off")
	if b.pid("es.service") != esPID || esPID == 0 {
		t.Errorf("ES had pid %d and has %d; it must keep running", esPID, b.pid("es.service"))
	}
	// The same with the services off: a plan does not say that all is done.
	b.write(b.esUnit, identityServicesESUnit, 0o644)
	b.ctl("daemon-reload")
	b.write(b.esUnit, identityServicesESUnitAfter, 0o644)
	b.services("off").expect(t, 0, "planned")
	b.services("off", "--apply").expect(t, 0, "off")
	b.services("off").expect(t, 0, "off")
	if kept := spireAgentHelperGlob(t, filepath.Join(b.backups, "*")); len(kept) != 0 {
		t.Errorf("off kept old files although it edited none: %v", kept)
	}
}

// systemctl disable has systemd read every unit file. A new drop-in that ties
// ES to SPIRE would take effect only then, and stop ES with the agent.
func TestRemoteAlphaIdentityServicesOffFindsATieThatSystemdHasNotRead(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.newDropIn("es.service", "Requires=spire-agent.service")
	esPID := b.pid("es.service")
	b.services("off", "--apply").expect(t, 0, "off")
	if b.pid("es.service") != esPID || esPID == 0 {
		t.Errorf("ES had pid %d and has %d; it must keep running", esPID, b.pid("es.service"))
	}
	if got := string(spireAgentHelperRead(t, filepath.Join(b.esUnit+".d", "10-order.conf"))); got != "[Unit]\n" {
		t.Errorf("the drop-in is now\n%s", got)
	}
}

// While SPIRE is off, reading a changed unit file can stop ES or Vault by
// itself. Neither off nor on may then say that all is well.
func TestRemoteAlphaIdentityServicesSayWhenReadingStopsAUnit(t *testing.T) {
	needsIdentityServicesHost(t)
	for _, unit := range []string{"vault.service", "es.service"} {
		for _, mode := range []string{"off", "on"} {
			for _, slowly := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s %s, slowly %v", mode, unit, slowly), func(t *testing.T) {
					b := newIdentityServicesBox(t)
					b.services("off", "--apply").expect(t, 0, "off")
					b.newDropIn(unit, "BindsTo=spire-agent.service")
					b.sleeping(unit, map[string]any{"unit_file": filepath.Join(b.unitDir, unit), "reads_requires": true, "stops_slowly": slowly})
					if b.pid(unit) == 0 {
						t.Fatalf("%s does not run before %s", unit, mode)
					}
					run := b.services(mode, "--apply")
					run.expect(t, 1, "failed")
					if message := identityServicesMessage(run); message != unit+" stopped or restarted during these steps; look at it with systemctl status "+unit {
						t.Errorf("%s says %q", mode, message)
					}
					b.expectStates("off")
				})
			}
		}
	}
}

// A stop that systemd has not carried out yet is no reason to report success.
func TestRemoteAlphaIdentityServicesWaitForAJobOfVaultOrES(t *testing.T) {
	b := newIdentityServicesBox(t)
	for _, unit := range []string{"vault.service", "es.service"} {
		job := filepath.Join(b.stateDir, unit+".job")
		b.write(job, "7", 0o644)
		run := b.services("off", "--apply")
		run.expect(t, 1, "failed")
		if message := identityServicesMessage(run); message != "systemd still has a job for "+unit+", which may stop it; look at it with systemctl list-jobs" {
			t.Errorf("off says %q", message)
		}
		b.expectStates("on")
		if err := os.Remove(job); err != nil {
			t.Fatal(err)
		}
	}
	b.expectVaultUntouched()
	// A unit that did not run has nothing to lose, and says nothing about the
	// other one.
	b.write(filepath.Join(b.stateDir, "vault.service.job"), "7", 0o644)
	b.ctl("stop", "es.service")
	b.services("off", "--apply").expect(t, 1, "failed")
	b.ctl("stop", "vault.service")
	b.write(filepath.Join(b.stateDir, "vault.service.job"), "7", 0o644)
	off := b.services("off", "--apply")
	off.expect(t, 0, "off")
	if detail := off.check("vault.service")["detail"]; detail != "was not running before" {
		t.Errorf("off says of a stopped Vault: %v", detail)
	}
}

// Starting a unit stops every running unit that it conflicts with, whichever
// of the two files says so.
func TestRemoteAlphaIdentityServicesOnStopsNoOtherUnit(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.services("off", "--apply").expect(t, 0, "off")
	for _, property := range []string{"Conflicts", "ConflictedBy"} {
		b.sleeping("spire-server.service", map[string]any{"props": map[string]string{property: "vault.service"}})
		for _, args := range [][]string{{"on"}, {"on", "--apply"}} {
			run := b.services(args...)
			run.expect(t, 1, "refused")
			if message := identityServicesMessage(run); message != "spire-server.service and vault.service exclude each other, so starting spire-server.service would stop vault.service; take that Conflicts= out by hand (systemctl cat spire-server.service vault.service shows their files); nothing was changed" {
				t.Errorf("%s: %v says %q", property, args, message)
			}
		}
	}
	// Every service counts, and every unit it names: systemd adds
	// shutdown.target to each.
	b.unit("shutdown.target", map[string]any{"requires": []string{}})
	b.sleeping("spire-server.service", nil)
	b.sleeping("spire-agent.service", map[string]any{"props": map[string]string{"Conflicts": "shutdown.target vault.service"}})
	run := b.services("on", "--apply")
	run.expect(t, 1, "refused")
	if message := identityServicesMessage(run); !strings.HasPrefix(message, "spire-agent.service and vault.service exclude each other") {
		t.Errorf("with an agent that excludes Vault, on says %q", message)
	}
	b.sleeping("spire-agent.service", nil)
	// A unit that does not run has nothing to lose.
	for _, state := range []string{"inactive", "failed"} {
		b.sleeping("backup.service", map[string]any{"props": map[string]string{"ActiveState": state}})
		b.sleeping("spire-server.service", map[string]any{"props": map[string]string{"Conflicts": "backup.service"}})
		on := b.services("on")
		on.expect(t, 0, "planned")
		if plan := fmt.Sprint(on.report["plan"]); !strings.HasPrefix(plan, "[have systemd read every unit file again enable and start spire-server.service ") {
			t.Errorf("on plans %s", plan)
		}
	}
	b.expectVaultUntouched()
}

// A third unit can stop or restart Vault or ES when one of the services starts.
func TestRemoteAlphaIdentityServicesOnSparesES(t *testing.T) {
	needsIdentityServicesHost(t)
	for name, does := range map[string][2]string{
		"vault":         {"stops", "vault.service"},
		"es":            {"stops", "es.service"},
		"vault restart": {"restarts", "vault.service"},
	} {
		unit := does[1]
		t.Run(name, func(t *testing.T) {
			b := newIdentityServicesBox(t)
			// Only the timer is off, so on needs no more of SPIRE than the
			// server's socket.
			b.ctl("disable", "--now", identityServicesTimer)
			account, err := user.Current()
			if err != nil {
				t.Fatal(err)
			}
			group, err := user.LookupGroupId(account.Gid)
			if err != nil {
				t.Fatal(err)
			}
			b.setLayout("spire_user", account.Username)
			b.setLayout("spire_group", group.Name)
			b.setLayout("runtime_dir_root", filepath.Join(b.root, "run"))
			b.listen(b.serverSock)
			if err := os.Chmod(b.serverSock, 0o600); err != nil {
				t.Fatal(err)
			}
			b.unit(identityServicesTimer, map[string]any{"timer": true, "requires": []string{}, does[0]: unit})
			on := b.services("on", "--apply")
			on.expect(t, 1, "failed")
			if message := identityServicesMessage(on); message != unit+" stopped or restarted during these steps; look at it with systemctl status "+unit {
				t.Errorf("on says %q", message)
			}
		})
	}
}

// Every local account may use the agent's socket when its mode lets it.
func TestRemoteAlphaIdentityServicesStatusSeesAnOpenAgentSocket(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.listen(b.agentSock)
	for _, tc := range []struct {
		mode   os.FileMode
		code   int
		result string
	}{{0o600, 0, "on"}, {0o777, 1, "attention"}, {0o620, 1, "attention"}, {0o602, 1, "attention"}} {
		if err := os.Chmod(b.agentSock, tc.mode); err != nil {
			t.Fatal(err)
		}
		status := b.services("status")
		status.expect(t, tc.code, tc.result)
		want := fmt.Sprintf("other accounts can open %s (mode %04o); run sudo systemctl restart spire-agent.service, which makes a new one", b.agentSock, tc.mode)
		if message := identityServicesMessage(status); (message == want) != (tc.code == 1) {
			t.Errorf("with mode %04o status says %q", tc.mode, message)
		}
	}
}

// Like off, on has systemd read every unit file before it looks at the units.
// Only the main processes of ES and Vault come first, because reading a file
// can stop them.
func TestRemoteAlphaIdentityServicesOnReadsTheUnitFilesFirst(t *testing.T) {
	b := newIdentityServicesBox(t)
	log := filepath.Join(b.stateDir, "systemctl.log")
	for _, mode := range []string{"on", "off"} {
		b.write(log, "", 0o644)
		run := b.services(mode, "--apply")
		run.expect(t, 0, mode)
		before, _, read := strings.Cut(string(spireAgentHelperRead(t, log)), `["daemon-reload"]`)
		var asked []string
		for _, line := range strings.Split(strings.TrimSpace(before), "\n") {
			call, _, _ := strings.Cut(line, `", "--property=ActiveState,SubState,MainPID,`)
			asked = append(asked, call)
		}
		if want := []string{`["show", "es.service`, `["show", "vault.service`}; !read || !slices.Equal(asked, want) {
			t.Errorf("%s asks systemd for %q before it has it read the unit files, want %q", mode, asked, want)
		}
		b.write(log, "", 0o644)
		b.services(mode)
		if strings.Contains(string(spireAgentHelperRead(t, log)), "daemon-reload") {
			t.Errorf("a plan of %s has systemd read its files", mode)
		}
	}
}

// ES reads es.json when it starts. systemd cuts its start time to the second,
// so only a start in a later second is surely after the change.
func TestRemoteAlphaIdentityServicesOffNeedsAnESFromAfterTheChange(t *testing.T) {
	b := newIdentityServicesBox(t)
	// A file that is moved into place keeps the time of its last edit.
	if err := os.Chtimes(b.esConfig, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	var info unix.Stat_t
	if err := unix.Stat(b.esConfig, &info); err != nil {
		t.Fatal(err)
	}
	changed := info.Ctim.Sec
	started := func(second int64) {
		b.es(map[string]any{"props": map[string]string{"ExecMainStartTimestamp": fmt.Sprintf("@%d", second)}})
	}
	started(changed)
	b.services("off").expect(t, 1, "refused")
	started(changed + 1)
	b.services("off").expect(t, 0, "planned")
	// An ES that does not run has no runs.
	started(changed)
	b.ctl("stop", "es.service")
	b.services("off").expect(t, 0, "planned")
}

// A container that ends between docker's list and the look at its folders is
// no user of SPIRE, and does not stop off.
func TestRemoteAlphaIdentityServicesOffWithAContainerThatEnds(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.write(b.containers, `{"0123456789abcdef": null, "fedcba9876543210": ["/srv"]}`, 0o644)
	run := b.services("off")
	run.expect(t, 0, "planned")
	if detail := run.check("running containers")["detail"]; detail != "none of 2 has SPIRE's folder mounted" {
		t.Errorf("the report says %q", detail)
	}
}

// systemd's word is not enough: a SPIRE program that it does not know may
// still hand out identities.
func TestRemoteAlphaIdentityServicesFindsSPIREProgramsOutsideTheUnits(t *testing.T) {
	b := newIdentityServicesBox(t)
	// Programs that only call themselves SPIRE: of another account, also one
	// that is root through a set-ID program, and of root in a container.
	processOf(t, b.proc, 201, "65534\t65534\t65534\t65534", "host", "spire-agent", "run")
	processOf(t, b.proc, 202, "65534\t0\t0\t0", "host", "spire-server", "run")
	processOf(t, b.proc, 203, "0\t0\t0\t0", "container", "spire-agent", "run")
	// The units' own programs, other commands of theirs, and other programs.
	spireProcess(t, b.proc, b.pid("spire-agent.service"), "/usr/local/bin/spire-agent", "run", "-config", "agent.conf")
	spireProcess(t, b.proc, b.pid("spire-server.service"), "/usr/local/bin/spire-server", "run", "-config", "server.conf")
	spireProcess(t, b.proc, 101, "/usr/local/bin/spire-agent", "healthcheck")
	spireProcess(t, b.proc, 102, "/usr/local/bin/spire-server")
	spireProcess(t, b.proc, 103, "/usr/bin/tail", "run", "spire-agent")
	spireProcess(t, b.proc, 104)
	if err := os.Mkdir(filepath.Join(b.proc, "105"), 0o755); err != nil { // it ended meanwhile
		t.Fatal(err)
	}
	b.write(filepath.Join(b.proc, "uptime"), "", 0o644)
	b.services("status").expect(t, 0, "on")
	b.services("off").expect(t, 0, "planned")

	stray := filepath.Join(b.proc, "4242")
	const said = "process 4242 runs spire-agent outside systemd's units; end it with sudo kill -9 4242"
	found := func(what string) {
		t.Helper()
		status := b.services("status")
		status.expect(t, 1, "attention")
		if check := status.check("SPIRE programs"); check["state"] != "attention" || check["detail"] != said {
			t.Errorf("%s: status says %v", what, check)
		}
		if message := identityServicesMessage(status); message != "neither all on nor all off: "+said {
			t.Errorf("%s: status sums up %q", what, message)
		}
		if check := b.agentHelper("status").check("SPIRE programs"); check["state"] != "attention" || check["detail"] != said {
			t.Errorf("%s: the SPIRE agent helper says %v", what, check)
		}
		on := b.services("on", "--apply")
		on.expect(t, 1, "refused")
		if message := identityServicesMessage(on); message != said+", then run this again; nothing was changed" {
			t.Errorf("%s: on says %q", what, message)
		}
	}
	spireProcess(t, b.proc, 4242, "/usr/local/bin/spire-agent", "run", "-joinTokenFile", "token")
	found("SPIRE is on")
	// SPIRE's own account counts as root does.
	account, err := user.Lookup("daemon")
	if err != nil {
		t.Skipf("this host has no account daemon: %v", err)
	}
	processOf(t, b.proc, 4242, strings.Repeat(account.Uid+"\t", 4), "host", "/usr/local/bin/spire-agent", "run")
	b.services("status").expect(t, 0, "on")
	b.setLayout("spire_user", "daemon")
	found("SPIRE's account runs it")
	// Where the helper may not look at the namespace, the program counts.
	namespace := filepath.Join(stray, "ns", "pid")
	if err := os.Remove(namespace); err != nil {
		t.Fatal(err)
	}
	b.write(namespace, "", 0o644)
	found("its namespace cannot be read")
	processOf(t, b.proc, 4242, "0\t0\t0\t0", "host", "/usr/local/bin/spire-agent", "run")
	found("root runs it and SPIRE has an account")
	for _, dir := range []string{stray, filepath.Join(b.proc, strconv.Itoa(b.pid("spire-agent.service"))), filepath.Join(b.proc, strconv.Itoa(b.pid("spire-server.service")))} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	b.services("off", "--apply").expect(t, 0, "off")
	b.services("status").expect(t, 0, "off")
	spireProcess(t, b.proc, 4242, "/usr/local/bin/spire-agent", "run")
	found("SPIRE is off")
	for _, unit := range identityServicesUnits {
		b.sleeping(unit, map[string]any{"unit_file": filepath.Join(b.unitDir, unit)})
	}
	found("the units are gone")
}

// An ES whose configuration names the socket cannot start a run without SPIRE.
// Whoever switched SPIRE off by hand, or put an older es.json back, sees that.
func TestRemoteAlphaIdentityServicesStatusOfAnOlderESWithoutSPIRE(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.services("off", "--apply").expect(t, 0, "off")
	b.writeJSON(b.esConfig, map[string]any{"execution": map[string]any{"spire_workload_api_socket_path": "/run/spire/sockets/agent.sock"}})
	fails := b.esConfig + " names the SPIRE agent's socket, so every run of this ES fails without SPIRE; "
	status := func(want string) {
		t.Helper()
		run := b.services("status")
		run.expect(t, 1, "attention")
		if message := identityServicesMessage(run); message != want {
			t.Errorf("status says %q, want %q", message, want)
		}
	}
	status(fails + "run sudo scripts/remote_alpha_identity_services.sh on --apply")
	b.write(b.esConfig, "{", 0o644)
	unread := b.services("status")
	unread.expect(t, 0, "off")
	if message := identityServicesMessage(unread); message != "switched off on purpose; sudo scripts/remote_alpha_identity_services.sh on --apply switches them on; "+b.esConfig+" is not an ES configuration" {
		t.Errorf("with a broken ES configuration status says %q", message)
	}
	b.writeJSON(b.esConfig, map[string]any{"execution": map[string]any{"spire_workload_api_socket_path": "/run/spire/sockets/agent.sock"}})
	for _, unit := range identityServicesUnits {
		b.unit(unit, map[string]any{"argv": []string{"/bin/sleep", "1"}, "requires": []string{}, "unit_file": filepath.Join(b.unitDir, unit)})
	}
	status(fails + "upgrade ES with scripts/remote_alpha_upgrade_es.sh")
}

// While off is at work, no ES upgrade or restore puts another es.json in
// place. on reads no es.json and needs no such lock.
func TestRemoteAlphaIdentityServicesOnlyOffNeedsTheLockOfTheESConfiguration(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.hold(b.configLock)
	off := b.services("off")
	off.expect(t, 1, "refused")
	want := "the user identity helper (scripts/remote_alpha_user_identity.sh), the ES upgrade (scripts/remote_alpha_upgrade_es.sh), the service upgrade (scripts/remote_alpha_upgrade_service.sh), " +
		"the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh), the host updates (scripts/remote_alpha_host_updates.sh), " +
		"the ES config/TLS preparation (scripts/remote_alpha_prepare_es_config_tls.sh), the ARS or EGS hardening " +
		"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or the recovery reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds " + b.configLock +
		"; run this again once it has finished (fuser -v " + b.configLock + " lists each process that has it open); nothing was changed"
	if message := identityServicesMessage(off); message != want {
		t.Errorf("off says %q, want %q", message, want)
	}
	b.services("on").expect(t, 0, "on")
	b.services("status").expect(t, 0, "on")
}

func TestRemoteAlphaIdentityServicesStatus(t *testing.T) {
	b := newIdentityServicesBox(t)
	config := string(spireAgentHelperRead(t, b.esConfig))
	for text, want := range map[string]string{
		config: "no ES run uses them",
		`{"execution": {"spire_workload_api_socket_path": "/run/spire/sockets/agent.sock"}}`: "ES's runs use them",
		"{": b.esConfig + " is not an ES configuration",
	} {
		b.write(b.esConfig, text, 0o644)
		on := b.services("status")
		on.expect(t, 0, "on")
		if message := identityServicesMessage(on); message != want {
			t.Errorf("with the ES configuration %s the message is %q, want %q", text, message, want)
		}
	}
	b.write(b.esConfig, config, 0o644)
	b.es(map[string]any{"props": map[string]string{"ExecMainStartTimestamp": "@1"}})
	if message := identityServicesMessage(b.services("status")); message != "es.service may have started before "+b.esConfig+" last changed, so its runs may still use them" {
		t.Errorf("with an ES from before its configuration changed the message is %q", message)
	}
	b.es(nil)

	// Stopped but still enabled, failed, and running but not enabled: someone
	// or something else did that, and it is not "off".
	b.ctl("stop", "spire-server.service")
	stopped := b.services("status")
	stopped.expect(t, 1, "attention")
	if message := identityServicesMessage(stopped); message != "neither all on nor all off; run sudo scripts/remote_alpha_identity_services.sh off or on" {
		t.Errorf("with a stopped server the message is %q", message)
	}
	if check := stopped.check("spire-server.service"); check["state"] != "attention" || check["detail"] != "inactive and enabled" {
		t.Errorf("a stopped server is reported as %v", check)
	}
	b.services("off", "--apply").expect(t, 0, "off")
	b.write(filepath.Join(b.stateDir, "spire-server.service.failed"), "", 0o644)
	failed := b.services("status")
	failed.expect(t, 1, "attention")
	if check := failed.check("spire-server.service"); check["detail"] != "failed and disabled" {
		t.Errorf("a failed server is reported as %v", check)
	}
	b.services("off", "--apply").expect(t, 0, "off")
	for _, unit := range identityServicesUnits {
		b.sleeping(unit, map[string]any{"props": map[string]string{"ActiveState": "failed"}})
	}
	b.services("status").expect(t, 1, "attention")
	for _, unit := range identityServicesUnits {
		b.sleeping(unit, map[string]any{"timer": unit == identityServicesTimer})
	}
	b.services("status").expect(t, 0, "off")
	b.ctl("start", "spire-server.service")
	unasked := b.services("status")
	unasked.expect(t, 1, "attention")
	if check := unasked.check("spire-server.service"); check["detail"] != "active and disabled" {
		t.Errorf("a server that runs but does not start at boot is reported as %v", check)
	}
}

// agentHelper runs the SPIRE agent helper on this box. Its layout has none of
// the fields that only the identity services helper has.
func (b *identityServicesBox) agentHelper(args ...string) spireAgentHelperRun {
	b.t.Helper()
	var layout map[string]any
	if err := json.Unmarshal(spireAgentHelperRead(b.t, b.layoutPath), &layout); err != nil {
		b.t.Fatal(err)
	}
	for _, key := range []string{"es_config", "config_lock_path", "docker_bin", "backup_root", "unit_stop_timeout_seconds"} {
		delete(layout, key)
	}
	full, module := b.layoutPath, b.module
	defer func() { b.layoutPath, b.module = full, module }()
	b.module = filepath.Join(b.root, "src/remote_alpha_spire_agent.py")
	b.layoutPath = filepath.Join(b.root, "agent-helper-layout.json")
	b.writeJSON(b.layoutPath, layout)
	return b.helper(args...)
}

// TestRemoteAlphaSPIREAgentHelperWithSPIRESwitchedOff: its status says that
// SPIRE is off on purpose, and its other modes name the way back on.
func TestRemoteAlphaSPIREAgentHelperWithSPIRESwitchedOff(t *testing.T) {
	b := newIdentityServicesBox(t)
	const on = "sudo scripts/remote_alpha_identity_services.sh on --apply"
	b.services("off", "--apply").expect(t, 0, "off")
	status := b.agentHelper("status")
	status.expect(t, 0, "switched off")
	if message := identityServicesMessage(status); message != "SPIRE is switched off on purpose; "+on+" switches it on. Nothing else was checked" {
		t.Errorf("status says %q", message)
	}
	for _, unit := range identityServicesUnits {
		if check := status.check(unit); check["state"] != "ok" || check["detail"] != "switched off" {
			t.Errorf("%s: %v", unit, check)
		}
	}
	for _, mode := range []string{"pin", "recover", "refresh"} {
		run := b.agentHelper(mode, "--apply")
		run.expect(t, 1, "refused")
		if message := identityServicesMessage(run); message != "spire-server.service is switched off; run "+on+" first; nothing was changed" {
			t.Errorf("%s says %q", mode, message)
		}
	}
	b.expectStates("off")

	// With only one of the two off, or stopped by itself, SPIRE is not
	// switched off.
	notOff := func(what string) {
		t.Helper()
		if run := b.agentHelper("status"); run.code != 1 || run.report["result"] == "switched off" {
			t.Errorf("%s: %s", what, run)
		}
	}
	enabled := filepath.Join(b.stateDir, "spire-agent.service.enabled")
	b.write(enabled, "", 0o644)
	notOff("the agent starts at boot")
	if err := os.Remove(enabled); err != nil {
		t.Fatal(err)
	}
	b.agentHelper("status").expect(t, 0, "switched off")
	b.write(filepath.Join(b.stateDir, "spire-server.service.failed"), "", 0o644)
	notOff("the server failed")
	if message := identityServicesMessage(b.agentHelper("recover")); message != "spire-server.service is failed; start it first; nothing was changed" {
		t.Errorf("recover with a failed server says %q", message)
	}
}

func TestRemoteAlphaIdentityServicesAbsentUnits(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.services("off", "--apply").expect(t, 0, "off")
	// systemd knows no unit without a file.
	absent := func(unit string, gone bool) {
		fields := map[string]any{"argv": []string{"/bin/sleep", "1"}, "requires": []string{}, "timer": unit == identityServicesTimer}
		if gone {
			fields["unit_file"] = filepath.Join(b.unitDir, unit)
		}
		b.unit(unit, fields)
	}
	for _, unit := range identityServicesUnits[1:] {
		absent(unit, true)
		on := b.services("on", "--apply")
		on.expect(t, 1, "refused")
		if message := identityServicesMessage(on); message != unit+" is not on this host; nothing was changed" {
			t.Errorf("without %s on says %q", unit, message)
		}
		absent(unit, false)
	}
	// Only the timer is left, and it is on: nothing for it to refresh.
	absent(identityServicesUnits[1], true)
	absent(identityServicesUnits[2], true)
	b.ctl("enable", "--now", identityServicesTimer)
	b.services("status").expect(t, 1, "attention")
	b.services("off", "--apply").expect(t, 0, "off")
	absent(identityServicesUnits[1], false)
	absent(identityServicesUnits[2], false)

	absent(identityServicesTimer, true)
	b.services("status").expect(t, 0, "off")
	on := b.services("on")
	on.expect(t, 0, "planned")
	if plan := fmt.Sprint(on.report["plan"]); strings.Contains(plan, identityServicesTimer) || !strings.Contains(plan, "spire-agent.service") || strings.Contains(plan, "vault") {
		t.Errorf("without the timer, on plans %s", plan)
	}

	for _, unit := range identityServicesUnits {
		absent(unit, true)
	}
	status := b.services("status")
	status.expect(t, 0, "absent")
	if message := identityServicesMessage(status); message != "this host has no SPIRE" {
		t.Errorf("status of a host without SPIRE says %q", message)
	}
	b.services("off", "--apply").expect(t, 0, "off")
}

// Every tool that asks whether SPIRE is switched off, or whether the running ES
// has read its configuration, answers in the same way.
func TestRemoteAlphaToolsJudgeSPIREAndTheRunningESAlike(t *testing.T) {
	const (
		agentHelper  = "scripts/internal/remote_alpha_spire_agent.py"
		spireSwitch  = "scripts/internal/remote_alpha_identity_services.py"
		boundaryTool = "scripts/internal/remote_alpha_runtime_security_boundary_check.sh"
	)
	requireSameBlock(t, [2]string{"# --- SPIRE's state ---\n", "# --- end of SPIRE's state ---\n"}, []string{agentHelper, upgradeESPython, boundaryTool})
	requireSameBlock(t, [2]string{"# --- the running ES ---\n", "# --- end of the running ES ---\n"}, []string{spireSwitch, boundaryTool})
}

func TestRemoteAlphaIdentityServicesUsage(t *testing.T) {
	b := newIdentityServicesBox(t)
	driver := filepath.Join(b.root, "identity-services-driver.py")
	b.write(driver, identityServicesDriver, 0o644)
	run := func(args ...string) (int, string) {
		cmd := exec.Command(b.python, append([]string{"-I", "-B", driver, filepath.Join(b.root, "src/remote_alpha_identity_services.py"), b.layoutPath}, args...)...)
		cmd.Dir = executionSubstrateRepoRoot
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if code, out := run("status", "--apply"); code != 2 || !strings.Contains(out, "--apply is only for off and on") {
		t.Errorf("status --apply: %d %s", code, out)
	}
	if code, out := run("sideways"); code != 2 {
		t.Errorf("an unknown mode: %d %s", code, out)
	}
	b.setLayout("required_euid", os.Geteuid()+1)
	if code, out := run("off", "--apply"); code != 2 || !strings.Contains(out, "must run as root; use: sudo scripts/remote_alpha_identity_services.sh") {
		t.Errorf("not root: %d %s", code, out)
	}
	b.expectNoRun()
}

// expectNoRun checks that no service was touched since the box was built.
func (b *identityServicesBox) expectNoRun() {
	b.t.Helper()
	if strings.Contains(string(spireAgentHelperRead(b.t, filepath.Join(b.stateDir, "systemctl.log"))), `"disable"`) {
		b.t.Error("a service was disabled")
	}
}

// hold keeps another process on the lock at path until the test ends.
func (b *identityServicesBox) hold(path string) {
	b.t.Helper()
	b.write(path, "", 0o600)
	held := exec.Command(b.python, "-I", "-c", "import fcntl, sys; f = open(sys.argv[1], 'w'); fcntl.flock(f, fcntl.LOCK_EX); print('held', flush=True); sys.stdin.read()", path)
	held.Dir = b.root
	stdin, err := held.StdinPipe()
	if err != nil {
		b.t.Fatal(err)
	}
	stdout, err := held.StdoutPipe()
	if err != nil {
		b.t.Fatal(err)
	}
	if err := held.Start(); err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = stdin.Close(); _ = held.Wait() })
	if _, err := stdout.Read(make([]byte, 4)); err != nil {
		b.t.Fatal(err)
	}
}

// The helper and the SPIRE agent helper share one lock.
func TestRemoteAlphaIdentityServicesTakesTheSPIREAgentHelpersLock(t *testing.T) {
	b := newIdentityServicesBox(t)
	lock := filepath.Join(b.root, "run/lock/lock")
	if err := os.Mkdir(filepath.Dir(lock), 0o700); err != nil {
		t.Fatal(err)
	}
	b.hold(lock)
	for _, mode := range []string{"off", "on"} {
		run := b.services(mode, "--apply")
		run.expect(t, 1, "refused")
		if !strings.Contains(identityServicesMessage(run), "holds the lock") {
			t.Errorf("%s says %q", mode, identityServicesMessage(run))
		}
	}
	b.expectNoRun()
}

func TestRemoteAlphaIdentityServicesLayoutPinsBoxValues(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	driver := filepath.Join(t.TempDir(), "driver.py")
	if err := os.WriteFile(driver, []byte(identityServicesDriver), 0o644); err != nil {
		t.Fatal(err)
	}
	dump := exec.Command(python, "-I", "-B", driver, filepath.Join(executionSubstrateRepoRoot, "scripts/internal/remote_alpha_identity_services.py"), "--dump-layout")
	dump.Dir = filepath.Dir(driver)
	out, err := dump.Output()
	if err != nil {
		t.Fatal(err)
	}
	var layout map[string]any
	if err := json.Unmarshal(out, &layout); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"units":           []any{"execution-substrate-spire-bundle-refresh.timer", "spire-agent.service", "spire-server.service"},
		"dependent_units": []any{},
		"es_unit":         "es.service",
		"es_config":       "/etc/execution-substrate/es.json",
		"vault_unit":      "vault.service",
		"docker_bin":      "/usr/bin/docker",
		"backup_root":     "/var/backups/execution-substrate-identity-services",
		"required_euid":   0.0,
		"agent_socket":    "/run/spire/sockets/agent.sock",
		"proc_dir":        "/proc",
		"spire_user":      "spire",
		// The lock of the ES upgrade and the user identity helper.
		"config_lock_path": "/run/execution-substrate-remote-alpha-user-identity.lock",
	}
	for key, value := range want {
		if !reflect.DeepEqual(layout[key], value) {
			t.Errorf("%s is %v, want %v", key, layout[key], value)
		}
	}
}

// Off and on with a real SPIRE server and agent: first within the life of the
// agent's identity, then after it has expired, which needs a new one.
func TestRemoteAlphaIdentityServicesOffAndOnAgainstRealSPIRE(t *testing.T) {
	spire := newSPIREAgentHelperBox(t, "60s")
	spire.bootstrapLikeTheBox()
	spire.ctl("stop", "es.service")
	for _, unit := range []string{"spire-server.service", "spire-agent.service"} {
		spire.ctl("enable", "--now", unit)
	}
	spire.helper("pin", "--apply").expect(t, 0, "ok")
	b := withIdentityServices(spire)
	b.setLayout("proc_dir", "/proc")
	b.ctl("enable", "--now", "es.service")
	b.expectStates("on")
	esPID := b.pid("es.service")
	agentID, _ := b.localAgentID(b.dataDir)
	entries := len(b.entries())
	serverConf, agentConf := string(spireAgentHelperRead(t, b.serverConf)), string(spireAgentHelperRead(t, b.agentConf))

	b.services("off", "--apply").expect(t, 0, "off")
	b.expectStates("off")
	b.services("on").expect(t, 0, "planned")
	b.expectStates("off")
	// An agent that was killed left its socket, which every account may use.
	b.listen(b.agentSock)
	if err := os.Chmod(b.agentSock, 0o777); err != nil {
		t.Fatal(err)
	}
	on := b.services("on", "--apply")
	on.expect(t, 0, "on")
	if info, err := os.Lstat(b.agentSock); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the agent's socket after on: %v, %v; want mode 0600", info, err)
	}
	b.expectVaultUntouched()
	if !strings.Contains(fmt.Sprint(on.report["actions"]), "agent healthy with identity") {
		t.Errorf("on does not say that it checked the agent: %s", on)
	}
	b.expectStates("on")
	if id, _ := b.localAgentID(b.dataDir); id != agentID {
		t.Errorf("the agent's identity changed from %s to %s although it was still valid", agentID, id)
	}

	off := b.services("off", "--apply")
	off.expect(t, 0, "off")
	_, notAfter := b.localAgentID(b.dataDir)
	b.waitFor("the agent's identity to expire", 90*time.Second, func() bool { return time.Now().After(notAfter.Add(time.Second)) })
	b.services("on", "--apply").expect(t, 0, "on")
	b.expectStates("on")
	if id, _ := b.localAgentID(b.dataDir); id == agentID || id == "" {
		t.Errorf("the agent has the identity %q, want a new one", id)
	}
	if b.pid("es.service") != esPID || esPID == 0 {
		t.Errorf("ES had pid %d and has %d; it must keep running", esPID, b.pid("es.service"))
	}
	if got := len(b.entries()); got < entries {
		t.Errorf("SPIRE had %d entries and has %d", entries, got)
	}
	if string(spireAgentHelperRead(t, b.serverConf)) != serverConf || string(spireAgentHelperRead(t, b.agentConf)) != agentConf {
		t.Error("a SPIRE configuration file changed")
	}
	again := b.services("on", "--apply")
	again.expect(t, 0, "on")
	if message := identityServicesMessage(again); message != "nothing to change" {
		t.Errorf("a second on says %q", message)
	}

	b.services("off", "--apply").expect(t, 0, "off")
	server := exec.Command(b.realServer, "run", "-config", b.serverConf)
	server.Dir = b.root
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	stray := fmt.Sprintf("process %d runs spire-server outside systemd's units; end it with sudo kill -9 %[1]d", server.Process.Pid)
	unknown := b.services("status")
	unknown.expect(t, 1, "attention")
	if check := unknown.check("SPIRE programs"); check["detail"] != stray {
		t.Errorf("with a SPIRE server that systemd does not know, status says %v, want %q", check, stray)
	}
	// It leaves its socket. The next on works all the same.
	_ = server.Process.Kill()
	_ = server.Wait()
	b.expectStates("off")

	// on looks at the agent's socket too.
	b.unit("spire-agent.service", map[string]any{"argv": []string{b.realAgent, "run", "-config", b.agentConf}, "requires": []string{"spire-server.service"}, "socket": b.agentSock, "socket_mode": 0o660})
	for _, result := range []string{"failed", "refused"} {
		open := b.services("on", "--apply")
		open.expect(t, 1, result)
		if message := identityServicesMessage(open); !strings.HasPrefix(message, "other accounts can open "+b.agentSock+" (mode 0660); run sudo systemctl restart spire-agent.service, which makes a new one") {
			t.Errorf("with an open socket, on says %q", message)
		}
		if removed := strings.Contains(fmt.Sprint(open.report["actions"]), "removed "+b.serverSock+", left by a program that was killed"); removed != (result == "failed") {
			t.Errorf("whether the first on removed the killed server's socket, and only that one: %v in %s", removed, open)
		}
	}
	b.services("off", "--apply").expect(t, 0, "off")
	b.unit("spire-agent.service", map[string]any{"argv": []string{b.realAgent, "run", "-config", b.agentConf}, "requires": []string{"spire-server.service"}, "socket": b.agentSock})

	// on checks SPIRE as a whole at its end.
	b.setLayout("proc_dir", b.proc)
	there, away := filepath.Join(b.proc, "4242"), filepath.Join(b.root, "away")
	spireProcess(t, b.proc, 4242, "/usr/local/bin/spire-agent", "run")
	if err := os.Rename(there, away); err != nil {
		t.Fatal(err)
	}
	b.unit(identityServicesTimer, map[string]any{"timer": true, "requires": []string{}, "leaves": []string{away, there}})
	beside := b.services("on", "--apply")
	beside.expect(t, 1, "failed")
	if message := identityServicesMessage(beside); message != "SPIRE is not on after these steps: process 4242 runs spire-agent outside systemd's units; end it with sudo kill -9 4242" {
		t.Errorf("with an agent that systemd does not know, on says %q", message)
	}
	if err := os.RemoveAll(there); err != nil {
		t.Fatal(err)
	}
	b.unit(identityServicesTimer, map[string]any{"timer": true, "requires": []string{}})
	b.services("off", "--apply").expect(t, 0, "off")

	b.setLayout("dependent_unit_timeout_seconds", 1)
	b.unit(identityServicesTimer, map[string]any{"timer": true, "requires": []string{}, "props": map[string]string{"ActiveState": "activating"}})
	stuck := b.services("on", "--apply")
	stuck.expect(t, 1, "failed")
	if message := identityServicesMessage(stuck); message != identityServicesTimer+" is activating and enabled after systemctl enable --now" {
		t.Errorf("with a timer that does not come up, on says %q", message)
	}
}
