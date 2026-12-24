package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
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

// The fake docker reads the running containers and their mounts from a file.
const identityServicesFakeDocker = `import json, os, sys
containers = json.load(open(%q))
args = sys.argv[1:]
if os.umask(0) != 0o077:
    sys.exit("fake docker: others may open what this helper's commands create")
if args == ["ps", "--quiet", "--no-trunc"]:
    print("\n".join(containers))
elif args[:3] == ["inspect", "--format", "{{range .Mounts}}{{println .Source}}{{end}}"] and len(args) == 4:
    print("\n".join(containers[args[3]]))
else:
    sys.exit("fake docker: unexpected arguments %%r" %% (args,))
`

// identityServicesESUnit is es.service as the box has it: the SPIRE agent
// among the units it requires.
const identityServicesESUnit = `[Unit]
Description=Execution Substrate
# Requires=spire-agent.service is what this helper removes
After=network-online.target spire-agent.service
Requires=ars.service spire-agent.service

[Service]
Environment=Requires=spire-agent.service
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
Environment=Requires=spire-agent.service
ExecStart=/usr/local/bin/es

[Install]
WantedBy=multi-user.target
`

// identityServicesBox is a box whose units are sleeping processes. Tests that
// switch the services on with a real SPIRE build theirs from
// newSPIREAgentHelperBox.
type identityServicesBox struct {
	*spireAgentHelperBox
	esUnit     string
	esConfig   string
	containers string
	backups    string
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
	b := &spireAgentHelperBox{t: t, root: t.TempDir(), python: python}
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
		containers:          filepath.Join(b.root, "containers.json"),
		backups:             filepath.Join(b.root, "backups"),
	}
	var units map[string]any
	unitsPath := filepath.Join(b.stateDir, "units.json")
	if err := json.Unmarshal(spireAgentHelperRead(b.t, unitsPath), &units); err != nil {
		b.t.Fatal(err)
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		b.t.Fatal(err)
	}
	argv := []string{sleepBin, "100000"}
	units["vault.service"] = map[string]any{"argv": argv, "requires": []string{}}
	units["es.service"] = map[string]any{"argv": argv, "requires": []string{}, "unit_file": box.esUnit, "reads_requires": true}
	b.writeJSON(unitsPath, units)
	b.write(box.esUnit, identityServicesESUnit, 0o644)
	b.writeJSON(box.esConfig, map[string]any{"execution": map[string]any{}})
	b.writeJSON(box.containers, map[string][]string{"c0ffee0000000000": {"/srv/execution/staging/run-1"}})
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
	b.setLayout("docker_bin", docker)
	b.setLayout("backup_root", box.backups)
	b.ctl("daemon-reload")
	b.ctl("enable", "--now", "vault.service")
	box.vaultPID = b.pid("vault.service")
	return box
}

// expectVaultUntouched checks that Vault runs on as it did from the start,
// and that the helper gave systemd no command that names it.
func (b *identityServicesBox) expectVaultUntouched() {
	b.t.Helper()
	_, err := os.Stat(filepath.Join(b.stateDir, "vault.service.enabled"))
	if pid := b.pid("vault.service"); pid != b.vaultPID || pid == 0 || err != nil {
		b.t.Errorf("Vault had pid %d and has %d, and it starts at boot: %v", b.vaultPID, pid, err == nil)
	}
	named := []string{}
	for _, line := range strings.Split(string(spireAgentHelperRead(b.t, filepath.Join(b.stateDir, "systemctl.log"))), "\n") {
		if strings.Contains(line, "vault") {
			named = append(named, line)
		}
	}
	if want := []string{`["enable", "--now", "vault.service"]`}; !slices.Equal(named, want) {
		b.t.Errorf("commands that name Vault: %v, want only the test's own %v", named, want)
	}
}

func (b *identityServicesBox) services(args ...string) spireAgentHelperRun {
	b.t.Helper()
	driver := filepath.Join(b.root, "identity-services-driver.py")
	b.write(driver, identityServicesDriver, 0o644)
	full := append([]string{"-I", "-B", driver, filepath.Join(b.root, "src/remote_alpha_identity_services.py"), b.layoutPath}, args...)
	cmd := exec.Command(b.python, append(full, "--json")...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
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

	// ES's old unit file is back, as after a restore: off edits it again.
	b.write(b.esUnit, identityServicesESUnit, 0o644)
	b.ctl("daemon-reload")
	b.services("off", "--apply").expect(t, 0, "off")
	if got := string(spireAgentHelperRead(t, b.esUnit)); got != identityServicesESUnitAfter {
		t.Errorf("es.service is now\n%s", got)
	}
}

// Every way in which a unit file ties ES to one of the services goes, and only
// from the [Unit] section. What ties it to another unit stays, Vault included.
func TestRemoteAlphaIdentityServicesOffRemovesEveryKindOfDependency(t *testing.T) {
	b := newIdentityServicesBox(t)
	kinds := []string{"Requires", "Requisite", "BindsTo", "PartOf", "Upholds", "Wants", "After"}
	unit, want := "[Unit]\n", "[Unit]\n"
	for _, kind := range kinds {
		unit += kind + "=vault.service spire-server.service\n"
		want += kind + "=vault.service\n"
	}
	// systemd skips a section whose name starts with X-.
	const rest = "[X-Notes]\nAfter=spire-server.service\n"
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
		b.unit("spire-server.service", map[string]any{"argv": []string{"/bin/sleep", "100000"}, "requires": []string{}, "props": props})
	}
	refused := func(what, user string) {
		t.Helper()
		run := b.services("off")
		run.expect(t, 1, "refused")
		if message := identityServicesMessage(run); message != user+" needs spire-server.service; this helper only takes es.service off it; nothing was changed" {
			t.Errorf("%s: the message is %q", what, message)
		}
	}
	for _, property := range []string{"RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "UpheldBy", "WantedBy"} {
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

// Off says so when a service does not stop, and when ES did not keep running.
func TestRemoteAlphaIdentityServicesOffFailures(t *testing.T) {
	needsIdentityServicesHost(t)
	sleeping := func(more map[string]any) map[string]any {
		unit := map[string]any{"argv": []string{"/bin/sleep", "100000"}, "requires": []string{}}
		maps.Copy(unit, more)
		return unit
	}
	for name, tc := range map[string]struct {
		change func(*identityServicesBox)
		want   string
	}{
		"the SPIRE server does not stop": {
			func(b *identityServicesBox) {
				b.unit("spire-server.service", sleeping(map[string]any{"props": map[string]string{"ActiveState": "deactivating"}}))
			}, "spire-server.service is deactivating and disabled after systemctl disable --now",
		},
		"ES stops with the SPIRE agent": {
			func(b *identityServicesBox) {
				b.unit("es.service", sleeping(map[string]any{"requires": []string{"spire-agent.service"}, "unit_file": b.esUnit}))
				b.unit("spire-agent.service", sleeping(map[string]any{"requires": []string{"spire-server.service"}, "props": map[string]string{"RequiredBy": ""}}))
			}, "es.service stopped or restarted during these steps; look at it with systemctl status es.service",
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
	b.ctl("daemon-reload")
	b.ctl("stop", "es.service")
	run := b.services("off", "--apply")
	run.expect(t, 0, "off")
	if got := string(spireAgentHelperRead(t, dropIn)); got != "[Unit]\n[Service]\nUser=es\n" {
		t.Errorf("the drop-in is now\n%s", got)
	}
	if run.check("es.service")["detail"] != "was not running before either" {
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
				b.unit("vault.service", map[string]any{"argv": []string{"/bin/sleep", "100000"}, "requires": []string{"spire-server.service"}})
			}, "vault.service needs spire-server.service",
		},
		"a dependency over two lines": {
			func(b *identityServicesBox) {
				b.write(b.esUnit, "[Unit]\nRequires=spire-agent.service \\\n  ars.service\n", 0o644)
				b.ctl("daemon-reload")
			}, "over two lines",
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

// When systemd still ties ES to SPIRE after the edit, the old file comes
// back and nothing is stopped.
func TestRemoteAlphaIdentityServicesOffPutsTheUnitFileBack(t *testing.T) {
	b := newIdentityServicesBox(t)
	b.unit("es.service", map[string]any{"argv": []string{"/bin/sleep", "100000"}, "requires": []string{"spire-agent.service"}, "unit_file": b.esUnit})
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

	// Stopped but still enabled, failed, and running but not enabled: someone
	// or something else did that, and it is not "off".
	b.ctl("stop", "spire-server.service")
	stopped := b.services("status")
	stopped.expect(t, 1, "attention")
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
	for _, key := range []string{"es_config", "docker_bin", "backup_root", "unit_stop_timeout_seconds"} {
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
	for _, unit := range []string{"spire-server.service", "spire-agent.service"} {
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
	absent(identityServicesTimer, true)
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

// The helper and the SPIRE agent helper share one lock.
func TestRemoteAlphaIdentityServicesTakesTheSPIREAgentHelpersLock(t *testing.T) {
	b := newIdentityServicesBox(t)
	lock := filepath.Join(b.root, "run/lock/lock")
	if err := os.Mkdir(filepath.Dir(lock), 0o700); err != nil {
		t.Fatal(err)
	}
	held := exec.Command(b.python, "-I", "-c", "import fcntl, sys; f = open(sys.argv[1], 'w'); fcntl.flock(f, fcntl.LOCK_EX); print('held', flush=True); sys.stdin.read()", lock)
	held.Dir = b.root
	stdin, err := held.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := held.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := held.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = held.Wait() }()
	if _, err := stdout.Read(make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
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
		"docker_bin":      "/usr/bin/docker",
		"backup_root":     "/var/backups/execution-substrate-identity-services",
		"required_euid":   0.0,
		"agent_socket":    "/run/spire/sockets/agent.sock",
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
	on := b.services("on", "--apply")
	on.expect(t, 0, "on")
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
	b.setLayout("dependent_unit_timeout_seconds", 1)
	b.unit(identityServicesTimer, map[string]any{"timer": true, "requires": []string{}, "props": map[string]string{"ActiveState": "activating"}})
	stuck := b.services("on", "--apply")
	stuck.expect(t, 1, "failed")
	if message := identityServicesMessage(stuck); message != identityServicesTimer+" is activating and enabled after systemctl enable --now" {
		t.Errorf("with a timer that does not come up, on says %q", message)
	}
}
