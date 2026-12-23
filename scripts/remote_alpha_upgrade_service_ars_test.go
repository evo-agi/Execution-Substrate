package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/internal/testutil"
)

// The service upgrade moves the box's ARS too. An ARS built since ES PR #117
// refuses a config without storage.runtime_dir and an older one refuses a
// config with it, so the upgrade changes the binary, ars.json and a systemd
// drop-in together. These tests run it on a host-shaped folder whose fake
// systemctl starts ARS by those rules.

const (
	arsUpgradeDropInDir = "etc/systemd/system/ars.service.d"
	arsUpgradeDropIn    = arsUpgradeDropInDir + "/20-runtime-directory.conf"
	arsRuntimeRecord    = "run/ars/ars-sync-state"
	arsDropInData       = "[Service]\nRuntimeDirectory=ars\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n"
	arsReload           = "systemctl daemon-reload"
	arsRestart          = "systemctl restart ars"
	// A commit after ES PR #117 that is not the payload's.
	arsLaterCommit = "00112233445566778899aabbccddeeff00112233"
)

// serviceFakeSystemctl stands for the box's systemd and its ARS, EGS, AGS
// and ES. It logs every call to calls.log.
//
//   - daemon-reload reads the drop-ins of ars.service; show gives their
//     settings as of the last one, and NeedDaemonReload=yes once the drop-ins
//     on disk differ from those. fail-daemon-reload-once makes one fail.
//     show leaves out a property that hide-<property> names.
//   - restart makes the folder RuntimeDirectory= names, as systemd does, with
//     the mode in runtime-dir-mode when that file is there (or not at all,
//     when it says none), and starts the unit. A build of ARS other than the
//     box's (the commit it is built from) runs only when ars.json names a
//     runtime_dir that is there, and writes its record of a failed sync in
//     it: 4096 spaces, or failed-sync's content, or nothing while no-record
//     is there. The box's build runs only when ars.json names none. As with
//     systemd's Type=simple, a program that ends at once does not fail the
//     restart: the unit is failed afterwards.
//   - inactive-<unit>: that unit does not run, and is-active answers the state
//     in the file, or failed for an empty one. down-<unit>-at-restart-<n>
//     becomes that file once the upgraded service has restarted n times. A
//     start brings the unit back, unless stays-down-<unit> is there.
//   - fail-restart-<unit>-once, write-config-once-at-restart-<unit> and
//     signal-<SIG>-at-<verb>-<unit> are the rotation's.
const serviceFakeSystemctl = `#!/usr/bin/env bash
set -u
s=%q
root=%q
old_commit=%q
echo "systemctl $*" >> "$s/calls.log"
on_disk() { cat "$root/etc/systemd/system/ars.service.d/"*.conf 2>/dev/null; }
setting() { grep "^$1=" "$s/loaded" 2>/dev/null | tail -n 1 | cut -d= -f2-; }
runtime_dirs() { grep '^RuntimeDirectory=' "$s/loaded" 2>/dev/null | cut -d= -f2- | sort -u | paste -sd' ' -; }
main_pid() {
  if [[ -e "$s/inactive-$1" ]]; then echo 0; return; fi
  case "$1" in ars) echo 4101 ;; egs) echo 4102 ;; ags) echo 4103 ;; es) echo 4104 ;; *) echo 0 ;; esac
}
start_ars() {
  local dir mode configured record
  dir=$(runtime_dirs)
  mode=$(setting RuntimeDirectoryMode)
  [[ -e "$s/runtime-dir-mode" ]] && mode=$(cat "$s/runtime-dir-mode")
  if [[ -n "$dir" && "$mode" != none && ! -d "$root/run/$dir" ]]; then mkdir -m "${mode:-0755}" "$root/run/$dir"; fi
  configured=$(sed -n 's/^ *"runtime_dir": "\(.*\)",*$/\1/p' "$root/etc/execution-substrate/ars.json")
  if grep -q "$old_commit" "$root/usr/local/lib/execution-substrate/bin/ars"; then
    [[ -z "$configured" ]]
    return
  fi
  [[ -n "$configured" && -d "$root$configured" ]] || { [[ "$mode" == none ]]; return; }
  record="$root$configured/ars-sync-state"
  if [[ -e "$s/failed-sync" ]]; then cat "$s/failed-sync" > "$record"
  elif [[ ! -s "$record" && ! -e "$s/no-record" ]]; then (umask 077; printf '%%4096s' '' > "$record"); fi
}
case "$1" in
  is-active)
    state=active
    if [[ -e "$s/inactive-$2" ]]; then state=$(cat "$s/inactive-$2"); fi
    echo "${state:-failed}" ;;
  daemon-reload)
    if [[ -e "$s/fail-daemon-reload-once" ]]; then rm -f "$s/fail-daemon-reload-once"; echo "Failed to reload daemon" >&2; exit 1; fi
    on_disk > "$s/loaded" ;;
  show)
    u=${2%%.service}
    shift 2
    while [[ $# -gt 0 ]]; do
      case "$2" in NeedDaemonReload|RuntimeDirectory*)
        [[ "$u" == ars ]] || { echo "fake systemctl: $2 of $u" >&2; exit 2; }
        if [[ -e "$s/hide-$2" ]]; then shift 2; continue; fi ;;
      esac
      case "$2" in
        MainPID) echo "MainPID=$(main_pid "$u")" ;;
        ExecStart) echo "ExecStart={ path=/usr/local/lib/execution-substrate/bin/$u ; argv[]=/usr/local/lib/execution-substrate/bin/$u -config /etc/execution-substrate/$u.json ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" ;;
        NeedDaemonReload) if [[ "$(on_disk)" == "$(cat "$s/loaded" 2>/dev/null)" ]]; then echo NeedDaemonReload=no; else echo NeedDaemonReload=yes; fi ;;
        RuntimeDirectory) echo "RuntimeDirectory=$(runtime_dirs)" ;;
        RuntimeDirectoryMode) v=$(setting RuntimeDirectoryMode); echo "RuntimeDirectoryMode=${v:-0755}" ;;
        RuntimeDirectoryPreserve) v=$(setting RuntimeDirectoryPreserve); echo "RuntimeDirectoryPreserve=${v:-no}" ;;
        *) echo "fake systemctl: unexpected property $2" >&2; exit 2 ;;
      esac
      shift 2
    done
    exit 0 ;;
  restart)
    if [[ -e "$s/fail-restart-$2-once" ]]; then
      rm -f "$s/fail-restart-$2-once"
      touch "$s/inactive-$2"
      echo "Job for $2.service failed" >&2
      exit 1
    fi
    rm -f "$s/inactive-$2"
    if [[ "$2" == ars ]] && ! start_ars; then touch "$s/inactive-ars"; fi
    if [[ -e "$s/write-config-once-at-restart-$2" ]]; then
      cat "$s/write-config-once-at-restart-$2" > "$root/etc/execution-substrate/$2.json"
      rm -f "$s/write-config-once-at-restart-$2"
    fi ;;
  reset-failed) ;;
  --no-block)
    [[ "$2" == start ]] || { echo "fake systemctl: unexpected $*" >&2; exit 2; }
    [[ -e "$s/stays-down-$3" ]] || rm -f "$s/inactive-$3" ;;
  *) echo "fake systemctl: unexpected $*" >&2; exit 2 ;;
esac
if [[ "$1" == restart ]]; then
  n=$(grep -c "^systemctl restart $2\$" "$s/calls.log")
  for unit in ars egs ags es; do [[ -e "$s/down-$unit-at-restart-$n" ]] && cp "$s/down-$unit-at-restart-$n" "$s/inactive-$unit"; done
fi
for sig in TERM HUP INT QUIT; do
  if [[ -e "$s/signal-$sig-at-$1-${2:-}" ]]; then rm -f "$s/signal-$sig-at-$1-${2:-}"; kill -s "$sig" "$PPID"; fi
done
`

// serviceFakeCurl stands for the box's services as root's curl sees them. It
// refuses to run unless -q comes first and logs the unit asked and the path.
// port-<port> names the unit that listens there. As on the box, ARS and EGS
// each have a CA of their own: they take ES's certificate for them only, and
// their certificates hold a name, not the address, so the request must be for
// that name with --connect-to the address. AGS and ES take the operator's.
// A unit that is not active refuses the connection. /health answers ready, or
// 503 while unhealthy-<unit> is in the state folder, or
// unhealthy-<unit>-after-restart-<n> once the upgraded service has restarted n
// times. /v2/trust-model answers what trust-model holds, with the word NONCE
// replaced by the request's nonce, with the status in trust-model-code (200;
// none for no answer), and 404 from the box's EGS, which has no such route.
const serviceFakeCurl = `#!/usr/bin/env bash
set -u
s=%q
root=%q
service=%q
old_commit=%q
if [[ "${1:-}" != "-q" ]]; then echo "fake curl: -q is not the first argument" >&2; exit 99; fi
url="${@: -1}"
wformat="" ca="" cert="" key="" connect="" prev=""
for arg in "$@"; do
  case "$prev" in
    -w) wformat="$arg" ;;
    --cacert) ca="$arg" ;;
    --cert) cert="$arg" ;;
    --key) key="$arg" ;;
    --connect-to) connect="$arg" ;;
  esac
  prev="$arg"
done
[[ -n "$wformat" ]] || { echo "fake curl: no -w" >&2; exit 98; }
http_code='%%{http_code}'
answer() { printf '%%s' "$1"; printf '%%s' "${wformat//"$http_code"/$2}"; exit 0; }
rest="${url#https://}"
name="${rest%%%%:*}" rest="${rest#*:}"
port="${rest%%%%/*}" path="/${rest#*/}"
unit=$(cat "$s/port-$port" 2>/dev/null) || { echo "curl: (7) nothing listens on $port" >&2; exit 7; }
echo "curl $unit $path" >> "$s/calls.log"
if [[ -e "$s/inactive-$unit" ]]; then echo "curl: (7) Failed to connect to 127.0.0.1 port $port" >&2; exit 7; fi
case "$unit" in
  ars|egs) want="server.$unit.internal $unit-ca es-$unit es-$unit-key server.$unit.internal:$port:127.0.0.1:$port" ;;
  *) want="127.0.0.1 ca op op-key " ;;
esac
base() { local file="${1##*/}"; printf '%%s' "${file%%.pem}"; }
got="$name $(base "$ca") $(base "$cert") $(base "$key") $connect"
if [[ "$got" != "$want" ]]; then echo "curl: (56) $unit refuses this caller: $got" >&2; exit 56; fi
n=$(grep -c "^systemctl restart $service\$" "$s/calls.log" 2>/dev/null || true)
case "$path" in
  /health)
    if [[ -e "$s/unhealthy-$unit" || -e "$s/unhealthy-$unit-after-restart-${n:-0}" ]]; then answer "" 503; fi
    answer '{"status":"healthy","ready":true}' 200 ;;
  /v2/trust-model\?nonce=*)
    if grep -q "$old_commit" "$root/usr/local/lib/execution-substrate/bin/$unit"; then answer "404 page not found" 404; fi
    body=$(cat "$s/trust-model") code=200
    [[ -e "$s/trust-model-code" ]] && code=$(cat "$s/trust-model-code")
    if [[ "$code" == none ]]; then echo "curl: (52) Empty reply from server" >&2; exit 52; fi
    answer "${body//NONCE/${path#*nonce=}}" "$code" ;;
  *) answer "404 page not found" 404 ;;
esac
`

// The box's services and the ports their example configs give them.
var servicePorts = map[string]string{"ars": "8442", "egs": "8443", "ags": "8444", "es": "8445"}

// useServiceFakes gives the host the fakes above and the configs of the
// services that ask the upgraded one.
func (h *agsHost) useServiceFakes(dependents ...string) {
	h.t.Helper()
	h.tool("systemctl", fmt.Sprintf(serviceFakeSystemctl, h.state, h.root, agsBoxCommit))
	h.tool("curl", fmt.Sprintf(serviceFakeCurl, h.state, h.root, h.service, agsBoxCommit))
	h.mark("port-"+servicePorts[h.service], h.service)
	for _, name := range dependents {
		h.mark("port-"+servicePorts[name], name)
		h.write("etc/execution-substrate/"+name+".json", []byte(mustRead(h.t, repoPath(".examples/config/"+name+".json"))), 0o640)
	}
	h.editES(func(doc map[string]any) {
		for unit, dependency := range serviceDependencies {
			settings := doc["dependencies"].(map[string]any)[dependency].(map[string]any)
			settings["server_name"] = "server." + unit + ".internal"
			settings["root_ca_file"] = "/etc/x/" + unit + "-ca.pem"
			settings["client_cert_file"] = "/etc/x/es-" + unit + ".pem"
			settings["client_key_file"] = "/etc/x/es-" + unit + "-key.pem"
		}
	})
}

// The services ES asks, by their names in es.json's dependencies.
var serviceDependencies = map[string]string{"ars": "artifact_registry", "egs": "execution_governance"}

// editES changes the host's es.json.
func (h *agsHost) editES(change func(doc map[string]any)) {
	h.t.Helper()
	const path = "etc/execution-substrate/es.json"
	doc := agsConfigDoc(h.t, h.read(path))
	change(doc)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(path, data, 0o640)
}

var (
	boxARSBuild = stampedBinary("ars", "go1.26.1", agsBoxCommit, "false")
	newARSBuild = servicePayloadBuild("ars", agsPayloadSettings)
)

// arsBoxConfig is ars.json as the box has it: the example's shape without
// storage.runtime_dir, and the entry operator.
func arsBoxConfig(t *testing.T) []byte {
	t.Helper()
	config := mustRead(t, repoPath(".examples/config/ars.json"))
	for _, change := range [][2]string{
		{"index.json\",\n    \"runtime_dir\": \"/run/ars\"\n", "index.json\"\n"},
		{`"operator/local"`, `"operator"`},
		{"/abs/path/ars-data", "/var/lib/execution-substrate/ars"},
	} {
		if !strings.Contains(config, change[0]) {
			t.Fatalf("the example ars.json has no %q", change[0])
		}
		config = strings.ReplaceAll(config, change[0], change[1])
	}
	return []byte(config)
}

func newARSHost(t *testing.T, checker string) *agsHost {
	t.Helper()
	h := newServiceHost(t, "ars", checker, arsBoxConfig(t), boxARSBuild, newARSBuild)
	h.useServiceFakes("ags", "es")
	for _, dir := range []string{"etc/systemd", "etc/systemd/system", arsUpgradeDropInDir} {
		h.mkdir(dir, 0o755)
	}
	h.dropIn("10-account.conf", "[Service]\nUser=ars\nGroup=ars\nUMask=0077\n")
	return h
}

func (h *agsHost) mkdir(rel string, mode os.FileMode) {
	h.t.Helper()
	if err := os.Mkdir(h.path(rel), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(h.path(rel), mode); err != nil {
		h.t.Fatal(err)
	}
}

// dropIn writes a drop-in of ars.service and has systemd load it.
func (h *agsHost) dropIn(name, data string) {
	h.t.Helper()
	h.write(arsUpgradeDropInDir+"/"+name, []byte(data), 0o644)
	h.loadDropIns()
}

func (h *agsHost) loadDropIns() {
	h.t.Helper()
	names, err := filepath.Glob(filepath.Join(h.path(arsUpgradeDropInDir), "*.conf"))
	if err != nil {
		h.t.Fatal(err)
	}
	var all []byte
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			h.t.Fatal(err)
		}
		all = append(all, data...)
	}
	h.mark("loaded", string(all))
}

// dropBackups removes the backups, whose names tell the time to the second: a
// test's next upgrade may start within the one the last started in.
func (h *agsHost) dropBackups() {
	h.t.Helper()
	if err := os.RemoveAll(h.path(h.backupRoot())); err != nil {
		h.t.Fatal(err)
	}
}

func (h *agsHost) there(rel string) bool {
	h.t.Helper()
	_, err := os.Lstat(h.path(rel))
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	return err == nil
}

func (h *agsHost) requireCalls(want ...string) {
	h.t.Helper()
	if got := h.serviceCalls(); !reflect.DeepEqual(got, want) && len(got)+len(want) > 0 {
		h.t.Fatalf("unit calls %q, want %q", got, want)
	}
}

// requireOldARS requires the box's binary, config and drop-ins, and an ARS
// that runs with them.
func (h *agsHost) requireOldARS(config []byte) {
	h.t.Helper()
	if !bytes.Equal(h.read(h.binary()), boxARSBuild) || !bytes.Equal(h.read(h.config()), config) || h.there(arsUpgradeDropIn) {
		h.t.Fatalf("the files are not back (the drop-in is there: %v)", h.there(arsUpgradeDropIn))
	}
	if _, err := os.Lstat(filepath.Join(h.state, "inactive-ars")); err == nil {
		h.t.Fatalf("ARS does not run")
	}
}

func stringsOf(value any) []string {
	var out []string
	list, _ := value.([]any)
	for _, item := range list {
		out = append(out, fmt.Sprint(item))
	}
	return out
}

// stepNames lists a report's steps, each with its result.
func stepNames(value any) []string {
	var out []string
	list, _ := value.([]any)
	for _, item := range list {
		step := item.(map[string]any)
		out = append(out, fmt.Sprintf("%v: %v", step["step"], step["result"]))
	}
	return out
}

func eventNames(report map[string]any) []string {
	var out []string
	list, _ := report["events"].([]any)
	for _, item := range list {
		out = append(out, fmt.Sprint(item.(map[string]any)["event"]))
	}
	return out
}

func requireStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s:\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func dependentReady(t *testing.T, seen any, name string) bool {
	t.Helper()
	all, ok := seen.(map[string]any)["dependents"].(map[string]any)
	if !ok {
		t.Fatalf("no dependents in %v", seen)
	}
	one, ok := all[name].(map[string]any)
	if !ok {
		t.Fatalf("no %s in %v", name, all)
	}
	return one["ready"] == true
}

func TestARSUpgradeCheckReportsEveryChangeAndChangesNothing(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
	before := h.tree()
	report := h.requireCheck("ready")
	requireSameTree(t, "check", before, h.tree())
	h.requireCalls()
	requireStrings(t, "changes", stringsOf(report["changes"]), []string{
		"/usr/local/lib/execution-substrate/bin/ars: the build of " + agsBoxCommit + " becomes the payload's build of " + agsUpgradeCommit,
		"authorization.allowed_spiffe_path_prefixes: 'operator' becomes 'operator/local'",
		"storage.runtime_dir: '/run/ars' is added",
		"/etc/systemd/system/ars.service.d/20-runtime-directory.conf: is added (RuntimeDirectory=ars, RuntimeDirectoryMode=0700, RuntimeDirectoryPreserve=yes)",
	})
	verdicts := report["arsconfigcheck"].(map[string]any)
	if live := verdicts["live"].(map[string]any); live["accepted"] != false {
		t.Errorf("live verdict %v", live)
	}
	if candidate := verdicts["candidate"].(map[string]any); candidate["accepted"] != true || candidate["output"] != "ars config accepted" {
		t.Errorf("candidate verdict %v", candidate)
	}
	if report["schema"] != "execution-substrate.remote-alpha.ars-upgrade.v1" {
		t.Errorf("schema %v", report["schema"])
	}
	want := map[string]any{
		"ags": map[string]any{"ready": true, "unit": "active", "health": map[string]any{"https://127.0.0.1:8444/health": "ready"}},
		"es":  map[string]any{"ready": true, "unit": "active", "health": map[string]any{"https://127.0.0.1:8445/health": "ready"}},
	}
	if got := report["before"].(map[string]any)["dependents"]; !reflect.DeepEqual(got, want) {
		t.Errorf("dependents %v, want %v", got, want)
	}
}

func TestARSUpgradeApplyAndRollback(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	h := newARSHost(t, checker)
	oldConfig := h.read(h.config())
	report := h.upgrade()

	if !bytes.Equal(h.read(h.binary()), newARSBuild) || fileMode(t, h.path(h.binary())) != 0o755 {
		t.Fatalf("the binary is not the payload's ars, 0755")
	}
	if got := string(h.read(arsUpgradeDropIn)); got != arsDropInData || fileMode(t, h.path(arsUpgradeDropIn)) != 0o644 {
		t.Fatalf("the drop-in has mode %v and holds %q", fileMode(t, h.path(arsUpgradeDropIn)), got)
	}
	newConfig := h.read(h.config())
	want := agsConfigDoc(t, oldConfig)
	want["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"service/execution", "service/artifact-governance", "operator/local"}}
	want["storage"].(map[string]any)["runtime_dir"] = "/run/ars"
	if got := agsConfigDoc(t, newConfig); !reflect.DeepEqual(got, want) || fileMode(t, h.path(h.config())) != 0o640 {
		t.Fatalf("ars.json (mode %v):\n%v\nwant\n%v", fileMode(t, h.path(h.config())), got, want)
	}
	if !reflect.DeepEqual(topLevelKeys(t, newConfig), topLevelKeys(t, oldConfig)) {
		t.Fatalf("key order %v, was %v", topLevelKeys(t, newConfig), topLevelKeys(t, oldConfig))
	}
	if ok, out := runChecker(t, checker, h.path(h.config())); !ok {
		t.Fatalf("ARS's config.Load refuses the ars.json apply wrote: %s", out)
	}
	h.requireCalls(arsReload, arsRestart)
	dir := h.onlyBackup()
	requireStrings(t, "events", eventNames(report), []string{
		"backup written to " + dir,
		"/etc/systemd/system/ars.service.d/20-runtime-directory.conf written",
		"/etc/execution-substrate/ars.json written",
		"/usr/local/lib/execution-substrate/bin/ars written",
		"ars restarted",
	})
	requireStrings(t, "steps", stepNames(report["steps"]), []string{arsReload + ": done", "restart ars: done"})
	if !dependentReady(t, report["after"], "ags") || !dependentReady(t, report["after"], "es") {
		t.Fatalf("after %v", report["after"])
	}

	// The backup records that the drop-in was not there.
	manifest := h.record(dir, "manifest.json")
	files := manifest["files"].([]any)
	if manifest["schema"] != "execution-substrate.remote-alpha.ars-upgrade-backup.v1" || len(files) != 3 {
		t.Fatalf("manifest %v", manifest)
	}
	absent := files[2].(map[string]any)
	if absent["path"] != "/"+arsUpgradeDropIn || absent["copy"] != nil || absent["sha256"] != nil || absent["size"] != nil ||
		absent["new_sha256"] != sha256Hex([]byte(arsDropInData)) || absent["mode"] != "0644" {
		t.Fatalf("the drop-in's entry %v", absent)
	}
	if _, err := os.Lstat(filepath.Join(dir, "20-runtime-directory.conf")); !os.IsNotExist(err) {
		t.Fatalf("the backup holds a copy of a drop-in that was not there (%v)", err)
	}

	// Done is done.
	before := h.tree()
	h.requireCheck("nothing to do")
	if again, _, code := h.apply(); code != 0 || again["result"] != "nothing to do" {
		t.Fatalf("a second apply: exit %d result %v", code, again["result"])
	}
	requireSameTree(t, "a second apply", before, h.tree())
	h.requireCalls(arsReload, arsRestart)

	// The rollback takes the drop-in away and leaves /run/ars, which only a
	// reboot clears.
	report, stderr, code := h.rollback(dir)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	h.requireOldARS(oldConfig)
	requireStrings(t, "rollback steps", stepNames(report["rollback_steps"]), []string{
		"restore /usr/local/lib/execution-substrate/bin/ars: done",
		"restore /etc/execution-substrate/ars.json: done",
		"remove /etc/systemd/system/ars.service.d/20-runtime-directory.conf: done",
		arsReload + ": done",
		"restart ars: done",
	})
	h.requireCalls(arsReload, arsRestart, arsReload, arsRestart)
	if len(h.read(arsRuntimeRecord)) != 4096 {
		t.Fatalf("the rollback changed ARS's record")
	}
	if !strings.Contains(stderr, "putting back the binary, ars.json and 20-runtime-directory.conf from ") {
		t.Fatalf("the rollback did not say what it puts back:\n%s", stderr)
	}
	// And the upgrade can run again on the folder that is left.
	h.requireCheck("ready")
	h.dropBackups()
	h.upgrade()
}

// An ARS that has the runtime folder already (a build since ES PR #117) is
// moved by its binary alone: nothing else is written and systemd reads
// nothing again. Its rollback puts the drop-in's own copy back.
func TestARSUpgradeOfALaterBuildChangesOnlyTheBinary(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
	h.upgrade()
	later := stampedBinary("ars", "go1.26.12", arsLaterCommit, "false")
	h.write(h.binary(), later, 0o755)
	h.dropBackups()
	h.mark("calls.log", "")
	config := h.read(h.config())
	report := h.upgrade()
	requireStrings(t, "changes", stringsOf(report["changes"]), []string{
		"/usr/local/lib/execution-substrate/bin/ars: the build of " + arsLaterCommit + " becomes the payload's build of " + agsUpgradeCommit})
	h.requireCalls(arsRestart)
	dir := h.onlyBackup()
	if data, err := os.ReadFile(filepath.Join(dir, "20-runtime-directory.conf")); err != nil || string(data) != arsDropInData {
		t.Fatalf("the backup's copy of the drop-in: %q %v", data, err)
	}
	report, stderr, code := h.rollback(dir)
	if code != 0 || report["result"] != "rolled_back" {
		t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
	}
	if !bytes.Equal(h.read(h.binary()), later) || !bytes.Equal(h.read(h.config()), config) || string(h.read(arsUpgradeDropIn)) != arsDropInData {
		t.Fatalf("the files are not back")
	}
}

func TestARSUpgradeApplyRollsBackOnFailure(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	failAt := func(point string) func(h *agsHost) {
		return func(h *agsHost) { h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT="+point) }
	}
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		failure string
		calls   []string
	}{
		{"systemd does not read the drop-in", func(h *agsHost) { h.mark("fail-daemon-reload-once", "") },
			"systemctl daemon-reload failed", []string{arsReload, arsReload, arsRestart}},
		{"another drop-in wins over a setting", func(h *agsHost) {
			h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryPreserve=no\n")
		}, "systemd has RuntimeDirectoryPreserve=no for ars.service, not RuntimeDirectory=ars, RuntimeDirectoryMode=0700, RuntimeDirectoryPreserve=yes",
			[]string{arsReload, arsReload, arsRestart}},
		{"SIGTERM as systemd reads the drop-in", func(h *agsHost) { h.mark("signal-TERM-at-daemon-reload-", "") },
			"SIGTERM received", []string{arsReload, arsReload, arsRestart}},
		{"a full disk as the drop-in is written", failAt("temp-written:20-runtime-directory.conf"),
			"No space left on device", []string{arsReload, arsRestart}},
		{"a full disk as ars.json is written", failAt("temp-written:ars.json"),
			"No space left on device", []string{arsReload, arsReload, arsRestart}},
		{"a full disk as the binary is written", failAt("temp-written:ars"),
			"No space left on device", []string{arsReload, arsReload, arsRestart}},
		{"the restart fails", func(h *agsHost) { h.mark("fail-restart-ars-once", "") },
			"systemctl restart ars failed", []string{arsReload, arsRestart, arsReload, arsRestart}},
		{"ARS does not answer", func(h *agsHost) { h.mark("unhealthy-ars-after-restart-1", "") },
			"ARS does not run and answer /health as ready after the restart", []string{arsReload, arsRestart, arsReload, arsRestart}},
		{"AGS is not ready again", func(h *agsHost) { h.mark("unhealthy-ags-after-restart-1", "") },
			"AGS was ready before ARS restarted and is not any more", []string{arsReload, arsRestart, arsReload, arsRestart}},
		{"ES is not ready again", func(h *agsHost) { h.mark("unhealthy-es-after-restart-1", "") },
			"ES was ready before ARS restarted and is not any more", []string{arsReload, arsRestart, arsReload, arsRestart}},
		{"systemd makes the folder with another mode", func(h *agsHost) { h.mark("runtime-dir-mode", "0750") },
			"/run/ars is not a folder ars:ars 0700", []string{arsReload, arsRestart, arsReload, arsRestart}},
		{"systemd makes no folder", func(h *agsHost) { h.mark("runtime-dir-mode", "none") },
			"/run/ars is not there although ARS runs", []string{arsReload, arsRestart, arsReload, arsRestart}},
		{"ARS writes no record", func(h *agsHost) { h.mark("no-record", "") },
			"/run/ars holds no ars-sync-state although ARS runs", []string{arsReload, arsRestart, arsReload, arsRestart}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			tc.prepare(h)
			report, stderr, code := h.apply()
			if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), tc.failure) {
				t.Fatalf("apply: exit %d result %v failure %v steps %v\nstderr %s", code, report["result"], report["failure"], report["rollback_steps"], stderr)
			}
			h.requireOldARS(oldConfig)
			h.requireCalls(tc.calls...)
			if summary := h.record(h.onlyBackup(), "summary.json"); summary["result"] != "rolled_back" {
				t.Fatalf("summary %v", summary)
			}
			entries, err := os.ReadDir(h.path(arsUpgradeDropInDir))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.Contains(entry.Name(), ".ars-upgrade.") {
					t.Fatalf("left %s", entry.Name())
				}
			}
		})
	}
}

// A service that asks ARS and was not ready before the restart is named, not
// required: ES may be down because its own upgrade waits for this one.
func TestARSUpgradeRequiresOnlyTheDependentsThatWereReady(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	const agsJSON = "/etc/execution-substrate/ags.json"
	writeAGS := func(data string) func(h *agsHost) {
		return func(h *agsHost) { h.write(agsUpgradeConfig, []byte(data), 0o640) }
	}
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		service string // the one that is not ready
		url     string
		health  string
	}{
		{"ES is stopped", func(h *agsHost) { h.mark("inactive-es", "") }, "es", "https://127.0.0.1:8445/health", "error: curl: (7)"},
		{"ES is not ready", func(h *agsHost) { h.mark("unhealthy-es", "") }, "es", "https://127.0.0.1:8445/health", "503"},
		{"AGS is not ready", func(h *agsHost) { h.mark("unhealthy-ags", "") }, "ags", "https://127.0.0.1:8444/health", "503"},
		{"there is no ags.json", func(h *agsHost) {
			if err := os.Remove(h.path(agsUpgradeConfig)); err != nil {
				h.t.Fatal(err)
			}
		}, "ags", agsJSON, "error: cannot open " + agsJSON},
		{"ags.json is not JSON", writeAGS("{"), "ags", agsJSON, "error: " + agsJSON + " is not JSON: "},
		{"ags.json is nested too deeply", writeAGS(strings.Repeat("[", 200000) + strings.Repeat("]", 200000)), "ags", agsJSON, "error: " + agsJSON + " is not JSON: "},
		{"ags.json is not an object", writeAGS("[]"), "ags", agsJSON, "error: " + agsJSON + " is not a JSON object"},
		{"ags.json names no port", writeAGS("{}"), "ags", agsJSON, "error: ags.json has no http.bind_address"},
		{"es.json names no port", func(h *agsHost) { h.editES(func(doc map[string]any) { delete(doc, "http") }) },
			"es", "/etc/execution-substrate/es.json", "error: es.json has no http.bind_address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			tc.prepare(h)
			report := h.upgrade()
			for _, when := range []string{"before", "after"} {
				seen := report[when]
				if dependentReady(t, seen, "ags") != (tc.service != "ags") || dependentReady(t, seen, "es") != (tc.service != "es") {
					t.Fatalf("%s: %v", when, seen)
				}
				health := seen.(map[string]any)["dependents"].(map[string]any)[tc.service].(map[string]any)["health"].(map[string]any)
				if !strings.HasPrefix(fmt.Sprint(health[tc.url]), tc.health) {
					t.Fatalf("%s: the health of %s is %v, want %s for %s", when, tc.service, health, tc.health, tc.url)
				}
			}
		})
	}
	// An ES whose unit is not active is not ready, whatever answers there.
	t.Run("another program answers for a stopped ES", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("inactive-es", "")
		h.mark("port-8445", "other")
		if report := h.upgrade(); dependentReady(t, report["before"], "es") {
			t.Fatalf("before %v", report["before"])
		}
	})
}

// A service that was ready and that systemd left down, as it leaves an ES that
// ended too often while ARS was away, is started once when ARS is ready; one
// that was not ready is left as it is.
func TestARSUpgradeStartsADependentThatSystemdLeftDown(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	startES := []string{"systemctl reset-failed es", "systemctl --no-block start es"}
	started := func(seen any) []string { return stringsOf(seen.(map[string]any)["started"]) }
	apply := []string{"systemctl daemon-reload", "systemctl restart ars"}
	for _, state := range []string{"failed", "inactive"} {
		t.Run("apply and rollback, "+state, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			h.mark("down-es-at-restart-1", state)
			h.mark("down-es-at-restart-2", state)
			report := h.upgrade()
			if !dependentReady(t, report["after"], "es") {
				t.Fatalf("after %v", report["after"])
			}
			requireStrings(t, "started", started(report["after"]), []string{"es"})
			calls := append(append([]string{}, apply...), startES...)
			h.requireCalls(calls...)
			report, stderr, code := h.rollback(h.onlyBackup())
			if code != 0 || report["result"] != "rolled_back" || !dependentReady(t, report["after_rollback"], "es") {
				t.Fatalf("rollback: exit %d result %v after %v\n%s", code, report["result"], report["after_rollback"], stderr)
			}
			requireStrings(t, "started", started(report["after_rollback"]), []string{"es"})
			h.requireCalls(append(calls, calls...)...)
		})
	}
	t.Run("one that systemd is starting", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("down-es-at-restart-1", "activating")
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rolled_back_unhealthy" || started(report["after"]) != nil {
			t.Fatalf("apply: exit %d result %v after %v", code, report["result"], report["after"])
		}
		h.requireCalls(append(append([]string{}, apply...), apply...)...)
	})
	t.Run("two that are not ready again", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("unhealthy-ags-after-restart-1", "")
		h.mark("unhealthy-es-after-restart-1", "")
		want := "AGS was ready before ARS restarted and is not any more; ES was ready before ARS restarted and is not any more"
		if report, _, code := h.apply(); code != 1 || report["result"] != "rolled_back" || report["failure"] != want {
			t.Fatalf("apply: exit %d result %v failure %v, want %s", code, report["result"], report["failure"], want)
		}
	})
	t.Run("one that stays down", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_WAIT_SECONDS=2")
		h.mark("down-es-at-restart-1", "")
		h.mark("stays-down-es", "")
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rolled_back_unhealthy" || report["failure"] != "ES was ready before ARS restarted and is not any more" {
			t.Fatalf("apply: exit %d result %v failure %v", code, report["result"], report["failure"])
		}
		calls := append(append([]string{}, apply...), startES...)
		h.requireCalls(append(calls, calls...)...)
	})
	t.Run("one that runs and is not ready", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("unhealthy-es-after-restart-1", "")
		if report, _, code := h.apply(); code != 1 || report["result"] != "rolled_back" || started(report["after"]) != nil {
			t.Fatalf("apply: exit %d result %v after %v", code, report["result"], report["after"])
		}
		h.requireCalls(append(append([]string{}, apply...), apply...)...)
	})
	t.Run("one that was down before", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("inactive-es", "")
		if report := h.upgrade(); dependentReady(t, report["after"], "es") || started(report["after"]) != nil {
			t.Fatalf("after %v", report["after"])
		}
		h.requireCalls(apply...)
	})
	t.Run("not before ARS is ready", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.mark("down-es-at-restart-1", "")
		h.mark("unhealthy-ars-after-restart-1", "")
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rolled_back" || started(report["after"]) != nil {
			t.Fatalf("apply: exit %d result %v after %v", code, report["result"], report["after"])
		}
		requireStrings(t, "started", started(report["after_rollback"]), []string{"es"})
		h.requireCalls(append(append(append([]string{}, apply...), apply...), startES...)...)
	})
}

// A rollback after which a service that was ready is not is
// rolled_back_unhealthy, whether apply made it or the operator.
func TestARSUpgradeRollbackNamesADependentThatIsNotReadyAgain(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	want := "ES was ready before ARS restarted and is not any more"
	t.Run("apply's own rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.mark("fail-restart-ars-once", "")
		h.mark("unhealthy-es-after-restart-2", "")
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rolled_back_unhealthy" || report["after_rollback_missing"] != want {
			t.Fatalf("apply: exit %d result %v missing %v", code, report["result"], report["after_rollback_missing"])
		}
		h.requireOldARS(oldConfig)
		// Its files are back, so a rollback of it has nothing to do.
		_, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || !strings.Contains(stderr, "; ARS or AGS or ES did not start or answer then: run systemctl restart ars and check") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
	})
	t.Run("rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("unhealthy-es-after-restart-2", "")
		report, _, code := h.rollback(h.onlyBackup())
		if code != 1 || report["result"] != "rolled_back_unhealthy" || report["after_rollback_missing"] != want {
			t.Fatalf("rollback: exit %d result %v missing %v", code, report["result"], report["after_rollback_missing"])
		}
		if !dependentReady(t, report["before"], "es") || dependentReady(t, report["after_rollback"], "es") {
			t.Fatalf("before %v after %v", report["before"], report["after_rollback"])
		}
	})
	t.Run("a dependent that was not ready is not required", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("unhealthy-es", "")
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 0 || report["result"] != "rolled_back" || dependentReady(t, report["after_rollback"], "es") {
			t.Fatalf("rollback: exit %d result %v after %v\n%s", code, report["result"], report["after_rollback"], stderr)
		}
	})
}

func TestARSUpgradeAfterAKill(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	killed := func(t *testing.T, h *agsHost, point string, args ...string) {
		t.Helper()
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_KILL_AT="+point)
		_, _, code := h.run(args...)
		if code != -1 && code != 137 {
			t.Fatalf("%s was not killed at %s: exit %d", args[0], point, code)
		}
		h.env = h.env[:len(h.env)-1]
	}
	for _, tc := range []struct {
		point                  string
		dropIn, config, binary bool // whether apply had written each
		problem                string
		rollback               string
	}{
		{"backup-written", false, false, false, "is the backup of an apply that stopped before it changed anything", "removed_incomplete_backup"},
		{"temp-written:20-runtime-directory.conf", false, false, false, "an upgrade did not finish", "rolled_back"},
		{"temp-written:ars.json", true, false, false, "an upgrade did not finish", "rolled_back"},
		{"temp-written:ars", true, true, false, "an upgrade did not finish", "rolled_back"},
		{"write-summary.json", true, true, true, "an upgrade did not finish", "rolled_back"},
	} {
		t.Run(tc.point, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			killed(t, h, tc.point, "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			if h.there(arsUpgradeDropIn) != tc.dropIn || bytes.Equal(h.read(h.config()), oldConfig) == tc.config ||
				bytes.Equal(h.read(h.binary()), boxARSBuild) == tc.binary {
				t.Fatalf("a kill at %s left the drop-in %v, a new config %v and a new binary %v", tc.point, h.there(arsUpgradeDropIn),
					!bytes.Equal(h.read(h.config()), oldConfig), !bytes.Equal(h.read(h.binary()), boxARSBuild))
			}
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check after a kill: exit %d", code)
			}
			requireProblem(t, report, tc.problem)
			does := map[string]string{"rolled_back": "puts that backup back", "removed_incomplete_backup": "removes it"}[tc.rollback]
			requireProblem(t, report, "`rollback --service ars --backup-dir "+strings.TrimPrefix(h.onlyBackup(), h.root)+"` "+does)
			if name, ok := strings.CutPrefix(tc.point, "temp-written:"); ok {
				requireProblem(t, report, "/."+name+".ars-upgrade.")
			}
			before := h.tree()
			if _, _, code := h.apply(); code != 1 {
				t.Fatalf("apply after a kill: exit %d", code)
			}
			requireSameTree(t, "apply after a kill", before, h.tree())
			result, stderr, code := h.rollback(h.onlyBackup())
			if code != 0 || result["result"] != tc.rollback {
				t.Fatalf("rollback: exit %d result %v\n%s", code, result["result"], stderr)
			}
			h.requireOldARS(oldConfig)
			h.requireCheck("ready")
		})
	}
	// A rollback that stops between two files is finished by another one, also
	// when the drop-in is gone and systemd has not read that.
	for _, point := range []string{"restored-ars", "restored-ars.json", "restored-20-runtime-directory.conf"} {
		t.Run("rollback/"+point, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			h.upgrade()
			dir := h.onlyBackup()
			killed(t, h, point, "rollback", "--backup-dir", dir)
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check after a stopped rollback: exit %d", code)
			}
			shown := strings.TrimPrefix(dir, h.root)
			requireProblem(t, report, "a rollback of "+shown+" did not finish")
			requireProblem(t, report, "`rollback --service ars --backup-dir "+shown+"` finishes it")
			again, stderr, code := h.rollback(dir)
			if code != 0 || again["result"] != "rolled_back" {
				t.Fatalf("a second rollback: exit %d result %v\n%s", code, again["result"], stderr)
			}
			h.requireOldARS(oldConfig)
			h.requireCheck("ready")
		})
	}
}

func TestARSUpgradeCheckRefuses(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	editConfig := func(h *agsHost, change func(doc map[string]any)) {
		doc := agsConfigDoc(t, h.read(h.config()))
		change(doc)
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		h.write(h.config(), append(data, '\n'), 0o640)
	}
	link := func(h *agsHost, target, rel string) {
		if err := os.Symlink(target, h.path(rel)); err != nil {
			t.Fatal(err)
		}
	}
	chmod := func(h *agsHost, rel string, mode os.FileMode) {
		if err := os.Chmod(h.path(rel), mode); err != nil {
			t.Fatal(err)
		}
	}
	const dropIn, folder = "/" + arsUpgradeDropIn, "/" + arsUpgradeDropInDir
	record := func(data string) func(h *agsHost) {
		return func(h *agsHost) {
			h.mkdir("run/ars", 0o700)
			h.write(arsRuntimeRecord, []byte(data), 0o600)
		}
	}
	const failedSync = "ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots: reboot the host first"
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		problem string // how the problem starts; more than one, each on a line of its own
	}{
		{"the drop-in folder is missing", func(h *agsHost) {
			if err := os.RemoveAll(h.path(arsUpgradeDropInDir)); err != nil {
				t.Fatal(err)
			}
			h.mark("loaded", "")
		}, folder + ": No such file or directory\ncannot look for files a stopped upgrade left: "},
		{"the drop-in folder's group can write it", func(h *agsHost) { chmod(h, arsUpgradeDropInDir, 0o775) },
			"the folder " + folder + " is writable by its group or others (0775)"},
		{"the drop-in holds something else", func(h *agsHost) { h.dropIn("20-runtime-directory.conf", arsDropInData+"UMask=0022\n") },
			dropIn + " holds something else than this upgrade writes there: move what it sets to a drop-in of another name"},
		{"the drop-in's group can write it", func(h *agsHost) {
			h.dropIn("20-runtime-directory.conf", arsDropInData)
			chmod(h, arsUpgradeDropIn, 0o664)
		}, dropIn + " is not a file root:root 0644 with one link"},
		{"the drop-in is a symbolic link", func(h *agsHost) {
			h.write("etc/elsewhere", []byte(arsDropInData), 0o644)
			link(h, h.path("etc/elsewhere"), arsUpgradeDropIn)
			h.loadDropIns()
		}, dropIn + " is a symbolic link"},
		{"the drop-in is a link to nothing", func(h *agsHost) { link(h, "/nowhere", arsUpgradeDropIn) },
			dropIn + " is a symbolic link\nsystemd has RuntimeDirectory=, RuntimeDirectoryMode=0755, RuntimeDirectoryPreserve=no for ars.service, not "},
		{"systemd has not read the drop-ins on disk", func(h *agsHost) {
			h.write(arsUpgradeDropInDir+"/30-other.conf", []byte("[Service]\nNice=5\n"), 0o644)
		}, "ars.service or a drop-in of it changed on disk after systemd loaded it: look at it with `systemctl cat ars.service`, then run systemctl daemon-reload"},
		{"systemd does not say whether it has read them", func(h *agsHost) { h.mark("hide-NeedDaemonReload", "") },
			"ars.service or a drop-in of it changed on disk after systemd loaded it: "},
		{"systemd does not say which runtime folder it makes", func(h *agsHost) { h.mark("hide-RuntimeDirectory", "") },
			"ars.service already has RuntimeDirectory=? without " + dropIn + ": take it out"},
		{"another drop-in sets a runtime folder", func(h *agsHost) { h.dropIn("30-other.conf", "[Service]\nRuntimeDirectory=other\n") },
			"ars.service already has RuntimeDirectory=other without " + dropIn + ": take it out"},
		{"another drop-in sets our runtime folder", func(h *agsHost) { h.dropIn("30-other.conf", "[Service]\nRuntimeDirectory=ars\n") },
			"ars.service already has RuntimeDirectory=ars without " + dropIn + ": take it out"},
		{"the drop-in is there and another adds a folder", func(h *agsHost) {
			h.dropIn("20-runtime-directory.conf", arsDropInData)
			h.dropIn("30-other.conf", "[Service]\nRuntimeDirectory=other\n")
		}, "systemd has RuntimeDirectory=ars other for ars.service, not RuntimeDirectory=ars, RuntimeDirectoryMode=0700, RuntimeDirectoryPreserve=yes: find what else sets it with `systemctl cat ars.service`"},
		{"the drop-in is there and another sets the mode", func(h *agsHost) {
			h.dropIn("20-runtime-directory.conf", arsDropInData)
			h.dropIn("30-other.conf", "[Service]\nRuntimeDirectoryMode=0755\n")
		}, "systemd has RuntimeDirectoryMode=0755 for ars.service, not "},
		{"/run/ars is a file", func(h *agsHost) { h.write("run/ars", nil, 0o600) }, "/run/ars is not a folder this upgrade can use"},
		{"/run/ars is a symbolic link", func(h *agsHost) {
			h.mkdir("run/elsewhere", 0o700)
			link(h, h.path("run/elsewhere"), "run/ars")
		}, "/run/ars is not a folder this upgrade can use"},
		{"others can read /run/ars", func(h *agsHost) { h.mkdir("run/ars", 0o755) }, "/run/ars is not a folder ars:ars 0700"},
		{"ARS cannot write /run/ars", func(h *agsHost) { h.mkdir("run/ars", 0o500) }, "/run/ars is not a folder ars:ars 0700"},
		// Removing the folder, as the first line says, would lose the record.
		{"others can read /run/ars and its record names a failed sync", func(h *agsHost) {
			h.mkdir("run/ars", 0o755)
			h.write(arsRuntimeRecord, []byte("{}"), 0o600)
		}, "/run/ars is not a folder ars:ars 0700\n" + failedSync},
		{"ARS recorded a failed sync", record(`{"boot_id":"x"}` + strings.Repeat(" ", 4081)), failedSync},
		{"ARS's record is short", record(strings.Repeat(" ", 4095)), failedSync},
		{"ARS's record is long", record(strings.Repeat(" ", 4097)), failedSync},
		{"ARS's record is a symbolic link", func(h *agsHost) {
			h.mkdir("run/ars", 0o700)
			link(h, "/dev/null", arsRuntimeRecord)
		}, failedSync},
		{"the binary is another service's", func(h *agsHost) { h.write(h.binary(), boxAGSBuild, 0o755) },
			"/usr/local/lib/execution-substrate/bin/ars is a build of 'execution-substrate/cmd/ags', not of execution-substrate/cmd/ars"},
		{"the payload says it is AGS's", func(h *agsHost) {
			h.writePayload(map[string][]byte{"ars": h.payloadBytes("ars"), "arsconfigcheck": h.payloadBytes("arsconfigcheck")},
				map[string]any{"schema": "execution-substrate.remote-alpha.ags-upgrade-payload.v1"})
		}, "provenance.json is not one of this upgrade's builds"},
		{"ars.json is larger than a config", func(h *agsHost) {
			h.write(h.config(), append(h.read(h.config()), bytes.Repeat([]byte(" "), 1<<20)...), 0o640)
		}, "/etc/execution-substrate/ars.json is larger than 1048576 bytes"},
		{"ars.json has no storage", func(h *agsHost) { editConfig(h, func(doc map[string]any) { delete(doc, "storage") }) },
			"ars.json has no storage object"},
		{"ars.json names another runtime folder", func(h *agsHost) {
			editConfig(h, func(doc map[string]any) { doc["storage"].(map[string]any)["runtime_dir"] = "/run/other" })
		}, "ars.json has storage.runtime_dir '/run/other', and this upgrade sets storage.runtime_dir to '/run/ars' only"},
		{"ars.json names it in another letter case", func(h *agsHost) {
			editConfig(h, func(doc map[string]any) { doc["storage"].(map[string]any)["Runtime_Dir"] = "/run/ars" })
		}, "ars.json has storage.Runtime_Dir '/run/ars', and this upgrade sets storage.runtime_dir to '/run/ars' only"},
		{"ARS would refuse the new config", func(h *agsHost) {
			editConfig(h, func(doc map[string]any) { doc["storage"].(map[string]any)["root_dir"] = "" })
		}, "ARS at the payload's commit would refuse the ars.json apply would write: ars config refused: storage.root_dir is required"},
		{"ARS is not ready", func(h *agsHost) { h.mark("unhealthy-ars", "") }, "ARS must run and answer /health as ready before the upgrade"},
		{"a stopped upgrade left a file beside the drop-in", func(h *agsHost) {
			h.write(arsUpgradeDropInDir+"/.20-runtime-directory.conf.ars-upgrade.0123", nil, 0o600)
		}, folder + "/.20-runtime-directory.conf.ars-upgrade.0123 was left by an upgrade that was stopped while it wrote files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			tc.prepare(h)
			before := h.tree()
			report, _, code := h.check()
			problems := problemsOf(report)
			want := strings.Split(tc.problem, "\n")
			same := code == 1 && len(problems) == len(want)
			for i := range want {
				same = same && strings.HasPrefix(problems[i], want[i])
			}
			if !same {
				t.Fatalf("check: exit %d, problems\n%s\nwant them to start\n%s", code, strings.Join(problems, "\n"), tc.problem)
			}
			if report, _, code := h.apply(); code != 1 || !reflect.DeepEqual(problemsOf(report), problems) {
				t.Fatalf("apply: exit %d problems %v", code, problemsOf(report))
			}
			requireSameTree(t, "a refused run", before, h.tree())
			h.requireCalls()
		})
	}

	// What must not be refused.
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
	}{
		{"a record without a failed sync", record(strings.Repeat(" ", 4096))},
		{"an empty record", record("")},
		{"a runtime folder without a record", func(h *agsHost) { h.mkdir("run/ars", 0o700) }},
		{"the drop-in is there already", func(h *agsHost) { h.dropIn("20-runtime-directory.conf", arsDropInData) }},
	} {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			tc.prepare(h)
			h.requireCheck("ready")
			h.upgrade()
		})
	}
}

// The runtime folder must be ARS's account's, ars.json root's with ARS's
// group, and the drop-in root's with root's group. The test user stands for
// root, so another ID given to ARS makes what this user made another's.
func TestARSUpgradeCheckRefusesAnotherOwner(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	newHost := func(t *testing.T) (*agsHost, *syscall.Stat_t) {
		h := newARSHost(t, checker)
		h.dropIn("20-runtime-directory.conf", arsDropInData)
		h.mkdir("run/ars", 0o700)
		h.requireCheck("ready")
		info, err := os.Stat(h.path("run/ars"))
		if err != nil {
			t.Fatal(err)
		}
		return h, info.Sys().(*syscall.Stat_t)
	}
	t.Run("the account", func(t *testing.T) {
		t.Parallel()
		h, st := newHost(t)
		h.env = append(h.env, fmt.Sprintf("SERVICE_UPGRADE_TEST_UID_ARS=%d", st.Uid+1))
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check: exit %d", code)
		}
		requireProblem(t, report, fmt.Sprintf("/run/ars is not a folder ars:ars 0700 (it is uid %d, gid %d, 0700): find out what made it, and remove it", st.Uid, st.Gid))
	})
	t.Run("the group", func(t *testing.T) {
		t.Parallel()
		h, st := newHost(t)
		h.env = append(h.env, fmt.Sprintf("SERVICE_UPGRADE_TEST_GID_ARS=%d", st.Gid+1))
		report, _, code := h.check()
		problems := problemsOf(report)
		if code != 1 || len(problems) != 2 ||
			!strings.HasPrefix(problems[0], "/etc/execution-substrate/ars.json is not a file root:ars 0640 with one link ") ||
			!strings.HasPrefix(problems[1], "/run/ars is not a folder ars:ars 0700 ") {
			t.Fatalf("check: exit %d problems %q", code, problems)
		}
	})
}

// An older ARS does not read the record of a failed sync and would write
// again. So rollback waits for the reboot that clears it; apply's own
// rollback does not, since an ARS that stopped its writes is what failed, and
// check names the record from then on.
func TestARSUpgradeRollbackAfterAFailedSync(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	failed := `{"boot_id":"x"}` + strings.Repeat(" ", 4081)
	const refusal = "ARS recorded a failed sync in /run/ars/ars-sync-state and must not write again before the host reboots: reboot the host first"
	t.Run("rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		dir := h.onlyBackup()
		h.write(arsRuntimeRecord, []byte(failed), 0o600)
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "remote alpha ARS upgrade refused: "+refusal+"; nothing was changed") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
		// A reboot clears /run.
		if err := os.RemoveAll(h.path("run/ars")); err != nil {
			t.Fatal(err)
		}
		if report, stderr, code := h.rollback(dir); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback after a reboot: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireOldARS(oldConfig)
	})
	// Something else at /run/ars holds no record, and an older ARS uses none.
	t.Run("rollback with a file at /run/ars", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		if err := os.RemoveAll(h.path("run/ars")); err != nil {
			t.Fatal(err)
		}
		h.write("run/ars", nil, 0o600)
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
	})
	t.Run("apply's own rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.mark("failed-sync", failed)
		h.mark("unhealthy-ars-after-restart-1", "")
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rolled_back" {
			t.Fatalf("apply: exit %d result %v", code, report["result"])
		}
		h.requireOldARS(oldConfig)
		report, _, code = h.check()
		if code != 1 {
			t.Fatalf("check: exit %d", code)
		}
		requireStrings(t, "problems", problemsOf(report), []string{refusal})
	})
}

// apply reads the drop-in's place again before the backup is final and
// before its write, and a rollback puts nothing back over a drop-in someone
// changed.
func TestARSUpgradeLooksAgainAtTheDropIn(t *testing.T) {
	t.Parallel()
	checker := buildConfigCheck(t, "arsconfigcheck")
	byHand := []byte("[Service]\nRuntimeDirectory=by-hand\n")
	for point, want := range map[string]string{
		"backup-copied":  "/" + arsUpgradeDropIn + " changed while apply ran; nothing was changed",
		"backup-written": "apply failed: /" + arsUpgradeDropIn + " changed while apply ran; result rolled_back",
	} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			oldConfig := h.read(h.config())
			resume := h.pausedRun(point, "apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			h.write(arsUpgradeDropIn, byHand, 0o644)
			out, code := resume()
			if code != 1 || !strings.Contains(out, want) {
				t.Fatalf("apply: exit %d\n%s", code, out)
			}
			if !bytes.Equal(h.read(arsUpgradeDropIn), byHand) || !bytes.Equal(h.read(h.config()), oldConfig) || !bytes.Equal(h.read(h.binary()), boxARSBuild) {
				t.Fatalf("apply changed a file")
			}
		})
	}
	t.Run("rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.write(arsUpgradeDropIn, byHand, 0o644)
		before := h.tree()
		_, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || !strings.Contains(stderr, "/"+arsUpgradeDropIn+" is neither what this backup's apply wrote nor what it replaced") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	t.Run("rollback of an upgrade that found the drop-in there", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.dropIn("20-runtime-directory.conf", arsDropInData)
		h.upgrade()
		if err := os.Remove(h.path(arsUpgradeDropIn)); err != nil {
			t.Fatal(err)
		}
		before := h.tree()
		_, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || !strings.Contains(stderr, "/"+arsUpgradeDropIn+" is neither what this backup's apply wrote nor what it replaced") {
			t.Fatalf("rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
	for name, rel := range map[string]string{"the binary": "usr/local/lib/execution-substrate/bin/ars", "ars.json": "etc/execution-substrate/ars.json"} {
		t.Run("rollback without "+name, func(t *testing.T) {
			t.Parallel()
			h := newARSHost(t, checker)
			h.upgrade()
			if err := os.Remove(h.path(rel)); err != nil {
				t.Fatal(err)
			}
			before := h.tree()
			_, stderr, code := h.rollback(h.onlyBackup())
			if code != 1 || !strings.Contains(stderr, "refused: cannot open /"+rel) {
				t.Fatalf("rollback: exit %d\n%s", code, stderr)
			}
			requireSameTree(t, "a refused rollback", before, h.tree())
		})
	}
	t.Run("ars.json is written again as ARS starts in a rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		h.mark("write-config-once-at-restart-ars", string(h.read(h.config())))
		report, stderr, code := h.rollback(h.onlyBackup())
		if code != 1 || report["result"] != "rollback_failed" ||
			!strings.Contains(fmt.Sprint(report["rollback_failure"]), "/etc/execution-substrate/ars.json no longer holds what the rollback put back") {
			t.Fatalf("rollback: exit %d result %v failure %v\n%s", code, report["result"], report["rollback_failure"], stderr)
		}
	})
	t.Run("the drop-in is back during a rollback", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		resume := h.pausedRun("restored-20-runtime-directory.conf", "rollback", "--backup-dir", dir)
		h.write(arsUpgradeDropIn, byHand, 0o644)
		out, code := resume()
		if code != 1 || !strings.Contains(out, "\nremote alpha ARS upgrade: rollback result rollback_failed\n") ||
			!strings.Contains(out, `"error": "/`+arsUpgradeDropIn+` is there again after its removal"`) {
			t.Fatalf("rollback: exit %d\n%s", code, out)
		}
	})
	t.Run("rollback without the drop-in", func(t *testing.T) {
		t.Parallel()
		h := newARSHost(t, checker)
		oldConfig := h.read(h.config())
		h.upgrade()
		if err := os.Remove(h.path(arsUpgradeDropIn)); err != nil {
			t.Fatal(err)
		}
		if report, stderr, code := h.rollback(h.onlyBackup()); code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		h.requireOldARS(oldConfig)
	})
}

// Only the drop-in may be recorded as a file that was not there, and only
// without a copy, a SHA-256 and a size.
func TestARSUpgradeRollbackRefusesABrokenManifest(t *testing.T) {
	t.Parallel()
	h := newARSHost(t, buildConfigCheck(t, "arsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	path := filepath.Join(dir, "manifest.json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const files = "the binary, ars.json and 20-runtime-directory.conf"
	for _, tc := range []struct {
		name   string
		change func(entries []any) []any
		want   string
	}{
		{"no entry for the drop-in", func(e []any) []any { return e[:2] }, "the backup manifest does not list " + files},
		{"an entry too many", func(e []any) []any { return append(e, e[2]) }, "the backup manifest does not list " + files},
		{"a drop-in of another name", func(e []any) []any {
			e[2].(map[string]any)["path"] = "/" + arsUpgradeDropInDir + "/10-account.conf"
			return e
		}, "the backup manifest does not list " + files + " in order"},
		{"an absent binary", func(e []any) []any {
			entry := e[0].(map[string]any)
			entry["copy"], entry["sha256"], entry["size"] = nil, nil, nil
			return e
		}, "the backup manifest does not list " + files + " in order"},
		{"an absent drop-in with a SHA-256", func(e []any) []any {
			e[2].(map[string]any)["sha256"] = strings.Repeat("0", 64)
			return e
		}, "the backup manifest's entry for /" + arsUpgradeDropIn + " has no SHA-256 or size"},
		{"an absent drop-in with a size", func(e []any) []any { e[2].(map[string]any)["size"] = 0; return e },
			"the backup manifest's entry for /" + arsUpgradeDropIn + " has no SHA-256 or size"},
		{"an absent drop-in without the new SHA-256", func(e []any) []any { e[2].(map[string]any)["new_sha256"] = nil; return e },
			"the backup manifest's entry for /" + arsUpgradeDropIn + " has no SHA-256 or size"},
		{"a drop-in of another mode", func(e []any) []any { e[2].(map[string]any)["mode"] = "0666"; return e },
			"the backup manifest gives /" + arsUpgradeDropIn + " another owner or mode"},
		{"AGS's backup", nil, "the backup manifest is not one of this upgrade"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var manifest map[string]any
			if err := json.Unmarshal(good, &manifest); err != nil {
				t.Fatal(err)
			}
			if tc.change == nil {
				manifest["schema"] = "execution-substrate.remote-alpha.ags-upgrade-backup.v1"
			} else {
				manifest["files"] = tc.change(manifest["files"].([]any))
			}
			data, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			before := h.tree()
			_, stderr, code := h.rollback(dir)
			if code != 1 || !strings.Contains(stderr, "refused: "+tc.want) {
				t.Fatalf("rollback: exit %d\n%s\nwant %s", code, stderr, tc.want)
			}
			requireSameTree(t, "a refused rollback", before, h.tree())
		})
	}
}

// TestARSUpgradeWritesTheDropInTheContractShows ties the drop-in the upgrade
// writes to the one the contract shows.
func TestARSUpgradeWritesTheDropInTheContractShows(t *testing.T) {
	t.Parallel()
	shown := "\n\n  ```ini\n  " + strings.ReplaceAll(strings.TrimSuffix(arsDropInData, "\n"), "\n", "\n  ") + "\n  ```\n\n"
	doc := testutil.Read(t, ".docs/system_overview/remote_supported_host_alpha.md")
	_, section, found := strings.Cut(doc, "\n## Remote Service Upgrade\n")
	section, _, ends := strings.Cut(section, "\n## ")
	if !found || !ends || strings.Count(section, shown) != 1 || strings.Count(section, "```ini") != 1 {
		t.Fatalf("remote_supported_host_alpha.md, section \"Remote Service Upgrade\", must show the drop-in once, as the upgrade writes it:\n%s", shown)
	}
}
