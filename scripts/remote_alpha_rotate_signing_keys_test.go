package scripts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	agsconfig "execution-substrate/ags/config"
	egsconfig "execution-substrate/egs/config"
	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/testports"
	"execution-substrate/internal/testutil"
)

const (
	rotateSigningKeysPython  = "scripts/internal/remote_alpha_rotate_signing_keys.py"
	rotateSigningKeysWrapper = "scripts/remote_alpha_rotate_signing_keys.sh"
	rotationBackupRoot       = "var/backups/execution-substrate-signing-keys"
	rotationIndex            = "var/lib/ars/index.json"
)

// The fake systemctl logs every call to calls.log and acts on marker files
// in the state folder:
//
//   - inactive-<unit>: is-active says inactive (stop makes one, start and
//     restart remove it; start does nothing to a unit without one, as
//     systemd's start of a running unit);
//   - stopped-state-<unit>: is-active says this file's word in place of
//     inactive, as activating for a unit something else is starting;
//   - ars-loaded-index: each start or restart of ars copies the index file
//     here, as ARS reads its index when it starts;
//   - execstart-<unit>: show prints this file instead of the unit's usual
//     ExecStart;
//   - user-<unit>, group-<unit>: show says that the unit names this user, not
//     one named like the unit, and this group, not none;
//   - fail-<verb>-<unit>-once and fail-<verb>-<unit>-always: the job fails,
//     and leaves the unit as systemd would: running after a failed stop,
//     stopped after a failed start or restart;
//   - stop-leaves-running-<unit>-once: stop answers success but the unit
//     keeps running, as one something starts again at once would;
//   - no-listen-once-<unit>, no-listen-<unit>, listen-delay-<unit>: ARS's and
//     EGS's stand-in listeners, which start and restart run on the port in
//     port-<unit>, do not listen, once or always, or listen after a delay;
//   - signal-<SIG>-at-<verb>-<unit>: after the job, send SIG to the rotation;
//   - symlink-at-<verb>-<unit>: after the job, make the symbolic link named
//     on the file's first line, pointing at its second;
//   - start-limit-<unit>: starts of the unit fail until reset-failed, as
//     after too many failed starts in a short time;
//   - rm-healthcheck-at-es-start-<n>: the nth start of es removes
//     healthcheck.env;
//   - write-index-once-at-<verb>-<unit>: before the job, the index file gets
//     this file's bytes, as an ARS that something else started writes the
//     index it holds in memory on a registration before a restart stops it
//     (red-team RT19-1);
//   - write-config-once-at-<verb>-<unit>: after the job, the unit's config
//     gets this file's bytes in place, as a command the unit runs when it
//     starts could write them;
//   - mainpid-<unit>: show -p MainPID prints this file's number in place of
//     the unit's usual one (410<n> while it runs, 0 when it is stopped);
//   - mainpid-seq-<unit>: each show -p MainPID prints this file's first
//     line and drops it, until the file is empty, as for a unit whose
//     process changes between two reads;
//   - proc-root-once-at-<verb>-<unit>: after the job, the unit's process
//     sees the folder named in this file as its root, as a unit restarted
//     with a root folder of its own would.
//
// The rotation sees each process's root folder under proc/<pid>/root in the
// state folder (SIGNING_KEY_ROTATION_TEST_PROC); for the usual main process
// IDs it is a link to /, so each stand-in sees the host's files.
//
// Each start or restart of es is counted in es-starts, and one that finds
// EGS not accepting connections is counted in es-started-before-egs.
const rotationFakeSystemctl = `#!/usr/bin/env bash
set -u
s=%q
root=%q
echo "systemctl $*" >> "$s/calls.log"
stop_listener() {
  local pid
  [[ -e "$s/listener-$1.pid" ]] || return 0
  pid=$(cat "$s/listener-$1.pid")
  rm -f "$s/listener-$1.pid"
  kill "$pid" 2>/dev/null || return 0
  for _ in $(seq 200); do
    kill -0 "$pid" 2>/dev/null || break
    case "$(ps -o stat= -p "$pid" 2>/dev/null)" in Z*) break ;; esac
    sleep 0.01
  done
}
listen() {
  local port delay=0
  port=$(cat "$s/port-$1" 2>/dev/null) || return 0
  stop_listener "$1"
  if [[ -e "$s/no-listen-once-$1" ]]; then rm -f "$s/no-listen-once-$1"; return 0; fi
  [[ -e "$s/no-listen-$1" ]] && return 0
  [[ -e "$s/listen-delay-$1" ]] && delay=$(cat "$s/listen-delay-$1")
  python3 -I -c '
import socket, sys, time
deadline = time.monotonic() + 5
while True:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", int(sys.argv[1])))
        break
    except OSError:
        s.close()
        if time.monotonic() > deadline:
            raise
        time.sleep(0.02)
time.sleep(float(sys.argv[2]))
s.listen(64)
time.sleep(3600)
' "$port" "$delay" </dev/null >/dev/null 2>&1 &
  echo $! > "$s/listener-$1.pid"
}
main_pid() {
  case "$1" in ars) echo 4101 ;; egs) echo 4102 ;; ags) echo 4103 ;; es) echo 4104 ;; *) echo 0 ;; esac
}
case "$1" in
  is-active)
    shift
    for u in "$@"; do
      if [[ ! -e "$s/inactive-$u" ]]; then echo active
      elif [[ -e "$s/stopped-state-$u" ]]; then cat "$s/stopped-state-$u"; echo
      else echo inactive; fi
    done ;;
  show)
    u=${2%%.service}
    if [[ "${4:-}" == MainPID ]]; then
      if [[ -s "$s/mainpid-seq-$u" ]]; then
        echo "MainPID=$(head -n 1 "$s/mainpid-seq-$u")"
        tail -n +2 "$s/mainpid-seq-$u" > "$s/mainpid-seq-$u.rest" && mv "$s/mainpid-seq-$u.rest" "$s/mainpid-seq-$u"
      elif [[ -e "$s/mainpid-$u" ]]; then echo "MainPID=$(cat "$s/mainpid-$u")"
      elif [[ -e "$s/inactive-$u" ]]; then echo MainPID=0
      else echo "MainPID=$(main_pid "$u")"; fi
    elif [[ "${4:-}" == User,Group ]]; then
      echo "User=$(cat "$s/user-$u" 2>/dev/null || echo "$u")"
      echo "Group=$(cat "$s/group-$u" 2>/dev/null)"
    elif [[ -e "$s/execstart-$u" ]]; then cat "$s/execstart-$u"; else
      echo "ExecStart={ path=/usr/local/lib/execution-substrate/bin/$u ; argv[]=/usr/local/lib/execution-substrate/bin/$u -config /etc/execution-substrate/$u.json ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
    fi ;;
  stop|restart|start)
    if [[ -e "$s/write-index-once-at-$1-$2" ]]; then
      cat "$s/write-index-once-at-$1-$2" > "$root/var/lib/ars/index.json"
      rm -f "$s/write-index-once-at-$1-$2"
    fi
    failed=
    if [[ -e "$s/fail-$1-$2-once" ]]; then rm -f "$s/fail-$1-$2-once"; failed=1; fi
    [[ -e "$s/fail-$1-$2-always" ]] && failed=1
    [[ "$1" != stop && -e "$s/start-limit-$2" ]] && failed=1
    if [[ -n "$failed" ]]; then
      # As systemd leaves it: a stop that fails leaves the unit running, a
      # restart or start that fails leaves it stopped.
      if [[ "$1" != stop ]]; then touch "$s/inactive-$2"; stop_listener "$2"; fi
      echo "Job for $2.service failed" >&2
      exit 1
    fi
    if [[ "$1" == stop && -e "$s/stop-leaves-running-$2-once" ]]; then
      rm -f "$s/stop-leaves-running-$2-once"
    elif [[ "$1" == start && ! -e "$s/inactive-$2" ]]; then
      # As systemd: start does nothing to a unit that runs.
      :
    elif [[ "$1" == stop ]]; then
      touch "$s/inactive-$2"
      stop_listener "$2"
    else
      if [[ "$2" == es ]]; then
        echo x >> "$s/es-starts"
        if port=$(cat "$s/port-egs" 2>/dev/null) && ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
          echo x >> "$s/es-started-before-egs"
        fi
        n=$(( $(wc -l < "$s/es-starts") ))
        [[ -e "$s/rm-healthcheck-at-es-start-$n" ]] && rm -f "$root/etc/execution-substrate/healthcheck.env"
      fi
      rm -f "$s/inactive-$2"
      if [[ "$2" == ars || "$2" == egs ]]; then listen "$2"; fi
      # ARS reads its index when it starts and keeps it in memory.
      if [[ "$2" == ars ]]; then cat "$root/var/lib/ars/index.json" > "$s/ars-loaded-index" 2>/dev/null || :; fi
    fi ;;
  reset-failed)
    # As systemd: a unit that did not fail is not loaded when it is stopped.
    if [[ ! -e "$s/start-limit-$2" ]]; then echo "Unit $2.service not loaded." >&2; exit 1; fi
    rm -f "$s/start-limit-$2" ;;
  *) echo "fake systemctl: unexpected $*" >&2; exit 2 ;;
esac
if [[ -e "$s/write-config-once-at-$1-${2:-}" ]]; then
  cat "$s/write-config-once-at-$1-$2" > "$root/etc/execution-substrate/$2.json"
  rm -f "$s/write-config-once-at-$1-$2"
fi
if [[ -e "$s/proc-root-once-at-$1-${2:-}" ]]; then
  ln -sfn "$(cat "$s/proc-root-once-at-$1-$2")" "$s/proc/$(main_pid "$2")/root"
  rm -f "$s/proc-root-once-at-$1-$2"
fi
if [[ -e "$s/symlink-at-$1-${2:-}" ]]; then
  { read -r link; read -r target; } < "$s/symlink-at-$1-${2:-}"
  rm -f "$s/symlink-at-$1-${2:-}"
  ln -s "$target" "$link"
fi
for sig in TERM HUP INT QUIT KILL; do
  if [[ -e "$s/signal-$sig-at-$1-${2:-}" ]]; then rm -f "$s/signal-$sig-at-$1-${2:-}"; kill -s "$sig" "$PPID"; fi
done
`

// The fake curl refuses to run unless -q comes first, logs the URL, and
// answers 503 with unhealthy in the state folder, with
// unhealthy-before-es-start before the first start of es, with
// unhealthy-after-es-start-1 between the first and the second start of es,
// and for as many requests after the first start of es as slow-es-polls
// says; 200 otherwise, or on /health the status in health-code-<port>, or
// on ES's contract the status in contract-code. It
// writes the body, unless told to send it to /dev/null, and then what -w
// asks for with %%{http_code} replaced, as curl does. The body on /health is
// a ready answer, or the content of health-body-<port>, or between the
// first and the second start of es that of
// health-body-after-es-start-1-<port>: ES and AGS answer /health with 200
// also while they are not ready.
const rotationFakeCurl = `#!/usr/bin/env bash
set -u
s=%q
if [[ "${1:-}" != "-q" ]]; then echo "fake curl: -q is not the first argument" >&2; exit 99; fi
url="${@: -1}"
echo "curl $url" >> "$s/calls.log"
args=" $* "
IFS=/ read -r _ _ hostport _ <<< "$url"
port="${hostport##*:}"
wformat="" prev=""
for arg in "$@"; do [[ "$prev" == "-w" ]] && wformat="$arg"; prev="$arg"; done
[[ -n "$wformat" ]] || { echo "fake curl: no -w" >&2; exit 98; }
http_code='%%{http_code}'
answer() {
  [[ "$args" == *" -o /dev/null "* ]] || printf '%%s' "$1"
  printf '%%s' "${wformat//"$http_code"/$2}"
  exit 0
}
starts=$(( $(wc -l < "$s/es-starts" 2>/dev/null || echo 0) ))
if [[ -e "$s/unhealthy" ]] || { [[ -e "$s/unhealthy-after-es-start-1" ]] && (( starts == 1 )); } \
  || { [[ -e "$s/unhealthy-before-es-start" ]] && (( starts == 0 )); }; then
  answer "" 503
fi
if [[ -e "$s/slow-es-polls" ]] && (( starts >= 1 )); then
  n=$(cat "$s/slow-es-polls")
  if (( n > 0 )); then echo $(( n - 1 )) > "$s/slow-es-polls"; answer "" 503; fi
fi
# Another URL (ES's contract) answers with a JSON body, as ES does.
body='{"contract":"stand-in"}' code=200
if [[ "$url" == */health ]]; then
  body='{"status":"healthy","ready":true}'
  [[ -e "$s/health-code-$port" ]] && code="$(cat "$s/health-code-$port")"
  [[ -e "$s/health-body-$port" ]] && body="$(cat "$s/health-body-$port")"
  [[ -e "$s/health-body-after-es-start-1-$port" ]] && (( starts == 1 )) && body="$(cat "$s/health-body-after-es-start-1-$port")"
fi
# contract-code holds another status for ES's contract alone.
if [[ "$url" == */v1/executions:contract && -e "$s/contract-code" ]]; then code="$(cat "$s/contract-code")"; fi
answer "$body" "$code"
`

// The fake vault_setup.sh logs its arguments. It says that all is well, or,
// with store-says in the state folder, what that file holds, and fails. As the
// real one does, it says on stderr what ended it.
const rotationFakeVaultSetup = `#!/usr/bin/env bash
set -u
s=%q
echo "vault_setup $*" >> "$s/calls.log"
if [[ -e "$s/store-says" ]]; then
  grep -v '^vault setup: ' "$s/store-says"
  grep '^vault setup: ' "$s/store-says" >&2
  exit 1
fi
echo "Result: AGS and EGS can sign with their newest keys"
`

type rotationHost struct {
	t      *testing.T
	root   string
	bin    string
	state  string
	helper string
	env    []string
	pid    int // of the rotation that runPausedAt started last
}

var rotationConfigPaths = map[string]string{
	"ags": "etc/execution-substrate/ags.json",
	"egs": "etc/execution-substrate/egs.json",
	"es":  "etc/execution-substrate/es.json",
}

// rotationStorePaths is what vault_setup.sh writes for the services that sign.
var rotationStorePaths = map[string]string{
	"ags": "etc/execution-substrate/secret-store/ags.json",
	"egs": "etc/execution-substrate/secret-store/egs.json",
}

// newRotationHost is the box as the read-only check of 2026-11-27 found it:
// AGS, EGS and ES on the keys of the example configurations, each config
// root:<service> 0640 (under the test, the test user and its group stand in
// for root and every service account), a next key for AGS and one for EGS in
// what vault_setup.sh wrote, ARS's index with a few records in a
// folder ARS's account owns, and ARS and EGS accepting connections through
// stand-in listeners the fake systemctl runs.
func newRotationHost(t *testing.T) *rotationHost {
	t.Helper()
	base := t.TempDir()
	h := &rotationHost{t: t, root: filepath.Join(base, "root"), bin: filepath.Join(base, "bin"), state: filepath.Join(base, "state"),
		helper: repoPath(rotateSigningKeysPython)}
	for _, dir := range []string{h.bin, h.state, filepath.Join(h.root, "etc/execution-substrate/secret-store"), filepath.Join(h.root, "var/backups"),
		filepath.Join(h.root, "var/lib/ars"), filepath.Join(h.root, "run")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(h.root, "var/lib/ars"), 0o750); err != nil {
		t.Fatal(err)
	}
	ports := map[string]int{"ars": testports.Reserve(t, testports.Scripts), "egs": testports.Reserve(t, testports.Scripts)}
	for name, path := range rotationConfigPaths {
		data, err := os.ReadFile(repoPath(".examples/config/" + name + ".json"))
		if err != nil {
			t.Fatal(err)
		}
		h.write(path, data, 0o640)
	}
	h.edit("egs", func(d map[string]any) { d["http"].(map[string]any)["port"] = ports["egs"] })
	h.writeJSON("etc/execution-substrate/ars.json", map[string]any{
		"http":    map[string]any{"bind_address": "127.0.0.1", "port": ports["ars"]},
		"storage": map[string]any{"root_dir": "/var/lib/ars/blobs", "index_file": "/" + rotationIndex},
	}, 0o640)
	h.writeJSON(rotationIndex, map[string]any{"a": 1, "b": 2, "c": 3}, 0o600)
	h.write("etc/execution-substrate/healthcheck.env",
		[]byte("CA_CERT=/etc/execution-substrate/tls/ca.pem\nOPERATOR_CERT=/etc/x/op.pem\nOPERATOR_KEY=/etc/x/op-key.pem\n"), 0o640)
	for name, script := range map[string]string{
		"systemctl":      fmt.Sprintf(rotationFakeSystemctl, h.state, h.root),
		"curl":           fmt.Sprintf(rotationFakeCurl, h.state),
		"vault_setup.sh": fmt.Sprintf(rotationFakeVaultSetup, h.state),
	} {
		testutil.WriteExecutable(t, filepath.Join(h.bin, name), []byte(script), 0o755)
	}
	for role, rel := range rotationStorePaths {
		doc := h.doc(role)
		signer := doc["signer"].(map[string]any)
		h.writeJSON(rel, map[string]any{"secret_store": doc["secret_store"],
			"signing_keys": []any{map[string]any{"name": signer["key_name"], "public_key_hex": signer["public_key_hex"]}}}, 0o644)
	}
	h.makeNextKeys()
	for _, pid := range []string{"4101", "4102", "4103", "4104"} {
		if err := os.MkdirAll(filepath.Join(h.state, "proc", pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/", filepath.Join(h.state, "proc", pid, "root")); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		h.stopListeners()
		for _, port := range ports {
			testports.Release(t, testports.Scripts, port)
		}
	})
	for unit, port := range ports {
		if err := os.WriteFile(filepath.Join(h.state, "port-"+unit), []byte(strconv.Itoa(port)), 0o644); err != nil {
			t.Fatal(err)
		}
		// Through bash: Linux refuses to start a file that another test's new
		// process still has open for writing.
		start := exec.Command("bash", filepath.Join(h.bin, "systemctl"), "restart", unit)
		start.Dir = h.state
		if out, err := start.CombinedOutput(); err != nil {
			t.Fatalf("start the %s stand-in: %v %s", unit, err, out)
		}
		h.waitAccepting(unit, true)
	}
	if err := os.Remove(filepath.Join(h.state, "calls.log")); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *rotationHost) stopListeners() {
	for _, unit := range []string{"ars", "egs"} {
		data, err := os.ReadFile(filepath.Join(h.state, "listener-"+unit+".pid"))
		if err != nil {
			continue
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			if process, err := os.FindProcess(pid); err == nil {
				_ = process.Kill()
			}
		}
	}
}

func (h *rotationHost) port(unit string) int {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.state, "port-"+unit))
	if err != nil {
		h.t.Fatal(err)
	}
	port, err := strconv.Atoi(string(data))
	if err != nil {
		h.t.Fatal(err)
	}
	return port
}

func (h *rotationHost) accepting(unit string) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", h.port(unit)), time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (h *rotationHost) waitAccepting(unit string, want bool) {
	h.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for h.accepting(unit) != want {
		if time.Now().After(deadline) {
			h.t.Fatalf("%s accepting connections: want %v", unit, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// listenWithoutReuse tries to bind port on 127.0.0.1 with SO_REUSEADDR
// cleared, so that it fails while the stand-in holds the port bound without
// listening.
func listenWithoutReuse(t *testing.T, port int) (net.Listener, error) {
	t.Helper()
	var sockErr error
	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		if err := conn.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 0)
		}); err != nil {
			return err
		}
		return sockErr
	}}
	return config.Listen(context.Background(), "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
}

// TestSigningKeyRotationDelayedStandInBindsItsPortBeforeWaiting: a stand-in
// told to delay its listen binds its port at once, refuses connections while
// it waits, and accepts them once the delay is over.
func TestSigningKeyRotationDelayedStandInBindsItsPortBeforeWaiting(t *testing.T) {
	// Not parallel: it times a 3-second listen delay and checks the stand-in is not accepting before it ends.
	h := newRotationHost(t)
	h.markWith("listen-delay-egs", "3")
	restart := exec.Command(filepath.Join(h.bin, "systemctl"), "restart", "egs")
	restart.Dir = h.state
	if out, err := restart.CombinedOutput(); err != nil {
		t.Fatalf("restart the egs stand-in: %v %s", err, out)
	}
	port := h.port("egs")
	// Python can take a while to start on a busy machine before it binds.
	deadline := time.Now().Add(60 * time.Second)
	for {
		listener, err := listenWithoutReuse(t, port)
		if err == nil {
			listener.Close()
			if time.Now().After(deadline) {
				t.Fatal("the delayed egs stand-in did not bind its port before it listened")
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("bind 127.0.0.1:%d while the delayed egs stand-in waits: %v", port, err)
		}
		break
	}
	if h.accepting("egs") {
		t.Fatal("the delayed egs stand-in accepts connections before its delay ended")
	}
	h.waitAccepting("egs", true)
}

func (h *rotationHost) path(rel string) string { return filepath.Join(h.root, rel) }

func (h *rotationHost) write(rel string, data []byte, mode os.FileMode) {
	h.t.Helper()
	path := h.path(rel)
	testutil.WriteExecutable(h.t, path, data, mode)
	if err := os.Chmod(path, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *rotationHost) writeJSON(rel string, doc any, mode os.FileMode) {
	h.t.Helper()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(rel, append(data, '\n'), mode)
}

func (h *rotationHost) read(rel string) []byte {
	h.t.Helper()
	data, err := os.ReadFile(h.path(rel))
	if err != nil {
		h.t.Fatal(err)
	}
	return data
}

func (h *rotationHost) doc(name string) map[string]any {
	h.t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(h.read(rotationConfigPaths[name]), &doc); err != nil {
		h.t.Fatal(err)
	}
	return doc
}

// makeNextKeys gives each service that uses its newest key another one, as
// `vault_setup.sh configure --new-signing-key` does.
func (h *rotationHost) makeNextKeys() {
	h.t.Helper()
	for role := range rotationStorePaths {
		keys := h.storeKeys(role)
		if keys[len(keys)-1].(map[string]any)["name"] == h.doc(role)["signer"].(map[string]any)["key_name"] {
			h.makeNextKey(role)
		}
	}
}

func (h *rotationHost) makeNextKey(role string) {
	h.t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	h.editStore(role, func(d map[string]any) {
		keys := d["signing_keys"].([]any)
		d["signing_keys"] = append(keys, map[string]any{"name": fmt.Sprintf("%s-signing-%d", role, len(keys)+1),
			"public_key_hex": hex.EncodeToString(public)})
	})
}

// storeDoc is what vault_setup.sh wrote for role.
func (h *rotationHost) storeDoc(role string) map[string]any {
	h.t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(h.read(rotationStorePaths[role]), &doc); err != nil {
		h.t.Fatal(err)
	}
	return doc
}

func (h *rotationHost) storeKeys(role string) []any { return h.storeDoc(role)["signing_keys"].([]any) }

func (h *rotationHost) editStore(role string, change func(map[string]any)) {
	h.t.Helper()
	doc := h.storeDoc(role)
	change(doc)
	h.writeJSON(rotationStorePaths[role], doc, 0o644)
}

func (h *rotationHost) edit(name string, change func(map[string]any)) {
	h.t.Helper()
	doc := h.doc(name)
	change(doc)
	h.writeJSON(rotationConfigPaths[name], doc, 0o640)
}

// appendMember adds a member to the end of a config's top-level object as
// text, so that a key may repeat one already there.
func (h *rotationHost) appendMember(rel, member string) {
	h.t.Helper()
	text := strings.TrimRight(string(h.read(rel)), "\n \t")
	text = strings.TrimRight(text[:len(text)-1], "\n \t") + ",\n  " + member + "\n}\n"
	h.write(rel, []byte(text), 0o640)
}

func (h *rotationHost) mark(name string) { h.markWith(name, "") }

func (h *rotationHost) markWith(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// unmark takes a marker away, so the fake systemctl behaves as before it.
func (h *rotationHost) unmark(name string) {
	h.t.Helper()
	if err := os.Remove(filepath.Join(h.state, name)); err != nil {
		h.t.Fatal(err)
	}
}

func (h *rotationHost) exists(name string) bool {
	_, err := os.Lstat(filepath.Join(h.state, name))
	return err == nil
}

// snapshot is every file the rotation may change: the three configs and
// ARS's index.
func (h *rotationHost) snapshot() map[string][]byte {
	out := map[string][]byte{}
	for name, rel := range rotationConfigPaths {
		out[name] = h.read(rel)
	}
	out["index"] = h.read(rotationIndex)
	return out
}

// sameAfterRollback reports whether got, the files after a rollback that
// put egs.json back, are before, the files before the rotation: each byte
// for byte, except that egs.json holds the document before the rotation
// with publication.update_revision two above it, one above the rotation's.
// ES refuses trust under a revision it has seen
// (.docs/system_overview/contracts.md, section 8, "Trust floor"), so a
// rollback puts the old lists back under a revision ES has not seen.
func sameAfterRollback(t *testing.T, got, before map[string][]byte) bool {
	t.Helper()
	if len(got) != len(before) {
		return false
	}
	for name, want := range before {
		if name != "egs" && !bytes.Equal(got[name], want) {
			return false
		}
	}
	decode := func(data []byte) (map[string]any, int64, bool) {
		var doc map[string]any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if decoder.Decode(&doc) != nil {
			return nil, 0, false
		}
		publication, _ := doc["publication"].(map[string]any)
		number, _ := publication["update_revision"].(json.Number)
		revision, err := number.Int64()
		if err != nil {
			return nil, 0, false
		}
		delete(publication, "update_revision")
		return doc, revision, true
	}
	wantDoc, wantRevision, ok := decode(before["egs"])
	if !ok {
		t.Fatal("control: egs.json before the rotation has no publication.update_revision")
	}
	gotDoc, gotRevision, ok := decode(got["egs"])
	return ok && gotRevision == wantRevision+2 && reflect.DeepEqual(gotDoc, wantDoc)
}

func (h *rotationHost) calls(prefix string) []string {
	data, err := os.ReadFile(filepath.Join(h.state, "calls.log"))
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" && strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

// serviceCalls is every systemctl call that stops or starts a service.
func (h *rotationHost) serviceCalls() []string {
	var out []string
	for _, call := range h.calls("systemctl") {
		if !strings.HasPrefix(call, "systemctl is-active") && !strings.HasPrefix(call, "systemctl show") &&
			!strings.HasPrefix(call, "systemctl reset-failed") {
			out = append(out, call)
		}
	}
	return out
}

func (h *rotationHost) command(args ...string) *exec.Cmd {
	cmd := exec.Command("python3", append([]string{"-I", "-B", h.helper, "--host-root", h.root}, args...)...)
	cmd.Dir = h.state
	cmd.Env = append(append(os.Environ(),
		"SIGNING_KEY_ROTATION_TEST_SYSTEMCTL="+filepath.Join(h.bin, "systemctl"),
		"SIGNING_KEY_ROTATION_TEST_CURL="+filepath.Join(h.bin, "curl"),
		"SIGNING_KEY_ROTATION_TEST_VAULT_SETUP="+filepath.Join(h.bin, "vault_setup.sh"),
		"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=60",
		"SIGNING_KEY_ROTATION_TEST_PROC="+filepath.Join(h.state, "proc"),
	), h.env...)
	return cmd
}

func (h *rotationHost) run(args ...string) (string, string, int) {
	h.t.Helper()
	cmd := h.command(args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			h.t.Fatalf("run %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func (h *rotationHost) report(stdout, stderr string, code int) map[string]any {
	h.t.Helper()
	var report map[string]any
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		h.t.Fatalf("no JSON report (exit %d): %v\nstdout %s\nstderr %s", code, err, stdout, stderr)
	}
	return report
}

// apply runs apply and requires it to rotate, once each service has a next key.
func (h *rotationHost) apply() map[string]any {
	h.t.Helper()
	h.makeNextKeys()
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rotated" {
		h.t.Fatalf("apply exit %d result %v failure %v problems %v\nstderr %s", code, report["result"], report["failure"], report["problems"], stderr)
	}
	return report
}

// requireReady runs check and requires it to find nothing to refuse, once
// each service has a next key.
func (h *rotationHost) requireReady() {
	h.t.Helper()
	h.makeNextKeys()
	stdout, stderr, code := h.run("check")
	if report := h.report(stdout, stderr, code); code != 0 || report["result"] != "ready" {
		h.t.Fatalf("check exit %d problems %v\nstderr %s", code, report["problems"], stderr)
	}
}

func (h *rotationHost) backupDirs() []string {
	h.t.Helper()
	entries, err := os.ReadDir(h.path(rotationBackupRoot))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		out = append(out, filepath.Join(h.path(rotationBackupRoot), entry.Name()))
	}
	return out
}

// tempFiles lists the temporary files the rotation leaves next to the files
// it replaces when it is killed.
func (h *rotationHost) tempFiles() []string {
	h.t.Helper()
	var out []string
	for _, dir := range []string{"etc/execution-substrate", "var/lib/ars"} {
		entries, err := os.ReadDir(h.path(dir))
		if err != nil {
			h.t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".signing-key-rotation.") {
				out = append(out, filepath.Join(dir, entry.Name()))
			}
		}
	}
	return out
}

func fileModeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode()
}

// rotatedSigner checks a rotated signer object: the newest key that the
// secret store has for role, under the key ID made from its public half.
func (h *rotationHost) rotatedSigner(role string) (public string, keyID string) {
	h.t.Helper()
	signer := h.doc(role)["signer"].(map[string]any)
	keys := h.storeKeys(role)
	newest := keys[len(keys)-1].(map[string]any)
	public = newest["public_key_hex"].(string)
	raw, err := hex.DecodeString(public)
	if err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	keyID = role + "-" + hex.EncodeToString(sum[:8])
	want := map[string]any{"algorithm": "ed25519", "key_id": keyID, "key_name": newest["name"], "public_key_hex": public}
	if !reflect.DeepEqual(signer, want) {
		h.t.Fatalf("%s.json signer is %v, want %v", role, signer, want)
	}
	return public, keyID
}

func keysOf(doc map[string]any) []string {
	var out []string
	for key := range doc {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func withoutKeys(t *testing.T, doc map[string]any, paths ...[]string) map[string]any {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		node := out
		for _, key := range path[:len(path)-1] {
			node = node[key].(map[string]any)
		}
		delete(node, path[len(path)-1])
	}
	return out
}

const rotationOrder = "systemctl stop es | systemctl stop ags | systemctl stop ars | systemctl restart ars | systemctl restart egs | systemctl restart ags | systemctl restart es"

// TestSigningKeyRotationCheckChangesNothing runs check on the box as it is:
// it reports the published keys and every change apply would make, and
// touches nothing.
func TestSigningKeyRotationCheckChangesNothing(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	stdout, stderr, code := h.run("check")
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "ready" {
		t.Fatalf("check exit %d result %v problems %v\nstderr %s", code, report["result"], report["problems"], stderr)
	}
	current := report["current"].(map[string]any)
	for role, keyID := range map[string]string{"ags": "ags-key-1", "egs": "egs-key-1"} {
		entry := current[role].(map[string]any)
		if !reflect.DeepEqual(entry, h.doc(role)["signer"]) || entry["key_id"] != keyID {
			t.Fatalf("check reports %s as %v", role, entry)
		}
	}
	changes := fmt.Sprint(report["changes"])
	for _, want := range []string{"ags.json signer: the AGS key ags-signing-2 instead of ags-signing-1",
		"egs.json signer: the EGS key egs-signing-2 instead of egs-signing-1", "instead of ags-key-1", "revoked_signers: add ags-key-1",
		"update_revision: 1 to 2", "verification.trust_model", "verification.provenance", "verification.derivation_attestation",
		"verification.workload_identity_binding", "workload_grants: the new AGS key ID in 1 rule(s)",
		"ARS index /var/lib/ars/index.json: its 3 record(s)", "empty index"} {
		if !strings.Contains(changes, want) {
			t.Fatalf("check's changes do not say %q: %s", want, changes)
		}
	}
	if report["ars_index_entries"] != float64(3) {
		t.Fatalf("check counts %v ARS index entries, want 3", report["ars_index_entries"])
	}
	if !reflect.DeepEqual(h.snapshot(), before) || h.backupDirs() != nil {
		t.Fatal("check changed a config or the index, or wrote a backup")
	}
	if calls := h.serviceCalls(); len(calls) != 0 {
		t.Fatalf("check ran %q", calls)
	}
	for _, unit := range []string{"ars", "egs", "ags", "es"} {
		want := "systemctl show " + unit + ".service -p ExecStart"
		if !strings.Contains(strings.Join(h.calls("systemctl show"), "\n"), want) {
			t.Fatalf("check did not ask how %s starts", unit)
		}
	}
}

// TestSigningKeyRotationApplyRotatesAllThreeConfigs runs apply on the box as
// it is, under umask 000, and checks every config it writes, ARS's index,
// the order of the restarts, and the backup.
func TestSigningKeyRotationApplyRotatesAllThreeConfigs(t *testing.T) {
	// Not parallel: it changes the process-wide umask while apply runs.
	h := newRotationHost(t)
	before := h.snapshot()
	beforeDocs := map[string]map[string]any{"ags": h.doc("ags"), "egs": h.doc("egs"), "es": h.doc("es")}
	// A backup root another run left open to reading: apply makes it 0700.
	if err := os.Mkdir(h.path(rotationBackupRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.path(rotationBackupRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0)
	stdout, stderr, code := h.run("apply")
	syscall.Umask(old)
	report := h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rotated" {
		t.Fatalf("apply exit %d result %v failure %v problems %v\nstderr %s", code, report["result"], report["failure"], report["problems"], stderr)
	}

	ags, egs, es := h.doc("ags"), h.doc("egs"), h.doc("es")
	agsPublic, agsID := h.rotatedSigner("ags")
	egsPublic, egsID := h.rotatedSigner("egs")
	policy := egs["runtime_trust"].(map[string]any)["signer_policy"].(map[string]any)
	if !reflect.DeepEqual(policy["allowed_signers"], []any{agsID}) || !reflect.DeepEqual(policy["revoked_signers"], []any{"ags-key-1"}) {
		t.Fatalf("EGS signer policy after the rotation: %v", policy)
	}
	if got := egs["publication"].(map[string]any)["update_revision"]; got != float64(2) {
		t.Fatalf("EGS publication.update_revision = %v, want 2", got)
	}
	verification := es["verification"].(map[string]any)
	want := map[string]map[string]any{
		"trust_model":               {"algorithm": "ed25519", "key_id": egsID, "public_key_hex": egsPublic},
		"provenance":                {"algorithm": "ed25519", "key_id": agsID, "public_key_hex": agsPublic},
		"derivation_attestation":    {"algorithm": "ed25519", "key_id": agsID, "public_key_hex": agsPublic},
		"workload_identity_binding": {"algorithm": "ed25519", "key_id": agsID, "public_key_hex": agsPublic},
	}
	for name, entry := range want {
		if !reflect.DeepEqual(verification[name], map[string]any(entry)) {
			t.Fatalf("es.json verification.%s = %v, want %v", name, verification[name], entry)
		}
	}
	// The example es.json carries workload grants that name the old AGS key:
	// each now names the new one, and nothing else in it changed.
	grantRules := func(doc map[string]any) []any {
		return doc["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)["rules"].([]any)
	}
	beforeRules, rules := grantRules(beforeDocs["es"]), grantRules(es)
	if len(beforeRules) == 0 || len(rules) != len(beforeRules) {
		t.Fatalf("es.json has %d workload grant rule(s) after apply and %d before, want the example's, at least one", len(rules), len(beforeRules))
	}
	for i, rule := range rules {
		want := map[string]any{}
		for key, value := range beforeRules[i].(map[string]any) {
			want[key] = value
		}
		if want["signer_key_id"] != "ags-key-1" {
			t.Fatalf("the example's workload grant %v does not name the AGS key ags-key-1", want)
		}
		want["signer_key_id"] = agsID
		if !reflect.DeepEqual(rule, map[string]any(want)) {
			t.Fatalf("es.json workload grant after apply = %v, want %v", rule, want)
		}
	}
	// Nothing else changed.
	for name, paths := range map[string][][]string{
		"ags": {{"signer"}},
		"egs": {{"signer"}, {"runtime_trust", "signer_policy"}, {"publication", "update_revision"}},
		"es":  {{"verification"}, {"admission_policy", "workload_grants", "rules"}},
	} {
		doc := map[string]map[string]any{"ags": ags, "egs": egs, "es": es}[name]
		if !reflect.DeepEqual(withoutKeys(t, doc, paths...), withoutKeys(t, beforeDocs[name], paths...)) {
			t.Fatalf("apply changed more of %s.json than its keys", name)
		}
	}
	for name, rel := range rotationConfigPaths {
		if mode := fileModeOf(t, h.path(rel)); mode.Perm() != 0o640 || !mode.IsRegular() {
			t.Fatalf("%s.json after apply: %v, want a regular 0640 file", name, mode)
		}
	}
	// The product's own loaders accept the rotated configs.
	if _, err := agsconfig.Load(h.path(rotationConfigPaths["ags"])); err != nil {
		t.Fatalf("AGS refuses the rotated ags.json: %v", err)
	}
	if _, err := egsconfig.Load(h.path(rotationConfigPaths["egs"])); err != nil {
		t.Fatalf("EGS refuses the rotated egs.json: %v", err)
	}
	if _, err := esconfig.Load(h.path(rotationConfigPaths["es"])); err != nil {
		t.Fatalf("ES refuses the rotated es.json: %v", err)
	}

	// ARS's index is empty, with its owner and mode, and the old one is in
	// the backup.
	if got := string(h.read(rotationIndex)); got != "{}\n" {
		t.Fatalf("ARS's index after apply is %q, want an empty object", got)
	}
	if mode := fileModeOf(t, h.path(rotationIndex)); mode.Perm() != 0o600 || !mode.IsRegular() {
		t.Fatalf("ARS's index after apply: %v, want a regular 0600 file", mode)
	}

	if got := strings.Join(h.serviceCalls(), " | "); got != rotationOrder {
		t.Fatalf("apply ran %q, want %q", got, rotationOrder)
	}
	if h.exists("es-started-before-egs") {
		t.Fatal("apply started ES before EGS accepted connections")
	}
	if !h.accepting("ars") || !h.accepting("egs") {
		t.Fatal("ARS's or EGS's stand-in does not accept connections after apply")
	}

	dirs := h.backupDirs()
	if len(dirs) != 1 || !strings.HasSuffix(dirs[0], "-"+agsID) || report["backup_dir"] != dirs[0] {
		t.Fatalf("backups %v, report backup_dir %v", dirs, report["backup_dir"])
	}
	for _, dir := range []string{h.path(rotationBackupRoot), dirs[0]} {
		if mode := fileModeOf(t, dir); mode.Perm() != 0o700 {
			t.Fatalf("%s mode %v, want 0700", dir, mode)
		}
	}
	copies := map[string][]byte{"egs.json": before["egs"], "ags.json": before["ags"], "es.json": before["es"], "ars-index.json": before["index"]}
	for name, data := range copies {
		copyPath := filepath.Join(dirs[0], name)
		if mode := fileModeOf(t, copyPath); mode.Perm() != 0o600 {
			t.Fatalf("backup copy %s: %v, want 0600", name, mode)
		}
		if got, _ := os.ReadFile(copyPath); !bytes.Equal(got, data) {
			t.Fatalf("backup copy %s is not the file before the rotation", name)
		}
	}
	for _, name := range []string{"manifest.json", "ars-index.manifest.json", "summary.json"} {
		if mode := fileModeOf(t, filepath.Join(dirs[0], name)); mode.Perm() != 0o600 {
			t.Fatalf("%s: %v, want 0600", name, mode)
		}
	}
	var manifest struct {
		Files []map[string]any `json:"files"`
	}
	data, err := os.ReadFile(filepath.Join(dirs[0], "manifest.json"))
	if err != nil || json.Unmarshal(data, &manifest) != nil || len(manifest.Files) != 3 {
		t.Fatalf("backup manifest: %v %s", err, data)
	}
	for _, entry := range manifest.Files {
		name := strings.TrimSuffix(entry["copy"].(string), ".json")
		if entry["sha256"] != sha256Hex(before[name]) || entry["rotated_sha256"] != sha256Hex(h.read(rotationConfigPaths[name])) {
			t.Fatalf("manifest entry %v does not record the config before and after", entry)
		}
	}
	newKeys := report["new"].(map[string]any)
	if newKeys["ags"].(map[string]any)["key_id"] != agsID || newKeys["egs"].(map[string]any)["key_id"] != egsID {
		t.Fatalf("report names new keys %v", newKeys)
	}
	h.requireReady()
}

// TestSigningKeyRotationRollsBack makes a step after the configs are
// written fail: apply puts every config and the index back, starts the
// services on them, and exits 1 without calling the host unchanged.
func TestSigningKeyRotationRollsBack(t *testing.T) {
	// Not parallel: three timeout cases give the services 1 second so the wait that must give up ends.
	type rollBackCase struct {
		name, marker, failure string
		timing                bool
	}
	cases := []rollBackCase{
		{"ES does not answer after the restart", "unhealthy-after-es-start-1", "do not all run and answer", true},
		{"ES answers /health with 200 but is not ready after the restart", "health-body-after-es-start-1-8445", "do not all run and answer", true},
		{"AGS does not start", "fail-restart-ags-once", "systemctl restart ags failed", false},
		{"EGS does not restart", "fail-restart-egs-once", "systemctl restart egs failed", false},
		{"ES does not start", "fail-restart-es-once", "systemctl restart es failed", false},
		{"ARS does not start", "fail-restart-ars-once", "systemctl restart ars failed", false},
		{"ARS does not stop", "fail-stop-ars-once", "systemctl stop ars failed", false},
		// ARS must not be running while its index is replaced, so a stop
		// that reports success but leaves it running stops the rotation
		// before the index is touched.
		{"ARS still runs after a stop that succeeded", "stop-leaves-running-ars-once", "ars is active after systemctl stop ars", false},
		{"EGS does not accept connections after its restart", "no-listen-once-egs", "EGS does not accept connections", true},
	}
	check := func(t *testing.T, tc rollBackCase) {
		h := newRotationHost(t)
		if tc.timing {
			h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
		}
		before := h.snapshot()
		if strings.HasPrefix(tc.marker, "health-body") {
			h.markWith(tc.marker, `{"status":"unhealthy","ready":false}`)
		} else {
			h.mark(tc.marker)
		}
		stdout, stderr, code := h.run("apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" {
			t.Fatalf("apply exit %d result %v failure %v steps %v\nstderr %s", code, report["result"], report["failure"], report["rollback_steps"], stderr)
		}
		if strings.Contains(stderr, "refused") || !strings.Contains(stderr, "result rolled_back") {
			t.Fatalf("apply's last line does not say it rolled back: %s", stderr)
		}
		if failure, _ := report["failure"].(string); !strings.Contains(failure, tc.failure) {
			t.Fatalf("apply failed with %q, want it to name %q", failure, tc.failure)
		}
		if !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatal("the configs or the index are not the ones before the rotation after the rollback")
		}
		for name, rel := range map[string]string{"ags": rotationConfigPaths["ags"], "index": rotationIndex} {
			want := os.FileMode(0o640)
			if name == "index" {
				want = 0o600
			}
			if mode := fileModeOf(t, h.path(rel)); mode.Perm() != want {
				t.Fatalf("%s after the rollback: %v, want %v", name, mode, want)
			}
		}
		calls := h.serviceCalls()
		if got := strings.Join(calls[len(calls)-7:], " | "); got != rotationOrder {
			t.Fatalf("the rollback ran %q, want %q", got, rotationOrder)
		}
		if !h.accepting("ars") || !h.accepting("egs") {
			t.Fatal("ARS's or EGS's stand-in does not accept connections after the rollback")
		}
		dirs := h.backupDirs()
		if len(dirs) != 1 {
			t.Fatal("the rollback left no backup")
		}
		if _, err := os.Stat(filepath.Join(dirs[0], "summary.json")); err != nil {
			t.Fatal("the rollback wrote no summary")
		}
		h.requireReady()
	}
	for _, tc := range cases {
		if tc.timing {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			check(t, tc)
		})
	}
	for _, tc := range cases {
		if !tc.timing {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			// Not parallel: this case gives the services 1 second so the wait that must give up ends.
			check(t, tc)
		})
	}
}

// TestSigningKeyRotationRechecksEachConfigBeforeWritingIt changes es.json
// after the backup is written and before apply writes the configs, as
// someone editing it by hand would. apply writes egs.json and ags.json,
// finds es.json changed, writes nothing over it, and rolls back the two it
// wrote, so the edit is kept and nothing else changes.
func TestSigningKeyRotationRechecksEachConfigBeforeWritingIt(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	marker := filepath.Join(h.state, "paused")
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_PAUSE_AT=backup-written", "SIGNING_KEY_ROTATION_TEST_PAUSE_MARKER=" + marker}
	cmd := h.command("apply")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	paused := make(chan struct{})
	go func() {
		for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if _, err := os.Lstat(marker); err == nil {
				close(paused)
				return
			}
		}
	}()
	select {
	case err := <-exited:
		t.Fatalf("apply ended (%v) before it reached the pause\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	case <-paused:
	case <-time.After(60 * time.Second):
		t.Fatal("apply did not reach the pause")
	}
	esPath := h.path(rotationConfigPaths["es"])
	edited := append(h.read(rotationConfigPaths["es"]), '\n')
	if err := os.WriteFile(esPath, edited, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	runErr := <-exited
	code := 0
	if exitErr, ok := runErr.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if runErr != nil {
		t.Fatal(runErr)
	}
	report := h.report(stdout.String(), stderr.String(), code)
	if failure, _ := report["failure"].(string); code != 1 || report["result"] != "rolled_back" ||
		!strings.Contains(failure, "/etc/execution-substrate/es.json changed while apply ran") {
		t.Fatalf("apply exit %d result %v failure %v\nstderr %s", code, report["result"], report["failure"], stderr.String())
	}
	var written []string
	events, _ := report["events"].([]any)
	for _, event := range events {
		if text, _ := event.(map[string]any)["event"].(string); strings.HasSuffix(text, ".json written") {
			written = append(written, text)
		}
	}
	if want := []string{"/etc/execution-substrate/egs.json written", "/etc/execution-substrate/ags.json written"}; !reflect.DeepEqual(written, want) {
		t.Fatalf("apply wrote %v before it found es.json changed, want %v", written, want)
	}
	after := h.snapshot()
	if !bytes.Equal(after["es"], edited) {
		t.Fatal("apply wrote over the es.json someone changed while it ran")
	}
	after["es"] = before["es"]
	if !sameAfterRollback(t, after, before) {
		t.Fatal("the rollback did not put egs.json, ags.json and the index back")
	}
	if left := h.tempFiles(); len(left) != 0 {
		t.Fatalf("the rollback left %v", left)
	}
	h.requireReady()
}

// TestSigningKeyRotationRollbackCommand puts a rotation's backup back with
// the configs' owner and mode and the index, and records that it did.
func TestSigningKeyRotationRollbackCommand(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	report := h.apply()
	backup := report["backup_dir"].(string)
	h.write(rotationIndex, []byte("{\"published-after-the-rotation\": 1}\n"), 0o600)
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	result := h.report(stdout, stderr, code)
	if code != 0 || result["result"] != "rolled_back" {
		t.Fatalf("rollback exit %d result %v steps %v\nstderr %s", code, result["result"], result["rollback_steps"], stderr)
	}
	if fault, asked := result["store_fault"]; asked {
		t.Errorf("the services answer, and the rollback asked the store: %q", fault)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("rollback did not put the configs and the index back")
	}
	for _, rel := range rotationConfigPaths {
		if mode := fileModeOf(t, h.path(rel)); mode.Perm() != 0o640 {
			t.Fatalf("%s after the rollback: %v, want 0640", rel, mode)
		}
	}
	if mode := fileModeOf(t, h.path(rotationIndex)); mode.Perm() != 0o600 {
		t.Fatalf("the index after the rollback: %v, want 0600", mode)
	}
	newAGS := report["new"].(map[string]any)["ags"].(map[string]any)["key_id"]
	if !strings.Contains(stderr, "putting back AGS key ags-key-1 and EGS key egs-key-1") || !strings.Contains(stderr, fmt.Sprintf("now %v", newAGS)) {
		t.Fatalf("rollback did not say which keys it puts back: %s", stderr)
	}
	calls := h.serviceCalls()
	if got := strings.Join(calls[len(calls)-7:], " | "); got != rotationOrder {
		t.Fatalf("rollback ran %q, want %q", got, rotationOrder)
	}
	if _, err := os.Stat(filepath.Join(backup, "rollback.json")); err != nil {
		t.Fatal("rollback wrote no record into the backup")
	}
	h.requireReady()
	if _, _, code := h.runChangingNothing("rollback", "--backup-dir", h.path("var/backups")); code != 1 {
		t.Fatalf("rollback of a folder that is not a backup exited %d, want 1", code)
	}
}

// keysInConfigs makes the host one that was set up before the secret store:
// AGS and EGS have their private keys in their configs, and the store has the
// first key of each, which neither uses. It returns the private keys in hex.
func (h *rotationHost) keysInConfigs() []string {
	h.t.Helper()
	var private []string
	es := h.doc("es")
	verification := es["verification"].(map[string]any)
	for role, entries := range map[string][]string{
		"ags": {"provenance", "derivation_attestation", "workload_identity_binding"},
		"egs": {"trust_model"},
	} {
		h.editStore(role, func(d map[string]any) {
			first := d["signing_keys"].([]any)[1].(map[string]any)
			first["name"] = role + "-signing-1"
			d["signing_keys"] = []any{first}
		})
		public, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			h.t.Fatal(err)
		}
		seed := hex.EncodeToString(key.Seed())
		private = append(private, seed)
		h.edit(role, func(d map[string]any) {
			signer := d["signer"].(map[string]any)
			delete(signer, "key_name")
			signer["private_key_hex"], signer["public_key_hex"] = seed, hex.EncodeToString(public)
			delete(d, "secret_store")
		})
		for _, entry := range entries {
			verification[entry].(map[string]any)["public_key_hex"] = hex.EncodeToString(public)
		}
	}
	h.writeJSON(rotationConfigPaths["es"], es, 0o640)
	return private
}

// TestSigningKeyRotationMovesAHostToTheSecretStore: a host that has its
// signing keys in ags.json and egs.json gets the ones of the store and the way
// there, no output names a private key, and a rollback puts the files back.
func TestSigningKeyRotationMovesAHostToTheSecretStore(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	private := h.keysInConfigs()
	before := h.snapshot()
	checked, checkErr, code := h.run("check")
	report := h.report(checked, checkErr, code)
	if changes := fmt.Sprint(report["changes"]); code != 0 ||
		!strings.Contains(changes, "ags.json signer: the AGS key ags-signing-1 instead of the one in the file, and the secret_store that has it") ||
		!strings.Contains(changes, "egs.json signer: the EGS key egs-signing-1 instead of the one in the file, and the secret_store that has it") {
		t.Fatalf("check exit %d changes %v problems %v\nstderr %s", code, report["changes"], report["problems"], checkErr)
	}
	stdout, stderr, code := h.run("apply")
	report = h.report(stdout, stderr, code)
	if code != 0 || report["result"] != "rotated" {
		t.Fatalf("apply exit %d result %v failure %v problems %v\nstderr %s", code, report["result"], report["failure"], report["problems"], stderr)
	}
	for _, role := range []string{"ags", "egs"} {
		h.rotatedSigner(role)
		want := h.storeDoc(role)["secret_store"]
		if got := h.doc(role)["secret_store"]; got == nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s.json secret_store is %v, want %v", role, got, want)
		}
	}
	if _, err := agsconfig.Load(h.path(rotationConfigPaths["ags"])); err != nil {
		t.Fatalf("AGS refuses ags.json: %v", err)
	}
	if _, err := egsconfig.Load(h.path(rotationConfigPaths["egs"])); err != nil {
		t.Fatalf("EGS refuses egs.json: %v", err)
	}
	backup := report["backup_dir"].(string)
	summary, err := os.ReadFile(filepath.Join(backup, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	rolledBack, rollbackErr, code := h.run("rollback", "--backup-dir", backup)
	if code != 0 || !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatalf("rollback exit %d, or the files are not the ones before the rotation\n%s", code, rollbackErr)
	}
	outputs := checked + checkErr + stdout + stderr + string(summary) + rolledBack + rollbackErr
	for _, secret := range append(private, "private_key_hex") {
		if strings.Contains(outputs, secret) {
			t.Fatalf("an output holds private key material (%s…)", secret[:8])
		}
	}
	h.requireReady()
}

// TestSigningKeyRotationTakesWhatVaultSetupWrites: the rotation reads the file
// that vault_setup.sh writes for AGS after it has made the next key.
func TestSigningKeyRotationTakesWhatVaultSetupWrites(t *testing.T) {
	t.Parallel()

	h := newVaultHost(t)
	h.init(t)
	h.run(t, "configure --new-signing-key ags", [2]string{"paste): ", h.key + "\n"}).requireGood(t)
	var written struct {
		SecretStore map[string]any `json:"secret_store"`
		SigningKeys []struct {
			Name         string `json:"name"`
			PublicKeyHex string `json:"public_key_hex"`
		} `json:"signing_keys"`
	}
	if err := json.Unmarshal(h.read(t, "etc/secret-store/ags.json"), &written); err != nil {
		t.Fatal(err)
	}
	if len(written.SigningKeys) != 2 {
		t.Fatalf("vault_setup.sh wrote %d signing keys, not 2", len(written.SigningKeys))
	}
	inUse, next := written.SigningKeys[0], written.SigningKeys[1]
	config, err := json.Marshal(map[string]any{"secret_store": written.SecretStore, "signer": map[string]any{
		"algorithm": "ed25519", "key_id": "ags-key-1", "key_name": inUse.Name, "public_key_hex": inUse.PublicKeyHex}})
	if err != nil {
		t.Fatal(err)
	}
	read := exec.Command("python3", "-I", "-B", "-c", `
import json, runpy, sys
m = runpy.run_path(sys.argv[1])
m["set_host_root"](sys.argv[2])
print(json.dumps(m["new_signer"]("ags", "/etc/secret-store/ags.json", json.loads(sys.argv[3]), False)))
`, repoPath(rotateSigningKeysPython), h.folder, string(config))
	read.Dir = t.TempDir()
	var stderr bytes.Buffer
	read.Stderr = &stderr
	out, err := read.Output()
	if err != nil {
		t.Fatalf("the rotation refuses what vault_setup.sh wrote: %v\n%s", err, stderr.String())
	}
	var got []any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	public, err := hex.DecodeString(next.PublicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	want := []any{map[string]any{"algorithm": "ed25519", "key_id": "ags-" + sha256Hex(public)[:16], "key_name": next.Name,
		"public_key_hex": next.PublicKeyHex}, written.SecretStore, false}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the rotation takes %v, want %v", got, want)
	}
}

// TestBringUpRunbookPrintsWhatAGSAndEGSNeed: the block in step 1 of the
// bring-up runbook prints the signer and secret_store that the rotation gives
// a service for the same key.
func TestBringUpRunbookPrintsWhatAGSAndEGSNeed(t *testing.T) {
	t.Parallel()

	runbook, err := os.ReadFile(repoPath(".runbooks/system/Governed Execution ES System Bring-Up.md"))
	if err != nil {
		t.Fatal(err)
	}
	const command = "for service in ags egs; do\n  python3 -I - \"$service\" \"$STORE_DIR/secret-store/$service.json\" <<'PY'\n"
	_, program, ok := strings.Cut(string(runbook), command)
	program, _, end := strings.Cut(program, "\nPY\ndone\n")
	if !ok || !end {
		t.Fatal("the runbook has no such block")
	}
	h := newRotationHost(t)
	h.apply()
	for role, rel := range rotationStorePaths {
		run := exec.Command("python3", "-I", "-", role, h.path(rel))
		run.Dir, run.Stdin = t.TempDir(), strings.NewReader(program)
		out, err := run.CombinedOutput()
		if err != nil {
			t.Fatalf("the block for %s: %v\n%s", role, err, out)
		}
		var got map[string]any
		if err := json.Unmarshal(bytes.TrimPrefix(out, []byte(role+".json: ")), &got); err != nil {
			t.Fatalf("the block prints for %s: %v\n%s", role, err, out)
		}
		if config := h.doc(role); !reflect.DeepEqual(got, map[string]any{"signer": config["signer"], "secret_store": config["secret_store"]}) {
			t.Errorf("the block prints for %s\n%s\nand the rotation wrote signer %v and secret_store %v", role, out, config["signer"], config["secret_store"])
		}
	}
}

// TestSigningKeyRotationRollbackRefusesABackupThatIsNotTheLatest: a rollback
// puts a backup back only over the configs its own rotation wrote (or over
// its own copies), so a backup from two rotations ago, or one older than a
// later config change, is refused with nothing changed. The refusal gives
// both reasons, and names a failed rollback only for a backup whose last
// rollback failed (TestSigningKeyRotationAdviceAfterAFailedRollbackIsWhatARollbackDoes):
// a backup a rollback put back, whose config changed since, gets the same
// refusal (re-check 24: Opus O24-3, Sonnet's T09 and T13). Every config the
// refusal is about is named (Sonnet re-check 27).
func TestSigningKeyRotationRollbackRefusesABackupThatIsNotTheLatest(t *testing.T) {
	t.Parallel()

	const reasons = "a rollback puts a backup back only over the configs its rotation replaced or wrote, so this one is not put back: it is not the latest rotation's backup, or a config was changed after that rotation"
	refused := func(stderr string, configs ...string) bool {
		for _, config := range configs {
			if !strings.Contains(stderr, "/etc/execution-substrate/"+config+".json is neither the config this backup's rotation wrote nor the one it replaced") {
				return false
			}
		}
		return strings.Contains(stderr, reasons) && !strings.Contains(stderr, "could not put everything back")
	}
	h := newRotationHost(t)
	first := h.apply()["backup_dir"].(string)
	h.apply()
	before := h.snapshot()
	stdout, stderr, code := h.runChangingNothing("rollback", "--backup-dir", first)
	// Each rotation writes all three configs, so all three are named.
	if code != 1 || !refused(stderr, "egs", "ags", "es") || stdout != "" {
		t.Fatalf("rollback of the first of two rotations: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != 14 {
		t.Fatal("a refused rollback changed a file or a service")
	}

	other := newRotationHost(t)
	backup := other.apply()["backup_dir"].(string)
	other.edit("es", func(d map[string]any) { d["http"].(map[string]any)["read_timeout_seconds"] = 7 })
	before = other.snapshot()
	if _, stderr, code := other.runChangingNothing("rollback", "--backup-dir", backup); code != 1 || !refused(stderr, "es") {
		t.Fatalf("rollback over a config changed after the rotation: exit %d stderr %s", code, stderr)
	}
	if !reflect.DeepEqual(other.snapshot(), before) {
		t.Fatal("a refused rollback changed a file")
	}

	back := newRotationHost(t)
	backup = back.apply()["backup_dir"].(string)
	stdout, stderr, code = back.run("rollback", "--backup-dir", backup)
	if r := back.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("the first rollback: exit %d result %v\n%s", code, r["result"], stderr)
	}
	back.edit("es", func(d map[string]any) { d["http"].(map[string]any)["read_timeout_seconds"] = 7 })
	before = back.snapshot()
	if _, stderr, code := back.runChangingNothing("rollback", "--backup-dir", backup); code != 1 || !refused(stderr, "es") {
		t.Fatalf("rollback of a backup put back, over a config changed since: exit %d stderr %s", code, stderr)
	}
	if !reflect.DeepEqual(back.snapshot(), before) {
		t.Fatal("a refused rollback changed a file")
	}

	// The same for the backup of a rotation that a SIGKILL stopped, once a
	// rollback put it back: its rollback.json says how it ended, so check no
	// longer names a rotation that did not finish, and neither does the
	// refusal (Opus re-check 27, R27-1).
	stopped := newRotationHost(t)
	stopped.mark("signal-KILL-at-restart-ags")
	if stdout, stderr, code := stopped.run("apply"); code != -1 && code != 137 {
		t.Fatalf("apply was not killed: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	dirs := stopped.backupDirs()
	if len(dirs) != 1 {
		t.Fatalf("backups %v", dirs)
	}
	stdout, stderr, code = stopped.run("rollback", "--backup-dir", dirs[0])
	if r := stopped.report(stdout, stderr, code); code != 0 || r["result"] != "rolled_back" {
		t.Fatalf("the rollback of the stopped rotation: exit %d result %v\n%s", code, r["result"], stderr)
	}
	stopped.edit("es", func(d map[string]any) { d["http"].(map[string]any)["read_timeout_seconds"] = 7 })
	before = stopped.snapshot()
	if _, stderr, code := stopped.runChangingNothing("rollback", "--backup-dir", dirs[0]); code != 1 || !refused(stderr, "es") || strings.Contains(stderr, "did not finish") {
		t.Fatalf("rollback of a stopped rotation's backup put back, over a config changed since: exit %d stderr %s", code, stderr)
	}
	if !reflect.DeepEqual(stopped.snapshot(), before) {
		t.Fatal("a refused rollback changed a file")
	}
}

// TestSigningKeyRotationRollbackRefusesABrokenBackup checks the whole backup
// before it changes anything: a manifest with the wrong shape or types, a
// copy changed after the manifest, a folder others can read, and owners or
// modes the rotation does not restore. Each refused rollback leaves every
// file and folder under the host root, the backup included, as it was.
func TestSigningKeyRotationRollbackRefusesABrokenBackup(t *testing.T) {
	t.Parallel()

	editManifest := func(name string, change func(m map[string]any)) func(t *testing.T, h *rotationHost, backup string) {
		return func(t *testing.T, h *rotationHost, backup string) {
			path := filepath.Join(backup, name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			change(m)
			out, _ := json.Marshal(m)
			if err := os.WriteFile(path, out, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	entry := func(m map[string]any, i int) map[string]any { return m["files"].([]any)[i].(map[string]any) }
	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, h *rotationHost, backup string)
		want   string
	}{
		{"files is not a list", editManifest("manifest.json", func(m map[string]any) { m["files"] = "x" }), "does not list the three configs"},
		{"an entry is a string", editManifest("manifest.json", func(m map[string]any) { m["files"].([]any)[1] = "x" }), "does not have exactly the fields"},
		{"an entry has no size", editManifest("manifest.json", func(m map[string]any) { delete(entry(m, 2), "size") }), "does not have exactly the fields"},
		{"a uid is a string", editManifest("manifest.json", func(m map[string]any) { entry(m, 1)["uid"] = "0" }), "owner or mode"},
		{"a mode others can read", editManifest("manifest.json", func(m map[string]any) { entry(m, 0)["mode"] = "0644" }), "owner or mode"},
		{"the configs out of order", editManifest("manifest.json", func(m map[string]any) {
			files := m["files"].([]any)
			files[0], files[1] = files[1], files[0]
		}), "in order"},
		{"an extra field", editManifest("manifest.json", func(m map[string]any) { m["extra"] = 1 }), "does not have exactly the fields"},
		{"another schema", editManifest("manifest.json", func(m map[string]any) { m["schema"] = "x" }), "not one of this rotation"},
		{"a copy changed after the manifest", func(t *testing.T, h *rotationHost, backup string) {
			if err := os.WriteFile(filepath.Join(backup, "es.json"), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "does not match its manifest"},
		{"the index copy changed", func(t *testing.T, h *rotationHost, backup string) {
			if err := os.WriteFile(filepath.Join(backup, "ars-index.json"), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "index does not match its manifest"},
		{"the index manifest names another file", editManifest("ars-index.manifest.json", func(m map[string]any) { m["path"] = "/etc/shadow" }), "names another index"},
		{"the index manifest gives a mode others can write", editManifest("ars-index.manifest.json", func(m map[string]any) { m["mode"] = "0666" }), "owner or mode"},
		{"the folder others can read", func(t *testing.T, h *rotationHost, backup string) {
			if err := os.Chmod(backup, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "0700 folder root owns"},
		{"the manifest is a link", func(t *testing.T, h *rotationHost, backup string) {
			path := filepath.Join(backup, "manifest.json")
			if err := os.Rename(path, path+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
		}, "symbolic link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			backup := h.apply()["backup_dir"].(string)
			tc.break_(t, h, backup)
			before := h.snapshot()
			calls := len(h.serviceCalls())
			stdout, stderr, code := h.runChangingNothing("rollback", "--backup-dir", backup)
			if code != 1 || !strings.Contains(stderr, "refused") || !strings.Contains(stderr, tc.want) {
				t.Fatalf("rollback exit %d, want 1 refusing with %q\nstdout %s\nstderr %s", code, tc.want, stdout, stderr)
			}
			if !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != calls {
				t.Fatal("a refused rollback changed a file or a service")
			}
		})
	}
}

// TestSigningKeyRotationUpdatesWorkloadGrants gives es.json workload grants
// of the shape ES loads (es/config/workload_grants.go), each naming the AGS
// key: apply moves each to the new key and ES loads the rotated es.json; a
// grant that names another key is refused.
func TestSigningKeyRotationUpdatesWorkloadGrants(t *testing.T) {
	t.Parallel()

	grants := func(signers ...string) func(map[string]any) {
		// A rule's publisher is not always its caller: the rotation must keep each as it is.
		publishers := []string{"spiffe://execution.internal/operator/local", "spiffe://execution.internal/operator/publisher", "spiffe://execution.internal/operator/other-publisher"}
		return func(doc map[string]any) {
			var rules []any
			for i, signer := range signers {
				rules = append(rules, map[string]any{
					"id":                  fmt.Sprintf("rule-%d", i),
					"publisher_principal": publishers[i%len(publishers)],
					"caller_principal":    "spiffe://execution.internal/operator/local",
					"signer_key_id":       signer,
					"artifact_type":       "static-script",
					"runtime_profile":     "static-script/default",
					"egress_lane":         "unrestricted",
				})
			}
			policy, _ := doc["admission_policy"].(map[string]any)
			if policy == nil {
				policy = map[string]any{}
				doc["admission_policy"] = policy
			}
			policy["workload_grants"] = map[string]any{
				"egress_lanes": []any{map[string]any{"name": "unrestricted", "reaches_workload_vault": true}},
				"rules":        rules,
			}
		}
	}
	h := newRotationHost(t)
	h.edit("es", grants("ags-key-1", "ags-key-1"))
	stdout, stderr, code := h.run("check")
	if changes := fmt.Sprint(h.report(stdout, stderr, code)["changes"]); !strings.Contains(changes, "workload_grants: the new AGS key ID in 2 rule(s)") {
		t.Fatalf("check does not say that it changes both rules: %s", changes)
	}
	beforeRules := h.doc("es")["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)["rules"].([]any)
	h.apply()
	agsID := h.doc("ags")["signer"].(map[string]any)["key_id"]
	rules := h.doc("es")["admission_policy"].(map[string]any)["workload_grants"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("es.json has %d workload grant rule(s) after apply, want 2", len(rules))
	}
	for i, rule := range rules {
		if rule.(map[string]any)["signer_key_id"] != agsID {
			t.Fatalf("grant %v does not name the new AGS key %v", rule, agsID)
		}
		want := map[string]any{}
		for key, value := range beforeRules[i].(map[string]any) {
			want[key] = value
		}
		want["signer_key_id"] = agsID
		if !reflect.DeepEqual(rule, map[string]any(want)) {
			t.Fatalf("grant %d after apply = %v, want the grant it was with only its signer key changed: %v", i, rule, want)
		}
	}
	// ES loads the rotated es.json, grants and all (before the rotation it
	// refuses the example's known keys, whatever the grants say).
	if _, err := esconfig.Load(h.path(rotationConfigPaths["es"])); err != nil {
		t.Fatalf("ES refuses the rotated es.json: %v", err)
	}

	for _, tc := range []struct {
		name, rule string
		signers    []string
	}{
		{"the last grant names another key", "rule-1", []string{"ags-key-1", "ags-other"}},
		{"the first grant names another key", "rule-0", []string{"ags-other", "ags-key-1"}},
		{"a grant names EGS's key", "rule-1", []string{"ags-key-1", "egs-key-1", "ags-key-1"}},
	} {
		other := newRotationHost(t)
		other.edit("es", grants(tc.signers...))
		before := other.snapshot()
		stdout, stderr, code := other.run("apply")
		report := other.report(stdout, stderr, code)
		if code != 1 || !strings.Contains(fmt.Sprint(report["problems"]), tc.rule) || !reflect.DeepEqual(other.snapshot(), before) {
			t.Fatalf("%s: apply exit %d problems %v", tc.name, code, report["problems"])
		}
	}
}

// TestSigningKeyRotationRefuses gives check and apply hosts they were not
// written for: each refuses, changes nothing, makes no backup and restarts
// nothing.
func TestSigningKeyRotationRefuses(t *testing.T) {
	t.Parallel()

	signer := `{"algorithm": "ed25519", "key_id": "shadow-ags", "key_name": "ags-signing-2", "public_key_hex": "` +
		strings.Repeat("cd", 32) + `"}`
	for _, tc := range []struct {
		name      string
		setup     func(t *testing.T, h *rotationHost)
		want      string
		applyOnly bool
		noReport  bool
	}{
		{"EGS's update_revision leaves no room for a rollback", func(t *testing.T, h *rotationHost) {
			h.edit("egs", func(d map[string]any) {
				d["publication"].(map[string]any)["update_revision"] = egscontract.MaxTrustModelSequence - 1
			})
		}, "egs.json publication.update_revision is above 9007199254740989, so the rotation and a rollback of it have no higher value EGS signs", false, false},
		{"ES trusts another provenance key", func(t *testing.T, h *rotationHost) {
			h.edit("es", func(d map[string]any) {
				d["verification"].(map[string]any)["provenance"].(map[string]any)["key_id"] = "ags-other"
			})
		}, "verification.provenance is not AGS's signer key", false, false},
		{"ES trusts another EGS key", func(t *testing.T, h *rotationHost) {
			h.edit("es", func(d map[string]any) {
				d["verification"].(map[string]any)["trust_model"].(map[string]any)["public_key_hex"] = strings.Repeat("ab", 32)
			})
		}, "verification.trust_model is not EGS's signer key", false, false},
		{"ES has a fifth verification entry", func(t *testing.T, h *rotationHost) {
			h.edit("es", func(d map[string]any) {
				v := d["verification"].(map[string]any)
				v["a_fifth_entry"] = v["provenance"]
			})
		}, "not exactly", false, false},
		{"AGS's signer names no key", func(t *testing.T, h *rotationHost) {
			h.edit("ags", func(d map[string]any) {
				d["signer"].(map[string]any)["key_name"] = ""
			})
		}, "ags.json has no signer.key_name", false, false},
		{"EGS's signer has a number for its key", func(t *testing.T, h *rotationHost) {
			h.edit("egs", func(d map[string]any) {
				d["signer"].(map[string]any)["key_name"] = 1
			})
		}, "egs.json has no signer.key_name", false, false},
		{"AGS's signer spelled twice in letter case", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["ags"], `"Signer": `+signer)
		}, "differ only in letter case", false, false},
		{"ES's verification spelled twice in letter case", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["es"], `"VERIFICATION": {}`)
		}, "differ only in letter case", false, false},
		{"AGS's signer spelled with a long s", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["ags"], `"ſigner": `+signer)
		}, "is not ASCII", false, false},
		{"AGS's signer twice", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["ags"], `"signer": `+signer)
		}, "appears twice", false, false},
		{"a config with NaN", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["egs"], `"x": NaN`)
		}, "NaN is not JSON", false, false},
		// Go reads \ud800 alone as U+FFFD; Python keeps it and could not
		// write the config back, so check must refuse what apply cannot do
		// (audit S76-2).
		{"a config with half a surrogate pair", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["es"], `"audit_note": "a\ud800b"`)
		}, "half a UTF-16 surrogate pair", false, false},
		{"a config with half a surrogate pair inside an object", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["egs"], `"audit": {"note": "a\udc00b"}`)
		}, "half a UTF-16 surrogate pair", false, false},
		{"a config with half a surrogate pair inside a list", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["ags"], `"audit_notes": ["ok", "a\ud800b"]`)
		}, "half a UTF-16 surrogate pair", false, false},
		{"a config with a number too large for the services", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["egs"], `"audit_note": 1e400`)
		}, "too large for the services to read", false, false},
		{"a config that is not UTF-8", func(t *testing.T, h *rotationHost) {
			h.appendMember(rotationConfigPaths["egs"], "\"audit_note\": \"x\xffy\"")
		}, "egs.json is not UTF-8", false, false},
		{"EGS's signer policy has a field the rotation does not know", func(t *testing.T, h *rotationHost) {
			h.edit("egs", func(d map[string]any) {
				d["runtime_trust"].(map[string]any)["signer_policy"].(map[string]any)["allowed_signers_next"] = []any{"ags-key-1"}
			})
		}, "signer_policy has fields other than", false, false},
		{"AGS's signer with an extra field", func(t *testing.T, h *rotationHost) {
			h.edit("ags", func(d map[string]any) { d["signer"].(map[string]any)["extra"] = "x" })
		}, "not exactly", false, false},
		{"EGS does not allow AGS", func(t *testing.T, h *rotationHost) {
			h.edit("egs", func(d map[string]any) {
				d["runtime_trust"].(map[string]any)["signer_policy"].(map[string]any)["allowed_signers"] = []any{"ags-other"}
			})
		}, "does not allow AGS's signer key ID", false, false},
		{"EGS has no publication revision", func(t *testing.T, h *rotationHost) {
			h.edit("egs", func(d map[string]any) { delete(d, "publication") })
		}, "publication.update_revision", false, false},
		{"AGS and EGS share a key", func(t *testing.T, h *rotationHost) {
			egs := h.doc("egs")["signer"].(map[string]any)
			h.edit("ags", func(d map[string]any) {
				d["signer"].(map[string]any)["public_key_hex"] = egs["public_key_hex"]
			})
		}, "AGS and EGS sign with the same key", false, false},
		{"es.json is world-readable", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path(rotationConfigPaths["es"]), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "es.json is not root:es 0640", false, false},
		{"ars.json is world-readable", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path("etc/execution-substrate/ars.json"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "ars.json is not root:ars 0640", false, false},
		{"es.json has a second link", func(t *testing.T, h *rotationHost) {
			if err := os.Link(h.path(rotationConfigPaths["es"]), h.path("etc/execution-substrate/es.json.old")); err != nil {
				t.Fatal(err)
			}
		}, "with one link", false, false},
		{"es.json is in another group", func(t *testing.T, h *rotationHost) {
			h.env = append(h.env, fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_GID_ES=%d", os.Getgid()+1))
		}, "es.json is not root:es 0640", false, false},
		{"the configs belong to someone other than root", func(t *testing.T, h *rotationHost) {
			h.env = append(h.env, fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_UID=%d", os.Getuid()+1))
		}, "ags.json is not root:ags 0640", false, false},
		{"others can write the config folder", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path("etc/execution-substrate"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "the folder /etc/execution-substrate is writable by its group or others", false, false},
		{"others can write healthcheck.env", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path("etc/execution-substrate/healthcheck.env"), 0o666); err != nil {
				t.Fatal(err)
			}
		}, "healthcheck.env is not a file root owns", false, false},
		{"healthcheck.env has a second link", func(t *testing.T, h *rotationHost) {
			if err := os.Link(h.path("etc/execution-substrate/healthcheck.env"), h.path("var/healthcheck-second-name")); err != nil {
				t.Fatal(err)
			}
		}, "healthcheck.env is not a file root owns with one link", false, false},
		{"EGS starts with another config", func(t *testing.T, h *rotationHost) {
			h.markWith("execstart-egs", "ExecStart={ path=/usr/local/lib/execution-substrate/bin/egs ; argv[]=/usr/local/lib/execution-substrate/bin/egs -config /etc/execution-substrate/egs.unit.json ; ignore_errors=no }\n")
		}, "egs.service does not start /usr/local/lib/execution-substrate/bin/egs with -config /etc/execution-substrate/egs.json", false, false},
		// With systemd's @ prefix, argv[0] is only the name the program gets;
		// path= is what runs (Opus re-audit F2).
		{"ES runs another program under its binary's name", func(t *testing.T, h *rotationHost) {
			h.markWith("execstart-es", "ExecStart={ path=/usr/local/sbin/es-shim ; argv[]=/usr/local/lib/execution-substrate/bin/es -config /etc/execution-substrate/es.json ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n")
		}, "es.service does not start /usr/local/lib/execution-substrate/bin/es with -config /etc/execution-substrate/es.json (its ExecStart runs /usr/local/sbin/es-shim as", false, false},
		// A second -config after the expected one is the one the binary
		// reads (red-team RT10-8, mutant N05).
		{"ES is started with a second -config", func(t *testing.T, h *rotationHost) {
			h.markWith("execstart-es", "ExecStart={ path=/usr/local/lib/execution-substrate/bin/es ; argv[]=/usr/local/lib/execution-substrate/bin/es -config /etc/execution-substrate/es.json -config /etc/execution-substrate/other.json ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n")
		}, "es.service does not start /usr/local/lib/execution-substrate/bin/es with -config /etc/execution-substrate/es.json", false, false},
		{"ARS's ExecStart is not in the form systemctl show prints", func(t *testing.T, h *rotationHost) {
			h.markWith("execstart-ars", "ExecStart=/usr/local/lib/execution-substrate/bin/ars -config /etc/execution-substrate/ars.json\n")
		}, "ars.service does not start /usr/local/lib/execution-substrate/bin/ars", false, false},
		// A path= with no argv[] after it is refused, not taken as the pinned
		// command line (Sonnet re-audit 20, mutant S26).
		{"AGS's ExecStart has no argv", func(t *testing.T, h *rotationHost) {
			h.markWith("execstart-ags", "ExecStart={ path=/usr/local/lib/execution-substrate/bin/ags ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n")
		}, "ags.service does not start /usr/local/lib/execution-substrate/bin/ags with -config /etc/execution-substrate/ags.json (its ExecStart runs /usr/local/lib/execution-substrate/bin/ags as ?)", false, false},
		{"AGS starts two commands", func(t *testing.T, h *rotationHost) {
			line := "ExecStart={ path=/usr/local/lib/execution-substrate/bin/ags ; argv[]=/usr/local/lib/execution-substrate/bin/ags -config /etc/execution-substrate/ags.json ; ignore_errors=no }\n"
			h.markWith("execstart-ags", line+line)
		}, "ags.service has 2 ExecStart commands", false, false},
		{"ARS's index folder is a link", func(t *testing.T, h *rotationHost) {
			if err := os.Rename(h.path("var/lib/ars"), h.path("var/lib/ars-real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(h.path("var/lib/ars-real"), h.path("var/lib/ars")); err != nil {
				t.Fatal(err)
			}
		}, "the folder /var/lib/ars is a symbolic link or not a folder", false, false},
		{"others can write ARS's index folder", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path("var/lib/ars"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "the folder /var/lib/ars is writable by its group or others", false, false},
		{"others can write ARS's index", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path(rotationIndex), 0o620); err != nil {
				t.Fatal(err)
			}
		}, "index.json is writable by its group or others", false, false},
		{"ARS's index path is not in normal form", func(t *testing.T, h *rotationHost) {
			data := bytes.Replace(h.read("etc/execution-substrate/ars.json"), []byte(`/var/lib/ars/index.json`), []byte(`/var/lib/ars/../ars/index.json`), 1)
			h.write("etc/execution-substrate/ars.json", data, 0o640)
		}, "storage.index_file is not an absolute path in normal form", false, false},
		// Above the index's own folder only root may own a folder: ARS's
		// account could otherwise swap the index folder.
		{"a folder above ARS's index folder belongs to ARS's account", func(t *testing.T, h *rotationHost) {
			h.env = append(h.env, fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_UID_ARS=%d", os.Getuid()),
				fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_UID=%d", os.Getuid()+1))
		}, fmt.Sprintf("the folder /var/lib belongs to uid %d", os.Getuid()), false, false},
		{"ARS's index has a second link", func(t *testing.T, h *rotationHost) {
			if err := os.Link(h.path(rotationIndex), h.path("var/lib/ars/index.json.old")); err != nil {
				t.Fatal(err)
			}
		}, "index.json has 2 links", false, false},
		{"ARS's index belongs to another account", func(t *testing.T, h *rotationHost) {
			h.env = append(h.env, fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_UID_ARS=%d", os.Getuid()+1),
				fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_UID=%d", os.Getuid()+2))
		}, "not ARS's account or root", false, false},
		{"ARS's index is nested too deeply to read", func(t *testing.T, h *rotationHost) {
			h.write(rotationIndex, []byte(strings.Repeat("[", 200000)+strings.Repeat("]", 200000)), 0o600)
			h.edit("es", func(d map[string]any) { delete(d, "verification") })
		}, "es.json has no verification object", false, false},
		{"ARS's index is not a JSON object", func(t *testing.T, h *rotationHost) {
			h.write(rotationIndex, []byte("[1, 2, 3]\n"), 0o600)
		}, "index.json is not a JSON object of records, as ARS writes it", false, false},
		{"a rotation did not finish", func(t *testing.T, h *rotationHost) {
			if err := os.MkdirAll(h.path(rotationBackupRoot+"/20261127T000000Z-ags-x"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "a rotation did not finish", false, false},
		// A rollback writes rollback-started.json before it changes
		// anything and rollback.json, with the same ID, when it ends (Opus
		// re-audit F3).
		{"a rollback did not finish", func(t *testing.T, h *rotationHost) {
			dir := rotationBackupRoot + "/20261127T000000Z-ags-x"
			if err := os.MkdirAll(h.path(dir), 0o700); err != nil {
				t.Fatal(err)
			}
			h.writeJSON(dir+"/summary.json", map[string]any{"result": "rotated"}, 0o600)
			h.writeJSON(dir+"/rollback-started.json", map[string]any{"rollback_id": "second"}, 0o600)
			h.writeJSON(dir+"/rollback.json", map[string]any{"result": "rollback_failed", "rollback_id": "first"}, 0o600)
		}, "a rollback of /var/backups/execution-substrate-signing-keys/20261127T000000Z-ags-x did not finish", false, false},
		{"a rollback did not finish: it could not put everything back", func(t *testing.T, h *rotationHost) {
			dir := rotationBackupRoot + "/20261127T000000Z-ags-x"
			if err := os.MkdirAll(h.path(dir), 0o700); err != nil {
				t.Fatal(err)
			}
			h.writeJSON(dir+"/summary.json", map[string]any{"result": "rotated"}, 0o600)
			h.writeJSON(dir+"/rollback-started.json", map[string]any{"rollback_id": "first"}, 0o600)
			h.writeJSON(dir+"/rollback.json", map[string]any{"result": "rollback_failed", "rollback_id": "first"}, 0o600)
		}, "could not put everything back (rollback_failed)", false, false},
		{"a rotation did not finish: its own rollback could not put everything back", func(t *testing.T, h *rotationHost) {
			if err := os.MkdirAll(h.path(rotationBackupRoot+"/20261127T000000Z-ags-x"), 0o700); err != nil {
				t.Fatal(err)
			}
			h.writeJSON(rotationBackupRoot+"/20261127T000000Z-ags-x/summary.json", map[string]any{"result": "rollback_failed"}, 0o600)
		}, "could not put everything back (rollback_failed)", false, false},
		{"an apply stopped while it made its backup", func(t *testing.T, h *rotationHost) {
			if err := os.MkdirAll(h.path(rotationBackupRoot+"/.incomplete-20261127T000000Z-ags-x"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "stopped before it changed anything", false, false},
		{"a rotation left a temporary file", func(t *testing.T, h *rotationHost) {
			h.write("etc/execution-substrate/.es.json.signing-key-rotation.0123456789abcdef", []byte("{}"), 0o640)
		}, "was left by a rotation that was stopped", false, false},
		{"ARS is not running", func(t *testing.T, h *rotationHost) { h.mark("inactive-ars") }, "must all run", false, false},
		{"EGS does not accept connections", func(t *testing.T, h *rotationHost) {
			h.stopListeners()
			h.waitAccepting("egs", false)
		}, "must all run", false, false},
		{"ES does not answer", func(t *testing.T, h *rotationHost) { h.mark("unhealthy") }, "must all run", false, false},
		{"AGS uses the newest key", func(t *testing.T, h *rotationHost) {
			h.editStore("ags", func(d map[string]any) { d["signing_keys"] = d["signing_keys"].([]any)[:1] })
		}, "ags.json signs with ags-signing-1, the newest key in /etc/execution-substrate/secret-store/ags.json: make the next one with `scripts/vault_setup.sh configure --new-signing-key ags`", false, false},
		{"EGS uses the newest key", func(t *testing.T, h *rotationHost) {
			h.editStore("egs", func(d map[string]any) { d["signing_keys"] = d["signing_keys"].([]any)[:1] })
		}, "make the next one with `scripts/vault_setup.sh configure --new-signing-key egs`", false, false},
		{"AGS uses a key that vault_setup.sh did not make", func(t *testing.T, h *rotationHost) {
			h.editStore("ags", func(d map[string]any) { d["signing_keys"] = d["signing_keys"].([]any)[1:] })
		}, "ags.json signs with ags-signing-1, which is not among the keys in", false, false},
		{"AGS's key has another public half in the store", func(t *testing.T, h *rotationHost) {
			h.editStore("ags", func(d map[string]any) {
				d["signing_keys"].([]any)[0].(map[string]any)["public_key_hex"] = strings.Repeat("ab", 32)
			})
		}, "ags.json signs with ags-signing-1, which is not among the keys in", false, false},
		{"AGS has its key in the file and a way to the store", func(t *testing.T, h *rotationHost) {
			h.keysInConfigs()
			h.edit("ags", func(d map[string]any) { d["secret_store"] = h.storeDoc("ags")["secret_store"] })
		}, "ags.json has its signing key in the file, and other fields than", false, false},
		{"EGS has its key in the file and a key name", func(t *testing.T, h *rotationHost) {
			h.keysInConfigs()
			h.edit("egs", func(d map[string]any) { d["signer"].(map[string]any)["key_name"] = "egs-signing-1" })
		}, "egs.json has its signing key in the file, and other fields than", false, false},
		{"EGS signs through another store", func(t *testing.T, h *rotationHost) {
			h.edit("egs", func(d map[string]any) {
				d["secret_store"].(map[string]any)["base_url"] = "https://127.0.0.1:8201"
			})
		}, "egs.json secret_store is not the one in", false, false},
		{"a run of vault_setup.sh was cut off", func(t *testing.T, h *rotationHost) {
			h.editStore("ags", func(d map[string]any) { d["unfinished_signing_key"] = "ags-signing-3" })
		}, "names a signing key that is not finished: run `scripts/vault_setup.sh configure` once", false, false},
		{"the store's file has a field the rotation does not know", func(t *testing.T, h *rotationHost) {
			h.editStore("ags", func(d map[string]any) { d["retired_keys"] = []any{} })
		}, "not exactly ['secret_store', 'signing_keys']", false, false},
		{"the store's file has a key with a field the rotation does not know", func(t *testing.T, h *rotationHost) {
			h.editStore("egs", func(d map[string]any) { d["signing_keys"].([]any)[1].(map[string]any)["retired"] = true })
		}, "signing_keys is not a list of keys, each with exactly ['name', 'public_key_hex']", false, false},
		{"the store's file has a public key that is none", func(t *testing.T, h *rotationHost) {
			h.editStore("egs", func(d map[string]any) { d["signing_keys"].([]any)[1].(map[string]any)["public_key_hex"] = "ab" })
		}, "signing_keys is not a list of keys", false, false},
		{"the store's file has no keys", func(t *testing.T, h *rotationHost) {
			h.editStore("egs", func(d map[string]any) { d["signing_keys"] = []any{} })
		}, "signing_keys is not a list of keys", false, false},
		{"the group can write the store's file", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path(rotationStorePaths["ags"]), 0o664); err != nil {
				t.Fatal(err)
			}
		}, "secret-store/ags.json is not a file root owns with one link that neither its group nor others can write", false, false},
		{"others can write the store's file", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path(rotationStorePaths["ags"]), 0o646); err != nil {
				t.Fatal(err)
			}
		}, "secret-store/ags.json is not a file root owns with one link that neither its group nor others can write", false, false},
		{"the store's file has a second name", func(t *testing.T, h *rotationHost) {
			if err := os.Link(h.path(rotationStorePaths["ags"]), h.path("var/backups/ags.json")); err != nil {
				t.Fatal(err)
			}
		}, "secret-store/ags.json is not a file root owns with one link that neither its group nor others can write", false, false},
		{"others can write the folder of the store's files", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path("etc/execution-substrate/secret-store"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "the folder /etc/execution-substrate/secret-store is writable by its group or others", false, false},
		{"the host has no secret store yet", func(t *testing.T, h *rotationHost) {
			if err := os.Remove(h.path(rotationStorePaths["ags"])); err != nil {
				t.Fatal(err)
			}
		}, "cannot open /etc/execution-substrate/secret-store/ags.json", false, false},
		{"EGS revokes AGS's next key", func(t *testing.T, h *rotationHost) {
			public, err := hex.DecodeString(h.storeKeys("ags")[1].(map[string]any)["public_key_hex"].(string))
			if err != nil {
				t.Fatal(err)
			}
			h.edit("egs", func(d map[string]any) {
				d["runtime_trust"].(map[string]any)["signer_policy"].(map[string]any)["revoked_signers"] = []any{"ags-" + sha256Hex(public)[:16]}
			})
		}, "the key that AGS would get: make another", false, false},
		{"others can write the folder above the backup root", func(t *testing.T, h *rotationHost) {
			if err := os.Chmod(h.path("var/backups"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "the folder /var/backups is writable by its group or others", true, true},
		// A backup that fails before it is complete leaves no folder.
		{"the disk fills while the backup is written", func(t *testing.T, h *rotationHost) {
			h.env = append(h.env, "SIGNING_KEY_ROTATION_TEST_FAIL_AT=backup-written")
		}, "No space left on device; nothing was changed", true, true},
	} {
		for _, mode := range []string{"check", "apply"} {
			if tc.applyOnly && mode == "check" {
				continue
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				t.Parallel()

				h := newRotationHost(t)
				tc.setup(t, h)
				before := h.snapshot()
				stdout, stderr, code := h.run(mode)
				if code != 1 || !strings.Contains(stdout+stderr, tc.want) || !strings.Contains(stderr, "refused") ||
					strings.Contains(stderr, "Traceback") {
					t.Fatalf("%s exit %d, want 1 naming %q\nstdout %s\nstderr %s", mode, code, tc.want, stdout, stderr)
				}
				if !tc.noReport {
					h.report(stdout, stderr, code)
				}
				if !reflect.DeepEqual(h.snapshot(), before) {
					t.Fatal("a refusal changed a config or the index")
				}
				if dirs := h.backupDirs(); len(dirs) > 0 && !strings.Contains(tc.name, "did not finish") && !strings.Contains(tc.name, "stopped while") {
					t.Fatalf("a refusal left a backup: %v", dirs)
				}
				if calls := h.serviceCalls(); len(calls) != 0 {
					t.Fatalf("a refusal ran %q", calls)
				}
			})
		}
	}

	// A config that is a symbolic link is refused before anything is read
	// through it.
	h := newRotationHost(t)
	real := h.path("etc/execution-substrate/es-real.json")
	if err := os.Rename(h.path(rotationConfigPaths["es"]), real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, h.path(rotationConfigPaths["es"])); err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, code := h.run("apply"); code != 1 || !strings.Contains(stdout, "is a symbolic link") {
		t.Fatalf("apply on a linked es.json: exit %d stdout %s stderr %s", code, stdout, stderr)
	}
}

// TestSigningKeyRotationRefusesAnIndexItCannotRead: the rotation reads
// ARS's records again after the restarts (red-team RT19-1), so an index
// that is not a JSON object, or is nested too deeply for Python's parser,
// is named by check with no traceback, and its count stays empty.
func TestSigningKeyRotationRefusesAnIndexItCannotRead(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.write(rotationIndex, []byte(strings.Repeat("[", 200000)+strings.Repeat("]", 200000)), 0o600)
	stdout, stderr, code := h.run("check")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["ars_index_entries"] != nil || strings.Contains(stderr, "Traceback") ||
		!strings.Contains(rotationProblems(report), "index.json is not a JSON object of records") {
		t.Fatalf("check exit %d entries %v problems %v\n%s", code, report["ars_index_entries"], report["problems"], stderr)
	}
}

// TestSigningKeyRotationSignalsRollBack sends each of SIGTERM, SIGHUP,
// SIGINT and SIGQUIT while EGS restarts: apply rolls back at its next step.
func TestSigningKeyRotationSignalsRollBack(t *testing.T) {
	t.Parallel()

	for _, sig := range []string{"TERM", "HUP", "INT", "QUIT"} {
		t.Run(sig, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			before := h.snapshot()
			h.mark("signal-" + sig + "-at-restart-egs")
			stdout, stderr, code := h.run("apply")
			report := h.report(stdout, stderr, code)
			if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "SIG"+sig) {
				t.Fatalf("apply exit %d result %v failure %v\nstderr %s", code, report["result"], report["failure"], stderr)
			}
			if !sameAfterRollback(t, h.snapshot(), before) {
				t.Fatal("the signal did not put the configs and the index back")
			}
			h.requireReady()
		})
	}
}

// TestSigningKeyRotationAfterAKill kills apply where no handler can run:
// check and apply then name the unfinished rotation and its backup, and
// rollback of that backup puts the host back, removes what the kill left,
// and leaves a host check accepts.
func TestSigningKeyRotationAfterAKill(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		setup func(*rotationHost)
		left  int
	}{
		{"while AGS starts", func(h *rotationHost) { h.mark("signal-KILL-at-restart-ags") }, 0},
		{"between writing ags.json and renaming it", func(h *rotationHost) {
			h.env = append(h.env, "SIGNING_KEY_ROTATION_TEST_KILL_AT=config-temp-written:ags")
		}, 1},
		{"between writing the empty index and renaming it", func(h *rotationHost) {
			h.env = append(h.env, "SIGNING_KEY_ROTATION_TEST_KILL_AT=index-temp-written")
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			before := h.snapshot()
			tc.setup(h)
			stdout, stderr, code := h.run("apply")
			if code != -1 && code != 137 {
				t.Fatalf("apply was not killed: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			h.env = nil
			left := h.tempFiles()
			if len(left) != tc.left {
				t.Fatalf("the kill left %v, want %d temporary files", left, tc.left)
			}
			dirs := h.backupDirs()
			if len(dirs) != 1 {
				t.Fatalf("backups %v", dirs)
			}
			for _, mode := range []string{"check", "apply"} {
				stdout, stderr, code := h.run(mode)
				report := h.report(stdout, stderr, code)
				problems := fmt.Sprint(report["problems"])
				if code != 1 || !strings.Contains(problems, "a rotation did not finish") || !strings.Contains(problems, filepath.Base(dirs[0])) {
					t.Fatalf("%s after the kill: exit %d problems %s", mode, code, problems)
				}
				for _, path := range left {
					if !strings.Contains(problems, filepath.Base(path)) {
						t.Fatalf("%s after the kill does not name %s: %s", mode, path, problems)
					}
				}
			}
			stdout, stderr, code = h.run("rollback", "--backup-dir", dirs[0])
			result := h.report(stdout, stderr, code)
			if code != 0 || result["result"] != "rolled_back" {
				t.Fatalf("rollback after the kill: exit %d result %v steps %v\nstderr %s", code, result["result"], result["rollback_steps"], stderr)
			}
			if got := h.tempFiles(); len(got) != 0 {
				t.Fatalf("rollback left %v", got)
			}
			if !sameAfterRollback(t, h.snapshot(), before) {
				t.Fatal("rollback after the kill did not put the configs and the index back")
			}
			h.requireReady()
		})
	}

	// Killed while it made its backup: nothing was changed, and rollback of
	// that folder removes it.
	h := newRotationHost(t)
	before := h.snapshot()
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_KILL_AT=backup-written"}
	if _, _, code := h.run("apply"); code != -1 && code != 137 {
		t.Fatalf("apply was not killed: exit %d", code)
	}
	h.env = nil
	dirs := h.backupDirs()
	if len(dirs) != 1 || !strings.HasPrefix(filepath.Base(dirs[0]), ".incomplete-") || !reflect.DeepEqual(h.snapshot(), before) {
		t.Fatalf("after a kill while the backup was made: backups %v", dirs)
	}
	stdout, stderr, code := h.run("check")
	if code != 1 || !strings.Contains(stdout, "stopped before it changed anything") {
		t.Fatalf("check after a kill while the backup was made: exit %d\n%s\n%s", code, stdout, stderr)
	}
	stdout, stderr, code = h.run("rollback", "--backup-dir", dirs[0])
	if code != 0 || !strings.Contains(stdout, "removed_incomplete_backup") || len(h.backupDirs()) != 0 {
		t.Fatalf("rollback of an incomplete backup: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if len(h.serviceCalls()) != 0 {
		t.Fatalf("rollback of an incomplete backup ran %v", h.serviceCalls())
	}
	h.requireReady()
}

// TestSigningKeyRotationReportsWhenItsSummaryCannotBeWritten: the keys are
// rotated but summary.json cannot be written. apply prints its report first
// and says so on its own line, which never says "refused".
func TestSigningKeyRotationReportsWhenItsSummaryCannotBeWritten(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_FAIL_AT=write-summary.json"}
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rotated" {
		t.Fatalf("apply exit %d result %v\nstderr %s", code, report["result"], stderr)
	}
	if strings.Contains(stderr, "refused") || !strings.Contains(stderr, "the result is rotated, but") || !strings.Contains(stderr, "summary.json could not be written") {
		t.Fatalf("apply's last line: %s", stderr)
	}
	h.rotatedSigner("ags")
}

// TestSigningKeyRotationRollbackTriesEveryStep: EGS fails to restart every
// time, so apply rolls back, and the rollback still starts AGS and ES,
// records the failed step, and ends rolled_back_unhealthy.
func TestSigningKeyRotationRollbackTriesEveryStep(t *testing.T) {
	// Not parallel: it gives the services 1 second so the wait that must give up ends.

	h := newRotationHost(t)
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
	before := h.snapshot()
	h.mark("fail-restart-egs-always")
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back_unhealthy" {
		t.Fatalf("apply exit %d result %v steps %v\nstderr %s", code, report["result"], report["rollback_steps"], stderr)
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
	calls := h.serviceCalls()
	if got := strings.Join(calls[len(calls)-3:], " | "); got != "systemctl restart egs | systemctl restart ags | systemctl restart es" {
		t.Fatalf("the rollback stopped at the failed restart: %v", calls)
	}
	steps := fmt.Sprint(report["rollback_steps"])
	if !strings.Contains(steps, "restart egs failed") && !strings.Contains(steps, "step:restart egs") {
		t.Fatalf("the rollback did not record the failed restart: %s", steps)
	}
	if _, ok := report["after_rollback"]; !ok {
		t.Fatal("the rollback did not record the state of the services")
	}
}

// TestSigningKeyRotationRollbackNamesAFailedStepEvenWhenTheServicesAnswer:
// a stop of ES that fails during a rollback leaves ES running on the rotated
// config, which the later start does not change, though every service still
// answers. The rollback's result says the host is not clean.
func TestSigningKeyRotationRollbackNamesAFailedStepEvenWhenTheServicesAnswer(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	before := h.snapshot()
	backup := h.apply()["backup_dir"].(string)
	h.mark("fail-stop-es-once")
	stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back_unhealthy" {
		t.Fatalf("rollback exit %d result %v steps %v\nstderr %s", code, report["result"], report["rollback_steps"], stderr)
	}
	if steps := fmt.Sprint(report["rollback_steps"]); !strings.Contains(steps, "systemctl stop es failed") {
		t.Fatalf("the rollback did not record the failed stop: %s", steps)
	}
	if after, ok := report["after_rollback"].(map[string]any); !ok || len(after) == 0 {
		t.Fatalf("the rollback did not record that the services answer: %v", report["after_rollback"])
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
}

// TestSigningKeyRotationRollbackWaitErrorKeepsTheReport: the rollback's wait
// for the services fails with an error, not an answer; apply still prints
// its report, writes its summary, and names the error.
func TestSigningKeyRotationRollbackWaitErrorKeepsTheReport(t *testing.T) {
	// Not parallel: it gives the services 1 second so the wait that must give up ends.

	h := newRotationHost(t)
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1"}
	h.mark("unhealthy-after-es-start-1")
	h.mark("rm-healthcheck-at-es-start-2")
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back_unhealthy" || !strings.Contains(fmt.Sprint(report["after_rollback_error"]), "healthcheck.env") {
		t.Fatalf("apply exit %d result %v error %v\nstderr %s", code, report["result"], report["after_rollback_error"], stderr)
	}
	if _, err := os.Stat(filepath.Join(report["backup_dir"].(string), "summary.json")); err != nil {
		t.Fatal("no summary after an error in the rollback's wait")
	}
}

// TestSigningKeyRotationWaitsForEGSBeforeES: EGS's stand-in starts listening
// only a while after its restart, and ES is started only once it does.
func TestSigningKeyRotationWaitsForEGSBeforeES(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.markWith("listen-delay-egs", "0.5")
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=60"}
	report := h.apply()
	if h.exists("es-started-before-egs") {
		t.Fatal("apply started ES before EGS accepted connections")
	}
	if !strings.Contains(fmt.Sprint(report["steps"]), "wait for egs") {
		t.Fatalf("apply did not wait for EGS: %v", report["steps"])
	}
}

// TestSigningKeyRotationHealthWaitsForSlowServices: ES answers 503 for a few
// requests after it starts, then 200; apply waits and rotates.
func TestSigningKeyRotationHealthWaitsForSlowServices(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	h.markWith("slow-es-polls", "4")
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=60"}
	h.apply()
}

// TestSigningKeyRotationTempFileRefusesAPlantedLink: a link planted at the
// name of the temporary file is neither followed nor replaced; apply fails
// there and rolls back.
func TestSigningKeyRotationTempFileRefusesAPlantedLink(t *testing.T) {
	t.Parallel()

	// A link left before the run is a leftover that check names.
	h := newRotationHost(t)
	before := h.snapshot()
	target := filepath.Join(h.state, "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, h.path("etc/execution-substrate/.egs.json.signing-key-rotation.fixed")); err != nil {
		t.Fatal(err)
	}
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_TEMP_SUFFIX=fixed"}
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)
	if code != 1 || report["result"] == "rotated" || !strings.Contains(fmt.Sprint(report["problems"]), ".egs.json.signing-key-rotation.fixed") {
		t.Fatalf("apply exit %d result %v problems %v\nstderr %s", code, report["result"], report["problems"], stderr)
	}
	if got, _ := os.ReadFile(target); string(got) != "untouched" {
		t.Fatal("apply wrote through the planted link")
	}
	if !reflect.DeepEqual(h.snapshot(), before) {
		t.Fatal("apply changed a file it could not write safely")
	}

	// A link planted while apply runs, at the name of the index's temporary
	// file, after check looked: the temporary file is created exclusively
	// and without following a link, so apply rolls back and writes nothing
	// through it.
	h = newRotationHost(t)
	before = h.snapshot()
	target = filepath.Join(h.state, "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.markWith("symlink-at-stop-ars", h.path("var/lib/ars/.index.json.signing-key-rotation.fixed")+"\n"+target+"\n")
	h.env = []string{"SIGNING_KEY_ROTATION_TEST_TEMP_SUFFIX=fixed"}
	stdout, stderr, code = h.run("apply")
	report = h.report(stdout, stderr, code)
	if code != 1 || report["result"] != "rolled_back" {
		t.Fatalf("apply with a link planted at the index's temporary name: exit %d result %v failure %v\nstderr %s",
			code, report["result"], report["failure"], stderr)
	}
	if got, _ := os.ReadFile(target); string(got) != "untouched" {
		t.Fatal("apply wrote the empty index through the planted link")
	}
	if !sameAfterRollback(t, h.snapshot(), before) {
		t.Fatal("the rollback did not put the configs and the index back")
	}
	if left := h.tempFiles(); len(left) != 0 {
		t.Fatalf("the rollback left %v", left)
	}
	h.requireReady()
}

// TestSigningKeyRotationRefusesACheckoutOthersCanChange: check, apply and
// rollback refuse to run from a clone that anyone but root (under the test,
// the uid it names) could change.
func TestSigningKeyRotationRefusesACheckoutOthersCanChange(t *testing.T) {
	t.Parallel()

	// The clone's modes are set outright: a umask of 002, as many user
	// accounts have, would otherwise leave it group-writable.
	clone := func(t *testing.T) (string, string) {
		root := filepath.Join(t.TempDir(), "clone")
		for _, rel := range []string{rotateSigningKeysWrapper, rotateSigningKeysPython} {
			data, err := os.ReadFile(repoPath(rel))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			testutil.WriteExecutable(t, path, data, 0o755)
			for p := path; p != filepath.Dir(filepath.Dir(root)); p = filepath.Dir(p) {
				if err := os.Chmod(p, 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
		return root, filepath.Join(root, rotateSigningKeysPython)
	}
	owner := fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_CHECKOUT_OWNER=%d", os.Getuid())
	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, root string)
		want   string
	}{
		{"the helper is group-writable", func(t *testing.T, root string) {
			if err := os.Chmod(filepath.Join(root, rotateSigningKeysPython), 0o775); err != nil {
				t.Fatal(err)
			}
		}, "is writable by its group or others"},
		{"a link under scripts", func(t *testing.T, root string) {
			if err := os.Symlink("/tmp", filepath.Join(root, "scripts/internal/elsewhere")); err != nil {
				t.Fatal(err)
			}
		}, "is a symbolic link"},
		{"scripts is writable by others", func(t *testing.T, root string) {
			if err := os.Chmod(filepath.Join(root, "scripts"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "is writable by its group or others"},
		// Opus A57: the folders above scripts are checked too.
		{"a folder above scripts is writable by others", func(t *testing.T, root string) {
			if err := os.Chmod(root, 0o777); err != nil {
				t.Fatal(err)
			}
		}, " is writable by its group or others (0777) without the sticky bit"},
		// Opus re-audit 21, mutant A03: its group alone is enough.
		{"a folder above scripts is writable by its group", func(t *testing.T, root string) {
			if err := os.Chmod(root, 0o775); err != nil {
				t.Fatal(err)
			}
		}, " is writable by its group or others (0775) without the sticky bit"},
	} {
		for _, command := range [][]string{{"check"}, {"apply"}, {"rollback", "--backup-dir", "/nonexistent"}} {
			t.Run(tc.name+"/"+command[0], func(t *testing.T) {
				t.Parallel()

				h := newRotationHost(t)
				root, helper := clone(t)
				tc.break_(t, root)
				h.helper = helper
				h.env = []string{owner}
				before := h.snapshot()
				stdout, stderr, code := h.run(command...)
				if code != 1 || stdout != "" || !strings.Contains(stderr, "can change the code this rotation runs as root") || !strings.Contains(stderr, tc.want) {
					t.Fatalf("%s from a clone others can change: exit %d\nstdout %s\nstderr %s", command[0], code, stdout, stderr)
				}
				if !reflect.DeepEqual(h.snapshot(), before) || len(h.calls("")) != 0 {
					t.Fatal("a refused checkout read the host or changed a file")
				}
			})
		}
	}
	// The folders above scripts must belong to root or the owner as well
	// (red-team RT10-9, mutant N41). Judged for another owner, the clone's
	// own top folder, which is above scripts, is named. Root's folders always
	// pass, so as root the wrapper test's helper case covers this instead.
	if os.Getuid() != 0 {
		t.Run("a folder above scripts of another account", func(t *testing.T) {
			t.Parallel()

			h := newRotationHost(t)
			root, helper := clone(t)
			h.helper = helper
			h.env = []string{fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_CHECKOUT_OWNER=%d", os.Getuid()+1)}
			stdout, stderr, code := h.run("check")
			want := fmt.Sprintf("%s belongs to uid %d", root, os.Getuid())
			if code != 1 || stdout != "" || !strings.Contains(stderr, want) {
				t.Fatalf("check judged for another owner: exit %d, want %q\nstdout %s\nstderr %s", code, want, stdout, stderr)
			}
		})
	}
	// The helper started on its own through a symbolic link to the clone
	// refuses before it judges the real folders; the wrapper's link test
	// stops such a start first (Opus re-audit 21, mutant A31).
	t.Run("the helper reached through a link to the clone", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		root, _ := clone(t)
		alias := filepath.Join(filepath.Dir(root), "alias")
		if err := os.Symlink(root, alias); err != nil {
			t.Fatal(err)
		}
		h.helper = filepath.Join(alias, rotateSigningKeysPython)
		h.env = []string{owner}
		stdout, stderr, code := h.run("check")
		want := filepath.Join(alias, "scripts") + " is reached through a symbolic link (" + filepath.Join(root, "scripts") + ")"
		if code != 1 || stdout != "" || !strings.Contains(stderr, want) {
			t.Fatalf("the helper through a link to the clone: exit %d, want %q\nstdout %s\nstderr %s", code, want, stdout, stderr)
		}
	})
	h := newRotationHost(t)
	_, helper := clone(t)
	h.helper = helper
	h.env = []string{owner}
	h.requireReady()
}

// TestSigningKeyRotationOnTheRealHostNeedsRoot: without a test host root,
// and with a host root that is / under another spelling, the rotation runs
// against the real host, refuses anyone but root, and turns on no test hook.
func TestSigningKeyRotationOnTheRealHostNeedsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("as root this would read the machine's own /etc/execution-substrate")
	}
	// A dotted path names the real root only where its folder is not a
	// link: on macOS /etc is a link to /private/etc, so /etc/.. is /private
	// there. Each dotted path is used only where it resolves to /, and at
	// least one must.
	hostRoots := []string{"/", "//", "/."}
	for _, dotted := range []string{"/etc/..", "/usr/.."} {
		if real, err := filepath.EvalSymlinks(dotted); err == nil && real == "/" {
			hostRoots = append(hostRoots, dotted)
		}
	}
	if len(hostRoots) == 3 {
		t.Fatal("neither /etc/.. nor /usr/.. resolves to /")
	}
	for _, hostRoot := range hostRoots {
		for _, command := range [][]string{{"check"}, {"apply"}, {"rollback", "--backup-dir", "/x"}} {
			cmd := exec.Command("python3", append([]string{"-I", "-B", repoPath(rotateSigningKeysPython), "--host-root", hostRoot}, command...)...)
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), "SIGNING_KEY_ROTATION_TEST_ROOT_UID="+strconv.Itoa(os.Getuid()))
			out, err := cmd.CombinedOutput()
			if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 || !strings.Contains(string(out), "refused: run it as root") {
				t.Fatalf("--host-root %s %s as uid %d: %v\n%s", hostRoot, command[0], os.Getuid(), err, out)
			}
		}
	}
}

// TestSigningKeyRotationKeepsOwnersAndGroupsAsRoot runs as root with a
// distinct group for each service and for ARS's index: apply and rollback
// keep every file's owner and group, a config or index of another owner is
// refused, and so is a backup root another account owns.
func TestSigningKeyRotationKeepsOwnersAndGroupsAsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to other owners and groups")
	}
	gids := map[string]int{"egs": 54321, "ags": 54322, "es": 54323, "ars": 54324}
	const arsUID = 54325
	setup := func(t *testing.T) *rotationHost {
		h := newRotationHost(t)
		for name, gid := range gids {
			h.env = append(h.env, fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_GID_%s=%d", strings.ToUpper(name), gid))
		}
		h.env = append(h.env, "SIGNING_KEY_ROTATION_TEST_ROOT_UID=0", "SIGNING_KEY_ROTATION_TEST_ROOT_GID=0",
			fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_UID_ARS=%d", arsUID))
		for name, rel := range rotationConfigPaths {
			if err := os.Chown(h.path(rel), 0, gids[name]); err != nil {
				t.Fatal(err)
			}
		}
		for _, rel := range []string{"etc/execution-substrate/ars.json"} {
			if err := os.Chown(h.path(rel), 0, gids["ars"]); err != nil {
				t.Fatal(err)
			}
		}
		for _, rel := range []string{"var/lib/ars", rotationIndex} {
			if err := os.Chown(h.path(rel), arsUID, gids["ars"]); err != nil {
				t.Fatal(err)
			}
		}
		return h
	}
	owners := func(t *testing.T, h *rotationHost) map[string]string {
		out := map[string]string{}
		for name, rel := range map[string]string{"egs": rotationConfigPaths["egs"], "ags": rotationConfigPaths["ags"], "es": rotationConfigPaths["es"], "index": rotationIndex} {
			info, err := os.Lstat(h.path(rel))
			if err != nil {
				t.Fatal(err)
			}
			st := info.Sys().(*syscall.Stat_t)
			out[name] = fmt.Sprintf("%d:%d %04o", st.Uid, st.Gid, info.Mode().Perm())
		}
		return out
	}
	h := setup(t)
	want := owners(t, h)
	if want["index"] != fmt.Sprintf("%d:%d 0600", arsUID, gids["ars"]) || want["es"] != fmt.Sprintf("0:%d 0640", gids["es"]) {
		t.Fatalf("setup owners %v", want)
	}
	backup := h.apply()["backup_dir"].(string)
	if got := owners(t, h); !reflect.DeepEqual(got, want) {
		t.Fatalf("owners after apply %v, want %v", got, want)
	}
	if _, stderr, code := h.run("rollback", "--backup-dir", backup); code != 0 {
		t.Fatalf("rollback: exit %d %s", code, stderr)
	}
	if got := owners(t, h); !reflect.DeepEqual(got, want) {
		t.Fatalf("owners after rollback %v, want %v", got, want)
	}

	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, h *rotationHost)
		want   string
	}{
		{"a config another uid owns", func(t *testing.T, h *rotationHost) {
			if err := os.Chown(h.path(rotationConfigPaths["ags"]), 1, gids["ags"]); err != nil {
				t.Fatal(err)
			}
		}, "ags.json is not root:ags 0640"},
		{"a store's file another uid owns", func(t *testing.T, h *rotationHost) {
			if err := os.Chown(h.path(rotationStorePaths["ags"]), 1, 0); err != nil {
				t.Fatal(err)
			}
		}, "secret-store/ags.json is not a file root owns with one link"},
		{"an index another uid owns", func(t *testing.T, h *rotationHost) {
			if err := os.Chown(h.path(rotationIndex), 1, gids["ars"]); err != nil {
				t.Fatal(err)
			}
		}, "not ARS's account or root"},
		{"a backup root another uid owns", func(t *testing.T, h *rotationHost) {
			if err := os.Mkdir(h.path(rotationBackupRoot), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(h.path(rotationBackupRoot), 1, 0); err != nil {
				t.Fatal(err)
			}
		}, "must be a folder root owns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := setup(t)
			tc.break_(t, h)
			before := h.snapshot()
			stdout, stderr, code := h.run("apply")
			if code != 1 || !strings.Contains(stdout+stderr, tc.want) || !strings.Contains(stderr, "refused") {
				t.Fatalf("apply exit %d, want 1 naming %q\nstdout %s\nstderr %s", code, tc.want, stdout, stderr)
			}
			if !reflect.DeepEqual(h.snapshot(), before) || len(h.serviceCalls()) != 0 {
				t.Fatal("a refusal changed a file or a service")
			}
		})
	}
	// The rollback of an unfinished backup folder root owns is refused as
	// well when another account owns the backup root, before it removes
	// anything, and changes nothing under the host root (check 41, R41-1).
	t.Run("a rollback of an unfinished folder under a backup root another uid owns", func(t *testing.T) {
		t.Parallel()

		h := setup(t)
		root := h.path(rotationBackupRoot)
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		folder := root + "/.incomplete-20261127T000000Z-ags-0000000000000000"
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(root, 1, 0); err != nil {
			t.Fatal(err)
		}
		h.makeUserIdentityLockFile()
		stdout, stderr, code := h.runChangingNothing("rollback", "--backup-dir", folder)
		if _, err := os.Lstat(folder); err != nil || code != 1 || !strings.Contains(stderr, "/"+rotationBackupRoot+" must be a folder root owns") {
			t.Fatalf("rollback of an unfinished folder under a backup root uid 1 owns: exit %d, kept %v\nstdout %s\nstderr %s", code, err == nil, stdout, stderr)
		}
	})
}

// TestSigningKeyRotationKnowsEveryKeyField ties the rotation's lists of
// fields to the Go types the services decode into, so a field added to one
// of them fails here until the rotation knows it.
func TestSigningKeyRotationKnowsEveryKeyField(t *testing.T) {
	t.Parallel()

	read := exec.Command("python3", "-I", "-B", "-c", `
import json, runpy, sys
m = runpy.run_path(sys.argv[1])
print(json.dumps({
    "signer": list(m["SIGNER_FIELDS"]),
    "verifier": list(m["VERIFIER_FIELDS"]),
    "signer_policy": list(m["SIGNER_POLICY_FIELDS"]),
    "verification": [entry for entry, _ in m["VERIFICATION_FROM"]],
}))
`, repoPath(rotateSigningKeysPython))
	read.Dir = t.TempDir()
	out, err := read.Output()
	if err != nil {
		t.Fatalf("read the rotation's field lists: %v", err)
	}
	var lists map[string][]string
	if err := json.Unmarshal(out, &lists); err != nil {
		t.Fatal(err)
	}
	fields := func(value any) []string {
		var names []string
		typ := reflect.TypeOf(value)
		for i := 0; i < typ.NumField(); i++ {
			name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
			if name == "" || name == "-" {
				t.Fatalf("%s.%s has no JSON name", typ, typ.Field(i).Name)
			}
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	sorted := func(names []string) []string {
		out := append([]string(nil), names...)
		sort.Strings(out)
		return out
	}
	for _, tc := range []struct {
		list  string
		value any
	}{
		{"signer", agsconfig.SignerConfig{}},
		{"signer", egsconfig.SignerConfig{}},
		{"verifier", esconfig.SignerVerifierConfig{}},
		{"verification", esconfig.VerificationConfig{}},
		{"signer_policy", egscontract.SignerPolicy{}},
	} {
		if got, want := sorted(lists[tc.list]), fields(tc.value); !reflect.DeepEqual(got, want) {
			t.Fatalf("the rotation's %s fields %v are not %T's %v", tc.list, got, tc.value, want)
		}
	}
}
