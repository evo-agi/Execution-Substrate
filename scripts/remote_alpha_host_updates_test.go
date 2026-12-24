package scripts_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	hostUpdatesTool    = "scripts/internal/remote_alpha_host_updates.py"
	hostUpdatesWrapper = "scripts/remote_alpha_host_updates.sh"
	linuxSetupScript   = "scripts/70_linux_setup.sh"
	nomadBackups       = "/var/backups/execution-substrate-nomad-upgrade"
	dpkgLock           = "/var/lib/dpkg/lock-frontend"
	windowRecord       = "/var/lib/execution-substrate-update-window/last-success"
	unfinishedNote     = "/var/lib/execution-substrate-update-window/unfinished"
	windowStamp        = "/var/lib/systemd/timers/stamp-execution-substrate-update-window.timer"
	hostUpdatesLock    = "/run/execution-substrate-remote-alpha-user-identity.lock"
	needrestartFile    = "/etc/needrestart/conf.d/execution-substrate.conf"
	aptFile            = "/etc/apt/apt.conf.d/52execution-substrate-updates"
	dailyHoldFile      = "/etc/apt/execution-substrate-daily-hold.conf"
	dailyDropIn        = "/etc/systemd/system/apt-daily-upgrade.service.d/execution-substrate.conf"
	windowLibexec      = "/usr/local/libexec/execution-substrate"
	windowUnit         = "/etc/systemd/system/execution-substrate-update-window"
)

// updatesHostCommand stands in for every command that the host updates tool
// runs. It keeps the host's state in <root>/fake, logs what changes it, fails
// where <root>/fake/fails names a call, and runs <root>/fake/on/<call> after
// the call. packagedNomadUnit and the other files are the host's own.
const updatesHostCommand = `#!/bin/bash
root=${0%/usr/*}
name=${0##*/}
fake=$root/fake
log() { echo "$*" >>"$fake/log"; }
ends() {
  if [[ -x "$fake/on/$1" ]]; then "$fake/on/$1"; fi
  if [[ -e "$fake/fails/$1" ]]; then cat "$fake/fails/$1"; exit 1; fi
  exit 0
}
unit_file() {
  if [[ -e "$root/etc/systemd/system/$1" ]]; then echo "/etc/systemd/system/$1"
  elif [[ -e "$root/usr/lib/systemd/system/$1" ]]; then echo "/usr/lib/systemd/system/$1"; fi
}
expects() { [[ "$name $given" == "$name $1" ]] || { echo "unexpected $name $given"; exit 99; }; }
given=$*
# systemd keeps a unit as it was when it last read it, until a daemon-reload.
loaded() {
  local record=$fake/loaded/$1
  if [[ ! -e $record ]]; then
    mkdir -p "$fake/loaded"
    file=$(unit_file "$1")
    [[ -z $file ]] || program=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$root$file")
    echo "$file $program" >"$record"
  fi
  read -r file program <"$record"
}
known() { loaded "$1"; [[ -d "$fake/units/$1" || -n $file ]]; }
# started <unit>: what the kernel and systemd know of a service that starts
# now: when, and for Nomad its process, with the files of its state open. In
# the clock of systemd, now is far away, so each start is a recent one.
started() {
  local pid data target count=1
  [[ ! -e $fake/starts ]] || count=$(($(cat "$fake/starts") + 1))
  echo $count >"$fake/starts"
  echo $((1000000000000000 + count * 1000000)) >"$fake/units/$1/ExecMainStartTimestampMonotonic"
  echo "@$(date +%s)" >"$fake/units/$1/ExecMainStartTimestamp"
  [[ $1 == nomad.service ]] || return 0
  # The kernel names a program without the links that lead to it.
  while [[ -L $root$program ]]; do
    target=$(readlink "$root$program")
    if [[ $target == /* ]]; then program=$target; else program=${program%/*}/$target; fi
  done
  target=$(cd -P "$root${program%/*}" && pwd -P)
  program=${target#"$root"}/${program##*/}
  pid=$((4242 + count))
  data=$(cat "$root"/etc/nomad.d/*.hcl | sed -n 's/^data_dir = "\(.*\)"$/\1/p' | tail -n 1)
  echo $pid >"$fake/units/$1/MainPID"
  mkdir -p "$root/proc/$pid/fd"
  : >"$root/proc/$pid/maps"
  ln -s "$program" "$root/proc/$pid/exe"
  ln -s "$data/server/raft/raft.db" "$root/proc/$pid/fd/3"
  ln -s "$data/client/state.db" "$root/proc/$pid/fd/4"
}
case $name in
  systemctl)
    case $1 in
      show)
        if [[ $* == "show nomad.service -p ExecMainStartTimestamp --timestamp=unix --value" ]]; then
          cat "$fake/units/$2/$4" 2>/dev/null || echo
          exit 0
        fi
        [[ $# == 5 && $3 == -p && $5 == --value ]] || { echo "unexpected systemctl $*"; exit 1; }
        loaded "$2"
        case $4 in
          FragmentPath) echo "$file" ;;
          ExecStart)
            if [[ -n $file ]]; then
              echo "{ path=$program ; argv[]=$program agent -config /etc/nomad.d ; ignore_errors=no }"
            fi ;;
          LoadState) if known "$2"; then echo loaded; else echo not-found; fi ;;
          MainPID) cat "$fake/units/$2/$4" 2>/dev/null || echo 0 ;;
          *) cat "$fake/units/$2/$4" 2>/dev/null ;;
        esac
        exit 0 ;;
      reset-failed)
        mkdir -p "$fake/reset"; : >"$fake/reset/$2.service"
        # What systemd says of a unit that it has forgotten.
        echo "Failed to reset failed state of unit $2.service: Unit $2.service not loaded."; exit 1 ;;
      start|stop|restart|enable|disable)
        log "systemctl $*"
        for unit in "$@"; do :; done
        [[ $unit == *.* ]] || unit=$unit.service
        # This systemd has seen so many starts that it refuses each one that
        # does not come after reset-failed.
        [[ $1 != start && $1 != restart ]] || rm "$fake/reset/$unit" 2>/dev/null || { echo "Job for $unit failed because start of the service was attempted too often."; exit 1; }
        [[ $1 != *able ]] || rm -rf "$fake/loaded"
        known "$unit" || { echo "Failed to $1 $unit: Unit $unit not loaded."; exit 5; }
        [[ $1 != disable || -n $(unit_file "$unit") ]] || { echo "Failed to disable unit: Unit file $unit does not exist."; exit 1; }
        [[ -e "$fake/fails/$1-$unit" ]] && ends "$1-$unit"
        mkdir -p "$fake/units/$unit"
        [[ $1 != restart && $1 != stop ]] || rm -f "$fake/units/$unit/MainPID"
        case $1 in
          stop|disable) echo inactive >"$fake/units/$unit/ActiveState" ;;
          *)
            [[ $1 == start && $(cat "$fake/units/$unit/ActiveState" 2>/dev/null) == active ]] || started "$unit"
            echo active >"$fake/units/$unit/ActiveState" ;;
        esac
        ends "$1-$unit" ;;
      *) log "systemctl $*"; rm -rf "$fake/loaded"; ends "$1" ;;
    esac ;;
  dpkg-query)
    package=${!#}
    expects '-W -f ${db:Status-Status} ${Version} '"$package"
    [[ -e "$fake/packages/$package" ]] || { echo "no packages found matching $package"; exit 1; }
    version=$(cat "$fake/packages/$package")
    [[ $version == *" "* ]] || version="installed $version"
    echo "$version" ;;
  dpkg)
    log "dpkg $*"
    expects "--purge nomad"
    [[ $DPKG_FRONTEND_LOCKED == 1 ]] || { echo "dpkg was not told that its caller holds the lock"; exit 1; }
    rm -f "$fake/packages/nomad" "$root/usr/bin/nomad" "$root/usr/lib/systemd/system/nomad.service" \
      "$root/etc/nomad.d/nomad.hcl" "$root/etc/nomad.d/nomad.env"
    ends dpkg ;;
  curl)
    if [[ "$*" == "-q --noproxy * -sS --fail -m 30 --unix-socket /run/docker.sock http://localhost/containers/json" ]]; then
      cat "$fake/containers"
      ends containers
    fi
    out=
    for ((i = 1; i <= $#; i++)); do [[ ${!i} == -o ]] && { i=$((i + 1)); out=${!i}; }; done
    url=${!#}
    if [[ -n $out ]]; then
      log "curl $url"
      echo "zip" >"$out"
      ends curl
    fi
    [[ $(cat "$fake/units/es.service/ActiveState") == active ]] || { echo "connection refused"; exit 7; }
    [[ "$*" == "-q --noproxy * --proto =https -sS -m 10 -w \n%{http_code}\n --cacert /tls/ca.pem --cert /tls/op.pem --key /tls/op-key.pem https://127.0.0.1:8445/health" ]] ||
      { echo "unexpected curl $*"; exit 2; }
    cat "$fake/health"
    printf '\n%s\n' "$(cat "$fake/health-code")"
    ends health ;;
  sha256sum) echo "$(cat "$fake/archive-sha256")  $1" ;;
  uname) expects -m; echo x86_64 ;;
  unzip)
    for dir in "$@"; do :; done
    cp "$fake/archive-nomad" "$dir/nomad"
    ends unzip ;;
  apt-get)
    [[ "$*" == "-s install --only-upgrade "* ]] || expects "-s install --only-upgrade PACKAGE..."
    cat "$fake/apt-simulation" ;;
  apt-cache) expects "policy $2"; printf '%s:\n  Installed: x\n  Candidate: %s\n' "$2" "$(cat "$fake/candidates/$2")" ;;
  apt-config) expects dump; cat "$fake/apt-config" ;;
  unattended-upgrade)
    if [[ $1 == --dry-run ]]; then
      expects "--dry-run -v"
      [[ -z ${APT_CONFIG-} ]] || { echo "the dry run kept the daily run's hold"; exit 1; }
      cat "$fake/dry-run"
      ends dry-run
    fi
    log "unattended-upgrade $* (APT_CONFIG ${APT_CONFIG-unset})"
    ends unattended-upgrade ;;
  bash) PATH=$root/usr/bin:$PATH exec /bin/bash "$@" ;;
  python3)
    [[ "$1 $2 $3" == "-I -B "* ]] || expects "-I -B TOOL..."
    log "nomad_acl $4"
    printf '%s\n' "$*" >>"$fake/nomad_acl-$4"
    [[ ! -e "$fake/nomad_acl-says" ]] || cat "$fake/nomad_acl-says"
    ends "nomad_acl-$4" ;;
  *) echo "unknown command $name"; exit 99 ;;
esac
`

// updatesHostNomad is a nomad program of the named version. It answers the
// allocations only as the tool must ask for them.
func updatesHostNomad(version string) string {
	return `#!/bin/bash
root=${0%/usr/*}
case "$*" in
  version) printf 'Nomad v` + version + `\nBuildDate x\n' ;;
  "config validate /etc/nomad.d") echo "Configuration is valid!" ;;
  "operator api -X GET /v1/allocations?namespace=es-submit-v1")
    [[ "$NOMAD_ADDR $NOMAD_CACERT $NOMAD_TOKEN" == "https://127.0.0.1:4646 /etc/nomad.d/tls/ca.pem observer-secret" ]] || { echo "wrong settings"; exit 1; }
    [[ -z "$(cat)" ]] || { echo "nomad was given input"; exit 1; }
    [[ $(cat "$root/fake/units/nomad.service/ActiveState") == active ]] || { echo "connection refused"; exit 1; }
    [[ ! -e "$root/fake/allocations-first" ]] || { cat "$root/fake/allocations-first"; rm "$root/fake/allocations-first"; exit; }
    cat "$root/fake/allocations" ;;
  *) echo "unexpected nomad $*"; exit 1 ;;
esac
`
}

const packagedNomadUnit = "[Unit]\nDescription=Nomad\n[Service]\nExecStart=/usr/bin/nomad agent -config /etc/nomad.d\n"

type updatesHost struct {
	t    *testing.T
	root string
	tool string
}

// newUpdatesHost is a host as the setup left it before this tool: Nomad
// 2.0.0 from HashiCorp's package, with ES running and no run in progress.
func newUpdatesHost(t *testing.T) *updatesHost {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &updatesHost{t: t, root: root, tool: repoPath(hostUpdatesTool)}
	setup := mustRead(t, repoPath(linuxSetupScript))
	pin := regexp.MustCompile(`arch="amd64"\n\s+sha256="([0-9a-f]{64})"`).FindStringSubmatch(setup)
	if pin == nil {
		t.Fatal("the setup pins no amd64 Nomad archive")
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	h.write("/usr/bin/host-command", updatesHostCommand, 0o755)
	for _, name := range []string{"systemctl", "dpkg-query", "dpkg", "curl", "sha256sum", "uname", "unzip", "apt-get", "apt-cache",
		"apt-config", "unattended-upgrade", "bash", "python3"} {
		if err := os.Symlink("host-command", filepath.Join(root, "usr/bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	h.write("/usr/bin/nomad", updatesHostNomad("2.0.0"), 0o755)
	h.write("/usr/lib/systemd/system/nomad.service", packagedNomadUnit, 0o644)
	h.write("/etc/nomad.d/nomad.hcl", "data_dir = \"/opt/nomad/data\"\n", 0o640)
	h.write("/etc/nomad.d/nomad.env", "", 0o644)
	h.write("/etc/nomad.d/tls/server-key.pem", "key\n", 0o600)
	if err := os.Chmod(h.path("/etc/nomad.d/tls"), 0o750); err != nil {
		t.Fatal(err)
	}
	h.write("/opt/nomad/data/server/raft/raft.db", "raft 2.0.0\n", 0o600)
	h.write("/opt/nomad/data/client/client-id", "client\n", 0o600)
	h.nomadRuns("1234", "/usr/bin/nomad", "/opt/nomad/data")
	if err := os.Chmod(h.path("/opt/nomad/data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.path("/opt/nomad/data/server"), 0o710); err != nil {
		t.Fatal(err)
	}
	h.write("/opt/nomad/data/alloc/one/log", "a run's log\n", 0o600)
	h.write("/etc/execution-substrate/es.json", `{"http": {"bind_address": "127.0.0.1", "port": 8445}}`, 0o644)
	h.write("/etc/execution-substrate/healthcheck.env", "# comment\nOTHER=a=b=c\nCA_CERT=/tls/ca.pem\nOPERATOR_CERT=\"/tls/op.pem\"\nOPERATOR_KEY='/tls/op-key.pem'\n", 0o600)
	h.write("/etc/execution-substrate/nomad-acl/observer-token", "observer-secret\n", 0o400)
	h.write("/run/lock-folder", "", 0o644) // makes /run
	h.write(dpkgLock, "", 0o640)
	h.write("/fake/archive-sha256", pin[1], 0o644)
	h.write("/fake/archive-nomad", updatesHostNomad("2.1.1"), 0o755)
	h.write("/fake/packages/nomad", "2.0.0-1", 0o644)
	h.write("/fake/packages/needrestart", "3.6", 0o644)
	h.write("/fake/packages/unattended-upgrades", "2.9", 0o644)
	h.write("/fake/containers", "[]", 0o644)
	h.write("/fake/allocations", `[{"ID": "aaaaaaaa-1", "ClientStatus": "complete"}, {"ID": "bbbbbbbb-2", "ClientStatus": "failed"}, {"ID": "cccccccc-3", "ClientStatus": "lost"}]`, 0o644)
	h.write("/fake/health", `{"status": "healthy", "ready": true}`, 0o644)
	h.write("/fake/health-code", "200", 0o644)
	h.write("/fake/apt-simulation", "", 0o644)
	h.write("/fake/dry-run", "Initial blacklist:\nNo packages found that can be upgraded unattended and no pending auto-removals\n", 0o644)
	h.write("/fake/apt-config", "APT::Periodic \"\";\nAPT::Periodic::Enable \"1\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n", 0o644)
	for _, unit := range []string{"nomad.service", "docker.service", "containerd.service", "es.service", "vault.service", "spire-agent.service", "apt-daily.timer", "apt-daily-upgrade.timer"} {
		h.write("/fake/units/"+unit+"/ActiveState", "active\n", 0o644)
	}
	for _, folder := range []string{"/fake/fails", "/fake/on"} {
		if err := os.MkdirAll(h.path(folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// nomadRuns is what the kernel knows of the Nomad that runs, as the process
// pid: its program, and the files of its state that it has open.
func (h *updatesHost) nomadRuns(pid, program, data string) {
	h.t.Helper()
	h.write("/proc/"+pid+"/maps", "", 0o644)
	if err := os.MkdirAll(h.path("/proc/"+pid+"/fd"), 0o755); err != nil {
		h.t.Fatal(err)
	}
	for name, target := range map[string]string{"exe": program, "fd/3": data + "/server/raft/raft.db", "fd/4": data + "/client/state.db", "fd/5": "socket:[17]"} {
		h.link("/proc/"+pid+"/"+name, target)
	}
	h.write("/fake/units/nomad.service/MainPID", pid+"\n", 0o644)
}

// link puts a link at a place of the host, over what is there.
func (h *updatesHost) link(name, target string) {
	h.t.Helper()
	if err := os.Remove(h.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		h.t.Fatal(err)
	}
	if err := os.Symlink(target, h.path(name)); err != nil {
		h.t.Fatal(err)
	}
}

// mounts has the kernel say that something is mounted at a place, which can
// have a space in its name, and makes a file there if there is nothing.
func (h *updatesHost) mounts(name string) {
	h.t.Helper()
	if !h.exists(name) {
		h.write(name, "", 0o644)
	}
	h.write("/proc/self/mountinfo", "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n36 22 8:2 / "+strings.ReplaceAll(name, " ", `\040`)+" rw,noatime shared:7 - ext4 /dev/sdb1 rw\n40 22 8:3 / /mnt/\xff rw - ext4 /dev/sdc1 rw\n", 0o444)
}

// ownClone makes the host run the tool from a copy that the test's own user
// owns, and returns the copy's folder scripts.
func (h *updatesHost) ownClone() string {
	h.t.Helper()
	clone := h.t.TempDir()
	for source, target := range map[string]string{linuxSetupScript: "70_linux_setup.sh", "scripts/internal/nomad_acl.py": "internal/nomad_acl.py", hostUpdatesTool: "internal/remote_alpha_host_updates.py"} {
		path := filepath.Join(clone, target)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(mustRead(h.t, repoPath(source))), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
	h.tool = filepath.Join(clone, "internal/remote_alpha_host_updates.py")
	return clone
}

func (h *updatesHost) path(name string) string { return filepath.Join(h.root, name) }

func (h *updatesHost) write(name, data string, mode os.FileMode) {
	h.t.Helper()
	path := h.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *updatesHost) read(name string) string {
	h.t.Helper()
	return mustRead(h.t, h.path(name))
}

func (h *updatesHost) group(name string) uint32 {
	h.t.Helper()
	info, err := os.Lstat(h.path(name))
	if err != nil {
		h.t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Gid
}

func (h *updatesHost) exists(name string) bool {
	_, err := os.Lstat(h.path(name))
	return err == nil
}

func (h *updatesHost) command(args ...string) *exec.Cmd {
	cmd := exec.Command("python3", append([]string{"-I", "-B", h.tool, "--host-root", h.root}, args...)...)
	cmd.Dir = h.root
	// The tool gives its commands no input, whatever its own is.
	cmd.Stdin = strings.NewReader("not for nomad\n")
	return cmd
}

// run runs the tool and returns its output, its exit code and the changes it
// made through the host's commands.
func (h *updatesHost) run(args ...string) (string, int, []string) {
	h.t.Helper()
	return h.result(h.command(args...))
}

// runBriefly is run for a tool that waits one second for ES, not two minutes.
func (h *updatesHost) runBriefly(args ...string) (string, int, []string) {
	h.t.Helper()
	cmd := exec.Command("python3", append([]string{"-I", "-B", "-c", `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.WAIT_SECONDS = 1
sys.exit(tool.main(sys.argv[2:]))
`, h.tool, "--host-root", h.root}, args...)...)
	cmd.Dir = h.root
	return h.result(cmd)
}

func (h *updatesHost) result(cmd *exec.Cmd) (string, int, []string) {
	h.t.Helper()
	_ = os.Remove(h.path("/fake/log"))
	output, err := cmd.CombinedOutput()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		h.t.Fatal(err)
	}
	return string(output), code, h.log()
}

func (h *updatesHost) log() []string {
	data, err := os.ReadFile(h.path("/fake/log"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// files lists the host's own files, with their modes and contents, without
// the backups, the tool's lock, the processes and the stand-in commands' state.
func (h *updatesHost) files() string {
	h.t.Helper()
	var lines []string
	err := filepath.WalkDir(h.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path, h.root)
		if name == "/fake" || name == "/proc" || name == nomadBackups {
			return fs.SkipDir
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		owner := info.Sys().(*syscall.Stat_t)
		line := fmt.Sprintf("%s %d:%d %s", info.Mode(), owner.Uid, owner.Gid, name)
		if info.Mode()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		if info.Mode().IsRegular() && !strings.HasPrefix(name, "/run/") {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %q", data)
		}
		if !entry.IsDir() || strings.HasPrefix(name, "/etc/nomad.d") || strings.HasPrefix(name, "/opt") {
			if !strings.HasPrefix(name, "/run/") {
				lines = append(lines, line)
			}
		}
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func (h *updatesHost) backup() string {
	h.t.Helper()
	found, err := filepath.Glob(h.path(nomadBackups) + "/*")
	if err != nil || len(found) != 1 {
		h.t.Fatalf("backups %v (%v), want one", found, err)
	}
	return strings.TrimPrefix(found[0], h.root)
}

func (h *updatesHost) wantLog(got []string, want ...string) {
	h.t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		h.t.Fatalf("the tool did\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func wantHostUpdates(t *testing.T, output string, code, wantCode int, parts ...string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("exit %d, want %d: %s", code, wantCode, output)
	}
	for _, part := range parts {
		if !strings.Contains(output, part) {
			t.Fatalf("the output lacks %q: %s", part, output)
		}
	}
}

const nomadArchive = "curl https://releases.hashicorp.com/nomad/2.1.1/nomad_2.1.1_linux_amd64.zip"

// updatesHostUpgrade is what an upgrade from the package does, in order.
var updatesHostUpgrade = []string{
	"nomad_acl placement",
	"nomad_acl check",
	nomadArchive,
	"systemctl stop es",
	"systemctl stop nomad",
	"dpkg --purge nomad",
	"systemctl daemon-reload",
	"systemctl reenable nomad",
	"systemctl start nomad",
	"nomad_acl placement",
	"nomad_acl check",
	"systemctl start es",
}

// updatesHostProof is what an upgrade asks of the old Nomad first.
var updatesHostProof = updatesHostUpgrade[:2]

// updatesHostRestore is what putting the old Nomad back does, in order, once
// ES and Nomad are stopped.
var updatesHostRestore = []string{
	"systemctl daemon-reload",
	"systemctl reenable nomad",
	"systemctl start nomad",
	"nomad_acl placement",
	"systemctl start es",
}

func TestHostUpdatesUpgradeNomadAndRollback(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/opt/nomad/data/client/state.db", "state 2.0.0\n", 0o600)
	h.write("/fake/units/es.service/User", "daemon\n", 0o644)
	before := h.files()
	// The new Nomad changes its state in place. Its start takes a second.
	h.write("/fake/on/start-nomad.service", "#!/bin/bash\nsleep 1.1\ndate +%s >'"+h.path("/fake/nomad-started")+"'\n[[ -e '"+h.path("/usr/bin/nomad")+"' ]] || echo 'raft 2.1.1' >'"+h.path("/opt/nomad/data/server/raft/raft.db")+"'\n", 0o755)
	h.write("/etc/execution-substrate/nomad-acl/observer-token", "observer-secret\n", 0o400)
	started := time.Now().Unix()
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "moving Nomad 2.0.0 to 2.1.1", "Configuration is valid!", "ES is ready", "Nomad 2.1.1 runs", "rollback-nomad --backup-dir "+nomadBackups+"/")
	h.wantLog(log, updatesHostUpgrade...)
	nomadStarted := h.read("/fake/nomad-started")

	unit := h.read("/etc/systemd/system/nomad.service")
	if h.exists("/usr/bin/nomad") || h.exists("/usr/lib/systemd/system/nomad.service") || h.read("/usr/local/bin/nomad") != updatesHostNomad("2.1.1") ||
		!strings.Contains(unit, "\nExecStart=/usr/local/bin/nomad agent -config /etc/nomad.d\n") {
		t.Fatalf("the pinned Nomad did not replace the package's:\n%s", h.files())
	}
	// The purge took the configuration files that the package had brought.
	if h.read("/etc/nomad.d/nomad.hcl") != "data_dir = \"/opt/nomad/data\"\n" || !h.exists("/etc/nomad.d/nomad.env") || h.read("/opt/nomad/data/alloc/one/log") != "a run's log\n" {
		t.Fatalf("the upgrade lost configuration or an allocation's files:\n%s", h.files())
	}
	for name, want := range map[string]os.FileMode{"/usr/local/bin/nomad": 0o755, "/etc/systemd/system/nomad.service": 0o644, "/etc/nomad.d/nomad.hcl": 0o640, nomadBackups: 0o700, h.backup(): 0o700} {
		if info, err := os.Stat(h.path(name)); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v, want mode %o", name, info, err, want)
		}
	}
	account, err := user.Lookup("daemon")
	if err != nil {
		t.Fatal(err)
	}
	nomadACL := func(command string) string {
		return "-I -B " + repoPath("scripts/internal/nomad_acl.py") + " " + command + " --addr https://127.0.0.1:4646 --ca-file /etc/nomad.d/tls/ca.pem" +
			" --es-token-file /etc/execution-substrate/nomad-acl/es-token --es-token-owner " + account.Uid + ":" + account.Gid +
			fmt.Sprintf(" --observer-token-file /etc/execution-substrate/nomad-acl/observer-token --observer-token-owner %d:%d", os.Getuid(), h.group("/etc/execution-substrate/nomad-acl/observer-token"))
	}
	placement := h.read("/fake/nomad_acl-placement")
	fresh := regexp.MustCompile(`\n.* --fresh-after (\d+) `).FindStringSubmatch(placement)
	if fresh == nil || fresh[1] < fmt.Sprint(started) || fresh[1] >= strings.TrimSpace(nomadStarted) {
		t.Fatalf("placement ran as %q; a node counts once it registered after this start, which ended at %s", placement, nomadStarted)
	}
	// The first of each is the old Nomad's, before ES is stopped.
	placed := nomadACL("placement") + " --es-config /etc/execution-substrate/es.json --fresh-after "
	if want := placed + "0 --wait-seconds 10\n" + placed + fresh[1] + " --wait-seconds 120\n"; placement != want {
		t.Fatalf("placement ran as\n%s\nwant\n%s", placement, want)
	}
	if check, want := h.read("/fake/nomad_acl-check"), strings.Repeat(nomadACL("check")+" --management-token-file /etc/execution-substrate/nomad-acl/management-token\n", 2); check != want {
		t.Fatalf("check ran as\n%s\nwant\n%s", check, want)
	}
	if h.exists(h.backup()+"/new") || h.read(h.backup()+"/result") != "upgraded\n" || h.read(h.backup()+"/state/server/raft/raft.db") != "raft 2.0.0\n" {
		t.Fatal("the finished backup is not the old Nomad's")
	}

	if !regexp.MustCompile(`/\d{8}T\d{6}Z-2\.0\.0-to-2\.1\.1$`).MatchString(h.backup()) {
		t.Fatalf("the backup is %s", h.backup())
	}
	for _, name := range []string{"manifest.json", "result"} {
		if info, err := os.Stat(h.path(h.backup() + "/" + name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("the backup's %s: %v %v, want mode 600", name, info, err)
		}
	}

	upgraded := h.files()
	output, code, log = h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "nothing to do: Nomad 2.1.1")
	h.wantLog(log)

	h.write("/srv/copy/manifest.json", h.read(h.backup()+"/manifest.json"), 0o600)
	for _, bad := range []string{"/", nomadBackups, nomadBackups + "/none", "/srv/copy", h.backup() + "/../../../../srv/copy"} {
		output, code, log = h.run("rollback-nomad", "--backup-dir", bad)
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed", "is not a complete backup")
		h.wantLog(log)
	}
	if err := os.RemoveAll(h.path("/srv")); err != nil {
		t.Fatal(err)
	}
	h.write("/fake/containers", `[{"Id": "1", "Names": ["/run-1"]}]`, 0o644)
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: a run is not finished: container run-1")
	h.wantLog(log)
	if h.files() != upgraded {
		t.Fatal("a refused rollback changed the host")
	}
	h.write("/fake/containers", "[]", 0o644)

	h.write("/opt/nomad/data/server/made-by-the-new-nomad", "x", 0o600)
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "putting Nomad 2.0.0 back", "the rollback is complete")
	h.wantLog(log, append([]string{"systemctl stop es", "systemctl stop nomad"}, updatesHostRestore...)...)
	if after := h.files(); after != before {
		t.Fatalf("after the rollback the host has\n%s\nwant\n%s", after, before)
	}
	if got := h.read(h.backup() + "/result"); got != "put back by rollback-nomad\n" {
		t.Fatalf("result %q", got)
	}
}

// Nomad runs as root, so whatever the upgrade found, only root can change
// Nomad's configuration, data folder and state after it, and after a rollback.
func TestHostUpdatesMakesNomadsFilesRoots(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for name, mode := range map[string]os.FileMode{"/etc/nomad.d": 0o775, "/etc/nomad.d/nomad.hcl": 0o660, "/etc/nomad.d/tls": 0o777, "/etc/nomad.d/tls/server-key.pem": 0o620, "/opt/nomad": 0o775, "/opt/nomad/data": 0o755} {
		if err := os.Chmod(h.path(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	h.write("/etc/nomad.d/not-the-package's.json", "{}\n", 0o666)
	// Someone opened these before; what they write there must reach nothing.
	var held []*os.File
	for _, name := range []string{"/etc/nomad.d/nomad.hcl", "/etc/nomad.d/nomad.env", "/etc/nomad.d/not-the-package's.json", "/etc/nomad.d/tls/server-key.pem"} {
		handle, err := os.OpenFile(h.path(name), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer handle.Close()
		held = append(held, handle)
	}
	want := map[string]string{"/etc/nomad.d": "drwxr-xr-x", "/etc/nomad.d/nomad.env": "-rw-r--r--", "/etc/nomad.d/nomad.hcl": "-rw-r-----", "/etc/nomad.d/not-the-package's.json": "-rw-r--r--",
		"/etc/nomad.d/tls": "drwxr-xr-x", "/etc/nomad.d/tls/server-key.pem": "-rw-------", "/opt/nomad": "drwxr-xr-x", "/opt/nomad/data": "drwx------"}
	check := func(when string) {
		t.Helper()
		for _, handle := range held {
			if _, err := handle.WriteString("written through an old handle\n"); err != nil {
				t.Fatal(err)
			}
		}
		for name, mode := range want {
			if info, err := os.Lstat(h.path(name)); err != nil || info.Mode().String() != mode {
				t.Errorf("%s: %s: %v %v, want %s", when, name, info, err, mode)
			}
		}
		if files := h.files(); strings.Contains(files, "old handle") || !strings.Contains(files, `/etc/nomad.d/nomad.hcl "data_dir = `) || !strings.Contains(files, `/etc/nomad.d/not-the-package's.json "{}\n"`) {
			t.Errorf("%s the configuration is not what it was:\n%s", when, files)
		}
	}
	output, code, _ := h.run("upgrade-nomad")
	var named strings.Builder
	for _, path := range [][2]string{{"/etc/nomad.d", "0775"}, {"/etc/nomad.d/nomad.hcl", "0660"}, {"/etc/nomad.d/not-the-package's.json", "0666"},
		{"/etc/nomad.d/tls", "0777"}, {"/etc/nomad.d/tls/server-key.pem", "0620"}, {"/opt/nomad", "0775"}} {
		fmt.Fprintf(&named, "someone other than root could change %s (uid %d, gid %d, mode %s), which root uses; it is root's now, so check what it holds\n", path[0], os.Getuid(), h.group(path[0]), path[1])
	}
	wantHostUpdates(t, output, code, 0, "\n"+named.String())
	if strings.Count(output, "someone other than root") != 6 {
		t.Fatalf("only root could change the others before: %s", output)
	}
	check("after the upgrade")
	if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 || strings.Contains(output, "someone other than root") {
		t.Fatal(output)
	}
	check("after the rollback")
	for _, name := range []string{"/etc/nomad.d/tls", "/opt/nomad", "/opt/nomad/data"} {
		if err := os.Chmod(h.path(name), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "someone other than root could change /etc/nomad.d/tls (", "someone other than root could change /opt/nomad (", "someone other than root could change /opt/nomad/data (")
	check("after another rollback")
}

// The same with other owners and ACLs, which only root can give. The test
// skips itself otherwise; go.yml runs it as root.
func TestHostUpdatesTakesNomadsFilesBackAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account")
	}
	h := newUpdatesHost(t)
	h.ownClone() // the checkout may be another account's, and root runs only root's code
	theirs := []string{"/etc/nomad.d", "/etc/nomad.d/nomad.env", "/etc/nomad.d/nomad.hcl", "/etc/nomad.d/tls", "/etc/nomad.d/tls/server-key.pem", "/opt/nomad", "/opt/nomad/data", "/opt/nomad/data/client/client-id"}
	for _, name := range theirs {
		if err := os.Lchown(h.path(name), 65534, 65533); err != nil {
			t.Fatal(err)
		}
	}
	// An ACL that lets account 65534 write: version 2, then tag, rights and id
	// of the owner, that account, the group, the mask and the others.
	acl := []byte{2, 0, 0, 0,
		1, 0, 7, 0, 255, 255, 255, 255,
		2, 0, 7, 0, 254, 255, 0, 0,
		4, 0, 5, 0, 255, 255, 255, 255,
		16, 0, 7, 0, 255, 255, 255, 255,
		32, 0, 5, 0, 255, 255, 255, 255}
	const setACL = "import os, sys\nos.setxattr(sys.argv[1], sys.argv[2], sys.stdin.buffer.read())"
	giveACL := func(name, kind string) {
		t.Helper()
		cmd := exec.Command("python3", "-I", "-c", setACL, h.path(name), "system.posix_acl_"+kind)
		cmd.Dir = h.root
		cmd.Stdin = bytes.NewReader(acl)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
	}
	for _, target := range [][2]string{{"/etc/nomad.d", "default"}, {"/etc/nomad.d", "access"}, {"/etc/nomad.d/tls", "default"}, {"/etc/nomad.d/nomad.env", "access"}, {"/opt/nomad/data", "default"}} {
		giveACL(target[0], target[1])
	}
	// The report needs no upgrade to see them.
	output, _, _ := h.run("check")
	wantHostUpdates(t, output, 1, 1,
		"attention  someone other than root can change /etc/nomad.d, /etc/nomad.d/nomad.env, /etc/nomad.d/nomad.hcl, /etc/nomad.d/tls, /etc/nomad.d/tls/server-key.pem and 3 more, "+
			"and root uses it: run take-back, which makes it root's alone\n")
	check := func(when string) {
		t.Helper()
		const list = "import os, sys\nfor top in sys.argv[1:]:\n  for folder, _, names in os.walk(top):\n    for path in [folder, *(folder + '/' + name for name in names)]:\n      st = os.lstat(path)\n      if st.st_uid or st.st_gid or os.listxattr(path, follow_symlinks=False): print(path, st.st_uid, st.st_gid, os.listxattr(path, follow_symlinks=False))"
		cmd := exec.Command("python3", "-I", "-c", list, h.path("/etc/nomad.d"), h.path("/opt"))
		cmd.Dir = h.root
		output, err := cmd.CombinedOutput()
		if err != nil || string(output) != "" {
			t.Fatalf("%s these are not root's alone: %v\n%s", when, err, output)
		}
	}
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	check("after the upgrade")
	if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 {
		t.Fatal(output)
	}
	check("after the rollback")
	// A default ACL shows in no mode, and gives away what root puts there later.
	giveACL("/opt/nomad/data", "default")
	output, _, _ = h.run("check")
	wantHostUpdates(t, output, 1, 1, "attention  someone other than root can change /opt/nomad/data, and root uses it: ")
	if strings.Count(output, "someone other than root") != 1 {
		t.Fatal(output)
	}
}

// A host whose Nomad is already outside the package keeps no trace of it.
func TestHostUpdatesUpgradeWithoutPackageESOrTokens(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for _, name := range []string{"/fake/packages/nomad", "/etc/execution-substrate/nomad-acl/observer-token"} {
		if err := os.Remove(h.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "Nomad 2.1.1 runs", "no ES token on this host")
	h.wantLog(log, nomadArchive, "systemctl stop nomad", "systemctl daemon-reload", "systemctl reenable nomad", "systemctl start nomad")
	if h.exists("/usr/bin/nomad") || h.exists("/usr/lib/systemd/system/nomad.service") {
		t.Fatal("the old Nomad is still there")
	}
	// Without an ES at the upgrade, a rollback starts only an ES that runs.
	restore := []string{"systemctl stop nomad", "systemctl daemon-reload", "systemctl reenable nomad", "systemctl start nomad"}
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "the rollback is complete")
	h.wantLog(log, restore...)
	h.write("/fake/units/es.service/ActiveState", "active\n", 0o644)
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "ES is ready", "the rollback is complete")
	h.wantLog(log, append(append([]string{"systemctl stop es"}, restore...), "systemctl start es")...)
}

func TestHostUpdatesUpgradeRefusesBeforeItChangesAnything(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		prepare func(h *updatesHost)
		want    string
		log     []string
	}{
		{"a container runs", func(h *updatesHost) { h.write("/fake/containers", `[{"Id": "1", "Names": ["/run-1"]}]`, 0o644) }, "a run is not finished: container run-1", nil},
		{"two containers run", func(h *updatesHost) {
			h.write("/fake/containers", `[{"Names": ["/run-1", "/other"]}, {"Names": ["/run-2"]}]`, 0o644)
		}, "a run is not finished: container run-1, container run-2", nil},
		{"Docker does not list its containers", func(h *updatesHost) { h.write("/fake/containers", `{"message": "no"}`, 0o644) },
			"it is unknown whether a run is finished, because Docker did not say: its list of containers is '{\"message\": \"no\"}'", nil},
		{"Docker does not answer", func(h *updatesHost) { h.write("/fake/fails/containers", "cannot connect", 0o644) },
			"it is unknown whether a run is finished, because Docker did not say: ", nil},
		{"an allocation is pending", func(h *updatesHost) {
			h.write("/fake/allocations", `[{"ID": "0123456789", "ClientStatus": "pending"}, {"ID": "2", "ClientStatus": "complete"}]`, 0o644)
		}, "a run is not finished: allocation 01234567 (pending)", nil},
		{"an allocation has a status it does not know", func(h *updatesHost) {
			h.write("/fake/allocations", `[{"ID": "0123456789", "ClientStatus": "unknown"}]`, 0o644)
		}, "allocation 01234567 (unknown)", nil},
		{"Nomad does not list the allocations", func(h *updatesHost) { h.write("/fake/allocations", "Permission denied", 0o644) },
			"it is unknown whether a run is finished, because Nomad did not say: its list of ES's allocations is 'Permission denied'", nil},
		{"ES is unhealthy", func(h *updatesHost) { h.write("/fake/health", `{"status": "unhealthy", "ready": true}`, 0o644) }, "ES is not ready", nil},
		{"ES is not ready", func(h *updatesHost) { h.write("/fake/health", `{"status": "healthy", "ready": false}`, 0o644) }, "ES is not ready", nil},
		{"ES's answer is cut off", func(h *updatesHost) { h.write("/fake/fails/health", "", 0o644) },
			`ES is not ready: {"status": "healthy", "ready": true} 200` + "\n", nil},
		{"ES answers with another status", func(h *updatesHost) { h.write("/fake/health-code", "203", 0o644) },
			`ES is not ready: {"status": "healthy", "ready": true} 203` + "\n", nil},
		{"ES does not answer", func(h *updatesHost) {
			h.write("/fake/health", "", 0o644)
			h.write("/fake/health-code", "000", 0o644)
			h.write("/fake/fails/health", "curl: (7) refused\n", 0o644)
		}, "ES is not ready: 000 curl: (7) refused\n", nil},
		{"it is unknown how to ask ES", func(h *updatesHost) { _ = os.Remove(h.path("/etc/execution-substrate/healthcheck.env")) },
			"it is unknown whether ES is ready: /etc/execution-substrate/es.json and /etc/execution-substrate/healthcheck.env do not say how to ask it (FileNotFoundError(", nil},
		{"ES's configuration has no port", func(h *updatesHost) {
			h.write("/etc/execution-substrate/es.json", `{"http": {"bind_address": "127.0.0.1"}}`, 0o644)
		}, "do not say how to ask it (KeyError('port'))\n", nil},
		{"ES is about to be started again", func(h *updatesHost) {
			h.write("/fake/units/es.service/ActiveState", "activating\n", 0o644)
		}, "ES is not ready: connection refused\n", nil},
		{"the old Nomad cannot place a job either", func(h *updatesHost) { h.write("/fake/fails/nomad_acl-placement", "no node", 0o644) },
			"Nomad 2.0.0 does not pass the proof that Nomad 2.1.1 must pass after the upgrade: /usr/bin/python3 -I -B failed: no node\n", []string{"nomad_acl placement"}},
		{"the old Nomad's access control is another", func(h *updatesHost) { h.write("/fake/fails/nomad_acl-check", "another token", 0o644) },
			"Nomad 2.0.0 does not pass the proof that Nomad 2.1.1 must pass after the upgrade: /usr/bin/python3 -I -B failed: another token\n", updatesHostProof},
		{"ES's account does not exist", func(h *updatesHost) { h.write("/fake/units/es.service/User", "no-such-account\n", 0o644) },
			"es.service runs as the account no-such-account, which does not exist", nil},
		{"the configuration holds a link", func(h *updatesHost) {
			if err := os.Symlink("/srv/tls", h.path("/etc/nomad.d/tls/more")); err != nil {
				h.t.Fatal(err)
			}
		}, "/etc/nomad.d/tls/more is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it", nil},
		{"Nomad's state leads elsewhere", func(h *updatesHost) {
			_ = os.Rename(h.path("/opt/nomad/data/server/raft"), h.path("/opt/raft"))
			h.link("/opt/nomad/data/server/raft", "../../../raft")
		}, "/opt/nomad/data/server/raft is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n", nil},
		{"a socket is in Nomad's state", func(h *updatesHost) {
			if err := syscall.Mkfifo(h.path("/opt/nomad/data/client/pipe"), 0o600); err != nil {
				h.t.Fatal(err)
			}
		}, "/opt/nomad/data/client/pipe is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n", nil},
		{"Nomad keeps its state elsewhere", func(h *updatesHost) { h.nomadRuns("1235", "/usr/bin/nomad", "/srv/nomad/data") },
			"Nomad 2.0.0 does not pass the proof that Nomad 2.1.1 must pass after the upgrade: Nomad keeps no state in /opt/nomad/data/server, the place that a backup takes it from and a rollback puts it back: " +
				"its configuration must say data_dir = \"/opt/nomad/data\", with the server and the client enabled\n", nil},
		{"Nomad is a server only", func(h *updatesHost) { h.link("/proc/1234/fd/4", "/dev/null") }, "Nomad keeps no state in /opt/nomad/data/client, ", nil},
		{"Nomad's state is in a folder with a like name", func(h *updatesHost) { h.link("/proc/1234/fd/3", "/opt/nomad/data/server2/raft.db") }, "Nomad keeps no state in /opt/nomad/data/server, ", nil},
		{"Nomad is the program of an older start", func(h *updatesHost) { h.link("/proc/1234/exe", "/usr/bin/nomad (deleted)") },
			"after the upgrade: Nomad still runs a copy of /usr/bin/nomad that was replaced; restart it: sudo systemctl restart nomad\n", nil},
		{"nomad.service starts a script", func(h *updatesHost) { h.link("/proc/1234/exe", "/opt/nomad/real\nnomad") },
			"after the upgrade: nomad.service starts /usr/bin/nomad, but the program that runs is '/opt/nomad/real\\nnomad'\n", nil},
		{"Nomad ends", func(h *updatesHost) { h.write("/fake/units/nomad.service/MainPID", "0\n", 0o644) }, "after the upgrade: Nomad did not keep running\n", nil},
		{"a file of Nomad's configuration is mounted", func(h *updatesHost) { h.mounts("/etc/nomad.d/nomad env") },
			"/etc/nomad.d/nomad env is a mount point, so it cannot be replaced; unmount it, and put what it holds there\n", nil},
		{"a part of Nomad's state is mounted", func(h *updatesHost) { h.mounts("/opt/nomad/data/server/raft") }, "/opt/nomad/data/server/raft is a mount point, ", nil},
		{"Nomad's client state is mounted", func(h *updatesHost) { h.mounts("/opt/nomad/data/client") }, "/opt/nomad/data/client is a mount point, ", nil},
		{"Nomad's program is mounted", func(h *updatesHost) { h.mounts("/usr/bin/nomad") }, "/usr/bin/nomad is a mount point, ", nil},
		{"Nomad's unit is mounted", func(h *updatesHost) { h.mounts("/usr/lib/systemd/system/nomad.service") }, "/usr/lib/systemd/system/nomad.service is a mount point, ", nil},
		{"the pinned program's folder is a link", func(h *updatesHost) {
			_ = os.MkdirAll(h.path("/usr/local"), 0o755)
			h.link("/usr/local/bin", "../bin")
		}, "/usr/local/bin is not a folder, and root uses it; put the folder itself there\n", nil},
		{"the unit's folder is a link", func(h *updatesHost) {
			_ = os.MkdirAll(h.path("/srv/system"), 0o755)
			h.link("/etc/systemd", "../srv")
		}, "/etc/systemd is not a folder, and root uses it; put the folder itself there\n", nil},
		{"a folder is at the pinned program's place", func(h *updatesHost) { _ = os.MkdirAll(h.path("/usr/local/bin/nomad"), 0o755) },
			"/usr/local/bin/nomad is a folder, where a file belongs; move it away\n", nil},
		{"another program is at the pinned program's place", func(h *updatesHost) { h.write("/usr/local/bin/nomad", "theirs", 0o755) },
			"/usr/local/bin/nomad is there, but nomad.service does not start it, and the upgrade would replace it; move it away\n", nil},
		{"links lead in a circle", func(h *updatesHost) { h.link("/usr/bin/nomad", "nomad") }, "/usr/bin/nomad leads through too many links\n", nil},
		{"dpkg was cut off", func(h *updatesHost) { h.write("/var/lib/dpkg/updates/0001", "", 0o644) },
			"dpkg was cut off, or works now, so apt and the daily security updates may refuse to run: sudo dpkg --configure -a finishes its work\n", updatesHostProof},
		{"ES does not answer JSON", func(h *updatesHost) { h.write("/fake/health", "bad\ngateway", 0o644) }, "ES is not ready: bad gateway 200\n", nil},
		{"Nomad is stopped", func(h *updatesHost) { h.write("/fake/units/nomad.service/ActiveState", "failed\n", 0o644) }, "Nomad and Docker must run before the upgrade", nil},
		{"Docker is stopped", func(h *updatesHost) { h.write("/fake/units/docker.service/ActiveState", "inactive\n", 0o644) }, "Nomad and Docker must run before the upgrade", nil},
		{"there is no Nomad", func(h *updatesHost) { _ = os.Remove(h.path("/usr/lib/systemd/system/nomad.service")) }, "this host has no nomad.service", nil},
		{"Nomad is newer", func(h *updatesHost) { h.write("/usr/bin/nomad", updatesHostNomad("2.10.0"), 0o755) },
			"Nomad 2.10.0 is newer than the pinned 2.1.1, and Nomad's state cannot go back to an older version", nil},
		{"Nomad does not say its version", func(h *updatesHost) { h.write("/usr/bin/nomad", "#!/bin/bash\necho 'Nomad dev build'\n", 0o755) },
			`/usr/bin/nomad version answers 'Nomad dev build\n'`, nil},
		{"a daily update is at work", func(h *updatesHost) {
			// This process cannot hold it: closing any file of the same name
			// would end its lock.
			cmd := exec.Command("python3", "-I", "-c", "import fcntl, sys\nf = open(sys.argv[1], 'r+')\nfcntl.lockf(f, fcntl.LOCK_EX)\nprint('held', flush=True)\nsys.stdin.read()", h.path(dpkgLock))
			cmd.Dir = h.root
			stdin, err := cmd.StdinPipe()
			if err != nil {
				h.t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				h.t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				h.t.Fatal(err)
			}
			h.t.Cleanup(func() { stdin.Close(); _ = cmd.Wait() })
			if _, err := io.ReadFull(stdout, make([]byte, len("held\n"))); err != nil {
				h.t.Fatal(err)
			}
		}, "apt or dpkg is at work on this host, most likely the daily update; run this again once it has finished (fuser -v " + dpkgLock, updatesHostProof},
		{"an upgrade was cut off", func(h *updatesHost) {
			h.write(nomadBackups+"/20260101T000000Z-2.0.0-to-2.1.1/manifest.json", "{}", 0o600)
			_ = os.Remove(h.path("/usr/bin/nomad")) // the unit's program can be gone then
		}, "an earlier upgrade was cut off; run rollback-nomad --backup-dir " + nomadBackups + "/20260101T000000Z-2.0.0-to-2.1.1", nil},
		{"the download fails", func(h *updatesHost) { h.write("/fake/fails/curl", "no route", 0o644) },
			"nothing was changed: /usr/bin/bash -euo pipefail failed: no route\n", []string{"nomad_acl placement", "nomad_acl check", nomadArchive}},
		{"the archive has another digest", func(h *updatesHost) { h.write("/fake/archive-sha256", strings.Repeat("0", 64), 0o644) },
			"does not have its pinned SHA-256", []string{"nomad_acl placement", "nomad_acl check", nomadArchive}},
		{"the download fails and ES was stopped before", func(h *updatesHost) {
			h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
			h.write("/fake/fails/curl", "no route", 0o644)
		}, "no route", []string{"nomad_acl placement", "nomad_acl check", nomadArchive}},
		{"the archive holds another version", func(h *updatesHost) { h.write("/fake/archive-nomad", updatesHostNomad("2.1.0"), 0o755) },
			"the pinned archive holds Nomad 2.1.0", []string{"nomad_acl placement", "nomad_acl check", nomadArchive}},
		{"the new Nomad refuses the configuration", func(h *updatesHost) {
			h.write("/fake/archive-nomad", strings.Replace(updatesHostNomad("2.1.1"), `echo "Configuration is valid!"`, `echo "unknown key"; exit 1`, 1), 0o755)
		}, "unknown key", []string{"nomad_acl placement", "nomad_acl check", nomadArchive}},
		{"ES cannot be stopped", func(h *updatesHost) { h.write("/fake/fails/stop-es.service", "timed out", 0o644) }, "timed out",
			[]string{"nomad_acl placement", "nomad_acl check", nomadArchive, "systemctl stop es", "systemctl start es"}},
		{"ES still runs after its stop", func(h *updatesHost) {
			h.write("/fake/on/stop-es.service", "#!/bin/bash\necho deactivating >'"+h.path("/fake/units/es.service/ActiveState")+"'\n", 0o755)
		}, "es did not stop", []string{"nomad_acl placement", "nomad_acl check", nomadArchive, "systemctl stop es", "systemctl start es"}},
		{"Nomad still runs after its stop", func(h *updatesHost) {
			h.write("/fake/on/stop-nomad.service", "#!/bin/bash\necho deactivating >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
		}, "nomad did not stop", []string{"nomad_acl placement", "nomad_acl check", nomadArchive, "systemctl stop es", "systemctl stop nomad", "systemctl start nomad", "systemctl start es"}},
		// A run that ES took between the first look and its stop.
		{"a run starts just before ES stops", func(h *updatesHost) {
			h.write("/fake/on/stop-es.service", "#!/bin/bash\necho '[{\"Names\": [\"/late-run\"]}]' >'"+h.path("/fake/containers")+"'\n", 0o755)
		}, "a run is not finished: container late-run", []string{"nomad_acl placement", "nomad_acl check", nomadArchive, "systemctl stop es", "systemctl start es"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			test.prepare(h)
			before := h.files()
			output, code, log := h.run("upgrade-nomad")
			start := "host updates: refused, nothing was changed: "
			for _, name := range []string{"es", "nomad"} {
				if strings.Contains(strings.Join(log, "\n"), "systemctl stop "+name) {
					start = "host updates: refused, nothing was changed but the services below: "
					wantHostUpdates(t, output, code, 1, "\nhost updates: this run stopped "+name+": it runs again")
				} else if strings.Contains(output, "this run stopped "+name) {
					t.Fatalf("it did not stop %s: %s", name, output)
				}
			}
			wantHostUpdates(t, output, code, 1, start, test.want)
			h.wantLog(log, test.log...)
			if after := h.files(); after != before {
				t.Fatalf("a refused upgrade changed the host from\n%s\nto\n%s", before, after)
			}
			if test.name != "an upgrade was cut off" {
				if left, _ := filepath.Glob(h.path(nomadBackups) + "/*"); len(left) != 0 {
					t.Fatalf("a refused upgrade left %v", left)
				}
			}
		})
	}
}

// The end of a run that fails says of each service it stopped how it is now,
// and what is still down is on record for the next window.
func TestHostUpdatesSaysWhatItLeftStopped(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, stopped, onStop string
		want, log             []string
	}{
		{"ES", "es", `echo '[{"Names": ["/late-run"]}]' >"$fake/containers"`,
			[]string{"host updates: refused, nothing was changed but the services below: a run is not finished: container late-run; then /usr/bin/systemctl start es failed: start limit hit\n",
				"host updates: this run stopped es: it is inactive; start it with: sudo systemctl start es\n"},
			[]string{"systemctl stop es", "systemctl start es"}},
		{"Nomad", "nomad", `echo deactivating >"$fake/units/nomad.service/ActiveState"`,
			[]string{"the upgrade stops before it changes Nomad: nomad did not stop\n",
				"nomad did not stop; then /usr/bin/systemctl start nomad failed: start limit hit\n",
				"host updates: this run stopped es: it runs again and is ready\n",
				"host updates: this run stopped nomad: it is deactivating; start it with: sudo systemctl start nomad\n"},
			[]string{"systemctl stop es", "systemctl stop nomad", "systemctl start nomad", "systemctl start es"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/on/stop-"+test.stopped+".service", "#!/bin/bash\nfake='"+h.path("/fake")+"'\n"+test.onStop+"\n", 0o755)
			h.write("/fake/fails/start-"+test.stopped+".service", "start limit hit", 0o644)
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, test.want...)
			if strings.Contains(output, "nothing was changed:") {
				t.Fatal(output)
			}
			h.wantLog(log, append(append(append([]string{}, updatesHostProof...), nomadArchive), test.log...)...)
			output, code, _ = h.run("check")
			wantHostUpdates(t, output, code, 1, "attention  upgrade-nomad of 20", " did not bring back what it stopped, or its proof failed: run-window finishes it\n")

			// The late run ends, the fault is mended, and the window finishes it.
			h.write("/fake/containers", "[]", 0o644)
			for _, name := range []string{"/fake/fails/start-", "/fake/on/stop-"} {
				if err := os.Remove(h.path(name + test.stopped + ".service")); err != nil {
					t.Fatal(err)
				}
			}
			output, code, log = h.run("run-window")
			wantHostUpdates(t, output, code, 0, "upgrade-nomad of 20", " did not bring back what it stopped; starting what is down\n", "ES is ready\n", " finished the upgrade-nomad of 20")
			h.wantLog(log, "systemctl start containerd", "systemctl start docker", "systemctl start nomad", "nomad_acl placement", "systemctl start es")
			if h.exists(unfinishedNote) || !h.exists(windowRecord) {
				t.Fatal("the window that finished it left the note, or no record")
			}
		})
	}
}

// Nomad's state cannot be copied, or the backup not be completed, for example
// because the disk is full. Both services come back, and the tool waits for ES.
func TestHostUpdatesFailsToCopyNomadsState(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, fault, want string }{
		{"no state", "mv '/opt/nomad/data/server' '/opt/nomad/data/server.away'", "[Errno 2] "},
		{"no manifest", "for backup in '" + nomadBackups + "/'*; do mkdir \"$backup/manifest.json\"; done", "[Errno "},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/on/stop-nomad.service", "#!/bin/bash\n"+strings.ReplaceAll(test.fault, "'/", "'"+h.root+"/")+"\n", 0o755)
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, "the upgrade stops before it changes Nomad: "+test.want, "host updates: refused, nothing was changed but the services below: "+test.want,
				"\nhost updates: this run stopped es: it runs again and is ready\nhost updates: this run stopped nomad: it runs again\n")
			h.wantLog(log, append(append(append([]string{}, updatesHostProof...), nomadArchive), "systemctl stop es", "systemctl stop nomad", "systemctl start nomad", "systemctl start es")...)
			if left, _ := filepath.Glob(h.path(nomadBackups) + "/*"); len(left) != 0 || h.exists(unfinishedNote) {
				t.Fatalf("the upgrade left %v or its note", left)
			}
		})
	}
}

// Nomad writes the end of its state when it stops.
func TestHostUpdatesCopiesNomadsStateOnceItIsStopped(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/on/stop-nomad.service", "#!/bin/bash\necho 'written at the stop' >>'"+h.path("/opt/nomad/data/server/raft/raft.db")+"'\n", 0o755)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	if got := h.read(h.backup() + "/state/server/raft/raft.db"); got != "raft 2.0.0\nwritten at the stop\n" {
		t.Fatalf("the backup holds %q", got)
	}
}

// Only a backup with a manifest was ever complete, so only that one can be
// an upgrade that was cut off.
func TestHostUpdatesIgnoresAnUnfinishedBackup(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write(nomadBackups+"/20260101T000000Z-1.0.0-to-2.0.0/nomad", "half", 0o600)
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "Nomad 2.1.1 runs")
	h.wantLog(log, updatesHostUpgrade...)
}

// The window's own copy has no setup script beside it.
func TestHostUpdatesUpgradeNeedsTheClone(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	clone := h.ownClone()
	if err := os.Remove(filepath.Join(clone, "70_linux_setup.sh")); err != nil {
		t.Fatal(err)
	}
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: ", "70_linux_setup.sh with its nomad_release block is not here; run this from the clone")
	h.wantLog(log)
}

// The window's own copy, which has no pin beside it, still reports the rest.
func TestHostUpdatesCheckWithoutTheClone(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if err := os.Remove(filepath.Join(h.ownClone(), "70_linux_setup.sh")); err != nil {
		t.Fatal(err)
	}
	if output, code, _ := h.run("install-window"); code != 0 {
		t.Fatal(output)
	}
	output, code, log := h.run("check")
	wantHostUpdates(t, output, code, 0, "ok         running: containerd, docker, nomad, es, vault, spire-agent; ES is ready\n", "ok         Nomad 2.0.0 (/usr/bin/nomad)\n", "ok         update window: ")
	h.wantLog(log, "nomad_acl placement")
}

// ES gets its time to become ready, and no more than that.
func TestHostUpdatesWaitsForES(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, onHealth, want string }{
		{"it becomes ready", `[[ $(wc -l <"$looks") -lt 3 ]] || echo '{"status": "healthy", "ready": true}' >"${looks%/*}/health"`, "ES is ready\n"},
		{"it does not", ":", `failed: ES is not ready: {"status": "healthy", "ready": false} 200 (after 4 s)` + "\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/health", `{"status": "healthy", "ready": false}`, 0o644)
			h.write("/fake/on/health", "#!/bin/bash\nlooks='"+h.path("/fake/looks")+"'\necho look >>\"$looks\"\n"+test.onHealth+"\n", 0o755)
			cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.HOST_ROOT = sys.argv[2]
tool.WAIT_SECONDS = 4
try:
    tool.start_es()
except tool.Failed as exc:
    print("failed:", exc)
`, h.tool, h.root)
			cmd.Dir = h.root
			output, err := cmd.CombinedOutput()
			if err != nil || string(output) != test.want {
				t.Fatalf("%v %q, want %q", err, output, test.want)
			}
			if looks := strings.Count(h.read("/fake/looks"), "look"); looks > 8 {
				t.Fatalf("ES was asked %d times in 4 seconds", looks)
			}
		})
	}
}

// The setup installs Nomad before ES, so a host may have no ES to stop.
func TestHostUpdatesOnAHostWithoutES(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for _, name := range []string{"/fake/units/es.service", "/etc/execution-substrate"} {
		if err := os.RemoveAll(h.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	before := h.files()
	h.write("/fake/on/dpkg", "#!/bin/bash\necho 'purge refused' >'"+h.path("/fake/fails/dpkg")+"'\n", 0o755)
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "purge refused", "Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back")
	restart := []string{"systemctl daemon-reload", "systemctl reenable nomad", "systemctl start nomad"}
	h.wantLog(log, append([]string{nomadArchive, "systemctl stop nomad", "dpkg --purge nomad"}, restart...)...)
	if after := h.files(); after != before {
		t.Fatalf("the host has\n%s\nwant\n%s", after, before)
	}
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "the rollback is complete")
	h.wantLog(log, append([]string{"systemctl stop nomad"}, restart...)...)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 0, "restarted docker, restarted nomad\n")
	h.wantLog(log, "systemctl restart docker", "systemctl restart nomad")
}

// Without ES's tokens there is no proof that would notice a Nomad that ends
// just after its start.
func TestHostUpdatesNoticesThatNomadEndsWithoutTokens(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if err := os.Remove(h.path("/etc/execution-substrate/nomad-acl/observer-token")); err != nil {
		t.Fatal(err)
	}
	h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
	h.write("/fake/on/start-nomad.service", "#!/bin/bash\n[[ -e '"+h.path("/usr/bin/nomad")+"' ]] || echo failed >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
	output, code, _ := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "the upgrade failed: Nomad did not keep running\n", "failed: Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back\n")
	if strings.Contains(output, "Nomad 2.1.1 runs") || h.read("/fake/units/nomad.service/ActiveState") != "active\n" {
		t.Fatal(output)
	}
}

// Whatever fails once the old Nomad is replaced, the upgrade puts it back.
func TestHostUpdatesFailedUpgradePutsNomadBack(t *testing.T) {
	t.Parallel()
	onlyNew := func(h *updatesHost, call, text string) {
		// The call fails only while the new Nomad is installed.
		h.write("/fake/on/"+call, "#!/bin/bash\nif [[ -e '"+h.path("/etc/systemd/system/nomad.service")+"' ]]; then echo '"+text+"' >'"+
			h.path("/fake/fails/"+call)+"'; else rm -f '"+h.path("/fake/fails/"+call)+"'; fi\n", 0o755)
	}
	for _, test := range []struct {
		name    string
		prepare func(h *updatesHost)
		want    string
		steps   int
	}{
		{"the purge fails", func(h *updatesHost) { onlyNew(h, "dpkg", "purge refused") }, "purge refused", 6},
		{"no job can be placed", func(h *updatesHost) { onlyNew(h, "nomad_acl-placement", "places nothing") }, "places nothing", 10},
		{"the access control check fails", func(h *updatesHost) { onlyNew(h, "nomad_acl-check", "another token") }, "another token", 11},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			test.prepare(h)
			before := h.files()
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, "the upgrade failed: ", test.want, "host updates: failed: Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back")
			want := append([]string{}, updatesHostUpgrade[:test.steps]...)
			if test.steps > 6 {
				want = append(want, "systemctl stop nomad") // the new one
			}
			h.wantLog(log, append(want, updatesHostRestore...)...)
			wantHostUpdates(t, output, code, 1, "\nhost updates: this run stopped es: it runs again and is ready\nhost updates: this run stopped nomad: it runs again\n")
			if after := h.files(); after != before {
				t.Fatalf("the host has\n%s\nwant\n%s", after, before)
			}
			if result := h.read(h.backup() + "/result"); !strings.HasPrefix(result, "put back: ") || !strings.Contains(result, test.want) {
				t.Fatalf("result %q", result)
			}
			if h.exists(h.backup() + "/new") {
				t.Fatal("the release that did not pass still takes room on the disk")
			}
		})
	}
}

// A Nomad that ends while ES starts has not passed, and an old one that does
// so is no complete rollback. The next window has the note to go by.
func TestHostUpdatesNoticesThatNomadEndsWhileESStarts(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/on/start-es.service", "#!/bin/bash\necho failed >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
	const ends = "Nomad 2.0.0 is back; Nomad did not keep running\nhost updates: this run stopped es: it runs again and is ready\n"
	output, code, _ := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "the upgrade failed: Nomad did not keep running\n", "failed: Nomad 2.1.1 did not pass, and "+ends+
		"host updates: this run stopped nomad: it is failed; start it with: sudo systemctl start nomad\n")
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 1, "failed: "+ends)
	output, code, _ = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "finished the rollback-nomad of ", ", but nomad is failed; start it with: ")
	if !h.exists(unfinishedNote) {
		t.Fatal("the note is gone")
	}
	_ = os.Remove(h.path("/fake/on/start-es.service"))
	output, code, _ = h.run("run-window")
	wantHostUpdates(t, output, code, 0, "finished the rollback-nomad of ")
	if h.exists(unfinishedNote) {
		t.Fatal("the note is still there")
	}

	// The same for an upgrade that ends before it changes anything.
	h = newUpdatesHost(t)
	h.write("/fake/on/start-es.service", "#!/bin/bash\necho failed >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
	h.write("/fake/on/stop-nomad.service", "#!/bin/bash\necho deactivating >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
	output, code, _ = h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed but the services below: nomad did not stop; then nomad did not keep running\n")
	if !h.exists(unfinishedNote) {
		t.Fatal("the note is gone")
	}
}

// If the old Nomad cannot be put back at once, the output names the command
// that does it, and no later upgrade or window starts from the broken state.
func TestHostUpdatesFailedRollbackCanBeRepeated(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	before := h.files()
	h.write("/fake/on/dpkg", "#!/bin/bash\necho 'port in use' >'"+h.path("/fake/fails/start-nomad.service")+"'\n", 0o755)
	output, code, _ := h.run("upgrade-nomad")
	command := "rollback-nomad --backup-dir " + h.backup()
	wantHostUpdates(t, output, code, 1, "\nhost updates: failed: putting the Nomad of "+h.backup()+" back failed: /usr/bin/systemctl start nomad failed: port in use. Repeat it: "+command+
		// Not how to start them: only the rollback is right now.
		"\nhost updates: this run stopped es: it is inactive\nhost updates: this run stopped nomad: it is inactive\n")
	if h.exists(h.backup() + "/result") {
		t.Fatal("the cut-off upgrade has a result")
	}
	for refused, advice := range map[string]string{"upgrade-nomad": "an earlier upgrade was cut off; run ", "run-window": "an upgrade was cut off; run "} {
		output, code, log := h.run(refused)
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+advice+command)
		h.wantLog(log)
	}
	output, code, _ = h.run("check")
	wantHostUpdates(t, output, code, 1, "attention  an upgrade or its rollback was cut off, or one runs now: "+command+"\nattention  upgrade-nomad of 20",
		" did not bring back what it stopped, or its proof failed: that rollback finishes it\nattention  nomad is inactive\nattention  es is inactive\n")
	// A rollback that is itself cut off, here by the same fault, is known too.
	for range 2 {
		output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
		wantHostUpdates(t, output, code, 1, " back failed: /usr/bin/systemctl start nomad failed: port in use. Repeat it: "+command)
		if strings.Contains(output, "this run stopped") {
			t.Fatalf("ES and Nomad were down before: %s", output)
		}
	}
	_ = os.Remove(h.path("/fake/fails/start-nomad.service"))
	// The upgrade may have been killed while dpkg removed the package's files.
	if err := os.RemoveAll(h.path("/etc/nomad.d")); err != nil {
		t.Fatal(err)
	}
	output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
	// ES ran before the upgrade, which stopped it.
	wantHostUpdates(t, output, code, 0, "ES is ready", "the rollback is complete")
	h.wantLog(log, updatesHostRestore...)
	if after := h.files(); after != before {
		t.Fatalf("the host has\n%s\nwant\n%s", after, before)
	}
	// And one of a finished upgrade's backup.
	h.write("/fake/fails/start-nomad.service", "port in use", 0o644)
	if output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup()); code == 0 {
		t.Fatal(output)
	}
	output, code, _ = h.run("check")
	wantHostUpdates(t, output, code, 1, "attention  an upgrade or its rollback was cut off, or one runs now: "+command)
}

// The old Nomad runs again, but the proof fails for a reason that a rollback
// does not mend. The host is as it was, ES included, the output says both,
// and nothing asks for the same rollback again.
func TestHostUpdatesOldNomadIsBackButTheProofFails(t *testing.T) {
	t.Parallel()
	tokens := "/etc/execution-substrate/nomad-acl/"
	const newTokens = "Nomad's tokens were made after this backup, so it does not know them: make new ones with scripts/nomad_acl_setup.sh rotate"
	for _, test := range []struct{ name, fault, want string }{
		{"placement", "nomad_acl-placement", "Nomad 2.0.0 is back; ES's jobs cannot be placed on it: /usr/bin/python3 -I -B failed: HTTP 403\n"},
		{"Nomad ends again", "nomad", "Nomad did not keep running; ES's jobs cannot be placed on it: /usr/bin/python3 -I -B failed: HTTP 403"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			// The fault comes with the upgrade and stays.
			h.write("/fake/on/dpkg", "#!/bin/bash\necho 'HTTP 403' >'"+h.path("/fake/fails/nomad_acl-placement")+"'\n", 0o755)
			if test.fault == "nomad" {
				h.write("/fake/on/nomad_acl-placement", "#!/bin/bash\n[[ ! -e '"+h.path("/fake/fails/nomad_acl-placement")+"' ]] || echo failed >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
			}
			before := h.files()
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, test.want)
			if strings.Contains(output, newTokens) {
				t.Fatalf("the tokens are older than the backup: %s", output)
			}
			if test.fault == "nomad" {
				if h.exists(h.backup()+"/result") || log[len(log)-1] != "nomad_acl placement" {
					t.Fatalf("a Nomad that ended counts as back: %s", strings.Join(log, "\n"))
				}
				return
			}
			if want := "systemctl start es"; log[len(log)-1] != want || strings.Contains(output, "rollback-nomad") || !strings.HasPrefix(h.read(h.backup()+"/result"), "put back: ") {
				t.Fatalf("the upgrade ended with %s and the result %q: %s", log[len(log)-1], h.read(h.backup()+"/result"), output)
			}
			if after := strings.Replace(h.files(), "-rw------- "+fmt.Sprintf("%d:%d", os.Getuid(), h.group(unfinishedNote))+" "+unfinishedNote+fmt.Sprintf(" %q\n", h.read(unfinishedNote)), "", 1); after != before {
				t.Fatalf("the host has\n%s\nwant\n%s", after, before)
			}
			output, code, _ = h.run("check")
			wantHostUpdates(t, output, code, 1, "attention  upgrade-nomad of 20")
			if strings.Contains(output, "rollback") {
				t.Fatal(output)
			}
			// The window does not call that a success until it is mended, and
			// it stops nothing to look.
			for range 2 {
				output, code, log = h.run("run-window")
				wantHostUpdates(t, output, code, 1, "failed: /usr/bin/python3 -I -B failed: HTTP 403")
				h.wantLog(log, "systemctl start containerd", "systemctl start docker", "systemctl start nomad", "nomad_acl placement", "systemctl start es")
				if h.exists(windowRecord) || !h.exists(unfinishedNote) {
					t.Fatal("a window whose proof failed counts as a success")
				}
			}
			_ = os.Remove(h.path("/fake/fails/nomad_acl-placement"))
			output, code, _ = h.run("run-window")
			wantHostUpdates(t, output, code, 0, " finished the upgrade-nomad of 20")
			if h.exists(unfinishedNote) {
				t.Fatal("the window left the note")
			}
		})
	}

	// The tokens were rotated since the upgrade, so the older state lacks them.
	for _, token := range []string{"es-token", "observer-token"} {
		t.Run(token+" is newer than the backup", func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			if output, code, _ := h.run("upgrade-nomad"); code != 0 {
				t.Fatal(output)
			}
			h.write(tokens+token, h.read(tokens+"observer-token"), 0o400)
			later := time.Now().Add(time.Minute)
			if err := os.Chtimes(h.path(tokens+token), later, later); err != nil {
				t.Fatal(err)
			}
			h.write("/fake/fails/nomad_acl-placement", "HTTP 403", 0o644)
			output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
			wantHostUpdates(t, output, code, 1, "host updates: failed: Nomad 2.0.0 is back; ES's jobs cannot be placed on it: /usr/bin/python3 -I -B failed: HTTP 403; "+newTokens,
				"\nhost updates: this run stopped es: it runs again and is ready\n")
			h.wantLog(log, append([]string{"systemctl stop es", "systemctl stop nomad"}, updatesHostRestore...)...)
			if got := h.read(h.backup() + "/result"); got != "put back by rollback-nomad\n" || strings.Contains(output, "the rollback is complete") || !strings.HasPrefix(h.read(unfinishedNote), `{"command": "rollback-nomad", `) {
				t.Fatalf("result %q", got)
			}
		})
	}
}

// ES does not become ready: the output says so, and ES stays started.
func TestHostUpdatesOldNomadIsBackButESIsNotReady(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/on/dpkg", "#!/bin/bash\necho '{\"status\": \"healthy\", \"ready\": false}' >'"+h.path("/fake/health")+"'\n", 0o755)
	output, code, _ := h.runBriefly("upgrade-nomad")
	const notReady = `ES is not ready: {"status": "healthy", "ready": false} 200`
	wantHostUpdates(t, output, code, 1, "the upgrade failed: "+notReady+" (after 1 s)\n",
		"host updates: failed: Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back; "+notReady+" (after 1 s)\n",
		"host updates: this run stopped es: it runs again, but "+notReady+"\n")
	if !h.exists(unfinishedNote) || !strings.HasPrefix(h.read(h.backup()+"/result"), "put back: ") {
		t.Fatal("the end of the upgrade is not on record")
	}
}

// A rollback changes nothing before it has found the whole backup as the
// upgrade wrote it.
func TestHostUpdatesRefusesADamagedBackup(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]func(h *updatesHost, backup string){
		"nomad": func(h *updatesHost, backup string) { h.write(backup+"/nomad", "", 0o755) },
		"nomad.d/tls, nomad.d/tls/server-key.pem": func(h *updatesHost, backup string) { _ = os.RemoveAll(h.path(backup + "/nomad.d/tls")) },
		"nomad.service": func(h *updatesHost, backup string) { _ = os.Remove(h.path(backup + "/nomad.service")) },
		"state/client/link": func(h *updatesHost, backup string) {
			_ = os.Remove(h.path(backup + "/state/client/link"))
			_ = os.Symlink("x", h.path(backup+"/state/client/link"))
		},
		"state/client/empty\n": func(h *updatesHost, backup string) { _ = os.Remove(h.path(backup + "/state/client/empty")) },
		"state/server/more":    func(h *updatesHost, backup string) { h.write(backup+"/state/server/more", "", 0o600) },
		"state/server/raft/raft.db\n": func(h *updatesHost, backup string) {
			h.write(backup+"/state/server/raft/raft.db", "raft 2.0.1\n", 0o600)
		},
		"an empty manifest": func(h *updatesHost, backup string) { h.write(backup+"/manifest.json", "", 0o600) },
		"half a manifest": func(h *updatesHost, backup string) {
			h.write(backup+"/manifest.json", h.read(backup + "/manifest.json")[:200], 0o600)
		},
		"another manifest": func(h *updatesHost, backup string) { h.write(backup+"/manifest.json", "[1]", 0o600) },
		"a manifest that does not say what it moved": func(h *updatesHost, backup string) {
			h.write(backup+"/manifest.json", strings.Replace(h.read(backup+"/manifest.json"), `"from"`, `"form"`, 1), 0o600)
		},
		"a manifest that lists nothing": func(h *updatesHost, backup string) {
			// All of it is gone, and the manifest lists nothing.
			for _, part := range []string{"nomad", "nomad.service", "nomad.d", "state"} {
				_ = os.RemoveAll(h.path(backup + "/" + part))
			}
			h.write(backup+"/manifest.json", regexp.MustCompile(`(?s)"contents": \{.*?\}`).ReplaceAllString(h.read(backup+"/manifest.json"), `"contents": {}`), 0o600)
		},
	} {
		t.Run(strings.TrimSpace(name), func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			if err := os.Mkdir(h.path("/opt/nomad/data/client/empty"), 0o700); err != nil {
				t.Fatal(err)
			}
			if output, code, _ := h.run("upgrade-nomad"); code != 0 {
				t.Fatal(output)
			}
			damage(h, h.backup())
			before := h.files()
			want := "manifest does not match " + strings.TrimSpace(name)
			if strings.Contains(name, "manifest") {
				want = "manifest.json does not say what it should hold"
			}
			output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
			wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+h.backup()+" is damaged, so it cannot be put back: its "+want+". Use another backup, and move this one out of "+nomadBackups+" once Nomad runs as it should\n")
			h.wantLog(log)
			if after := h.files(); after != before || h.read(h.backup()+"/result") != "upgraded\n" {
				t.Fatalf("the refused rollback changed the host from\n%s\nto\n%s", before, after)
			}
		})
	}
}

// What it writes can be a key, and the folder can be one that another account
// could write in until a moment ago.
func TestHostUpdatesWritesAFileThatNobodyElseCanReach(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
os.umask(0)
target, new = sys.argv[2] + "/key", sys.argv[2] + "/key.execution-substrate-new"
fchmod, unlink = os.fchmod, os.unlink
def watched(fd, mode):
    print("until then", oct(os.fstat(fd).st_mode & 0o7777))
    fchmod(fd, mode)
os.fchmod = watched
tool.put(target, b"key", 0o644)
print("then", oct(os.stat(target).st_mode & 0o7777))
def planted(path):
    unlink(path)
    os.symlink(sys.argv[2] + "/elsewhere", path)
os.unlink = planted
open(new, "w").close()
try:
    tool.put(target, b"secret", 0o644)
except FileExistsError:
    print("a planted link is refused")
print(os.listdir(sys.argv[2]).count("elsewhere"), open(target).read())
`, repoPath(hostUpdatesTool), folder)
	cmd.Dir = folder
	output, err := cmd.CombinedOutput()
	if want := "until then 0o600\nthen 0o644\na planted link is refused\n0 key\n"; err != nil || string(output) != want {
		t.Fatalf("%v %s, want %s", err, output, want)
	}
}

// A power cut keeps what is on the disk. So a backup is complete only once it
// is there, and an upgrade counts as ended only once its changes are.
func TestHostUpdatesWritesInAnOrderThatAPowerCutCannotBreak(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
steps, names = [], {}
def watch(module, name, text):
    real = getattr(module, name)
    def call(*args, **kwargs):
        result = real(*args, **kwargs)
        steps.append(text(*args))
        return result
    setattr(module, name, call)
short = lambda path: path.replace(sys.argv[2], "").replace(tool.BACKUPS, "B").replace(B(), "B")
def B():
    found = os.listdir(tool.host(tool.BACKUPS)) if os.path.isdir(tool.host(tool.BACKUPS)) else []
    return "B/" + found[0] if found else "B"
watch(os, "sync", lambda: "sync")
watch(os, "fsync", lambda fd: "fsync " + short(os.readlink("/proc/self/fd/%d" % fd) if os.path.isdir("/proc/self/fd") else "?") + (" before its data" if os.fstat(fd).st_size == 0 else ""))
watch(os, "rename", lambda source, target: "rename " + short(target))
watch(os, "unlink", lambda path: "unlink " + short(path))
watch(tool, "copy", lambda source, target, within=None: "" if within else "copy " + short(target))
watch(tool, "systemctl", lambda *args, **kwargs: "systemctl " + " ".join(args) if args[0] != "show" else "")
code = tool.main(["--host-root", sys.argv[2], *sys.argv[3:]])
for step in steps:
    if step: print(step)
sys.exit(code)
`, h.tool, h.root)
	cmd.Dir = h.root
	upgrade := append(append([]string{}, cmd.Args...), "upgrade-nomad")
	cmd.Args = upgrade
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	inOrder := func(output string, steps ...string) {
		t.Helper()
		rest := output
		for _, step := range steps {
			_, after, found := strings.Cut(rest, "\n"+step)
			if !found {
				t.Fatalf("%q is missing or too early in\n%s", step, output)
			}
			rest = "\n" + after
		}
	}
	note := "/var/lib/execution-substrate-update-window"
	text := string(output)
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		text = strings.ReplaceAll(text, "fsync ?", "") // macOS: only the order of the rest
		inOrder(text, "systemctl stop es", "copy B/state/server\n", "sync\n", "rename B/manifest.json\n", "rename /usr/local/bin/nomad\n", "sync\n", "rename B/result\n", "unlink "+note+"/unfinished\n")
		return
	}
	inOrder(text, "fsync "+note+"/unfinished.execution-substrate-new\n", "rename "+note+"/unfinished\n", "fsync "+note+"\n", "systemctl stop es",
		"copy B/state/server\n", "sync\n", "fsync B/manifest.json.execution-substrate-new\n", "rename B/manifest.json\n", "fsync B\n",
		"rename /usr/local/bin/nomad\n", "systemctl start es\n", "sync\n", "rename B/result\n", "fsync B\n", "unlink "+note+"/unfinished\n", "fsync "+note+"\n")
	if between := text[strings.LastIndex(text, "\ncopy B/"):strings.Index(text, "\nrename B/manifest.json\n")]; !strings.Contains(between, "\nsync\n") {
		t.Fatalf("the backup was not on the disk before its manifest:\n%s", text)
	}
	rollback := exec.Command(upgrade[0], append(append([]string{}, upgrade[1:len(upgrade)-1]...), "rollback-nomad", "--backup-dir", h.backup())...)
	rollback.Dir = h.root
	if output, err = rollback.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	inOrder(string(output), "systemctl stop es", "unlink B/result\n", "fsync B\n", "systemctl stop nomad", "copy /opt/nomad/data/server\n",
		"rename /usr/bin/nomad\n", "rename /usr/lib/systemd/system/nomad.service\n", "unlink /etc/systemd/system/nomad.service\n", "unlink /usr/local/bin/nomad\n",
		"systemctl start es\n", "sync\n", "rename B/result\n")
}

// ES is pinned to Nomad's certificate, so a rollback leaves the TLS files of
// the host alone, and brings back one that is missing.
func TestHostUpdatesRollbackKeepsNomadsTLSFiles(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/etc/nomad.d/tls/ca.pem", "ca\n", 0o644)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	h.write("/etc/nomad.d/tls/server-key.pem", "a newer key\n", 0o600)
	h.write("/etc/nomad.d/nomad.hcl", "a setting of the newer Nomad\n", 0o640)
	_ = os.Remove(h.path("/etc/nomad.d/tls/ca.pem"))
	if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 {
		t.Fatal(output)
	}
	if key, ca, hcl := h.read("/etc/nomad.d/tls/server-key.pem"), h.read("/etc/nomad.d/tls/ca.pem"), h.read("/etc/nomad.d/nomad.hcl"); key != "a newer key\n" || ca != "ca\n" || hcl != "data_dir = \"/opt/nomad/data\"\n" {
		t.Fatalf("after the rollback the key is %q, the CA %q and the configuration %q", key, ca, hcl)
	}
}

// What someone put into Nomad's configuration after the upgrade stays, and the
// old Nomad may not understand it. The output names it before that can matter.
func TestHostUpdatesRollbackNamesWhatWasAdded(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	h.write("/etc/nomad.d/later/more\n.hcl", "new_block {}\n", 0o644)
	h.write("/etc/nomad.d/tls/later.pem", "", 0o644)
	const added = "/etc/nomad.d/later, '/etc/nomad.d/later/more\\n.hcl', /etc/nomad.d/tls/later.pem came after this backup, and Nomad 2.0.0 may not understand it"
	const stays = "/etc/nomad.d/later came after this backup, and it stays\n'/etc/nomad.d/later/more\\n.hcl' came after this backup, and it stays\n/etc/nomad.d/tls/later.pem came after this backup, and it stays\n"
	h.write("/fake/fails/start-nomad.service", "bad configuration", 0o644)
	output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 1, stays, "back failed: /usr/bin/systemctl start nomad failed: bad configuration; "+added+". Repeat it: ")
	_ = os.Remove(h.path("/fake/fails/start-nomad.service"))
	h.write("/fake/on/start-nomad.service", "#!/bin/bash\necho failed >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 1, stays, "back failed: Nomad did not keep running; "+added)
	_ = os.Remove(h.path("/fake/on/start-nomad.service"))
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, stays, "the rollback is complete")
	if h.read("/etc/nomad.d/later/more\n.hcl") != "new_block {}\n" {
		t.Fatal("the rollback changed what was added")
	}
}

// Nomad's configuration holds files and folders only, as the setup made it. A
// rollback refuses anything else that it finds, as the upgrade does, and
// changes nothing. What comes there later goes.
func TestHostUpdatesTakesNoLinkInNomadsFolders(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	h.write("/home/alice/z.hcl", "name = \"theirs\"\n", 0o666)
	for _, test := range []struct{ link, want string }{
		{"/etc/nomad.d/z.hcl", "/etc/nomad.d/z.hcl is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it\n"},
		{"/opt/nomad/data", "/opt/nomad/data is not a folder, and root uses it; put the folder itself there\n"},
		{"/opt/nomad/data/client", "/opt/nomad/data/client is not a folder, and root uses it; put the folder itself there\n"},
	} {
		_ = os.Rename(h.path(test.link), h.path("/away"))
		if err := os.Symlink(h.path("/home/alice/z.hcl"), h.path(test.link)); err != nil {
			t.Fatal(err)
		}
		output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
		wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: "+test.want)
		h.wantLog(log)
		_ = os.Remove(h.path(test.link))
		_ = os.Rename(h.path("/away"), h.path(test.link))
	}

	h = newUpdatesHost(t)
	h.write("/home/alice/z.hcl", "name = \"theirs\"\n", 0o666)
	h.write("/fake/on/stop-nomad.service", "#!/bin/bash\nln -s '"+h.path("/home/alice/z.hcl")+"' '"+h.path("/etc/nomad.d/z.hcl")+"'\nmkfifo '"+h.path("/etc/nomad.d/tls/pipe")+"'\n", 0o755)
	output, code, _ := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "\n/etc/nomad.d/tls/pipe is not a file or a folder, and root uses it; it is removed\n",
		"\n/etc/nomad.d/z.hcl is not a file or a folder, and root uses it; it is removed\n")
	if h.exists("/etc/nomad.d/z.hcl") || h.exists("/etc/nomad.d/tls/pipe") || h.read("/home/alice/z.hcl") != "name = \"theirs\"\n" {
		t.Fatal("the link or the pipe is still there, or the upgrade wrote through the link")
	}

	// The data folder, swapped for a link: what it leads to stays as it is.
	h = newUpdatesHost(t)
	if err := os.MkdirAll(h.path("/home/alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write("/fake/on/dpkg", "#!/bin/bash\nmkdir -m 755 '"+h.path("/home/alice/theirs")+"'\nmv '"+h.path("/opt/nomad/data")+"' '"+h.path("/home/alice/away")+"'\nln -s '"+h.path("/home/alice/theirs")+"' '"+h.path("/opt/nomad/data")+"'\n", 0o755)
	output, code, _ = h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "the upgrade failed: ", "back failed: ")
	if info, err := os.Stat(h.path("/home/alice/theirs")); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("the upgrade changed what the link leads to: %v %v", info, err)
	}
}

// A run that was killed while it wrote a file left the half of it, and someone
// may have put anything at that name. A rollback, the first one, clears it.
func TestHostUpdatesRollbackClearsWhatAKilledRunLeft(t *testing.T) {
	t.Parallel()
	for name, leave := range map[string]func(path string) error{
		"a file":   func(path string) error { return os.WriteFile(path, []byte("half"), 0o600) },
		"a folder": func(path string) error { return os.MkdirAll(filepath.Join(path, "sub"), 0o755) },
		"a link":   func(path string) error { return os.Symlink(t.TempDir(), path) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			before := h.files()
			// The backup has this one.
			h.write("/etc/nomad.d/nomad.env.execution-substrate-new", "half", 0o600)
			if output, code, _ := h.run("upgrade-nomad"); code != 0 || h.exists("/etc/nomad.d/nomad.env.execution-substrate-new") {
				t.Fatal(output)
			}
			paths := []string{"/etc/nomad.d/nomad.hcl", "/etc/nomad.d/gone.hcl", "/etc/nomad.d/tls/server-key.pem", "/usr/bin/nomad", "/usr/local/bin/nomad",
				"/usr/lib/systemd/system/nomad.service", "/etc/systemd/system/nomad.service", unfinishedNote}
			if name == "a link" {
				// It refuses links in Nomad's configuration, also this one.
				paths = paths[3:]
			}
			for _, path := range paths {
				_ = os.MkdirAll(filepath.Dir(h.path(path)), 0o755)
				if err := leave(h.path(path) + ".execution-substrate-new"); err != nil {
					t.Fatal(err)
				}
			}
			// Half a program can have the size and the time of the whole one.
			h.write("/usr/bin/nomad", strings.Repeat("x", len(updatesHostNomad("2.0.0"))), 0o755)
			whole, err := os.Stat(h.path(h.backup() + "/nomad"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(h.path("/usr/bin/nomad"), whole.ModTime(), whole.ModTime()); err != nil {
				t.Fatal(err)
			}
			output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup())
			wantHostUpdates(t, output, code, 0, "the rollback is complete")
			if after := h.files(); after != before {
				t.Fatalf("the host has\n%s\nwant\n%s", after, before)
			}
		})
	}
}

// A Nomad that does not answer cannot say whether a run is in progress. The
// refusal of a rollback names the way on, which then works.
func TestHostUpdatesRollbackFromANomadThatHangs(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	h.write("/fake/allocations", "no answer", 0o644)
	output, code, log := h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: it is unknown whether a run is finished, because Nomad did not say: its list of ES's allocations is 'no answer'. If Nomad does not answer, stop it and run this again: sudo systemctl stop nomad\n")
	h.wantLog(log)
	// Docker is asked first, and to stop Nomad would not help it.
	h.write("/fake/fails/containers", "no Docker", 0o644)
	output, _, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, 1, 1, "refused, nothing was changed: it is unknown whether a run is finished, because Docker did not say: /usr/bin/curl -q --noproxy failed: []no Docker. If Docker does not answer, restart it, which can end a run, and run this again: sudo systemctl restart docker\n")
	_ = os.Remove(h.path("/fake/fails/containers"))
	h.write("/fake/units/nomad.service/ActiveState", "inactive\n", 0o644)
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "the rollback is complete")
}

// Once ES is stopped, a signal (a closed terminal, a stopped unit, Ctrl-C)
// does not leave the host halfway.
// Before ES is stopped an interrupt ends the upgrade, which clears up.
func TestHostUpdatesUpgradeEndsAtAnInterruptOfTheDownload(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ signal, before string }{{"INT", "SIG_DFL"}, {"TERM", "SIG_DFL"}, {"HUP", "SIG_DFL"}, {"HUP", "SIG_IGN"}} {
		t.Run(test.signal+" "+test.before, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/on/curl", "#!/bin/bash\nwhile [[ ! -s '"+h.path("/fake/tool-pid")+"' ]]; do sleep 0.05; done\nkill -"+test.signal+" \"$(cat '"+h.path("/fake/tool-pid")+"')\"\nsleep 0.2\n", 0o755)
			// A shell starts its background jobs, a test run among them, with
			// SIGINT ignored, and nohup a program with SIGHUP ignored. The tool
			// inherits that.
			direct := h.command("upgrade-nomad")
			cmd := exec.Command("python3", append([]string{"-I", "-c", "import os, signal, sys\nsignal.signal(signal.SIG" + test.signal + ", signal." + test.before + ")\nos.execvp(sys.argv[1], sys.argv[1:])"}, direct.Args...)...)
			cmd.Dir = direct.Dir
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			h.write("/fake/tool-pid", fmt.Sprint(cmd.Process.Pid), 0o644)
			_ = cmd.Wait()
			if test.before == "SIG_IGN" {
				wantHostUpdates(t, output.String(), cmd.ProcessState.ExitCode(), 0, "Nomad 2.1.1 runs")
				return
			}
			wantHostUpdates(t, output.String(), cmd.ProcessState.ExitCode(), 1, "host updates: refused, nothing was changed: KeyboardInterrupt\n")
			h.wantLog(h.log(), append(append([]string{}, updatesHostProof...), nomadArchive)...)
			if left, _ := filepath.Glob(h.path(nomadBackups) + "/*"); len(left) != 0 {
				t.Fatalf("the interrupted upgrade left %v", left)
			}
		})
	}
}

func TestHostUpdatesFinishesTheUpgradeAfterASignal(t *testing.T) {
	t.Parallel()
	for _, signal := range []string{"TERM", "HUP", "INT"} {
		t.Run(signal, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/on/stop-nomad.service", "#!/bin/bash\nwhile [[ ! -s '"+h.path("/fake/tool-pid")+"' ]]; do sleep 0.05; done\nkill -"+signal+
				" \"$(cat '"+h.path("/fake/tool-pid")+"')\"\nsleep 0.2\n", 0o755)
			cmd := h.command("upgrade-nomad")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			h.write("/fake/tool-pid", fmt.Sprint(cmd.Process.Pid), 0o644)
			if err := cmd.Wait(); err != nil {
				t.Fatalf("SIG%s ended the upgrade: %v %s", signal, err, output.String())
			}
			h.wantLog(h.log(), updatesHostUpgrade...)
		})
	}
}

// systemd calls a service "failed" when it ended with an error after the stop.
// It has stopped all the same.
func TestHostUpdatesUpgradeAcceptsAServiceThatEndsWithAnError(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/on/stop-es.service", "#!/bin/bash\necho failed >'"+h.path("/fake/units/es.service/ActiveState")+"'\n", 0o755)
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "Nomad 2.1.1 runs")
	h.wantLog(log, updatesHostUpgrade...)
}

// A lost terminal or ssh connection is no reason to stop halfway, or to
// report a failure.
func TestHostUpdatesFinishesTheUpgradeWithoutATerminal(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	cmd := h.command("upgrade-nomad")
	cmd.Stdout, cmd.Stderr = writer, writer
	if err := cmd.Run(); err != nil {
		t.Fatalf("the upgrade ended with %v", err)
	}
	h.wantLog(h.log(), updatesHostUpgrade...)
}

func TestHostUpdatesTakesTheRemoteAlphaLock(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	lock := hostUpdatesLock
	h.write(lock, "", 0o600)
	held, err := os.OpenFile(h.path(lock), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	// While an upgrade runs, its backup looks like that of one that was cut off.
	h.write(nomadBackups+"/x/manifest.json", "{}", 0o600)
	// Shared with another holder it would keep nobody out.
	for _, how := range []int{syscall.LOCK_EX, syscall.LOCK_SH} {
		if err := syscall.Flock(int(held.Fd()), how); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"upgrade-nomad"}, {"rollback-nomad", "--backup-dir", nomadBackups + "/x"}, {"run-window"}, {"install-window"}, {"remove-window"}, {"take-back"}} {
			output, code, log := h.run(args...)
			wantHostUpdates(t, output, code, 1, "refused, nothing was changed: another run of this tool, of the user identity helper (", "holds "+lock+". Run this again once it has finished (fuser -v "+lock)
			h.wantLog(log)
		}
	}
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(h.path(nomadBackups)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.path(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	output, code, _ := h.run("run-window")
	wantHostUpdates(t, output, code, 1, "is not a file that only root can open")
	if err := os.Remove(h.path(lock)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(h.path(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	output, code, _ = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "is not a file that only root can open")
	if err := os.Remove(h.path(lock)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(h.path(lock), 0o700); err != nil {
		t.Fatal(err)
	}
	output, code, _ = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: cannot open "+lock+": ")
}

// windowFiles are all the files the update window installs.
func windowFiles(t *testing.T) map[string]string {
	managed := "Managed by scripts/remote_alpha_host_updates.sh install-window (Execution Substrate)."
	return map[string]string{
		needrestartFile: "# " + managed + `
# Ubuntu's needrestart restarts services after each daily update. These it
# leaves running: the update window restarts the ones that need it.
foreach my $unit (qw(containerd docker nomad es ags ars egs vault spire-server spire-agent)) {
    $nrconf{override_rc}->{qr(^\Q$unit\E\.service$)} = 0;
}
`,
		aptFile: "// " + managed + `
APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
`,
		dailyHoldFile: "// " + managed + `
// Only the daily run reads this file (APT_CONFIG in its unit). These packages
// restart the container runtime when they are upgraded; the update window
// installs them.
Unattended-Upgrade::Package-Blacklist { "^containerd$"; "^docker\.io$"; };
`,
		dailyDropIn: "# " + managed + "\n[Service]\nEnvironment=APT_CONFIG=" + dailyHoldFile + "\n",
		windowLibexec + "/remote_alpha_host_updates.py": mustRead(t, repoPath(hostUpdatesTool)),
		windowLibexec + "/nomad_acl.py":                 mustRead(t, repoPath("scripts/internal/nomad_acl.py")),
		windowUnit + ".service": "# " + managed + `
[Unit]
Description=Execution Substrate update window: restarts that updates need
Wants=network-online.target
After=network-online.target containerd.service docker.service nomad.service es.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B ` + windowLibexec + `/remote_alpha_host_updates.py run-window
StateDirectory=execution-substrate-update-window
# Longer than the time limits of all its steps together.
TimeoutStartSec=2h
TimeoutStopSec=5min
`,
		windowUnit + ".timer": "# " + managed + `
[Unit]
Description=Execution Substrate update window, Sundays 04:00 and 05:00

[Timer]
OnCalendar=Sun *-*-* 04,05:00:00
Persistent=true

[Install]
WantedBy=timers.target
`,
	}
}

func TestHostUpdatesInstallAndRemoveWindow(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for _, missing := range []string{"needrestart", "unattended-upgrades"} {
		version := h.read("/fake/packages/" + missing)
		_ = os.Remove(h.path("/fake/packages/" + missing))
		output, code, log := h.run("install-window")
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: install "+missing+" first")
		h.wantLog(log)
		h.write("/fake/packages/"+missing, version, 0o644)
	}
	before := h.files()
	// systemd knows the files that are there at its last reload.
	h.write("/fake/on/daemon-reload", "#!/bin/bash\nls '"+h.path(dailyDropIn)+"' '"+h.path(windowUnit+".timer")+"' 2>/dev/null | wc -l | tr -d ' ' >'"+h.path("/fake/files-read")+"'\n", 0o755)
	for again := range 2 {
		// systemd remembers when an earlier installation's timer last ran, and
		// would run the window at once to catch up.
		h.write(windowStamp, "", 0o644)
		// What a run that was cut off in the middle of a file left.
		h.write(aptFile+".execution-substrate-new", "half", 0o600)
		output, code, log := h.run("install-window")
		wantHostUpdates(t, output, code, 0, "the update window is installed")
		if strings.Contains(output, "attention") {
			t.Fatal(output)
		}
		h.wantLog(log, "systemctl daemon-reload", "systemctl enable --now execution-substrate-update-window.timer")
		if loaded := h.read("/fake/files-read"); loaded != "2\n" {
			t.Fatalf("systemd was told to read the files when %s were there", loaded)
		}
		if installed := again == 1; h.exists(windowStamp) != installed {
			t.Fatalf("installed before: %v; the timer's own time is still there: %v", installed, !installed)
		}
	}
	old := map[string]bool{fmt.Sprintf("-rw-r--r-- %d:%d %s \"\"", os.Getuid(), h.group(windowStamp), windowStamp): true}
	for _, line := range strings.Split(before, "\n") {
		old[line] = true
	}
	var added []string
	for _, line := range strings.Split(h.files(), "\n") {
		if !old[line] {
			added = append(added, line)
		}
	}
	var want []string
	for name, text := range windowFiles(t) {
		want = append(want, fmt.Sprintf("-rw-r--r-- %d:%d %s %q", os.Getuid(), os.Getgid(), name, text))
	}
	sort.Strings(want)
	if strings.Join(added, "\n") != strings.Join(want, "\n") {
		t.Fatalf("install-window wrote\n%s\nwant\n%s", strings.Join(added, "\n"), strings.Join(want, "\n"))
	}
	h.write("/fake/apt-config", "APT::Periodic::Enable \"0\";\n", 0o644)
	output, code, _ := h.run("install-window")
	wantHostUpdates(t, output, code, 0, `attention: the daily security updates are off: APT::Periodic::Enable is "0", APT::Periodic::Update-Package-Lists is "0", APT::Periodic::Unattended-Upgrade is "0"`)

	for turn := range 2 { // the second time there is no such timer
		output, code, log := h.run("remove-window")
		wantHostUpdates(t, output, code, 0, "the update window is removed")
		h.wantLog(log, "systemctl disable --now execution-substrate-update-window.timer", "systemctl daemon-reload")
		if after := h.files(); after != before {
			t.Fatalf("remove-window left\n%s\nwant\n%s", after, before)
		}
		if loaded := h.read("/fake/files-read"); loaded != "0\n" {
			t.Fatalf("systemd was told to read the files when %s were still there", loaded)
		}
		if turn == 0 && h.read("/fake/units/execution-substrate-update-window.timer/ActiveState") != "inactive\n" {
			t.Fatal("remove-window left the timer running")
		}
		if err := os.RemoveAll(h.path("/fake/units/execution-substrate-update-window.timer")); err != nil {
			t.Fatal(err)
		}
	}
}

// The window's program runs as root, so nobody else may be able to replace
// it, or a folder on the way to it.
func TestHostUpdatesInstallsTheWindowOnlyWhereRootAloneCanWrite(t *testing.T) {
	t.Parallel()
	for _, folder := range []string{"/usr/local", "/usr/local/libexec", windowLibexec} {
		for _, mode := range []os.FileMode{0o775, 0o757, 0} {
			t.Run(fmt.Sprintf("%s %o", folder, mode), func(t *testing.T) {
				t.Parallel()
				h := newUpdatesHost(t)
				if err := os.MkdirAll(h.path(windowLibexec), 0o755); err != nil {
					t.Fatal(err)
				}
				if mode != 0 {
					if err := os.Chmod(h.path(folder), mode); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Rename(h.path(folder), h.path("/srv-folder")); err != nil {
					t.Fatal(err)
				} else if err := os.Symlink(h.path("/srv-folder"), h.path(folder)); err != nil {
					t.Fatal(err)
				}
				h.write(windowStamp, "", 0o644)
				before := h.files()
				output, code, log := h.run("install-window")
				want := folder + " is not a folder, and root uses it; put the folder itself there\n"
				if mode != 0 {
					want = "someone other than root can change " + folder + ", and root uses it: run take-back, which makes it root's alone\n"
				}
				wantHostUpdates(t, output, code, 1, "refused, nothing was changed: "+want)
				h.wantLog(log)
				if after := h.files(); after != before {
					t.Fatalf("the refused installation changed the host from\n%s\nto\n%s", before, after)
				}
				output, _, _ = h.run("check")
				wantHostUpdates(t, output, 1, 1, "attention  "+want)
			})
		}
	}
}

// The tool asks Nomad for the runs in ES's namespace, the one that
// nomad_acl.py gives ES.
func TestHostUpdatesLooksInESsNamespace(t *testing.T) {
	t.Parallel()
	namespace := func(name, file string) string {
		found := regexp.MustCompile("(?m)^"+name+` = "(.+)"$`).FindAllStringSubmatch(mustRead(t, repoPath(file)), -1)
		if len(found) != 1 {
			t.Fatalf("%s sets %s %d times", file, name, len(found))
		}
		return found[0][1]
	}
	if tool, acl := namespace("NOMAD_NAMESPACE", hostUpdatesTool), namespace("NAMESPACE", "scripts/internal/nomad_acl.py"); tool != acl {
		t.Fatalf("the tool looks for runs in %q, and ES's jobs are in %q", tool, acl)
	}
}

// needrestart reads its configuration with Perl and matches a unit against
// each key of override_rc.
func TestHostUpdatesNeedrestartFileKeepsTheServicesRunning(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "window.conf")
	if err := os.WriteFile(file, []byte(windowFiles(t)[needrestartFile]), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("perl", "-e", `use strict; our %nrconf = (override_rc => {}); my $text = do { local (@ARGV, $/) = ($ARGV[0]); <> };
eval $text; die $@ if $@;
for my $unit (@ARGV[1..$#ARGV]) { my @hit = map { $nrconf{override_rc}{$_} } grep { $unit =~ /$_/ } keys %{$nrconf{override_rc}}; print "$unit=@hit\n" }`,
		file, "containerd.service", "docker.service", "nomad.service", "es.service", "ags.service", "ars.service", "egs.service", "vault.service",
		"spire-server.service", "spire-agent.service", "ssh.service", "cron.service", "files.service", "nomad.service.d")
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	want := "containerd.service=0\ndocker.service=0\nnomad.service=0\nes.service=0\nags.service=0\nars.service=0\negs.service=0\nvault.service=0\n" +
		"spire-server.service=0\nspire-agent.service=0\nssh.service=\ncron.service=\nfiles.service=\nnomad.service.d=\n"
	if err != nil || string(output) != want {
		t.Fatalf("%v\n%s\nwant\n%s", err, output, want)
	}
}

// replaced makes the unit's process run files that an update replaced.
func (h *updatesHost) replaced(unit, pid string, maps string, exe string) {
	if unit == "nomad" {
		h.nomadRuns(pid, exe, "/opt/nomad/data")
	}
	h.write("/fake/units/"+unit+".service/MainPID", pid+"\n", 0o644)
	h.write("/proc/"+pid+"/maps", maps, 0o444)
	h.link("/proc/"+pid+"/exe", exe)
}

const (
	currentMaps = "7f00-7f01 r-xp 00000000 08:01 123                        /usr/lib/x86_64-linux-gnu/libc.so.6\n" +
		"7f02-7f03 r--p 00000000 08:01 124                        /usr/share/old data (deleted)\n" +
		"7f04-7f05 r-xs 00000000 00:01 125                        /memfd:jit (deleted)\n" +
		"7f06-7f07 rw-p 00000000 00:00 0 \n" +
		"7f08-7f09 r-xp 00000000 00:00 0 \n"
	replacedLibrary = "7f00-7f01 r-xp 00000000 08:01 123                        /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)\n"
)

func TestHostUpdatesRunWindow(t *testing.T) {
	t.Parallel()
	record := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d (.*)\n$`)
	proof := []string{"nomad_acl placement"}
	for _, test := range []struct {
		name    string
		prepare func(h *updatesHost)
		code    int
		want    string
		log     []string
		record  string // "" when the window must leave none
	}{
		{"nothing to do", func(h *updatesHost) { h.replaced("nomad", "10", currentMaps, "/usr/bin/nomad") }, 0, "nothing to do", proof, "nothing to do"},
		{"a run is in progress and nothing to do", func(h *updatesHost) { h.write("/fake/containers", `[{"Id": "1", "Names": ["/run-1"]}]`, 0o644) }, 0, "nothing to do", proof, "nothing to do"},
		{"Docker runs a replaced library", func(h *updatesHost) { h.replaced("docker", "10", currentMaps+replacedLibrary, "/usr/bin/dockerd") }, 0,
			"restarting docker, which runs files that an update replaced: /usr/lib/x86_64-linux-gnu/libc.so.6",
			[]string{"systemctl stop es", "systemctl restart docker", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"}, "restarted docker, restarted nomad, restarted es"},
		{"all three run replaced files", func(h *updatesHost) {
			h.replaced("nomad", "10", currentMaps, "/usr/bin/nomad (deleted)")
			h.replaced("docker", "11", replacedLibrary, "/usr/bin/dockerd")
			h.replaced("containerd", "12", replacedLibrary, "/usr/bin/containerd")
		}, 0, "restarting nomad, which runs files that an update replaced: /usr/bin/nomad",
			[]string{"systemctl stop es", "systemctl restart containerd", "systemctl restart docker", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"},
			"restarted containerd, restarted docker, restarted nomad, restarted es"},
		{"only ES runs a replaced file", func(h *updatesHost) { h.replaced("es", "10", replacedLibrary, "/usr/local/lib/es") }, 0, "ES is ready",
			[]string{"systemctl stop es", "nomad_acl placement", "systemctl start es"}, "restarted es"},
		{"Vault and SPIRE run replaced files", func(h *updatesHost) {
			h.replaced("vault", "10", replacedLibrary, "/usr/bin/vault")
			h.replaced("spire-agent", "11", replacedLibrary, "/opt/spire-agent")
		}, 0, "nothing to do", proof, "nothing to do"},
		{"Docker has a security update", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Reading\nInst libc6 [1] (2)\nInst docker.io [29.1] (29.2 Ubuntu)\nConf docker.io (29.2)\n", 0o644)
			h.write("/fake/dry-run", "Initial blacklist:\nPackages that will be upgraded: libc6 docker.io\n", 0o644)
		}, 0, "security updates that the daily run holds back, of docker.io",
			[]string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)", "nomad_acl placement", "systemctl start es"}, "ran unattended-upgrade, restarted es"},
		{"the update fails", func(h *updatesHost) {
			h.write("/fake/packages/containerd", "2.2", 0o644)
			h.write("/fake/apt-simulation", "Inst containerd [2.2] (2.3 Ubuntu)\n", 0o644)
			h.write("/fake/dry-run", "Packages that will be upgraded: containerd\n", 0o644)
			h.write("/fake/fails/unattended-upgrade", "dpkg is locked", 0o644)
		}, 1, "dpkg is locked", []string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)", "systemctl start es"}, ""},
		{"Docker has an update that is no security update", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
		}, 0, "nothing to do", proof, "nothing to do"},
		{"only another package has a security update", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
			h.write("/fake/dry-run", "Packages that will be upgraded: containerd docker.io-doc\n", 0o644)
		}, 0, "nothing to do", proof, "nothing to do"},
		{"the updater does not say what it would do", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
			h.write("/fake/dry-run", "Another wording\n", 0o644)
		}, 1, "failed: unattended-upgrade --dry-run does not say what it would install: Another wording\n", nil, ""},
		{"the updater is at work", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
			h.write("/fake/fails/dry-run", "Lock could not be acquired", 0o644)
		}, 1, "Lock could not be acquired", nil, ""},
		{"another package has an update", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst libc6 [1] (2)\n", 0o644)
		}, 0, "nothing to do", proof, "nothing to do"},
		{"a removed package that left its configuration", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "config-files 29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
		}, 0, "nothing to do", proof, "nothing to do"},
		{"a run is in progress", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/containers", `[{"Id": "1", "Names": ["/run-1"]}]`, 0o644)
		}, 1, "refused, nothing was changed: a run is not finished: container run-1", nil, ""},
		{"Docker does not come back", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/fails/restart-docker.service", "job failed", 0o644)
		}, 1, "job failed", []string{"systemctl stop es", "systemctl restart docker", "systemctl start es"}, ""},
		{"no job can be placed after it", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/fails/nomad_acl-placement", "places nothing", 0o644)
		}, 1, "places nothing", []string{"systemctl stop es", "systemctl restart docker", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"}, ""},
		{"no job can be placed after it, and ES does not start again", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/fails/nomad_acl-placement", "places nothing", 0o644)
			h.write("/fake/fails/start-es.service", "start limit hit", 0o644)
		}, 1, "places nothing; then /usr/bin/systemctl start es failed: start limit hit\nhost updates: this run stopped es: it is inactive; start it with: sudo systemctl start es\n",
			[]string{"systemctl stop es", "systemctl restart docker", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"}, ""},
		{"ES is stopped", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
		}, 1, "failed: restarted docker, restarted nomad, but es is inactive; start it with: sudo systemctl start es\n", []string{"systemctl restart docker", "systemctl restart nomad", "nomad_acl placement"}, ""},
		{"ES is stopped and nothing to do", func(h *updatesHost) { h.write("/fake/units/es.service/ActiveState", "failed\n", 0o644) },
			1, "failed: nothing to do, but es is failed; start it with: sudo systemctl start es\n", proof, ""},
		{"ES does not come up and nothing to do", func(h *updatesHost) { h.write("/fake/units/es.service/ActiveState", "activating\n", 0o644) },
			1, "failed: ES is not ready: connection refused (after 1 s)\n", proof, ""},
		{"ES is not ready and nothing to do", func(h *updatesHost) { h.write("/fake/health", `{"status": "unhealthy", "ready": false}`, 0o644) },
			1, `failed: ES is not ready: {"status": "unhealthy", "ready": false} 200 (after 1 s)` + "\n", proof, ""},
		{"ES has no Nomad token", func(h *updatesHost) { _ = os.Remove(h.path("/etc/execution-substrate/nomad-acl/observer-token")) },
			1, "failed: nothing to do, but ES has no Nomad token on this host", nil, ""},
		{"ES ran but was not ready before", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/health", `{"status": "unhealthy", "ready": false}`, 0o644)
		}, 1, `failed: ES is not ready: {"status": "unhealthy", "ready": false} 200 (after 1 s)` + "\n", []string{"systemctl stop es", "systemctl restart docker", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"}, ""},
		{"Nomad is stopped", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/units/nomad.service/ActiveState", "inactive\n", 0o644)
		}, 1, "failed: restarted docker, restarted es, but nomad is inactive; start it with: sudo systemctl start nomad\n", []string{"systemctl stop es", "systemctl restart docker", "systemctl start es"}, ""},
		{"Nomad is down and nothing to do", func(h *updatesHost) { h.write("/fake/units/nomad.service/ActiveState", "failed\n", 0o644) },
			1, "failed: nothing to do, but nomad is failed; start it with: sudo systemctl start nomad\n", nil, ""},
		{"Docker and containerd are down and nothing to do", func(h *updatesHost) {
			h.write("/fake/units/docker.service/ActiveState", "failed\n", 0o644)
			h.write("/fake/units/containerd.service/ActiveState", "inactive\n", 0o644)
		}, 1, "failed: nothing to do, but containerd is inactive; start it with: sudo systemctl start containerd; docker is failed; start it with: sudo systemctl start docker\n", proof, ""},
		{"no job can be placed and nothing to do", func(h *updatesHost) { h.write("/fake/fails/nomad_acl-placement", "places nothing", 0o644) },
			1, "places nothing", proof, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			test.prepare(h)
			h.write("/fake/on/restart-nomad.service", "#!/bin/bash\nsleep 1.1\ndate +%s >'"+h.path("/fake/nomad-started")+"'\n", 0o755)
			started := time.Now().Unix()
			output, code, log := h.runBriefly("run-window")
			wantHostUpdates(t, output, code, test.code, test.want)
			h.wantLog(log, test.log...)
			// Nomad's node registers again only when Nomad was restarted.
			steps := strings.Join(test.log, "\n") + "\n"
			if strings.Contains(steps, "nomad_acl placement\n") {
				placement := h.read("/fake/nomad_acl-placement")
				fresh := regexp.MustCompile(` --fresh-after (\d+) `).FindStringSubmatch(placement)
				if restarted := strings.Contains(steps, "systemctl restart nomad\n"); fresh == nil || restarted && (fresh[1] < fmt.Sprint(started) || fresh[1] >= strings.TrimSpace(h.read("/fake/nomad-started"))) || !restarted && fresh[1] != "0" {
					t.Fatalf("placement ran as %q; Nomad restarted: %v", placement, restarted)
				}
			}
			// A window that stopped ES and failed is for the next one to finish.
			if failed := test.code != 0 && strings.Contains(steps, "systemctl"); h.exists(unfinishedNote) != failed {
				t.Fatalf("the window failed after it stopped ES: %v; its note is there: %v", failed, !failed)
			}
			if test.record == "" {
				if h.exists(windowRecord) {
					t.Fatalf("a window that did not succeed left the record %q", h.read(windowRecord))
				}
			} else if match := record.FindStringSubmatch(h.read(windowRecord)); match == nil || match[1] != test.record {
				t.Fatalf("the record is %q, want %q after the time", h.read(windowRecord), test.record)
			} else if info, err := os.Stat(h.path(windowRecord)); err != nil || info.Mode().Perm() != 0o644 {
				t.Fatalf("the record: %v %v, want mode 644", info, err)
			}
		})
	}
}

// A window that is killed leaves ES stopped. The next one, an hour later,
// starts what ran, repeats the proof and only then counts as a success, also
// when nothing else is left to do.
func TestHostUpdatesTheNextWindowFinishesOneThatWasKilled(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, killedAt string
		first, second  []string
		record         string
	}{
		{"during the updates", "unattended-upgrade",
			[]string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)"},
			[]string{"systemctl start containerd", "systemctl start docker", "systemctl start nomad", "nomad_acl placement", "systemctl start es"}, ""},
		{"during a restart, with work left", "restart-containerd.service",
			[]string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)", "systemctl restart containerd"},
			[]string{"systemctl start containerd", "systemctl start docker", "systemctl start nomad", "systemctl restart docker", "systemctl restart nomad", "nomad_acl placement", "systemctl start es"}, ", restarted docker, restarted nomad, restarted es"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
			h.write("/fake/dry-run", "Packages that will be upgraded: docker.io\n", 0o644)
			if test.record != "" {
				h.replaced("containerd", "10", replacedLibrary, "/usr/bin/containerd")
				h.replaced("docker", "11", replacedLibrary, "/usr/bin/dockerd")
			}
			h.write("/fake/on/"+test.killedAt, "#!/bin/bash\n: >'"+h.path("/fake/apt-simulation")+"'\nwhile [[ ! -s '"+h.path("/fake/tool-pid")+"' ]]; do sleep 0.05; done\nkill -KILL \"$(cat '"+h.path("/fake/tool-pid")+"')\"\n", 0o755)
			cmd := h.command("run-window")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			h.write("/fake/tool-pid", fmt.Sprint(cmd.Process.Pid), 0o644)
			if err := cmd.Wait(); err == nil {
				t.Fatal("the window was not killed")
			}
			h.wantLog(h.log(), test.first...)
			if h.exists(windowRecord) {
				t.Fatal("the killed window counts as a success")
			}
			_ = os.Remove(h.path("/fake/on/" + test.killedAt))
			output, code, _ := h.run("check")
			wantHostUpdates(t, output, code, 1, "attention  run-window of 20", "did not bring back what it stopped")
			output, code, log := h.run("run-window")
			wantHostUpdates(t, output, code, 0, "run-window of 20", "starting what is down")
			h.wantLog(log, test.second...)
			if record := h.read(windowRecord); !regexp.MustCompile(`^\S+ finished the run-window of \S+`+test.record+`\n$`).MatchString(record) || h.exists(unfinishedNote) {
				t.Fatalf("the record is %q; the note is there: %v", record, h.exists(unfinishedNote))
			}
			if !strings.Contains(output, "ES is ready\n") {
				t.Fatalf("it did not wait for ES: %s", output)
			}
		})
	}
}

// The next window starts what the note names, and nothing that was down
// before the note.
func TestHostUpdatesTheNextWindowStartsOnlyWhatRan(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for _, name := range []string{"nomad", "es"} {
		h.write("/fake/units/"+name+".service/ActiveState", "inactive\n", 0o644)
	}
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	h.write("/fake/fails/restart-docker.service", "job failed", 0o644)
	if output, code, _ := h.run("run-window"); code == 0 {
		t.Fatal(output)
	}
	_ = os.Remove(h.path("/fake/fails/restart-docker.service"))
	output, code, log := h.run("run-window")
	wantHostUpdates(t, output, code, 1, "failed: finished the run-window of 20", ", restarted docker, but nomad is inactive; start it with: sudo systemctl start nomad; es is inactive; start it with: sudo systemctl start es\n")
	h.wantLog(log, "systemctl start containerd", "systemctl start docker", "systemctl restart docker")

	// A note names other units only if someone else than the tool wrote it.
	h = newUpdatesHost(t)
	h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "", "running": ["vault", "nomad", "x.service", "docker"]}`, 0o600)
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 0, "finished the run-window of 2026-12-27T04:00:00-05:00")
	h.wantLog(log, "systemctl start docker", "systemctl start nomad", "nomad_acl placement")

	// Nomad ends after the proof. The window fails, and the next one starts it.
	h = newUpdatesHost(t)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	h.write("/fake/on/start-es.service", "#!/bin/bash\necho failed >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
	output, code, _ = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "failed: restarted docker, restarted nomad, restarted es, but nomad is failed; start it with: sudo systemctl start nomad\n")
	if h.exists(windowRecord) {
		t.Fatal("the window counts as a success although Nomad is down")
	}
	_ = os.Remove(h.path("/fake/on/start-es.service"))
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 0, "finished the run-window of 20")
	h.wantLog(log, "systemctl start containerd", "systemctl start docker", "systemctl start nomad", "nomad_acl placement", "systemctl start es")

	// It starts them before it asks apt, which can fail.
	h = newUpdatesHost(t)
	h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": ["docker"]}`, 0o600)
	h.write("/fake/packages/docker.io", "29.1", 0o644)
	h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
	h.write("/fake/fails/dry-run", "no lock", 0o644)
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "no lock")
	h.wantLog(log, "systemctl start docker", "systemctl start es")

	// A second run that fails before the first is finished keeps what the
	// first one knew.
	h = newUpdatesHost(t)
	h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": ["docker", "nomad"]}`, 0o600)
	h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
	h.write("/fake/units/containerd.service/ActiveState", "inactive\n", 0o644)
	h.write("/fake/units/docker.service/ActiveState", "inactive\n", 0o644)
	h.replaced("nomad", "10", replacedLibrary, "/usr/bin/nomad")
	h.write("/fake/on/start-docker.service", "#!/bin/bash\necho inactive >'"+h.path("/fake/units/docker.service/ActiveState")+"'\n", 0o755)
	h.write("/fake/fails/restart-nomad.service", "job failed", 0o644)
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "job failed", "\nhost updates: this run stopped nomad: it runs again\n")
	h.wantLog(log, "systemctl start docker", "systemctl start nomad", "systemctl restart nomad", "systemctl start es")
	if note := h.read(unfinishedNote); !regexp.MustCompile(`^\{"command": "run-window", "since": "[^"]+", "es": "ready", "running": \["docker", "nomad"\], "earlier": \{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": \["docker", "nomad"\], "earlier": null\}\}$`).MatchString(note) {
		t.Fatalf("the note is %s", note)
	}
}

// systemd or ES can hang when a run that failed asks how the services are.
func TestHostUpdatesSaysWhatItDoesNotKnow(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
def hangs(*args):
    raise tool.Failed("it did not finish")
tool.STOPPED += ["es", "docker", "es"]
tool.BACKUPS = "/nonexistent"
tool.unit, tool.es_problem = lambda *args: "active", hangs
tool.say_what_runs()
tool.unit = hangs
tool.say_what_runs()
`, repoPath(hostUpdatesTool))
	cmd.Dir = folder
	output, err := cmd.CombinedOutput()
	want := strings.Join([]string{
		"host updates: this run stopped es: it is in an unknown state (it did not finish); start it with: sudo systemctl start es",
		"host updates: this run stopped docker: it runs again",
		"host updates: this run stopped es: it is in an unknown state (it did not finish); start it with: sudo systemctl start es",
		"host updates: this run stopped docker: it is in an unknown state (it did not finish); start it with: sudo systemctl start docker",
	}, "\n") + "\n"
	if err != nil || string(output) != want {
		t.Fatalf("%v\n%s\nwant\n%s", err, output, want)
	}
}

// ES may not have been ready, or not be ready now. What the note says about it
// stays true for the next window, which starts it and wants it ready.
func TestHostUpdatesWindowKnowsHowESRan(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, noted, state, ready, want string
		code                            int
	}{
		{"it ran and was not ready, and is down and then ready", "running", "inactive", "true", "restarted docker, restarted nomad, restarted es\n", 0},
		{"it ran and was not ready, and is not", "running", "inactive", "false", `failed: ES is not ready: {"status": "healthy", "ready": false} 200 (after 1 s)`, 1},
		{"it did not run, and runs now but is not ready", "", "active", "false", `failed: ES is not ready: {"status": "healthy", "ready": false} 200 (after 1 s)`, 1},
		{"it was ready, and is not", "ready", "active", "false", `failed: ES is not ready: {"status": "healthy", "ready": false} 200 (after 1 s)`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "`+test.noted+`", "running": []}`, 0o600)
			h.write("/fake/units/es.service/ActiveState", test.state+"\n", 0o644)
			h.write("/fake/health", `{"status": "healthy", "ready": `+test.ready+`}`, 0o644)
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			output, code, log := h.runBriefly("run-window")
			wantHostUpdates(t, output, code, test.code, test.want)
			if log[len(log)-1] != "systemctl start es" || h.exists(unfinishedNote) != (test.code != 0) {
				t.Fatalf("%v, note: %v", log, h.exists(unfinishedNote))
			}
		})
	}
}

// An upgrade that finds ES down also knows from the note that it was ready, so
// ES must be ready again.
func TestHostUpdatesUpgradeKnowsHowESRan(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": []}`, 0o600)
	h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
	h.write("/fake/health", `{"status": "healthy", "ready": false}`, 0o644)
	output, code, _ := h.runBriefly("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, `the upgrade failed: ES is not ready: {"status": "healthy", "ready": false} 200 (after 1 s)`,
		"failed: Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back; ES is not ready: ")
}

// Nomad denies everything just after its start. A window that has started it
// asks again, but a token that Nomad does not know stays a reason to refuse.
func TestHostUpdatesWindowAsksAStartingNomadAgain(t *testing.T) {
	t.Parallel()
	for answer, want := range map[string]string{"[]": "restarted docker, restarted nomad, restarted es\n",
		"Permission denied": "it is unknown whether a run is finished, because Nomad did not say: its list of ES's allocations is 'Permission denied'\n"} {
		h := newUpdatesHost(t)
		h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": ["nomad"]}`, 0o600)
		h.write("/fake/units/nomad.service/ActiveState", "inactive\n", 0o644)
		h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
		h.write("/fake/allocations-first", "Permission denied\n", 0o644)
		h.write("/fake/allocations", answer, 0o644)
		code := 0
		if answer != "[]" {
			code = 1
		}
		output, got, _ := h.runBriefly("run-window")
		wantHostUpdates(t, output, got, code, want)
		if h.exists("/fake/allocations-first") || h.exists(unfinishedNote) != (code != 0) {
			t.Fatalf("Nomad was not asked, or the note is wrong: %s", output)
		}
	}
}

// Stopping ES undoes itself when a run began in the meantime. The window does
// not wait for ES a second time then, but it starts an ES that an earlier run
// left down also when it never came to stopping it.
func TestHostUpdatesWindowMeetsALateRun(t *testing.T) {
	t.Parallel()
	const note = `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": ["docker"]}`
	h := newUpdatesHost(t)
	h.write(unfinishedNote, note, 0o600)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	h.write("/fake/on/stop-es.service", "#!/bin/bash\necho '[{\"Names\": [\"/run-late\"]}]' >'"+h.path("/fake/containers")+"'\necho '{\"status\": \"healthy\", \"ready\": false}' >'"+h.path("/fake/health")+"'\n", 0o755)
	output, code, log := h.runBriefly("run-window")
	wantHostUpdates(t, output, code, 1, "\nhost updates: refused, nothing was changed but the services below: a run is not finished: container run-late; then ES is not ready: "+`{"status": "healthy", "ready": false} 200`+" (after 1 s)\nhost updates: this run stopped es: it runs again, but ES is not ready: ")
	h.wantLog(log, "systemctl start docker", "systemctl stop es", "systemctl start es")

	// ES comes back, so this window has undone what it did. What the one
	// before it left to do is still to do. That one knew what was left before it.
	h = newUpdatesHost(t)
	h.write(unfinishedNote, strings.TrimSuffix(note, "}")+`, "earlier": {"command": "upgrade-nomad"}}`, 0o600)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	h.write("/fake/on/stop-es.service", "#!/bin/bash\necho '[{\"Names\": [\"/run-late\"]}]' >'"+h.path("/fake/containers")+"'\n", 0o755)
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "nothing was changed but the services below: a run is not finished: container run-late\nhost updates: this run stopped es: it runs again and is ready\n")
	h.wantLog(log, "systemctl start docker", "systemctl stop es", "systemctl start es", "systemctl start es")
	if left := h.read(unfinishedNote); left != strings.TrimSuffix(note, "}")+`, "earlier": null}` {
		t.Fatalf("the note is %s", left)
	}

	h = newUpdatesHost(t)
	h.write(unfinishedNote, note, 0o600)
	h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	h.write("/fake/containers", `[{"Names": ["/run-early"]}]`, 0o644)
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 1, "a run is not finished: container run-early\n")
	h.wantLog(log, "systemctl start docker", "systemctl start es")
	if h.read(unfinishedNote) != note {
		t.Fatalf("the note is %s", h.read(unfinishedNote))
	}
}

func TestHostUpdatesCheck(t *testing.T) {
	t.Parallel()
	installed := func(t *testing.T) *updatesHost {
		h := newUpdatesHost(t)
		if output, code, _ := h.run("upgrade-nomad"); code != 0 {
			t.Fatal(output)
		}
		if output, code, _ := h.run("install-window"); code != 0 {
			t.Fatal(output)
		}
		h.write(windowRecord, "x\n", 0o644)
		h.write("/var/lib/apt/periodic/upgrade-stamp", "", 0o644)
		return h
	}
	age := func(h *updatesHost, name string, days float64) {
		at := time.Now().Add(-time.Duration(days * 24 * float64(time.Hour)))
		if err := os.Chtimes(h.path(name), at, at); err != nil {
			h.t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name    string
		prepare func(h *updatesHost)
		want    string // the end of the one line that is not the well host's, or its start up to a space, or ""
		good    bool
	}{
		{"all is well", func(h *updatesHost) {
			h.write("/fake/nomad_acl-says", "nomad placement: ok (host-mode network)\n", 0o644)
		}, "\nok         nomad placement: ok (host-mode network)", true},
		{"another Nomad", func(h *updatesHost) { h.write("/usr/local/bin/nomad", updatesHostNomad("2.1.0"), 0o755) },
			"attention  Nomad 2.1.0 (/usr/local/bin/nomad); upgrade-nomad moves it to the pinned 2.1.1", false},
		{"another unit file", func(h *updatesHost) {
			h.write("/etc/systemd/system/nomad.service", h.read("/etc/systemd/system/nomad.service")+"# local\n", 0o644)
		}, "attention  Nomad 2.1.1 (/usr/local/bin/nomad); upgrade-nomad moves it to the pinned 2.1.1", false},
		{"another account may change Nomad's configuration", func(h *updatesHost) { _ = os.Chmod(h.path("/etc/nomad.d/nomad.env"), 0o664) },
			"attention  someone other than root can change /etc/nomad.d/nomad.env, and root uses it: run take-back, which makes it root's alone", false},
		{"another account may change Nomad's data folder", func(h *updatesHost) { _ = os.Chmod(h.path("/opt/nomad/data"), 0o702) },
			"attention  someone other than root can change /opt/nomad/data, and root uses it: run take-back, which makes it root's alone", false},
		{"a link in Nomad's configuration", func(h *updatesHost) {
			h.write("/srv/open", "", 0o666)
			_ = os.Symlink("../../srv/open", h.path("/etc/nomad.d/li\nnk.hcl"))
		}, `attention  '/etc/nomad.d/li\nnk.hcl' is not a file or a folder, and root uses it; put the file or folder itself there, or remove it if nothing needs it`, false},
		{"a link where Nomad's state belongs", func(h *updatesHost) {
			_ = os.Rename(h.path("/opt/nomad/data/server"), h.path("/opt/server"))
			_ = os.Symlink("../../server", h.path("/opt/nomad/data/server"))
		}, "attention  /opt/nomad/data/server is not a folder, and root uses it; put the folder itself there", false},
		{"Nomad is down", func(h *updatesHost) { h.write("/fake/units/nomad.service/ActiveState", "failed\n", 0o644) },
			"attention  nomad is failed; start it with: sudo systemctl start nomad", false},
		{"Docker is down", func(h *updatesHost) { h.write("/fake/units/docker.service/ActiveState", "inactive\n", 0o644) },
			"attention  docker is inactive; start it with: sudo systemctl start docker", false},
		{"containerd is down", func(h *updatesHost) { h.write("/fake/units/containerd.service/ActiveState", "failed\n", 0o644) },
			"attention  containerd is failed; start it with: sudo systemctl start containerd", false},
		{"the host has no Nomad", func(h *updatesHost) {
			for _, name := range []string{"/fake/units/nomad.service", "/fake/loaded", "/etc/systemd/system/nomad.service"} {
				_ = os.RemoveAll(h.path(name))
			}
		}, "attention  this host has no nomad.service", false},
		{"the host has no containerd", func(h *updatesHost) { _ = os.RemoveAll(h.path("/fake/units/containerd.service")) },
			"attention  this host has no containerd.service", false},
		{"Nomad starts again and again", func(h *updatesHost) { h.write("/fake/units/nomad.service/ActiveState", "activating\n", 0o644) },
			"attention  nomad is activating; start it with: sudo systemctl start nomad", false},
		{"ES starts again and again", func(h *updatesHost) { h.write("/fake/units/es.service/ActiveState", "activating\n", 0o644) },
			"attention  es is activating; start it with: sudo systemctl start es", false},
		{"ES is not ready", func(h *updatesHost) { h.write("/fake/health", `{"status": "unhealthy", "ready": false}`, 0o644) },
			`attention  ES is not ready: {"status": "unhealthy", "ready": false} 200`, false},
		{"ES has no Nomad token", func(h *updatesHost) { _ = os.Remove(h.path("/etc/execution-substrate/nomad-acl/observer-token")) },
			"attention  ES has no Nomad token on this host, so it cannot submit a job: scripts/nomad_acl_setup.sh makes it", false},
		{"Vault is down", func(h *updatesHost) { h.write("/fake/units/vault.service/ActiveState", "failed\n", 0o644) },
			"attention  vault is failed; start it with: sudo systemctl start vault", false},
		{"Nomad cannot place ES's jobs", func(h *updatesHost) { h.write("/fake/fails/nomad_acl-placement", "no node", 0o644) },
			"attention  ES's jobs cannot be placed: /usr/bin/python3 -I -B failed: no node", false},
		{"Nomad's program is gone", func(h *updatesHost) { _ = os.Remove(h.path("/usr/local/bin/nomad")) },
			"attention  /usr/local/bin/nomad does not run: No such file or directory", false},
		{"the note of a run that did not end is damaged", func(h *updatesHost) { h.write(unfinishedNote, "", 0o600) },
			"attention  " + unfinishedNote + ", the note of a run that did not end, is damaged, so it does not say what that run stopped. Start each of containerd, docker, nomad, es that should run, then remove the note", false},
		{"names in Nomad's configuration that would forge a line or a command", func(h *updatesHost) {
			for _, name := range []string{"a\nok         all is well.hcl", "b; reboot #.hcl", "c", "c\u00e9", "d", "e"} {
				h.write("/etc/nomad.d/"+name, "", 0o666)
			}
		}, `attention  someone other than root can change '/etc/nomad.d/a\nok         all is well.hcl', /etc/nomad.d/b; reboot #.hcl, /etc/nomad.d/c, '/etc/nomad.d/c\xe9', /etc/nomad.d/d and 1 more, and root uses it: run take-back, which makes it root's alone`, false},
		{"a window did not end", func(h *updatesHost) {
			h.write(unfinishedNote, `{"command": "run-window", "since": "2026-12-27T04:00:00-05:00", "es": "ready", "running": []}`, 0o600)
		}, "attention  run-window of 2026-12-27T04:00:00-05:00 did not bring back what it stopped, or its proof failed: run-window finishes it", false},
		{"the window's folder is open", func(h *updatesHost) { _ = os.Chmod(h.path("/usr/local/libexec"), 0o777) },
			"attention  someone other than root can change /usr/local/libexec, and root uses it: run take-back, which makes it root's alone", false},
		{"the package is back", func(h *updatesHost) { h.write("/fake/packages/nomad", "2.1.1-1", 0o644) },
			"attention  Nomad 2.1.1 (/usr/local/bin/nomad); upgrade-nomad moves it to the pinned 2.1.1", false},
		{"a window file differs", func(h *updatesHost) { h.write(dailyHoldFile, "", 0o644) },
			"attention  the update window is not installed as this version installs it: run install-window (" + dailyHoldFile + ")", false},
		{"a window file is gone", func(h *updatesHost) { _ = os.Remove(h.path(needrestartFile)) },
			"attention  the update window is not installed as this version installs it: run install-window (" + needrestartFile + ")", false},
		{"the timer is off", func(h *updatesHost) {
			h.write("/fake/units/execution-substrate-update-window.timer/ActiveState", "inactive\n", 0o644)
		}, "attention  the update window is not installed as this version installs it: run install-window (its timer is inactive)", false},
		{"the window is overdue", func(h *updatesHost) { age(h, windowRecord, 8.1) }, "overdue, see journalctl -u execution-substrate-update-window", false},
		{"the window is a week old", func(h *updatesHost) { age(h, windowRecord, 7.9) }, "ok         update window: last succeeded ", true},
		{"the daily updates are overdue", func(h *updatesHost) { age(h, "/var/lib/apt/periodic/upgrade-stamp", 3.1) }, "overdue, see journalctl -u apt-daily-upgrade", false},
		{"no window has run yet", func(h *updatesHost) { _ = os.Remove(h.path(windowRecord)) }, "ok         update window: none succeeded since the window was installed at ", true},
		{"no window ever ran", func(h *updatesHost) { _ = os.Remove(h.path(windowRecord)); age(h, windowUnit+".timer", 9) },
			"attention  update window: none succeeded since the window was installed at ", false},
		{"daily updates are off", func(h *updatesHost) {
			h.write("/fake/apt-config", strings.Replace(h.read("/fake/apt-config"), `Unattended-Upgrade "1"`, `Unattended-Upgrade "0"`, 1), 0o644)
		}, `attention  the daily security updates are off: APT::Periodic::Unattended-Upgrade is "0"`, false},
		{"the daily timer is off", func(h *updatesHost) { h.write("/fake/units/apt-daily-upgrade.timer/ActiveState", "inactive\n", 0o644) },
			"attention  the daily security updates are off: apt-daily-upgrade.timer is not active", false},
		{"Docker waits for the window", func(h *updatesHost) { h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd") },
			"ok         docker runs files that an update replaced (/usr/lib/x86_64-linux-gnu/libc.so.6); the next window restarts it", true},
		{"ES waits for the window", func(h *updatesHost) { h.replaced("es", "10", replacedLibrary, "/usr/local/lib/es") },
			"ok         es runs files that an update replaced (/usr/lib/x86_64-linux-gnu/libc.so.6); the next window restarts it", true},
		{"Vault needs a restart", func(h *updatesHost) { h.replaced("vault", "10", currentMaps, "/usr/bin/vault (deleted)") },
			"attention  vault runs files that an update replaced (/usr/bin/vault); restart it by hand and unseal it", false},
		{"SPIRE needs a restart", func(h *updatesHost) { h.replaced("spire-agent", "10", currentMaps, "/opt/spire-agent (deleted)") },
			"attention  spire-agent runs files that an update replaced (/opt/spire-agent); restart it by hand", false},
		{"Docker's own package is behind", func(h *updatesHost) {
			h.write("/fake/packages/docker-ce", "29.4.3", 0o644)
			h.write("/fake/candidates/docker-ce", "29.10.2", 0o644)
		}, "attention  docker-ce 29.4.3 is not Ubuntu's, so no automatic update covers it (its repository offers 29.10.2)", false},
		{"containerd's own package is behind", func(h *updatesHost) {
			h.write("/fake/packages/containerd.io", "2.2.3-1", 0o644)
			h.write("/fake/candidates/containerd.io", "2.2.5-1", 0o644)
		}, "attention  containerd.io 2.2.3-1 is not Ubuntu's, so no automatic update covers it (its repository offers 2.2.5-1)", false},
		{"Vault is behind", func(h *updatesHost) {
			h.write("/fake/packages/vault", "2.0.0-1", 0o644)
			h.write("/fake/candidates/vault", "2.2.3-1", 0o644)
		}, "attention  vault 2.0.0-1 is not Ubuntu's, so no automatic update covers it (its repository offers 2.2.3-1)", false},
		{"Docker's own package is current", func(h *updatesHost) {
			h.write("/fake/packages/docker-ce", "29.10.2", 0o644)
			h.write("/fake/candidates/docker-ce", "29.10.2", 0o644)
		}, "ok         docker-ce 29.10.2 is not Ubuntu's, so no automatic update covers it (its repository offers 29.10.2)", true},
		{"Docker's own package has no repository", func(h *updatesHost) { h.write("/fake/packages/docker-ce", "29.4.3", 0o644) },
			"attention  docker-ce 29.4.3 is not Ubuntu's, so no automatic update covers it (its repository offers unknown)", false},
		{"a reboot is pending", func(h *updatesHost) { h.write("/run/reboot-required", "", 0o644) },
			"attention  an update waits for a reboot of the host; Vault is sealed after one", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := installed(t)
			test.prepare(h)
			before := h.files()
			output, code, log := h.run("check")
			// A plan is only a question. A Nomad that does not run is not asked,
			// because that would wait for it.
			if strings.HasPrefix(test.want, "attention  nomad is ") || strings.Contains(test.want, "no Nomad token") || strings.Contains(test.want, "no nomad.service") {
				h.wantLog(log)
			} else {
				h.wantLog(log, "nomad_acl placement")
			}
			if after := h.files(); after != before {
				t.Fatal("check changed the host")
			}
			wantCode := 1
			if test.good {
				wantCode = 0
			}
			want := test.want
			if want != "" && !strings.HasSuffix(want, " ") {
				want += "\n"
			}
			wantHostUpdates(t, output, code, wantCode, want)
			if attention := strings.Count(output, "attention  "); attention > 1 || (attention == 0) != test.good {
				t.Fatalf("%d lines ask for attention: %s", attention, output)
			}
			for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
				if !strings.HasPrefix(line, "ok         ") && !strings.HasPrefix(line, "attention  ") {
					t.Fatalf("a line is neither ok nor attention: %q", line)
				}
			}
		})
	}
}

// The tool runs the setup's functions and nomad_acl.py as root, so it
// refuses copies of them that another account can change.
func TestHostUpdatesRefusesFilesThatOthersCanChange(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"70_linux_setup.sh", "internal/nomad_acl.py"} {
		for _, mode := range []os.FileMode{0o664, 0o646, os.ModeDir | 0o755} {
			t.Run(fmt.Sprintf("%s %o", name, mode), func(t *testing.T) {
				t.Parallel()
				h := newUpdatesHost(t)
				clone := h.ownClone()
				if output, code, _ := h.run("install-window"); code != 0 {
					t.Fatal(output)
				}
				if mode.IsDir() {
					if err := os.Remove(filepath.Join(clone, name)); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(clone, name), 0o755); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Chmod(filepath.Join(clone, name), mode); err != nil {
					t.Fatal(err)
				}
				for _, args := range [][]string{{"check"}, {"upgrade-nomad"}, {"install-window"}, {"run-window"}} {
					output, code, log := h.run(args...)
					wantHostUpdates(t, output, code, 1, "refused, nothing was changed: someone other than root can change ", name)
					h.wantLog(log)
				}
			})
		}
	}
}

// The wrapper's checks of the clone are the signing key rotation wrapper's,
// word for word apart from the names.
func TestHostUpdatesCommandLine(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	for _, test := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"--help"}, 0, "usage: remote_alpha_host_updates.sh [-h]"},
		{"no command", nil, 2, "the following arguments are required: command\n"},
		{"an unknown command", []string{"upgrade"}, 2, "invalid choice: 'upgrade'"},
		{"no backup", []string{"rollback-nomad"}, 2, "the following arguments are required: --backup-dir\n"},
		{"a shortened option of a command", []string{"rollback-nomad", "--backup", "/x"}, 2, "the following arguments are required: --backup-dir\n"},
		{"a shortened option", []string{"--host", "/x", "check"}, 2, "remote_alpha_host_updates.sh: error: "},
	} {
		output, code, log := h.run(test.args...)
		if code != test.code || !strings.Contains(output, test.want) {
			t.Errorf("%s: exit %d %s\nwant exit %d and %q", test.name, code, output, test.code, test.want)
		}
		h.wantLog(log)
	}
}

// On the host itself the tool runs only as root, and only code that no other
// account can change. os.geteuid stands in for root here.
func TestHostUpdatesRunsOnTheHostOnlyAsRoot(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	clone := h.ownClone()
	run := func(euid int, command string) string {
		cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
os.geteuid = lambda: int(sys.argv[2])
for name in dir(tool):
    if name.startswith("cmd_"):
        setattr(tool, name, lambda args: print(args.command, "ran"))
print("exit", tool.main([sys.argv[3], *sys.argv[4:]]))
`, h.tool, fmt.Sprint(euid), command, "--backup-dir=/x")
		cmd.Dir = h.root
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		return string(output)
	}
	if output := run(12345, "rollback-nomad"); output != "host updates: run this as root (sudo)\nexit 1\n" {
		t.Errorf("another account's run: %q", output)
	}
	if os.Getuid() == 0 {
		if output := run(0, "rollback-nomad"); output != "rollback-nomad ran\nexit 0\n" {
			t.Errorf("root's run: %q", output)
		}
		if err := os.Chown(filepath.Join(clone, "internal/nomad_acl.py"), 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	if output := run(0, "rollback-nomad"); !strings.HasPrefix(output, "host updates: refused, nothing was changed: someone other than root can change ") || !strings.HasSuffix(output, "\nexit 1\n") {
		t.Errorf("root's run of code that another account owns: %q", output)
	}
}

// The folders the window's files need are open to read and to nobody else to
// write, whatever umask the caller has.
func TestHostUpdatesMakesFoldersWithItsOwnUmask(t *testing.T) {
	t.Parallel()
	for _, umask := range []string{"0", "077"} {
		h := newUpdatesHost(t)
		folders := func() map[string]os.FileMode {
			found := map[string]os.FileMode{}
			err := filepath.WalkDir(h.root, func(path string, entry os.DirEntry, err error) error {
				if err != nil || !entry.IsDir() || path == h.path("/fake") {
					if err == nil && path == h.path("/fake") {
						return filepath.SkipDir
					}
					return err
				}
				info, err := entry.Info()
				if err == nil {
					found[path] = info.Mode().Perm()
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			return found
		}
		before := folders()
		direct := h.command("install-window")
		cmd := exec.Command("bash", append([]string{"-c", "umask " + umask + "; exec \"$@\"", "_"}, direct.Args...)...)
		cmd.Dir = direct.Dir
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		added := 0
		for path, mode := range folders() {
			if _, old := before[path]; old {
				continue
			}
			added++
			if mode != 0o755 {
				t.Errorf("umask %s: %s has mode %o, want 755", umask, path, mode)
			}
		}
		if added == 0 {
			t.Fatal("install-window made no folder; this test shows nothing")
		}
	}
}

func TestHostUpdatesWrapperGuardMatchesTheRotation(t *testing.T) {
	t.Parallel()
	parts := func(text string) (string, string) {
		dotdot := regexp.MustCompile(`(?s)\ncase "/\$\{BASH_SOURCE\[0\]\}/" in\n.*?\nesac\n`).FindString(text)
		program := regexp.MustCompile(`(?s)\nexec /usr/bin/python3 -I -B -c '\n.*?\n' "\$\{BASH_SOURCE\[0\]\}" "\$@"\n`).FindString(text)
		if dotdot == "" || program == "" {
			t.Fatal("a wrapper lacks its `..` refusal or its embedded program")
		}
		return dotdot, program
	}
	rename := strings.NewReplacer(
		"remote alpha signing key rotation refused: ", "remote alpha host updates refused: ",
		"remote_alpha_rotate_signing_keys.py", "remote_alpha_host_updates.py",
	)
	wrapper := mustRead(t, repoPath(hostUpdatesWrapper))
	wantDotDot, wantProgram := parts(rename.Replace(mustRead(t, repoPath(rotateSigningKeysWrapper))))
	gotDotDot, gotProgram := parts(wrapper)
	if gotDotDot != wantDotDot || gotProgram != wantProgram {
		t.Fatalf("the wrapper's checks differ from the rotation wrapper's\n%s%s\nwant\n%s%s", gotDotDot, gotProgram, wantDotDot, wantProgram)
	}
	// Nothing else runs: comments, one setting, the two parts.
	rest := strings.Replace(strings.Replace(wrapper, gotDotDot, "\n", 1), gotProgram, "\n", 1)
	for _, line := range strings.Split(rest, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && line != "set -euo pipefail" {
			t.Fatalf("the wrapper also runs %q", line)
		}
	}
	if !strings.Contains(rest, "\nset -euo pipefail\n") {
		t.Fatal("the wrapper does not stop at an error")
	}
}

// Every command runs with the same settings, whatever the caller's are, and
// one that hangs ends with everything it started.
func TestHostUpdatesRunsItsCommandsApart(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/usr/bin/hangs", "#!/bin/bash\nsleep 60 &\necho $! >'"+h.path("/fake/child")+"'\nwait\n", 0o755)
	h.write("/usr/bin/shows", "#!/bin/bash\necho \"in $PWD: $(cat | wc -c | tr -d ' ') bytes of input\"\nenv | grep -E '^(PATH|LC_ALL|HOME|MORE|CALLER)=' | sort\nprintf '\\377\\n' >&2\n", 0o755)
	cmd := exec.Command("python3", "-I", "-B", "-c", `
import importlib.util, os, sys, time
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.HOST_ROOT = sys.argv[2]
started = time.monotonic()
print(tool.run("/usr/bin/shows", env={"MORE": "1"}).stdout, end="")
try:
    tool.run("/usr/bin/hangs", "a", "b", "c", timeout=2)
except tool.Failed as exc:
    print("failed:", exc, "soon" if time.monotonic() - started < 20 else "late")
child = int(open(sys.argv[2] + "/fake/child").read())
for _ in range(100):
    try:
        os.kill(child, 0)
        state = open(f"/proc/{child}/stat").read().rsplit(")", 1)[1].split()[0] if os.path.exists("/proc/self/stat") else ""
        if state == "Z":  # ended; its new parent has not collected it yet
            break
        time.sleep(0.1)
    except (ProcessLookupError, FileNotFoundError):
        break
else:
    print("its child still runs")
`, h.tool, h.root)
	cmd.Dir = h.root
	cmd.Env = append(os.Environ(), "CALLER=1", "PYTHONIOENCODING=utf-8")
	cmd.Stdin = strings.NewReader("input")
	output, err := cmd.CombinedOutput()
	want := "in /: 0 bytes of input\nHOME=/root\nLC_ALL=C.UTF-8\nMORE=1\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n\ufffd\n" +
		"failed: /usr/bin/hangs a b did not finish within 2 s soon\n"
	if err != nil || string(output) != want {
		t.Fatalf("%v %q, want %q", err, output, want)
	}
}
