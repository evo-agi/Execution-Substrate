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
known() { [[ -d "$fake/units/$1" || -n $(unit_file "$1") ]]; }
case $name in
  systemctl)
    case $1 in
      show)
        [[ $# == 5 && $3 == -p && $5 == --value ]] || { echo "unexpected systemctl $*"; exit 1; }
        file=$(unit_file "$2")
        case $4 in
          FragmentPath) echo "$file" ;;
          ExecStart)
            if [[ -n $file ]]; then
              program=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$root$file")
              echo "{ path=$program ; argv[]=$program agent -config /etc/nomad.d ; ignore_errors=no }"
            fi ;;
          LoadState) if known "$2"; then echo loaded; else echo not-found; fi ;;
          MainPID) cat "$fake/units/$2/$4" 2>/dev/null || echo 0 ;;
          *) cat "$fake/units/$2/$4" 2>/dev/null ;;
        esac
        exit 0 ;;
      start|stop|restart|enable|disable)
        log "systemctl $*"
        for unit in "$@"; do :; done
        [[ $unit == *.* ]] || unit=$unit.service
        known "$unit" || { echo "Failed to $1 $unit: Unit $unit not loaded."; exit 5; }
        [[ -e "$fake/fails/$1-$unit" ]] && ends "$1-$unit"
        mkdir -p "$fake/units/$unit"
        case $1 in
          stop|disable) echo inactive >"$fake/units/$unit/ActiveState" ;;
          *) echo active >"$fake/units/$unit/ActiveState" ;;
        esac
        [[ $1 == restart || $1 == stop ]] && rm -f "$fake/units/$unit/MainPID"
        ends "$1-$unit" ;;
      *) log "systemctl $*"; ends "$1" ;;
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
    log "unattended-upgrade $* (APT_CONFIG ${APT_CONFIG-unset})"
    ends unattended-upgrade ;;
  bash) PATH=$root/usr/bin:$PATH exec /bin/bash "$@" ;;
  python3)
    [[ "$1 $2 $3" == "-I -B "* ]] || expects "-I -B TOOL..."
    log "nomad_acl $4"
    printf '%s\n' "$*" >"$fake/nomad_acl-$4"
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
	if err := os.Symlink("tls", h.path("/etc/nomad.d/tls-link")); err != nil {
		t.Fatal(err)
	}
	h.write("/opt/nomad/data/server/raft/raft.db", "raft 2.0.0\n", 0o600)
	h.write("/opt/nomad/data/client/client-id", "client\n", 0o600)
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
	_ = os.Remove(h.path("/fake/log"))
	output, err := h.command(args...).CombinedOutput()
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
// the backups, the tool's lock and the stand-in commands' state.
func (h *updatesHost) files() string {
	h.t.Helper()
	var lines []string
	err := filepath.WalkDir(h.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path, h.root)
		if name == "/fake" || name == nomadBackups {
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

// updatesHostRestore is what putting the old Nomad back does, in order.
var updatesHostRestore = []string{
	"systemctl stop es",
	"systemctl stop nomad",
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
	// The new Nomad changes its state in place.
	h.write("/fake/on/start-nomad.service", "#!/bin/bash\n[[ -e '"+h.path("/usr/bin/nomad")+"' ]] || echo 'raft 2.1.1' >'"+h.path("/opt/nomad/data/server/raft/raft.db")+"'\n", 0o755)
	started := time.Now().Unix()
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 0, "moving Nomad 2.0.0 to 2.1.1", "Configuration is valid!", "ES is ready", "Nomad 2.1.1 runs", "rollback-nomad --backup-dir "+nomadBackups+"/")
	h.wantLog(log, updatesHostUpgrade...)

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
			" --observer-token-file /etc/execution-substrate/nomad-acl/observer-token --observer-token-owner 0:0"
	}
	placement := h.read("/fake/nomad_acl-placement")
	fresh := regexp.MustCompile(` --fresh-after (\d+) `).FindStringSubmatch(placement)
	if fresh == nil || fresh[1] < fmt.Sprint(started) {
		t.Fatalf("placement ran as %q; a node must count only once it registered after this start", placement)
	}
	if want := nomadACL("placement") + " --es-config /etc/execution-substrate/es.json --fresh-after " + fresh[1] + " --wait-seconds 120\n"; placement != want {
		t.Fatalf("placement ran as\n%s\nwant\n%s", placement, want)
	}
	if check, want := h.read("/fake/nomad_acl-check"), nomadACL("check")+" --management-token-file /etc/execution-substrate/nomad-acl/management-token\n"; check != want {
		t.Fatalf("check ran as\n%s\nwant\n%s", check, want)
	}
	if link, err := os.Readlink(h.path(h.backup() + "/nomad.d/tls-link")); err != nil || link != "tls" {
		t.Fatalf("the backup did not keep a link as a link: %q %v", link, err)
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
	h.wantLog(log, append([]string{"systemctl stop es"}, updatesHostRestore...)...)
	if after := h.files(); after != before {
		t.Fatalf("after the rollback the host has\n%s\nwant\n%s", after, before)
	}
	if got := h.read(h.backup() + "/result"); got != "put back by rollback-nomad\n" {
		t.Fatalf("result %q", got)
	}
}

// A file or folder of another account is still that account's after the
// upgrade and after the rollback. Only root can give files away, so the test
// skips itself otherwise; go.yml runs it as root.
func TestHostUpdatesKeepsOwnersAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account")
	}
	h := newUpdatesHost(t)
	h.ownClone() // the checkout may be another account's, and root runs only root's code
	for _, name := range []string{"/etc/nomad.d/nomad.env", "/etc/nomad.d/tls", "/etc/nomad.d/tls-link", "/opt/nomad/data/client/client-id"} {
		if err := os.Lchown(h.path(name), 65534, 65533); err != nil {
			t.Fatal(err)
		}
	}
	before := h.files()
	configuration := func() string {
		var lines []string
		for _, line := range strings.Split(h.files(), "\n") {
			if strings.HasPrefix(strings.Fields(line)[2], "/etc/nomad.d") {
				lines = append(lines, line)
			}
		}
		return strings.Join(lines, "\n")
	}
	want := configuration()
	if output, code, _ := h.run("upgrade-nomad"); code != 0 {
		t.Fatal(output)
	}
	if got := configuration(); got != want || strings.Count(got, " 65534:65533 ") != 3 {
		t.Fatalf("after the upgrade /etc/nomad.d has\n%s\nwant\n%s", got, want)
	}
	if output, code, _ := h.run("rollback-nomad", "--backup-dir", h.backup()); code != 0 {
		t.Fatal(output)
	}
	if after := h.files(); after != before {
		t.Fatalf("after the rollback the host has\n%s\nwant\n%s", after, before)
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
	restore := []string{"systemctl stop es", "systemctl stop nomad", "systemctl daemon-reload", "systemctl reenable nomad", "systemctl start nomad"}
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
			"Docker did not list its containers: {\"message\": \"no\"}", nil},
		{"Docker does not answer", func(h *updatesHost) { h.write("/fake/fails/containers", "cannot connect", 0o644) },
			"it is unknown whether a run is finished: ", nil},
		{"an allocation is pending", func(h *updatesHost) {
			h.write("/fake/allocations", `[{"ID": "0123456789", "ClientStatus": "pending"}, {"ID": "2", "ClientStatus": "complete"}]`, 0o644)
		}, "a run is not finished: allocation 01234567 (pending)", nil},
		{"an allocation has a status it does not know", func(h *updatesHost) {
			h.write("/fake/allocations", `[{"ID": "0123456789", "ClientStatus": "unknown"}]`, 0o644)
		}, "allocation 01234567 (unknown)", nil},
		{"Nomad does not list the allocations", func(h *updatesHost) { h.write("/fake/allocations", "Permission denied", 0o644) },
			"Nomad did not list ES's allocations: Permission denied", nil},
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
		}, "apt or dpkg is at work on this host, most likely the daily update; run this again once it has finished (fuser -v " + dpkgLock, nil},
		{"an upgrade was cut off", func(h *updatesHost) {
			h.write(nomadBackups+"/20260101T000000Z-2.0.0-to-2.1.1/manifest.json", "{}", 0o600)
		}, "an earlier upgrade was cut off; run rollback-nomad --backup-dir " + nomadBackups + "/20260101T000000Z-2.0.0-to-2.1.1", nil},
		{"the download fails", func(h *updatesHost) { h.write("/fake/fails/curl", "no route", 0o644) }, "no route", []string{nomadArchive}},
		{"the archive has another digest", func(h *updatesHost) { h.write("/fake/archive-sha256", strings.Repeat("0", 64), 0o644) },
			"does not have its pinned SHA-256", []string{nomadArchive}},
		{"the download fails and ES was stopped before", func(h *updatesHost) {
			h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
			h.write("/fake/fails/curl", "no route", 0o644)
		}, "no route", []string{nomadArchive}},
		{"the archive holds another version", func(h *updatesHost) { h.write("/fake/archive-nomad", updatesHostNomad("2.1.0"), 0o755) },
			"the pinned archive holds Nomad 2.1.0", []string{nomadArchive}},
		{"the new Nomad refuses the configuration", func(h *updatesHost) {
			h.write("/fake/archive-nomad", strings.Replace(updatesHostNomad("2.1.1"), `echo "Configuration is valid!"`, `echo "unknown key"; exit 1`, 1), 0o755)
		}, "unknown key", []string{nomadArchive}},
		{"ES cannot be stopped", func(h *updatesHost) { h.write("/fake/fails/stop-es.service", "timed out", 0o644) }, "timed out",
			[]string{nomadArchive, "systemctl stop es", "systemctl start es"}},
		{"ES still runs after its stop", func(h *updatesHost) {
			h.write("/fake/on/stop-es.service", "#!/bin/bash\necho deactivating >'"+h.path("/fake/units/es.service/ActiveState")+"'\n", 0o755)
		}, "es did not stop", []string{nomadArchive, "systemctl stop es", "systemctl start es"}},
		{"Nomad still runs after its stop", func(h *updatesHost) {
			h.write("/fake/on/stop-nomad.service", "#!/bin/bash\necho deactivating >'"+h.path("/fake/units/nomad.service/ActiveState")+"'\n", 0o755)
		}, "nomad did not stop", []string{nomadArchive, "systemctl stop es", "systemctl stop nomad", "systemctl start nomad", "systemctl start es"}},
		// A run that ES took between the first look and its stop.
		{"a run starts just before ES stops", func(h *updatesHost) {
			h.write("/fake/on/stop-es.service", "#!/bin/bash\necho '[{\"Names\": [\"/late-run\"]}]' >'"+h.path("/fake/containers")+"'\n", 0o755)
		}, "a run is not finished: container late-run", []string{nomadArchive, "systemctl stop es", "systemctl start es"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			test.prepare(h)
			before := h.files()
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, "host updates: refused, nothing was changed: ", test.want)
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

// A refusal says that nothing was changed, so it must not be the answer when
// a service that was stopped does not start again.
func TestHostUpdatesUpgradeSaysWhatItLeftStopped(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, stopped, onStop string
		want, log             []string
	}{
		{"ES", "es", `echo '[{"Names": ["/late-run"]}]' >"$fake/containers"`,
			[]string{"host updates: failed: Nomad was not changed, but ES is stopped: /usr/bin/systemctl start es failed: start limit hit"},
			[]string{nomadArchive, "systemctl stop es", "systemctl start es"}},
		{"Nomad", "nomad", `echo deactivating >"$fake/units/nomad.service/ActiveState"`,
			[]string{"the upgrade stops before it changes Nomad: nomad did not stop\n", "host updates: failed: /usr/bin/systemctl start nomad failed: start limit hit"},
			[]string{nomadArchive, "systemctl stop es", "systemctl stop nomad", "systemctl start nomad"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			h.write("/fake/on/stop-"+test.stopped+".service", "#!/bin/bash\nfake='"+h.path("/fake")+"'\n"+test.onStop+"\n", 0o755)
			h.write("/fake/fails/start-"+test.stopped+".service", "start limit hit", 0o644)
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, test.want...)
			if strings.Contains(output, "nothing was changed") {
				t.Fatal(output)
			}
			h.wantLog(log, test.log...)
		})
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
	wantHostUpdates(t, output, code, 0, "ok         Nomad 2.0.0 (/usr/bin/nomad)\n", "ok         update window: ")
	h.wantLog(log)
}

// ES gets its time to become ready, and no more than that.
func TestHostUpdatesWaitsForES(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ name, onHealth, want string }{
		{"it becomes ready", `[[ $(wc -l <"$looks") -lt 3 ]] || echo '{"status": "healthy", "ready": true}' >"${looks%/*}/health"`, "ES is ready\n"},
		{"it does not", ":", `failed: ES is not ready: {"status": "healthy", "ready": false} 200 (4 s after its start)` + "\n"},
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
	restart := []string{"systemctl stop nomad", "systemctl daemon-reload", "systemctl reenable nomad", "systemctl start nomad"}
	h.wantLog(log, append([]string{nomadArchive, "systemctl stop nomad", "dpkg --purge nomad"}, restart...)...)
	if after := h.files(); after != before {
		t.Fatalf("the host has\n%s\nwant\n%s", after, before)
	}
	output, code, log = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "the rollback is complete")
	h.wantLog(log, restart...)
	h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
	output, code, log = h.run("run-window")
	wantHostUpdates(t, output, code, 0, "restarted docker")
	h.wantLog(log, "systemctl restart docker")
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
		{"the purge fails", func(h *updatesHost) { onlyNew(h, "dpkg", "purge refused") }, "purge refused", 4},
		{"no job can be placed", func(h *updatesHost) { onlyNew(h, "nomad_acl-placement", "places nothing") }, "places nothing", 8},
		{"the access control check fails", func(h *updatesHost) { onlyNew(h, "nomad_acl-check", "another token") }, "another token", 9},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			test.prepare(h)
			before := h.files()
			output, code, log := h.run("upgrade-nomad")
			wantHostUpdates(t, output, code, 1, "the upgrade failed: ", test.want, "host updates: failed: Nomad 2.1.1 did not pass, and Nomad 2.0.0 is back")
			h.wantLog(log, append(append([]string{}, updatesHostUpgrade[:test.steps]...), updatesHostRestore...)...)
			if after := h.files(); after != before {
				t.Fatalf("the host has\n%s\nwant\n%s", after, before)
			}
			if result := h.read(h.backup() + "/result"); !strings.HasPrefix(result, "put back: ") || !strings.Contains(result, test.want) {
				t.Fatalf("result %q", result)
			}
		})
	}
}

// If the old Nomad cannot be put back at once, the output names the command
// that does it, and no later upgrade starts from the broken state.
func TestHostUpdatesFailedRollbackCanBeRepeated(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	before := h.files()
	h.write("/fake/fails/nomad_acl-placement", "places nothing", 0o644)
	output, code, _ := h.run("upgrade-nomad")
	command := "rollback-nomad --backup-dir " + h.backup()
	wantHostUpdates(t, output, code, 1, "putting Nomad 2.0.0 back failed: ", "repeat this with "+command)
	if h.exists(h.backup() + "/result") {
		t.Fatal("the cut-off upgrade has a result")
	}
	output, code, log := h.run("upgrade-nomad")
	wantHostUpdates(t, output, code, 1, "refused, nothing was changed: an earlier upgrade was cut off; run "+command)
	h.wantLog(log)
	output, code, _ = h.run("check")
	wantHostUpdates(t, output, code, 1, "attention  an upgrade was cut off: "+command)
	_ = os.Remove(h.path("/fake/fails/nomad_acl-placement"))
	output, code, _ = h.run("rollback-nomad", "--backup-dir", h.backup())
	wantHostUpdates(t, output, code, 0, "the rollback is complete")
	if after := h.files(); after != before {
		t.Fatalf("the host has\n%s\nwant\n%s", after, before)
	}
}

// Once ES is stopped, a signal (a closed terminal, a stopped unit, Ctrl-C)
// does not leave the host halfway.
// Before ES is stopped an interrupt ends the upgrade, which clears up.
func TestHostUpdatesUpgradeEndsAtAnInterruptOfTheDownload(t *testing.T) {
	t.Parallel()
	h := newUpdatesHost(t)
	h.write("/fake/on/curl", "#!/bin/bash\nwhile [[ ! -s '"+h.path("/fake/tool-pid")+"' ]]; do sleep 0.05; done\nkill -INT \"$(cat '"+h.path("/fake/tool-pid")+"')\"\nsleep 0.2\n", 0o755)
	// A shell starts its background jobs, a test run among them, with SIGINT
	// ignored, and the tool would inherit that.
	direct := h.command("upgrade-nomad")
	cmd := exec.Command("python3", append([]string{"-I", "-c", "import os, signal, sys\nsignal.signal(signal.SIGINT, signal.SIG_DFL)\nos.execvp(sys.argv[1], sys.argv[1:])"}, direct.Args...)...)
	cmd.Dir = direct.Dir
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h.write("/fake/tool-pid", fmt.Sprint(cmd.Process.Pid), 0o644)
	_ = cmd.Wait()
	wantHostUpdates(t, output.String(), cmd.ProcessState.ExitCode(), 1, "host updates: refused, nothing was changed: KeyboardInterrupt\n")
	h.wantLog(h.log(), nomadArchive)
	if left, _ := filepath.Glob(h.path(nomadBackups) + "/*"); len(left) != 0 {
		t.Fatalf("the interrupted upgrade left %v", left)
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
	lock := "/run/execution-substrate-remote-alpha-user-identity.lock"
	h.write(lock, "", 0o600)
	held, err := os.OpenFile(h.path(lock), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"upgrade-nomad"}, {"rollback-nomad", "--backup-dir", nomadBackups + "/x"}, {"run-window"}} {
		output, code, log := h.run(args...)
		wantHostUpdates(t, output, code, 1, "refused, nothing was changed: another run of this tool, of the user identity helper (", "holds "+lock+". Run this again once it has finished (fuser -v "+lock)
		h.wantLog(log)
	}
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_UN); err != nil {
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
TimeoutStartSec=45min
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
	for range 2 {
		// What a run that was cut off in the middle of a file left.
		h.write(aptFile+".execution-substrate-new", "half", 0o600)
		output, code, log := h.run("install-window")
		wantHostUpdates(t, output, code, 0, "the update window is installed")
		if strings.Contains(output, "attention") {
			t.Fatal(output)
		}
		h.wantLog(log, "systemctl daemon-reload", "systemctl enable --now execution-substrate-update-window.timer")
	}
	old := map[string]bool{}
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

	for range 2 { // the second time there is no such timer
		output, code, log := h.run("remove-window")
		wantHostUpdates(t, output, code, 0, "the update window is removed")
		h.wantLog(log, "systemctl disable --now execution-substrate-update-window.timer", "systemctl daemon-reload")
		if after := h.files(); after != before {
			t.Fatalf("remove-window left\n%s\nwant\n%s", after, before)
		}
		if err := os.RemoveAll(h.path("/fake/units/execution-substrate-update-window.timer")); err != nil {
			t.Fatal(err)
		}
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
	h.write("/fake/units/"+unit+".service/MainPID", pid+"\n", 0o644)
	h.write("/proc/"+pid+"/maps", maps, 0o444)
	_ = os.Remove(h.path("/proc/" + pid + "/exe"))
	if err := os.Symlink(exe, h.path("/proc/"+pid+"/exe")); err != nil {
		h.t.Fatal(err)
	}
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
	for _, test := range []struct {
		name    string
		prepare func(h *updatesHost)
		code    int
		want    string
		log     []string
		record  string // "" when the window must leave none
	}{
		{"nothing to do", func(h *updatesHost) { h.replaced("nomad", "10", currentMaps, "/usr/bin/nomad") }, 0, "nothing to do", nil, "nothing to do"},
		{"a run is in progress and nothing to do", func(h *updatesHost) { h.write("/fake/containers", `[{"Id": "1", "Names": ["/run-1"]}]`, 0o644) }, 0, "nothing to do", nil, "nothing to do"},
		{"Docker runs a replaced library", func(h *updatesHost) { h.replaced("docker", "10", currentMaps+replacedLibrary, "/usr/bin/dockerd") }, 0,
			"restarting docker, which runs files that an update replaced: /usr/lib/x86_64-linux-gnu/libc.so.6",
			[]string{"systemctl stop es", "systemctl restart docker", "nomad_acl placement", "systemctl start es"}, "restarted docker, restarted es"},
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
		}, 0, "nothing to do", nil, "nothing to do"},
		{"Docker has a security update", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Reading\nInst libc6 [1] (2)\nInst docker.io [29.1] (29.2 Ubuntu)\nConf docker.io (29.2)\n", 0o644)
		}, 0, "security updates that the daily run holds back, of docker.io",
			[]string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)", "nomad_acl placement", "systemctl start es"}, "ran unattended-upgrade, restarted es"},
		{"the update fails", func(h *updatesHost) {
			h.write("/fake/packages/containerd", "2.2", 0o644)
			h.write("/fake/apt-simulation", "Inst containerd [2.2] (2.3 Ubuntu)\n", 0o644)
			h.write("/fake/fails/unattended-upgrade", "dpkg is locked", 0o644)
		}, 1, "dpkg is locked", []string{"systemctl stop es", "unattended-upgrade -v (APT_CONFIG unset)", "systemctl start es"}, ""},
		{"another package has an update", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst libc6 [1] (2)\n", 0o644)
		}, 0, "nothing to do", nil, "nothing to do"},
		{"a removed package that left its configuration", func(h *updatesHost) {
			h.write("/fake/packages/docker.io", "config-files 29.1", 0o644)
			h.write("/fake/apt-simulation", "Inst docker.io [29.1] (29.2 Ubuntu)\n", 0o644)
		}, 0, "nothing to do", nil, "nothing to do"},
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
		}, 1, "places nothing", []string{"systemctl stop es", "systemctl restart docker", "nomad_acl placement", "systemctl start es"}, ""},
		{"ES is stopped", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/units/es.service/ActiveState", "inactive\n", 0o644)
		}, 0, "restarted docker", []string{"systemctl restart docker", "nomad_acl placement"}, "restarted docker"},
		{"ES ran but was not ready before", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/health", `{"status": "unhealthy", "ready": false}`, 0o644)
		}, 0, "restarted docker", []string{"systemctl stop es", "systemctl restart docker", "nomad_acl placement", "systemctl start es"}, "restarted docker, restarted es"},
		{"Nomad is stopped", func(h *updatesHost) {
			h.replaced("docker", "10", replacedLibrary, "/usr/bin/dockerd")
			h.write("/fake/units/nomad.service/ActiveState", "inactive\n", 0o644)
		}, 0, "restarted docker", []string{"systemctl stop es", "systemctl restart docker", "systemctl start es"}, "restarted docker, restarted es"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			h := newUpdatesHost(t)
			test.prepare(h)
			started := time.Now().Unix()
			output, code, log := h.run("run-window")
			wantHostUpdates(t, output, code, test.code, test.want)
			h.wantLog(log, test.log...)
			// Nomad's node registers again only when Nomad was restarted.
			steps := strings.Join(test.log, "\n") + "\n"
			if strings.Contains(steps, "nomad_acl placement\n") {
				placement := h.read("/fake/nomad_acl-placement")
				fresh := regexp.MustCompile(` --fresh-after (\d+) `).FindStringSubmatch(placement)
				if restarted := strings.Contains(steps, "systemctl restart nomad\n"); fresh == nil || restarted && fresh[1] < fmt.Sprint(started) || !restarted && fresh[1] != "0" {
					t.Fatalf("placement ran as %q; Nomad restarted: %v", placement, restarted)
				}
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
		{"all is well", func(*updatesHost) {}, "", true},
		{"another Nomad", func(h *updatesHost) { h.write("/usr/local/bin/nomad", updatesHostNomad("2.1.0"), 0o755) },
			"attention  Nomad 2.1.0 (/usr/local/bin/nomad); upgrade-nomad moves it to the pinned 2.1.1", false},
		{"another unit file", func(h *updatesHost) {
			h.write("/etc/systemd/system/nomad.service", h.read("/etc/systemd/system/nomad.service")+"# local\n", 0o644)
		}, "attention  Nomad 2.1.1 (/usr/local/bin/nomad); upgrade-nomad moves it to the pinned 2.1.1", false},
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
			h.wantLog(log)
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
