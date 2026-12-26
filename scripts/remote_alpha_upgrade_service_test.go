package scripts_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/callerallowlist"
)

// The service upgrade (scripts/remote_alpha_upgrade_service.sh) moves the box's
// ARS, AGS or EGS to a build of a named commit. This file covers AGS, and what
// the three share; remote_alpha_upgrade_service_ars_test.go and
// remote_alpha_upgrade_service_egs_test.go cover what is ARS's and EGS's own.
// For AGS it also moves the allowlist entry "operator", which that build
// refuses, to "operator/local". These tests run its Python
// core on a host-shaped folder: the box's ags.json (the example config with
// that one entry and a key of its own), an installed AGS binary that only
// carries Go build info, the rotation's fake systemctl, a fake curl, and a
// payload whose agsconfigcheck answers like an older build's checker, which
// calls only AGS's own config.Load; the tests of the folder rule use the real
// checker built from this checkout.

const (
	upgradeServicePython  = "scripts/internal/remote_alpha_upgrade_service.py"
	upgradeServiceWrapper = "scripts/remote_alpha_upgrade_service.sh"
	agsUpgradeBackupRoot  = "var/backups/execution-substrate-ags-upgrade"
	agsUpgradeConfig      = "etc/execution-substrate/ags.json"
	agsUpgradeBinary      = "usr/local/lib/execution-substrate/bin/ags"
	agsUpgradeLock        = "run/execution-substrate-remote-alpha-user-identity.lock"
	agsUpgradeSchema      = "execution-substrate.remote-alpha.ags-upgrade.v1"
	// The commit the payload is built from, and the one the box's AGS was
	// built from. Neither has to exist: only the build info names them.
	agsUpgradeCommit = "0123456789abcdef0123456789abcdef01234567"
	agsBoxCommit     = "fedcba9876543210fedcba9876543210fedcba98"
	// The calls that change a unit in one restart of AGS, and in two.
	agsRestart  = "systemctl reset-failed ags | systemctl restart ags"
	agsRestarts = agsRestart + " | " + agsRestart
)

// The fake curl refuses to run unless -q comes first, logs the URL, and
// answers only when --cacert, --cert and --key carry exactly the three
// paths of the test host's healthcheck.env; otherwise it writes a curl
// error to stderr and exits 56, as a service that refuses a caller without
// a certificate. It answers 503 while unhealthy is in the state folder, or
// while unhealthy-after-restart-<n> is and AGS has been restarted n times;
// 200 otherwise, or the status in health-code. It writes the body, unless
// told to send it to /dev/null, and then what -w asks for with
// %%{http_code} replaced, as curl does. The body is a ready answer, or the
// content of health-body, or while AGS has been restarted n times that of
// health-body-after-restart-<n>: AGS answers /health with 200 also while it
// is not ready.
const agsUpgradeFakeCurl = `#!/usr/bin/env bash
set -u
s=%q
if [[ "${1:-}" != "-q" ]]; then echo "fake curl: -q is not the first argument" >&2; exit 99; fi
url="${@: -1}"
echo "curl $url" >> "$s/calls.log"
args=" $* "
[[ "$args" == *" --cacert /etc/execution-substrate/tls/ca.pem --cert /etc/x/op.pem --key /etc/x/op-key.pem "* ]] || \
  { echo "curl: (56) Recv failure: Connection reset by peer" >&2; exit 56; }
wformat="" prev=""
for arg in "$@"; do [[ "$prev" == "-w" ]] && wformat="$arg"; prev="$arg"; done
[[ -n "$wformat" ]] || { echo "fake curl: no -w" >&2; exit 98; }
http_code='%%{http_code}'
answer() {
  [[ "$args" == *" -o /dev/null "* ]] || printf '%%s' "$1"
  printf '%%s' "${wformat//"$http_code"/$2}"
  exit 0
}
n=$(grep -c '^systemctl restart ags$' "$s/calls.log" 2>/dev/null || true)
if [[ -e "$s/unhealthy" || -e "$s/unhealthy-after-restart-${n:-0}" ]]; then answer "" 503; fi
body='{"status":"healthy","ready":true}' code=200
[[ -e "$s/health-code" ]] && code="$(cat "$s/health-code")"
[[ -e "$s/health-body" ]] && body="$(cat "$s/health-body")"
[[ -e "$s/health-body-after-restart-${n:-0}" ]] && body="$(cat "$s/health-body-after-restart-${n:-0}")"
answer "$body" "$code"
`

// agsPayloadSettings are the build settings a real build of cmd/ags at
// agsUpgradeCommit by the upgrade's build writes, as go writes them.
const agsPayloadSettings = "build\t-buildmode=exe\nbuild\t-compiler=gc\nbuild\t-trimpath=true\nbuild\tCGO_ENABLED=0\n" +
	"build\tGOARCH=amd64\nbuild\tGOOS=linux\nbuild\tGOAMD64=v1\nbuild\tvcs=git\nbuild\tvcs.revision=" + agsUpgradeCommit + "\n" +
	"build\tvcs.time=2026-12-04T00:00:00Z\nbuild\tvcs.modified=false\n"

// agsPayloadBuild is a go1.26.12 build of cmd/ags, by its build info, with
// these build settings.
func agsPayloadBuild(settings string) []byte { return servicePayloadBuild("ags", settings) }

func servicePayloadBuild(service, settings string) []byte {
	return goBinaryWithBuildInfo("go1.26.12", "path\texecution-substrate/cmd/"+service+"\nmod\texecution-substrate\t(devel)\t\n"+settings)
}

var (
	boxAGSBuild = stampedBinary("ags", "go1.26.1", agsBoxCommit, "false")
	newAGSBuild = agsPayloadBuild(agsPayloadSettings)
)

// agsHost is a host-shaped folder for one service's upgrade: AGS's, unless
// newARSHost or newEGSHost made it.
type agsHost struct {
	t       *testing.T
	service string
	root    string
	bin     string
	state   string
	payload string
	checker string // the real config checker, built for this machine
	seedHex string // the config's private key, which no output may show; "" for ARS, which has none
	env     []string
}

// agsBoxConfig is ags.json as stage 0 (box run 45) found it: the example
// config's shape, the allowlist ["operator", "service/control-plane"], and
// a signing key of its own (AGS refuses the example's).
func agsBoxConfig(t *testing.T) ([]byte, string) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(mustRead(t, repoPath(".examples/config/ags.operator_and_control_plane.json"))), &doc); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	seedHex := hex.EncodeToString(private.Seed())
	doc["signer"] = map[string]any{"algorithm": "ed25519", "key_id": "ags-" + hex.EncodeToString(sum[:8]),
		"private_key_hex": seedHex, "public_key_hex": hex.EncodeToString(public)}
	doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator", "service/control-plane"}}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n'), seedHex
}

func newAGSHost(t *testing.T, checker string) *agsHost {
	t.Helper()
	config, seedHex := agsBoxConfig(t)
	h := newServiceHost(t, "ags", checker, config, boxAGSBuild, newAGSBuild)
	h.seedHex = seedHex
	h.tool("systemctl", fmt.Sprintf(rotationFakeSystemctl, h.state, h.root))
	h.tool("curl", fmt.Sprintf(agsUpgradeFakeCurl, h.state))
	return h
}

// serviceMainPIDs are the main process IDs the fake systemctl gives each
// service this upgrade moves.
var serviceMainPIDs = map[string]string{"ars": "4101", "egs": "4102", "ags": "4103"}

// newServiceHost lays out a host for one service's upgrade, without its fake
// systemctl and curl: the config, the installed binary, healthcheck.env, and
// a payload of newBuild and the checker.
func newServiceHost(t *testing.T, service, checker string, config, installed, newBuild []byte) *agsHost {
	t.Helper()
	base := t.TempDir()
	h := &agsHost{t: t, service: service, root: filepath.Join(base, "root"), bin: filepath.Join(base, "bin"), state: filepath.Join(base, "state"),
		payload: filepath.Join(base, "payload"), checker: checker}
	proc := filepath.Join(h.state, "proc", serviceMainPIDs[service])
	for _, dir := range []string{h.bin, h.state, h.path("etc/execution-substrate"), h.path("usr/local/lib/execution-substrate/bin"),
		h.path("var/backups"), h.path("run"), proc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The test process's umask must not decide a mode.
	if err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chmod(path, 0o755)
	}); err != nil {
		t.Fatal(err)
	}
	// The service's main process sees the host's files.
	if err := os.Symlink("/", filepath.Join(proc, "root")); err != nil {
		t.Fatal(err)
	}
	h.write(h.config(), config, 0o640)
	h.write(h.binary(), installed, 0o755)
	h.write("etc/execution-substrate/healthcheck.env",
		[]byte("CA_CERT=/etc/execution-substrate/tls/ca.pem\nOPERATOR_CERT=/etc/x/op.pem\nOPERATOR_KEY=/etc/x/op-key.pem\n"), 0o640)
	if err := os.Mkdir(h.payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.payload, 0o755); err != nil {
		t.Fatal(err)
	}
	checkerBytes, err := os.ReadFile(checker)
	if err != nil {
		t.Fatal(err)
	}
	h.writePayload(map[string][]byte{service: newBuild, service + "configcheck": checkerBytes}, nil)
	// Files the test makes take their folder's group on macOS; the IDs of
	// that group stand in for root's group and for the service's.
	info, err := os.Stat(h.path(h.config()))
	if err != nil {
		t.Fatal(err)
	}
	gid := fmt.Sprint(info.Sys().(*syscall.Stat_t).Gid)
	h.env = []string{"SERVICE_UPGRADE_TEST_ROOT_GID=" + gid, "SERVICE_UPGRADE_TEST_GID_" + strings.ToUpper(service) + "=" + gid}
	return h
}

// tool writes a fake program of the host's.
func (h *agsHost) tool(name, script string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.bin, name), []byte(script), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// writePayload writes the payload's files and a provenance.json that lists
// their SHA-256, with the fields in change changed (a nil value removes
// one).
func (h *agsHost) writePayload(files map[string][]byte, change map[string]any) {
	h.t.Helper()
	sums := map[string]any{}
	for name, data := range files {
		path := filepath.Join(h.payload, name)
		_ = os.Remove(path)
		if err := os.WriteFile(path, data, 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			h.t.Fatal(err)
		}
		sums[name] = sha256Hex(data)
	}
	prov := map[string]any{"schema": "execution-substrate.remote-alpha." + h.service + "-upgrade-payload.v1", "commit": agsUpgradeCommit,
		"go_version": "go1.26.12", "vcs_modified": false, "sha256": sums, "built_at": "2026-12-04T23:30:00Z"}
	for key, value := range change {
		if value == nil {
			delete(prov, key)
		} else {
			prov[key] = value
		}
	}
	path := filepath.Join(h.payload, "provenance.json")
	_ = os.Remove(path)
	writeJSONFile(h.t, path, prov)
	if err := os.Chmod(path, 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// payloadFile replaces one payload file and records its SHA-256, so that
// only the check under test can refuse.
func (h *agsHost) payloadFile(name string, data []byte) {
	h.t.Helper()
	files := map[string][]byte{}
	for _, n := range []string{h.service, h.service + "configcheck"} {
		blob, err := os.ReadFile(filepath.Join(h.payload, n))
		if err != nil {
			h.t.Fatal(err)
		}
		files[n] = blob
	}
	files[name] = data
	h.writePayload(files, nil)
}

// payloadBytes is a payload file's bytes.
func (h *agsHost) payloadBytes(name string) []byte {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.payload, name))
	if err != nil {
		h.t.Fatal(err)
	}
	return data
}

func (h *agsHost) path(rel string) string { return filepath.Join(h.root, filepath.FromSlash(rel)) }

// config, binary and backupRoot are the service's, relative to the root.
func (h *agsHost) config() string { return "etc/execution-substrate/" + h.service + ".json" }
func (h *agsHost) binary() string { return "usr/local/lib/execution-substrate/bin/" + h.service }
func (h *agsHost) backupRoot() string {
	return "var/backups/execution-substrate-" + h.service + "-upgrade"
}

func (h *agsHost) write(rel string, data []byte, mode os.FileMode) {
	h.t.Helper()
	path := h.path(rel)
	_ = os.Remove(path)
	if err := os.WriteFile(path, data, mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *agsHost) read(rel string) []byte {
	h.t.Helper()
	data, err := os.ReadFile(h.path(rel))
	if err != nil {
		h.t.Fatal(err)
	}
	return data
}

func (h *agsHost) mark(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *agsHost) calls(prefix string) []string {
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

// serviceCalls is every systemctl call other than the reads.
func (h *agsHost) serviceCalls() []string {
	var out []string
	for _, call := range h.calls("systemctl") {
		if !strings.HasPrefix(call, "systemctl is-active") && !strings.HasPrefix(call, "systemctl show") {
			out = append(out, call)
		}
	}
	return out
}

// command is the upgrade's command args[0] for the service, with the rest of
// args.
func (h *agsHost) command(args ...string) *exec.Cmd {
	cmd := exec.Command("python3", append([]string{"-I", "-B", repoPath(upgradeServicePython), "--host-root", h.root, args[0], "--service", h.service}, args[1:]...)...)
	cmd.Dir = h.state
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "SERVICE_UPGRADE_TEST_") {
			env = append(env, entry)
		}
	}
	cmd.Env = append(append(env,
		"SERVICE_UPGRADE_TEST_SYSTEMCTL="+filepath.Join(h.bin, "systemctl"),
		"SERVICE_UPGRADE_TEST_CURL="+filepath.Join(h.bin, "curl"),
		"SERVICE_UPGRADE_TEST_PROC="+filepath.Join(h.state, "proc"),
		"SERVICE_UPGRADE_TEST_WAIT_SECONDS=1",
	), h.env...)
	return cmd
}

func (h *agsHost) run(args ...string) (string, string, int) {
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
	h.noKey("output of "+strings.Join(args, " "), stdout.String()+stderr.String())
	return stdout.String(), stderr.String(), code
}

// noKey fails the test when text shows the config's private key.
func (h *agsHost) noKey(what, text string) {
	h.t.Helper()
	if h.seedHex != "" && strings.Contains(text, h.seedHex) {
		h.t.Fatalf("the %s shows the private key of %s.json", what, h.service)
	}
}

func (h *agsHost) report(stdout, stderr string, code int) map[string]any {
	h.t.Helper()
	var report map[string]any
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		h.t.Fatalf("no JSON report (exit %d): %v\nstdout %s\nstderr %s", code, err, stdout, stderr)
	}
	return report
}

func (h *agsHost) check(extra ...string) (map[string]any, string, int) {
	h.t.Helper()
	stdout, stderr, code := h.run(append([]string{"check", "--payload", h.payload, "--commit", agsUpgradeCommit}, extra...)...)
	return h.report(stdout, stderr, code), stderr, code
}

func (h *agsHost) apply() (map[string]any, string, int) {
	h.t.Helper()
	stdout, stderr, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	return h.report(stdout, stderr, code), stderr, code
}

// upgrade runs apply and requires it to upgrade.
func (h *agsHost) upgrade() map[string]any {
	h.t.Helper()
	report, stderr, code := h.apply()
	if code != 0 || report["result"] != "upgraded" {
		h.t.Fatalf("apply exit %d result %v failure %v problems %v\nstderr %s", code, report["result"], report["failure"], report["problems"], stderr)
	}
	return report
}

func (h *agsHost) rollback(dir string) (map[string]any, string, int) {
	h.t.Helper()
	stdout, stderr, code := h.run("rollback", "--backup-dir", dir)
	if strings.TrimSpace(stdout) == "" {
		return nil, stderr, code
	}
	return h.report(stdout, stderr, code), stderr, code
}

func (h *agsHost) requireCheck(result string) map[string]any {
	h.t.Helper()
	report, stderr, code := h.check()
	if code != 0 || report["result"] != result {
		h.t.Fatalf("check: exit %d result %v problems %v, want %s\nstderr %s", code, report["result"], report["problems"], result, stderr)
	}
	return report
}

func (h *agsHost) backupDirs() []string {
	h.t.Helper()
	entries, err := os.ReadDir(h.path(h.backupRoot()))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		out = append(out, filepath.Join(h.path(h.backupRoot()), entry.Name()))
	}
	return out
}

// onlyBackup is the one backup folder, which must be there.
func (h *agsHost) onlyBackup() string {
	h.t.Helper()
	dirs := h.backupDirs()
	if len(dirs) != 1 {
		h.t.Fatalf("backup folders %v, want one", dirs)
	}
	return dirs[0]
}

// pausedRun starts the upgrade with args and waits until it is paused at
// point (SERVICE_UPGRADE_TEST_PAUSE_AT). resume lets it go on and returns its
// output and exit status.
func (h *agsHost) pausedRun(point string, args ...string) (resume func() (string, int)) {
	h.t.Helper()
	_, resume = h.pausedProcess(point, args...)
	return resume
}

// pausedProcess is pausedRun, and gives the process as well.
func (h *agsHost) pausedProcess(point string, args ...string) (process *os.Process, resume func() (string, int)) {
	h.t.Helper()
	marker := filepath.Join(h.state, "paused")
	cmd := h.command(args...)
	cmd.Env = append(cmd.Env, "SERVICE_UPGRADE_TEST_PAUSE_AT="+point, "SERVICE_UPGRADE_TEST_PAUSE_MARKER="+marker)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Lstat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			h.t.Fatalf("%s did not reach %s:\n%s", args[0], point, out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cmd.Process, func() (string, int) {
		h.t.Helper()
		if err := os.Remove(marker); err != nil {
			h.t.Fatal(err)
		}
		code := 0
		if err := cmd.Wait(); err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				h.t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		h.noKey("output of "+strings.Join(args, " "), out.String())
		return out.String(), code
	}
}

func (h *agsHost) record(dir, name string) map[string]any {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		h.t.Fatal(err)
	}
	h.noKey(name, string(data))
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		h.t.Fatal(err)
	}
	return doc
}

// tree is every file and folder under the host root and the payload, with
// its mode and contents, the user identity lock file aside (apply and
// rollback make it when it is missing).
func (h *agsHost) tree() map[string]string {
	h.t.Helper()
	out := map[string]string{}
	for _, top := range []string{h.root, h.payload} {
		err := filepath.WalkDir(top, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == h.path(agsUpgradeLock) {
				return nil
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			value := info.Mode().String()
			if info.Mode().IsRegular() {
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				value += " " + sha256Hex(data)
			} else if info.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				value += " -> " + target
			}
			out[path] = value
			return nil
		})
		if err != nil {
			h.t.Fatal(err)
		}
	}
	return out
}

func requireSameTree(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if reflect.DeepEqual(before, after) {
		return
	}
	var diff []string
	for path, value := range after {
		if before[path] != value {
			diff = append(diff, fmt.Sprintf("%s: %q -> %q", path, before[path], value))
		}
	}
	for path, value := range before {
		if _, ok := after[path]; !ok {
			diff = append(diff, fmt.Sprintf("%s: %q removed", path, value))
		}
	}
	sort.Strings(diff)
	t.Fatalf("%s changed files:\n%s", label, strings.Join(diff, "\n"))
}

func problemsOf(report map[string]any) []string {
	var out []string
	if list, ok := report["problems"].([]any); ok {
		for _, p := range list {
			out = append(out, fmt.Sprint(p))
		}
	}
	return out
}

func requireProblem(t *testing.T, report map[string]any, want string) {
	t.Helper()
	for _, p := range problemsOf(report) {
		if strings.Contains(p, want) {
			return
		}
	}
	t.Fatalf("no problem names %q:\n%s", want, strings.Join(problemsOf(report), "\n"))
}

func agsConfigDoc(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// topLevelKeys lists a JSON object's keys in the order the text has them.
func topLevelKeys(t *testing.T, data []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, token.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func allowlistOf(t *testing.T, data []byte) []any {
	t.Helper()
	return agsConfigDoc(t, data)["authorization"].(map[string]any)["allowed_spiffe_path_prefixes"].([]any)
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode()
}

// runChecker runs the real agsconfigcheck on a config.
func runChecker(t *testing.T, checker, path string) (bool, string) {
	t.Helper()
	cmd := exec.Command(checker, path)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatal(err)
		}
		return false, string(out)
	}
	return true, string(out)
}

func TestAGSUpgradeCheckReportsEveryChangeAndChangesNothing(t *testing.T) {
	t.Parallel()

	h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
	before := h.tree()
	report := h.requireCheck("ready")
	requireSameTree(t, "check", before, h.tree())
	if len(h.serviceCalls()) != 0 {
		t.Fatalf("check changed a unit: %v", h.serviceCalls())
	}
	changes := fmt.Sprint(report["changes"])
	for _, want := range []string{
		"/usr/local/lib/execution-substrate/bin/ags: the build of " + agsBoxCommit + " becomes the payload's build of " + agsUpgradeCommit,
		"authorization.allowed_spiffe_path_prefixes: 'operator' becomes 'operator/local'",
	} {
		if !strings.Contains(changes, want) {
			t.Errorf("changes %s\nlack %q", changes, want)
		}
	}
	if n := len(report["changes"].([]any)); n != 2 {
		t.Errorf("%d changes, want 2: %s", n, changes)
	}
	installed := report["installed"].(map[string]any)
	if installed["revision"] != agsBoxCommit || installed["go_version"] != "go1.26.1" || installed["sha256"] != sha256Hex(boxAGSBuild) {
		t.Errorf("installed %v", installed)
	}
	verdicts := report["agsconfigcheck"].(map[string]any)
	live, candidate := verdicts["live"].(map[string]any), verdicts["candidate"].(map[string]any)
	if live["accepted"] != false || !strings.Contains(fmt.Sprint(live["output"]), "a path prefix must have at least 2 path segments") {
		t.Errorf("live verdict %v", live)
	}
	if candidate["accepted"] != true || fmt.Sprint(candidate["output"]) != "ags config accepted" {
		t.Errorf("candidate verdict %v", candidate)
	}
	if strings.Contains(fmt.Sprint(verdicts), h.root) {
		t.Errorf("a verdict names the check folder: %v", verdicts)
	}
	// The folders the checker and the config it judged were in are gone.
	entries, err := os.ReadDir(h.path("run"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("check left %v in /run", entries)
	}
	if entries, err = os.ReadDir(h.path("usr/local/lib/execution-substrate")); err != nil || len(entries) != 1 {
		t.Errorf("check left %v in /usr/local/lib/execution-substrate (%v)", entries, err)
	}
}

// The checker runs from a folder under /usr/local/lib/execution-substrate,
// on the file system AGS runs from, and /run holds only the config it
// judges, which holds AGS's private key and needs a memory file system: /run
// may not allow running programs (Ubuntu mounts it noexec), and a checker
// there could not run, so check and apply would refuse every host (red-team
// 01 of the AGS upgrade, RT93-2).
func TestAGSUpgradeRunsTheCheckerOutsideRun(t *testing.T) {
	t.Parallel()

	h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
	marker := filepath.Join(h.state, "paused")
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_PAUSE_AT=config-check-written", "SERVICE_UPGRADE_TEST_PAUSE_MARKER="+marker)
	cmd := h.command("check", "--payload", h.payload, "--commit", agsUpgradeCommit)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Lstat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("check did not reach config-check-written:\n%s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, tc := range []struct {
		parent, name string
		mode         os.FileMode
	}{
		{"usr/local/lib/execution-substrate", "agsconfigcheck", 0o750},
		{"run", "ags.json", 0o640},
	} {
		folders, err := filepath.Glob(h.path(tc.parent + "/execution-substrate-ags-upgrade-check.*"))
		if err != nil || len(folders) != 1 {
			t.Errorf("/%s holds the check folders %v (%v), want one", tc.parent, folders, err)
			continue
		}
		if mode := fileMode(t, folders[0]).Perm(); mode != 0o750 {
			t.Errorf("%s has mode %v, want 0750", folders[0], mode)
		}
		entries, err := os.ReadDir(folders[0])
		if err != nil || len(entries) != 1 || entries[0].Name() != tc.name {
			t.Errorf("%s holds %v (%v), want only %s", folders[0], entries, err, tc.name)
			continue
		}
		if mode := fileMode(t, filepath.Join(folders[0], tc.name)); mode != tc.mode {
			t.Errorf("%s/%s has mode %v, want %v", folders[0], tc.name, mode, tc.mode)
		}
	}
	// Nothing under /run can be run.
	if err := filepath.WalkDir(h.path("run"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			t.Errorf("%s under /run can be run (%v)", path, info.Mode().Perm())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil || !strings.Contains(out.String(), `"result": "ready"`) {
		t.Fatalf("check paused at config-check-written: %v\n%s", err, out.String())
	}
	for _, parent := range []string{"run", "usr/local/lib/execution-substrate"} {
		if folders, _ := filepath.Glob(h.path(parent + "/execution-substrate-ags-upgrade-check.*")); len(folders) != 0 {
			t.Errorf("check left %v", folders)
		}
	}
}

// The payload's config checker runs as the service's account with no other
// groups, never as root, so no code of the payload runs as root (mutants M01,
// M02 and M25 of the audits of the AGS upgrade). The test host root names a uid
// for the service (SERVICE_UPGRADE_TEST_UID_<NAME>: 65534, nobody) and a group
// other than root's (4243); the upgrade itself runs with root's group and a
// supplementary group, 4242, that it must not pass on; and the
// payload's checker is a script that prints whom it runs as. Starting a
// program as another account needs root, so the test runs as root and skips
// itself otherwise; go.yml runs it as root.
func TestServiceUpgradeRunsTheCheckerAsTheServiceWithNoOtherGroupsAsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() != 0 {
		t.Skip("needs root to run a program as another account")
	}
	for _, service := range []string{"ars", "ags", "egs"} {
		t.Run(service, func(t *testing.T) { requireCheckerRunsAsTheService(t, service) })
	}
}

func requireCheckerRunsAsTheService(t *testing.T, service string) {
	const serviceUID, extraGroup = 65534, 4242
	fake := filepath.Join(t.TempDir(), service+"configcheck")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"uid=$(id -u) gid=$(id -g) groups=$(id -G)\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := newHostOf(t, service, fake)
	// The stand-in for the service must pass through every folder above the
	// check folders, as the service does on the box. The test's own temporary folders are
	// 0700.
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for dir := filepath.Dir(h.root); dir != temp; dir = filepath.Dir(dir) {
		if rel, err := filepath.Rel(temp, dir); err != nil || strings.HasPrefix(rel, "..") {
			t.Skipf("the test host root %s is not under the temporary folder %s", h.root, temp)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for dir := temp; ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o001 == 0 {
			t.Skipf("others cannot pass through %s, above the test host root", dir)
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	info, err := os.Stat(h.path(h.config()))
	if err != nil {
		t.Fatal(err)
	}
	// The upgrade runs with root's group (the group of the files the test
	// made); the service's group is another one, so a checker run with root's
	// group shows. The config is root:<service>, as on the box.
	gid := info.Sys().(*syscall.Stat_t).Gid
	serviceGID := uint32(4243)
	if gid == serviceGID || gid == extraGroup {
		t.Skipf("the test's files already have the group %d", gid)
	}
	if err := os.Chown(h.path(h.config()), -1, int(serviceGID)); err != nil {
		t.Fatal(err)
	}
	groupID := "SERVICE_UPGRADE_TEST_GID_" + strings.ToUpper(service) + "="
	for i, entry := range h.env {
		if strings.HasPrefix(entry, groupID) {
			h.env[i] = fmt.Sprintf("%s%d", groupID, serviceGID)
		}
	}
	credential := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: gid, Groups: []uint32{extraGroup}}}
	// The supplementary group is there to drop.
	probe := exec.Command("id", "-G")
	probe.Dir = h.state
	probe.SysProcAttr = credential
	if out, err := probe.Output(); err != nil || !strings.Contains(" "+string(out), fmt.Sprintf(" %d", extraGroup)) {
		t.Fatalf("a process started like the upgrade has groups %q (%v), want %d among them", out, err, extraGroup)
	}

	h.env = append(h.env, fmt.Sprintf("SERVICE_UPGRADE_TEST_UID_%s=%d", strings.ToUpper(service), serviceUID))
	cmd := h.command("check", "--payload", h.payload, "--commit", agsUpgradeCommit)
	cmd.SysProcAttr = credential
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("check: %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	}
	report := h.report(stdout.String(), stderr.String(), 0)
	if report["result"] != "ready" {
		t.Fatalf("check: result %v problems %v", report["result"], problemsOf(report))
	}
	want := fmt.Sprintf("uid=%d gid=%d groups=%d", serviceUID, serviceGID, serviceGID)
	verdicts := report[service+"configcheck"].(map[string]any)
	for _, key := range []string{"candidate", "live"} {
		if got := fmt.Sprint(verdicts[key].(map[string]any)["output"]); got != want {
			t.Errorf("the checker ran on the %s config as %q, want %q", key, got, want)
		}
	}
}

// An ags account that is root is refused before the payload's checker
// runs (re-check of the AGS upgrade, D93-2, mutant N23): the checker would
// run as root.
func TestAGSUpgradeRefusesAnAGSAccountThatIsRoot(t *testing.T) {
	t.Parallel()

	marker := filepath.Join(t.TempDir(), "checker-ran")
	fake := filepath.Join(t.TempDir(), "agsconfigcheck")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ntouch '"+marker+"'\necho ags config accepted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := newAGSHost(t, fake)
	h.env = append(h.env, "SERVICE_UPGRADE_TEST_UID_AGS=0")
	before := h.tree()
	report, _, code := h.check()
	if code != 1 || report["result"] != nil {
		t.Fatalf("check: exit %d result %v problems %v", code, report["result"], problemsOf(report))
	}
	requireProblem(t, report, "the account ags is root")
	stdout, stderr, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
	if code != 1 || !strings.Contains(stdout+stderr, "the account ags is root") {
		t.Fatalf("apply: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	requireSameTree(t, "check and apply", before, h.tree())
	if _, err := os.Lstat(marker); err == nil {
		t.Fatalf("the payload's checker ran")
	}
	if len(h.serviceCalls()) != 0 {
		t.Fatalf("a refused run touched AGS: %v", h.serviceCalls())
	}
}

func TestAGSUpgradeApplyInstallsTheBuildAndMovesTheEntry(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	h := newAGSHost(t, checker)
	oldConfig := h.read(agsUpgradeConfig)
	report := h.upgrade()

	if !bytes.Equal(h.read(agsUpgradeBinary), newAGSBuild) || fileMode(t, h.path(agsUpgradeBinary)) != 0o755 {
		t.Fatalf("the binary is not the payload's ags, 0755")
	}
	newConfig := h.read(agsUpgradeConfig)
	if mode := fileMode(t, h.path(agsUpgradeConfig)); mode != 0o640 {
		t.Fatalf("ags.json mode %v", mode)
	}
	if got := fmt.Sprint(allowlistOf(t, newConfig)); got != "[operator/local service/control-plane]" {
		t.Fatalf("allowlist %s", got)
	}
	want := agsConfigDoc(t, oldConfig)
	want["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator/local", "service/control-plane"}}
	if got := agsConfigDoc(t, newConfig); !reflect.DeepEqual(got, want) {
		t.Fatalf("ags.json changed beyond the allowlist:\n%v\nwant\n%v", got, want)
	}
	if !reflect.DeepEqual(topLevelKeys(t, newConfig), topLevelKeys(t, oldConfig)) {
		t.Fatalf("key order %v, was %v", topLevelKeys(t, newConfig), topLevelKeys(t, oldConfig))
	}
	if ok, out := runChecker(t, checker, h.path(agsUpgradeConfig)); !ok {
		t.Fatalf("AGS's config.Load refuses the ags.json apply wrote: %s", out)
	}
	if got := strings.Join(h.serviceCalls(), " | "); got != agsRestart {
		t.Fatalf("unit calls %q", got)
	}

	dir := h.onlyBackup()
	if dir != report["backup_dir"] || fileMode(t, dir) != os.ModeDir|0o700 {
		t.Fatalf("backup %s (report %v) mode %v", dir, report["backup_dir"], fileMode(t, dir))
	}
	for name, data := range map[string][]byte{"ags": boxAGSBuild, "ags.json": oldConfig} {
		copied, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(copied, data) || fileMode(t, filepath.Join(dir, name)) != 0o600 {
			t.Fatalf("backup copy %s: %v, mode %v", name, err, fileMode(t, filepath.Join(dir, name)))
		}
	}
	manifest := h.record(dir, "manifest.json")
	if manifest["schema"] != "execution-substrate.remote-alpha.ags-upgrade-backup.v1" || manifest["commit"] != agsUpgradeCommit {
		t.Fatalf("manifest %v", manifest)
	}
	files := manifest["files"].([]any)
	if len(files) != 2 || files[0].(map[string]any)["new_sha256"] != sha256Hex(newAGSBuild) ||
		files[1].(map[string]any)["new_sha256"] != sha256Hex(newConfig) || files[1].(map[string]any)["sha256"] != sha256Hex(oldConfig) {
		t.Fatalf("manifest files %v", files)
	}
	summary := h.record(dir, "summary.json")
	if summary["result"] != "upgraded" || summary["schema"] != agsUpgradeSchema {
		t.Fatalf("summary %v", summary)
	}

	// Done is done: check and apply find nothing to do and change nothing.
	h.requireCheck("nothing to do")
	before := h.tree()
	report, stderr, code := h.apply()
	if code != 0 || report["result"] != "nothing to do" {
		t.Fatalf("a second apply: exit %d result %v\n%s", code, report["result"], stderr)
	}
	requireSameTree(t, "a second apply", before, h.tree())
	if got := strings.Join(h.serviceCalls(), " | "); got != agsRestart {
		t.Fatalf("a second apply restarted AGS: %q", got)
	}
}

func TestAGSUpgradeAppliesOnlyWhatDiffers(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")

	t.Run("a config already moved keeps its bytes", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		moved := bytes.Replace(h.read(agsUpgradeConfig), []byte(`"operator",`), []byte(`"operator/local",`), 1)
		h.write(agsUpgradeConfig, moved, 0o640)
		report := h.requireCheck("ready")
		if n := len(report["changes"].([]any)); n != 1 {
			t.Fatalf("changes %v", report["changes"])
		}
		h.upgrade()
		if !bytes.Equal(h.read(agsUpgradeConfig), moved) {
			t.Fatalf("apply rewrote an ags.json it had no reason to change")
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), newAGSBuild) {
			t.Fatalf("the binary was not installed")
		}
	})

	t.Run("a binary already the payload's is kept", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.write(agsUpgradeBinary, newAGSBuild, 0o755)
		before, err := os.Lstat(h.path(agsUpgradeBinary))
		if err != nil {
			t.Fatal(err)
		}
		report := h.requireCheck("ready")
		if got := fmt.Sprint(report["changes"]); strings.Contains(got, "bin/ags") {
			t.Fatalf("changes %s", got)
		}
		h.upgrade()
		after, err := os.Lstat(h.path(agsUpgradeBinary))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(before, after) {
			t.Fatalf("apply replaced a binary it had no reason to change")
		}
		if got := fmt.Sprint(allowlistOf(t, h.read(agsUpgradeConfig))); got != "[operator/local service/control-plane]" {
			t.Fatalf("allowlist %s", got)
		}
	})

	t.Run("nothing to do changes nothing", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.write(agsUpgradeBinary, newAGSBuild, 0o755)
		h.write(agsUpgradeConfig, bytes.Replace(h.read(agsUpgradeConfig), []byte(`"operator",`), []byte(`"operator/local",`), 1), 0o640)
		h.requireCheck("nothing to do")
		before := h.tree()
		report, _, code := h.apply()
		if code != 0 || report["result"] != "nothing to do" {
			t.Fatalf("apply: exit %d result %v", code, report["result"])
		}
		requireSameTree(t, "apply with nothing to do", before, h.tree())
		if len(h.serviceCalls()) != 0 || h.backupDirs() != nil {
			t.Fatalf("apply with nothing to do: calls %v backups %v", h.serviceCalls(), h.backupDirs())
		}
	})

	t.Run("operator beside operator/local is dropped, once", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		doc := agsConfigDoc(t, h.read(agsUpgradeConfig))
		doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator", "service/control-plane", "operator/local"}}
		data, _ := json.MarshalIndent(doc, "", "  ")
		h.write(agsUpgradeConfig, append(data, '\n'), 0o640)
		report := h.requireCheck("ready")
		if got := fmt.Sprint(report["changes"]); !strings.Contains(got, "the second 'operator/local' is dropped") {
			t.Fatalf("changes %s", got)
		}
		h.upgrade()
		if got := fmt.Sprint(allowlistOf(t, h.read(agsUpgradeConfig))); got != "[operator/local service/control-plane]" {
			t.Fatalf("allowlist %s", got)
		}
	})

	// Only a repeat that a move makes is dropped. AGS accepts a repeated
	// entry, and one that was there before is not the upgrade's to change.
	setAllowlist := func(t *testing.T, h *agsHost, entries ...any) {
		doc := agsConfigDoc(t, h.read(agsUpgradeConfig))
		doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": entries}
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		h.write(agsUpgradeConfig, append(data, '\n'), 0o640)
	}

	t.Run("a repeat without operator is not the upgrade's to change", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.write(agsUpgradeBinary, newAGSBuild, 0o755)
		setAllowlist(t, h, "operator/local", "service/control-plane", "service/control-plane")
		h.requireCheck("nothing to do")
	})

	t.Run("a repeat beside operator stays", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		setAllowlist(t, h, "user/a", "operator", "user/a")
		report := h.requireCheck("ready")
		if got := fmt.Sprint(report["changes"]); strings.Contains(got, "dropped") {
			t.Fatalf("changes %s", got)
		}
		h.upgrade()
		if got := fmt.Sprint(allowlistOf(t, h.read(agsUpgradeConfig))); got != "[user/a operator/local user/a]" {
			t.Fatalf("allowlist %s", got)
		}
	})

	t.Run("a repeat operator/local that a move makes after it is dropped", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		setAllowlist(t, h, "operator/local", "operator/local", "operator")
		report := h.requireCheck("ready")
		changes := report["changes"].([]any)
		dropped := 0
		for _, change := range changes {
			if strings.Contains(fmt.Sprint(change), "the second 'operator/local' is dropped") {
				dropped++
			}
		}
		if dropped != 1 {
			t.Fatalf("changes %v: want exactly one drop", changes)
		}
		h.upgrade()
		if got := fmt.Sprint(allowlistOf(t, h.read(agsUpgradeConfig))); got != "[operator/local operator/local]" {
			t.Fatalf("allowlist %s", got)
		}
	})
}

func TestAGSUpgradeRollback(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")

	t.Run("puts both files back once", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		oldConfig := h.read(agsUpgradeConfig)
		h.upgrade()
		dir := h.onlyBackup()
		report, stderr, code := h.rollback(dir)
		if code != 0 || report["result"] != "rolled_back" {
			t.Fatalf("rollback: exit %d result %v\n%s", code, report["result"], stderr)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
			t.Fatalf("rollback did not put the files back")
		}
		if fileMode(t, h.path(agsUpgradeConfig)) != 0o640 || fileMode(t, h.path(agsUpgradeBinary)) != 0o755 {
			t.Fatalf("modes after rollback: %v %v", fileMode(t, h.path(agsUpgradeConfig)), fileMode(t, h.path(agsUpgradeBinary)))
		}
		started, ended := h.record(dir, "rollback-started.json"), h.record(dir, "rollback.json")
		if started["rollback_id"] == nil || started["rollback_id"] != ended["rollback_id"] || ended["result"] != "rolled_back" {
			t.Fatalf("rollback records %v %v", started, ended)
		}
		if restoring := report["restoring"].(map[string]any); restoring["revision"] != agsBoxCommit {
			t.Fatalf("restoring %v", restoring)
		}
		if got := strings.Join(h.serviceCalls(), " | "); got != agsRestarts {
			t.Fatalf("unit calls %q", got)
		}
		h.requireCheck("ready")

		before := h.tree()
		_, stderr, code = h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "was rolled back already (result rolled_back)") {
			t.Fatalf("a second rollback: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a second rollback", before, h.tree())
	})

	// The binary goes back before ags.json (mutant M13 of the audits): a stop
	// between the two leaves the old binary with the moved entry, which it
	// accepts, never the new binary with an entry it refuses. A second
	// rollback settles the stopped one.
	t.Run("puts the binary back before ags.json", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		oldConfig := h.read(agsUpgradeConfig)
		h.upgrade()
		newConfig := h.read(agsUpgradeConfig)
		dir := h.onlyBackup()
		h.env = append(h.env, "SERVICE_UPGRADE_TEST_KILL_AT=restored-ags")
		_, _, code := h.run("rollback", "--backup-dir", dir)
		if code != -1 && code != 137 {
			t.Fatalf("rollback was not killed: exit %d", code)
		}
		h.env = h.env[:len(h.env)-1]
		if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), newConfig) {
			t.Fatalf("a rollback stopped after the binary went back did not leave the old binary and the moved entry")
		}
		report, _, code := h.check()
		if code != 1 {
			t.Fatalf("check after a stopped rollback: exit %d", code)
		}
		requireProblem(t, report, "a rollback of /var/backups/execution-substrate-ags-upgrade/")
		again, stderr, code := h.rollback(dir)
		if code != 0 || again["result"] != "rolled_back" {
			t.Fatalf("a second rollback: exit %d result %v\n%s", code, again["result"], stderr)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
			t.Fatalf("the files are not back")
		}
		h.requireCheck("ready")
	})

	// The user identity helper's allow writes ags.json after the upgrade; a
	// rollback would undo it while the user CA stays trusted.
	t.Run("refuses an ags.json another tool changed since", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		changed := bytes.Replace(h.read(agsUpgradeConfig), []byte(`"service/control-plane"`), []byte(`"service/control-plane",
      "user/claude"`), 1)
		h.write(agsUpgradeConfig, changed, 0o640)
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "/etc/execution-substrate/ags.json is neither what this backup's apply wrote nor what it replaced") ||
			!strings.Contains(stderr, "the user identity helper's allow") {
			t.Fatalf("rollback over a changed ags.json: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
		if got := strings.Join(h.serviceCalls(), " | "); got != agsRestart {
			t.Fatalf("a refused rollback touched AGS: %q", got)
		}
	})

	t.Run("refuses a folder that is not directly under the backup root", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.upgrade()
		before := h.tree()
		for _, dir := range []string{h.path("var/backups"), filepath.Join(h.onlyBackup(), "x"), t.TempDir()} {
			_, stderr, code := h.rollback(dir)
			if code != 1 || !strings.Contains(stderr, "is not a folder directly under /var/backups/execution-substrate-ags-upgrade") {
				t.Fatalf("rollback of %s: exit %d\n%s", dir, code, stderr)
			}
		}
		requireSameTree(t, "refused rollbacks", before, h.tree())
	})

	t.Run("refuses a backup whose copy does not match its manifest", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.upgrade()
		dir := h.onlyBackup()
		if err := os.WriteFile(filepath.Join(dir, "ags"), []byte("not the old binary"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := h.tree()
		_, stderr, code := h.rollback(dir)
		if code != 1 || !strings.Contains(stderr, "the backup copy of /usr/local/lib/execution-substrate/bin/ags does not match its manifest") {
			t.Fatalf("rollback of a broken backup: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused rollback", before, h.tree())
	})
}

func TestAGSUpgradeApplyRollsBackOnFailure(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		failure string
		calls   string
	}{
		{"the restart fails", func(h *agsHost) { h.mark("fail-restart-ags-once", "") },
			"systemctl restart ags failed", agsRestarts},
		{"AGS does not answer after the restart", func(h *agsHost) { h.mark("unhealthy-after-restart-1", "") },
			"AGS does not run and answer /health as ready after the restart", agsRestarts},
		{"AGS answers /health with 200 but is not ready after the restart", func(h *agsHost) {
			h.mark("health-body-after-restart-1", `{"status":"unhealthy","ready":false}`)
		}, "AGS does not run and answer /health as ready after the restart", agsRestarts},
		{"ags.json is written again as AGS starts", func(h *agsHost) {
			h.mark("write-config-once-at-restart-ags", string(h.read(agsUpgradeConfig)))
		}, "no longer holds what the upgrade wrote after ags restarted", agsRestarts},
		{"SIGTERM as AGS restarts", func(h *agsHost) { h.mark("signal-TERM-at-restart-ags", "") },
			"SIGTERM received", agsRestarts},
		{"SIGHUP as AGS restarts", func(h *agsHost) { h.mark("signal-HUP-at-restart-ags", "") },
			"SIGHUP received", agsRestarts},
		{"SIGINT as AGS restarts", func(h *agsHost) { h.mark("signal-INT-at-restart-ags", "") },
			"SIGINT received", agsRestarts},
		{"SIGQUIT as AGS restarts", func(h *agsHost) { h.mark("signal-QUIT-at-restart-ags", "") },
			"SIGQUIT received", agsRestarts},
		{"a full disk as ags.json is written", func(h *agsHost) { h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=temp-written:ags.json") },
			"No space left on device", agsRestart},
		{"a full disk as the binary is written", func(h *agsHost) { h.env = append(h.env, "SERVICE_UPGRADE_TEST_FAIL_AT=temp-written:ags") },
			"No space left on device", agsRestart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAGSHost(t, checker)
			oldConfig := h.read(agsUpgradeConfig)
			tc.prepare(h)
			report, stderr, code := h.apply()
			if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), tc.failure) {
				t.Fatalf("apply: exit %d result %v failure %v steps %v\nstderr %s", code, report["result"], report["failure"], report["rollback_steps"], stderr)
			}
			if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
				t.Fatalf("the files are not back")
			}
			if got := strings.Join(h.serviceCalls(), " | "); got != tc.calls {
				t.Fatalf("unit calls %q, want %q", got, tc.calls)
			}
			summary := h.record(h.onlyBackup(), "summary.json")
			if summary["result"] != "rolled_back" {
				t.Fatalf("summary %v", summary)
			}
			// No temporary file is left, and check is ready for another try.
			for _, dir := range []string{"etc/execution-substrate", "usr/local/lib/execution-substrate/bin"} {
				entries, _ := os.ReadDir(h.path(dir))
				for _, entry := range entries {
					if strings.Contains(entry.Name(), ".ags-upgrade.") {
						t.Fatalf("left %s/%s", dir, entry.Name())
					}
				}
			}
			h.requireCheck("ready")
		})
	}
}

// Two mutants of the audits of the AGS upgrade survive these tests, and no
// test can kill them. M16 drops apply's check for a stop signal right after
// the restart step: wait_until_up checks for one first, so a signal that
// arrives during the restart rolls back all the same (the SIGTERM to SIGQUIT
// cases above). M23 drops the fsync before a rename: only a power loss
// tells the two apart.

// apply reads the host again under its locks and before each change, so a
// change that lands after check's reading stops it (mutants M09, M10 and
// M11 of the audits of the AGS upgrade).
func TestAGSUpgradeApplyLooksAgainBeforeEachChange(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	applyArgs := func(h *agsHost) []string {
		return []string{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit}
	}
	editByHand := func(h *agsHost) []byte {
		edited := bytes.Replace(h.read(agsUpgradeConfig), []byte(`"service/control-plane"`), []byte(`"service/control-plane",
      "service/by-hand"`), 1)
		h.write(agsUpgradeConfig, edited, 0o640)
		return edited
	}

	t.Run("an unfinished upgrade that appears after check's reading", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		oldConfig := h.read(agsUpgradeConfig)
		resume := h.pausedRun("inspected", applyArgs(h)...)
		stray := h.path(agsUpgradeBackupRoot + "/.incomplete-20261205T000000Z-0123456789ab")
		for _, dir := range []string{h.path(agsUpgradeBackupRoot), stray} {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		out, code := resume()
		if code != 1 || !strings.Contains(out, "is the backup of an apply that stopped before it changed anything") ||
			!strings.Contains(out, "; nothing was changed") {
			t.Fatalf("apply: exit %d\n%s", code, out)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
			t.Fatalf("apply changed a file")
		}
		if dirs := h.backupDirs(); len(dirs) != 1 || dirs[0] != stray || len(h.serviceCalls()) != 0 {
			t.Fatalf("backups %v, calls %v", dirs, h.serviceCalls())
		}
	})

	t.Run("ags.json changed after the backup copies", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		resume := h.pausedRun("backup-copied", applyArgs(h)...)
		edited := editByHand(h)
		out, code := resume()
		if code != 1 || !strings.Contains(out, "/etc/execution-substrate/ags.json changed while apply ran; nothing was changed") {
			t.Fatalf("apply: exit %d\n%s", code, out)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), edited) {
			t.Fatalf("apply changed a file")
		}
		if dirs := h.backupDirs(); len(dirs) != 0 || len(h.serviceCalls()) != 0 {
			t.Fatalf("backups %v, calls %v", dirs, h.serviceCalls())
		}
	})

	t.Run("ags.json changed before its write", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		resume := h.pausedRun("backup-written", applyArgs(h)...)
		edited := editByHand(h)
		out, code := resume()
		if code != 1 || !strings.Contains(out, "apply failed: /etc/execution-substrate/ags.json changed while apply ran; result rolled_back") {
			t.Fatalf("apply: exit %d\n%s", code, out)
		}
		if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), edited) {
			t.Fatalf("apply wrote over the change made by hand, or installed the binary")
		}
		if summary := h.record(h.onlyBackup(), "summary.json"); summary["result"] != "rolled_back" {
			t.Fatalf("summary %v", summary)
		}
	})
}

// holdFolderLock holds an exclusive flock on a folder from another
// process, as another apply or rollback holds the backup root's, until the
// returned function is called.
func holdFolderLock(t *testing.T, path string) func() {
	t.Helper()
	cmd := exec.Command("python3", "-I", "-c", `import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
fcntl.flock(fd, fcntl.LOCK_EX)
print("held", flush=True)
sys.stdin.read()`, path)
	cmd.Dir = t.TempDir()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := stdout.Read(buf); err != nil || string(buf[:4]) != "held" {
		t.Fatalf("the lock holder did not start: %v %q", err, buf)
	}
	release := func() {
		stdin.Close()
		_ = cmd.Wait()
	}
	t.Cleanup(release)
	return release
}

// apply and rollback each take the lock on the backup root, and refuse while
// another run holds it; check and apply's first reading name such a run
// (mutants M22, M29 and M32 of the audits of the AGS upgrade).
func TestAGSUpgradeTakesTheBackupRootLock(t *testing.T) {
	t.Parallel()

	h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
	h.upgrade()
	dir := h.onlyBackup()
	// The old binary back by hand: apply has a change to make again, and the
	// backup is still one a rollback may put back.
	h.write(agsUpgradeBinary, boxAGSBuild, 0o755)
	h.requireCheck("ready")
	applyArgs := []string{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit}
	running := "an apply or rollback is running now (it holds the lock on /var/backups/execution-substrate-ags-upgrade)"
	busy := "another apply or rollback is running: it holds the lock on /var/backups/execution-substrate-ags-upgrade; nothing was changed"
	before := h.tree()

	release := holdFolderLock(t, h.path(agsUpgradeBackupRoot))
	report, _, code := h.check()
	if code != 1 {
		t.Fatalf("check while the lock is held: exit %d result %v", code, report["result"])
	}
	requireProblem(t, report, running)
	if stdout, stderr, code := h.run(applyArgs...); code != 1 || !strings.Contains(stdout, running) {
		t.Fatalf("apply: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if stdout, stderr, code := h.run("rollback", "--backup-dir", dir); code != 1 || !strings.Contains(stdout+stderr, busy) {
		t.Fatalf("rollback: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	release()

	// A run that takes the lock after apply's first reading: apply waits
	// for it, then refuses.
	resume := h.pausedRun("inspected", applyArgs...)
	release = holdFolderLock(t, h.path(agsUpgradeBackupRoot))
	if out, code := resume(); code != 1 || !strings.Contains(out, busy) {
		t.Fatalf("apply: exit %d\n%s", code, out)
	}
	release()

	requireSameTree(t, "refused runs", before, h.tree())
	if got := strings.Join(h.serviceCalls(), " | "); got != agsRestart {
		t.Fatalf("a refused run touched AGS: %q", got)
	}
	h.requireCheck("ready")
}

func TestAGSUpgradeRollbackFailuresAreReported(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")

	t.Run("a restart that fails in apply and again in its rollback", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.mark("fail-restart-ags-always", "")
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rolled_back_unhealthy" {
			t.Fatalf("apply: exit %d result %v steps %v", code, report["result"], report["rollback_steps"])
		}
	})

	// AGS restarted into a root folder of its own sees other files; apply
	// rolls back, and the rollback cannot show AGS the files it put back.
	t.Run("AGS restarted into a root folder of its own", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		other := t.TempDir()
		h.mark("proc-root-once-at-restart-ags", other)
		report, _, code := h.apply()
		if code != 1 || report["result"] != "rollback_failed" || !strings.Contains(fmt.Sprint(report["failure"]), "cannot see") {
			t.Fatalf("apply: exit %d result %v failure %v rollback_failure %v", code, report["result"], report["failure"], report["rollback_failure"])
		}
		check, _, code := h.check()
		if code != 1 {
			t.Fatalf("check after rollback_failed: exit %d", code)
		}
		requireProblem(t, check, "the last rollback of /var/backups/execution-substrate-ags-upgrade/")
		// Once AGS sees the host's files again, a second rollback settles it.
		if err := os.Remove(filepath.Join(h.state, "proc", "4103", "root")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/", filepath.Join(h.state, "proc", "4103", "root")); err != nil {
			t.Fatal(err)
		}
		again, stderr, code := h.rollback(h.onlyBackup())
		if code != 0 || again["result"] != "rolled_back" {
			t.Fatalf("a second rollback: exit %d result %v\n%s", code, again["result"], stderr)
		}
		h.requireCheck("ready")
	})
}

func TestAGSUpgradeAfterAKill(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	for _, tc := range []struct {
		point   string
		problem string // what check names
	}{
		{"backup-written", "is the backup of an apply that stopped before it changed anything"},
		{"temp-written:ags.json", "an upgrade did not finish"},
		{"temp-written:ags", "an upgrade did not finish"},
		{"write-summary.json", "an upgrade did not finish"},
	} {
		t.Run(tc.point, func(t *testing.T) {
			t.Parallel()

			h := newAGSHost(t, checker)
			oldConfig := h.read(agsUpgradeConfig)
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_KILL_AT="+tc.point)
			_, _, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			if code != -1 && code != 137 {
				t.Fatalf("apply was not killed: exit %d", code)
			}
			h.env = h.env[:len(h.env)-1]
			// ags.json is written before the binary (mutants M12 and M31 of
			// the audits): a stop between the two writes leaves the old
			// binary with the moved entry, which it accepts.
			switch tc.point {
			case "backup-written", "temp-written:ags.json":
				if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
					t.Fatalf("a kill at %s left a changed file", tc.point)
				}
			case "temp-written:ags":
				if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) {
					t.Fatalf("a kill as the binary was written left another binary")
				}
				if got := fmt.Sprint(allowlistOf(t, h.read(agsUpgradeConfig))); got != "[operator/local service/control-plane]" {
					t.Fatalf("a kill as the binary was written left the allowlist %s: ags.json was not written first", got)
				}
			}
			report, _, code := h.check()
			if code != 1 {
				t.Fatalf("check after a kill: exit %d", code)
			}
			requireProblem(t, report, tc.problem)
			if strings.HasPrefix(tc.point, "temp-written") {
				requireProblem(t, report, "was left by an upgrade that was stopped while it wrote files")
			}
			// apply refuses until it is settled.
			before := h.tree()
			if report, _, code := h.apply(); code != 1 || len(problemsOf(report)) == 0 {
				t.Fatalf("apply after a kill: exit %d result %v", code, report["result"])
			}
			requireSameTree(t, "apply after a kill", before, h.tree())
			dirs := h.backupDirs()
			if len(dirs) != 1 {
				t.Fatalf("backups %v", dirs)
			}
			result, stderr, code := h.rollback(dirs[0])
			want := "rolled_back"
			if tc.point == "backup-written" {
				want = "removed_incomplete_backup"
			}
			if code != 0 || result["result"] != want {
				t.Fatalf("rollback: exit %d result %v\n%s", code, result["result"], stderr)
			}
			if !bytes.Equal(h.read(agsUpgradeBinary), boxAGSBuild) || !bytes.Equal(h.read(agsUpgradeConfig), oldConfig) {
				t.Fatalf("the files are not back")
			}
			h.requireCheck("ready")
		})
	}
}

func TestAGSUpgradeCheckRefuses(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	checkerBytes, err := os.ReadFile(checker)
	if err != nil {
		t.Fatal(err)
	}
	editConfig := func(t *testing.T, h *agsHost, change func(doc map[string]any)) {
		doc := agsConfigDoc(t, h.read(agsUpgradeConfig))
		change(doc)
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		h.write(agsUpgradeConfig, append(data, '\n'), 0o640)
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, h *agsHost) []string // returns extra check arguments
		problem string
	}{
		{"the payload is of another commit", func(t *testing.T, h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, map[string]any{"commit": agsBoxCommit})
			return nil
		}, "the payload was built from"},
		{"a payload file does not match its provenance", func(t *testing.T, h *agsHost) []string {
			f, err := os.OpenFile(filepath.Join(h.payload, "agsconfigcheck"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.Write([]byte("x"))
			f.Close()
			return nil
		}, "the payload file agsconfigcheck does not match its provenance"},
		{"the payload's ags is a build of a modified checkout", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("ags", "go1.26.12", agsUpgradeCommit, "true"))
			return nil
		}, "the payload file ags is not, by its own Go build info, a clean go1.26.12 build of execution-substrate/cmd/ags"},
		{"the payload's ags is another program", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("es", "go1.26.12", agsUpgradeCommit, "false"))
			return nil
		}, "package 'execution-substrate/cmd/es'"},
		{"the payload's ags names another commit", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("ags", "go1.26.12", agsBoxCommit, "false"))
			return nil
		}, "vcs.revision '" + agsBoxCommit + "'"},
		{"the payload's ags is built with another Go", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("ags", "go1.26.1", agsUpgradeCommit, "false"))
			return nil
		}, "Go 'go1.26.1'"},
		{"the payload's ags carries a DefaultGODEBUG", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", agsPayloadBuild(strings.Replace(agsPayloadSettings, "build\tGOAMD64=v1\n",
				"build\tGOAMD64=v1\nbuild\tDefaultGODEBUG=tlsrsakex=1\n", 1)))
			return nil
		}, "the payload file ags does not carry exactly the Go build settings the remote alpha build writes: it carries DefaultGODEBUG=tlsrsakex=1"},
		{"the payload's ags is built for another GOAMD64", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", agsPayloadBuild(strings.Replace(agsPayloadSettings, "GOAMD64=v1", "GOAMD64=v3", 1)))
			return nil
		}, "the payload file ags does not carry exactly the Go build settings the remote alpha build writes: it carries GOAMD64=v3"},
		{"the payload's ags is built with cgo", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", agsPayloadBuild(strings.Replace(agsPayloadSettings, "CGO_ENABLED=0", "CGO_ENABLED=1", 1)))
			return nil
		}, "the payload file ags does not carry exactly the Go build settings the remote alpha build writes: it carries CGO_ENABLED=1"},
		{"the payload's ags is built with build tags", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", agsPayloadBuild(agsPayloadSettings+"build\t-tags=netgo\n"))
			return nil
		}, "it carries -tags=netgo"},
		{"the payload's ags is built without -trimpath", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", agsPayloadBuild(strings.Replace(agsPayloadSettings, "build\t-trimpath=true\n", "", 1)))
			return nil
		}, "the payload file ags does not carry exactly the Go build settings the remote alpha build writes: it lacks -trimpath"},
		{"the payload's ags names a build setting twice", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", agsPayloadBuild("build\t-trimpath=false\n"+agsPayloadSettings))
			return nil
		}, "the payload file ags: the Go build info repeats a build setting"},
		{"the payload's ags is not a Go binary", func(t *testing.T, h *agsHost) []string {
			h.payloadFile("ags", []byte("#!/bin/sh\n"))
			return nil
		}, "the payload file ags: not a 64-bit little-endian ELF file"},
		{"provenance names another Go", func(t *testing.T, h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, map[string]any{"go_version": "go1.26.1"})
			return nil
		}, "the payload was not built with go1.26.12 from a clean checkout"},
		{"provenance says the checkout was modified", func(t *testing.T, h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": h.payloadBytes("agsconfigcheck")}, map[string]any{"vcs_modified": true})
			return nil
		}, "the payload was not built with go1.26.12 from a clean checkout"},
		{"provenance has another field", func(t *testing.T, h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, map[string]any{"note": "x"})
			return nil
		}, "provenance.json is not one of this upgrade's builds"},
		{"the payload holds another file", func(t *testing.T, h *agsHost) []string {
			if err := os.WriteFile(filepath.Join(h.payload, "extra"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the payload folder holds"},
		{"the payload folder is writable by its group", func(t *testing.T, h *agsHost) []string {
			if err := os.Chmod(h.payload, 0o775); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the payload folder must be a folder that root owns"},
		{"a folder above the payload is writable by its group", func(t *testing.T, h *agsHost) []string {
			if err := os.Chmod(filepath.Dir(h.payload), 0o775); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "someone other than root can replace the payload folder: the folder " + "%s is writable by its group or others (0775) without the sticky bit"},
		{"a payload file has a second link", func(t *testing.T, h *agsHost) []string {
			if err := os.Link(filepath.Join(h.payload, "ags"), filepath.Join(filepath.Dir(h.payload), "ags-link")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the payload file ags must be root:root with one link"},
		{"the payload folder is reached through a symbolic link", func(t *testing.T, h *agsHost) []string {
			link := filepath.Join(filepath.Dir(h.payload), "payload-link")
			if err := os.Symlink(h.payload, link); err != nil {
				t.Fatal(err)
			}
			h.payload = link
			return nil
		}, "must be an absolute path without symbolic links"},
		{"the commit is not a full SHA-1", func(t *testing.T, h *agsHost) []string { return []string{"--commit", "0123456"} },
			"the commit must be a full lower-case 40-character SHA-1"},
		{"the installed binary is another program", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeBinary, stampedBinary("es", "go1.26.12", agsBoxCommit, "false"), 0o755)
			return nil
		}, "is a build of 'execution-substrate/cmd/es', not of execution-substrate/cmd/ags"},
		{"the installed binary is a build of a modified checkout", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeBinary, stampedBinary("ags", "go1.26.1", agsBoxCommit, "true"), 0o755)
			return nil
		}, "this upgrade replaces only a clean build"},
		{"the installed binary is not a Go binary", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeBinary, []byte("#!/bin/sh\n"), 0o755)
			return nil
		}, "not a 64-bit little-endian ELF file"},
		{"the installed binary is writable by its group", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeBinary, boxAGSBuild, 0o775)
			return nil
		}, "/usr/local/lib/execution-substrate/bin/ags is not a file root:root 0755 with one link"},
		{"ags.json can be read by others", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, h.read(agsUpgradeConfig), 0o644)
			return nil
		}, "/etc/execution-substrate/ags.json is not a file root:ags 0640 with one link"},
		{"ags.json is a symbolic link", func(t *testing.T, h *agsHost) []string {
			moved := h.path("etc/execution-substrate/ags.real.json")
			if err := os.Rename(h.path(agsUpgradeConfig), moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, h.path(agsUpgradeConfig)); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "/etc/execution-substrate/ags.json is a symbolic link"},
		{"ags.json repeats a key", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"http": {}`), 0o640)
			return nil
		}, "the key 'http' appears twice"},
		{"ags.json has keys that differ only in letter case", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"Authorization": {}`), 0o640)
			return nil
		}, "differ only in letter case"},
		{"ags.json holds half a surrogate pair", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"note": "\ud800"`), 0o640)
			return nil
		}, "of half a UTF-16 surrogate pair, which AGS reads as U+FFFD"},
		{"ags.json holds Infinity", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"note": Infinity`), 0o640)
			return nil
		}, "Infinity is not JSON"},
		{"ags.json holds NaN", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"note": NaN`), 0o640)
			return nil
		}, "NaN is not JSON"},
		{"ags.json holds a number too large for a 64-bit float", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"note": 1e999`), 0o640)
			return nil
		}, "the number 1e999 is too large for AGS to read"},
		{"ags.json has a key that is not ASCII", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"ſecurity": {}`), 0o640)
			return nil
		}, "ecurity' is not ASCII"},
		{"ags.json is not UTF-8", func(t *testing.T, h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), "\"note\": \"\xff\""), 0o640)
			return nil
		}, "/etc/execution-substrate/ags.json is not UTF-8"},
		{"ags.json names a bind address with a port", func(t *testing.T, h *agsHost) []string {
			editConfig(t, h, func(doc map[string]any) { doc["http"].(map[string]any)["bind_address"] = "127.0.0.1:8444" })
			return nil
		}, "ags.json has no http.bind_address (an address without a port) and http.port"},
		{"ags.json names port 0", func(t *testing.T, h *agsHost) []string {
			editConfig(t, h, func(doc map[string]any) { doc["http"].(map[string]any)["port"] = 0 })
			return nil
		}, "ags.json has no http.bind_address (an address without a port) and http.port"},
		{"ags.json names a port that is not a number", func(t *testing.T, h *agsHost) []string {
			editConfig(t, h, func(doc map[string]any) { doc["http"].(map[string]any)["port"] = true })
			return nil
		}, "ags.json has no http.bind_address (an address without a port) and http.port"},
		{"ags.json has no allowlist", func(t *testing.T, h *agsHost) []string {
			editConfig(t, h, func(doc map[string]any) { delete(doc, "authorization") })
			return nil
		}, "ags.json has no authorization.allowed_spiffe_path_prefixes list of strings"},
		{"another one-segment entry the new AGS refuses", func(t *testing.T, h *agsHost) []string {
			editConfig(t, h, func(doc map[string]any) {
				doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator", "service"}}
			})
			return nil
		}, "AGS at the payload's commit would refuse the ags.json apply would write: ags config refused: authorization.allowed_spiffe_path_prefixes[1]"},
		{"a field the new AGS does not know", func(t *testing.T, h *agsHost) []string {
			editConfig(t, h, func(doc map[string]any) { doc["extra"] = true })
			return nil
		}, "unknown field"},
		{"the unit starts another program", func(t *testing.T, h *agsHost) []string {
			h.mark("execstart-ags", "ExecStart={ path=/usr/local/bin/ags ; argv[]=/usr/local/bin/ags -config /etc/execution-substrate/ags.json ; ignore_errors=no }\n")
			return nil
		}, "ags.service does not start /usr/local/lib/execution-substrate/bin/ags with -config /etc/execution-substrate/ags.json"},
		{"the unit starts another program with the binary's arguments", func(t *testing.T, h *agsHost) []string {
			h.mark("execstart-ags", "ExecStart={ path=/usr/local/bin/other ; argv[]=/usr/local/lib/execution-substrate/bin/ags -config /etc/execution-substrate/ags.json ; ignore_errors=no }\n")
			return nil
		}, "ags.service does not start /usr/local/lib/execution-substrate/bin/ags with -config /etc/execution-substrate/ags.json"},
		{"the unit reads another config", func(t *testing.T, h *agsHost) []string {
			h.mark("execstart-ags", "ExecStart={ path=/usr/local/lib/execution-substrate/bin/ags ; argv[]=/usr/local/lib/execution-substrate/bin/ags -config /etc/ags.json ; ignore_errors=no }\n")
			return nil
		}, "ags.service does not start"},
		{"AGS does not answer", func(t *testing.T, h *agsHost) []string { h.mark("unhealthy", ""); return nil },
			"AGS must run and answer /health as ready before the upgrade"},
		{"AGS answers /health with 200 but is not ready", func(t *testing.T, h *agsHost) []string {
			h.mark("health-body", `{"status":"unhealthy","ready":false}`)
			return nil
		}, "AGS must run and answer /health as ready before the upgrade"},
		{"AGS is not active", func(t *testing.T, h *agsHost) []string { h.mark("inactive-ags", ""); return nil },
			"AGS must run and answer /health as ready before the upgrade"},
		{"AGS sees another file at the binary's path", func(t *testing.T, h *agsHost) []string {
			other := t.TempDir()
			for _, dir := range []string{"etc/execution-substrate", "usr/local/lib/execution-substrate/bin"} {
				if err := os.MkdirAll(filepath.Join(other, strings.TrimPrefix(h.root, "/"), dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, rel := range []string{agsUpgradeConfig, agsUpgradeBinary} {
				if err := os.WriteFile(filepath.Join(other, strings.TrimPrefix(h.root, "/"), rel), h.read(rel), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			root := filepath.Join(h.state, "proc", "4103", "root")
			if err := os.Remove(root); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, root); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "ags sees another file at /usr/local/lib/execution-substrate/bin/ags than the host has there"},
		{"AGS has no main process", func(t *testing.T, h *agsHost) []string { h.mark("mainpid-ags", "0"); return nil },
			"ags.service has no main process"},
		{"healthcheck.env can be written by others", func(t *testing.T, h *agsHost) []string {
			h.write("etc/execution-substrate/healthcheck.env", h.read("etc/execution-substrate/healthcheck.env"), 0o666)
			return nil
		}, "healthcheck.env is not a file root owns with one link that neither its group nor others can write"},
		{"the config folder is writable by its group", func(t *testing.T, h *agsHost) []string {
			if err := os.Chmod(h.path("etc/execution-substrate"), 0o775); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the folder /etc/execution-substrate is writable by its group or others (0775)"},
		{"the binary folder is writable by others", func(t *testing.T, h *agsHost) []string {
			if err := os.Chmod(h.path("usr/local/lib/execution-substrate/bin"), 0o757); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the folder /usr/local/lib/execution-substrate/bin is writable by its group or others (0757)"},
		{"/run is writable by others", func(t *testing.T, h *agsHost) []string {
			if err := os.Chmod(h.path("run"), 0o777); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the folder /run is writable by its group or others (0777)"},
		{"a temporary file of a stopped upgrade", func(t *testing.T, h *agsHost) []string {
			h.write("etc/execution-substrate/.ags.json.ags-upgrade.0011223344556677", []byte("{}"), 0o600)
			return nil
		}, "/etc/execution-substrate/.ags.json.ags-upgrade.0011223344556677 was left by an upgrade"},
		{"a folder named like a temporary file", func(t *testing.T, h *agsHost) []string {
			if err := os.Mkdir(h.path("usr/local/lib/execution-substrate/bin/.ags.ags-upgrade.x"), 0o755); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "is a folder named like an upgrade's temporary file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAGSHost(t, checker)
			extra := tc.prepare(t, h)
			before := h.tree()
			report, _, code := h.check(extra...)
			if code != 1 || report["result"] != nil || report["changes"] != nil {
				t.Fatalf("check: exit %d result %v changes %v problems %v", code, report["result"], report["changes"], problemsOf(report))
			}
			problem := tc.problem
			if strings.Contains(problem, "%s") {
				problem = fmt.Sprintf(problem, filepath.Dir(h.payload))
			}
			requireProblem(t, report, problem)
			requireSameTree(t, "check", before, h.tree())
			// apply refuses for the same reason and changes nothing.
			stdout, stderr, code := h.run(append([]string{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit}, extra...)...)
			if code != 1 || !strings.Contains(stdout+stderr, problem) {
				t.Fatalf("apply: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
			}
			requireSameTree(t, "apply", before, h.tree())
			if len(h.serviceCalls()) != 0 {
				t.Fatalf("a refused run touched AGS: %v", h.serviceCalls())
			}
		})
	}
}

// withMember adds a member to the end of a JSON object's text, so that a
// key may repeat one already there.
func withMember(t *testing.T, data []byte, member string) []byte {
	t.Helper()
	text := strings.TrimRight(string(data), "\n \t")
	if !strings.HasSuffix(text, "}") {
		t.Fatalf("not an object: %q", text)
	}
	text = strings.TrimRight(text[:len(text)-1], "\n \t")
	return []byte(text + ",\n  " + member + "\n}\n")
}

// holdLock holds an flock on path from another process until the returned
// function is called.
func holdLock(t *testing.T, path string, how int) func() {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	// A child process holds it, as another tool would.
	cmd := exec.Command("python3", "-I", "-c", `import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.flock(fd, int(sys.argv[2]))
print("held", flush=True)
sys.stdin.read()`, path, fmt.Sprint(how))
	cmd.Dir = t.TempDir()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := stdout.Read(buf); err != nil || string(buf[:4]) != "held" {
		t.Fatalf("the lock holder did not start: %v %q", err, buf)
	}
	f.Close()
	release := func() {
		stdin.Close()
		_ = cmd.Wait()
	}
	t.Cleanup(release)
	return release
}

func TestAGSUpgradeTakesTheUserIdentityLock(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	busy := "another apply or rollback of this upgrade, a run of the user identity helper " +
		"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), " +
		"of the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh), of the host updates " +
		"(scripts/remote_alpha_host_updates.sh), of the ES config/TLS " +
		"preparation (scripts/remote_alpha_prepare_es_config_tls.sh), of the ARS or EGS hardening " +
		"(scripts/remote_alpha_harden_ars_service.sh, scripts/remote_alpha_harden_egs_service.sh) or of the recovery " +
		"reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds " +
		"/run/execution-substrate-remote-alpha-user-identity.lock; nothing was changed."

	for _, how := range []struct {
		name string
		op   int
	}{{"exclusive", syscall.LOCK_EX}, {"shared", syscall.LOCK_SH}} {
		t.Run("apply and rollback refuse while another process holds it "+how.name, func(t *testing.T) {
			t.Parallel()

			h := newAGSHost(t, checker)
			h.upgrade()
			dir := h.onlyBackup()
			release := holdLock(t, h.path(agsUpgradeLock), how.op)
			before := h.tree()
			for _, args := range [][]string{
				{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit},
				{"rollback", "--backup-dir", dir},
			} {
				stdout, stderr, code := h.run(args...)
				if code != 1 || stdout != "" || !strings.Contains(stderr, busy) {
					t.Fatalf("%s: exit %d\nstdout %s\nstderr %s", args[0], code, stdout, stderr)
				}
			}
			requireSameTree(t, "refused runs", before, h.tree())
			// check does not take it.
			h.requireCheck("nothing to do")
			release()
		})
	}

	t.Run("apply holds it from before its first read to its end", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		marker := filepath.Join(h.state, "paused")
		for _, point := range []string{"user-identity-locked", "inspected", "backup-written", "config-check-written"} {
			h.env = append(h.env, "SERVICE_UPGRADE_TEST_PAUSE_AT="+point, "SERVICE_UPGRADE_TEST_PAUSE_MARKER="+marker)
			cmd := h.command("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(60 * time.Second)
			for {
				if _, err := os.Lstat(marker); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("apply did not reach %s:\n%s", point, out.String())
				}
				time.Sleep(20 * time.Millisecond)
			}
			f, err := os.OpenFile(h.path(agsUpgradeLock), os.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
				t.Fatalf("at %s the lock is free: %v", point, err)
			}
			f.Close()
			if err := os.Remove(marker); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("apply paused at %s: %v\n%s", point, err, out.String())
			}
			h.env = h.env[:len(h.env)-2]
			if point != "config-check-written" {
				// Each run upgrades; put the box back for the next point.
				if _, stderr, code := h.rollback(h.backupDirs()[len(h.backupDirs())-1]); code != 0 {
					t.Fatalf("rollback after %s: exit %d\n%s", point, code, stderr)
				}
				for _, dir := range h.backupDirs() {
					if err := os.RemoveAll(dir); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		// Free once apply has ended.
		f, err := os.OpenFile(h.path(agsUpgradeLock), os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatalf("the lock is held after apply ended: %v", err)
		}
	})

	t.Run("a lock file other accounts can open is refused", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		h.write(agsUpgradeLock, nil, 0o644)
		before := h.tree()
		_, stderr, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		if code != 1 || !strings.Contains(stderr, "can be opened by other accounts (mode 0644), and any of them could hold it and keep this upgrade, the user identity helper, the ES upgrade, the signing key rotation, the ES config/TLS preparation, the ARS and EGS hardening and the recovery reissue out") {
			t.Fatalf("apply: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused apply", before, h.tree())
	})

	t.Run("a link at the lock's path is refused", func(t *testing.T) {
		t.Parallel()

		h := newAGSHost(t, checker)
		if err := os.Symlink(filepath.Join(h.state, "elsewhere"), h.path(agsUpgradeLock)); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		if code != 1 || !strings.Contains(stderr, "cannot open the user identity helper's lock file") {
			t.Fatalf("apply: exit %d\n%s", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(h.state, "elsewhere")); err == nil {
			t.Fatalf("apply followed the link")
		}
	})
}

func TestAGSUpgradeAllowlistMovesAreTheOnesTheNewAGSNeeds(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("python3", "-I", "-B", "-c", `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
print(json.dumps(tool.ALLOWLIST_MOVES))`, repoPath(upgradeServicePython))
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var moves map[string]string
	if err := json.Unmarshal(out, &moves); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(moves, map[string]string{"operator": "operator/local"}) {
		t.Fatalf("moves %v", moves)
	}
	for from, to := range moves {
		// A move takes an entry the new AGS refuses to one it accepts.
		if err := callerallowlist.ValidatePrefix(from); err == nil {
			t.Errorf("%q is a valid prefix; the upgrade has no reason to move it", from)
		}
		if err := callerallowlist.ValidatePrefix(to); err != nil {
			t.Errorf("%q: %v", to, err)
		}
	}
}

func TestAGSUpgradeReadsGoBuildInfoLikeGo(t *testing.T) {
	t.Parallel()

	checker := buildConfigCheckBeforePathRule(t, "agsconfigcheck")
	driver := `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
version, main, settings = tool.go_build_info(open(sys.argv[2], "rb").read())
print(json.dumps({"version": version, "main": main, "settings": settings}))`
	synthetic := filepath.Join(t.TempDir(), "ags")
	if err := os.WriteFile(synthetic, newAGSBuild, 0o755); err != nil {
		t.Fatal(err)
	}
	paths := []string{synthetic}
	if isELF(t, checker) {
		paths = append(paths, checker)
	}
	for _, path := range paths {
		cmd := exec.Command("python3", "-I", "-B", "-c", driver, repoPath(upgradeServicePython), path)
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", path, err, out)
		}
		var got struct {
			Version  string            `json:"version"`
			Main     string            `json:"main"`
			Settings map[string]string `json:"settings"`
		}
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		info, err := buildinfo.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{}
		for _, s := range info.Settings {
			want[s.Key] = s.Value
		}
		if got.Version != info.GoVersion || got.Main != info.Path || !reflect.DeepEqual(got.Settings, want) {
			t.Fatalf("%s: the upgrade reads %+v, Go reads %s %s %v", path, got, info.GoVersion, info.Path, want)
		}
	}
}

func isELF(t *testing.T, path string) bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.HasPrefix(data, []byte("\x7fELF\x02\x01"))
}

func TestAGSUpgradeRefusesABuildInfoVersionThatIsNotUTF8(t *testing.T) {
	t.Parallel()

	h := newAGSHost(t, buildConfigCheckBeforePathRule(t, "agsconfigcheck"))
	badVersion := string([]byte("go1.26.12\xff"))
	modinfo := "path\texecution-substrate/cmd/ags\nmod\texecution-substrate\t(devel)\t\n" + agsPayloadSettings
	h.payloadFile("ags", goBinaryWithBuildInfo(badVersion, modinfo))
	before := h.tree()
	for _, command := range []string{"check", "apply"} {
		stdout, stderr, code := h.run(command, "--payload", h.payload, "--commit", agsUpgradeCommit)
		report := h.report(stdout, stderr, code)
		if code != 1 || strings.Contains(stdout+stderr, "Traceback") {
			t.Fatalf("%s: exit %d, want a refusal without a traceback\nstdout %s\nstderr %s", command, code, stdout, stderr)
		}
		requireProblem(t, report, "the payload file ags: the Go build info is not readable")
		requireSameTree(t, command+" with a build info version that is not UTF-8", before, h.tree())
	}
}

// localConfigWithWritableKeyFolder replaces the host's config paths with
// files and folders of the test, so that a config check that knows the
// parent-folder rule can look at them, and makes the folder above
// tls.key_file writable by its group. It returns that folder.
func localConfigWithWritableKeyFolder(t *testing.T, h *agsHost) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(h.read(h.config()), &doc); err != nil {
		t.Fatal(err)
	}
	doc = withLocalPaths(t, doc)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h.write(h.config(), append(data, '\n'), 0o640)
	tls, ok := doc["tls"].(map[string]any)
	if !ok {
		t.Fatal("the config has no tls object")
	}
	key, ok := tls["key_file"].(string)
	if !ok || key == "" {
		t.Fatal("the config has no tls.key_file")
	}
	folder := filepath.Dir(key)
	if err := os.Chmod(folder, 0o775); err != nil {
		t.Fatal(err)
	}
	return folder
}

// TestServiceUpgradeRefusesAFolderItsGroupCanWriteBeforeAnyChange gives each
// service a config whose tls.key_file lies under a folder its group can
// write. The payload's config check, built from this tree, refuses it with
// the service's words, so check and apply refuse before stopping the
// service or changing any file.
func TestServiceUpgradeRefusesAFolderItsGroupCanWriteBeforeAnyChange(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags", "egs"} {
		service := service
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			helper := buildConfigCheck(t, service+"configcheck")
			h := newHostOf(t, service, helper)
			folder := localConfigWithWritableKeyFolder(t, h)
			want := strings.ToUpper(service) + " at the payload's commit would refuse the " + service +
				".json apply would write: " + service + " config refused: " + folder +
				", above tls.key_file, has mode 0775: its group and others must not write it"
			before := h.tree()
			report, stderr, code := h.check()
			if code != 1 || report["result"] != nil {
				t.Fatalf("check: exit %d result %v problems %v\n%s", code, report["result"], problemsOf(report), stderr)
			}
			requireProblem(t, report, want)
			requireSameTree(t, "check", before, h.tree())
			if calls := h.serviceCalls(); len(calls) != 0 {
				t.Fatalf("check touched the service: %v", calls)
			}
			stdout, stderr, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			if code != 1 || !strings.Contains(stdout+stderr, want) {
				t.Fatalf("apply: exit %d, want the refusal %q\nstdout %s\nstderr %s", code, want, stdout, stderr)
			}
			requireSameTree(t, "apply", before, h.tree())
			if calls := h.serviceCalls(); len(calls) != 0 {
				t.Fatalf("apply stopped or started the service: %v", calls)
			}
		})
	}
}

// createServiceConfigHostPaths puts a file or folder under the test host root
// at every absolute path of the service's config, so the real config check,
// which sees the test host's paths under that root, can judge it, and the
// upgrade and the fake systemd can use the host paths as on the box.
func createServiceConfigHostPaths(t *testing.T, h *agsHost) {
	t.Helper()
	var doc any
	if err := json.Unmarshal(h.read(h.config()), &doc); err != nil {
		t.Fatal(err)
	}
	var walk func(prefix string, value any)
	walk = func(prefix string, value any) {
		switch value := value.(type) {
		case map[string]any:
			for key, child := range value {
				walk(strings.TrimPrefix(prefix+"."+key, "."), child)
			}
		case []any:
			for i, child := range value {
				walk(fmt.Sprintf("%s.%d", prefix, i), child)
			}
		case string:
			if !strings.HasPrefix(value, "/") {
				return
			}
			path := h.path(strings.TrimPrefix(value, "/"))
			if _, err := os.Lstat(path); err == nil {
				return
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if strings.HasSuffix(prefix, "_dir") || strings.HasSuffix(prefix, ".dir") {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	walk("", doc)
}

// TestServiceUpgradeAppliesWithTheRealConfigCheck runs a full apply with the
// real config check program built from this tree, as the neighbour of the
// stand-in tests does with an older build's checker: ARS without
// storage.runtime_dir (whose drop-in makes the folder at its restart), and
// AGS. The fake systemctl still stands in for systemd, and the test's files
// under its host root stand in for the box's.
func TestServiceUpgradeAppliesWithTheRealConfigCheck(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags"} {
		service := service
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			helper := buildConfigCheck(t, service+"configcheck")
			var h *agsHost
			if service == "ars" {
				h = newARSHost(t, helper)
			} else {
				h = newAGSHost(t, helper)
			}
			createServiceConfigHostPaths(t, h)
			oldConfig := h.read(h.config())
			report := h.upgrade()
			if report["result"] != "upgraded" {
				t.Fatalf("apply result %v, problems %v", report["result"], problemsOf(report))
			}
			verdicts := report[service+"configcheck"].(map[string]any)
			candidate := verdicts["candidate"].(map[string]any)
			if candidate["accepted"] != true || candidate["output"] != service+" config accepted" {
				t.Fatalf("candidate verdict %v", candidate)
			}
			if service == "ars" {
				want := agsConfigDoc(t, oldConfig)
				want["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"service/execution", "service/artifact-governance", "operator/local"}}
				want["storage"].(map[string]any)["runtime_dir"] = "/run/ars"
				if got := agsConfigDoc(t, h.read(h.config())); !reflect.DeepEqual(got, want) {
					t.Fatalf("ars.json after apply:\n%v\nwant\n%v", got, want)
				}
			}
			if service == "ags" {
				h.requireCheck("nothing to do")
			}
			for _, parent := range []string{"run", "usr/local/lib/execution-substrate"} {
				folders, err := filepath.Glob(h.path(parent + "/execution-substrate-" + service + "-upgrade-check.*"))
				if err != nil {
					t.Fatal(err)
				}
				if len(folders) != 0 {
					t.Fatalf("apply left config check folders %v", folders)
				}
			}
		})
	}
}

// TestServiceUpgradeUsesAnOlderCheckerThatKnowsOnlyConfigLoad runs check,
// apply and a rollback with a stand-in config check that calls only the
// service's config.Load, as an older build's does, on a config whose
// tls.key_file lies under a folder its group can write. The tool accepts the
// older checker's answer and changes the host as before.
func TestServiceUpgradeUsesAnOlderCheckerThatKnowsOnlyConfigLoad(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "ags", "egs"} {
		service := service
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			helper := buildConfigCheckBeforePathRule(t, service+"configcheck")
			h := newHostOf(t, service, helper)
			localConfigWithWritableKeyFolder(t, h)
			before := h.tree()
			h.requireCheck("ready")
			requireSameTree(t, "check with the older checker", before, h.tree())
			h.upgrade()
			dir := h.onlyBackup()
			result, stderr, code := h.rollback(dir)
			if code != 0 || result["result"] != "rolled_back" {
				t.Fatalf("rollback with the older checker: exit %d result %v\n%s", code, result["result"], stderr)
			}
		})
	}
}
