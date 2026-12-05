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

// The AGS upgrade (scripts/remote_alpha_upgrade_ags.sh) moves the box's AGS
// to a build of a named commit and moves the allowlist entry "operator",
// which that build refuses, to "operator/local". These tests run its Python
// core on a host-shaped folder: the box's ags.json (the example config with
// that one entry and a key of its own), an installed AGS binary that only
// carries Go build info, the rotation's fake systemctl, a fake curl, and a
// payload whose agsconfigcheck is the real one, built from this checkout,
// so that the verdicts on the config are AGS's own config.Load.

const (
	upgradeAGSPython     = "scripts/internal/remote_alpha_upgrade_ags.py"
	upgradeAGSWrapper    = "scripts/remote_alpha_upgrade_ags.sh"
	agsUpgradeBackupRoot = "var/backups/execution-substrate-ags-upgrade"
	agsUpgradeConfig     = "etc/execution-substrate/ags.json"
	agsUpgradeBinary     = "usr/local/lib/execution-substrate/bin/ags"
	agsUpgradeLock       = "run/execution-substrate-remote-alpha-user-identity.lock"
	agsUpgradeSchema     = "execution-substrate.remote-alpha.ags-upgrade.v1"
	// The commit the payload is built from, and the one the box's AGS was
	// built from. Neither has to exist: only the build info names them.
	agsUpgradeCommit = "0123456789abcdef0123456789abcdef01234567"
	agsBoxCommit     = "fedcba9876543210fedcba9876543210fedcba98"
)

// The fake curl refuses to run unless -q comes first, logs the URL, and
// answers 503 while unhealthy is in the state folder, or while
// unhealthy-after-restart-<n> is and AGS has been restarted n times; 200
// otherwise.
const agsUpgradeFakeCurl = `#!/usr/bin/env bash
set -u
s=%q
if [[ "${1:-}" != "-q" ]]; then echo "fake curl: -q is not the first argument" >&2; exit 99; fi
url="${@: -1}"
echo "curl $url" >> "$s/calls.log"
n=$(grep -c '^systemctl restart ags$' "$s/calls.log" 2>/dev/null || true)
if [[ -e "$s/unhealthy" || -e "$s/unhealthy-after-restart-${n:-0}" ]]; then printf 503; exit 0; fi
printf 200
`

var (
	boxAGSBuild = stampedBinary("ags", "go1.26.1", agsBoxCommit, "false")
	newAGSBuild = stampedBinary("ags", "go1.26.5", agsUpgradeCommit, "false")
)

type agsHost struct {
	t       *testing.T
	root    string
	bin     string
	state   string
	payload string
	checker string // the real agsconfigcheck, built for this machine
	seedHex string // ags.json's private key, which no output may show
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
	base := t.TempDir()
	h := &agsHost{t: t, root: filepath.Join(base, "root"), bin: filepath.Join(base, "bin"), state: filepath.Join(base, "state"),
		payload: filepath.Join(base, "payload"), checker: checker}
	for _, dir := range []string{h.bin, h.state, h.path("etc/execution-substrate"), h.path("usr/local/lib/execution-substrate/bin"),
		h.path("var/backups"), h.path("run"), filepath.Join(h.state, "proc", "4103")} {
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
	// AGS's main process sees the host's files.
	if err := os.Symlink("/", filepath.Join(h.state, "proc", "4103", "root")); err != nil {
		t.Fatal(err)
	}
	var config []byte
	config, h.seedHex = agsBoxConfig(t)
	h.write(agsUpgradeConfig, config, 0o640)
	h.write(agsUpgradeBinary, boxAGSBuild, 0o755)
	h.write("etc/execution-substrate/healthcheck.env",
		[]byte("CA_CERT=/etc/execution-substrate/tls/ca.pem\nOPERATOR_CERT=/etc/x/op.pem\nOPERATOR_KEY=/etc/x/op-key.pem\n"), 0o640)
	for name, script := range map[string]string{
		"systemctl": fmt.Sprintf(rotationFakeSystemctl, h.state, h.root),
		"curl":      fmt.Sprintf(agsUpgradeFakeCurl, h.state),
	} {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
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
	h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, nil)
	// Files the test makes take their folder's group on macOS; the IDs of
	// that group stand in for root's group and for the group ags.
	info, err := os.Stat(h.path(agsUpgradeConfig))
	if err != nil {
		t.Fatal(err)
	}
	gid := fmt.Sprint(info.Sys().(*syscall.Stat_t).Gid)
	h.env = []string{"AGS_UPGRADE_TEST_ROOT_GID=" + gid, "AGS_UPGRADE_TEST_GID_AGS=" + gid}
	return h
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
	prov := map[string]any{"schema": "execution-substrate.remote-alpha.ags-upgrade-payload.v1", "commit": agsUpgradeCommit,
		"go_version": "go1.26.5", "vcs_modified": false, "sha256": sums, "built_at": "2026-12-04T23:30:00Z"}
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
	for _, n := range []string{"ags", "agsconfigcheck"} {
		blob, err := os.ReadFile(filepath.Join(h.payload, n))
		if err != nil {
			h.t.Fatal(err)
		}
		files[n] = blob
	}
	files[name] = data
	h.writePayload(files, nil)
}

func (h *agsHost) path(rel string) string { return filepath.Join(h.root, filepath.FromSlash(rel)) }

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

func (h *agsHost) command(args ...string) *exec.Cmd {
	cmd := exec.Command("python3", append([]string{"-I", "-B", repoPath(upgradeAGSPython), "--host-root", h.root}, args...)...)
	cmd.Dir = h.state
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "AGS_UPGRADE_TEST_") {
			env = append(env, entry)
		}
	}
	cmd.Env = append(append(env,
		"AGS_UPGRADE_TEST_SYSTEMCTL="+filepath.Join(h.bin, "systemctl"),
		"AGS_UPGRADE_TEST_CURL="+filepath.Join(h.bin, "curl"),
		"AGS_UPGRADE_TEST_PROC="+filepath.Join(h.state, "proc"),
		"AGS_UPGRADE_TEST_WAIT_SECONDS=1",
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

// noKey fails the test when text shows ags.json's private key.
func (h *agsHost) noKey(what, text string) {
	h.t.Helper()
	if strings.Contains(text, h.seedHex) {
		h.t.Fatalf("the %s shows AGS's private key", what)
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
	entries, err := os.ReadDir(h.path(agsUpgradeBackupRoot))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, entry := range entries {
		out = append(out, filepath.Join(h.path(agsUpgradeBackupRoot), entry.Name()))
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
	h := newAGSHost(t, buildConfigCheck(t, "agsconfigcheck"))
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
	h := newAGSHost(t, buildConfigCheck(t, "agsconfigcheck"))
	marker := filepath.Join(h.state, "paused")
	h.env = append(h.env, "AGS_UPGRADE_TEST_PAUSE_AT=config-check-written", "AGS_UPGRADE_TEST_PAUSE_MARKER="+marker)
	cmd := h.command("check", "--payload", h.payload, "--commit", agsUpgradeCommit)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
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

func TestAGSUpgradeApplyInstallsTheBuildAndMovesTheEntry(t *testing.T) {
	checker := buildConfigCheck(t, "agsconfigcheck")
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
	if got := strings.Join(h.serviceCalls(), " | "); got != "systemctl restart ags" {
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
	if got := strings.Join(h.serviceCalls(), " | "); got != "systemctl restart ags" {
		t.Fatalf("a second apply restarted AGS: %q", got)
	}
}

func TestAGSUpgradeAppliesOnlyWhatDiffers(t *testing.T) {
	checker := buildConfigCheck(t, "agsconfigcheck")

	t.Run("a config already moved keeps its bytes", func(t *testing.T) {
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
}

func TestAGSUpgradeRollback(t *testing.T) {
	checker := buildConfigCheck(t, "agsconfigcheck")

	t.Run("puts both files back once", func(t *testing.T) {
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
		if got := strings.Join(h.serviceCalls(), " | "); got != "systemctl restart ags | systemctl restart ags" {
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

	// The user identity helper's allow writes ags.json after the upgrade; a
	// rollback would undo it while the user CA stays trusted.
	t.Run("refuses an ags.json another tool changed since", func(t *testing.T) {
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
		if got := strings.Join(h.serviceCalls(), " | "); got != "systemctl restart ags" {
			t.Fatalf("a refused rollback touched AGS: %q", got)
		}
	})

	t.Run("refuses a folder that is not directly under the backup root", func(t *testing.T) {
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
	checker := buildConfigCheck(t, "agsconfigcheck")
	for _, tc := range []struct {
		name    string
		prepare func(h *agsHost)
		failure string
		calls   string
	}{
		{"the restart fails", func(h *agsHost) { h.mark("fail-restart-ags-once", "") },
			"systemctl restart ags failed", "systemctl restart ags | systemctl restart ags"},
		{"AGS does not answer after the restart", func(h *agsHost) { h.mark("unhealthy-after-restart-1", "") },
			"AGS does not run and answer 200 on /health after the restart", "systemctl restart ags | systemctl restart ags"},
		{"ags.json is written again as AGS starts", func(h *agsHost) {
			h.mark("write-config-once-at-restart-ags", string(h.read(agsUpgradeConfig)))
		}, "no longer holds what the upgrade wrote after ags restarted", "systemctl restart ags | systemctl restart ags"},
		{"SIGTERM as AGS restarts", func(h *agsHost) { h.mark("signal-TERM-at-restart-ags", "") },
			"SIGTERM received", "systemctl restart ags | systemctl restart ags"},
		{"SIGHUP as AGS restarts", func(h *agsHost) { h.mark("signal-HUP-at-restart-ags", "") },
			"SIGHUP received", "systemctl restart ags | systemctl restart ags"},
		{"a full disk as ags.json is written", func(h *agsHost) { h.env = append(h.env, "AGS_UPGRADE_TEST_FAIL_AT=temp-written:ags.json") },
			"No space left on device", "systemctl restart ags"},
		{"a full disk as the binary is written", func(h *agsHost) { h.env = append(h.env, "AGS_UPGRADE_TEST_FAIL_AT=temp-written:ags") },
			"No space left on device", "systemctl restart ags"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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

func TestAGSUpgradeRollbackFailuresAreReported(t *testing.T) {
	checker := buildConfigCheck(t, "agsconfigcheck")

	t.Run("a restart that fails in apply and again in its rollback", func(t *testing.T) {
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
	checker := buildConfigCheck(t, "agsconfigcheck")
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
			h := newAGSHost(t, checker)
			oldConfig := h.read(agsUpgradeConfig)
			h.env = append(h.env, "AGS_UPGRADE_TEST_KILL_AT="+tc.point)
			_, _, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			if code != -1 && code != 137 {
				t.Fatalf("apply was not killed: exit %d", code)
			}
			h.env = h.env[:len(h.env)-1]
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
	checker := buildConfigCheck(t, "agsconfigcheck")
	checkerBytes, err := os.ReadFile(checker)
	if err != nil {
		t.Fatal(err)
	}
	editConfig := func(h *agsHost, change func(doc map[string]any)) {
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
		prepare func(h *agsHost) []string // returns extra check arguments
		problem string
	}{
		{"the payload is of another commit", func(h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, map[string]any{"commit": agsBoxCommit})
			return nil
		}, "the payload was built from"},
		{"a payload file does not match its provenance", func(h *agsHost) []string {
			f, err := os.OpenFile(filepath.Join(h.payload, "agsconfigcheck"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.Write([]byte("x"))
			f.Close()
			return nil
		}, "the payload file agsconfigcheck does not match its provenance"},
		{"the payload's ags is a build of a modified checkout", func(h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("ags", "go1.26.5", agsUpgradeCommit, "true"))
			return nil
		}, "the payload file ags is not, by its own Go build info, a clean go1.26.5 build of execution-substrate/cmd/ags"},
		{"the payload's ags is another program", func(h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("es", "go1.26.5", agsUpgradeCommit, "false"))
			return nil
		}, "package 'execution-substrate/cmd/es'"},
		{"the payload's ags names another commit", func(h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("ags", "go1.26.5", agsBoxCommit, "false"))
			return nil
		}, "vcs.revision '" + agsBoxCommit + "'"},
		{"the payload's ags is built with another Go", func(h *agsHost) []string {
			h.payloadFile("ags", stampedBinary("ags", "go1.26.1", agsUpgradeCommit, "false"))
			return nil
		}, "Go 'go1.26.1'"},
		{"the payload's ags is not a Go binary", func(h *agsHost) []string {
			h.payloadFile("ags", []byte("#!/bin/sh\n"))
			return nil
		}, "the payload file ags: not a 64-bit little-endian ELF file"},
		{"provenance names another Go", func(h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, map[string]any{"go_version": "go1.26.1"})
			return nil
		}, "the payload was not built with go1.26.5 from a clean checkout"},
		{"provenance has another field", func(h *agsHost) []string {
			h.writePayload(map[string][]byte{"ags": newAGSBuild, "agsconfigcheck": checkerBytes}, map[string]any{"note": "x"})
			return nil
		}, "provenance.json is not one of this upgrade's builds"},
		{"the payload holds another file", func(h *agsHost) []string {
			if err := os.WriteFile(filepath.Join(h.payload, "extra"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the payload folder holds"},
		{"the payload folder is writable by its group", func(h *agsHost) []string {
			if err := os.Chmod(h.payload, 0o775); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the payload folder must be a folder that root owns"},
		{"a payload file has a second link", func(h *agsHost) []string {
			if err := os.Link(filepath.Join(h.payload, "ags"), filepath.Join(filepath.Dir(h.payload), "ags-link")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the payload file ags must be root:root with one link"},
		{"the payload folder is reached through a symbolic link", func(h *agsHost) []string {
			link := filepath.Join(filepath.Dir(h.payload), "payload-link")
			if err := os.Symlink(h.payload, link); err != nil {
				t.Fatal(err)
			}
			h.payload = link
			return nil
		}, "must be an absolute path without symbolic links"},
		{"the commit is not a full SHA-1", func(h *agsHost) []string { return []string{"--commit", "0123456"} },
			"the commit must be a full lower-case 40-character SHA-1"},
		{"the installed binary is another program", func(h *agsHost) []string {
			h.write(agsUpgradeBinary, stampedBinary("es", "go1.26.5", agsBoxCommit, "false"), 0o755)
			return nil
		}, "is a build of 'execution-substrate/cmd/es', not of execution-substrate/cmd/ags"},
		{"the installed binary is a build of a modified checkout", func(h *agsHost) []string {
			h.write(agsUpgradeBinary, stampedBinary("ags", "go1.26.1", agsBoxCommit, "true"), 0o755)
			return nil
		}, "this upgrade replaces only a clean build"},
		{"the installed binary is not a Go binary", func(h *agsHost) []string {
			h.write(agsUpgradeBinary, []byte("#!/bin/sh\n"), 0o755)
			return nil
		}, "not a 64-bit little-endian ELF file"},
		{"the installed binary is writable by its group", func(h *agsHost) []string {
			h.write(agsUpgradeBinary, boxAGSBuild, 0o775)
			return nil
		}, "/usr/local/lib/execution-substrate/bin/ags is not a file root:root 0755 with one link"},
		{"ags.json can be read by others", func(h *agsHost) []string {
			h.write(agsUpgradeConfig, h.read(agsUpgradeConfig), 0o644)
			return nil
		}, "/etc/execution-substrate/ags.json is not a file root:ags 0640 with one link"},
		{"ags.json is a symbolic link", func(h *agsHost) []string {
			moved := h.path("etc/execution-substrate/ags.real.json")
			if err := os.Rename(h.path(agsUpgradeConfig), moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, h.path(agsUpgradeConfig)); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "/etc/execution-substrate/ags.json is a symbolic link"},
		{"ags.json repeats a key", func(h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"http": {}`), 0o640)
			return nil
		}, "the key 'http' appears twice"},
		{"ags.json has keys that differ only in letter case", func(h *agsHost) []string {
			h.write(agsUpgradeConfig, withMember(t, h.read(agsUpgradeConfig), `"Authorization": {}`), 0o640)
			return nil
		}, "differ only in letter case"},
		{"ags.json has no allowlist", func(h *agsHost) []string {
			editConfig(h, func(doc map[string]any) { delete(doc, "authorization") })
			return nil
		}, "ags.json has no authorization.allowed_spiffe_path_prefixes list of strings"},
		{"another one-segment entry the new AGS refuses", func(h *agsHost) []string {
			editConfig(h, func(doc map[string]any) {
				doc["authorization"] = map[string]any{"allowed_spiffe_path_prefixes": []any{"operator", "service"}}
			})
			return nil
		}, "AGS at the payload's commit would refuse the ags.json apply would write: ags config refused: authorization.allowed_spiffe_path_prefixes[1]"},
		{"a field the new AGS does not know", func(h *agsHost) []string {
			editConfig(h, func(doc map[string]any) { doc["extra"] = true })
			return nil
		}, "unknown field"},
		{"the unit starts another program", func(h *agsHost) []string {
			h.mark("execstart-ags", "ExecStart={ path=/usr/local/bin/ags ; argv[]=/usr/local/bin/ags -config /etc/execution-substrate/ags.json ; ignore_errors=no }\n")
			return nil
		}, "ags.service does not start /usr/local/lib/execution-substrate/bin/ags with -config /etc/execution-substrate/ags.json"},
		{"the unit reads another config", func(h *agsHost) []string {
			h.mark("execstart-ags", "ExecStart={ path=/usr/local/lib/execution-substrate/bin/ags ; argv[]=/usr/local/lib/execution-substrate/bin/ags -config /etc/ags.json ; ignore_errors=no }\n")
			return nil
		}, "ags.service does not start"},
		{"AGS does not answer", func(h *agsHost) []string { h.mark("unhealthy", ""); return nil },
			"AGS must run and answer 200 on /health before the upgrade"},
		{"AGS is not active", func(h *agsHost) []string { h.mark("inactive-ags", ""); return nil },
			"AGS must run and answer 200 on /health before the upgrade"},
		{"AGS sees another file at the binary's path", func(h *agsHost) []string {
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
		{"AGS has no main process", func(h *agsHost) []string { h.mark("mainpid-ags", "0"); return nil },
			"ags.service has no main process"},
		{"healthcheck.env can be written by others", func(h *agsHost) []string {
			h.write("etc/execution-substrate/healthcheck.env", h.read("etc/execution-substrate/healthcheck.env"), 0o666)
			return nil
		}, "healthcheck.env is not a file root owns with one link that neither its group nor others can write"},
		{"the config folder is writable by its group", func(h *agsHost) []string {
			if err := os.Chmod(h.path("etc/execution-substrate"), 0o775); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the folder /etc/execution-substrate is writable by its group or others (0775)"},
		{"the binary folder is writable by others", func(h *agsHost) []string {
			if err := os.Chmod(h.path("usr/local/lib/execution-substrate/bin"), 0o757); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the folder /usr/local/lib/execution-substrate/bin is writable by its group or others (0757)"},
		{"/run is writable by others", func(h *agsHost) []string {
			if err := os.Chmod(h.path("run"), 0o777); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the folder /run is writable by its group or others (0777)"},
		{"a temporary file of a stopped upgrade", func(h *agsHost) []string {
			h.write("etc/execution-substrate/.ags.json.ags-upgrade.0011223344556677", []byte("{}"), 0o600)
			return nil
		}, "/etc/execution-substrate/.ags.json.ags-upgrade.0011223344556677 was left by an upgrade"},
		{"a folder named like a temporary file", func(h *agsHost) []string {
			if err := os.Mkdir(h.path("usr/local/lib/execution-substrate/bin/.ags.ags-upgrade.x"), 0o755); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "is a folder named like an upgrade's temporary file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAGSHost(t, checker)
			extra := tc.prepare(h)
			before := h.tree()
			report, _, code := h.check(extra...)
			if code != 1 || report["result"] != nil || report["changes"] != nil {
				t.Fatalf("check: exit %d result %v changes %v problems %v", code, report["result"], report["changes"], problemsOf(report))
			}
			requireProblem(t, report, tc.problem)
			requireSameTree(t, "check", before, h.tree())
			// apply refuses for the same reason and changes nothing.
			stdout, stderr, code := h.run(append([]string{"apply", "--payload", h.payload, "--commit", agsUpgradeCommit}, extra...)...)
			if code != 1 || !strings.Contains(stdout+stderr, tc.problem) {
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
	checker := buildConfigCheck(t, "agsconfigcheck")
	busy := "another apply or rollback of this upgrade, a run of the user identity helper " +
		"(scripts/remote_alpha_user_identity.sh), of the ES upgrade (scripts/remote_alpha_upgrade_es.sh), " +
		"of the signing key rotation (scripts/remote_alpha_rotate_signing_keys.sh) or of the recovery " +
		"reissue, or a shell opened at step 6 of the user identity runbook (Network access), holds " +
		"/run/execution-substrate-remote-alpha-user-identity.lock; nothing was changed."

	for _, how := range []struct {
		name string
		op   int
	}{{"exclusive", syscall.LOCK_EX}, {"shared", syscall.LOCK_SH}} {
		t.Run("apply and rollback refuse while another process holds it "+how.name, func(t *testing.T) {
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
		h := newAGSHost(t, checker)
		marker := filepath.Join(h.state, "paused")
		for _, point := range []string{"user-identity-locked", "inspected", "backup-written", "config-check-written"} {
			h.env = append(h.env, "AGS_UPGRADE_TEST_PAUSE_AT="+point, "AGS_UPGRADE_TEST_PAUSE_MARKER="+marker)
			cmd := h.command("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(30 * time.Second)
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
		h := newAGSHost(t, checker)
		h.write(agsUpgradeLock, nil, 0o644)
		before := h.tree()
		_, stderr, code := h.run("apply", "--payload", h.payload, "--commit", agsUpgradeCommit)
		if code != 1 || !strings.Contains(stderr, "can be opened by other accounts (mode 0644), and any of them could hold it and keep this upgrade, the user identity helper, the ES upgrade, the signing key rotation and the recovery reissue out") {
			t.Fatalf("apply: exit %d\n%s", code, stderr)
		}
		requireSameTree(t, "a refused apply", before, h.tree())
	})

	t.Run("a link at the lock's path is refused", func(t *testing.T) {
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
	cmd := exec.Command("python3", "-I", "-B", "-c", `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
print(json.dumps(tool.ALLOWLIST_MOVES))`, repoPath(upgradeAGSPython))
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
	checker := buildConfigCheck(t, "agsconfigcheck")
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
		cmd := exec.Command("python3", "-I", "-B", "-c", driver, repoPath(upgradeAGSPython), path)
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
