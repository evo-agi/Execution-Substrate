package scripts_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The two TLS renewal helpers and the runtime security boundary check work in
// a private temporary folder: the ES service renewal makes the new keys there,
// and the check its summary until it has passed the check for secrets. These
// tests hold that the folder is gone when a tool ends, however it ends, and
// that a tool stops at the first command that fails.

// toolTemporaryFolder makes a folder for a tool's temporary files and writes
// a mktemp into bin that puts them there and writes their names to the
// returned log. The mktemp of macOS does not use TMPDIR.
func toolTemporaryFolder(t *testing.T, bin string) (folder, log string) {
	t.Helper()
	real, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	folder, log = t.TempDir(), filepath.Join(t.TempDir(), "mktemp.log")
	writeExecutable(t, bin, "mktemp", fmt.Sprintf(`#!/bin/sh
[ "$TEST_FAILING_COMMAND" = mktemp ] && exit 1
[ "$*" = "-d" ] && set -- -d %[1]q
%[2]q "$@" | tee -a %[3]q
`, filepath.Join(folder, "run.XXXXXX"), real, log))
	return folder, log
}

func requireTemporaryFolderUsedAndEmpty(t *testing.T, folder, log string) {
	t.Helper()
	if made := readIfExists(log); !strings.Contains(made, folder+string(os.PathSeparator)) {
		t.Errorf("the tool made no temporary folder in %s: %s", folder, made)
	}
	requireEmptyDir(t, folder)
}

func TestRemoteAlphaOperatorHealthcheckTLSRenewLeavesNoTemporaryFiles(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		signal     bool
		succeed    bool
	}{
		{name: "status", mode: "--status", succeed: true},
		{name: "refused renewal", mode: "--execute-renew"},
		{name: "status, stopped by a signal", mode: "--status", signal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
			folder, log := toolTemporaryFolder(t, fixture.localBin)
			if tc.signal {
				// As Ctrl-C does, the signal goes to every process of the run.
				writeExecutable(t, fixture.localBin, "openssl", "#!/bin/sh\nkill -TERM 0\n")
			}
			command := exec.Command("/bin/bash", remoteAlphaOperatorHealthcheckTLSScriptPath(), tc.mode, "--summary-path", fixture.summary)
			command.Dir = executionSubstrateRepoRoot
			command.Env = fixture.helperEnv(
				"REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1",
				"PATH="+fixture.localBin+string(os.PathListSeparator)+os.Getenv("PATH"),
			)
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			output, err := command.CombinedOutput()
			ended := command.ProcessState.Sys().(syscall.WaitStatus)
			if (err == nil) != tc.succeed || ended.Signaled() != tc.signal {
				t.Fatalf("%v\n%s", err, output)
			}
			requireTemporaryFolderUsedAndEmpty(t, folder, log)
		})
	}
}

// esServiceTLSRenewScopes are the two scopes of the ES service TLS renewal,
// with the number of openssl commands that make its new keys and
// certificates and of install commands that put them in place.
var esServiceTLSRenewScopes = []struct {
	name              string
	setup             func(t *testing.T, expired bool) *remoteAlphaESServiceTLSFixture
	openssl, installs int
	restarts          string
}{
	{"artifact-registry", setupRemoteAlphaESServiceTLSFixture, 7, 12, "restart ars.service\nrestart ags.service\nrestart es.service\n"},
	{"execution-governance", setupRemoteAlphaESGovernanceTLSFixture, 5, 8, "restart egs.service\nrestart es.service\nis-active --quiet es.service\n"},
}

// esServiceTLSRenewRun is a run of the renewal with stand-ins for the
// commands that need root or a running service.
type esServiceTLSRenewRun struct {
	fixture      *remoteAlphaESServiceTLSFixture
	folder, log  string
	output       string
	err          error
	openssl      int
	installs     int
	systemctlLog string
}

// runESServiceTLSRenew runs the renewal of scope. The openssl or install
// command numbered failAt, counted from 1, fails: failing names which. With
// failing "signal", that install command ends the renewal with SIGTERM.
//
// With failing "mktemp" or "mkdir", the temporary folder or the folder in it
// for the new keys cannot be made.
//
// The public wrapper holds the renewal back, so this runs the helper behind
// it. "|| exit" turns errexit off in the helper, so it has to notice each
// failure itself.
func runESServiceTLSRenew(t *testing.T, scope string, fixture *remoteAlphaESServiceTLSFixture, mode, failing string, failAt int) esServiceTLSRenewRun {
	t.Helper()
	bin := fixture.localBin
	run := esServiceTLSRenewRun{fixture: fixture}
	run.folder, run.log = toolTemporaryFolder(t, bin)
	real := map[string]string{}
	for _, name := range []string{"openssl", "install"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		real[name] = path
	}
	opensslLog := filepath.Join(fixture.root, "openssl.log")
	// Only "req" and "x509 -req" make anything; the status reads certificates
	// with other commands.
	writeExecutable(t, bin, "openssl", fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
  "req -"*|"x509 -req")
    echo "$*" >>%[1]q
    [ "$TEST_FAILING_COMMAND" = openssl ] && [ "$(wc -l <%[1]q)" -eq "$TEST_FAILING_AT" ] && exit 1
    ;;
esac
exec %[2]q "$@"
`, opensslLog, real["openssl"]))
	// Only root may give a file to root.
	writeExecutable(t, bin, "install", fmt.Sprintf(`#!/bin/bash
echo "$*" >>%[1]q
if [ "$(wc -l <%[1]q)" -eq "$TEST_FAILING_AT" ]; then
  [ "$TEST_FAILING_COMMAND" = install ] && exit 1
  [ "$TEST_FAILING_COMMAND" = signal ] && kill -TERM "$PPID"
fi
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-g) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
exec %[2]q "${args[@]}"
`, fixture.installLog, real["install"]))
	writeExecutable(t, bin, "mkdir", `#!/bin/sh
case "$TEST_FAILING_COMMAND $*" in "mkdir "*/new-material) exit 1 ;; esac
exec /bin/mkdir "$@"
`)
	writeExecutable(t, bin, "systemctl", fmt.Sprintf("#!/bin/sh\necho \"$*\" >>%q\n", fixture.systemLog))
	writeExecutable(t, bin, "curl", "#!/bin/sh\necho '{}'\n")

	command := exec.Command("/bin/bash", "-c", `set -euo pipefail
source "$1"
shift
remote_alpha_es_service_tls_renew_main "$@" || exit $?
`, "bash", repoPath("scripts/internal/remote_alpha_es_service_tls_renew.sh"), "--scope", scope, mode, "--summary-path", fixture.summary)
	command.Dir = executionSubstrateRepoRoot
	command.Env = fixture.helperEnv(
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TEST_FAILING_COMMAND="+failing, fmt.Sprintf("TEST_FAILING_AT=%d", failAt),
	)
	output, err := command.CombinedOutput()
	run.output, run.err = string(output), err
	lines := func(path string) int {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return strings.Count(string(data), "\n")
	}
	run.openssl, run.installs = lines(opensslLog), lines(fixture.installLog)
	if data, err := os.ReadFile(fixture.systemLog); err == nil {
		run.systemctlLog = string(data)
	}
	return run
}

func TestRemoteAlphaESServiceTLSRenewLeavesNoTemporaryFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the renewal runs on the Linux host, with its openssl and install")
	}
	for _, scope := range esServiceTLSRenewScopes {
		t.Run(scope.name+" status", func(t *testing.T) {
			t.Parallel()
			run := runESServiceTLSRenew(t, scope.name, scope.setup(t, false), "--status", "", 0)
			if run.err != nil || run.openssl != 0 || run.installs != 0 || run.systemctlLog != "" {
				t.Fatalf("%v, %d openssl, %d installs, systemctl %q\n%s", run.err, run.openssl, run.installs, run.systemctlLog, run.output)
			}
			requireTemporaryFolderUsedAndEmpty(t, run.folder, run.log)
		})
		t.Run(scope.name+" renewal", func(t *testing.T) {
			t.Parallel()
			run := runESServiceTLSRenew(t, scope.name, scope.setup(t, true), "--execute-renew", "", 0)
			if run.err != nil || run.openssl != scope.openssl || run.installs != scope.installs || run.systemctlLog != scope.restarts {
				t.Fatalf("%v, %d openssl, %d installs, systemctl %q; want success with %d, %d and %q\n%s", run.err, run.openssl, run.installs, run.systemctlLog, scope.openssl, scope.installs, scope.restarts, run.output)
			}
			requireTemporaryFolderUsedAndEmpty(t, run.folder, run.log)
		})
		stops := func(t *testing.T, failing string, failAt, openssl, installs int) {
			t.Helper()
			run := runESServiceTLSRenew(t, scope.name, scope.setup(t, true), "--execute-renew", failing, failAt)
			if run.err == nil || run.openssl != openssl || run.installs != installs || run.systemctlLog != "" {
				t.Errorf("%v, %d openssl, %d installs, systemctl %q; want a failure after %d and %d, before any restart\n%s", run.err, run.openssl, run.installs, run.systemctlLog, openssl, installs, run.output)
			}
			requireTemporaryFolderUsedAndEmpty(t, run.folder, run.log)
		}
		for n := 1; n <= scope.openssl; n++ {
			t.Run(fmt.Sprintf("%s renewal, openssl command %d fails", scope.name, n), func(t *testing.T) {
				t.Parallel()
				stops(t, "openssl", n, n, 0)
			})
		}
		for n := 1; n <= scope.installs; n++ {
			t.Run(fmt.Sprintf("%s renewal, install command %d fails", scope.name, n), func(t *testing.T) {
				t.Parallel()
				stops(t, "install", n, scope.openssl, n)
			})
		}
		t.Run(scope.name+" renewal without a folder for the new keys", func(t *testing.T) {
			t.Parallel()
			stops(t, "mkdir", 0, 0, 0)
		})
		t.Run(scope.name+" renewal without a temporary folder", func(t *testing.T) {
			t.Parallel()
			run := runESServiceTLSRenew(t, scope.name, scope.setup(t, true), "--execute-renew", "mktemp", 0)
			if run.err == nil || run.openssl != 0 || run.installs != 0 || run.systemctlLog != "" || strings.Contains(run.output, "/topology.json") {
				t.Errorf("%v, %d openssl, %d installs, systemctl %q; want a failure before anything else\n%s", run.err, run.openssl, run.installs, run.systemctlLog, run.output)
			}
		})
		t.Run(scope.name+" renewal, stopped by a signal", func(t *testing.T) {
			t.Parallel()
			stops(t, "signal", scope.installs/2, scope.openssl, scope.installs/2)
		})
	}
}

// TestRemoteAlphaRuntimeSecurityBoundaryCheckLeavesNoTemporaryFiles runs the
// check as "main || exit", which turns errexit off, so it has to notice each
// failure itself. The check ends with 1 also when it finds a blocker, as it
// does here, so only what it prints and writes tells a failure from that.
func TestRemoteAlphaRuntimeSecurityBoundaryCheckLeavesNoTemporaryFiles(t *testing.T) {
	const untouched = "not the check's file\n"
	for _, tc := range []struct {
		name    string
		failing string // the command that fails
		config  string // added to the name of ES's config, which the summary repeats
		summary string // the --summary-path
		prints  bool   // the summary is printed, and written to a summary path
		signal  bool
		says    string
	}{
		{name: "printed", prints: true},
		{name: "written", summary: "new/summary.json", prints: true},
		{name: "written over a link", summary: "link.json", prints: true},
		{name: "refused", config: "-hvs.not-a-token-only-its-shape", summary: "summary.json", says: "summary contains secret-like material"},
		{name: "no summary", failing: "python3", summary: "summary.json"},
		{name: "no temporary folder", failing: "mktemp", summary: "summary.json"},
		{name: "no folder for the summary", summary: "file/summary.json"},
		{name: "summary not written", failing: "install", summary: "summary.json"},
		{name: "stopped by a signal", summary: "summary.json", signal: true},
	} {
		if tc.summary == "link.json" && runtime.GOOS != "linux" {
			continue // another system's install may refuse a link
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			bin := filepath.Join(root, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			setupFakeRuntimeSecurityBoundaryCommands(t, bin, filepath.Join(root, "mutations.log"), defaultFakeNomadExecStart, true, true)
			setupFakeRuntimeSecurityBoundaryCVECommands(t, bin, filepath.Join(root, "mutations.log"), "fixed", "not_affected", false, false)
			folder, log := toolTemporaryFolder(t, bin)
			if err := os.Remove(filepath.Join(bin, "rm")); err != nil {
				t.Fatal(err)
			}
			real := map[string]string{}
			for _, name := range []string{"python3", "install"} {
				if err := os.Remove(filepath.Join(bin, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				path, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				real[name] = path
			}
			// The first program is the one that makes the summary. Before it
			// runs, the summary's folder is listed.
			listing := filepath.Join(root, "listing.txt")
			writeExecutable(t, bin, "python3", fmt.Sprintf(`#!/bin/sh
if [ ! -e %[1]q ]; then
  for path in "$@"; do
    case "$path" in %[2]q/*) (cd "${path%%/*}" && ls -lad . * .[!.]*) >%[1]q 2>/dev/null ;; esac
  done
  [ "$TEST_FAILING_COMMAND" = python3 ] && exit 1
fi
exec %[3]q "$@"
`, listing, folder, real["python3"]))
			writeExecutable(t, bin, "install", fmt.Sprintf("#!/bin/sh\n[ \"$TEST_FAILING_COMMAND\" = install ] && exit 1\nexec %q \"$@\"\n", real["install"]))
			if tc.signal {
				writeExecutable(t, bin, "systemctl", "#!/bin/sh\nkill -TERM 0\n")
			}
			target := filepath.Join(root, "file")
			writeFile(t, target, []byte(untouched), 0o644)
			if err := os.Symlink(target, filepath.Join(root, "link.json")); err != nil {
				t.Fatal(err)
			}
			args := []string{
				"-c", "set -euo pipefail\numask 022\nsource \"$1\"\nshift\nremote_alpha_runtime_security_boundary_main \"$@\" || exit $?\n",
				"bash", repoPath("scripts/internal/remote_alpha_runtime_security_boundary_check.sh"),
				"--config-path", filepath.Join(root, "es"+tc.config+".json"),
				"--workload-zone-config-path", filepath.Join(root, "zone.json"),
			}
			summary := filepath.Join(root, tc.summary)
			if tc.summary != "" {
				args = append(args, "--summary-path", summary)
			}
			command := exec.Command("/bin/bash", args...)
			command.Dir = executionSubstrateRepoRoot
			command.Env = envWithPath(bin, "TMPDIR="+folder, "TEST_FAILING_COMMAND="+tc.failing)
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			var stderr strings.Builder
			command.Stderr = &stderr
			output, err := command.Output()

			if err == nil || command.ProcessState.Sys().(syscall.WaitStatus).Signaled() != tc.signal {
				t.Errorf("the check ended with %v\n%s%s", err, output, stderr.String())
			}
			if printed := strings.Contains(string(output), "\"mode\": \"check_only\""); printed != tc.prints || !tc.prints && len(output) != 0 {
				t.Errorf("the check printed %q", output)
			}
			if !strings.Contains(stderr.String(), tc.says) || strings.Contains(stderr.String(), "Traceback") {
				t.Errorf("stderr: %s", stderr.String())
			}
			if tc.summary != "" {
				info, err := os.Lstat(summary)
				switch {
				case !tc.prints:
					if err == nil {
						t.Errorf("the check wrote %s: %s", summary, mustRead(t, summary))
					}
				case err != nil:
					t.Error(err)
				default:
					if got := mustRead(t, summary); !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 || got != string(output) {
						t.Errorf("the summary file has mode %s and holds %s", info.Mode(), got)
					}
				}
			}
			if got := mustRead(t, target); got != untouched {
				t.Errorf("the check changed another file: %s", got)
			}
			if tc.failing == "mktemp" {
				requireEmptyDir(t, folder)
				return
			}
			requireTemporaryFolderUsedAndEmpty(t, folder, log)
			if got := mustRead(t, listing); !strings.HasPrefix(got, "drwx------") || strings.Count(got, "\n") != 1 {
				t.Errorf("the folder for the summary is not private and empty before the summary is made:\n%s", got)
			}
		})
	}
}

func TestRemoteAlphaTemporaryFolderDocs(t *testing.T) {
	assertContainsAll(t, "docs on the tools' temporary folder",
		compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"- Status and renew remove the helper's private temporary folder when the helper ends, also when it fails or a signal such as Ctrl-C stops it.",
		"It makes new keys only inside its private temporary folder, which it removes when it ends, also when it fails or a signal such as Ctrl-C stops it. It stops at the first key, certificate or install that fails, before any service restart.",
		"It makes its summary in a private temporary folder, which it removes when it ends, also when it fails or a signal such as Ctrl-C stops it, and prints or writes the summary only once it has passed the check for secrets.",
	)
}
