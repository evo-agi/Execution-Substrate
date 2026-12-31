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
// returned log. The mktemp of macOS does not use TMPDIR. The names hold a
// quote, because a trap's text is shell code that holds the name.
func toolTemporaryFolder(t *testing.T, bin string) (folder, log string) {
	t.Helper()
	real, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	folder, log = t.TempDir(), filepath.Join(t.TempDir(), "mktemp.log")
	writeExecutable(t, bin, "mktemp", fmt.Sprintf(`#!/bin/sh
case "$TEST_FAILING_COMMAND $*" in "mktemp "*|"backup folder "*-tls-renew-*) exit 1 ;; esac
[ "$*" = "-d" ] && set -- -d %[1]q
%[2]q "$@" | tee -a %[3]q
`, filepath.Join(folder, "tool's.XXXXXX"), real, log))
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
	t.Parallel()
	for _, tc := range []struct {
		name, mode string
		signal     bool
		succeed    bool
	}{
		{name: "status", mode: "--status", succeed: true},
		{name: "refused renewal", mode: "--execute-renew"},
		{name: "status, stopped by a signal", mode: "--status", signal: true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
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

// The step that backs up the operator's certificate and key has to notice each
// failure itself, because its caller's "|| return" turns errexit off.
func TestRemoteAlphaOperatorHealthcheckTLSRenewBackupStopsAtAFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, failing, kind, says string }{
		{name: "nothing fails"},
		{name: "no backup folder", failing: "mktemp */operator-healthcheck-tls-renew-*", says: "cannot make a backup folder in "},
		{name: "no folder for the copies", failing: "mkdir */material", says: "cannot make a backup folder in "},
		{name: "no folder for a copy", failing: "mkdir */material/*", says: "cannot back up "},
		{name: "a copy fails", failing: "cp *key.pem", says: "cannot back up "},
		{name: "a copy is cut off", failing: "cp *key.pem", kind: "fails with half a copy", says: "cannot back up "},
		{name: "no description", failing: "python3 */backup.json *", says: " is not complete"},
		{name: "the backup is not on disk", failing: "sync *", says: " cannot be synced to disk"},
		{name: "a copy is not made", failing: "cp *key.pem", kind: "succeeds without a copy", says: "/key.pem: the copy is missing"},
		{name: "the key is a link to nothing", kind: "a link to nothing", says: "cannot back up "},
		{name: "the key is a folder", kind: "a folder", says: "cannot back up "},
		{name: "the key's folder is a file", kind: "in a file", says: "/key.pem/key.pem: "},
		{name: "the key's folder is closed", kind: "in a closed folder", says: "/closed/key.pem: Permission denied"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.kind == "in a closed folder" && os.Geteuid() == 0 {
				t.Skip("no folder is closed to root")
			}
			root := remoteAlphaOutputDirTempDir(t)
			bin, backups, syncLog := filepath.Join(root, "bin"), filepath.Join(root, "backups"), filepath.Join(root, "sync.log")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"mktemp", "mkdir", "cp", "python3", "sync"} {
				real, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				// Root could write to /material, see runESServiceTLSRenew.
				writeExecutable(t, bin, name, fmt.Sprintf(`#!/bin/sh
case "%s $*" in
  $TEST_FAILING_COMMAND)
    for last; do :; done
    [ -z "$TEST_HALF_A_COPY" ] || printf ke >"$last"
    exit "$TEST_FAILING_STATUS" ;;
  *" /material"*) exit 0 ;;
  "sync "*) echo "$* $(find "$3" -type f | wc -l)" >>%q; [ "$(uname)" = Linux ] || exit 0 ;;
esac
exec %q "$@"
`, name, syncLog, real))
			}
			cert, key, missing := filepath.Join(root, "cert.pem"), filepath.Join(root, "key.pem"), filepath.Join(root, "missing.pem")
			writeFile(t, cert, []byte("certificate\n"), 0o644)
			writeFile(t, key, []byte("key\n"), 0o600)
			failingStatus, halfACopy, err := "1", "", error(nil)
			switch tc.kind {
			case "fails with half a copy":
				halfACopy = "yes"
			case "succeeds without a copy":
				failingStatus = "0"
			case "a link to nothing":
				err = errors.Join(os.Remove(key), os.Symlink(filepath.Join(root, "nothing"), key))
			case "a folder":
				err = errors.Join(os.Remove(key), os.Mkdir(key, 0o755))
			case "in a file":
				key = filepath.Join(key, "key.pem")
			case "in a closed folder":
				key = filepath.Join(root, "closed", "key.pem")
				err = os.Mkdir(filepath.Dir(key), 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			stops := tc.failing+tc.kind != ""
			command := exec.Command("/bin/bash", "-c", `set -euo pipefail
source "$1"
shift
REMOTE_ALPHA_BACKUP_ROOT=$1
shift
remote_alpha_operator_healthcheck_tls_create_backup "$@" || exit 7
`, "bash", repoPath("scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh"), backups, filepath.Join(root, "backup.json"), cert, missing, key)
			command.Dir = executionSubstrateRepoRoot
			command.Env = envWithPath(bin, "TEST_FAILING_COMMAND="+tc.failing, "TEST_FAILING_STATUS="+failingStatus, "TEST_HALF_A_COPY="+halfACopy)
			output, _ := command.CombinedOutput()
			want := 0
			if stops {
				want = 7
			}
			if status := command.ProcessState.ExitCode(); status != want || !strings.Contains(string(output), tc.says) ||
				strings.Contains(string(output), "; no TLS file was changed\n") != stops {
				t.Fatalf("status %d, want %d and %q\n%s", status, want, tc.says, output)
			}
			_, err = os.Lstat(filepath.Join(root, "backup.json"))
			if described, synced := err == nil, !strings.HasPrefix(tc.failing, "sync "); described == (stops && synced) {
				t.Errorf("the backup is described: %v (%v)", described, err)
			}
			if stops {
				return
			}
			backup := readJSONFile(t, filepath.Join(root, "backup.json"))
			if got, want := readIfExists(syncLog), fmt.Sprintf("-f -- %s 2\n", backup["path"]); strings.Join(strings.Fields(got), " ")+"\n" != want {
				t.Errorf("synced to disk %q, want the folder with both copies, %q", got, want)
			}
			items := backup["items"].([]any)
			for i, want := range []string{"certificate\n", "", "key\n"} {
				item := jsonMap(t, items[i])
				if item["exists"] != (want != "") || want != "" && mustRead(t, item["backup_path"].(string)) != want {
					t.Errorf("the backup says %v, want a copy that holds %q", item, want)
				}
			}
		})
	}
}

// esServiceTLSRenewScopes are the two scopes of the ES service TLS renewal,
// with the number of files that it backs up, of openssl commands that make its
// new keys and certificates and of install commands that put them in place.
var esServiceTLSRenewScopes = []struct {
	name              string
	setup             func(t *testing.T, expired bool) *remoteAlphaESServiceTLSFixture
	backups           int
	openssl, installs int
	restarts          string
}{
	{"artifact-registry", setupRemoteAlphaESServiceTLSFixture, 9, 7, 12,
		"reset-failed ars.service\nrestart ars.service\nreset-failed ags.service\nrestart ags.service\n" +
			"reset-failed es.service\nrestart es.service\n"},
	{"execution-governance", setupRemoteAlphaESGovernanceTLSFixture, 6, 5, 8,
		"reset-failed egs.service\nrestart egs.service\nreset-failed es.service\nrestart es.service\n" +
			"is-active --quiet es.service\n"},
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
	// synced are the arguments of each sync command and the number of files
	// in its folder at that time.
	synced string
}

// serverKey is the key of the scope's server, one of the files that the
// renewal replaces.
func (f *remoteAlphaESServiceTLSFixture) serverKey(scope string) string {
	if scope == "execution-governance" {
		return filepath.Join(f.egsTLSDir, "egs-server-key.pem")
	}
	return filepath.Join(f.arsTLSDir, "ars-server-key.pem")
}

// runESServiceTLSRenew runs the renewal of scope. The openssl, install or cp
// command numbered failAt, counted from 1, fails, cp with half a copy: failing
// names which. With failing "signal", that install command ends the renewal
// with SIGTERM.
//
// With failing "mktemp" or "mkdir", the temporary folder or the folder in it
// for the new keys cannot be made. With failing "backup folder", "backup
// material folder", "backup file folder" or "backup description", that part
// of the backup cannot be made, and with "sync" it cannot be synced to disk.
// With failing "hidden key" or "key on a bad disk", the shell does not see the
// server's key: it has another name from the time that the backup folder is
// made until the backup is described. In the second case, a look at the key
// then ends with an input/output error.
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
	// Root can write to /, where a renewal that went on without a backup
	// folder would put its copies. Here such a command does nothing.
	writeExecutable(t, bin, "mkdir", `#!/bin/sh
case "$TEST_FAILING_COMMAND $*" in
  *" /material"*) exit 0 ;;
  "mkdir "*/new-material|"backup material folder "*/material|"backup file folder "*/material/*) exit 1 ;;
  "hidden key "*/material|"key on a bad disk "*/material) /bin/mv -- "$TEST_KEY" "$TEST_KEY.hidden" || exit 1 ;;
esac
exec /bin/mkdir "$@"
`)
	cpLog := filepath.Join(fixture.root, "cp.log")
	writeExecutable(t, bin, "cp", fmt.Sprintf(`#!/bin/sh
echo "$*" >>%[1]q
if [ "$TEST_FAILING_COMMAND" = cp ] && [ "$(wc -l <%[1]q)" -eq "$TEST_FAILING_AT" ]; then
  for last; do :; done
  echo half >"$last"
  exit 1
fi
case "$*" in *" /material"*) exit 0 ;; esac
exec /bin/cp "$@"
`, cpLog))
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	badDisk := filepath.Join(fixture.root, "bad_disk.py")
	writeFile(t, badDisk, []byte(`import errno, os, pathlib, sys

lstat = pathlib.Path.lstat


def lstat_on_a_bad_disk(path):
    if str(path) == os.environ["TEST_KEY"]:
        raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
    return lstat(path)


pathlib.Path.lstat = lstat_on_a_bad_disk
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`), 0o600)
	writeExecutable(t, bin, "python3", fmt.Sprintf(`#!/bin/sh
case "$TEST_FAILING_COMMAND $3 $4" in
  "backup description "*/backup.json\ */es-service-tls-renew-*) exit 1 ;;
  "hidden key "*/backup.json\ */es-service-tls-renew-*) /bin/mv -- "$TEST_KEY.hidden" "$TEST_KEY" || exit 1 ;;
  "key on a bad disk "*/backup.json\ */es-service-tls-renew-*)
    /bin/mv -- "$TEST_KEY.hidden" "$TEST_KEY" || exit 1
    shift
    exec %[1]q -I %[2]q "$@"
    ;;
esac
exec %[1]q "$@"
`, python, badDisk))
	syncLog := filepath.Join(fixture.root, "sync.log")
	writeExecutable(t, bin, "sync", fmt.Sprintf("#!/bin/sh\necho \"$* $(find \"$3\" -type f | wc -l)\" >>%q\n[ \"$TEST_FAILING_COMMAND\" != sync ]\n", syncLog))
	writeExecutable(t, bin, "systemctl", fmt.Sprintf(`#!/bin/sh
echo "$*" >>%q
state=%q
mkdir -p "$state"
if [ "$1" = "reset-failed" ]; then
  rm -f "$state/$2.starts"
  exit 0
fi
if [ "$1" = "restart" ] || [ "$1" = "start" ]; then
  count=0
  if [ -f "$state/$2.starts" ]; then
    count=$(cat "$state/$2.starts")
  fi
  if [ "$count" -ge 5 ]; then
    echo "Job for $2 failed because start of the service was attempted too often." >&2
    exit 1
  fi
  echo $((count + 1)) > "$state/$2.starts"
fi
exit 0
`, fixture.systemLog, filepath.Join(bin, "systemctl-state")))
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
		"TEST_KEY="+fixture.serverKey(scope),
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
	for path, text := range map[string]*string{fixture.systemLog: &run.systemctlLog, syncLog: &run.synced} {
		if data, err := os.ReadFile(path); err == nil {
			*text = string(data)
		}
	}
	return run
}

func TestRemoteAlphaESServiceTLSRenewLeavesNoTemporaryFiles(t *testing.T) {
	t.Parallel()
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
		stops := func(t *testing.T, failing string, failAt, openssl, installs int, says string) {
			t.Helper()
			run := runESServiceTLSRenew(t, scope.name, scope.setup(t, true), "--execute-renew", failing, failAt)
			if run.err == nil || run.openssl != openssl || run.installs != installs || run.systemctlLog != "" {
				t.Errorf("%v, %d openssl, %d installs, systemctl %q; want a failure after %d and %d, before any restart\n%s", run.err, run.openssl, run.installs, run.systemctlLog, openssl, installs, run.output)
			}
			if !strings.Contains(run.output, says) || strings.Contains(run.output, "; no TLS file was changed\n") != (installs == 0) {
				t.Errorf("the renewal says %q, want %q and, only before the first install, that no TLS file was changed", run.output, says)
			}
			if failing == "install" {
				folders, err := filepath.Glob(filepath.Join(run.fixture.backupRoot, "es-service-tls-renew-*"))
				if err != nil || len(folders) != 1 || !strings.Contains(run.output, "("+folders[0]+" holds the files from before this run; when the runs just before this one ended like this, too, the folder of the first of them holds the original files)\n") {
					t.Errorf("the renewal says %q, want the name of its backup folder, %q (%v)", run.output, folders, err)
				}
			}
			requireTemporaryFolderUsedAndEmpty(t, run.folder, run.log)
		}
		for n := 1; n <= scope.openssl; n++ {
			t.Run(fmt.Sprintf("%s renewal, openssl command %d fails", scope.name, n), func(t *testing.T) {
				t.Parallel()
				stops(t, "openssl", n, n, 0, "cannot make the new keys and certificates; ")
			})
		}
		for n := 1; n <= scope.installs; n++ {
			t.Run(fmt.Sprintf("%s renewal, install command %d fails", scope.name, n), func(t *testing.T) {
				t.Parallel()
				stops(t, "install", n, scope.openssl, n, "cannot put every new TLS file in place, so some can be new and some old, and no service was restarted; ")
			})
		}
		// A renewal that cannot keep a copy of the old files makes no new ones.
		for n := 1; n <= scope.backups; n++ {
			t.Run(fmt.Sprintf("%s renewal, copy %d of the backup fails", scope.name, n), func(t *testing.T) {
				t.Parallel()
				stops(t, "cp", n, 0, 0, "cannot back up ")
			})
		}
		for part, says := range map[string]string{
			"backup folder":          "cannot make a backup folder in ",
			"backup material folder": "cannot make a backup folder in ",
			"backup file folder":     "cannot back up ",
			"backup description":     " is not complete; ",
			"sync":                   " cannot be synced to disk; ",
		} {
			t.Run(scope.name+" renewal without the "+part, func(t *testing.T) {
				t.Parallel()
				stops(t, part, 0, 0, 0, says)
			})
		}
		t.Run(scope.name+" renewal without a folder for the new keys", func(t *testing.T) {
			t.Parallel()
			stops(t, "mkdir", 0, 0, 0, "cannot make a folder for the new keys; ")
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
			stops(t, "signal", scope.installs/2, scope.openssl, scope.installs/2, "")
		})
	}
}

// The renewal keeps a copy of every file that it replaces. A file that is not
// there has none, and the renewal makes it. Only "no such file" means that.
// Anything else that has no copy stops the renewal before it makes or replaces
// a file.
func TestRemoteAlphaESServiceTLSRenewKeepsACopyOfWhatItReplaces(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("the renewal runs on the Linux host, with its openssl and install")
	}
	for _, scope := range esServiceTLSRenewScopes {
		for _, tc := range []struct{ kind, failing, says string }{
			{kind: "a file"},
			{kind: "missing"},
			{kind: "missing with its folder"},
			{kind: "a link to nothing", says: "cannot back up KEY; no TLS file was changed\n"},
			{kind: "a folder", says: "cannot back up KEY; no TLS file was changed\n"},
			{kind: "in a folder that is a file", says: ": Not a directory\n"},
			{kind: "in a closed folder", says: ": Permission denied\n"},
			{kind: "not seen at first", failing: "hidden key", says: "cannot back up KEY: the copy is missing\n"},
			{kind: "on a bad disk", failing: "key on a bad disk", says: "cannot back up KEY: Input/output error\n"},
		} {
			kind := tc.kind
			t.Run(scope.name+", the server's key is "+kind, func(t *testing.T) {
				t.Parallel()
				if kind == "in a closed folder" && os.Geteuid() == 0 {
					t.Skip("no folder is closed to root")
				}
				fixture := scope.setup(t, true)
				key := fixture.serverKey(scope.name)
				old := mustRead(t, key)
				var err error
				switch kind {
				case "missing":
					err = os.Remove(key)
				case "missing with its folder":
					err = os.RemoveAll(filepath.Dir(key))
				case "a link to nothing":
					err = errors.Join(os.Remove(key), os.Symlink(filepath.Join(t.TempDir(), "nothing"), key))
				case "a folder":
					err = errors.Join(os.Remove(key), os.Mkdir(key, 0o755))
				case "in a folder that is a file":
					err = errors.Join(os.RemoveAll(filepath.Dir(key)), os.WriteFile(filepath.Dir(key), nil, 0o600))
				case "in a closed folder":
					err = os.Chmod(filepath.Dir(key), 0)
					t.Cleanup(func() { os.Chmod(filepath.Dir(key), 0o700) })
				}
				if err != nil {
					t.Fatal(err)
				}

				run := runESServiceTLSRenew(t, scope.name, fixture, "--execute-renew", tc.failing, 0)
				copies, err := filepath.Glob(filepath.Join(fixture.backupRoot, "es-service-tls-renew-*", "material", key))
				if err != nil {
					t.Fatal(err)
				}
				if tc.says != "" {
					if run.err == nil || run.openssl != 0 || run.installs != 0 || run.systemctlLog != "" || len(copies) != 0 {
						t.Errorf("%v, %d openssl, %d installs, systemctl %q, copies %q; want a failure before anything is made\n%s", run.err, run.openssl, run.installs, run.systemctlLog, copies, run.output)
					}
					if says := strings.ReplaceAll(tc.says, "KEY", key); !strings.Contains(run.output, says) || !strings.Contains(run.output, "; no TLS file was changed\n") {
						t.Errorf("the renewal says %q, want %q and that no TLS file was changed", run.output, says)
					}
					if tc.failing != "" && mustRead(t, key) != old {
						t.Errorf("the renewal changed %s", key)
					}
					return
				}
				if run.err != nil || run.installs != scope.installs || run.systemctlLog != scope.restarts {
					t.Fatalf("%v, %d installs, systemctl %q; want success\n%s", run.err, run.installs, run.systemctlLog, run.output)
				}
				if now := mustRead(t, key); now == old || !strings.Contains(now, "PRIVATE KEY") {
					t.Errorf("%s does not hold a new key", key)
				}
				backup := jsonMap(t, readJSONFile(t, fixture.summary)["backup"])
				items, kept := backup["items"].([]any), 0
				if len(items) != scope.backups {
					t.Errorf("the summary names %d files, want %d", len(items), scope.backups)
				}
				for _, item := range items {
					item := jsonMap(t, item)
					missing := item["path"] == key && kind != "a file" ||
						kind == "missing with its folder" && filepath.Dir(item["path"].(string)) == filepath.Dir(key)
					if want := !missing; item["exists"] != want {
						t.Errorf("the summary says %v about the copy of %v, want %v", item["exists"], item["path"], want)
					}
					if !missing {
						kept++
					}
				}
				if got, want := strings.Join(strings.Fields(run.synced), " "), fmt.Sprintf("-f -- %s %d", backup["path"], kept); got != want {
					t.Errorf("synced to disk %q, want the folder with all copies, %q", got, want)
				}
				if kind != "a file" {
					if len(copies) != 0 {
						t.Errorf("a file that was missing has copies: %q", copies)
					}
				} else if len(copies) != 1 || mustRead(t, copies[0]) != old {
					t.Errorf("the backup holds %q, want one copy of the old key", copies)
				}
			})
		}
	}
}

// TestRemoteAlphaRuntimeSecurityBoundaryCheckLeavesNoTemporaryFiles runs the
// check as "main || exit", which turns errexit off, so it has to notice each
// failure itself. The check ends with 1 also when it finds a blocker, as it
// does here, so only what it prints and writes tells a failure from that.
func TestRemoteAlphaRuntimeSecurityBoundaryCheckLeavesNoTemporaryFiles(t *testing.T) {
	t.Parallel()
	const untouched = "not the check's file\n"
	for _, tc := range []struct {
		name    string
		failing string // the command that fails
		config  string // added to the name of ES's config, which the summary repeats
		summary string // the --summary-path
		prints  bool   // the summary is printed, and written to a summary path
		signal  bool
		says    string
		early   bool   // it ends before it makes a temporary folder
		during  string // done while the check runs
	}{
		{name: "printed", prints: true},
		{name: "written", summary: "new/summary.json", prints: true},
		{name: "refused", config: "-hvs.not-a-token-only-its-shape", summary: "summary.json", says: "summary contains secret-like material"},
		{name: "no summary", failing: "python3", summary: "summary.json"},
		{name: "no temporary folder", failing: "mktemp", summary: "summary.json", early: true},
		{name: "no folder for the summary", summary: "file/summary.json", says: "file is not a directory", early: true},
		{name: "a folder that others can write", summary: "shared/summary.json", says: "shared can be written by its group or others", early: true},
		{name: "a link to a folder", summary: "folder-link/summary.json", says: "folder-link is not a directory or is a symbolic link", early: true},
		{name: "a link at the summary's name", summary: "link.json", says: "link.json is a symbolic link; refusing to write it", early: true},
		{name: "a link to a folder at the summary's name", summary: "folder-link", says: "folder-link is a symbolic link; refusing to write it", early: true},
		{name: "a folder at the summary's name", summary: "linked", says: "linked is a directory; refusing to write it", early: true},
		{name: "summary not copied", failing: "cat", summary: "summary.json"},
		{name: "summary's mode not set", failing: "chmod", summary: "summary.json"},
		{name: "summary not written", failing: "mv", summary: "summary.json"},
		{name: "a link put at the summary's name", during: `ln -s "$TEST_ROOT/file" "$TEST_ROOT/new.json"`, summary: "new.json", says: "new.json is a symbolic link; refusing to write it"},
		{name: "a folder opened to others", during: `/bin/chmod 0777 "$TEST_ROOT/linked"`, summary: "linked/summary.json", says: "linked can be written by its group or others"},
		{name: "stopped by a signal", summary: "summary.json", signal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := remoteAlphaOutputDirTempDir(t)
			bin, shared, linked := filepath.Join(root, "bin"), filepath.Join(root, "shared"), filepath.Join(root, "linked")
			if err := errors.Join(
				os.Mkdir(bin, 0o755), os.Mkdir(shared, 0o755), os.Chmod(shared, 0o777),
				os.Mkdir(linked, 0o755), os.Symlink(linked, filepath.Join(root, "folder-link")),
			); err != nil {
				t.Fatal(err)
			}
			setupFakeRuntimeSecurityBoundaryCommands(t, bin, filepath.Join(root, "mutations.log"), defaultFakeNomadExecStart, true, true)
			setupFakeRuntimeSecurityBoundaryCVECommands(t, bin, filepath.Join(root, "mutations.log"), "fixed", "not_affected", false, false)
			folder, log := toolTemporaryFolder(t, bin)
			if err := os.Remove(filepath.Join(bin, "rm")); err != nil {
				t.Fatal(err)
			}
			real := map[string]string{}
			for _, name := range []string{"python3", "chmod", "mv"} {
				if err := os.Remove(filepath.Join(bin, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				path, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				real[name] = path
			}
			// The first program that gets a name in the temporary folder makes
			// the summary. Before it runs, that folder is listed.
			listing := filepath.Join(root, "listing.txt")
			writeExecutable(t, bin, "python3", fmt.Sprintf(`#!/bin/sh
if [ ! -e %[1]q ]; then
  for path in "$@"; do
    case "$path" in %[2]q/*)
      (cd "${path%%/*}" && ls -lad . * .[!.]*) >%[1]q 2>/dev/null
      [ "$TEST_FAILING_COMMAND" = python3 ] && exit 1
      ;;
    esac
  done
fi
exec %[3]q "$@"
`, listing, folder, real["python3"]))
			for _, name := range []string{"chmod", "mv"} {
				writeExecutable(t, bin, name, fmt.Sprintf("#!/bin/sh\n[ \"$TEST_FAILING_COMMAND\" = %s ] && exit 1\nexec %q \"$@\"\n", name, real[name]))
			}
			if tc.signal {
				writeExecutable(t, bin, "systemctl", "#!/bin/sh\nkill -TERM 0\n")
			}
			if tc.during != "" {
				writeExecutable(t, bin, "systemctl", "#!/bin/sh\n"+tc.during+" 2>/dev/null\nexit 1\n")
			}
			if tc.failing == "cat" {
				writeExecutable(t, bin, "cat", "#!/bin/sh\necho '{'\nexit 1\n")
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
			command.Env = envWithPath(bin, "TMPDIR="+folder, "TEST_FAILING_COMMAND="+tc.failing, "TEST_ROOT="+root)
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
					if err == nil && info.Mode().IsRegular() {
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
			requireEmptyDir(t, shared)
			requireEmptyDir(t, linked)
			if staged, err := filepath.Glob(filepath.Join(root, ".remote-alpha-*")); err != nil || len(staged) != 0 {
				t.Errorf("the check left %q beside the summary: %v", staged, err)
			}
			if tc.early {
				requireEmptyDir(t, folder)
				for _, path := range []string{log, listing} {
					if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("the check went on and wrote %s: %v", path, err)
					}
				}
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
	t.Parallel()
	assertContainsAll(t, "docs on the tools' temporary folder",
		compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"- Status and renew remove the helper's private temporary folder when the helper ends, also when it fails or a signal such as Ctrl-C stops it.",
		"It makes new keys only inside its private temporary folder, which it removes when it ends, also when it fails or a signal such as Ctrl-C stops it. It first copies every file that it replaces into a new backup folder and syncs that folder to disk. It makes no key and replaces no file when a copy or the backup's description cannot be written, or when the sync fails. A file that is not there needs no copy, and the renewal makes it; a file that it cannot look up, for example after a disk error, counts as one that it cannot copy. It stops at the first key, certificate or install that fails, before any service restart, and says whether a TLS file can have changed. When several runs in a row stop while they put new files in place, the backup folder of the first one holds the original files.",
		"It makes its summary in a private temporary folder, which it removes when it ends, also when it fails or a signal such as Ctrl-C stops it, and prints or writes the summary only once it has passed the check for secrets. The folder of `--summary-path` must first pass `remote_alpha_prepare_output_dir`, and the path must not name a folder.",
	)
}
