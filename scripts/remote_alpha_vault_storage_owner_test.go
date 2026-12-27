package scripts_test

// Tests for the owner of the files in Vault's storage. Vault writes them as the
// account that it runs under, so the service-user migration hands them over
// while Vault is stopped, gives vault nothing that Vault did not write before
// its first run as vault, and calls nothing applied while a file is left that
// Vault cannot use.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// vaultStorageOwners lets the migration see another account as the owner of
// some files, which only root can bring about. The file list holds their inode
// numbers, and a file that the migration hands over leaves it.
type vaultStorageOwners struct{ list string }

// newVaultStorageOwners puts a python3 into bin that reads the list. The extra
// lines run before the migration's program.
func newVaultStorageOwners(t *testing.T, bin string, extra ...string) vaultStorageOwners {
	t.Helper()
	o := vaultStorageOwners{list: filepath.Join(t.TempDir(), "files-of-another-account")}
	if err := os.WriteFile(o.list, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	serviceFilePython(t, bin, fmt.Sprintf(`import os, sys, types
def others():
    with open(%[1]q) as file:
        return file.read().split()
def shown(call):
    def look(*args, **kwargs):
        info = call(*args, **kwargs)
        if str(info.st_ino) not in others():
            return info
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
        return types.SimpleNamespace(**{**fields, "st_uid": 4711})
    return look
def fchown(fd, uid, gid, change=os.fchown, fstat=os.fstat):
    change(fd, uid, gid)
    left = [inode for inode in others() if inode != str(fstat(fd).st_ino)]
    with open(%[1]q, "w") as file:
        file.write("".join(inode + "\n" for inode in left))
os.fchown = fchown
os.fstat, os.lstat, os.stat = shown(os.fstat), shown(os.lstat), shown(os.stat)
%[2]s
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`, o.list, strings.Join(extra, "\n")))
	return o
}

func (o vaultStorageOwners) giveToOther(t *testing.T, paths ...string) {
	t.Helper()
	list, err := os.OpenFile(o.list, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer list.Close()
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(list, strconv.FormatUint(uint64(info.Sys().(*syscall.Stat_t).Ino), 10)); err != nil {
			t.Fatal(err)
		}
	}
}

// write is a line of shell that makes a file of another account, or a named
// pipe.
func (o vaultStorageOwners) write(path string, pipe bool) string {
	command := "echo late >"
	if pipe {
		command = "mkfifo "
	}
	return fmt.Sprintf(`%[3]s%[1]q; (set -- $(ls -i %[1]q); echo "$1" >>%[2]q)`, path, o.list, command)
}

// count is a line of shell that puts the number of files of another account
// into the log of the calls.
func (o vaultStorageOwners) count() string {
	return fmt.Sprintf(`echo "systemctl finds $(grep -c . %q) files of another account" >>"$log"`, o.list)
}

// vaultSystemctlFirst runs lines of shell before each call of the stand-in for
// systemctl. $log has the calls so far.
func vaultSystemctlFirst(t *testing.T, bin, code string) {
	t.Helper()
	real := filepath.Join(bin, "systemctl-stand-in")
	if err := os.Rename(filepath.Join(bin, "systemctl"), real); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, bin, "systemctl", fmt.Sprintf("#!/bin/sh\nlog=$REMOTE_ALPHA_TEST_MUTATION_LOG_PATH\n%s\nexec %q \"$@\"\n", code, real))
}

// vaultSystemctlCalls are the calls that change something.
func vaultSystemctlCalls(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var calls []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "systemctl ") {
			calls = append(calls, strings.TrimPrefix(line, "systemctl "))
		}
	}
	return calls
}

// vaultForeignFiles is what the migration says about n files in the storage.
func vaultForeignFiles(storage string, n int) string {
	return fmt.Sprintf("files or folders in the Vault storage %[2]s that Vault cannot use as vault, because they do not belong to it: %[1]d; "+
		"list them with: find %[2]s ! -user vault; if they are Vault's, stop Vault and give them to vault: "+
		"systemctl stop vault.service && chown -R vault:vault %[2]s; then run check-only and apply again", n, storage)
}

func TestRemoteAlphaVaultStorageChangesHandsWhileVaultIsStopped(t *testing.T) {
	const (
		reload, stop = "daemon-reload", "stop --job-mode=ignore-dependencies vault.service"
		reset        = "reset-failed vault.service"
		restart      = "restart vault.service"
		allThere     = "finds 3 files of another account"
		pipeThere    = "Vault storage: %[1]s/zz-pipe is not a directory or a regular file; no path was changed"
	)
	fails := func(call string) string {
		return "if [ \"$*\" = '" + call + "' ]; then echo 'systemctl: no' >&2; exit 1; fi\n"
	}
	// The storage gets something that no Vault file is while Vault stops, last
	// in the order of names.
	pipe := "if [ \"$1\" = stop ]; then %[4]s; fi\n"
	for _, tc := range []struct {
		name string
		// first runs before each call, with a write to the storage for %[2]s and
		// a new pipe there for %[4]s.
		first string
		// program runs in python before the migration's program.
		program string
		env     []string
		// want is in the summary's result after a failure.
		want string
		// left is the number of files that stay another account's.
		left   int
		undone bool
		calls  []string
	}{
		{name: "Vault writes until it is stopped", calls: []string{reload, allThere, stop, reset, restart}},
		{
			name: "a file of another account is there after the restart", first: "if [ \"$1\" = restart ]; then %[2]s; fi\n",
			want: "%[3]s", left: 1, calls: []string{reload, allThere, stop, reset, restart},
		},
		{
			name: "the storage is refused", first: pipe, left: 5, undone: true,
			want:  pipeThere + "; vault.service runs without the change",
			calls: []string{reload, allThere, stop, reload, reset, restart},
		},
		{
			name: "the storage is refused, and Vault does not start", first: pipe + fails(restart), left: 5, undone: true,
			want:  pipeThere + "; cannot restart vault.service: systemctl: no",
			calls: []string{reload, allThere, stop, reload, reset},
		},
		{
			name: "the disk fails before the last file", left: 1, undone: true,
			program: `import errno
def fchown_all_but_one(fd, uid, gid, change=os.fchown):
    if len(others()) == 1:
        raise OSError(errno.EIO, os.strerror(errno.EIO))
    change(fd, uid, gid)
os.fchown = fchown_all_but_one`,
			want: "[Errno 5] Input/output error; some Vault paths may already have changed, compare them with snapshot-manifest.json in the backup; " +
				"vault.service runs without the change",
			calls: []string{reload, allThere, stop, reload, reset, restart},
		},
		{
			name: "Vault does not stop", first: fails(stop), left: 4, undone: true,
			want: "cannot stop vault.service; if a unit that needs it started it again, stop that unit and run this tool again: systemctl: no; " +
				"vault.service runs without the change",
			calls: []string{reload, allThere, reload, reset, restart},
		},
		{
			name: "Vault does not start", first: fails(restart), want: "cannot restart vault.service: systemctl: no",
			calls: []string{reload, allThere, stop, reset},
		},
		{name: "systemd does not forget the starts before", first: fails(reset), calls: []string{reload, allThere, stop, restart}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			owners := newVaultStorageOwners(t, f.fakeBin, tc.program)
			owners.giveToOther(t, filepath.Join(f.StorageDir, "vault.db"), filepath.Join(f.StorageDir, "raft"), filepath.Join(f.StorageDir, "raft", "raft.db"))
			first := strings.NewReplacer("%[2]s", owners.write(filepath.Join(f.StorageDir, "after"), false), "%[4]s", owners.write(filepath.Join(f.StorageDir, "zz-pipe"), true)).Replace(tc.first)
			// Vault writes one more file as it ends.
			vaultSystemctlFirst(t, f.fakeBin, fmt.Sprintf("if [ \"$1\" = stop ]; then\n  %s\n  %s\nfi\n%s", owners.count(), owners.write(filepath.Join(f.StorageDir, "raft", "late"), false), first))

			summary, output, err := f.apply(t, tc.env...)
			result := nestedMap(t, summary, "result")
			want := strings.NewReplacer("%[1]s", f.StorageDir, "%[3]s", vaultForeignFiles(f.StorageDir, tc.left)).Replace(tc.want)
			if tc.want == "" && (err != nil || result["status"] != "applied") || tc.want != "" && (err == nil || result["summary"] != want) {
				t.Errorf("the migration ended with %v and %v, want %q\n%s", err, result, want, output)
			}
			if got := vaultSystemctlCalls(t, f.mutations); !slices.Equal(got, tc.calls) {
				t.Errorf("systemctl was called with %q, want %q", got, tc.calls)
			}
			if got := strings.Count(mustRead(t, owners.list), "\n"); got != tc.left {
				t.Errorf("%d files belong to another account, want %d", got, tc.left)
			}
			check := nestedMap(t, nestedMap(t, summary, "post_apply_checks"), "vault_storage")
			status, text := "pass", "every file in the Vault storage "+f.StorageDir+" belongs to vault"
			if tc.left > 0 {
				status, text = "fail", vaultForeignFiles(f.StorageDir, tc.left)
			}
			if check["status"] != status || check["summary"] != text {
				t.Errorf("the check of the storage says %v, want %s and %q", check, status, text)
			}
			if _, err := os.Lstat(f.ServiceDropInPath); os.IsNotExist(err) != tc.undone {
				t.Errorf("the drop-in is undone: %t, want %t", os.IsNotExist(err), tc.undone)
			}
		})
	}
}

// Once Vault ran as vault, a file of another account in its storage can be one
// that Vault wrote as root in between, or one that somebody moved there. Only
// the operator can tell, so the migration says what to do and changes nothing.
func TestRemoteAlphaVaultStorageKeepsFilesOfAnotherAccount(t *testing.T) {
	notYet := func(*testing.T, vaultMigrationFixture) {}
	handedOver := func(t *testing.T, f vaultMigrationFixture) { rootPathChmod(t, 0o750, f.StorageDir) }
	ranAsVault := func(t *testing.T, f vaultMigrationFixture) { f.vaultRunsAsVault(t) }
	const notVaults = "Vault storage: %[1]s/raft/raft.db belongs to uid 4711, not to vault, and this step gives vault only what was Vault's before its first run as vault; " +
		"if it is Vault's, stop Vault and give it to vault: systemctl stop vault.service && chown -R vault:vault %[1]s; then run check-only and apply again; no path was changed"
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, f vaultMigrationFixture)
		foreign []string
		// later runs after the check-only that the apply goes by.
		later func(t *testing.T, f vaultMigrationFixture)
		// extra are lines of Python that run before the migration.
		extra string
		env   string
		// blocked is what check-only says then, and the apply with the earlier
		// check-only. stale is what only the apply says with the earlier one,
		// and refused what it says with the new one.
		blocked, stale, refused string
	}{
		{name: "a file in a storage that was handed over", prepare: handedOver, foreign: []string{"raft/raft.db"}, blocked: vaultForeignFiles("%[1]s", 1)},
		{name: "a folder and a file", prepare: handedOver, foreign: []string{"raft", "vault.db"}, blocked: vaultForeignFiles("%[1]s", 2)},
		{
			name: "the storage cannot be read", prepare: handedOver, blocked: "cannot look through the Vault storage %[1]s: Permission denied",
			extra: "def scandir(path, real=os.scandir):\n    if str(path).endswith('/raft'):\n        raise PermissionError(13, 'Permission denied', path)\n    return real(path)\nos.scandir = scandir",
		},
		{name: "the storage was handed over after check-only", prepare: notYet, later: handedOver, foreign: []string{"raft/raft.db"}, blocked: vaultForeignFiles("%[1]s", 1)},
		{
			name: "the storage has another mode after check-only", prepare: handedOver, foreign: []string{"raft/raft.db"}, stale: vaultForeignFiles("%[1]s", 1),
			later: func(t *testing.T, f vaultMigrationFixture) { rootPathChmod(t, 0o700, f.StorageDir) },
		},
		{name: "the storage has the mode, but not the owner", prepare: handedOver, foreign: []string{".", "raft/raft.db"}},
		{name: "the unit is vault's without this tool", prepare: notYet, foreign: []string{"raft/raft.db"}, env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=vault", refused: notVaults},
		{name: "Vault runs as vault, and the storage was not handed over", prepare: ranAsVault, foreign: []string{"raft/raft.db"}, refused: notVaults},
		{name: "the unit is root's again", prepare: ranAsVault, foreign: []string{"raft/raft.db"}, env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=root", refused: notVaults},
		{name: "the process is still root's", prepare: ranAsVault, foreign: []string{"raft/raft.db"}, env: "REMOTE_ALPHA_TEST_VAULT_PROCESS_ACCOUNT=root:root", refused: notVaults},
		{name: "another file gives the unit's user", prepare: handedOver, env: "REMOTE_ALPHA_TEST_SYSTEMD_USER=vault"},
		{name: "a link", foreign: []string{"link"}, prepare: func(t *testing.T, f vaultMigrationFixture) {
			handedOver(t, f)
			if err := os.Symlink("vault.db", filepath.Join(f.StorageDir, "link")); err != nil {
				t.Fatal(err)
			}
		}},
		{
			name: "Vault removes a file meanwhile", prepare: handedOver,
			extra: "def lstat(path, *args, real=os.lstat, **kwargs):\n    if str(path).endswith('/vault.db') and os.path.exists(path):\n        os.unlink(path)\n    return real(path, *args, **kwargs)\nos.lstat = lstat",
		},
		{
			name: "Vault removes a folder meanwhile", prepare: handedOver,
			extra: "def scandir(path, real=os.scandir):\n    if str(path).endswith('/raft'):\n        raise FileNotFoundError(2, 'No such file or directory', path)\n    return real(path)\nos.scandir = scandir",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if os.Geteuid() == 0 && slices.Contains(tc.foreign, ".") {
				t.Skip("as root the migration first gives the folder above the storage to root, and then it refuses a storage that is not vault's")
			}
			f := newVaultMigrationFixture(t)
			tc.prepare(t, f)
			f.mustBeReady(t)
			owners := newVaultStorageOwners(t, f.fakeBin, tc.extra)
			for _, name := range tc.foreign {
				owners.giveToOther(t, filepath.Join(f.StorageDir, name))
			}
			ready := mustRead(t, f.preflight)
			if tc.later != nil {
				tc.later(t, f)
			}
			key := filepath.Join(f.TLSDir, "vault-server-key.pem")
			before := rootPathStat(t, key)

			blockers := fmt.Sprint(f.checkOnly(t, tc.env)["blockers"])
			blocked := strings.ReplaceAll(tc.blocked, "%[1]s", f.StorageDir)
			if want := fmt.Sprint([]any{map[string]any{"name": "storage_access", "summary": blocked}}); blocked != "" && blockers != want || blocked == "" && blockers != "[]" {
				t.Errorf("check-only has the blockers %s, want %q", blockers, blocked)
			}

			// The apply looks for itself, after a check-only that saw nothing.
			if tc.blocked+tc.stale != "" {
				if err := os.WriteFile(f.preflight, []byte(ready), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			summary, output, err := f.apply(t, tc.env)
			result := nestedMap(t, summary, "result")
			refused := tc.refused
			if tc.blocked+tc.stale != "" {
				refused = tc.blocked + tc.stale + "; no path was changed"
			}
			refused = strings.ReplaceAll(refused, "%[1]s", f.StorageDir)
			if refused == "" {
				if err != nil || result["status"] != "applied" {
					t.Errorf("the migration failed: %v, %v\n%s", err, result, output)
				}
				return
			}
			if err == nil || result["summary"] != refused {
				t.Errorf("the migration ended with %v and %v, want a failure that says %q", err, result, refused)
			}
			if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
				t.Errorf("systemctl was called with %q", calls)
			}
			if got := rootPathStat(t, key); got != before {
				t.Errorf("%s changed from %+v to %+v", key, before, got)
			}
			if got := strings.Count(mustRead(t, owners.list), "\n"); got != len(tc.foreign) {
				t.Errorf("%d files belong to another account, want %d", got, len(tc.foreign))
			}
		})
	}
}

// A migration that is killed while Vault is stopped leaves it stopped, with the
// new drop-in in place. The next runs don't hand over what may not be Vault's,
// and what they say leads to a Vault that runs.
func TestRemoteAlphaVaultMigrationKilledWhileVaultIsStopped(t *testing.T) {
	const stop = "stop --job-mode=ignore-dependencies vault.service"
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	key, storage := filepath.Join(f.TLSDir, "vault-server-key.pem"), []string{filepath.Join(f.StorageDir, "vault.db"), filepath.Join(f.StorageDir, "raft", "raft.db")}
	owners := newVaultStorageOwners(t, f.fakeBin)
	owners.giveToOther(t, append([]string{key}, storage...)...)
	once := filepath.Join(f.fakeBin, "killed")
	vaultSystemctlFirst(t, f.fakeBin, fmt.Sprintf("if [ \"$1\" = stop ] && [ ! -e %[1]q ]; then echo \"systemctl $*\" >>\"$log\"; : >%[1]q; kill -KILL $PPID; exit 1; fi", once))
	if output, err := f.run(t, fmt.Sprintf("--apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
		f.summary, f.preflight, f.BackupRootDir, f.ESConfigPath, f.HealthEnvPath)); err == nil {
		t.Errorf("the killed migration passed:\n%s", output)
	}

	requireCalls := func(want ...string) {
		t.Helper()
		if got := vaultSystemctlCalls(t, f.mutations); !slices.Equal(got, want) {
			t.Errorf("systemctl was called with %q, want %q", got, want)
		}
	}
	requireCalls("daemon-reload", stop)
	unreadable := fmt.Sprintf("%s is not readable by vault now (it belongs to 4711:%d with mode 0600), and this step opens up only what was Vault's before its first run as vault; if Vault needs it, give it to root:vault with mode 0640 first", key, rootPathStat(t, key).gid)
	if blockers := fmt.Sprint(f.checkOnly(t)["blockers"]); !strings.Contains(blockers, unreadable) {
		t.Errorf("check-only has the blockers %s, want one that says %q", blockers, unreadable)
	}

	// The operator does what it says.
	if err := os.WriteFile(owners.list, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	owners.giveToOther(t, storage...)
	rootPathChmod(t, 0o640, key)
	f.mustBeReady(t)
	summary, output, err := f.apply(t)
	want := fmt.Sprintf("Vault storage: %[1]s belongs to uid 4711, not to vault, and this step gives vault only what was Vault's before its first run as vault; "+
		"if it is Vault's, stop Vault and give it to vault: systemctl stop vault.service && chown -R vault:vault %[2]s; then run check-only and apply again; no path was changed", storage[1], f.StorageDir)
	if result := nestedMap(t, summary, "result"); err == nil || result["summary"] != want {
		t.Errorf("the migration ended with %v and %v, want a failure that says %q\n%s", err, result, want, output)
	}
	requireCalls("daemon-reload", stop)

	if err := os.WriteFile(owners.list, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.mustBeReady(t)
	if summary, output, err := f.apply(t); err != nil {
		t.Errorf("the migration failed: %v, %v\n%s", err, summary["result"], output)
	}
	requireCalls("daemon-reload", stop, "daemon-reload", stop, "reset-failed vault.service", "restart vault.service")
}

// Another drop-in can make the unit root's again. Vault's own drop-in still
// tells that Vault ran as vault, so a file that vault cannot read stays closed.
func TestRemoteAlphaVaultDropinKeepsUnreadableFilesClosed(t *testing.T) {
	const root = "REMOTE_ALPHA_TEST_SYSTEMD_USER=root"
	f := newVaultMigrationFixture(t)
	f.vaultRunsAsVault(t)
	f.mustBeReady(t)
	ready, key := mustRead(t, f.preflight), filepath.Join(f.TLSDir, "vault-server-key.pem")
	newVaultStorageOwners(t, f.fakeBin).giveToOther(t, key)
	before := rootPathStat(t, key)
	want := fmt.Sprintf("%s is not readable by vault now (it belongs to 4711:%d with mode 0600), and this step opens up only what was Vault's before its first run as vault; if Vault needs it, give it to root:vault with mode 0640 first", key, before.gid)
	if blockers := fmt.Sprint(f.checkOnly(t, root)["blockers"]); !strings.Contains(blockers, want) {
		t.Errorf("check-only has the blockers %s, want one that says %q", blockers, want)
	}
	if err := os.WriteFile(f.preflight, []byte(ready), 0o600); err != nil {
		t.Fatal(err)
	}
	summary, output, err := f.apply(t, root)
	if result := nestedMap(t, summary, "result"); err == nil || result["summary"] != "Vault listener TLS path: "+want+"; no path was changed" {
		t.Errorf("the migration ended with %v and %v, want a failure that says %q\n%s", err, result, want, output)
	}
	if got := rootPathStat(t, key); got != before {
		t.Errorf("%s changed from %+v to %+v", key, before, got)
	}
}

// Without a storage folder there is nothing to look through.
func TestRemoteAlphaVaultWithoutLocalStorageHasNoStorageToCheck(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.editVaultConfig(t, func(config map[string]any) { config["storage"] = []map[string]any{{"type": "consul"}} })
	f.mustBeReady(t)
	summary, output, err := f.apply(t)
	if err != nil {
		t.Fatalf("the migration failed: %v, %v\n%s", err, summary["result"], output)
	}
	if check := nestedMap(t, nestedMap(t, summary, "post_apply_checks"), "vault_storage"); check["status"] != "pass" || check["summary"] != "local storage is not configured" {
		t.Errorf("the check of the storage says %v", check)
	}
}

// A signal that ends the migration waits until Vault runs again. The run ends
// without a summary then, also without the one of an earlier run.
func TestRemoteAlphaVaultMigrationEndsOnASignalOnceVaultRuns(t *testing.T) {
	for _, signal := range []string{"HUP", "INT", "TERM"} {
		t.Run(signal, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			if err := os.WriteFile(f.summary, []byte(`{"schema_version": "execution-substrate.remote-alpha.vault-service-user-migration-summary.v1"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			vaultSystemctlFirst(t, f.fakeBin, "if [ \"$1\" = stop ]; then kill -"+signal+" $PPID; fi")
			output, err := f.run(t, fmt.Sprintf("--apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
				f.summary, f.preflight, f.BackupRootDir, f.ESConfigPath, f.HealthEnvPath))
			if err == nil {
				t.Errorf("the migration went on after the signal:\n%s", output)
			}
			if got, want := vaultSystemctlCalls(t, f.mutations), []string{"daemon-reload", "stop --job-mode=ignore-dependencies vault.service", "reset-failed vault.service", "restart vault.service"}; !slices.Equal(got, want) {
				t.Errorf("systemctl was called with %q, want %q", got, want)
			}
			if _, err := os.Lstat(f.summary); !os.IsNotExist(err) {
				t.Errorf("there is a summary: %v", err)
			}
		})
	}
}
