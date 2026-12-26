package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestServiceLaunchersContainerUser pins the container user that
// scripts/02_start_ars.sh, 03_start_egs.sh and 04_start_ags.sh pass to docker
// run. Each launcher runs its service as the caller's numeric effective UID and
// primary GID (control_plane_operator_user), so no service holds more host
// authority than the operator who started it. A fake id that prints a UID
// different from the GID pins which ID goes where, also on hosts whose UID
// equals their GID. A launcher refuses before any image, storage or container
// effect when id fails or prints a non-numeric ID, because docker run --user
// with an empty UID runs as root. ARS also checks its storage before starting:
// it refuses storage paths that are not absolute or not in normal form,
// creates a missing storage root as the caller and refuses a missing index
// file, and then does what ARS does with its storage in a container that runs
// exactly as ARS will: the same image, the UID:GID passed to docker run --user,
// the same mounts and ARS's container name. The cases that reach that container
// run it in real Docker as the identity they name; only the ARS container
// itself is faked. The kernel therefore decides access for that identity, with
// no supplementary groups, so access that only the caller's supplementary
// groups grant does not count.
func TestServiceLaunchersContainerUser(t *testing.T) {
	repo := executionPlatformRepoRoot(t)
	realID, err := exec.LookPath("id")
	if err != nil {
		t.Fatal(err)
	}
	callerUser := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	// The "UID different from the GID" case keeps the caller's UID, so ARS's
	// storage, which the caller owns, passes the check on every host, and
	// pairs it with a GID that differs from both of the caller's IDs.
	callerUID := strconv.Itoa(os.Getuid())
	callerGID := strconv.Itoa(os.Getgid())
	distinctGID := testDistinctGID()
	const idCalls = "id -u\nid -g\n"
	const launchEvents = idCalls + "docker image\ndocker rm\ndocker container\ndocker container\ndocker run\n"
	// ARS runs its storage check container before its own container. The
	// launcher removes the ARS container it replaces first, because the
	// check uses ARS's container name, and lets it end by itself before that
	// (docker stop; see testARSLauncherEvents).
	const arsLaunchEvents = launchEvents + "docker run\n"
	const hostRefusalEvents = idCalls + "docker image\ndocker rm\ndocker container\ndocker container\n"
	const checkRefusalEvents = hostRefusalEvents + "docker run\n"
	const chownHint = "if an earlier bring-up wrote this storage as root, or it is shared through another group, hand it back with: sudo "

	type testCase struct {
		name string
		// idMode selects the fake id's answers: "real" runs the host's id,
		// "fake" prints fakeUID and fakeGID, "fail" exits 1.
		idMode           string
		fakeUID, fakeGID string
		wantUser         string
		wantEvents       string
		// refusal, when set, means the launcher must fail before any
		// container call, with this text in its output.
		refusal string
		// arrange changes the ARS storage fixture before the launcher runs.
		arrange func(t *testing.T, storage, index string)
		// needsNonRoot marks cases whose fixture relies on permission bits
		// that root bypasses.
		needsNonRoot bool
		// fix names the ownership hint a storage refusal must give: "storage"
		// for a recursive chown of the storage root, "index", "index
		// directory" or "runtime directory" for a non-recursive chown of that
		// one path, because the index may share its directory with other
		// state, and "runtime record" for the chown that hands the record over
		// with the mark it may hold.
		fix string
		// hintUser is the UID:GID the hint must name; empty means the caller's.
		hintUser string
		// needsSudo marks cases whose fixture gives storage to another owner
		// with passwordless sudo; needsSupplementaryGroup and needsSetfacl
		// mark the other fixture requirements.
		needsSudo, needsSupplementaryGroup, needsSetfacl bool
		// checkRefusesCalls runs the storage check's container under a
		// seccomp profile that refuses these system calls, as a file system
		// that refuses a chmod by the file's owner, or has no locks, would.
		checkRefusesCalls []string
		// refusalTail, when set, is more text the refusal must contain.
		refusalTail string
		// after, when set, runs after the launcher with the index as it was
		// right after arrange.
		after func(t *testing.T, storage, index string, before testIndexSnapshot)
		// storageUnderIndexDir, when set, puts the storage root below the
		// index directory, under this directory, so that ARS gets one mount
		// for both.
		storageUnderIndexDir string
		// symlinkedStorage makes the configured storage root a symbolic link
		// to the directory that holds the storage.
		symlinkedStorage bool
		// existingARSContainer creates a container with ARS's name in real
		// Docker before the launcher runs.
		existingARSContainer bool
		// checkCreatedRoot requires the storage root to exist afterwards,
		// owned by the caller.
		checkCreatedRoot bool
		// pythonHook, when set, runs the launcher's python3 with a hook
		// module from a minimal virtual environment's site-packages (see
		// writeTestPythonHook) that changes how ACLs can be read:
		// "no-acl-reads" removes os.getxattr, as on hosts other than Linux, and
		// "acl-read-error" makes it fail with EACCES. The check no longer
		// reads ACLs, so neither may change its outcome.
		pythonHook string
		// storageParent, when set, puts the storage root one directory
		// deeper, under this directory of the proof directory, so that
		// arrange can change that parent's mode.
		storageParent string
		// rootSetting and indexSetting, when set, give the configured
		// storage.root_dir and storage.index_file from the paths the fixture
		// uses, so that the config can name them in another form.
		rootSetting, indexSetting func(storage, index string) string
		// refusalTailFor, when set, gives more text the refusal must
		// contain, from the paths the fixture uses.
		refusalTailFor func(storage, index string) string
		// runtimeSetting, when set, gives the configured storage.runtime_dir
		// from the runtime directory the fixture uses (testRuntimeDir), and
		// noRuntimeSetting leaves storage.runtime_dir out of the config.
		runtimeSetting   func(runtime string) string
		noRuntimeSetting bool
		// configMode, when set, is the mode of the config file.
		configMode os.FileMode
	}
	identityCases := []testCase{
		{name: "caller's IDs", idMode: "real", wantUser: callerUser, wantEvents: launchEvents},
		{name: "UID different from the GID", idMode: "fake", fakeUID: callerUID, fakeGID: distinctGID, wantUser: callerUID + ":" + distinctGID, wantEvents: launchEvents},
		{name: "empty UID refused", idMode: "fake", fakeGID: "4343", wantEvents: idCalls, refusal: "as the operator: id -u and id -g must print numeric IDs, got '' and 4343"},
		{name: "user name with a digit refused", idMode: "fake", fakeUID: "staff1", fakeGID: "4343", wantEvents: idCalls, refusal: "as the operator: id -u and id -g must print numeric IDs, got staff1 and 4343"},
		{name: "group name with a digit refused", idMode: "fake", fakeUID: "4242", fakeGID: "staff1", wantEvents: idCalls, refusal: "as the operator: id -u and id -g must print numeric IDs, got 4242 and staff1"},
		{name: "UID with trailing characters refused", idMode: "fake", fakeUID: "4242x", fakeGID: "4343", wantEvents: idCalls, refusal: "as the operator: id -u and id -g must print numeric IDs, got 4242x and 4343"},
		{name: "GID with trailing characters refused", idMode: "fake", fakeUID: "4242", fakeGID: "4343x", wantEvents: idCalls, refusal: "as the operator: id -u and id -g must print numeric IDs, got 4242 and 4343x"},
		{name: "failing id refused", idMode: "fail", wantEvents: "id -u\n", refusal: "id: synthetic failure"},
	}
	// Every case below that reaches the container part of the check runs
	// it in real Docker, as the identity the case names, through the mounts
	// ARS would get. Only the ARS container itself is faked.
	arsStorageCases := []testCase{
		{
			name: "missing storage root created as the caller", idMode: "real", wantUser: callerUser, wantEvents: launchEvents, checkCreatedRoot: true,
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Remove(storage); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// The caller owns the storage and could use it, but the container
			// runs as 4242:4343, which may only read it through the other
			// permission class.
			name: "storage the caller can use but the container identity cannot refused", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot create files in this directory as 4242:4343", fix: "index directory", hintUser: "4242:4343",
		},
		{
			// The identity owns the index directory and may write to it but
			// not search it, so ARS could not reach the index. The caller,
			// who checks ARS's paths on the host, gets the other class.
			name: "index directory the container identity cannot search refused", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory as 4242:4343", fix: "index directory", hintUser: "4242:4343",
			arrange: lendTestIndexDir("4242:4343", 0o655),
		},
		{
			// The identity owns the index directory and may create files in
			// it and search it, but not list it. ARS opens that directory for
			// reading to sync it after every write of the index, so it could
			// not register an artifact.
			name: "index directory the container identity cannot list refused", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot list this directory as 4242:4343", fix: "index directory", hintUser: "4242:4343",
			arrange: lendTestIndexDir("4242:4343", 0o355),
		},
		{
			// Storage of the identity, which is another UID than the caller.
			// Python cannot read ACLs here, as on every host but Linux. The
			// storage check and the check of ARS's paths do not read them, so
			// that changes nothing.
			name: "storage of the identity accepted where Python cannot read ACLs", idMode: "fake", fakeUID: "4242", fakeGID: callerGID,
			wantUser: "4242:" + callerGID, wantEvents: launchEvents, pythonHook: "no-acl-reads",
			arrange: lendTestStorage("4242:" + callerGID),
		},
		{
			name: "storage of the identity accepted where reading an ACL fails", idMode: "fake", fakeUID: "4242", fakeGID: callerGID,
			wantUser: "4242:" + callerGID, wantEvents: launchEvents, pythonHook: "acl-read-error",
			arrange: lendTestStorage("4242:" + callerGID),
		},
		// ARS's paths are held to the rule for them before the check starts
		// its container, which would write into them (configuration.md,
		// "Paths a service trusts").
		{
			name: "storage shared through the caller's group refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: ", refusalTailFor: testSharedIndexDirRefusalTail,
			arrange: shareTestStorageThroughGroup, after: requireTestIndexUntouched,
		},
		{
			// The check would write the index anew as a 0600 file of ARS's
			// identity, so the index has to be judged as it is before that.
			name: "index that another account owns refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: storage.index_file ",
			refusalTailFor: func(storage, index string) string {
				return index + " on this host belongs to user 4242: give it to root or to user " + strconv.Itoa(os.Getuid()) + ", the user ARS runs as (.docs/system_overview/configuration.md, \"Paths a service trusts\")"
			},
			arrange: func(t *testing.T, storage, index string) {
				lendTestPaths(t, requireTestStorageCheckDocker(t), "4242:4343", 0o644, index)
			},
			after: requireTestIndexUntouched, needsNonRoot: true,
		},
		{
			name: "index that group can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: storage.index_file ", refusalTailFor: testIndexModeRefusalTail("0620"),
			arrange: chmodTestIndex(0o620), after: requireTestIndexUntouched,
		},
		{
			name: "index that others can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: storage.index_file ", refusalTailFor: testIndexModeRefusalTail("0602"),
			arrange: chmodTestIndex(0o602), after: requireTestIndexUntouched,
		},
		{
			// The config names what the check mounts and writes, so it is
			// judged before that too.
			name: "config that others can write refused", idMode: "real", wantEvents: hostRefusalEvents, configMode: 0o606,
			refusal: "ARS start refused: the config file ", refusalTail: " on this host has mode 0606: remove its group and other write permission (chmod go-w)",
			after: requireTestIndexUntouched,
		},
		{
			name: "missing index file refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.index_file must be an existing regular file",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Remove(index); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// Root in the container may use any directory and read any file,
			// as the kernel lets it, so mode bits that deny everyone else do
			// not stop it.
			name: "root identity accepted without permission bits", idMode: "fake", fakeUID: "0", fakeGID: "0", wantUser: "0:0", wantEvents: launchEvents,
			arrange: func(t *testing.T, storage, index string) {
				for path, mode := range map[string]os.FileMode{storage: 0o700, filepath.Dir(index): 0o700, index: 0o600} {
					if err := os.Chmod(path, mode); err != nil {
						t.Fatal(err)
					}
				}
			},
		},
		{
			name: "index that is a directory refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.index_file must be an existing regular file",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Remove(index); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(index, 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// Audit finding A12-2 (b): ARS replaces the index with a regular
			// file at its first write, and the container sees only the index
			// directory, so a symbolic link is refused before any container.
			name: "index that is a symbolic link refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.index_file must be a regular file, not a symbolic link",
			arrange: func(t *testing.T, storage, index string) {
				target := filepath.Join(filepath.Dir(filepath.Dir(index)), "index-elsewhere.json")
				if err := os.Rename(index, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, index); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// The caller cannot search the index directory, so the check
			// cannot reach the index; it refuses with the path instead of
			// failing with a traceback.
			name: "index the check cannot reach refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: cannot reach storage.index_file as you: ", needsNonRoot: true,
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Dir(index)
				if err := os.Chmod(dir, 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			name: "storage root the check cannot reach refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: cannot reach storage.root_dir as you: ", needsNonRoot: true, storageParent: "locked",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Dir(storage)
				if err := os.Chmod(dir, 0o000); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			name: "missing storage root the caller cannot create refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: cannot create storage.root_dir as you: ", needsNonRoot: true, storageParent: "read-only",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Remove(storage); err != nil {
					t.Fatal(err)
				}
				dir := filepath.Dir(storage)
				if err := os.Chmod(dir, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			// The caller cannot search the directory, but root in the
			// container can, and the check walks the storage there, as ARS's
			// identity, not as the caller (O-12-1).
			name: "storage entry the caller cannot reach accepted for a root identity", idMode: "fake", fakeUID: "0", fakeGID: "0", wantUser: "0:0", wantEvents: launchEvents,
			needsNonRoot: true,
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256")
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "blob"), []byte("blob"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o644); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			name: "relative storage root refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.root_dir must be an absolute path",
		},
		{
			name: "relative index file refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.index_file must be an absolute path",
		},
		// ARS opens its runtime record in storage.runtime_dir for reading and
		// writing at startup, creating it when it is missing, and does not
		// start when it cannot (.docs/system_overview/contracts.md, section
		// 6). The check refuses what ARS would refuse, before ARS starts.
		{
			name: "missing runtime directory created as the caller", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Remove(testRuntimeDir(index)); err != nil {
					t.Fatal(err)
				}
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				runtime := testRuntimeDir(index)
				info, err := os.Stat(runtime)
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
					t.Fatalf("runtime directory = %v (err=%v), want a directory of mode 0700", info, err)
				}
				record, err := os.Lstat(filepath.Join(runtime, "ars-sync-state"))
				if err != nil || !record.Mode().IsRegular() || record.Size() != 0 || record.Mode().Perm() != 0o600 {
					t.Fatalf("runtime record = %v (err=%v), want the empty file of mode 0600 ARS would create", record, err)
				}
				for _, info := range []os.FileInfo{info, record} {
					if stat, ok := info.Sys().(*syscall.Stat_t); !ok || strconv.FormatUint(uint64(stat.Uid), 10) != strings.SplitN(callerUser, ":", 2)[0] {
						t.Fatalf("%s is not owned by the caller %s", info.Name(), callerUser)
					}
				}
			},
		},
		{
			name: "runtime directory the container identity cannot write in refused", idMode: "real", wantEvents: checkRefusalEvents, needsNonRoot: true,
			refusal: "ARS storage check failed: ARS cannot open its runtime record for reading and writing as " + callerUser + ": ", fix: "runtime directory",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(testRuntimeDir(index), 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(testRuntimeDir(index), 0o700) })
			},
			refusalTailFor: func(storage, index string) string { return filepath.Join(testRuntimeDir(index), "ars-sync-state") },
			after:          requireTestIndexUntouched,
		},
		{
			name: "runtime directory the container identity cannot search refused", idMode: "real", wantEvents: checkRefusalEvents, needsNonRoot: true,
			refusal: "ARS storage check failed: ARS cannot search this directory as " + callerUser + ": ", fix: "runtime directory",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(testRuntimeDir(index), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(testRuntimeDir(index), 0o700) })
			},
			refusalTailFor: func(storage, index string) string { return testRuntimeDir(index) + ". ARS runs as" },
			after:          requireTestIndexUntouched,
		},
		{
			name: "missing runtime directory the caller cannot create refused", idMode: "real", wantEvents: hostRefusalEvents, needsNonRoot: true,
			refusal: "ARS storage check failed: cannot create storage.runtime_dir as you: ",
			arrange: func(t *testing.T, storage, index string) {
				readOnly := filepath.Join(filepath.Dir(testRuntimeDir(index)), "read-only")
				if err := os.Mkdir(readOnly, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(readOnly, 0o755) })
			},
			runtimeSetting: func(runtime string) string { return filepath.Join(filepath.Dir(runtime), "read-only", "ars-runtime") },
		},
		// The runtime directory links are refused for every identity and
		// every link owner: see the table after this list.
		{
			name: "runtime directory that is a file refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.runtime_dir is not a directory: ",
			arrange: func(t *testing.T, storage, index string) {
				runtime := testRuntimeDir(index)
				if err := os.Remove(runtime); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(runtime, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		// ARS opens its runtime record without following a symbolic link and
		// uses only a regular file, so the check refuses any other entry
		// there and leaves it as it was.
		{
			name: "runtime record that is a link to /dev/null refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which is a symbolic link or not a regular file: ",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Symlink("/dev/null", filepath.Join(testRuntimeDir(index), "ars-sync-state")); err != nil {
					t.Fatal(err)
				}
			},
			refusalTailFor: testRuntimeRecordRefusalTail,
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				requireTestIndexUntouched(t, storage, index, before)
				if got, err := os.Readlink(filepath.Join(testRuntimeDir(index), "ars-sync-state")); err != nil || got != "/dev/null" {
					t.Fatalf("runtime record link now reads %q (%v), want it left pointing at /dev/null", got, err)
				}
			},
		},
		{
			name: "runtime record that is a dangling link refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which is a symbolic link or not a regular file: ",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Symlink("ars-sync-state-elsewhere", filepath.Join(testRuntimeDir(index), "ars-sync-state")); err != nil {
					t.Fatal(err)
				}
			},
			refusalTailFor: testRuntimeRecordRefusalTail,
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				requireTestIndexUntouched(t, storage, index, before)
				if _, err := os.Lstat(filepath.Join(testRuntimeDir(index), "ars-sync-state-elsewhere")); !os.IsNotExist(err) {
					t.Fatalf("the dangling link's target: %v, want it still missing", err)
				}
			},
		},
		// A link to a regular file is refused only by the check's link test,
		// and a FIFO only by its regular-file test.
		{
			name: "runtime record that is a link to a regular file refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which is a symbolic link or not a regular file: ",
			arrange: func(t *testing.T, storage, index string) {
				// The target is a regular file that group and others can
				// write, so a check that followed the link would refuse it
				// for its mode, with advice that would change the target.
				target := filepath.Join(testRuntimeDir(index), "ars-sync-state-elsewhere")
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(target, 0o666); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(testRuntimeDir(index), "ars-sync-state")); err != nil {
					t.Fatal(err)
				}
			},
			refusalTailFor: testRuntimeRecordRefusalTail,
			after:          requireTestIndexUntouched,
		},
		{
			name: "runtime record that is a FIFO refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which is a symbolic link or not a regular file: ",
			arrange: func(t *testing.T, storage, index string) {
				if err := syscall.Mkfifo(filepath.Join(testRuntimeDir(index), "ars-sync-state"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			refusalTailFor: testRuntimeRecordRefusalTail,
			after:          requireTestIndexUntouched,
		},
		{
			name: "runtime record that is a directory refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which is a symbolic link or not a regular file: ",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Mkdir(filepath.Join(testRuntimeDir(index), "ars-sync-state"), 0o700); err != nil {
					t.Fatal(err)
				}
			},
			refusalTailFor: testRuntimeRecordRefusalTail,
			after:          requireTestIndexUntouched,
		},
		// ARS does not start when group or others can write its runtime
		// directory or its runtime record, because another account could
		// then clear a failed sync ARS recorded there; the check refuses
		// both on the host, before the check container, and each write bit
		// alone. On Linux an ACL that grants another account write shows in
		// the group bits. Read and search by group and others are accepted.
		{
			name: "runtime directory that group can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use storage.runtime_dir, which group or others can write: ",
			arrange: chmodTestRuntimeDir(0o720), refusalTailFor: testRuntimeDirModeRefusalTail, after: requireTestIndexUntouched,
		},
		{
			name: "runtime directory that others can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use storage.runtime_dir, which group or others can write: ",
			arrange: chmodTestRuntimeDir(0o702), refusalTailFor: testRuntimeDirModeRefusalTail, after: requireTestIndexUntouched,
		},
		{
			name: "runtime directory with the sticky bit that everyone can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use storage.runtime_dir, which group or others can write: ",
			arrange: chmodTestRuntimeDir(0o777 | os.ModeSticky), refusalTailFor: testRuntimeDirModeRefusalTail, after: requireTestIndexUntouched,
		},
		{
			name: "runtime directory with an ACL that lets another account write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use storage.runtime_dir, which group or others can write: ", needsSetfacl: true,
			arrange: func(t *testing.T, storage, index string) {
				if output, err := exec.Command("setfacl", "-m", "u:4242:rwx", testRuntimeDir(index)).CombinedOutput(); err != nil {
					t.Fatalf("setfacl: %v: %s", err, output)
				}
			},
			refusalTailFor: testRuntimeDirModeRefusalTail, after: requireTestIndexUntouched,
		},
		{
			name: "runtime directory that group and others can read and search accepted", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: chmodTestRuntimeDir(0o755),
		},
		{
			name: "runtime record that group can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which group or others can write: ",
			arrange: writeTestRuntimeRecord(0o620), refusalTailFor: testRuntimeRecordModeRefusalTail, after: requireTestRuntimeRecordUntouched(0o620),
		},
		{
			name: "runtime record that others can write refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which group or others can write: ",
			arrange: writeTestRuntimeRecord(0o602), refusalTailFor: testRuntimeRecordModeRefusalTail, after: requireTestRuntimeRecordUntouched(0o602),
		},
		{
			name: "runtime record that group and others can read accepted", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: writeTestRuntimeRecord(0o644),
			// The check changes the mode only of a record it created.
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				path := filepath.Join(testRuntimeDir(index), "ars-sync-state")
				info, err := os.Lstat(path)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
					t.Fatalf("runtime record = %v (err=%v), want the regular file of mode 0644 the fixture made", info, err)
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != testRuntimeRecordContent {
					t.Fatalf("the check changed the runtime record (err=%v)", err)
				}
			},
		},
		// Another account that owns the runtime directory or the record
		// can change its mode at any moment, so the directory must belong
		// to ARS's identity or to root, and the record to ARS's identity.
		// The refused directory holds a record of ARS's identity, which the
		// mode rules alone accept; so does the accepted one of root.
		{
			name: "runtime directory that another account owns refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use storage.runtime_dir, which another account owns: ",
			arrange: func(t *testing.T, storage, index string) {
				writeTestRuntimeRecord(0o600)(t, storage, index)
				docker := requireTestStorageCheckDocker(t)
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", testRuntimeDir(index)+":/runtime",
					"--entrypoint", "/bin/sh", testStorageCheckImage, "-c", "chown 4242:4343 /runtime && chmod 0755 /runtime")
				t.Cleanup(func() { giveTestRuntimeDir(t, docker, testRuntimeDir(index), callerUser) })
			},
			refusalTailFor: func(storage, index string) string {
				return testRuntimeDir(index) + "; if an ARS ran since the host started, reboot the host first; use a directory that ARS's identity " + callerUser + " owns"
			},
			after: requireTestIndexUntouched,
		},
		{
			name: "runtime directory that root owns accepted", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: func(t *testing.T, storage, index string) {
				writeTestRuntimeRecord(0o600)(t, storage, index)
				docker := requireTestStorageCheckDocker(t)
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", testRuntimeDir(index)+":/runtime",
					"--entrypoint", "/bin/sh", testStorageCheckImage, "-c", "chown 0:0 /runtime && chmod 0755 /runtime")
				t.Cleanup(func() { giveTestRuntimeDir(t, docker, testRuntimeDir(index), callerUser) })
			},
		},
		{
			name: "runtime record that another account owns refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which another account owns: ",
			arrange: func(t *testing.T, storage, index string) {
				writeTestRuntimeRecord(0o644)(t, storage, index)
				docker := requireTestStorageCheckDocker(t)
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", testRuntimeDir(index)+":/runtime",
					"--entrypoint", "/bin/chown", testStorageCheckImage, "4242:4343", "/runtime/ars-sync-state")
				t.Cleanup(func() { giveTestRuntimeDir(t, docker, testRuntimeDir(index), callerUser) })
			},
			fix: "runtime record", after: requireTestRuntimeRecordUntouched(0o644),
		},
		{
			// Root may own the runtime directory, but not the record, which
			// ARS's identity must be able to write without group or other
			// write bits.
			name: "runtime record that root owns refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which another account owns: ",
			arrange: func(t *testing.T, storage, index string) {
				writeTestRuntimeRecord(0o644)(t, storage, index)
				docker := requireTestStorageCheckDocker(t)
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", testRuntimeDir(index)+":/runtime",
					"--entrypoint", "/bin/chown", testStorageCheckImage, "0:0", "/runtime/ars-sync-state")
				t.Cleanup(func() { giveTestRuntimeDir(t, docker, testRuntimeDir(index), callerUser) })
			},
			fix: "runtime record", after: requireTestRuntimeRecordUntouched(0o644),
		},
		{
			// The owner rule binds only a regular record: a link that another
			// account owns is refused as a link, with the link's advice.
			name: "runtime record that is a link another account owns refused as a link", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot use its runtime record, which is a symbolic link or not a regular file: ",
			arrange: func(t *testing.T, storage, index string) {
				docker := requireTestStorageCheckDocker(t)
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", testRuntimeDir(index)+":/runtime",
					"--entrypoint", "/bin/sh", testStorageCheckImage, "-c", "ln -s /dev/null /runtime/ars-sync-state && chown -h 4242:4343 /runtime/ars-sync-state")
			},
			refusalTailFor: testRuntimeRecordRefusalTail,
			after:          requireTestIndexUntouched,
		},
		{
			// The record is judged by the UID of ARS's identity, not the
			// caller's: here the identity, not the caller, owns a record in
			// a runtime directory of the identity that the caller can search.
			name: "runtime record of a container identity other than the caller accepted", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantUser: "4242:4343", wantEvents: launchEvents,
			arrange: func(t *testing.T, storage, index string) {
				docker := requireTestStorageCheckDocker(t)
				if err := os.Chmod(index, 0o644); err != nil {
					t.Fatal(err)
				}
				lendTestDirs(t, docker, "4242:4343", filepath.Dir(index), storage)
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", testRuntimeDir(index)+":/runtime",
					"--entrypoint", "/bin/sh", testStorageCheckImage, "-c", "chmod 0755 /runtime && umask 077 && : > /runtime/ars-sync-state && chown 4242:4343 /runtime/ars-sync-state")
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				info, err := os.Lstat(filepath.Join(testRuntimeDir(index), "ars-sync-state"))
				stat, ok := info.Sys().(*syscall.Stat_t)
				if err != nil || !ok || stat.Uid != 4242 || info.Mode().Perm() != 0o600 {
					t.Fatalf("runtime record = %v (err=%v), want the identity's 0600 record the fixture made", info, err)
				}
			},
		},
		{
			// A failed chmod of the record the check just created is refused,
			// not ignored: under a default ACL the record would keep mode 0660
			// (check 05, mutant C5).
			name: "runtime record the check creates but cannot chmod refused", idMode: "real", wantEvents: checkRefusalEvents, needsSetfacl: true, checkRefusesCalls: []string{"chmod", "fchmod", "fchmodat", "fchmodat2"},
			refusal: "ARS storage check failed: ARS cannot set the mode of its runtime record as " + callerUser + ": ",
			arrange: func(t *testing.T, storage, index string) {
				if output, err := exec.Command("setfacl", "-d", "-m", "u:4242:rwx", testRuntimeDir(index)).CombinedOutput(); err != nil {
					t.Fatalf("setfacl: %v: %s", err, output)
				}
			},
			refusalTailFor: func(storage, index string) string {
				return filepath.Join(testRuntimeDir(index), "ars-sync-state") + ". ARS's identity created it a moment ago and owns it, so ownership is not the cause; if an ARS ran since the host started, reboot the host first; use a runtime directory where the owner of a file may set its mode"
			},
			after: requireTestIndexUntouched,
		},
		{
			name: "runtime record the check creates under a default ACL has mode 0600", idMode: "real", wantUser: callerUser, wantEvents: launchEvents, needsSetfacl: true,
			arrange: func(t *testing.T, storage, index string) {
				if output, err := exec.Command("setfacl", "-d", "-m", "u:4242:rwx", testRuntimeDir(index)).CombinedOutput(); err != nil {
					t.Fatalf("setfacl: %v: %s", err, output)
				}
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				info, err := os.Lstat(filepath.Join(testRuntimeDir(index), "ars-sync-state"))
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
					t.Fatalf("runtime record = %v (err=%v), want the empty file of mode 0600 ARS would create", info, err)
				}
			},
		},
		// ARS holds the lock of its runtime record while it runs, also an ARS
		// that Docker cannot tell from this one by its container name. The
		// check takes that lock before it touches the storage, so beside a
		// running ARS it changes nothing.
		{
			name: "runtime record that a running ARS holds refused before the storage is touched", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: another ARS, or another storage check, uses this runtime record: ",
			arrange: func(t *testing.T, storage, index string) {
				writeTestRuntimeRecord(0o600)(t, storage, index)
				record, err := os.OpenFile(filepath.Join(testRuntimeDir(index), "ars-sync-state"), os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = record.Close() })
				if err := syscall.Flock(int(record.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal(err)
				}
				for _, dir := range []string{storage, filepath.Dir(index)} {
					if err := os.Chtimes(dir, testUntouchedTime, testUntouchedTime); err != nil {
						t.Fatal(err)
					}
				}
			},
			refusalTailFor: func(storage, index string) string {
				return filepath.Join(testRuntimeDir(index), "ars-sync-state") + "; stop that ARS, or wait for that check to end, and start ARS again\n"
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				requireTestRuntimeRecordUntouched(0o600)(t, storage, index, before)
				for _, dir := range []string{storage, filepath.Dir(index)} {
					if info, err := os.Stat(dir); err != nil || !info.ModTime().Equal(testUntouchedTime) {
						t.Fatalf("%s changed at %v (err=%v), want nothing created or removed there", dir, info.ModTime(), err)
					}
				}
			},
		},
		{
			name: "runtime record that cannot be locked refused", idMode: "real", wantEvents: checkRefusalEvents, checkRefusesCalls: []string{"flock"},
			refusal: "ARS storage check failed: ARS cannot lock its runtime record (flock: Operation not permitted) as " + callerUser + ": ",
			arrange: writeTestRuntimeRecord(0o600),
			refusalTailFor: func(storage, index string) string {
				return filepath.Join(testRuntimeDir(index), "ars-sync-state") + "; if an ARS ran since the host started, reboot the host first; use a runtime directory on a file system with file locks (flock)\n"
			},
			after: requireTestRuntimeRecordUntouched(0o600),
		},
		{
			name: "runtime record as ARS leaves it lets the check write the index", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: writeTestRuntimeRecord(0o600), after: requireTestIndexRewrittenLikeARS,
		},
		{
			name: "relative runtime directory refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.runtime_dir must be an absolute path",
			runtimeSetting: func(runtime string) string { return "ars-runtime" },
		},
		{
			name: "runtime directory left out refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.runtime_dir must be an absolute path", noRuntimeSetting: true,
		},
		{
			name: "runtime directory with a trailing slash refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.runtime_dir must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ",
			runtimeSetting: func(runtime string) string { return runtime + "/" },
			refusalTailFor: func(storage, index string) string { return "; write '" + testRuntimeDir(index) + "'" },
		},
		// Audit finding A20-1: ARS stats and opens the configured strings
		// exactly as written, while its mounts use their normal form, so a
		// path in any other form can name another file for ARS than for its
		// mounts and the check. Each is refused before any container, with
		// the form to write.
		{
			// <proof>/data exists only on the host, so ARS, which sees only
			// its mounts, cannot resolve data/.. there.
			name: "storage root with a .. component refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.root_dir must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Mkdir(filepath.Join(filepath.Dir(storage), "data"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			rootSetting: func(storage, index string) string {
				return filepath.Join(filepath.Dir(storage), "data") + "/../" + filepath.Base(storage)
			},
			refusalTailFor: func(storage, index string) string { return "; write '" + storage + "'" },
			after:          requireTestIndexUntouched,
		},
		{
			name: "storage root with a trailing space refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.root_dir must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: '",
			rootSetting:    func(storage, index string) string { return storage + " " },
			refusalTailFor: func(storage, index string) string { return storage + " '; write '" + storage + "'" },
		},
		{
			// ARS would accept this one, but its mounts and the check use
			// the form without the slash, so it is refused too.
			name: "storage root with a trailing slash refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.root_dir must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ",
			rootSetting:    func(storage, index string) string { return storage + "/" },
			refusalTailFor: func(storage, index string) string { return "; write '" + storage + "'" },
		},
		{
			name: "storage root with a repeated slash refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.root_dir must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ",
			rootSetting:    func(storage, index string) string { return filepath.Dir(storage) + "//" + filepath.Base(storage) },
			refusalTailFor: func(storage, index string) string { return "; write '" + storage + "'" },
		},
		{
			name: "index file with a .. component refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.index_file must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Mkdir(filepath.Join(filepath.Dir(filepath.Dir(index)), "foo"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			indexSetting: func(storage, index string) string {
				return filepath.Join(filepath.Dir(filepath.Dir(index)), "foo") + "/../" + filepath.Base(filepath.Dir(index)) + "/" + filepath.Base(index)
			},
			refusalTailFor: func(storage, index string) string { return "; write '" + index + "'" },
			after:          requireTestIndexUntouched,
		},
		{
			// With the space, the path is relative for ARS.
			name: "index file with a leading space refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.index_file must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ' ",
			indexSetting:   func(storage, index string) string { return " " + index },
			refusalTailFor: func(storage, index string) string { return "; write '" + index + "'" },
		},
		{
			name: "index file with a trailing slash refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal:        "ARS storage check failed: storage.index_file must be written in normal form, because ARS opens it exactly as written and its mounts use the normal form: ",
			indexSetting:   func(storage, index string) string { return index + "/" },
			refusalTailFor: func(storage, index string) string { return "; write '" + index + "'" },
		},
		{
			name: "storage root that is a file refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS storage check failed: storage.root_dir is not a directory",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Remove(storage); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(storage, []byte("not a directory\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// Searchable and writable, so ARS could use it, but the check
			// cannot list it to find the files below.
			name: "storage directory the check cannot list refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: the check cannot see the files below this directory, because ARS cannot list it", needsNonRoot: true, fix: "storage",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256")
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o300); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			name: "storage directory the caller cannot write refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot create files in this directory", needsNonRoot: true, fix: "storage",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256", "ab")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			// Writable but not searchable: ARS could not reach anything in it.
			name: "storage directory the caller cannot search refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory", needsNonRoot: true, fix: "storage",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256")
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			name: "storage file the caller cannot read refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot read this file", needsNonRoot: true, fix: "storage",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256", "ab", "cd")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				blob := filepath.Join(dir, "sha256:abcd")
				if err := os.WriteFile(blob, []byte("blob"), 0o000); err != nil {
					t.Fatal(err)
				}
			},
			after: requireTestIndexUntouched,
		},
		{
			// The walk covers entries whose names start with a dot too.
			name: "hidden storage file the caller cannot read refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot read this file", needsNonRoot: true, fix: "storage",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, ".partial")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, ".blob"), []byte("blob"), 0o000); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "index directory the caller cannot write refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot create files in this directory", needsNonRoot: true, fix: "index directory",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Dir(index)
				if err := os.Chmod(dir, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			},
		},
		{
			name: "index file the caller cannot read refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot read the index file", needsNonRoot: true, fix: "index",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(index, 0o000); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// The index is checked before the storage walk, which may be
			// long, so an unreadable index is reported first.
			name: "unreadable index refused before the storage walk", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot read the index file", needsNonRoot: true, fix: "index",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.WriteFile(filepath.Join(storage, "sha256:abcd"), []byte("blob"), 0o000); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(index, 0o000); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			// Audit finding A11-1: root owns the storage and shares it with a
			// supplementary group of the caller. The caller's own process
			// could use it, but the container has no supplementary groups.
			name: "storage usable only through a supplementary group refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory", fix: "storage",
			needsNonRoot: true, needsSudo: true, needsSupplementaryGroup: true,
			arrange: func(t *testing.T, storage, index string) {
				giveTestStorageToRoot(t, storage, testSupplementaryGroup(t), 0o750, 0o640)
			},
		},
		{
			// Root owns the storage and shares it with the caller's primary
			// group, which the container keeps, so ARS could use it, but so
			// could everyone else in the group.
			name: "storage shared through the primary group refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: storage.root_dir ", refusalTailFor: testSharedStorageRefusalTail,
			needsNonRoot: true, needsSudo: true,
			arrange: func(t *testing.T, storage, index string) {
				giveTestStorageToRoot(t, storage, os.Getegid(), 0o770, 0o640)
			},
		},
		{
			// Root owns the storage with a group the caller is not in, so the
			// mode bits deny the caller, and an access ACL entry for the
			// caller's UID grants it. The kernel decides by the ACL, and the
			// group bits of the mode show the ACL's mask, so they tell that
			// someone other than the owner can write.
			name: "storage with an access ACL that grants the identity refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: storage.root_dir ", refusalTailFor: testSharedStorageRefusalTail,
			needsNonRoot: true, needsSudo: true, needsSetfacl: true,
			arrange: func(t *testing.T, storage, index string) {
				giveTestStorageToRoot(t, storage, 0, 0o770, 0o640)
				runTestSudo(t, "setfacl", "-R", "-m", "u:"+strconv.Itoa(os.Getuid())+":rwX", storage)
			},
		},
		{
			// Root owns the storage and shares it with the caller's primary
			// group, which would let the caller in, but a named-user ACL entry
			// for the caller's UID takes precedence and denies it.
			name: "storage with an access ACL that denies the identity refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory", fix: "storage",
			needsNonRoot: true, needsSudo: true, needsSetfacl: true,
			arrange: func(t *testing.T, storage, index string) {
				giveTestStorageToRoot(t, storage, os.Getegid(), 0o750, 0o640)
				runTestSudo(t, "setfacl", "-m", "u:"+strconv.Itoa(os.Getuid())+":---", storage)
			},
		},
		{
			// The ACL's owner entry is the owner mode bits, so an entry the
			// identity owns is decided by them even when it has an ACL.
			name: "storage the identity owns with an access ACL accepted", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			needsSetfacl: true,
			arrange: func(t *testing.T, storage, index string) {
				if output, err := exec.Command("setfacl", "-m", "g:"+strconv.Itoa(os.Getegid())+":rx", storage).CombinedOutput(); err != nil {
					t.Fatalf("setfacl: %v: %s", err, output)
				}
			},
		},
		{
			// Audit finding A12-1: the storage root lies below the index
			// directory, so ARS gets one mount, the index directory, and
			// reaches the root through a directory between them. The caller
			// owns that directory with 0700, so 4242:4343 cannot search it.
			name: "storage root behind a directory the identity cannot search refused", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory on its way to storage.root_dir as 4242:4343: ", storageUnderIndexDir: "data",
			refusalTail: ". ARS runs as 4242:4343, your UID and primary group, with no supplementary groups; give that identity search permission on this directory, or choose a path it can reach",
			arrange: func(t *testing.T, storage, index string) {
				for path, mode := range map[string]os.FileMode{index: 0o644, filepath.Dir(storage): 0o700} {
					if err := os.Chmod(path, mode); err != nil {
						t.Fatal(err)
					}
				}
				lendTestDirs(t, requireTestStorageCheckDocker(t), "4242:4343", storage, filepath.Dir(index))
			},
		},
		{
			// The same layout with a directory between them that the identity
			// may search: one mount, and the check passes.
			name: "storage root below the index directory accepted", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantUser: "4242:4343", wantEvents: launchEvents,
			storageUnderIndexDir: "data",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(index, 0o644); err != nil {
					t.Fatal(err)
				}
				lendTestDirs(t, requireTestStorageCheckDocker(t), "4242:4343", storage, filepath.Dir(index))
			},
		},
		{
			// Audit finding A20-3: a directory named "-" on the way to the
			// storage root, inside ARS's mount, is entered as that directory,
			// not taken for the previous one.
			name: "storage root behind a directory named - accepted", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantUser: "4242:4343", wantEvents: launchEvents,
			storageUnderIndexDir: "-",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(index, 0o644); err != nil {
					t.Fatal(err)
				}
				lendTestDirs(t, requireTestStorageCheckDocker(t), "4242:4343", storage, filepath.Dir(index))
			},
		},
		{
			// The same directory named "-", which the identity cannot search,
			// is the directory the refusal names.
			name: "storage root behind a directory named - the identity cannot search refused", idMode: "fake", fakeUID: "4242", fakeGID: "4343", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory on its way to storage.root_dir as 4242:4343: ", storageUnderIndexDir: "-",
			refusalTailFor: func(storage, index string) string {
				return ": " + filepath.Dir(storage) + ". ARS runs as 4242:4343, your UID and primary group, with no supplementary groups; give that identity search permission on this directory, or choose a path it can reach"
			},
			arrange: func(t *testing.T, storage, index string) {
				for path, mode := range map[string]os.FileMode{index: 0o644, filepath.Dir(storage): 0o700} {
					if err := os.Chmod(path, mode); err != nil {
						t.Fatal(err)
					}
				}
				lendTestDirs(t, requireTestStorageCheckDocker(t), "4242:4343", storage, filepath.Dir(index))
			},
		},
		{
			// Audit finding A12-2 (a): the identity may create files in the
			// index directory and read the index, but the kernel refuses to
			// let it rename a file over an immutable index, which is how ARS
			// writes it. The refusal leaves the index as it was.
			name: "index that cannot be replaced refused", idMode: "real", wantEvents: checkRefusalEvents, needsSudo: true,
			refusal: "ARS storage check failed: ARS cannot rename a new file over the index file as " + callerUser + ": ",
			refusalTailFor: func(storage, index string) string {
				return ": " + index + ". ARS writes the index that way, and an immutable or append-only attribute on the index or its directory prevents it for everyone"
			},
			arrange: func(t *testing.T, storage, index string) { setTestAttribute(t, "i", index) },
			after:   requireTestIndexUntouched,
		},
		{
			// A sync of the new index copy that fails is refused before the
			// rename: the old index stays, and the copy is removed.
			name: "index whose new copy cannot be synced refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal:     "ARS storage check failed: ARS cannot sync the new index file before it replaces the old one (",
			refusalTail: "Operation not permitted",
			refusalTailFor: func(storage, index string) string {
				return ") as " + callerUser + ": " + index + ". ARS syncs a new copy of the index before it renames " +
					"that copy over the index, so the old index is still in place; the storage device or file system " +
					"refused the sync"
			},
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(index, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			checkRefusesCalls: []string{"fsync", "fdatasync", "syncfs"},
			after:             requireTestIndexUntouched,
		},
		{
			// The identity owns the index, so the sticky rule lets it replace
			// it (C24 of the audit). But anyone could put a record of a failed
			// sync beside the index, so the check of ARS's paths refuses the
			// folder.
			name: "index the identity owns in a sticky directory refused", idMode: "real", wantEvents: hostRefusalEvents,
			refusal: "ARS start refused: the folder of storage.index_file ",
			refusalTailFor: func(storage, index string) string {
				return filepath.Dir(index) + " on this host is a folder that other users can write, and its sticky bit does not protect the state in it: name a folder that other users cannot write (.docs/system_overview/configuration.md, \"Paths a service trusts\")"
			},
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(filepath.Dir(index), 0o777|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
			},
			after: requireTestIndexUntouched,
		},
		{
			// O-12-2 (Q07): GID 0 is not root. 4242:0 gets the other class on
			// storage the caller owns with 0700, as on a host where the caller
			// is root, and is refused.
			name: "identity with GID 0 refused on storage only its owner may use", idMode: "fake", fakeUID: "4242", fakeGID: "0", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot search this directory as 4242:0", fix: "storage", hintUser: "4242:0",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.Chmod(storage, 0o700); err != nil {
					t.Fatal(err)
				}
				lendTestIndexDir("4242:0", 0o755)(t, storage, index)
			},
		},
		{
			// Docker resolves a bind source that is a symbolic link, so ARS
			// would work, but whoever owns the link or a folder above its
			// target could give ARS another storage at its next start.
			name: "symlinked storage root refused", idMode: "real", wantEvents: hostRefusalEvents, symlinkedStorage: true,
			refusal: "ARS start refused: storage.root_dir ",
			refusalTailFor: func(storage, index string) string {
				return "storage.root_dir " + storage + " is a symbolic link on this host: name storage.root_dir by a path with no link in it (.docs/system_overview/configuration.md, \"Paths a service trusts\")"
			},
		},
		{
			// ARS never creates a symbolic link in its storage, but it would
			// pass through one at a shard or blob path. Skipping it could pass
			// storage ARS cannot use, and following links could loop, so the
			// walk refuses one, even when it points to storage ARS could use.
			name: "storage holding a symbolic link refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal:     "ARS storage check failed: storage.root_dir holds a symbolic link, which ARS never creates: /",
			refusalTail: "/sha256/ab. ARS creates only directories and regular files there; replace a link with what it points to, or move the entry out of storage.root_dir",
			arrange: func(t *testing.T, storage, index string) {
				if err := os.MkdirAll(filepath.Join(storage, "shards", "ab"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(storage, "sha256"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join("..", "shards", "ab"), filepath.Join(storage, "sha256", "ab")); err != nil {
					t.Fatal(err)
				}
			},
			after: requireTestIndexUntouched,
		},
		{
			// A FIFO, socket or device is never ARS's either, and opening a
			// FIFO for reading would block, so the walk refuses it unopened.
			name: "storage holding a special file refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal:     "ARS storage check failed: storage.root_dir holds a special file, which ARS never creates: /",
			refusalTail: "/sha256/ab/fifo. ARS creates only directories and regular files there; replace a link with what it points to, or move the entry out of storage.root_dir",
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256", "ab")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			after: requireTestIndexUntouched,
		},
		{
			// An append-only directory lets ARS create a file and not remove
			// it, for every user. The check refuses the first such directory
			// and says why; its file there stays, because nothing can remove
			// it until the attribute goes.
			name: "storage directory where ARS cannot remove its own file refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot remove its own file from this directory as ",
			refusalTailFor: func(storage, index string) string {
				return ": " + filepath.Join(storage, "sha256", "ab") + ". ARS removes its own files there, and an append-only or immutable attribute on this directory prevents that for everyone"
			},
			needsSudo: true,
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256", "ab")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "sha256:ab"), []byte("blob"), 0o600); err != nil {
					t.Fatal(err)
				}
				setTestAttribute(t, "a", dir)
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				requireTestIndexUntouchedLeavingOneFileIn(t, storage, index, before, filepath.Join(storage, "sha256", "ab"))
			},
		},
		{
			name: "index directory where ARS cannot remove its own file refused", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "ARS storage check failed: ARS cannot remove its own file from this directory as ",
			refusalTailFor: func(storage, index string) string {
				return ": " + filepath.Dir(index) + ". ARS removes its own files there, and an append-only or immutable attribute on this directory prevents that for everyone"
			},
			needsSudo: true,
			arrange: func(t *testing.T, storage, index string) {
				setTestAttribute(t, "a", filepath.Dir(index))
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				requireTestIndexUntouchedLeavingOneFileIn(t, storage, index, before, filepath.Dir(index))
			},
		},
		{
			// A passing check writes the index the way ARS does: same content,
			// a new 0600 file, and nothing left behind.
			name: "passing check rewrites the index like ARS and leaves nothing behind", idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: func(t *testing.T, storage, index string) {
				dir := filepath.Join(storage, "sha256", "ab")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "sha256:ab"), []byte("blob"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			after: requireTestIndexRewrittenLikeARS,
		},
		{
			// The check runs in a container with ARS's name, so Docker
			// refuses it while an ARS container still exists, and the check
			// never writes an index that a running ARS may be writing.
			name: "check refused while an ARS container exists", idMode: "real", wantEvents: checkRefusalEvents,
			refusal: "is already in use", existingARSContainer: true,
			refusalTail: "; ARS's container still exists, so stop it first, for example with scripts/01_bringup.sh down",
			after:       requireTestIndexUntouched,
		},
	}
	// The host step judges the runtime directory's own entry and refuses a
	// link at its name: the account that owns the link can point it at a
	// directory of its own after the check, and Docker resolves the link only
	// when it starts ARS (check 05, K1). The refusal holds whoever ARS runs
	// as and whoever owns the link, so the cases are the whole table: each
	// identity ARS can have (the caller's own, root, and an account of its
	// own, neither the caller nor root, as on the box) against each owner
	// the link can have (ARS's identity, the caller, root, another account),
	// a dangling link, and K1's own shape: another account's link to a
	// directory elsewhere that the rest of the check accepts, so that only
	// the link refusal stops it. The links also differ in where they point:
	// by an absolute or a relative path, in their own directory or out of
	// it, to a directory whose parent the caller owns or one whose parent
	// root owns, as /run is. Where two owners are one account for an
	// identity, both cells stay, so the table is whole on every host. Every
	// cell must end with the link refusal, the link and the index as they
	// were, and nothing created through the link.
	for _, identity := range []struct {
		name, idMode, fakeUID, fakeGID string
		// user is ARS's identity as UID:GID, and other is an account that
		// is neither that identity, the caller nor root.
		user, other string
	}{
		{name: "the caller's identity", idMode: "real", user: callerUser, other: "4242:4343"},
		{name: "a root identity", idMode: "fake", fakeUID: "0", fakeGID: "0", user: "0:0", other: "4242:4343"},
		{name: "an identity of its own", idMode: "fake", fakeUID: "4242", fakeGID: "4343", user: "4242:4343", other: "5151:5252"},
	} {
		for _, link := range []struct {
			name, owner, targetSuffix, elsewhereOwner string
			// relative makes the link name the runtime directory by its
			// name alone, a path relative to the link's own directory.
			relative bool
		}{
			{name: "link that ARS's identity owns", owner: identity.user},
			{name: "relative link that the caller owns", owner: callerUser, relative: true},
			{name: "link that root owns", owner: "0:0"},
			{name: "link that another account owns", owner: identity.other},
			// The dangling link names a directory that does not exist yet,
			// and ARS's identity owns it.
			{name: "dangling link that ARS's identity owns", owner: identity.user, targetSuffix: "-missing"},
			// The link names, by a relative path, a directory outside its
			// own directory that ARS's identity owns and that the rest of the
			// check accepts, as K1's link did before it was pointed away. Its
			// parent belongs to root, as /run does for /run/ars on the box.
			{name: "relative link that another account owns, to a directory elsewhere that ARS's identity owns, in a directory root owns", owner: identity.other, elsewhereOwner: identity.user},
		} {
			arsStorageCases = append(arsStorageCases, testCase{
				name:    "runtime directory that is a symbolic link refused for " + identity.name + ", " + link.name,
				idMode:  identity.idMode,
				fakeUID: identity.fakeUID, fakeGID: identity.fakeGID,
				wantEvents:     hostRefusalEvents,
				refusal:        "ARS storage check failed: storage.runtime_dir must be a directory, not a symbolic link, because whoever owns the link can point it elsewhere before ARS starts: ",
				arrange:        linkTestRuntimeDir(link.targetSuffix, link.owner, link.elsewhereOwner, link.relative),
				runtimeSetting: func(runtime string) string { return runtime + "-link" },
				refusalTailFor: func(storage, index string) string {
					return testRuntimeDir(index) + "-link; if an ARS ran since the host started, reboot the host first; write the path of a directory that ARS's identity owns"
				},
				after: requireTestRuntimeDirLinkKept(link.targetSuffix, link.owner, link.elsewhereOwner, link.relative),
			})
		}
	}

	// An ARS whose writes are stopped never writes the index and serves the
	// one it finds, so the check passes, so that this ARS still serves reads,
	// but leaves the index alone. It takes a record for one that stops ARS as
	// ARS does (OpenSyncFailureRecords in ars/store/durable.go): anything but
	// an empty one or 4096 spaces. The run mark of an ARS that did not end in
	// order can stop ARS too.
	for name, stop := range map[string]struct {
		record string
		marker func(storage, index string) string
	}{
		"a runtime record with a sync under way":           {record: fmt.Sprintf("%-4096s", `{"boot_id":"x","error":"","sync_under_way":"/x"}`)},
		"a runtime record whose last byte is no space":     {record: strings.Repeat(" ", 4095) + "x"},
		"a runtime record of zero bytes":                   {record: strings.Repeat("\x00", 4096)},
		"a runtime record of fewer spaces than ARS writes": {record: strings.Repeat(" ", 4095)},
		"a runtime record of more spaces than ARS writes":  {record: strings.Repeat(" ", 4097)},
		"a marker in the storage root": {
			record: testRuntimeRecordContent, marker: func(storage, index string) string { return filepath.Join(storage, ".ars-sync-failed") },
		},
		"a marker in the index directory": {
			record: testRuntimeRecordContent, marker: func(storage, index string) string {
				return filepath.Join(filepath.Dir(index), ".ars-sync-failed")
			},
		},
		"a run mark": {
			record: testRuntimeRecordContent, marker: func(storage, index string) string { return filepath.Join(storage, ".ars-running") },
		},
	} {
		arsStorageCases = append(arsStorageCases, testCase{
			name: "index left alone beside " + name, idMode: "real", wantUser: callerUser, wantEvents: launchEvents,
			arrange: func(t *testing.T, storage, index string) {
				writeTestRuntimeRecord(0o600)(t, storage, index)
				if err := os.WriteFile(filepath.Join(testRuntimeDir(index), "ars-sync-state"), []byte(stop.record), 0o600); err != nil {
					t.Fatal(err)
				}
				if stop.marker != nil {
					if err := os.WriteFile(stop.marker(storage, index), []byte("{}\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			},
			after: func(t *testing.T, storage, index string, before testIndexSnapshot) {
				requireTestIndexUntouched(t, storage, index, before)
				if got, err := os.ReadFile(filepath.Join(testRuntimeDir(index), "ars-sync-state")); err != nil || string(got) != stop.record {
					t.Fatalf("the check changed the runtime record to %q (err=%v)", got, err)
				}
			},
		})
	}

	for _, service := range []struct {
		name, script, label string
		cases               []testCase
	}{
		{name: "ars", script: "02_start_ars.sh", label: "ARS", cases: append(append([]testCase{}, identityCases...), arsStorageCases...)},
		{name: "egs", script: "03_start_egs.sh", label: "EGS", cases: identityCases},
		{name: "ags", script: "04_start_ags.sh", label: "AGS", cases: identityCases},
	} {
		for _, test := range service.cases {
			t.Run(service.label+" "+test.name, func(t *testing.T) {
				if test.needsNonRoot && os.Geteuid() == 0 {
					t.Skip("root bypasses the permission bits this case relies on")
				}
				// A refusal from the check container has the calls of a
				// launch without ARS's own docker run.
				wantEvents := test.wantEvents
				if service.name == "ars" && test.refusal == "" && wantEvents == launchEvents {
					wantEvents = arsLaunchEvents
				}
				if service.name == "ars" {
					wantEvents = testARSLauncherEvents(wantEvents)
				}
				var docker testStorageCheckDocker
				if service.name == "ars" && strings.HasSuffix(wantEvents, "docker run\n") {
					docker = requireTestStorageCheckDocker(t)
				}
				if test.needsSudo {
					if output, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
						t.Skipf("needs passwordless sudo to give the storage to another owner: %v: %s", err, strings.TrimSpace(string(output)))
					}
				}
				if test.needsSupplementaryGroup && testSupplementaryGroup(t) < 0 {
					t.Skip("this process has no supplementary group besides its effective GID")
				}
				if test.needsSetfacl {
					if _, err := exec.LookPath("setfacl"); err != nil {
						t.Skip("needs setfacl to give the storage an access ACL")
					}
				}
				workspace, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				proof := filepath.Join(workspace, "proof")
				if err := os.Mkdir(proof, 0o755); err != nil {
					t.Fatal(err)
				}
				config := filepath.Join(proof, service.name+".json")
				storage := filepath.Join(proof, test.storageParent, "ars-storage")
				indexDir := filepath.Join(proof, "ars-index")
				index := filepath.Join(indexDir, "index.json")
				if test.storageUnderIndexDir != "" {
					storage = filepath.Join(indexDir, test.storageUnderIndexDir, "ars-storage")
				}
				settings := map[string]any{}
				var indexBefore testIndexSnapshot
				if service.name == "ars" {
					for _, dir := range []string{storage, indexDir} {
						if test.symlinkedStorage && dir == storage {
							target := filepath.Join(proof, "ars-storage-target")
							if err := os.Mkdir(target, 0o755); err != nil {
								t.Fatal(err)
							}
							if err := os.Symlink(target, storage); err != nil {
								t.Fatal(err)
							}
							continue
						}
						if err := os.MkdirAll(dir, 0o755); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(index, []byte("{}\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					root, indexSetting := storage, index
					if strings.HasPrefix(test.name, "relative storage root") {
						root = "ars-storage"
					}
					if strings.HasPrefix(test.name, "relative index file") {
						indexSetting = filepath.Join("ars-index", "index.json")
					}
					if test.rootSetting != nil {
						root = test.rootSetting(storage, index)
					}
					if test.indexSetting != nil {
						indexSetting = test.indexSetting(storage, index)
					}
					// The runtime directory belongs to the container identity
					// and only it can write there, as ARS needs, so that only
					// the cases about it are refused there. For an identity
					// with another UID than the caller's, root included, only
					// root can hand it over, so a container does that and
					// hands it back for the cleanup. That happens only in the
					// cases whose check container runs: in a case the host
					// step refuses, the directory stays the caller's.
					runtime := testRuntimeDir(index)
					if err := os.Mkdir(runtime, 0o700); err != nil {
						t.Fatal(err)
					}
					if docker.path != "" && test.idMode == "fake" && test.fakeUID != callerUID {
						giveTestRuntimeDir(t, docker, runtime, test.fakeUID+":"+test.fakeGID)
						t.Cleanup(func() { giveTestRuntimeDir(t, docker, runtime, callerUser) })
					}
					storageSettings := map[string]any{"root_dir": root, "index_file": indexSetting, "runtime_dir": runtime}
					if test.runtimeSetting != nil {
						storageSettings["runtime_dir"] = test.runtimeSetting(runtime)
					}
					if test.noRuntimeSetting {
						delete(storageSettings, "runtime_dir")
					}
					settings["storage"] = storageSettings
					if test.arrange != nil {
						test.arrange(t, storage, index)
					}
					indexBefore = snapshotTestIndex(t, index)
				}
				data, err := json.Marshal(settings)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(config, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if test.configMode != 0 {
					if err := os.Chmod(config, test.configMode); err != nil {
						t.Fatal(err)
					}
				}
				dockerfile := filepath.Join(proof, "Dockerfile")
				if err := os.WriteFile(dockerfile, []byte("synthetic fixture\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				bin := filepath.Join(workspace, "bin")
				if err := os.Mkdir(bin, 0o700); err != nil {
					t.Fatal(err)
				}
				// The fake daemon answers only the calls the launcher is
				// expected to make; anything else fails the run with exit 97.
				// It hands ARS's storage check container to the real daemon
				// and records the arguments of the service container instead
				// of running it. The fake id answers only -u and -g; anything
				// else fails with exit 96.
				pythonHookRan := ""
				if test.pythonHook != "" {
					pythonHookRan = writeTestPythonHook(t, bin, test.pythonHook)
				}
				for name, body := range map[string]string{
					"id": `#!/bin/sh
printf 'id %s\n' "$*" >> "$LAUNCHER_EVENTS"
[ "$#" -eq 1 ] || exit 96
case "$LAUNCHER_ID_MODE $1" in
  "real -u"|"real -g") exec "$LAUNCHER_REAL_ID" "$1" ;;
  "fake -u") printf '%s\n' "$LAUNCHER_FAKE_UID"; exit 0 ;;
  "fake -g") printf '%s\n' "$LAUNCHER_FAKE_GID"; exit 0 ;;
  "fail -u"|"fail -g") echo 'id: synthetic failure' >&2; exit 1 ;;
esac
exit 96
`,
					"docker": `#!/bin/sh
printf 'docker %s\n' "$1" >> "$LAUNCHER_EVENTS"
case "$1 $2" in
  "image inspect"|"stop "*|"rm -f") exit 0 ;;
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
  "run --rm")
    for arg in "$@"; do
      if [ "$arg" = ars-storage-probe ]; then
        printf '%s\0' "$@" > "$LAUNCHER_CHECK_ARGS"
        if [ -n "${LAUNCHER_CHECK_SECCOMP:-}" ]; then
          shift
          exec "$LAUNCHER_REAL_DOCKER" run --security-opt "seccomp=$LAUNCHER_CHECK_SECCOMP" "$@"
        fi
        exec "$LAUNCHER_REAL_DOCKER" "$@"
      fi
    done
    for arg in "$@"; do printf '%s\n' "$arg"; done > "$LAUNCHER_RUN_ARGS"
    exit 0 ;;
esac
exit 97
`,
				} {
					if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				events := filepath.Join(workspace, "events")
				runArgs := filepath.Join(workspace, "run-args")
				checkArgs := filepath.Join(workspace, "check-args")
				bringupDir := filepath.Join(workspace, "bringup")
				if test.existingARSContainer {
					name := testControlPlaneContainerName(bringupDir, "ars")
					docker.run(t, "create", "--name", name, testStorageCheckImage, "true")
					t.Cleanup(func() { _ = exec.Command(docker.path, "rm", "-f", name).Run() })
				}
				checkSeccomp := ""
				if len(test.checkRefusesCalls) > 0 {
					checkSeccomp = filepath.Join(t.TempDir(), "refuse-calls.json")
					profile := `{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["` + strings.Join(test.checkRefusesCalls, `","`) + `"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}`
					if err := os.WriteFile(checkSeccomp, []byte(profile), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				configVar := strings.ToUpper(service.name) + "_CONFIG"
				// The storage check makes missing directories that its group
				// cannot write, as ARS needs, although the caller's umask
				// would let it.
				command := exec.Command("/bin/bash", "-c", `umask 002; exec /bin/bash "$1"`, "bash", filepath.Join(repo, "scripts", service.script))
				command.Dir = workspace
				command.Env = auditControlledScriptEnv(t, append([]string{
					"PATH=" + bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
					"LAUNCHER_EVENTS=" + events, "LAUNCHER_RUN_ARGS=" + runArgs, "LAUNCHER_CHECK_ARGS=" + checkArgs,
					"LAUNCHER_REAL_ID=" + realID, "LAUNCHER_ID_MODE=" + test.idMode,
					"LAUNCHER_FAKE_UID=" + test.fakeUID, "LAUNCHER_FAKE_GID=" + test.fakeGID,
					"LAUNCHER_REAL_DOCKER=" + docker.path,
					"LAUNCHER_CHECK_SECCOMP=" + checkSeccomp,
					configVar + "=" + config,
					"BRINGUP_DIR=" + bringupDir,
					"CONTROL_PLANE_IMAGE=" + testStorageCheckImage,
					"CONTROL_PLANE_IMAGE_BUILD=never", "CONTROL_PLANE_TARGETARCH=amd64",
					"CONTROL_PLANE_DOCKERFILE=" + dockerfile,
				}, docker.env...)...)
				output, err := command.CombinedOutput()
				eventBytes, eventErr := os.ReadFile(events)
				if eventErr != nil || string(eventBytes) != wantEvents {
					t.Fatalf("launcher calls = %q (err=%v), want %q; launcher err=%v output=%q", eventBytes, eventErr, wantEvents, err, output)
				}
				// The hook must have run in the launcher's python3, or the
				// case would prove nothing about it.
				if pythonHookRan != "" {
					if ran, readErr := os.ReadFile(pythonHookRan); readErr != nil || !strings.Contains(string(ran), "ran\n") {
						t.Fatalf("the %s python hook did not run in the launcher's python3 (err=%v)", test.pythonHook, readErr)
					}
				}
				if test.after != nil {
					defer test.after(t, storage, index, indexBefore)
				}
				// The check container runs exactly as ARS will: ARS's
				// container name, the identity ARS gets, ARS's mounts and
				// image, with no network.
				if service.name == "ars" && strings.HasSuffix(test.wantEvents, "docker run\n") {
					identity := callerUser
					if test.idMode == "fake" {
						identity = test.fakeUID + ":" + test.fakeGID
					}
					want := []string{"run", "--rm", "--name", testControlPlaneContainerName(bringupDir, "ars"), "--network", "none", "--user", identity}
					want = append(want, testARSMountArgs(indexDir, storage, config, test.storageUnderIndexDir != "")...)
					want = append(want, "--entrypoint", "/bin/sh", testStorageCheckImage, "-c")
					checkBytes, err := os.ReadFile(checkArgs)
					if err != nil {
						t.Fatalf("the launcher ran no storage check container: %v", err)
					}
					got := strings.Split(strings.TrimSuffix(string(checkBytes), "\x00"), "\x00")
					tail := []string{"ars-storage-probe", storage, index, testRuntimeDir(index)}
					if len(got) != len(want)+1+len(tail) || strings.Join(got[:len(want)], "\n") != strings.Join(want, "\n") ||
						strings.Join(got[len(want)+1:], "\n") != strings.Join(tail, "\n") {
						t.Fatalf("storage check container args = %q, want %q, the probe, then %q", got, want, tail)
					}
				}
				if test.refusal != "" {
					if err == nil {
						t.Fatalf("launcher succeeded, want refusal %q: output=%q", test.refusal, output)
					}
					if !strings.Contains(string(output), test.refusal) {
						t.Fatalf("launcher output = %q, want refusal %q", output, test.refusal)
					}
					if test.refusalTail != "" && !strings.Contains(string(output), test.refusalTail) {
						t.Fatalf("launcher output = %q, want %q in the refusal", output, test.refusalTail)
					}
					if test.refusalTailFor != nil && !strings.Contains(string(output), test.refusalTailFor(storage, index)) {
						t.Fatalf("launcher output = %q, want %q in the refusal", output, test.refusalTailFor(storage, index))
					}
					hintUser := test.hintUser
					if hintUser == "" {
						hintUser = callerUser
					}
					wantFix := ""
					switch test.fix {
					case "storage":
						wantFix = chownHint + "chown -R " + hintUser + " " + storage + "\n"
					case "index":
						wantFix = chownHint + "chown " + hintUser + " " + index + "\n"
					case "index directory":
						wantFix = chownHint + "chown " + hintUser + " " + indexDir + "\n"
					case "runtime directory":
						wantFix = chownHint + "chown " + hintUser + " " + testRuntimeDir(index) + "\n"
					case "runtime record":
						record := filepath.Join(testRuntimeDir(index), "ars-sync-state")
						wantFix = record + "; do not remove it, because it may hold a failed or interrupted sync; hand it over with: sudo chown " + hintUser + " " + record + "\n"
					}
					if wantFix != "" && !strings.Contains(string(output), wantFix) {
						t.Fatalf("launcher output = %q, want the ownership hint %q", output, wantFix)
					}
					if wantFix == "" && strings.Contains(string(output), "chown") {
						t.Fatalf("launcher output = %q, want no ownership hint for this refusal", output)
					}
					if strings.Contains(string(output), "docker run") {
						t.Fatalf("refusing launcher printed a docker run command: %q", output)
					}
					if _, err := os.Stat(runArgs); !os.IsNotExist(err) {
						t.Fatalf("refusing launcher ran a container: %v", err)
					}
					if strings.HasPrefix(test.name, "relative storage root") {
						if _, err := os.Stat(filepath.Join(workspace, "ars-storage")); !os.IsNotExist(err) {
							t.Fatalf("refusing launcher created a relative storage root: %v", err)
						}
					}
					return
				}
				if err != nil {
					t.Fatalf("launcher failed: %v output=%q", err, output)
				}
				argBytes, err := os.ReadFile(runArgs)
				if err != nil {
					t.Fatal(err)
				}
				got := strings.Split(strings.TrimSuffix(string(argBytes), "\n"), "\n")
				want := []string{"run", "--rm", "--name", "", "--network", "host", "--user", test.wantUser}
				if service.name == "ars" {
					want = append(want, testARSMountArgs(indexDir, storage, config, test.storageUnderIndexDir != "")...)
				} else {
					want = append(want, "-v", config+":"+config+":ro")
				}
				want = append(want,
					testStorageCheckImage,
					"/usr/local/bin/"+service.name, "-config", config,
				)
				if len(got) != len(want) {
					t.Fatalf("docker run args = %q, want %q", got, want)
				}
				for index := range want {
					if index == 3 {
						if !strings.HasPrefix(got[index], "execution-substrate-") || !strings.HasSuffix(got[index], "-"+service.name) {
							t.Fatalf("docker run container name = %q, want an execution-substrate %s name", got[index], service.label)
						}
						continue
					}
					if got[index] != want[index] {
						t.Fatalf("docker run args = %q, want %q", got, want)
					}
				}
				if !strings.Contains(string(output), " --user "+test.wantUser+" ") {
					t.Fatalf("launcher did not print --user %s: %q", test.wantUser, output)
				}
				if test.checkCreatedRoot {
					info, err := os.Stat(storage)
					if err != nil || !info.IsDir() {
						t.Fatalf("ARS launcher left no storage root %s: %v", storage, err)
					}
					owner, ok := info.Sys().(*syscall.Stat_t)
					if !ok || int(owner.Uid) != os.Getuid() || int(owner.Gid) != os.Getgid() {
						t.Fatalf("ARS storage root %s is not owned by the caller %s: %+v", storage, callerUser, info.Sys())
					}
				}
			})
		}
	}
}

// TestBringupUpChecksARSStorageBeforeStartingServices pins that
// scripts/01_bringup.sh up runs ARS's storage check before it starts any
// service, so storage that ARS cannot use as the operator stops bring-up at
// once instead of after ARS's readiness timeout, and that the check runs as
// the identity ARS will run as: with a fake id that prints 4242 and 4343, the
// check container runs as 4242:4343 in real Docker, and storage the caller
// owns with mode 0755 is refused for it.
func TestBringupUpChecksARSStorageBeforeStartingServices(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		fakeID    string
		withIndex bool
		refusal   string
		// beforeAnyEffect marks a refusal that must come before Docker,
		// the image, the bring-up logs or the storage are touched.
		beforeAnyEffect bool
		// runsCheck marks a refusal that comes from the check container,
		// which runs in real Docker.
		runsCheck bool
	}{
		{name: "missing index", refusal: "ARS storage check failed: storage.index_file must be an existing regular file"},
		{name: "storage the container identity cannot use", fakeID: "4242:4343", withIndex: true, runsCheck: true,
			refusal: "ARS storage check failed: ARS cannot create files in this directory as 4242:4343: "},
		{name: "non-numeric identity refused before any effect", fakeID: "operator:4343", withIndex: true,
			refusal: `cannot run ARS as the operator: id -u and id -g must print numeric IDs, got operator and 4343`, beforeAnyEffect: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			testBringupUpARSStorageRefusal(t, scenario.fakeID, scenario.withIndex, scenario.refusal, scenario.beforeAnyEffect, scenario.runsCheck)
		})
	}
}

// testARSLauncherEvents is events, the Docker calls of a service launcher, for
// ARS's launcher: it stops the container it replaces before it removes it.
func testARSLauncherEvents(events string) string {
	return strings.Replace(events, "docker rm\n", "docker stop\ndocker rm\n", 1)
}

// An ARS that is killed while it syncs its storage leaves the next one with
// its writes stopped until the host reboots, so the scripts that replace or
// stop an ARS container let it end by itself first: 02_start_ars.sh, which
// replaces a container that still runs, and 01_bringup.sh down when ARS's
// launcher is gone but its container is not. A real container with ARS's
// name, which records the SIGTERM it gets before it ends, stands in for ARS.
func TestTheScriptsLetARunningARSContainerEndByItself(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	for name, script := range map[string][]string{
		"02_start_ars.sh":                          {"02_start_ars.sh"},
		"01_bringup.sh down, the launcher is gone": {"01_bringup.sh", "down"},
	} {
		t.Run(name, func(t *testing.T) {
			up := newTestBringupUp(t, true, docker)
			// The new ARS container is not started; everything else is real.
			up.writeFakes(t, map[string]string{"docker": `#!/bin/sh
probe=
for arg in "$@"; do [ "$arg" != ars-storage-probe ] || probe=1; done
[ "$1 $2 $3$probe" != "run --rm --name" ] || exit 0
exec "$ROOT_REAL_DOCKER" "$@"
`})
			ended := filepath.Join(filepath.Dir(up.bin), "ended")
			if err := os.Mkdir(ended, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(ended, 0o777); err != nil {
				t.Fatal(err)
			}
			container := testControlPlaneContainerName(up.bringupDir, "ars")
			docker.run(t, "run", "-d", "--rm", "--name", container, "--network", "none", "--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
				"-v", ended+":/ended", "--entrypoint", "/bin/sh", testStorageCheckImage, "-c",
				`trap 'sleep 1; : > /ended/by-itself; exit 0' TERM; : > /ended/started; while :; do sleep 0.1; done`)
			t.Cleanup(func() { _ = docker.command("rm", "-f", container).Run() })
			for deadline := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
				if _, err := os.Stat(filepath.Join(ended, "started")); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the container did not start in a minute")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			command := exec.CommandContext(ctx, "/bin/bash", append([]string{filepath.Join(up.repo, "scripts", script[0])}, script[1:]...)...)
			command.Dir = filepath.Dir(up.bin)
			command.Env = auditControlledScriptEnv(t, up.env...)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("%v: %v\n%s", script, err, output)
			}
			if _, err := os.Stat(filepath.Join(ended, "by-itself")); err != nil {
				t.Fatalf("%v killed the running ARS container instead of letting it end by itself: %v", script, err)
			}
			if output, err := docker.command("container", "inspect", container).CombinedOutput(); err == nil {
				t.Fatalf("%v left the container it was to remove:\n%s", script, output)
			}
		})
	}
}

// TestBringupDownStopsARSWithSixtySecondTimeout pins that
// scripts/01_bringup.sh down gives ARS's container 60 s to end by itself,
// because ARS makes four syncs when it starts and an orderly stop waits for
// the one under way, while the other services keep docker stop's default 10 s.
func TestBringupDownStopsARSWithSixtySecondTimeout(t *testing.T) {
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(workspace, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	events := filepath.Join(workspace, "events")
	fakeDocker := `#!/bin/sh
printf 'docker' >> "$DOCKER_EVENTS"
for arg in "$@"; do
  printf ' %s' "$arg" >> "$DOCKER_EVENTS"
done
printf '\n' >> "$DOCKER_EVENTS"
case "$1 $2" in
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(fakeDocker), 0o700); err != nil {
		t.Fatal(err)
	}
	bringupDir := filepath.Join(workspace, "bringup")
	command := exec.Command("/bin/bash", filepath.Join(executionPlatformRepoRoot(t), "scripts", "01_bringup.sh"), "down")
	command.Dir = workspace
	command.Env = auditControlledScriptEnv(t,
		"PATH="+bin+string(os.PathListSeparator)+auditSafeScriptPath(t),
		"DOCKER_EVENTS="+events,
		"BRINGUP_DIR="+bringupDir,
	)
	output, err := command.CombinedOutput()
	if err != nil || string(output) != "bring-up processes stopped\n" {
		t.Fatalf("bring-up down: err=%v output=%q, want success with its stopped line", err, output)
	}
	eventBytes, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for _, service := range []struct {
		name    string
		timeout string
	}{
		{"es", ""},
		{"ags", ""},
		{"egs", ""},
		{"ars", "-t 60 "},
	} {
		container := testControlPlaneContainerName(bringupDir, service.name)
		want.WriteString("docker stop " + service.timeout + container + "\n")
		want.WriteString("docker rm -f " + container + "\n")
		want.WriteString("docker container inspect " + container + "\n")
		want.WriteString("docker container ls -a --filter name=^/" + container + "$ --format {{.Names}}\n")
	}
	if string(eventBytes) != want.String() {
		t.Fatalf("bring-up down docker calls = %q, want %q", eventBytes, want.String())
	}
}

// TestBringupStopManagedServiceWaitsForARS pins how stop_managed_service in
// scripts/01_bringup.sh waits for a launcher that still runs: an ARS that
// ends after 15 seconds is not killed, while another service keeps ten
// seconds and is killed after them. A stand-in sleep shortens the seconds.
func TestBringupStopManagedServiceWaitsForARS(t *testing.T) {
	repo := executionPlatformRepoRoot(t)
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		service    string
		wantEnded  bool
		wantSleeps int
		wantKilled bool
	}{
		{name: "ARS ends after 15 seconds and is not killed", service: "ars", wantEnded: true, wantSleeps: 15},
		{name: "EGS is killed after 10 seconds as before", service: "egs", wantEnded: false, wantSleeps: 10, wantKilled: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(workspace, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			events := filepath.Join(workspace, "docker-events")
			sleepCount := filepath.Join(workspace, "sleep-count")
			started := filepath.Join(workspace, "started")
			ended := filepath.Join(workspace, "ended")
			launcherScript := filepath.Join(workspace, "launcher.sh")
			launcherBody := `#!/bin/bash
trap 'term_seen=1' TERM
trap 'finish_seen=1' USR1
: > "$L_STARTED"
while [[ -z "${term_seen:-}" || -z "${finish_seen:-}" ]]; do
  "$L_REAL_SLEEP" 0.02
done
: > "$L_ENDED"
exit 0
`
			if err := os.WriteFile(launcherScript, []byte(launcherBody), 0o700); err != nil {
				t.Fatal(err)
			}
			launcher := exec.Command("/bin/bash", launcherScript)
			launcher.Env = auditControlledScriptEnv(t,
				"L_STARTED="+started,
				"L_ENDED="+ended,
				"L_REAL_SLEEP="+realSleep,
			)
			var launcherOutput bytes.Buffer
			launcher.Stdout, launcher.Stderr = &launcherOutput, &launcherOutput
			if err := launcher.Start(); err != nil {
				t.Fatal(err)
			}
			launcherFinished := make(chan struct{})
			var launcherErr error
			go func() {
				launcherErr = launcher.Wait()
				close(launcherFinished)
			}()
			t.Cleanup(func() {
				_ = launcher.Process.Kill()
				select {
				case <-launcherFinished:
				case <-time.After(60 * time.Second):
				}
			})
			for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				if _, err := os.Stat(started); err == nil {
					break
				}
				select {
				case <-launcherFinished:
					t.Fatalf("the launcher ended before it started: %s", launcherOutput.String())
				default:
				}
				if time.Now().After(deadline) {
					t.Fatalf("the launcher did not start within 60 s")
				}
			}
			sleepBody := `#!/bin/sh
count=0
if [ -f "$L_SLEEP_COUNT" ]; then
  count=$(cat "$L_SLEEP_COUNT")
fi
count=$((count + 1))
printf '%s\n' "$count" > "$L_SLEEP_COUNT"
if [ "$count" -eq "$L_FINISH_AFTER" ]; then
  kill -USR1 "$L_LAUNCHER_PID"
  while kill -0 "$L_LAUNCHER_PID" 2>/dev/null; do
    "$L_REAL_SLEEP" 0.01
  done
fi
exit 0
`
			dockerBody := `#!/bin/sh
printf 'docker %s\n' "$*" >> "$L_DOCKER_EVENTS"
case "$1 $2" in
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
esac
exit 0
`
			for name, body := range map[string]string{"sleep": sleepBody, "docker": dockerBody} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			bringupDir := filepath.Join(workspace, "bringup")
			pidsDir := filepath.Join(bringupDir, "pids")
			if err := os.MkdirAll(pidsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			pid := strconv.Itoa(launcher.Process.Pid)
			pidFile := filepath.Join(pidsDir, test.service+".pid")
			if err := os.WriteFile(pidFile, []byte(pid+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			command := exec.CommandContext(ctx, "/bin/bash", filepath.Join(repo, "scripts", "01_bringup.sh"), "down")
			command.Dir = workspace
			command.Env = auditControlledScriptEnv(t,
				"PATH="+bin+string(os.PathListSeparator)+auditSafeScriptPath(t),
				"BRINGUP_DIR="+bringupDir,
				"L_DOCKER_EVENTS="+events,
				"L_SLEEP_COUNT="+sleepCount,
				"L_LAUNCHER_PID="+pid,
				"L_FINISH_AFTER=15",
				"L_REAL_SLEEP="+realSleep,
			)
			var stdout, stderr bytes.Buffer
			command.Stdout, command.Stderr = &stdout, &stderr
			err = command.Run()
			if ctx.Err() != nil {
				t.Fatalf("bring-up down did not end within two minutes: %v stdout=%q stderr=%q", ctx.Err(), stdout.String(), stderr.String())
			}
			wantOutput := fmt.Sprintf("==> stopping %s (pid %s)\nbring-up processes stopped\n", test.service, pid)
			if err != nil || stdout.String() != wantOutput || stderr.String() != "" {
				t.Fatalf("bring-up down: err=%v stdout=%q stderr=%q, want stdout %q and no stderr", err, stdout.String(), stderr.String(), wantOutput)
			}
			select {
			case <-launcherFinished:
			case <-time.After(60 * time.Second):
				t.Fatal("the launcher did not end within 60 s")
			}
			if test.wantKilled {
				waitStatus, ok := launcher.ProcessState.Sys().(syscall.WaitStatus)
				if !ok || !waitStatus.Signaled() || waitStatus.Signal() != syscall.SIGKILL {
					t.Fatalf("the launcher ended with %v (err=%v), want SIGKILL", launcher.ProcessState, launcherErr)
				}
			} else if launcherErr != nil {
				t.Fatalf("the launcher did not end in order: %v: %s", launcherErr, launcherOutput.String())
			}
			_, endedErr := os.Stat(ended)
			if test.wantEnded {
				if endedErr != nil {
					t.Fatalf("the launcher did not end by itself: %v", endedErr)
				}
			} else if !os.IsNotExist(endedErr) {
				t.Fatalf("the killed launcher wrote its ended mark: %v", endedErr)
			}
			sleepData, err := os.ReadFile(sleepCount)
			if err != nil {
				t.Fatal(err)
			}
			gotSleeps, err := strconv.Atoi(strings.TrimSpace(string(sleepData)))
			if err != nil {
				t.Fatal(err)
			}
			if gotSleeps != test.wantSleeps {
				t.Fatalf("the stop waited %d sleep calls, want %d", gotSleeps, test.wantSleeps)
			}
			if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
				t.Fatalf("the stop left the pid file: %v", err)
			}
		})
	}
}

// writeTestWaitStandIns puts into bin a stand-in docker and a stand-in sleep.
// The docker stand-in logs every call into WAIT_DOCKER_EVENTS and answers
// container inspect from files under WAIT_LOOKS_DIR, naming the service by the
// container name's last part: a service in WAIT_STUCK_SERVICE always has its
// container, one in WAIT_REMOVING_SERVICE or every one with
// WAIT_REMOVING_ALL=1 has it for WAIT_REMOVING_LOOKS looks, and
// WAIT_DOCKER_FAIL=1 makes inspect fail as when Docker does not answer, while
// WAIT_DOCKER_ALL_FAIL=1 makes every call fail. WAIT_STOP_FAIL=1 makes every
// docker stop fail, and WAIT_STOP_OK_SERVICE names the one service whose
// docker stop succeeds when it is set. The sleep stand-in logs its argument
// into WAIT_SLEEP_LOG and returns at once, so a test shortens the wait without
// setting a timeout in the scripts.
func writeTestWaitStandIns(t *testing.T, bin string) {
	t.Helper()
	for name, body := range map[string]string{
		"docker": `#!/bin/sh
printf 'docker' >> "$WAIT_DOCKER_EVENTS"
for arg in "$@"; do
  printf ' %s' "$arg" >> "$WAIT_DOCKER_EVENTS"
done
printf '\n' >> "$WAIT_DOCKER_EVENTS"
if [ "$WAIT_DOCKER_ALL_FAIL" = "1" ]; then
  printf 'docker: synthetic failure\n' >&2
  exit 1
fi
case "$1 $2" in
  "image inspect") exit 0 ;;
  "rm -f") exit 0 ;;
  "stop "*)
    if [ "$WAIT_STOP_FAIL" = "1" ]; then
      exit 1
    fi
    if [ -n "$WAIT_STOP_OK_SERVICE" ]; then
      last=
      for arg in "$@"; do
        last=$arg
      done
      case "$last" in
        *"-$WAIT_STOP_OK_SERVICE") exit 0 ;;
        *) exit 1 ;;
      esac
    fi
    exit 0 ;;
  "run --rm") exit 0 ;;
  "container inspect")
    name=$3
    service=${name##*-}
    looks_file="$WAIT_LOOKS_DIR/$service"
    count=0
    if [ -f "$looks_file" ]; then
      count=$(cat "$looks_file")
    fi
    count=$((count + 1))
    printf '%s\n' "$count" > "$looks_file"
    if [ "$WAIT_DOCKER_FAIL" = "1" ]; then
      printf 'Cannot connect to the Docker daemon\n' >&2
      exit 1
    fi
    if [ "$service" = "$WAIT_STUCK_SERVICE" ]; then
      exit 0
    fi
    removing=0
    if [ "$WAIT_REMOVING_ALL" = "1" ]; then
      removing=1
    fi
    if [ "$service" = "$WAIT_REMOVING_SERVICE" ]; then
      removing=1
    fi
    if [ "$removing" = "1" ] && [ "$count" -le "$WAIT_REMOVING_LOOKS" ]; then
      exit 0
    fi
    exit 1 ;;
  "container ls")
    if [ "$WAIT_DOCKER_FAIL" = "1" ]; then
      printf 'Cannot connect to the Docker daemon\n' >&2
      exit 1
    fi
    exit 0 ;;
esac
exit 1
`,
		"sleep": `#!/bin/sh
printf '%s\n' "$*" >> "$WAIT_SLEEP_LOG"
exit 0
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// readTestWaitLines reads the lines of a stand-in's log file, returning none
// when the stand-in wrote nothing.
func readTestWaitLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// readTestWaitCount reads the number of looks the docker stand-in saw for
// service, zero when it saw none.
func readTestWaitCount(t *testing.T, looksDir, service string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(looksDir, service))
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	count, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	return count
}

// requireTestWaitSleeps requires the sleep stand-in to have been called want
// times, each with the wait's fraction of a second.
func requireTestWaitSleeps(t *testing.T, sleepLog string, want int) {
	t.Helper()
	lines := readTestWaitLines(t, sleepLog)
	if len(lines) != want {
		t.Fatalf("sleep calls = %d (%q), want %d", len(lines), lines, want)
	}
	for _, line := range lines {
		if line != "0.25" {
			t.Fatalf("sleep argument = %q, want 0.25", line)
		}
	}
}

// requireTestWaitSleepCounts requires the sleep stand-in to hold seconds and
// fraction seconds calls as named.
func requireTestWaitSleepCounts(t *testing.T, sleepLog string, seconds, fractions int) {
	t.Helper()
	gotSeconds, gotFractions := 0, 0
	for _, line := range readTestWaitLines(t, sleepLog) {
		switch line {
		case "1":
			gotSeconds++
		case "0.25":
			gotFractions++
		default:
			t.Fatalf("unexpected sleep argument %q", line)
		}
	}
	if gotSeconds != seconds || gotFractions != fractions {
		t.Fatalf("sleep calls = %d of 1 s and %d of 0.25 s, want %d and %d", gotSeconds, gotFractions, seconds, fractions)
	}
}

// TestARSLauncherWaitsUntilOldContainerIsGone pins that every start script
// (02_start_ars.sh, 03_start_egs.sh, 04_start_ags.sh and 05_start_es.sh),
// after docker rm -f (and docker stop for ARS), looks at Docker until the
// container of that name is gone, at most 120 pauses of 0.25 s (30 s), that a
// container that never existed costs one look and no sleep, and that a
// container still there then is refused before the service starts.
func TestARSLauncherWaitsUntilOldContainerIsGone(t *testing.T) {
	for _, service := range []struct{ name, script string }{
		{"ars", "02_start_ars.sh"},
		{"egs", "03_start_egs.sh"},
		{"ags", "04_start_ags.sh"},
		{"es", "05_start_es.sh"},
	} {
		for _, test := range []struct {
			name        string
			removing    bool
			stuck       bool
			wantExit    int
			wantLooks   int
			wantSleeps  int
			wantTimeout bool
			wantRun     bool
		}{
			{
				name:       "removing for a few looks then gone",
				removing:   true,
				wantExit:   0,
				wantLooks:  4,
				wantSleeps: 3,
				wantRun:    true,
			},
			{
				name:       "container that never existed costs one look",
				wantExit:   0,
				wantLooks:  1,
				wantSleeps: 0,
				wantRun:    true,
			},
			{
				name:        "still there after 30 seconds refused before starting",
				stuck:       true,
				wantExit:    1,
				wantLooks:   121,
				wantSleeps:  120,
				wantTimeout: true,
			},
		} {
			t.Run(service.script+" "+test.name, func(t *testing.T) {
				launch := newLocalStartRulesServiceLaunch(t, service.name)
				writeTestWaitStandIns(t, launch.f.bin)
				dockerEvents := filepath.Join(launch.f.workspace, "wait-docker-events")
				sleepLog := filepath.Join(launch.f.workspace, "wait-sleep-log")
				looksDir := filepath.Join(launch.f.workspace, "wait-looks")
				if err := os.Mkdir(looksDir, 0o700); err != nil {
					t.Fatal(err)
				}
				env := []string{
					strings.ToUpper(service.name) + "_CONFIG=" + launch.config,
					"WAIT_DOCKER_EVENTS=" + dockerEvents,
					"WAIT_SLEEP_LOG=" + sleepLog,
					"WAIT_LOOKS_DIR=" + looksDir,
				}
				if test.removing {
					env = append(env, "WAIT_REMOVING_SERVICE="+service.name, "WAIT_REMOVING_LOOKS=3")
				}
				if test.stuck {
					env = append(env, "WAIT_STUCK_SERVICE="+service.name)
				}
				stdout, stderr, code := launch.f.LocalStartRulesRun(t, launch.script, env...)
				if code != test.wantExit {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit %d", code, stdout, stderr, test.wantExit)
				}
				wantStderr := ""
				if test.wantTimeout {
					wantStderr = fmt.Sprintf(
						"container %s still exists after waiting for it to be removed; remove it with: docker rm -f %s\n",
						launch.name, launch.name,
					)
				}
				if stderr != wantStderr {
					t.Fatalf("stderr = %q, want %q", stderr, wantStderr)
				}
				ran := strings.HasPrefix(stdout, "+ docker run --rm --name "+launch.name+" ")
				if ran != test.wantRun {
					t.Fatalf("launcher ran %s = %v, want %v; stdout=%q stderr=%q",
						service.name, ran, test.wantRun, stdout, stderr)
				}
				if looks := readTestWaitCount(t, looksDir, service.name); looks != test.wantLooks {
					t.Fatalf("container looks = %d, want %d", looks, test.wantLooks)
				}
				requireTestWaitSleeps(t, sleepLog, test.wantSleeps)
				events := readTestWaitLines(t, dockerEvents)
				requireTestWaitOrder(t, events, launch.name, test.wantLooks, test.wantRun)
			})
		}
	}
}

// requireTestWaitOrder requires events to hold one removal of container with
// its exact name, then wantLooks looks for that exact name, then, when
// wantRun is set, one docker run of a container with that exact name.
func requireTestWaitOrder(t *testing.T, events []string, container string, wantLooks int, wantRun bool) {
	t.Helper()
	rm := "docker rm -f " + container
	inspect := "docker container inspect " + container
	listing := "docker container ls -a --filter name=^/" + container + "$ --format {{.Names}}"
	runPrefix := "docker run --rm --name " + container + " "
	rmIndex := -1
	removals, inspects, listings, runs := 0, 0, 0, 0
	for index, event := range events {
		switch {
		case strings.HasPrefix(event, "docker rm "):
			removals++
			if event != rm || rmIndex >= 0 {
				t.Fatalf("docker rm calls = %q, want one %q", events, rm)
			}
			rmIndex = index
		case strings.HasPrefix(event, "docker container inspect "):
			inspects++
			if event != inspect {
				t.Fatalf("container look = %q, want %q", event, inspect)
			}
		case strings.HasPrefix(event, "docker container ls "):
			listings++
			if event != listing {
				t.Fatalf("container listing = %q, want %q", event, listing)
			}
		case strings.HasPrefix(event, "docker run "):
			runs++
			if !strings.HasPrefix(event, runPrefix) {
				t.Fatalf("docker run = %q, want one for %s", event, container)
			}
		}
	}
	if removals != 1 {
		t.Fatalf("docker rm calls = %d, want one for %s; events=%q", removals, container, events)
	}
	if inspects != wantLooks {
		t.Fatalf("container looks = %d, want %d; events=%q", inspects, wantLooks, events)
	}
	wantListings := 0
	if wantRun {
		wantListings = 1
	}
	if listings != wantListings {
		t.Fatalf("container listings = %d, want %d; events=%q", listings, wantListings, events)
	}
	wantRuns := 0
	if wantRun {
		wantRuns = 1
	}
	if runs != wantRuns {
		t.Fatalf("docker run calls = %d, want %d; events=%q", runs, wantRuns, events)
	}
	tail := events[rmIndex:]
	if len(tail) != 1+wantLooks+wantListings+wantRuns {
		t.Fatalf("docker calls after %q = %q, want %d looks, %d listings and %d runs", rm, tail, wantLooks, wantListings, wantRuns)
	}
	for index := 0; index < wantLooks; index++ {
		if tail[1+index] != inspect {
			t.Fatalf("docker call %d after %q = %q, want %q", index+1, rm, tail[1+index], inspect)
		}
	}
	if wantListings == 1 && tail[1+wantLooks] != listing {
		t.Fatalf("docker call %d after %q = %q, want %q", 1+wantLooks, rm, tail[1+wantLooks], listing)
	}
	if wantRun && !strings.HasPrefix(tail[len(tail)-1], runPrefix) {
		t.Fatalf("docker run after %q = %q, want one for %s", rm, tail[len(tail)-1], container)
	}
}

// testBringupDownWait is a workspace for running 01_bringup.sh down with the
// docker and sleep stand-ins and no pid files, so every service takes the
// path whose launcher is gone.
type testBringupDownWait struct {
	workspace, bringupDir, bin, dockerEvents, sleepLog, looksDir string
}

func newTestBringupDownWait(t *testing.T) testBringupDownWait {
	t.Helper()
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(workspace, "bin")
	looksDir := filepath.Join(workspace, "looks")
	bringupDir := filepath.Join(workspace, "bringup")
	for _, dir := range []string{bin, looksDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeTestWaitStandIns(t, bin)
	return testBringupDownWait{
		workspace:    workspace,
		bringupDir:   bringupDir,
		bin:          bin,
		dockerEvents: filepath.Join(workspace, "docker-events"),
		sleepLog:     filepath.Join(workspace, "sleep-log"),
		looksDir:     looksDir,
	}
}

func (w testBringupDownWait) env(t *testing.T, extra ...string) []string {
	t.Helper()
	base := []string{
		"PATH=" + w.bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"BRINGUP_DIR=" + w.bringupDir,
		"WAIT_DOCKER_EVENTS=" + w.dockerEvents,
		"WAIT_SLEEP_LOG=" + w.sleepLog,
		"WAIT_LOOKS_DIR=" + w.looksDir,
	}
	return auditControlledScriptEnv(t, append(base, extra...)...)
}

func runTestWaitCommand(t *testing.T, command *exec.Cmd) (string, string, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	code := 0
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("%v could not run: %v", command.Args, err)
		}
		code = exit.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func (w testBringupDownWait) run(t *testing.T, extra ...string) (string, string, int) {
	t.Helper()
	command := exec.Command("/bin/bash", filepath.Join(executionPlatformRepoRoot(t), "scripts", "01_bringup.sh"), "down")
	command.Dir = w.workspace
	command.Env = w.env(t, extra...)
	return runTestWaitCommand(t, command)
}

// requireTestDownStoppedEveryService requires down to have stopped and
// removed every service container, and to have looked at Docker for each of
// them after its removal, whatever earlier container kept it waiting.
func requireTestDownStoppedEveryService(t *testing.T, w testBringupDownWait) {
	t.Helper()
	text := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
	for _, service := range []struct {
		name, stop string
	}{
		{"es", "docker stop "},
		{"ags", "docker stop "},
		{"egs", "docker stop "},
		{"ars", "docker stop -t 60 "},
	} {
		container := testControlPlaneContainerName(w.bringupDir, service.name)
		removed := service.stop + container + "\ndocker rm -f " + container + "\ndocker container inspect " + container
		if !strings.Contains(text, "\n"+removed) {
			t.Fatalf("down did not stop and remove %s before looking for it to be gone: events=%q", service.name, text)
		}
		if strings.Count(text, "\n"+service.stop+container+"\n") != 1 {
			t.Fatalf("down stopped %s %d times, want once: events=%q", service.name, strings.Count(text, "\n"+service.stop+container+"\n"), text)
		}
	}
}

// TestBringupDownWaitsForContainersToGo pins that down, for every service
// container it removes, waits until Docker no longer has the container with
// that name, at most 120 pauses of 0.25 s, looking several times a second;
// containers removing for a few looks delay it and are gone before it ends,
// and a container that never existed costs one look.
func TestBringupDownWaitsForContainersToGo(t *testing.T) {
	for _, test := range []struct {
		name          string
		env           []string
		wantLooks     int
		wantSleepEach int
	}{
		{
			name:          "container that never existed costs one look",
			wantLooks:     1,
			wantSleepEach: 0,
		},
		{
			name:          "containers removing for a few looks then gone",
			env:           []string{"WAIT_REMOVING_ALL=1", "WAIT_REMOVING_LOOKS=2"},
			wantLooks:     3,
			wantSleepEach: 2,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestBringupDownWait(t)
			stdout, stderr, code := w.run(t, test.env...)
			if code != 0 || stdout != "bring-up processes stopped\n" || stderr != "" {
				t.Fatalf("down: exit=%d stdout=%q stderr=%q, want exit 0 and its stopped line", code, stdout, stderr)
			}
			for _, service := range []string{"es", "ags", "egs", "ars"} {
				if looks := readTestWaitCount(t, w.looksDir, service); looks != test.wantLooks {
					t.Fatalf("%s container looks = %d, want %d", service, looks, test.wantLooks)
				}
			}
			requireTestWaitSleeps(t, w.sleepLog, 4*test.wantSleepEach)
			requireTestDownStoppedEveryService(t, w)
		})
	}
}

// TestBringupDownReportsAndContinuesWhenContainerNeverGoes pins that down,
// when a service container is still there after 30 s, prints one line with the
// container and the command that removes it, prints it once, stops every
// other service, writes on standard error that not all bring-up processes
// stopped instead of its stopped line, and exits 1.
func TestBringupDownReportsAndContinuesWhenContainerNeverGoes(t *testing.T) {
	for _, service := range []string{"es", "ags", "egs", "ars"} {
		t.Run(service, func(t *testing.T) {
			w := newTestBringupDownWait(t)
			stdout, stderr, code := w.run(t, "WAIT_STUCK_SERVICE="+service)
			container := testControlPlaneContainerName(w.bringupDir, service)
			wantStderr := "container " + container + " still exists after waiting for it to be removed; remove it with: docker rm -f " + container + "\n"
			wantStderr += "not all bring-up processes stopped\n"
			if code != 1 {
				t.Fatalf("down exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("down stdout = %q, want nothing on standard output", stdout)
			}
			if stderr != wantStderr {
				t.Fatalf("down stderr = %q, want %q", stderr, wantStderr)
			}
			for _, each := range []string{"es", "ags", "egs", "ars"} {
				wantLooks := 1
				if each == service {
					wantLooks = 121
				}
				if looks := readTestWaitCount(t, w.looksDir, each); looks != wantLooks {
					t.Fatalf("%s container looks = %d, want %d", each, looks, wantLooks)
				}
			}
			requireTestWaitSleeps(t, w.sleepLog, 120)
			requireTestDownStoppedEveryService(t, w)
		})
	}
}

// TestBringupDownWaitsForContainerAfterLauncherStops pins that down waits for
// the container to be gone in the path where its launcher still ran too:
// stop_managed_service removes the container by name after the launcher ends
// and then waits for it to be gone, keeping the launcher's wait times and
// reporting a container that never goes with exit 1.
func TestBringupDownWaitsForContainerAfterLauncherStops(t *testing.T) {
	for _, test := range []struct {
		name          string
		env           []string
		wantResult    string
		wantTimeout   bool
		wantNoAnswer  bool
		wantLooks     int
		wantSeconds   int
		wantFractions int
	}{
		{
			name:          "removing for a few looks then gone",
			env:           []string{"WAIT_REMOVING_SERVICE=es", "WAIT_REMOVING_LOOKS=2"},
			wantResult:    "result-ok",
			wantLooks:     3,
			wantSeconds:   10,
			wantFractions: 2,
		},
		{
			name:          "still there after 30 seconds refused",
			env:           []string{"WAIT_STUCK_SERVICE=es"},
			wantResult:    "result-failed",
			wantTimeout:   true,
			wantLooks:     121,
			wantSeconds:   10,
			wantFractions: 120,
		},
		{
			name:          "docker fails to answer fails the service",
			env:           []string{"WAIT_DOCKER_FAIL=1"},
			wantResult:    "result-failed",
			wantNoAnswer:  true,
			wantLooks:     1,
			wantSeconds:   10,
			wantFractions: 0,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestBringupDownWait(t)
			pidsDir := filepath.Join(w.bringupDir, "pids")
			if err := os.MkdirAll(pidsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(pidsDir, "es.pid"), []byte("4242\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			body := `source "$TEST_REPO/scripts/01_bringup.sh" --help >/dev/null
pid_is_running() {
  return 0
}
kill() {
  :
}
pkill() {
  :
}
if stop_managed_service es; then
  echo result-ok
else
  echo result-failed
fi
`
			command := exec.Command("/bin/bash", "-c", body, "bash")
			command.Dir = w.workspace
			env := append([]string{"TEST_REPO=" + executionPlatformRepoRoot(t)}, test.env...)
			command.Env = w.env(t, env...)
			stdout, stderr, code := runTestWaitCommand(t, command)
			if code != 0 {
				t.Fatalf("shell exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
			}
			wantStdout := "==> stopping es (pid 4242)\n" + test.wantResult + "\n"
			if stdout != wantStdout {
				t.Fatalf("stdout = %q, want %q", stdout, wantStdout)
			}
			container := testControlPlaneContainerName(w.bringupDir, "es")
			wantStderr := ""
			if test.wantTimeout {
				wantStderr = "container " + container + " still exists after waiting for it to be removed; remove it with: docker rm -f " + container + "\n"
			}
			if test.wantNoAnswer {
				wantStderr = testDockerNoAnswerLine(container)
			}
			if stderr != wantStderr {
				t.Fatalf("stderr = %q, want %q", stderr, wantStderr)
			}
			if looks := readTestWaitCount(t, w.looksDir, "es"); looks != test.wantLooks {
				t.Fatalf("container looks = %d, want %d", looks, test.wantLooks)
			}
			requireTestWaitSleepCounts(t, w.sleepLog, test.wantSeconds, test.wantFractions)
			text := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
			removed := "docker rm -f " + container + "\ndocker container inspect " + container
			if !strings.Contains(text, "\n"+removed) {
				t.Fatalf("stop_managed_service did not remove %s before looking for it to be gone: events=%q", container, text)
			}
		})
	}
}

// testDockerNoAnswerLine is the one line wait_for_container_gone prints when
// Docker does not answer whether the container is gone.
func testDockerNoAnswerLine(container string) string {
	return "Docker did not answer, so it is not known whether the container " + container +
		" is gone; check that Docker is reachable and run the command again\n"
}

// TestScriptsGoOnWhenDockerLookupFails pins that a Docker lookup which fails,
// as when the daemon does not answer, is not taken as the container being
// gone: the four start scripts print one line and go on to the docker run
// that follows, while down prints the line for each service, tries them all,
// says on standard error that not all bring-up processes stopped and exits 1.
func TestScriptsGoOnWhenDockerLookupFails(t *testing.T) {
	for _, service := range []string{"ars", "egs", "ags", "es"} {
		t.Run("start "+service, func(t *testing.T) {
			launch := newLocalStartRulesServiceLaunch(t, service)
			writeTestWaitStandIns(t, launch.f.bin)
			dockerEvents := filepath.Join(launch.f.workspace, "wait-docker-events")
			sleepLog := filepath.Join(launch.f.workspace, "wait-sleep-log")
			looksDir := filepath.Join(launch.f.workspace, "wait-looks")
			if err := os.Mkdir(looksDir, 0o700); err != nil {
				t.Fatal(err)
			}
			env := []string{
				strings.ToUpper(service) + "_CONFIG=" + launch.config,
				"WAIT_DOCKER_EVENTS=" + dockerEvents,
				"WAIT_SLEEP_LOG=" + sleepLog,
				"WAIT_LOOKS_DIR=" + looksDir,
				"WAIT_DOCKER_FAIL=1",
			}
			stdout, stderr, code := launch.f.LocalStartRulesRun(t, launch.script, env...)
			if code != 0 || stderr != testDockerNoAnswerLine(launch.name) ||
				!strings.HasPrefix(stdout, "+ docker run --rm --name "+launch.name+" ") {
				t.Fatalf("%s launcher: exit=%d stdout=%q stderr=%q, want it to print the line and start the service",
					service, code, stdout, stderr)
			}
			if looks := readTestWaitCount(t, looksDir, service); looks != 1 {
				t.Fatalf("container looks = %d, want 1", looks)
			}
			requireTestWaitSleeps(t, sleepLog, 0)
		})
	}
	t.Run("down", func(t *testing.T) {
		w := newTestBringupDownWait(t)
		stdout, stderr, code := w.run(t, "WAIT_DOCKER_FAIL=1")
		wantStderr := ""
		for _, service := range []string{"es", "ags", "egs", "ars"} {
			wantStderr += testDockerNoAnswerLine(testControlPlaneContainerName(w.bringupDir, service))
		}
		wantStderr += "not all bring-up processes stopped\n"
		if code != 1 || stdout != "" || stderr != wantStderr {
			t.Fatalf("down: exit=%d stdout=%q stderr=%q, want exit 1 with %q", code, stdout, stderr, wantStderr)
		}
		for _, service := range []string{"es", "ags", "egs", "ars"} {
			if looks := readTestWaitCount(t, w.looksDir, service); looks != 1 {
				t.Fatalf("%s container looks = %d, want 1", service, looks)
			}
		}
		requireTestWaitSleeps(t, w.sleepLog, 0)
		requireTestDownStoppedEveryService(t, w)
	})
	t.Run("down when every Docker call fails", func(t *testing.T) {
		w := newTestBringupDownWait(t)
		stdout, stderr, code := w.run(t, "WAIT_DOCKER_ALL_FAIL=1")
		wantStderr := ""
		for _, service := range []string{"es", "ags", "egs", "ars"} {
			wantStderr += testDockerNoAnswerLine(testControlPlaneContainerName(w.bringupDir, service))
		}
		wantStderr += "not all bring-up processes stopped\n"
		if code != 1 || stdout != "" || stderr != wantStderr {
			t.Fatalf("down: exit=%d stdout=%q stderr=%q, want exit 1 with %q", code, stdout, stderr, wantStderr)
		}
		requireTestWaitSleeps(t, w.sleepLog, 0)
		text := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
		for _, service := range []struct {
			name, stop string
		}{
			{"es", "docker stop "},
			{"ags", "docker stop "},
			{"egs", "docker stop "},
			{"ars", "docker stop -t 60 "},
		} {
			container := testControlPlaneContainerName(w.bringupDir, service.name)
			if !strings.Contains(text, "\n"+service.stop+container+"\n") ||
				!strings.Contains(text, "\ndocker rm -f "+container+"\n") ||
				!strings.Contains(text, "\ndocker container inspect "+container+"\n") ||
				!strings.Contains(text, "\ndocker container ls -a --filter name=^/"+container+"$ --format {{.Names}}\n") {
				t.Fatalf("down did not try to stop and remove %s before looking for it: events=%q", service.name, text)
			}
		}
	})
}

// TestBringupDownChecksEveryStopStep pins that stop_managed_service checks
// each step that can fail: finding the pid file, reading it, finding the
// container name (control_plane_container_name runs python3), and each rm -f
// of the pid file. A failure writes one line naming the service and the next
// action, returns 1, leaves the pid file, and does not stop the other
// services from being stopped.
func TestBringupDownChecksEveryStopStep(t *testing.T) {
	const esFailurePrelude = `source "$TEST_REPO/scripts/01_bringup.sh" --help >/dev/null
`
	for _, test := range []struct {
		name        string
		overrides   string
		wantStderr  func(w testBringupDownWait) string
		wantStdout  string
		wantESEvent bool
	}{
		{
			name: "pid file path",
			overrides: `pid_file_for() {
  if [[ "$1" == "es" ]]; then
    return 1
  fi
  printf '%s/%s.pid\n' "${PIDS_DIR}" "$1"
}
`,
			wantStderr: func(w testBringupDownWait) string {
				return "cannot find the pid file for es; check BRINGUP_DIR and run scripts/01_bringup.sh down again\n" +
					"not all bring-up processes stopped\n"
			},
		},
		{
			name: "pid file read",
			overrides: `tr() {
  printf 'tr: synthetic failure\n' >&2
  return 1
}
`,
			wantStderr: func(w testBringupDownWait) string {
				pidFile := filepath.Join(w.bringupDir, "pids", "es.pid")
				return "cannot read the pid file " + pidFile + " for es; check its permissions and run scripts/01_bringup.sh down again\n" +
					"not all bring-up processes stopped\n"
			},
		},
		{
			name: "container name",
			overrides: `python3() {
  if [[ "${5:-}" == "es" ]]; then
    printf 'synthetic partial name\n'
    printf 'python3: synthetic failure\n' >&2
    return 1
  fi
  command python3 "$@"
}
`,
			wantStderr: func(w testBringupDownWait) string {
				return "cannot determine the container name for es; check that python3 -I works and run scripts/01_bringup.sh down again\n" +
					"not all bring-up processes stopped\n"
			},
		},
		{
			name: "empty container name",
			overrides: `definition="$(declare -f control_plane_container_name)"
definition="${definition/control_plane_container_name/original_control_plane_container_name}"
eval "${definition}"
control_plane_container_name() {
  if [[ "$1" == "es" ]]; then
    return 0
  fi
  original_control_plane_container_name "$1"
}
`,
			wantStderr: func(w testBringupDownWait) string {
				return "cannot determine the container name for es; check that python3 -I works and run scripts/01_bringup.sh down again\n" +
					"not all bring-up processes stopped\n"
			},
		},
		{
			name: "rm pid file when the launcher is gone",
			overrides: `pid_is_running() {
  return 1
}
rm() {
  if [[ "${1:-}" == "-f" && "${2:-}" == "$TEST_ES_PID_FILE" ]]; then
    printf 'rm: synthetic failure\n' >&2
    return 1
  fi
  command rm "$@"
}
`,
			wantStderr: func(w testBringupDownWait) string {
				pidFile := filepath.Join(w.bringupDir, "pids", "es.pid")
				return "cannot remove the pid file " + pidFile + " for es; check " + filepath.Join(w.bringupDir, "pids") +
					" and run scripts/01_bringup.sh down again\n" +
					"not all bring-up processes stopped\n"
			},
			wantESEvent: true,
		},
		{
			name: "rm pid file when the launcher runs",
			overrides: `pid_is_running() {
  if [[ -n "${1:-}" ]]; then
    return 0
  fi
  return 1
}
kill() {
  :
}
pkill() {
  :
}
rm() {
  if [[ "${1:-}" == "-f" && "${2:-}" == "$TEST_ES_PID_FILE" ]]; then
    printf 'rm: synthetic failure\n' >&2
    return 1
  fi
  command rm "$@"
}
`,
			wantStderr: func(w testBringupDownWait) string {
				pidFile := filepath.Join(w.bringupDir, "pids", "es.pid")
				return "cannot remove the pid file " + pidFile + " for es; check " + filepath.Join(w.bringupDir, "pids") +
					" and run scripts/01_bringup.sh down again\n" +
					"not all bring-up processes stopped\n"
			},
			wantStdout:  "==> stopping es (pid 4242)\n",
			wantESEvent: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestBringupDownWait(t)
			pidsDir := filepath.Join(w.bringupDir, "pids")
			if err := os.MkdirAll(pidsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			pidFile := filepath.Join(pidsDir, "es.pid")
			if err := os.WriteFile(pidFile, []byte("4242\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			body := esFailurePrelude + test.overrides + `if cmd_down; then
  echo cmd-result-ok
else
  echo cmd-result-failed
fi
`
			command := exec.Command("/bin/bash", "-c", body, "bash")
			command.Dir = w.workspace
			command.Env = w.env(t,
				"TEST_REPO="+executionPlatformRepoRoot(t),
				"TEST_ES_PID_FILE="+pidFile,
			)
			stdout, stderr, code := runTestWaitCommand(t, command)
			if code != 0 {
				t.Fatalf("shell exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
			}
			wantStdout := test.wantStdout + "cmd-result-failed\n"
			if stdout != wantStdout {
				t.Fatalf("stdout = %q, want %q", stdout, wantStdout)
			}
			if wantStderr := test.wantStderr(w); stderr != wantStderr {
				t.Fatalf("stderr = %q, want the one refusal line and the not-all line %q", stderr, wantStderr)
			}
			data, err := os.ReadFile(pidFile)
			if err != nil || string(data) != "4242\n" {
				t.Fatalf("pid file = %q (err=%v), want it left as it was", data, err)
			}
			events := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
			for _, service := range []struct{ name, stop string }{
				{"ags", "docker stop "}, {"egs", "docker stop "}, {"ars", "docker stop -t 60 "},
			} {
				container := testControlPlaneContainerName(w.bringupDir, service.name)
				if !strings.Contains(events, "\n"+service.stop+container+"\n") ||
					!strings.Contains(events, "\ndocker rm -f "+container+"\n") {
					t.Fatalf("%s was not stopped after es failed: events=%q", service.name, events)
				}
			}
			esContainer := testControlPlaneContainerName(w.bringupDir, "es")
			esSeen := strings.Contains(events, "docker stop "+esContainer+"\n") ||
				strings.Contains(events, "docker rm -f "+esContainer+"\n")
			if esSeen != test.wantESEvent {
				t.Fatalf("es container stopped = %v, want %v: events=%q", esSeen, test.wantESEvent, events)
			}
		})
	}
}

// TestBringupDownReportsProcessItMayNotSignal pins that a pid whose process
// exists but that this user may not signal fails down for that service with
// one line naming the pid and saying to run down as the user who started it,
// leaves the pid file, sends no signal, and still stops the other services.
func TestBringupDownReportsProcessItMayNotSignal(t *testing.T) {
	w := newTestBringupDownWait(t)
	pidsDir := filepath.Join(w.bringupDir, "pids")
	if err := os.MkdirAll(pidsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(pidsDir, "es.pid")
	if err := os.WriteFile(pidFile, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	killLog := filepath.Join(w.workspace, "kill-calls")
	body := `source "$TEST_REPO/scripts/01_bringup.sh" --help >/dev/null
kill() {
  printf '%s\n' "$*" >> "$TEST_KILL_LOG"
  if [[ "${1:-}" == "-0" ]]; then
    printf 'bash: kill: (%s) - Operation not permitted\n' "${2:-}" >&2
    return 1
  fi
  return 0
}
if cmd_down; then
  echo cmd-result-ok
else
  echo cmd-result-failed
fi
`
	command := exec.Command("/bin/bash", "-c", body, "bash")
	command.Dir = w.workspace
	command.Env = w.env(t,
		"TEST_REPO="+executionPlatformRepoRoot(t),
		"TEST_KILL_LOG="+killLog,
	)
	stdout, stderr, code := runTestWaitCommand(t, command)
	if code != 0 {
		t.Fatalf("shell exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "cmd-result-failed\n" {
		t.Fatalf("stdout = %q, want the failed result line", stdout)
	}
	wantStderr := "cannot stop es: pid 4242 belongs to another user; if it is the service, " +
		"run scripts/01_bringup.sh down as that user, and if it isn't, remove " + pidFile + "\n" +
		"not all bring-up processes stopped\n"
	if stderr != wantStderr {
		t.Fatalf("stderr = %q, want %q", stderr, wantStderr)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil || string(data) != "4242\n" {
		t.Fatalf("pid file = %q (err=%v), want it left as it was", data, err)
	}
	if got := readTestWaitLines(t, killLog); len(got) != 1 || got[0] != "-0 4242" {
		t.Fatalf("kill calls = %q, want only kill -0 4242", got)
	}
	events := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
	esContainer := testControlPlaneContainerName(w.bringupDir, "es")
	if strings.Contains(events, "docker stop "+esContainer+"\n") ||
		strings.Contains(events, "docker rm -f "+esContainer+"\n") {
		t.Fatalf("down changed the es container it could not signal: events=%q", events)
	}
	for _, service := range []struct{ name, stop string }{
		{"ags", "docker stop "}, {"egs", "docker stop "}, {"ars", "docker stop -t 60 "},
	} {
		container := testControlPlaneContainerName(w.bringupDir, service.name)
		if !strings.Contains(events, "\n"+service.stop+container+"\n") ||
			!strings.Contains(events, "\ndocker rm -f "+container+"\n") {
			t.Fatalf("%s was not stopped after es failed: events=%q", service.name, events)
		}
	}
}

// TestBringupUpReportsProcessOfAnotherUserOrOwn pins that starting a service
// whose pid file names a process of another user says so and gives the way
// out without removing the pid file, while a pid of the caller's own process
// keeps the existing already-running line.
func TestBringupUpReportsProcessOfAnotherUserOrOwn(t *testing.T) {
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		killMode   string
		wantStderr func(pidFile string) string
	}{
		{
			name:     "process of another user",
			killMode: "denied",
			wantStderr: func(pidFile string) string {
				return "cannot start ags: pid 4242 belongs to another user; if it is the service, " +
					"run scripts/01_bringup.sh down as that user, and if it isn't, remove " + pidFile + "\n"
			},
		},
		{
			name:     "process of the caller",
			killMode: "own",
			wantStderr: func(pidFile string) string {
				return "ags is already running under " + pidFile + "\n"
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestBringupDownWait(t)
			pidsDir := filepath.Join(w.bringupDir, "pids")
			if err := os.MkdirAll(pidsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			pidFile := filepath.Join(pidsDir, "ags.pid")
			if err := os.WriteFile(pidFile, []byte("4242\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			killLog := filepath.Join(w.workspace, "kill-calls")
			body := `source "$TEST_REPO/scripts/01_bringup.sh" --help >/dev/null
kill() {
  printf '%s\n' "$*" >> "$TEST_KILL_LOG"
  if [[ "${1:-}" == "-0" && "${TEST_KILL_MODE:-}" == "denied" ]]; then
    printf 'bash: kill: (%s) - Operation not permitted\n' "${2:-}" >&2
    return 1
  fi
  return 0
}
if start_managed_service ags "$TEST_COMMAND"; then
  echo cmd-result-ok
else
  echo cmd-result-failed
fi
`
			command := exec.Command("/bin/bash", "-c", body, "bash")
			command.Dir = w.workspace
			command.Env = w.env(t,
				"TEST_REPO="+executionPlatformRepoRoot(t),
				"TEST_KILL_LOG="+killLog,
				"TEST_KILL_MODE="+test.killMode,
				"TEST_COMMAND="+truePath,
			)
			stdout, stderr, code := runTestWaitCommand(t, command)
			if code != 0 || stdout != "cmd-result-failed\n" || stderr != test.wantStderr(pidFile) {
				t.Fatalf("start_managed_service: exit=%d stdout=%q stderr=%q, want the failure line %q",
					code, stdout, stderr, test.wantStderr(pidFile))
			}
			data, err := os.ReadFile(pidFile)
			if err != nil || string(data) != "4242\n" {
				t.Fatalf("pid file = %q (err=%v), want it left as it was", data, err)
			}
			if got := readTestWaitLines(t, killLog); len(got) != 1 || got[0] != "-0 4242" {
				t.Fatalf("kill calls = %q, want only kill -0 4242", got)
			}
			if _, err := os.Stat(filepath.Join(w.bringupDir, "logs", "ags.log")); !os.IsNotExist(err) {
				t.Fatalf("up started ags after refusing its pid file: %v", err)
			}
		})
	}
}

// TestBringupDownTreatsNoSuchProcessAsGone pins that a pid whose process does
// not exist is gone: down removes its pid file and stops the service.
func TestBringupDownTreatsNoSuchProcessAsGone(t *testing.T) {
	w := newTestBringupDownWait(t)
	pidsDir := filepath.Join(w.bringupDir, "pids")
	if err := os.MkdirAll(pidsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(pidsDir, "es.pid")
	if err := os.WriteFile(pidFile, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	killLog := filepath.Join(w.workspace, "kill-calls")
	body := `source "$TEST_REPO/scripts/01_bringup.sh" --help >/dev/null
kill() {
  printf '%s\n' "$*" >> "$TEST_KILL_LOG"
  printf 'bash: kill: (%s) - No such process\n' "${2:-}" >&2
  return 1
}
if stop_managed_service es; then
  echo result-ok
else
  echo result-failed
fi
`
	command := exec.Command("/bin/bash", "-c", body, "bash")
	command.Dir = w.workspace
	command.Env = w.env(t,
		"TEST_REPO="+executionPlatformRepoRoot(t),
		"TEST_KILL_LOG="+killLog,
	)
	stdout, stderr, code := runTestWaitCommand(t, command)
	if code != 0 || stdout != "result-ok\n" || stderr != "" {
		t.Fatalf("stop_managed_service: exit=%d stdout=%q stderr=%q, want result-ok and no stderr",
			code, stdout, stderr)
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("stop_managed_service left the pid file: %v", err)
	}
	if got := readTestWaitLines(t, killLog); len(got) != 1 || got[0] != "-0 4242" {
		t.Fatalf("kill calls = %q, want only kill -0 4242", got)
	}
	events := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
	container := testControlPlaneContainerName(w.bringupDir, "es")
	if !strings.Contains(events, "\ndocker stop "+container+"\n") ||
		!strings.Contains(events, "\ndocker rm -f "+container+"\n") {
		t.Fatalf("stop_managed_service did not stop the gone service: events=%q", events)
	}
}

// TestBringupStopStartedServicesOnFailureStopsTheRest pins that the failure
// cleanup of bring-up stops the other started services after one fails.
func TestBringupStopStartedServicesOnFailureStopsTheRest(t *testing.T) {
	w := newTestBringupDownWait(t)
	pidsDir := filepath.Join(w.bringupDir, "pids")
	if err := os.MkdirAll(pidsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(pidsDir, "es.pid")
	if err := os.WriteFile(pidFile, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `source "$TEST_REPO/scripts/01_bringup.sh" --help >/dev/null
tr() {
  return 1
}
STARTED_SERVICES=(ars egs ags es)
if stop_started_services_on_failure; then
  echo result-ok
else
  echo result-failed
fi
`
	command := exec.Command("/bin/bash", "-c", body, "bash")
	command.Dir = w.workspace
	command.Env = w.env(t, "TEST_REPO="+executionPlatformRepoRoot(t))
	stdout, stderr, code := runTestWaitCommand(t, command)
	wantStderr := "cannot read the pid file " + pidFile +
		" for es; check its permissions and run scripts/01_bringup.sh down again\n"
	if code != 0 || stdout != "result-failed\n" || stderr != wantStderr {
		t.Fatalf("stop_started_services_on_failure: exit=%d stdout=%q stderr=%q, want result-failed and %q",
			code, stdout, stderr, wantStderr)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil || string(data) != "4242\n" {
		t.Fatalf("pid file = %q (err=%v), want it left as it was", data, err)
	}
	events := "\n" + strings.Join(readTestWaitLines(t, w.dockerEvents), "\n") + "\n"
	for _, service := range []struct{ name, stop string }{
		{"ags", "docker stop "}, {"egs", "docker stop "}, {"ars", "docker stop -t 60 "},
	} {
		container := testControlPlaneContainerName(w.bringupDir, service.name)
		if !strings.Contains(events, "\n"+service.stop+container+"\n") ||
			!strings.Contains(events, "\ndocker rm -f "+container+"\n") {
			t.Fatalf("%s was not stopped after es failed: events=%q", service.name, events)
		}
	}
}

// TestBringupDownStopsProcessAsRoot checks, when the test already runs as
// root, that a real process owned by root is stopped and its root-owned pid
// file removed.
func TestBringupDownStopsProcessAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("runs as root when the test already is root")
	}
	w := newTestBringupDownWait(t)
	pidsDir := filepath.Join(w.bringupDir, "pids")
	if err := os.MkdirAll(pidsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	process := exec.Command("/bin/sleep", "60")
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = process.Process.Kill() })
	pid := strconv.Itoa(process.Process.Pid)
	pidFile := filepath.Join(pidsDir, "es.pid")
	if err := os.WriteFile(pidFile, []byte(pid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := w.run(t)
	wantStdout := "==> stopping es (pid " + pid + ")\nbring-up processes stopped\n"
	if code != 0 || stdout != wantStdout || stderr != "" {
		t.Fatalf("down: exit=%d stdout=%q stderr=%q, want exit 0 with %q", code, stdout, stderr, wantStdout)
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("down left the pid file: %v", err)
	}
	if err := process.Wait(); err == nil {
		t.Fatal("the root process was not signalled")
	}
}

// TestBringupDownWithoutDockerCommand pins that without a docker command at
// all, down finds neither a pid file nor a container stopped and says that
// there was nothing to stop under its BRINGUP_DIR.
func TestBringupDownWithoutDockerCommand(t *testing.T) {
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(workspace, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"python3", "dirname", "rm", "tr", "sleep"} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	bringupDir := filepath.Join(workspace, "bringup")
	command := exec.Command("/bin/bash", filepath.Join(executionPlatformRepoRoot(t), "scripts", "01_bringup.sh"), "down")
	command.Dir = workspace
	command.Env = auditControlledScriptEnv(t,
		"PATH="+bin,
		"BRINGUP_DIR="+bringupDir,
	)
	stdout, stderr, code := runTestWaitCommand(t, command)
	want := "nothing to stop under " + bringupDir + ": no pid file and no container; " +
		"if the services were started with another BRINGUP_DIR, run down with that one\n"
	if code != 0 || stdout != want || stderr != "" {
		t.Fatalf("down without docker: exit=%d stdout=%q stderr=%q, want exit 0 and %q",
			code, stdout, stderr, want)
	}
}

// TestBringupDownSaysNothingToStop pins what down says when no service had a
// pid file and no docker stop succeeded: the nothing-to-stop line for another
// BRINGUP_DIR, and the stopped line when a container or a pid file was there.
func TestBringupDownSaysNothingToStop(t *testing.T) {
	for _, test := range []struct {
		name       string
		env        []string
		writePid   bool
		wantStdout func(w testBringupDownWait) string
	}{
		{
			name: "nothing there",
			env:  []string{"WAIT_STOP_FAIL=1"},
			wantStdout: func(w testBringupDownWait) string {
				return "nothing to stop under " + w.bringupDir + ": no pid file and no container; " +
					"if the services were started with another BRINGUP_DIR, run down with that one\n"
			},
		},
		{
			name: "only a container there",
			env:  []string{"WAIT_STOP_OK_SERVICE=es"},
			wantStdout: func(w testBringupDownWait) string {
				return "bring-up processes stopped\n"
			},
		},
		{
			name:     "only a pid file there",
			env:      []string{"WAIT_STOP_FAIL=1"},
			writePid: true,
			wantStdout: func(w testBringupDownWait) string {
				return "bring-up processes stopped\n"
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestBringupDownWait(t)
			var pidFile string
			if test.writePid {
				pidsDir := filepath.Join(w.bringupDir, "pids")
				if err := os.MkdirAll(pidsDir, 0o700); err != nil {
					t.Fatal(err)
				}
				pidFile = filepath.Join(pidsDir, "es.pid")
				if err := os.WriteFile(pidFile, []byte("2147483647\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stdout, stderr, code := w.run(t, test.env...)
			if want := test.wantStdout(w); code != 0 || stdout != want || stderr != "" {
				t.Fatalf("down: exit=%d stdout=%q stderr=%q, want exit 0 and %q",
					code, stdout, stderr, want)
			}
			if test.writePid {
				if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
					t.Fatalf("down left the pid file: %v", err)
				}
			}
			requireTestWaitSleeps(t, w.sleepLog, 0)
			requireTestDownStoppedEveryService(t, w)
		})
	}
}

// TestWaitForContainerGoneUsesDockerListingAndElapsedTime pins that a failed
// docker container inspect asks Docker with an exact-name container listing:
// an answer without the container means it is gone, an answer with it keeps
// waiting, and no answer writes one line and returns 2. Slow docker calls
// count toward the 30 seconds, and without a docker command it returns 0.
func TestWaitForContainerGoneUsesDockerListingAndElapsedTime(t *testing.T) {
	for _, test := range []struct {
		name       string
		body       string
		wantStdout string
		wantStderr string
		wantLists  int
	}{
		{
			name: "listing without the container means it is gone",
			body: `docker() {
  case "$1 $2" in
    "container inspect") return 1 ;;
    "container ls") return 0 ;;
  esac
  return 1
}
sleep() { :; }
status=0
wait_for_container_gone target-container || status=$?
echo "status=${status}"
`,
			wantStdout: "status=0\n",
		},
		{
			name: "listing with only a longer name means it is gone",
			body: `docker() {
  case "$1 $2" in
    "container inspect") return 1 ;;
    "container ls")
      printf '%s\n' target-container-extra
      return 0 ;;
  esac
  return 1
}
sleep() { :; }
status=0
wait_for_container_gone target-container || status=$?
echo "status=${status}"
`,
			wantStdout: "status=0\n",
		},
		{
			name: "listing with the container keeps waiting",
			body: `looks=0
sleeps=0
docker() {
  case "$1 $2" in
    "container inspect")
      looks=$((looks + 1))
      return 1 ;;
    "container ls")
      printf '%s\n' "$2" >> "$TEST_LIST_LOG"
      printf '%s\n' target-container
      return 0 ;;
  esac
  return 1
}
sleep() { sleeps=$((sleeps + 1)); }
status=0
wait_for_container_gone target-container || status=$?
echo "status=${status} looks=${looks} sleeps=${sleeps}"
`,
			wantStdout: "status=1 looks=121 sleeps=120\n",
			wantStderr: "container target-container still exists after waiting for it to be removed; " +
				"remove it with: docker rm -f target-container\n",
			wantLists: 121,
		},
		{
			name: "no answer writes one line and returns 2",
			body: `sleeps=0
docker() {
  case "$1 $2" in
    "container inspect"|"container ls") return 1 ;;
  esac
  return 1
}
sleep() { sleeps=$((sleeps + 1)); }
status=0
wait_for_container_gone target-container || status=$?
echo "status=${status} sleeps=${sleeps}"
`,
			wantStdout: "status=2 sleeps=0\n",
			wantStderr: "Docker did not answer, so it is not known whether the container target-container is gone; " +
				"check that Docker is reachable and run the command again\n",
		},
		{
			name: "slow docker calls count toward the 30 seconds",
			body: `looks=0
sleeps=0
docker() {
  case "$1 $2" in
    "container inspect")
      looks=$((looks + 1))
      SECONDS=$((SECONDS + 20))
      return 0 ;;
  esac
  return 1
}
sleep() { sleeps=$((sleeps + 1)); }
SECONDS=0
status=0
wait_for_container_gone target-container || status=$?
echo "status=${status} looks=${looks} sleeps=${sleeps}"
`,
			wantStdout: "status=1 looks=2 sleeps=1\n",
			wantStderr: "container target-container still exists after waiting for it to be removed; " +
				"remove it with: docker rm -f target-container\n",
		},
		{
			name: "without a docker command nothing changes",
			body: `PATH=/nonexistent
status=0
wait_for_container_gone target-container || status=$?
echo "status=${status}"
`,
			wantStdout: "status=0\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			workspace := t.TempDir()
			listLog := filepath.Join(workspace, "list-calls")
			command := exec.Command("/bin/bash", "-c",
				`source "$TEST_REPO/scripts/internal/control_plane.sh"
`+test.body, "bash")
			command.Dir = workspace
			command.Env = auditControlledScriptEnv(t,
				"TEST_REPO="+executionPlatformRepoRoot(t),
				"TEST_LIST_LOG="+listLog,
			)
			stdout, stderr, code := runTestWaitCommand(t, command)
			if code != 0 || stdout != test.wantStdout || stderr != test.wantStderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 0 stdout %q stderr %q",
					code, stdout, stderr, test.wantStdout, test.wantStderr)
			}
			lists := readTestWaitLines(t, listLog)
			if len(lists) != test.wantLists {
				t.Fatalf("container listing calls = %d (%q), want %d", len(lists), lists, test.wantLists)
			}
			for _, argument := range lists {
				if argument != "ls" {
					t.Fatalf("container listing argument = %q, want ls", argument)
				}
			}
		})
	}
}

// testBringupUp is a workspace for running 01_bringup.sh up with the
// prepare-only profile: the configs and files up reads, a bin directory for
// fakes that comes first on PATH, an events file the fakes append to, and the
// environment to run up in.
type testBringupUp struct {
	repo, proof, bin, events, bringupDir string
	env                                  []string
}

// newTestBringupUp prepares that workspace, with ARS's storage root and index
// under the proof directory. withIndex creates the index file; without it the
// index is missing, which ARS refuses at startup. The environment passes the
// real python3 and docker to the fakes as ROOT_REAL_PYTHON and ROOT_REAL_DOCKER,
// and the events file as ROOT_EVENTS.
func newTestBringupUp(t *testing.T, withIndex bool, docker testStorageCheckDocker) testBringupUp {
	t.Helper()
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	up := testBringupUp{
		repo:       executionPlatformRepoRoot(t),
		proof:      filepath.Join(workspace, "proof"),
		bin:        filepath.Join(workspace, "bin"),
		events:     filepath.Join(workspace, "events"),
		bringupDir: filepath.Join(workspace, "bringup"),
	}
	for _, dir := range []string{up.proof, up.bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(up.proof, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSON := func(name string, value any) string {
		path := filepath.Join(up.proof, name)
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	esConfig := writeJSON("es.json", map[string]any{"execution": map[string]any{
		"staging_root_dir": filepath.Join(up.proof, "es-staging"),
		"results_root_dir": filepath.Join(up.proof, "es-results"),
	}})
	arsConfig := writeJSON("ars.json", map[string]any{"storage": map[string]any{
		"root_dir":    filepath.Join(up.proof, "ars-storage"),
		"index_file":  filepath.Join(up.proof, "ars-index", "index.json"),
		"runtime_dir": filepath.Join(up.proof, "ars-runtime"),
	}})
	if withIndex {
		if err := os.Mkdir(filepath.Join(up.proof, "ars-index"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(up.proof, "ars-index", "index.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	otherConfig := writeJSON("other.json", map[string]any{})
	for _, name := range []string{"Dockerfile", "ca.pem", "operator.pem", "operator-key.pem"} {
		if err := os.WriteFile(filepath.Join(up.proof, name), []byte("synthetic fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	up.env = append([]string{
		"PATH=" + up.bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"ROOT_REAL_PYTHON=" + realPython, "ROOT_EVENTS=" + up.events, "ROOT_REAL_DOCKER=" + docker.path,
		"BRINGUP_PROFILE=prepare-only", "BRINGUP_DIR=" + up.bringupDir,
		"CONTROL_PLANE_IMAGE=" + testStorageCheckImage,
		"CONTROL_PLANE_IMAGE_BUILD=never", "CONTROL_PLANE_TARGETARCH=amd64",
		"CONTROL_PLANE_DOCKERFILE=" + filepath.Join(up.proof, "Dockerfile"),
		"ARS_CONFIG=" + arsConfig, "EGS_CONFIG=" + otherConfig, "AGS_CONFIG=" + otherConfig, "ES_CONFIG=" + esConfig,
		"ARS_URL=https://127.0.0.1:1", "EGS_URL=https://127.0.0.1:2",
		"AGS_URL=https://127.0.0.1:3", "ES_URL=https://127.0.0.1:4",
		"CA_CERT=" + filepath.Join(up.proof, "ca.pem"),
		"CALLER_CERT=" + filepath.Join(up.proof, "operator.pem"),
		"CALLER_KEY=" + filepath.Join(up.proof, "operator-key.pem"),
	}, docker.env...)
	return up
}

// writeFakes puts each fake, by name, into the workspace's bin directory.
func (up testBringupUp) writeFakes(t *testing.T, fakes map[string]string) {
	t.Helper()
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(up.bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// run runs 01_bringup.sh up in the workspace's environment, with extra
// variables after it, and fails the test when up has not ended after five
// minutes.
func (up testBringupUp) run(t *testing.T, extra ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "/bin/bash", filepath.Join(up.repo, "scripts", "01_bringup.sh"), "up")
	command.Env = auditControlledScriptEnv(t, append(append([]string{}, up.env...), extra...)...)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("bring-up up did not end within five minutes: %s", output)
	}
	return output, err
}

// testBringupUpARSStorageRefusal runs 01_bringup.sh up with fake Docker and
// requires it to stop with refusal before any service container. fakeID,
// when set as "U:G", replaces id so that id -u prints U and id -g prints G.
// With runsCheck, the fake Docker hands the storage check container to the
// real daemon.
func testBringupUpARSStorageRefusal(t *testing.T, fakeID string, withIndex bool, refusal string, beforeAnyEffect, runsCheck bool) {
	var docker testStorageCheckDocker
	if runsCheck {
		docker = requireTestStorageCheckDocker(t)
	}
	up := newTestBringupUp(t, withIndex, docker)
	proof, events, bringupDir := up.proof, up.events, up.bringupDir
	// The storage check container is recorded as "docker storage-check"
	// and run by the real daemon; every other call is recorded with its
	// arguments and faked.
	fakes := map[string]string{
		"docker": `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = ars-storage-probe ]; then
    printf 'docker storage-check\n' >> "$ROOT_EVENTS"
    exec "$ROOT_REAL_DOCKER" "$@"
  fi
done
printf 'docker %s\n' "$*" >> "$ROOT_EVENTS"
case "$1 $2" in
  "info "|"image inspect") exit 0 ;;
  "run --rm") printf 'bringup-host-loopback-ok\n'; exit 0 ;;
esac
exit 97
`,
		"python3": `#!/bin/sh
if [ "$1 $2 $3" = "-I -m http.server" ]; then
  printf 'fake-http-server\n' >> "$ROOT_EVENTS"
  exit 0
fi
exec "$ROOT_REAL_PYTHON" "$@"
`,
		"sleep": "#!/bin/sh\nexit 0\n",
		"curl":  "#!/bin/sh\nprintf 'unexpected curl\\n' >> \"$ROOT_EVENTS\"\nexit 97\n",
	}
	fakeUID, fakeGID, _ := strings.Cut(fakeID, ":")
	// The runtime directory must belong to ARS's identity, so for a fake
	// identity root hands it one, as the launcher fixture does.
	if fakeID != "" && runsCheck {
		runtime := filepath.Join(proof, "ars-runtime")
		if err := os.Mkdir(runtime, 0o700); err != nil {
			t.Fatal(err)
		}
		giveTestRuntimeDir(t, docker, runtime, fakeUID+":"+fakeGID)
		t.Cleanup(func() {
			giveTestRuntimeDir(t, docker, runtime, strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()))
		})
	}
	if fakeID != "" {
		fakes["id"] = "#!/bin/sh\ncase \"$*\" in\n  -u) echo " + fakeUID + " ;;\n  -g) echo " + fakeGID + " ;;\n  *) exit 96 ;;\nesac\n"
	}
	up.writeFakes(t, fakes)
	output, err := up.run(t)
	if err == nil || !strings.Contains(string(output), refusal) {
		t.Fatalf("bring-up up did not refuse at the ARS storage check with %q: err=%v output=%q", refusal, err, output)
	}
	if beforeAnyEffect {
		if _, err := os.Stat(events); !os.IsNotExist(err) {
			eventBytes, _ := os.ReadFile(events)
			t.Fatalf("bring-up up ran Docker or the HTTP server before refusing: events=%q", eventBytes)
		}
		if _, err := os.Stat(bringupDir); !os.IsNotExist(err) {
			t.Fatalf("bring-up up created its bring-up directory before refusing: %v", err)
		}
		if _, err := os.Stat(filepath.Join(proof, "ars-storage")); !os.IsNotExist(err) {
			t.Fatalf("bring-up up created the ARS storage root before refusing: %v", err)
		}
		return
	}
	if fakeID != "" && !strings.Contains(string(output), "hand it back with: sudo chown "+fakeID+" "+filepath.Join(proof, "ars-index")+"\n") {
		t.Fatalf("bring-up up did not evaluate the storage for %s: output=%q", fakeID, output)
	}
	eventBytes, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	// The host-loopback probe runs a throwaway container; no service
	// container may be removed or started.
	if strings.Contains(string(eventBytes), "docker rm") || strings.Contains(string(eventBytes), "--name") ||
		strings.Contains(string(eventBytes), "unexpected ") {
		t.Fatalf("bring-up up touched a service container before the ARS storage check: events=%q", eventBytes)
	}
	loopback := strings.Index(string(eventBytes), "docker run --rm --network host")
	if loopback < 0 {
		t.Fatalf("bring-up up did not reach the host-loopback probe before the ARS storage check: events=%q", eventBytes)
	}
	check := strings.Index(string(eventBytes), "docker storage-check\n")
	if runsCheck != (check > loopback) || strings.Count(string(eventBytes), "docker storage-check\n") > 1 {
		t.Fatalf("bring-up up ran the storage check container %v, want %v, once after the host-loopback probe: events=%q", check >= 0, runsCheck, eventBytes)
	}
	if entries, err := os.ReadDir(filepath.Join(bringupDir, "logs")); err != nil {
		t.Fatal(err)
	} else {
		for _, entry := range entries {
			if entry.Name() != "control-plane-image-build.log" {
				t.Fatalf("bring-up up started a service before the ARS storage check: log %s", entry.Name())
			}
		}
	}
	if _, err := os.Stat(filepath.Join(proof, "ars-index")); !withIndex && !os.IsNotExist(err) {
		t.Fatalf("bring-up up created the ARS index directory: %v", err)
	}
}

// TestBringupUpStartsARSReadinessWaitWhenItsLauncherCheckedStorage pins that
// the time ARS's launcher spends on its own storage check does not count
// against ARS's readiness wait (audit finding A20-2). The check walks all of
// ARS's storage, so on a large store it takes longer than READY_TIMEOUT_SECONDS;
// up starts that wait only when the launcher reports that its check passed.
// Here the launcher's check, which runs in real Docker, is held for 6 s while
// READY_TIMEOUT_SECONDS is 3, and ARS reports ready as soon as its container
// starts; a report that an earlier bring-up left behind must not count. up must get past ARS's readiness and stop at the next step, the
// workload-zone Vault blob, which this fixture does not configure.
func TestBringupUpStartsARSReadinessWaitWhenItsLauncherCheckedStorage(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	up := newTestBringupUp(t, true, docker)
	started := filepath.Join(filepath.Dir(up.bin), "ars-started")
	// Only the launcher's storage check sees ARS_STORAGE_CHECK_PASSED_FILE,
	// so only that check is held. ARS's own container marks itself started
	// and then runs until bring-up stops it.
	up.writeFakes(t, map[string]string{
		"docker": `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = ars-storage-probe ]; then
    if [ -n "${ARS_STORAGE_CHECK_PASSED_FILE:-}" ]; then
      printf 'docker launcher-storage-check\n' >> "$ROOT_EVENTS"
      sleep 6
    else
      printf 'docker storage-check\n' >> "$ROOT_EVENTS"
    fi
    exec "$ROOT_REAL_DOCKER" "$@"
  fi
done
case "$1 $2 $3" in
  "run --rm --name")
    printf 'docker ars\n' >> "$ROOT_EVENTS"
    : > "$ROOT_ARS_STARTED"
    exec sleep 600 ;;
esac
printf 'docker %s\n' "$1" >> "$ROOT_EVENTS"
case "$1 $2" in
  "info "|"image inspect"|"stop "*|"rm -f") exit 0 ;;
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
  "run --rm") printf 'bringup-host-loopback-ok\n'; exit 0 ;;
esac
exit 97
`,
		"python3": `#!/bin/sh
if [ "$1 $2 $3" = "-I -m http.server" ]; then
  exit 0
fi
exec "$ROOT_REAL_PYTHON" "$@"
`,
		// ARS answers its health request once its container has started.
		"curl": `#!/bin/bash
wformat=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--write-out" ]; then
    wformat="$arg"
    prev=""
    continue
  fi
  if [ "$arg" = "--write-out" ]; then
    prev="--write-out"
  fi
done
[ -e "$ROOT_ARS_STARTED" ] || exit 7
printf '{"service":"artifact-registry","status":"ok","ready":true}\n'
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/200}"
fi
`,
	})
	// A report left behind by an earlier bring-up must not count.
	stale := filepath.Join(up.bringupDir, "pids", "ars.storage-check-passed")
	if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	output, err := up.run(t, "READY_TIMEOUT_SECONDS=3", "ROOT_ARS_STARTED="+started)
	elapsed := time.Since(begin)
	if err == nil {
		t.Fatalf("bring-up up succeeded without a workload-zone Vault blob: output=%q", output)
	}
	for _, want := range []string{
		"ARS launcher storage check passed\n",
		"artifact-registry: status=ok ready=true\n",
		"runtime_config.workload_zone_vault_config_ref.digest is required",
	} {
		if !strings.Contains(string(output), want) {
			t.Fatalf("bring-up up output = %q, want %q: ARS's readiness wait must start after its launcher's storage check", output, want)
		}
	}
	eventBytes, err := os.ReadFile(up.events)
	if err != nil {
		t.Fatal(err)
	}
	wantEvents := "docker storage-check\ndocker image\ndocker stop\ndocker rm\ndocker container\n" +
		"docker launcher-storage-check\ndocker ars\n"
	if !strings.Contains(string(eventBytes), wantEvents) {
		t.Fatalf("bring-up up events = %q, want its own storage check, then the launcher's, then ARS", eventBytes)
	}
	if elapsed < 6*time.Second {
		t.Fatalf("bring-up up took %v, less than the held launcher check", elapsed)
	}
	if _, err := os.Stat(filepath.Join(up.bringupDir, "pids", "ars.storage-check-passed")); !os.IsNotExist(err) {
		t.Fatalf("bring-up up left the launcher's report behind: %v", err)
	}
}

// TestBringupUpFailsWhenARSLauncherStopsBeforeItsCheckPassed pins what up does
// when its own storage check passed and the launcher's refuses, for example
// because the storage changed in between: up must not wait for a report that
// never comes, start no ARS, and fail with the end of the launcher's log.
func TestBringupUpFailsWhenARSLauncherStopsBeforeItsCheckPassed(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	up := newTestBringupUp(t, true, docker)
	up.writeFakes(t, map[string]string{
		"docker": `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = ars-storage-probe ]; then
    if [ -n "${ARS_STORAGE_CHECK_PASSED_FILE:-}" ]; then
      printf 'docker launcher-storage-check\n' >> "$ROOT_EVENTS"
      printf 'synthetic launcher check failure\n' >&2
      exit 1
    fi
    printf 'docker storage-check\n' >> "$ROOT_EVENTS"
    exec "$ROOT_REAL_DOCKER" "$@"
  fi
done
case "$1 $2 $3" in
  "run --rm --name")
    printf 'docker ars\n' >> "$ROOT_EVENTS"
    exec sleep 600 ;;
esac
printf 'docker %s\n' "$1" >> "$ROOT_EVENTS"
case "$1 $2" in
  "info "|"image inspect"|"stop "*|"rm -f") exit 0 ;;
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
  "run --rm") printf 'bringup-host-loopback-ok\n'; exit 0 ;;
esac
exit 97
`,
		"python3": `#!/bin/sh
if [ "$1 $2 $3" = "-I -m http.server" ]; then
  exit 0
fi
exec "$ROOT_REAL_PYTHON" "$@"
`,
		"curl": "#!/bin/sh\nprintf 'unexpected curl\\n' >> \"$ROOT_EVENTS\"\nexit 7\n",
	})
	output, err := up.run(t)
	if err == nil {
		t.Fatalf("bring-up up succeeded although the launcher's storage check failed: output=%q", output)
	}
	for _, want := range []string{
		"artifact-registry: the launcher stopped before its storage check passed; the end of " + filepath.Join(up.bringupDir, "logs", "ars.log") + ":\n",
		"synthetic launcher check failure",
	} {
		if !strings.Contains(string(output), want) {
			t.Fatalf("bring-up up output = %q, want %q", output, want)
		}
	}
	eventBytes, err := os.ReadFile(up.events)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(eventBytes), "docker launcher-storage-check\n") ||
		strings.Contains(string(eventBytes), "docker ars\n") || strings.Contains(string(eventBytes), "unexpected curl") {
		t.Fatalf("bring-up up events = %q, want the launcher's check and then neither ARS nor its readiness wait", eventBytes)
	}
}

// TestARSStorageCheckScalesToARSFullFanOut runs the ARS storage check on a
// store with every shard directory ARS can create (audit finding A20-2): ARS
// stores a blob at sha256/xx/yy/<digest>, so its storage root holds up to
// 1 + 256 + 65,536 directories below the root. With one blob in each, the
// check must pass, leave nothing behind and write the index the way ARS does.
//
// Its cost is pinned by structure, not by a time limit (audit 24, O24-1): the
// walk must start no process per directory, so the test counts the processes
// the probe starts and requires fewer than one per 32 directories. Removing
// the walk's files starts two processes (xargs and rm) per 256 directories,
// and the rest of the probe a few dozen; one process per directory, from an
// external command or a subshell, would start more than 65,794. The probe
// runs in the PID namespace of a helper container, whose PIDs it takes one
// after another, so the PIDs the helper sees before and after the check give
// the count; the test also requires that the probe really ran there. Those
// PIDs wrap around at the namespace's pid_max, so the test also counts every
// process the kernel started meanwhile, which it can do because the daemon
// runs on the test's own kernel (the same boot ID), and requires fewer than
// would reach that limit. The time is only logged: 10 to 20 s in the cloud
// test container, varying from run to run, where a walk that started one
// process per directory took about 50 s and the earlier one with three took
// 112 s in audit 20. ARS's readiness wait no longer includes the check
// (TestBringupUpStartsARSReadinessWaitWhenItsLauncherCheckedStorage).
func TestARSStorageCheckScalesToARSFullFanOut(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	repo := executionPlatformRepoRoot(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	storage := filepath.Join(workspace, "ars-storage")
	index := filepath.Join(workspace, "ars-index", "index.json")
	if err := os.MkdirAll(filepath.Dir(index), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	directories := writeTestARSShards(t, storage, 256)
	if directories != 65794 {
		t.Fatalf("the fixture has %d directories, want ARS's full fan-out of 65,794", directories)
	}
	before := snapshotTestIndex(t, index)
	namespace := startTestPIDNamespace(t, docker, workspace)
	pidMax := namespace.pidMaxOnThisKernel(t)
	command := testARSStorageCheckCommand(t, docker, repo, workspace, storage, index)
	namespace.joinProbe(t, command)
	forksBefore := testForksSinceBoot(t)
	pidBefore := namespace.lastPID(t)
	begin := time.Now()
	output, err := command.CombinedOutput()
	elapsed := time.Since(begin)
	pidAfter := namespace.lastPID(t)
	forks := testForksSinceBoot(t) - forksBefore
	if err != nil {
		t.Fatalf("the storage check refused ARS's full fan-out after %v: %v: %s", elapsed, err, output)
	}
	// The namespace's PIDs wrap around at its pid_max (32,768 on some
	// hosts), so the count holds only if fewer processes than would reach
	// it were started on the whole kernel meanwhile.
	if pidAfter <= pidBefore || forks >= uint64(pidMax-pidBefore) {
		t.Fatalf("%d processes were started on this kernel during the storage check, enough for the PIDs of the probe's namespace to wrap around at its pid_max %d, so the check may have started a process per directory (PIDs %d before and %d after)", forks, pidMax, pidBefore, pidAfter)
	}
	// One PID is the second sample's own. The count also includes a few PIDs
	// Docker takes in the namespace for the probe's container start and for
	// the second sample (5 or 6 each with this runc), a constant that does
	// not matter against the bound.
	started := pidAfter - pidBefore - 1
	if joined, _ := os.ReadFile(filepath.Join(namespace.bin, "joined")); string(joined) != "x" || started < 1 {
		t.Fatalf("the probe did not run in the helper's PID namespace exactly once (wrapper record %q, %d processes counted), so the count measures nothing", joined, started)
	}
	t.Logf("the storage check walked %d directories and 65,536 blobs in %v and started %d processes (%d on the whole host)", directories, elapsed, started, forks)
	if started*32 >= directories {
		t.Fatalf("the storage check started %d processes for %d directories, one per 32 directories or more; the walk must start no process per directory", started, directories)
	}
	requireTestIndexRewrittenLikeARS(t, storage, index, before)
}

// testPIDNamespace is a helper container whose PID namespace the ARS storage
// check's probe joins, so that the PIDs the helper sees count the processes
// the probe starts.
type testPIDNamespace struct {
	docker testStorageCheckDocker
	name   string
	bin    string
}

// startTestPIDNamespace starts the helper container, which only sleeps, in
// the storage check's image.
func startTestPIDNamespace(t *testing.T, docker testStorageCheckDocker, workspace string) testPIDNamespace {
	t.Helper()
	namespace := testPIDNamespace{
		docker: docker,
		name:   testControlPlaneContainerName(filepath.Join(workspace, "pid-namespace"), "pids"),
		bin:    filepath.Join(workspace, "pid-namespace-bin"),
	}
	t.Cleanup(func() { _ = docker.command("rm", "-f", namespace.name).Run() })
	docker.run(t, "run", "-d", "--rm", "--name", namespace.name, "--network", "none", "--entrypoint", "/bin/sleep", testStorageCheckImage, "3600")
	return namespace
}

// joinProbe puts a docker first in the check's PATH that adds
// --pid container:<helper> to the probe's docker run, records that run with
// one "x" in <bin>/joined, and passes every other call to the real docker
// unchanged. The test requires exactly one record (audit 26, A26-1): a probe
// that missed the namespace, because its docker run no longer carries
// ars-storage-probe or the check called docker by another path, would
// otherwise leave only the samples' own overhead to count, and pass.
func (namespace testPIDNamespace) joinProbe(t *testing.T, command *exec.Cmd) {
	t.Helper()
	if err := os.MkdirAll(namespace.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	wrapper := `#!/bin/sh
if [ "$1" = run ]; then
  for arg in "$@"; do
    if [ "$arg" = ars-storage-probe ]; then
      shift
      printf x >> "$TEST_PID_NAMESPACE_JOINED"
      exec "$TEST_REAL_DOCKER" run --pid "container:$TEST_PID_NAMESPACE" "$@"
    fi
  done
fi
exec "$TEST_REAL_DOCKER" "$@"
`
	if err := os.WriteFile(filepath.Join(namespace.bin, "docker"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	replaced := false
	for i, entry := range command.Env {
		if path, found := strings.CutPrefix(entry, "PATH="); found {
			command.Env[i] = "PATH=" + namespace.bin + string(os.PathListSeparator) + path
			replaced = true
		}
	}
	if !replaced {
		t.Fatal("the storage check command has no PATH to put the namespace's docker in front of")
	}
	command.Env = append(command.Env, "TEST_REAL_DOCKER="+namespace.docker.path, "TEST_PID_NAMESPACE="+namespace.name, "TEST_PID_NAMESPACE_JOINED="+filepath.Join(namespace.bin, "joined"))
}

// lastPID starts one process in the helper's namespace and returns its PID,
// the namespace's newest.
func (namespace testPIDNamespace) lastPID(t *testing.T) int {
	t.Helper()
	output, err := namespace.docker.command("exec", namespace.name, "/bin/sh", "-c", "echo $$").Output()
	if err != nil {
		t.Fatalf("read the newest PID in the helper's namespace: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(output)))
	if err != nil {
		t.Fatalf("read the newest PID in the helper's namespace: %v: %q", err, output)
	}
	return pid
}

// testForksSinceBoot returns the number of processes the host's kernel has
// started since boot, from /proc/stat.
func testForksSinceBoot(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, found := strings.CutPrefix(line, "processes "); found {
			forks, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err != nil {
				t.Fatalf("read processes from /proc/stat: %v", err)
			}
			return forks
		}
	}
	t.Fatal("/proc/stat has no processes line")
	return 0
}

// pidMaxOnThisKernel returns the pid_max of the helper's namespace, read
// inside it: since Linux 6.14 each PID namespace has its own, and before
// that every namespace sees the kernel's. It fails unless the helper runs on
// the test's own kernel, which shares one boot ID with every namespace on
// it, because only then does /proc/stat count the processes of the
// helper's namespace.
func (namespace testPIDNamespace) pidMaxOnThisKernel(t *testing.T) int {
	t.Helper()
	output, err := namespace.docker.command("exec", namespace.name, "/bin/cat", "/proc/sys/kernel/pid_max", "/proc/sys/kernel/random/boot_id").Output()
	if err != nil {
		t.Fatalf("read pid_max and the boot ID in the helper's namespace: %v", err)
	}
	fields := strings.Fields(string(output))
	if len(fields) != 2 {
		t.Fatalf("read pid_max and the boot ID in the helper's namespace: got %q", output)
	}
	pidMax, err := strconv.Atoi(fields[0])
	if err != nil || pidMax <= 0 {
		t.Fatalf("read pid_max in the helper's namespace: %q: %v", fields[0], err)
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(bootID)) != fields[1] {
		t.Fatalf("the Docker daemon runs on another kernel (boot ID %s, this host's %s), so /proc/stat here cannot bound the processes the probe starts; run this test with a daemon on this host", fields[1], strings.TrimSpace(string(bootID)))
	}
	return pidMax
}

// TestARSStorageCheckInterruptedLeavesNothingBehind interrupts the ARS storage
// check the way Ctrl-C does, with SIGINT to its whole process group, while the
// probe walks the storage. The host part must pass the signal on to the probe
// and wait for it, and the probe must still remove every file it created,
// leave the index as it was and exit; the host part must say that it was
// interrupted and exit with 130, as a process stopped by SIGINT does.
func TestARSStorageCheckInterruptedLeavesNothingBehind(t *testing.T) {
	check := startTestARSStorageCheck(t)
	// No ARS and no other check runs beside the check while it walks, not even
	// one that would share the lock, and an ARS can start afterwards.
	if err := check.tryLock(syscall.LOCK_SH); err != syscall.EWOULDBLOCK {
		t.Fatalf("lock of the runtime record while the check walks the storage = %v, want %v: %s", err, syscall.EWOULDBLOCK, check.kill())
	}
	if err := syscall.Kill(-check.command.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatalf("interrupt the storage check: %v: %s", err, check.kill())
	}
	check.requireStoppedLeavingNothingBehind(t, "interrupted")
	if code := check.command.ProcessState.ExitCode(); code != 130 {
		t.Fatalf("the interrupted storage check exited with %d, want 130: %s", code, check.output.String())
	}
	if err := check.tryLock(syscall.LOCK_EX); err != nil {
		t.Fatalf("lock of the runtime record after the check = %v", err)
	}
}

// TestARSStorageCheckKeepsTheLockUntilItWroteTheIndex requires that no ARS can
// start between the check's walk and its write of the index, which would take
// back a registration such an ARS had already confirmed: whoever gets the lock
// of the runtime record finds the check's new index in place.
func TestARSStorageCheckKeepsTheLockUntilItWroteTheIndex(t *testing.T) {
	check := startTestARSStorageCheck(t)
	old, err := os.Stat(check.index)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(60 * time.Second); ; {
		err := check.tryLock(syscall.LOCK_SH)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK || time.Now().After(deadline) {
			t.Fatalf("lock of the runtime record = %v: %s", err, check.kill())
		}
	}
	index, err := os.Stat(check.index)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(old, index) {
		t.Fatalf("the check gave the lock back before it wrote the index: %s", check.kill())
	}
	if err := check.wait(t, "the storage check"); err != nil {
		t.Fatalf("the storage check failed: %v: %s", err, check.output.String())
	}
	requireTestIndexRewrittenLikeARS(t, check.storage, check.index, check.before)
}

// TestARSStorageCheckHandsOverARecordWithItsMark follows the storage check's
// advice for a runtime record that another account owns and that holds the mark
// of a sync ARS was killed in: root runs the chown that the refusal gives, and
// the next check passes and leaves the record and the index as they were, so
// that the ARS it is for still starts with its writes stopped.
func TestARSStorageCheckHandsOverARecordWithItsMark(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The space shows that the chown quotes the path.
	workspace := filepath.Join(parent, "work space")
	storage, runtime := filepath.Join(workspace, "ars-storage"), filepath.Join(workspace, "ars-runtime")
	index, record := filepath.Join(workspace, "ars-index", "index.json"), filepath.Join(runtime, "ars-sync-state")
	for _, dir := range []string{storage, filepath.Dir(index)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mark := fmt.Sprintf("%-4096s", `{"boot_id":"x","error":"","sync_under_way":"/x"}`)
	if err := os.WriteFile(record, []byte(mark), 0o600); err != nil {
		t.Fatal(err)
	}
	asRoot := func(command string) {
		t.Helper()
		docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", runtime+":"+runtime,
			"--entrypoint", "/bin/sh", testStorageCheckImage, "-c", command)
	}
	asRoot("chown 4242:4343 '" + record + "'")
	identity := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	t.Cleanup(func() { giveTestRuntimeDir(t, docker, runtime, identity) })
	before := snapshotTestIndex(t, index)
	check := func() (string, error) {
		output, err := testARSStorageCheckCommand(t, docker, executionPlatformRepoRoot(t), workspace, storage, index).CombinedOutput()
		return string(output), err
	}

	output, err := check()
	advice, handOver, found := strings.Cut(output, "; hand it over with: sudo ")
	if err == nil || !found || !strings.HasSuffix(advice, "; do not remove it, because it may hold a failed or interrupted sync") {
		t.Fatalf("storage check of a record that another account owns: %v: %s", err, output)
	}
	asRoot(handOver)
	if output, err := check(); err != nil {
		t.Fatalf("storage check after %q: %v: %s", handOver, err, output)
	}
	if got, err := os.ReadFile(record); err != nil || string(got) != mark {
		t.Fatalf("runtime record after the check = %q (%v), want the mark kept", got, err)
	}
	requireTestIndexUntouched(t, storage, index, before)
}

// testARSStorageCheckProbe is a workspace in which the ARS storage check runs
// with a stand-in docker that runs the probe locally, and stand-in sync, mv
// and flock tools that record what the probe did instead of using Docker.
type testARSStorageCheckProbe struct {
	storage  string
	index    string
	indexDir string
	config   string
	eventLog string
	snapshot string
	identity string
	content  string
	env      []string
	before   testIndexSnapshot
}

func newTestARSStorageCheckProbe(t *testing.T, syncFail bool, extraEnv ...string) testARSStorageCheckProbe {
	t.Helper()
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	storage := filepath.Join(workspace, "ars-storage")
	indexDir := filepath.Join(workspace, "ars-index")
	index := filepath.Join(indexDir, "index.json")
	runtime := filepath.Join(workspace, "ars-runtime")
	if err := os.MkdirAll(storage, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	content := "{\"old\":true}\n"
	if err := os.WriteFile(index, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(index, 0o644); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(workspace, "ars.json")
	settings := map[string]any{
		"storage": map[string]any{
			"root_dir":    storage,
			"index_file":  index,
			"runtime_dir": runtime,
		},
	}
	configData, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(workspace, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(workspace, "snapshot")
	if err := os.Mkdir(snapshot, 0o700); err != nil {
		t.Fatal(err)
	}
	eventLog := filepath.Join(workspace, "events")
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	realWc, err := exec.LookPath("wc")
	if err != nil {
		t.Fatal(err)
	}
	probeShell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	writeOperatorTestExecutable(t, bin, "docker", `#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-c" ]; then
    shift
    break
  fi
  shift
done
[ "$#" -ge 2 ] || exit 97
probe=$1
shift
[ "$1" = "ars-storage-probe" ] || exit 97
exec "$TEST_PROBE_SHELL" -c "$probe" "$@"
`)
	writeOperatorTestExecutable(t, bin, "flock", "#!/bin/sh\nexit 0\n")
	writeOperatorTestExecutable(t, bin, "mktemp", `#!/bin/sh
if [ "$1" = "-u" ] && [ "$2" = "-p" ] && [ "$3" = "/" ]; then
  shift 3
  exec "$TEST_REAL_MKTEMP" -u -p "$TEST_SYNC_SNAPSHOT" "$@"
fi
exec "$TEST_REAL_MKTEMP" "$@"
`)
	writeOperatorTestExecutable(t, bin, "wc", `#!/bin/sh
out=$("$TEST_REAL_WC" "$@") || exit $?
printf '%s\n' "$out" | tr -d ' '
`)
	writeOperatorTestExecutable(t, bin, "sync", `#!/bin/sh
path=
for arg in "$@"; do
  if [ "$arg" = "--" ]; then
    continue
  fi
  path=$arg
done
printf 'sync %s\n' "$path" >> "$TEST_EVENT_LOG"
if [ -n "${TEST_SYNC_FAIL:-}" ]; then
  if [ -z "${TEST_SYNC_FAIL_QUIET:-}" ]; then
    printf 'sync: %s: synthetic input/output error\n' "$path" >&2
  fi
  exit 1
fi
cat -- "$path" > "$TEST_SYNC_SNAPSHOT/copy-content-at-sync" || exit 97
ln -- "$path" "$TEST_SYNC_SNAPSHOT/copy-at-sync" || exit 97
ln -- "$TEST_INDEX" "$TEST_SYNC_SNAPSHOT/index-at-sync" || exit 97
`)
	writeOperatorTestExecutable(t, bin, "mv", `#!/bin/sh
printf 'mv %s\n' "$*" >> "$TEST_EVENT_LOG"
exec "$TEST_REAL_MV" "$@"
`)
	identity := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	env := []string{
		"PATH=" + bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
		"CONTROL_PLANE_IMAGE=" + testStorageCheckImage,
		"TEST_EVENT_LOG=" + eventLog,
		"TEST_SYNC_SNAPSHOT=" + snapshot,
		"TEST_INDEX=" + index,
		"TEST_REAL_MV=" + realMv,
		"TEST_REAL_MKTEMP=" + realMktemp,
		"TEST_REAL_WC=" + realWc,
		"TEST_PROBE_SHELL=" + probeShell,
	}
	if syncFail {
		env = append(env, "TEST_SYNC_FAIL=1")
	}
	env = append(env, extraEnv...)
	return testARSStorageCheckProbe{
		storage:  storage,
		index:    index,
		indexDir: indexDir,
		config:   config,
		eventLog: eventLog,
		snapshot: snapshot,
		identity: identity,
		content:  content,
		env:      env,
		before:   snapshotTestIndex(t, index),
	}
}

func (probe testARSStorageCheckProbe) run(t *testing.T) (string, error) {
	t.Helper()
	const body = `source "$1/scripts/internal/bringup.sh" && source "$1/scripts/internal/control_plane.sh" && ` +
		`verify_ars_storage_for_operator "$2" "$3"`
	command := exec.Command("/bin/bash", "-c", body, "verify", executionPlatformRepoRoot(t), probe.config, probe.identity)
	command.Env = auditControlledScriptEnv(t, probe.env...)
	output, err := command.CombinedOutput()
	return string(output), err
}

func readTestToolEvents(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"), nil
}

// TestARSStorageCheckSyncsIndexCopyBeforeRenaming requires the check to write
// the new index copy, sync that copy, and only then rename it over the index.
// The stand-in tools record the order; at the sync, the old index is still in
// place and the copy already holds the index content.
func TestARSStorageCheckSyncsIndexCopyBeforeRenaming(t *testing.T) {
	probe := newTestARSStorageCheckProbe(t, false)
	beforeInfo, err := os.Lstat(probe.index)
	if err != nil {
		t.Fatal(err)
	}
	output, err := probe.run(t)
	if err != nil {
		t.Fatalf("the storage check failed: %v: %s", err, output)
	}
	events, err := readTestToolEvents(probe.eventLog)
	if err != nil {
		t.Fatalf("read the storage check's tool calls: %v: %s", err, output)
	}
	if len(events) != 2 {
		t.Fatalf("the storage check's tool calls = %q, want a sync and a rename: %s", events, output)
	}
	const syncPrefix = "sync "
	if !strings.HasPrefix(events[0], syncPrefix) {
		t.Fatalf("first tool call = %q, want a sync first: %s", events[0], output)
	}
	temp := strings.TrimPrefix(events[0], syncPrefix)
	if !strings.HasPrefix(temp, filepath.Join(probe.indexDir, ".artifact-index-check.")) {
		t.Fatalf("the synced path = %q, want a new index copy: %s", temp, output)
	}
	wantRename := "mv -f -- " + temp + " " + probe.index
	if events[1] != wantRename {
		t.Fatalf("second tool call = %q, want %q: %s", events[1], wantRename, output)
	}
	copyAtSync, err := os.Lstat(filepath.Join(probe.snapshot, "copy-at-sync"))
	if err != nil {
		t.Fatalf("the new index copy at sync time: %v", err)
	}
	if os.SameFile(beforeInfo, copyAtSync) {
		t.Fatalf("the check synced the old index instead of a new copy")
	}
	indexAtSync, err := os.Lstat(filepath.Join(probe.snapshot, "index-at-sync"))
	if err != nil {
		t.Fatalf("the index at sync time: %v", err)
	}
	if !os.SameFile(beforeInfo, indexAtSync) {
		t.Fatalf("the index was renamed before the sync of the new copy")
	}
	contentAtSync, err := os.ReadFile(filepath.Join(probe.snapshot, "copy-content-at-sync"))
	if err != nil {
		t.Fatalf("read the copied index content at sync time: %v", err)
	}
	if string(contentAtSync) != probe.content {
		t.Fatalf("copied index content at sync time = %q, want %q", contentAtSync, probe.content)
	}
	requireTestIndexRewrittenLikeARS(t, probe.storage, probe.index, probe.before)
}

// TestARSStorageCheckFailedIndexSyncLeavesOldIndex requires a failed sync of
// the new index copy to be refused with its cause, to leave the old index in
// place, to remove the copy, and to attempt no rename.
func TestARSStorageCheckFailedIndexSyncLeavesOldIndex(t *testing.T) {
	for _, row := range []struct {
		name  string
		quiet bool
	}{
		{name: "error text from sync"},
		{name: "exit status when sync says nothing", quiet: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			var extraEnv []string
			if row.quiet {
				extraEnv = append(extraEnv, "TEST_SYNC_FAIL_QUIET=1")
			}
			probe := newTestARSStorageCheckProbe(t, true, extraEnv...)
			output, err := probe.run(t)
			if err == nil {
				t.Fatalf("the storage check passed although the sync of the new index copy failed: %s", output)
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Fatalf("the refused storage check ended with %v, want exit status 1: %s", err, output)
			}
			events, err := readTestToolEvents(probe.eventLog)
			if err != nil {
				t.Fatalf("read the storage check's tool calls: %v: %s", err, output)
			}
			if len(events) != 1 || !strings.HasPrefix(events[0], "sync ") {
				t.Fatalf("the storage check's tool calls = %q, want only the failed sync: %s", events, output)
			}
			temp := strings.TrimPrefix(events[0], "sync ")
			if !strings.HasPrefix(temp, filepath.Join(probe.indexDir, ".artifact-index-check.")) {
				t.Fatalf("the synced path = %q, want a new index copy: %s", temp, output)
			}
			cause := fmt.Sprintf("sync: %s: synthetic input/output error", temp)
			if row.quiet {
				cause = "exit status 1"
			}
			want := fmt.Sprintf(
				"ARS storage check failed: ARS cannot sync the new index file before it replaces the old one (%s) as %s: %s. "+
					"ARS syncs a new copy of the index before it renames that copy over the index, so the old index is still in place; "+
					"the storage device or file system refused the sync",
				cause, probe.identity, probe.index)
			if strings.TrimSpace(output) != want {
				t.Fatalf("refusal = %q, want %q", output, want)
			}
			requireTestIndexUntouched(t, probe.storage, probe.index, probe.before)
		})
	}
}

// TestARSStorageCheckInterruptedRepeatedlyStillWaitsForItsProbe interrupts the
// ARS storage check five times in quick succession, with SIGINT to its whole
// process group, as pressing Ctrl-C again and again does. The docker client
// stops waiting for its container once it has received three such signals, so
// the host part must keep the client out of the process group, pass on only
// the first signal, and still end only once the probe has removed its files
// and its container has gone.
func TestARSStorageCheckInterruptedRepeatedlyStillWaitsForItsProbe(t *testing.T) {
	check := startTestARSStorageCheck(t)
	for i := 0; i < 5; i++ {
		if err := syscall.Kill(-check.command.Process.Pid, syscall.SIGINT); err != nil && i == 0 {
			t.Fatalf("interrupt the storage check: %v: %s", err, check.kill())
		}
		// Far less than the probe needs to clean up and its container to
		// go, but long enough for the docker client to count each signal.
		time.Sleep(5 * time.Millisecond)
	}
	check.requireStoppedLeavingNothingBehind(t, "repeatedly interrupted")
	if code := check.command.ProcessState.ExitCode(); code != 130 {
		t.Fatalf("the repeatedly interrupted storage check exited with %d, want 130: %s", code, check.output.String())
	}
}

// TestARSLauncherStoppedDuringItsCheckEndsAfterTheCheck stops ARS's launcher,
// scripts/02_start_ars.sh, while its storage check walks the storage, the way
// 01_bringup.sh stops it: SIGTERM to the launcher's child processes and to
// the launcher. 01_bringup.sh then waits for the launcher to end and removes
// ARS's container by name, so the launcher must end only once the check's
// container has gone, with 143 as a process stopped by SIGTERM, and having
// left nothing behind and started no ARS.
func TestARSLauncherStoppedDuringItsCheckEndsAfterTheCheck(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	up := newTestBringupUp(t, true, docker)
	storage := filepath.Join(up.proof, "ars-storage")
	index := filepath.Join(up.proof, "ars-index", "index.json")
	writeTestARSShards(t, storage, 64)
	container := testControlPlaneContainerName(up.bringupDir, "ars")
	t.Cleanup(func() { _ = docker.command("rm", "-f", container).Run() })
	up.writeFakes(t, map[string]string{
		"docker": `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = ars-storage-probe ]; then
    exec "$ROOT_REAL_DOCKER" "$@"
  fi
done
case "$1 $2 $3" in
  "run --rm --name")
    printf 'docker ars\n' >> "$ROOT_EVENTS"
    exec sleep 600 ;;
esac
case "$1 $2" in
  "image inspect"|"stop "*|"rm -f") exit 0 ;;
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
esac
printf 'docker %s\n' "$*" >> "$ROOT_EVENTS"
exit 97
`,
	})
	before := snapshotTestIndex(t, index)
	launcher := exec.Command("/bin/bash", filepath.Join(up.repo, "scripts", "02_start_ars.sh"))
	launcher.Env = auditControlledScriptEnv(t, up.env...)
	launcher.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var output bytes.Buffer
	launcher.Stdout, launcher.Stderr = &output, &output
	if err := launcher.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() { _ = launcher.Wait(); close(finished) }()
	kill := func() string {
		_ = syscall.Kill(-launcher.Process.Pid, syscall.SIGKILL)
		<-finished
		return output.String()
	}
	t.Cleanup(func() { kill() })
	if !waitForTestStorageCheckFile(storage, "", finished, 60*time.Second) {
		t.Fatalf("the launcher's storage check created no file in storage within 60 s: %s", kill())
	}
	for _, child := range testChildProcesses(t, launcher.Process.Pid) {
		_ = syscall.Kill(child, syscall.SIGTERM)
	}
	_ = syscall.Kill(launcher.Process.Pid, syscall.SIGTERM)
	select {
	case <-finished:
	case <-time.After(60 * time.Second):
		t.Fatalf("the stopped launcher did not end within 60 s: %s", kill())
	}
	running, err := docker.command("ps", "-aq", "--filter", "name=^/"+container+"$").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(running)) != "" {
		t.Fatalf("the stopped launcher ended while its storage check container %s still existed: %s", container, output.String())
	}
	if code := launcher.ProcessState.ExitCode(); code != 143 {
		t.Fatalf("the stopped launcher ended with %v, want exit status 143: %s", launcher.ProcessState, output.String())
	}
	if !strings.Contains(output.String(), "ARS storage check interrupted") {
		t.Fatalf("the stopped launcher's check did not say that it was interrupted: %s", output.String())
	}
	requireTestIndexUntouched(t, storage, index, before)
	if events, _ := os.ReadFile(up.events); len(events) != 0 {
		t.Fatalf("the stopped launcher made unexpected Docker calls or started ARS: %q", events)
	}
}

// TestARSStorageCheckStoppedByBringupLeavesNothingBehind stops the ARS storage
// check the way 01_bringup.sh stops ARS's launcher when up fails or is
// interrupted (stop_managed_service): SIGTERM to the launcher's own child
// processes, which is the check's host part, and then to the launcher itself.
// Docker is not signalled, so the host part must pass the signal on to the
// probe and wait for it, and the probe must remove every file it created and
// leave the index as it was.
func TestARSStorageCheckStoppedByBringupLeavesNothingBehind(t *testing.T) {
	check := startTestARSStorageCheck(t)
	shell := check.command.Process.Pid
	children := testChildProcesses(t, shell)
	if len(children) == 0 {
		t.Fatalf("the storage check's shell %d has no child process: %s", shell, check.kill())
	}
	for _, child := range children {
		_ = syscall.Kill(child, syscall.SIGTERM)
	}
	_ = syscall.Kill(shell, syscall.SIGTERM)
	check.requireStoppedLeavingNothingBehind(t, "stopped")
}

// TestARSStorageCheckKilledLeavesAtMostOneBatch kills the probe's container
// outright while it walks the storage, as `docker rm -f` does. Nothing can clean
// up after SIGKILL, so the walk removes its files in batches as it goes: what
// stays behind is at most one batch, the files of 256 walked directories, plus
// the files of the few directories still being walked.
func TestARSStorageCheckKilledLeavesAtMostOneBatch(t *testing.T) {
	check := startTestARSStorageCheck(t)
	// Kill it once the walk has passed the first 64 of the 256 first-level
	// shards, more than 4,000 directories, well past the first batch.
	if !waitForTestStorageCheckFile(check.storage, "40", check.finished, 60*time.Second) {
		t.Fatalf("the storage check did not reach the shard sha256/40 within 60 s: %s", check.kill())
	}
	if output, err := check.docker.command("kill", "--signal", "KILL", check.container).CombinedOutput(); err != nil {
		t.Fatalf("docker kill %s: %v: %s: %s", check.container, err, output, check.kill())
	}
	if err := check.wait(t, "the killed storage check"); err == nil {
		t.Fatalf("the storage check passed although its container was killed: %s", check.output.String())
	}
	check.waitForContainerToGo(t)
	left := 0
	_ = filepath.WalkDir(check.storage, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(entry.Name(), ".ars-storage-check.") {
			left++
		}
		return nil
	})
	if left > 256+4 {
		t.Fatalf("the killed storage check left %d of its files behind, more than one batch of 256 and the 4 directories it was still walking", left)
	}
	t.Logf("the killed storage check left %d of its files behind", left)
}

// TestBringupUpInterruptedDuringLauncherCheckLeavesNothingBehind interrupts
// 01_bringup.sh up the way Ctrl-C does, with SIGINT to its process group,
// while ARS's launcher runs its storage check in real Docker. up then stops the
// launcher and removes ARS's container by name, as it does whenever it fails.
// The launcher's check must still remove every file it created and leave the
// index as the launcher found it, and ARS must never start.
func TestBringupUpInterruptedDuringLauncherCheckLeavesNothingBehind(t *testing.T) {
	docker := requireTestStorageCheckDocker(t)
	up := newTestBringupUp(t, true, docker)
	storage := filepath.Join(up.proof, "ars-storage")
	index := filepath.Join(up.proof, "ars-index", "index.json")
	writeTestARSShards(t, storage, 64)
	container := testControlPlaneContainerName(up.bringupDir, "ars")
	t.Cleanup(func() { _ = docker.command("rm", "-f", container).Run() })
	// Both storage checks and stopping and removing ARS's container by name go
	// to the real daemon; ARS itself would only be recorded.
	up.writeFakes(t, map[string]string{
		"docker": `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = ars-storage-probe ]; then
    if [ -n "${ARS_STORAGE_CHECK_PASSED_FILE:-}" ]; then
      printf 'docker launcher-storage-check\n' >> "$ROOT_EVENTS"
    else
      printf 'docker storage-check\n' >> "$ROOT_EVENTS"
    fi
    exec "$ROOT_REAL_DOCKER" "$@"
  fi
done
case "$1 $2 $3" in
  "run --rm --name")
    printf 'docker ars\n' >> "$ROOT_EVENTS"
    exec sleep 600 ;;
esac
printf 'docker %s\n' "$1" >> "$ROOT_EVENTS"
case "$1 $2" in
  "stop "*|"rm -f"|"container inspect"|"container ls") exec "$ROOT_REAL_DOCKER" "$@" ;;
  "info "|"image inspect") exit 0 ;;
  "run --rm") printf 'bringup-host-loopback-ok\n'; exit 0 ;;
esac
exit 97
`,
		"python3": `#!/bin/sh
if [ "$1 $2 $3" = "-I -m http.server" ]; then
  exit 0
fi
exec "$ROOT_REAL_PYTHON" "$@"
`,
		"curl": "#!/bin/sh\nprintf 'unexpected curl\\n' >> \"$ROOT_EVENTS\"\nexit 7\n",
	})
	command := exec.Command("/bin/bash", filepath.Join(up.repo, "scripts", "01_bringup.sh"), "up")
	command.Env = auditControlledScriptEnv(t, up.env...)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	var upErr error
	go func() { upErr = command.Wait(); close(finished) }()
	// The output is read only once up has ended.
	kill := func() string {
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-finished
		return output.String()
	}
	t.Cleanup(func() { kill() })
	// up's own check has passed and rewritten the index when the launcher's
	// starts, so the index is taken as the launcher found it.
	var before testIndexSnapshot
	for deadline := time.Now().Add(2 * time.Minute); ; {
		events, _ := os.ReadFile(up.events)
		if strings.Contains(string(events), "docker launcher-storage-check\n") {
			before = snapshotTestIndex(t, index)
			break
		}
		select {
		case <-finished:
			t.Fatalf("bring-up up ended before ARS's launcher ran its storage check: %v: %s", upErr, output.String())
		case <-time.After(5 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("ARS's launcher did not start its storage check within 2 minutes: %s", kill())
		}
	}
	if !waitForTestStorageCheckFile(storage, "", finished, 60*time.Second) {
		t.Fatalf("the launcher's storage check created no file in storage within 60 s: %s", kill())
	}
	if err := syscall.Kill(-command.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatalf("interrupt bring-up up: %v: %s", err, kill())
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Minute):
		t.Fatalf("the interrupted bring-up up did not end within 2 minutes: %s", kill())
	}
	if upErr == nil {
		t.Fatalf("bring-up up succeeded although it was interrupted: %s", output.String())
	}
	waitForTestContainerToGo(t, docker, container)
	requireTestIndexUntouched(t, storage, index, before)
	eventBytes, err := os.ReadFile(up.events)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(eventBytes), "docker ars\n") || strings.Contains(string(eventBytes), "unexpected curl") {
		t.Fatalf("bring-up up events = %q, want ARS never started after the interrupted launcher check", eventBytes)
	}
}

// testRunningStorageCheck is an ARS storage check started by
// startTestARSStorageCheck.
type testRunningStorageCheck struct {
	docker                    testStorageCheckDocker
	storage, index, container string
	command                   *exec.Cmd
	output                    bytes.Buffer
	finished                  chan struct{}
	err                       error
	before                    testIndexSnapshot
}

// startTestARSStorageCheck starts the ARS storage check, in a process group of
// its own, on a store of 256 x 64 shards with a blob in each (16,705
// directories), and returns once the walk has created its first file. The walk
// takes seconds there, much longer than it takes to see that file.
func startTestARSStorageCheck(t *testing.T) *testRunningStorageCheck {
	t.Helper()
	docker := requireTestStorageCheckDocker(t)
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := &testRunningStorageCheck{
		docker:    docker,
		storage:   filepath.Join(workspace, "ars-storage"),
		index:     filepath.Join(workspace, "ars-index", "index.json"),
		container: testControlPlaneContainerName(filepath.Join(workspace, "bringup"), "ars"),
		finished:  make(chan struct{}),
	}
	if err := os.MkdirAll(filepath.Dir(check.index), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(check.index, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestARSShards(t, check.storage, 64)
	check.before = snapshotTestIndex(t, check.index)
	check.command = testARSStorageCheckCommand(t, docker, executionPlatformRepoRoot(t), workspace, check.storage, check.index)
	check.command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	check.command.Stdout, check.command.Stderr = &check.output, &check.output
	if err := check.command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { check.err = check.command.Wait(); close(check.finished) }()
	t.Cleanup(func() {
		check.kill()
		_ = docker.command("rm", "-f", check.container).Run()
	})
	if !waitForTestStorageCheckFile(check.storage, "", check.finished, 60*time.Second) {
		t.Fatalf("the storage check created no file in storage within 60 s: %s", check.kill())
	}
	return check
}

// tryLock tries to take the lock of the runtime record, as how says, and gives
// it back at once.
func (check *testRunningStorageCheck) tryLock(how int) error {
	record, err := os.OpenFile(filepath.Join(filepath.Dir(check.storage), "ars-runtime", "ars-sync-state"), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer record.Close()
	return syscall.Flock(int(record.Fd()), how|syscall.LOCK_NB)
}

// kill ends what is left of the check's process group and returns its output,
// which is read only once the check has ended.
func (check *testRunningStorageCheck) kill() string {
	_ = syscall.Kill(-check.command.Process.Pid, syscall.SIGKILL)
	<-check.finished
	return check.output.String()
}

// wait waits up to 60 s for the check to end and returns how it ended.
func (check *testRunningStorageCheck) wait(t *testing.T, what string) error {
	t.Helper()
	select {
	case <-check.finished:
		return check.err
	case <-time.After(60 * time.Second):
		t.Fatalf("%s did not end within 60 s: %s", what, check.kill())
		return nil
	}
}

// waitForContainerToGo waits until the check's container no longer exists.
func (check *testRunningStorageCheck) waitForContainerToGo(t *testing.T) {
	t.Helper()
	waitForTestContainerToGo(t, check.docker, check.container)
}

// requireStoppedLeavingNothingBehind requires a check that was sent a signal
// to fail, to say "ARS storage check interrupted", to end only once its
// container has gone, because 01_bringup.sh removes ARS's container by name
// once ARS's launcher has ended, and to have left the index as it was and
// none of its files behind.
func (check *testRunningStorageCheck) requireStoppedLeavingNothingBehind(t *testing.T, how string) {
	t.Helper()
	if err := check.wait(t, "the "+how+" storage check"); err == nil {
		t.Fatalf("the storage check passed although it was %s: %s", how, check.output.String())
	}
	if !strings.Contains(check.output.String(), "ARS storage check interrupted") {
		t.Fatalf("the %s storage check did not say that it was interrupted: %v: %s", how, check.err, check.output.String())
	}
	running, err := check.docker.command("ps", "-aq", "--filter", "name=^/"+check.container+"$").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(running)) != "" {
		check.waitForContainerToGo(t)
		t.Fatalf("the %s storage check ended while its container %s still existed: %s", how, check.container, check.output.String())
	}
	requireTestIndexUntouched(t, check.storage, check.index, check.before)
}

// waitForTestContainerToGo waits up to 60 s until no container has the name.
func waitForTestContainerToGo(t *testing.T, docker testStorageCheckDocker, name string) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); ; {
		running, err := docker.command("ps", "-aq", "--filter", "name=^/"+name+"$").Output()
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(running)) == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the storage check container %s still exists after 60 s", name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitForTestStorageCheckFile waits until the storage check has a file of its
// own in the storage root, in sha256, or in a first-level shard sha256/xx with
// xx at or after fromShard, and reports false when finished closes or the
// timeout passes first.
func waitForTestStorageCheckFile(storage, fromShard string, finished <-chan struct{}, timeout time.Duration) bool {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		var dirs []string
		if fromShard == "" {
			dirs = append(dirs, storage, filepath.Join(storage, "sha256"))
		}
		for a := 0; a < 256; a++ {
			if shard := fmt.Sprintf("%02x", a); shard >= fromShard {
				dirs = append(dirs, filepath.Join(storage, "sha256", shard))
			}
		}
		for _, dir := range dirs {
			if matches, _ := filepath.Glob(filepath.Join(dir, ".ars-storage-check.*")); len(matches) > 0 {
				return true
			}
		}
		select {
		case <-finished:
			return false
		case <-time.After(time.Millisecond):
		}
	}
	return false
}

// testChildProcesses lists the processes whose parent is pid, from /proc.
func testChildProcesses(t *testing.T, pid int) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var children []int
	for _, entry := range entries {
		child, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		// The second field, the command name, is in parentheses and may hold
		// spaces; the parent's PID is the second field after it.
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) > 1 && fields[1] == strconv.Itoa(pid) {
			children = append(children, child)
		}
	}
	return children
}

// writeTestARSShards fills storage with ARS's blob layout sha256/xx/yy for all
// 256 first-level shards and the first second shards below each, with one blob
// in each leaf, and returns how many directories storage holds, itself
// included.
func writeTestARSShards(t *testing.T, storage string, second int) int {
	t.Helper()
	for a := 0; a < 256; a++ {
		for b := 0; b < second; b++ {
			shard := filepath.Join(storage, "sha256", fmt.Sprintf("%02x", a), fmt.Sprintf("%02x", b))
			if err := os.MkdirAll(shard, 0o750); err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("sha256:%02x%02x%060d", a, b, 0)
			if err := os.WriteFile(filepath.Join(shard, digest), []byte("blob\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	directories := 0
	if err := filepath.WalkDir(storage, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			directories++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return directories
}

// testARSStorageCheckCommand is verify_ars_storage_for_operator, as the
// caller's UID and GID, for an ARS config in workspace with storage and index.
func testARSStorageCheckCommand(t *testing.T, docker testStorageCheckDocker, repo, workspace, storage, index string) *exec.Cmd {
	t.Helper()
	config := filepath.Join(workspace, "ars.json")
	data, err := json.Marshal(map[string]any{"storage": map[string]any{"root_dir": storage, "index_file": index, "runtime_dir": filepath.Join(workspace, "ars-runtime")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/bash", "-c", `source "$1/scripts/internal/bringup.sh" && source "$1/scripts/internal/control_plane.sh" && verify_ars_storage_for_operator "$2" "$3"`,
		"verify", repo, config, strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()))
	command.Env = auditControlledScriptEnv(t, append([]string{
		"PATH=" + auditSafeScriptPath(t),
		"BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
		"CONTROL_PLANE_IMAGE=" + testStorageCheckImage,
	}, docker.env...)...)
	return command
}

// writeTestPythonHook makes bin/python3 the host's python3 in a minimal
// virtual environment (pyvenv.cfg in bin's parent) whose site-packages runs a
// module for hook when Python starts. The module changes how the ARS storage
// check can read ACLs: "no-acl-reads" removes os.getxattr, as on hosts other
// than Linux; "acl-read-error" makes every os.getxattr call fail with EACCES.
// The scripts start Python with -I, which ignores PYTHONPATH and the user's
// site-packages but still reads the site-packages of the environment the
// interpreter runs in, so the module runs in an isolated run too. The module
// appends a line to the returned file each time it runs, so that a test can
// show the hook was in place.
func writeTestPythonHook(t *testing.T, bin, hook string) string {
	t.Helper()
	found, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	// The interpreter is the one python3 reports as sys.executable, so that a
	// python3 that is a wrapper or a stub (a pyenv or asdf shim, for example)
	// still leads to the binary itself, which is what a virtual environment
	// needs.
	probed, err := exec.Command(found, "-I", "-c", `import sys; print(sys.executable); print("%d.%d" % sys.version_info[:2])`).Output()
	if err != nil {
		t.Fatalf("python3 executable and version: %v", err)
	}
	fields := strings.Split(strings.TrimSpace(string(probed)), "\n")
	if len(fields) != 2 || !filepath.IsAbs(fields[0]) {
		t.Fatalf("python3 reported %q, want its absolute sys.executable and its version", probed)
	}
	realPython, err := filepath.EvalSymlinks(fields[0])
	if err != nil {
		t.Fatal(err)
	}
	envDir := filepath.Dir(bin)
	site := filepath.Join(envDir, "lib", "python"+fields[1], "site-packages")
	if err := os.MkdirAll(site, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(envDir, "python-hook-ran")
	var body string
	switch hook {
	case "no-acl-reads":
		body = "if hasattr(os, \"getxattr\"):\n    del os.getxattr\n"
	case "acl-read-error":
		body = "def getxattr(path, name, *args, **kwargs):\n" +
			"    raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)\n\n\nos.getxattr = getxattr\n"
	default:
		t.Fatalf("unknown python hook %q", hook)
	}
	module := "import errno, os\n\nwith open(" + strconv.Quote(marker) + ", \"a\") as ran:\n    ran.write(\"ran\\n\")\n\n" + body
	files := map[string]string{
		filepath.Join(envDir, "pyvenv.cfg"):            "home = " + filepath.Dir(realPython) + "\ninclude-system-site-packages = false\n",
		filepath.Join(site, "es_test_python_hook.py"):  module,
		filepath.Join(site, "es_test_python_hook.pth"): "import es_test_python_hook\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realPython, filepath.Join(bin, "python3")); err != nil {
		t.Fatal(err)
	}
	return marker
}

// testDistinctGID returns a GID, as text, that differs from this process's
// real UID and real GID.
func testDistinctGID() string {
	gid := 4343
	for gid == os.Getuid() || gid == os.Getgid() {
		gid++
	}
	return strconv.Itoa(gid)
}

// testStorageCheckBaseImage is the base of the generated control-plane image,
// whose BusyBox provides everything the ARS storage check runs.
// testStorageCheckImage is the local tag for it that these tests pass as the
// control-plane image, so that a check that ran in any other image fails them.
const (
	testStorageCheckBaseImage = "alpine:3.20"
	testStorageCheckImage     = "execution-substrate/ars-storage-check-test:alpine-3.20"
)

// testStorageCheckDocker is the host's real docker and the environment it
// needs to reach the daemon from the launchers' controlled environment, whose
// HOME holds no Docker context.
type testStorageCheckDocker struct {
	path string
	env  []string
}

func (docker testStorageCheckDocker) command(args ...string) *exec.Cmd {
	command := exec.Command(docker.path, args...)
	command.Env = append(os.Environ(), docker.env...)
	return command
}

func (docker testStorageCheckDocker) run(t *testing.T, args ...string) {
	t.Helper()
	if output, err := docker.command(args...).CombinedOutput(); err != nil {
		t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, output)
	}
}

// requireTestStorageCheckDocker returns the real docker for cases that reach
// the ARS storage check container, or skips. The cases pin how the Linux
// kernel decides access for the container identity through bind mounts; on
// macOS, Docker Desktop's file sharing decides instead, so they run only on
// Linux, with a reachable daemon.
func requireTestStorageCheckDocker(t *testing.T) testStorageCheckDocker {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the storage check cases pin how the Linux kernel decides access through bind mounts")
	}
	path, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("needs docker to run the ARS storage check container")
	}
	docker := testStorageCheckDocker{path: path}
	host := os.Getenv("DOCKER_HOST")
	if host == "" {
		if output, err := exec.Command(path, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output(); err == nil {
			host = strings.TrimSpace(string(output))
		}
	}
	if host != "" {
		docker.env = append(docker.env, "DOCKER_HOST="+host)
	}
	for _, name := range []string{"DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"} {
		if value, ok := os.LookupEnv(name); ok {
			docker.env = append(docker.env, name+"="+value)
		}
	}
	if output, err := docker.command("version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		t.Skipf("needs a reachable Docker daemon to run the ARS storage check container: %v: %s", err, strings.TrimSpace(string(output)))
	}
	if docker.command("image", "inspect", testStorageCheckImage).Run() != nil {
		if docker.command("image", "inspect", testStorageCheckBaseImage).Run() != nil {
			docker.run(t, "pull", "--quiet", testStorageCheckBaseImage)
		}
		docker.run(t, "tag", testStorageCheckBaseImage, testStorageCheckImage)
	}
	return docker
}

// testARSMountArgs is the docker run mount arguments ARS gets: its read-write
// directories in sorted order, where a storage root below the index directory
// shares that directory's mount, then its config read-only.
// testARSMountArgs is ARS's mounts for the launcher fixture, in the sorted
// order control_plane_mount_specs prints them: the index directory, the
// runtime directory beside it (testRuntimeDir), the storage root unless it is
// below the index directory, then the config.
func testARSMountArgs(indexDir, storage, config string, storageUnderIndexDir bool) []string {
	runtime := testRuntimeDir(filepath.Join(indexDir, "index.json"))
	args := []string{"-v", indexDir + ":" + indexDir + ":rw", "-v", runtime + ":" + runtime + ":rw"}
	if !storageUnderIndexDir {
		args = append(args, "-v", storage+":"+storage+":rw")
	}
	return append(args, "-v", config+":"+config+":ro")
}

// testRuntimeRecordRefusalTail is the end of the storage check's refusal of a
// runtime record that is a link or not a regular file.
func testRuntimeRecordRefusalTail(storage, index string) string {
	return filepath.Join(testRuntimeDir(index), "ars-sync-state") + ". ARS creates its runtime record as a regular file and never follows a link to it; remove this entry, and the check creates the record"
}

// chmodTestRuntimeDir returns an arrange that gives the fixture's runtime
// directory mode, and gives it back mode 0700 for the cleanup.
func chmodTestRuntimeDir(mode os.FileMode) func(t *testing.T, storage, index string) {
	return func(t *testing.T, storage, index string) {
		if err := os.Chmod(testRuntimeDir(index), mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(testRuntimeDir(index), 0o700) })
	}
}

// testRuntimeRecordContent is what writeTestRuntimeRecord puts in a runtime
// record: a page of spaces, as ARS writes it at startup.
var testRuntimeRecordContent = strings.Repeat(" ", 4096)

// testUntouchedTime is a modification time that nothing sets by itself, for a
// directory in which a check must create and remove nothing.
var testUntouchedTime = time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)

// writeTestRuntimeRecord returns an arrange that puts a runtime record of mode
// in the fixture's runtime directory.
func writeTestRuntimeRecord(mode os.FileMode) func(t *testing.T, storage, index string) {
	return func(t *testing.T, storage, index string) {
		path := filepath.Join(testRuntimeDir(index), "ars-sync-state")
		if err := os.WriteFile(path, []byte(testRuntimeRecordContent), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
}

// requireTestRuntimeRecordUntouched returns an after that requires the index
// and the runtime record of mode as the fixture left them.
func requireTestRuntimeRecordUntouched(mode os.FileMode) func(t *testing.T, storage, index string, before testIndexSnapshot) {
	return func(t *testing.T, storage, index string, before testIndexSnapshot) {
		requireTestIndexUntouched(t, storage, index, before)
		path := filepath.Join(testRuntimeDir(index), "ars-sync-state")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode {
			t.Fatalf("runtime record = %v (err=%v), want the regular file of mode %v the fixture made", info, err, mode)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != testRuntimeRecordContent {
			t.Fatalf("the refused check changed the runtime record (err=%v)", err)
		}
	}
}

// testRuntimeDirModeRefusalTail and testRuntimeRecordModeRefusalTail are the
// ends of the storage check's refusals of a runtime directory and of a runtime
// record that group or others can write.
func testRuntimeDirModeRefusalTail(storage, index string) string {
	return testRuntimeDir(index) + "; if an ARS ran since the host started, reboot the host first; use a directory that only you can write"
}

func testRuntimeRecordModeRefusalTail(storage, index string) string {
	return filepath.Join(testRuntimeDir(index), "ars-sync-state") + "; remove the group and other write permission from it"
}

// giveTestRuntimeDir makes owner the owner of the runtime directory and of
// everything in it, as root in a container.
func giveTestRuntimeDir(t *testing.T, docker testStorageCheckDocker, runtime, owner string) {
	t.Helper()
	docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", runtime+":/runtime",
		"--entrypoint", "/bin/chown", testStorageCheckImage, "-R", owner, "/runtime")
}

// lendTestIndexDir arranges an index that everyone can read in a folder of
// owner with mode.
func lendTestIndexDir(owner string, mode os.FileMode) func(*testing.T, string, string) {
	return func(t *testing.T, storage, index string) {
		t.Helper()
		if err := os.Chmod(index, 0o644); err != nil {
			t.Fatal(err)
		}
		lendTestPaths(t, requireTestStorageCheckDocker(t), owner, mode, filepath.Dir(index))
	}
}

// lendTestStorage arranges storage and the index's folder of owner.
func lendTestStorage(owner string) func(*testing.T, string, string) {
	return func(t *testing.T, storage, index string) {
		t.Helper()
		lendTestIndexDir(owner, 0o755)(t, storage, index)
		lendTestDirs(t, requireTestStorageCheckDocker(t), owner, storage)
	}
}

func lendTestDirs(t *testing.T, docker testStorageCheckDocker, owner string, dirs ...string) {
	t.Helper()
	lendTestPaths(t, docker, owner, 0o755, dirs...)
}

// lendTestPaths gives each path alone, not what a folder holds, mode and to
// owner, as root in a container, and hands it back to the caller for the
// cleanup, in the reverse order, so that a folder inside another comes first.
func lendTestPaths(t *testing.T, docker testStorageCheckDocker, owner string, mode os.FileMode, paths ...string) {
	t.Helper()
	give := func(owner, path string) {
		docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", path+":/lent",
			"--entrypoint", "/bin/chown", testStorageCheckImage, owner, "/lent")
	}
	for _, path := range paths {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		give(owner, path)
		t.Cleanup(func() {
			give(strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), path)
			if err := os.Chmod(path, 0o755); err != nil {
				t.Error(err)
			}
		})
	}
}

func chmodTestIndex(mode os.FileMode) func(*testing.T, string, string) {
	return func(t *testing.T, storage, index string) {
		t.Helper()
		if err := os.Chmod(index, mode); err != nil {
			t.Fatal(err)
		}
	}
}

// testIndexModeRefusalTail is what the check of ARS's paths says about an
// index with a mode that lets others write it.
func testIndexModeRefusalTail(mode string) func(storage, index string) string {
	return func(storage, index string) string {
		return index + " on this host has mode " + mode + ": remove its group and other write permission (chmod go-w)"
	}
}

// testSharedIndexDirRefusalTail and testSharedStorageRefusalTail are what
// the check of ARS's paths on the host says about an index directory and a
// storage root that a group shares with mode 0770.
func testSharedIndexDirRefusalTail(storage, index string) string {
	return filepath.Dir(index) + ", above storage.index_file " + index + " on this host, has mode 0770: remove its group and other write permission, or move storage.index_file"
}

func testSharedStorageRefusalTail(storage, index string) string {
	return "storage.root_dir " + storage + " on this host has mode 0770: remove its group and other write permission (chmod go-w)"
}

// linkTestRuntimeDir arranges a link beside the runtime directory, named
// ars-runtime-link. Without an elsewhere owner, the link names the runtime
// directory with targetSuffix added to its path: an empty suffix names the
// runtime directory, any other a path that does not exist; relative makes it
// name that path by its name alone. With an elsewhere owner, it names
// testRuntimeDirElsewhere by a relative path: a new directory of mode 0755,
// so that the caller can look inside after the check, which root in a
// container hands to elsewhereOwner (UID:GID), in a new directory of mode
// 0755 that root in a container then takes itself; both go back to the caller
// for the cleanup. The caller creates the link, and for any other owner, root
// in a container hands the link itself to owner (UID:GID).
func linkTestRuntimeDir(targetSuffix, owner, elsewhereOwner string, relative bool) func(t *testing.T, storage, index string) {
	return func(t *testing.T, storage, index string) {
		caller := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
		target := testRuntimeDir(index) + targetSuffix
		if relative {
			target = filepath.Base(target)
		}
		if elsewhereOwner != "" {
			elsewhere := testRuntimeDirElsewhere(index)
			parent := filepath.Dir(elsewhere)
			for _, dir := range []string{parent, elsewhere} {
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			docker := requireTestStorageCheckDocker(t)
			if elsewhereOwner != caller {
				giveTestRuntimeDir(t, docker, elsewhere, elsewhereOwner)
				t.Cleanup(func() { giveTestRuntimeDir(t, docker, elsewhere, caller) })
			}
			// Only the parent itself goes to root, not the directory in it.
			docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", parent+":/parent",
				"--entrypoint", "/bin/chown", testStorageCheckImage, "0:0", "/parent")
			t.Cleanup(func() {
				docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", parent+":/parent",
					"--entrypoint", "/bin/chown", testStorageCheckImage, caller, "/parent")
			})
			target = testRuntimeDirElsewhereLink
		}
		if err := os.Symlink(target, testRuntimeDir(index)+"-link"); err != nil {
			t.Fatal(err)
		}
		if owner == caller {
			return
		}
		docker := requireTestStorageCheckDocker(t)
		docker.run(t, "run", "--rm", "--network", "none", "--user", "0:0", "-v", filepath.Dir(testRuntimeDir(index))+":/parent",
			"--entrypoint", "/bin/chown", testStorageCheckImage, "-h", owner, "/parent/ars-runtime-link")
	}
}

// requireTestRuntimeDirLinkKept checks, after a refused check, that the
// index is untouched; that the link linkTestRuntimeDir(targetSuffix, owner,
// elsewhereOwner, relative) arranged is still a link that owner's UID owns, to
// the same path; that the runtime directory is still the caller's empty
// directory of mode 0700, so no runtime record was created through the link;
// for a dangling link, that its target still does not exist; and, for a link
// to the directory elsewhere, that it is still the empty directory of mode
// 0755 that elsewhereOwner's UID owns, in a directory of mode 0755 that root
// owns.
func requireTestRuntimeDirLinkKept(targetSuffix, owner, elsewhereOwner string, relative bool) func(t *testing.T, storage, index string, before testIndexSnapshot) {
	return func(t *testing.T, storage, index string, before testIndexSnapshot) {
		requireTestIndexUntouched(t, storage, index, before)
		uid, err := strconv.ParseUint(strings.SplitN(owner, ":", 2)[0], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		runtime := testRuntimeDir(index)
		info, err := os.Lstat(runtime + "-link")
		if err != nil {
			t.Fatal(err)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(uid) || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("runtime directory link = %v, want the link that %d owns", info, uid)
		}
		wantTarget := runtime + targetSuffix
		if relative {
			wantTarget = filepath.Base(wantTarget)
		}
		if elsewhereOwner != "" {
			wantTarget = testRuntimeDirElsewhereLink
		}
		if target, err := os.Readlink(runtime + "-link"); err != nil || target != wantTarget {
			t.Fatalf("runtime directory link points at %q (err=%v), want %q", target, err, wantTarget)
		}
		info, err = os.Lstat(runtime)
		if err != nil {
			t.Fatal(err)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("runtime directory = %v, want the caller's directory of mode 0700", info)
		}
		if entries, err := os.ReadDir(runtime); err != nil || len(entries) != 0 {
			t.Fatalf("the refused check created %v in the runtime directory (err=%v)", entries, err)
		}
		if targetSuffix != "" {
			if _, err := os.Lstat(runtime + targetSuffix); !os.IsNotExist(err) {
				t.Fatalf("the refused check created the dangling link's target (err=%v)", err)
			}
		}
		if elsewhereOwner != "" {
			elsewhereUID, err := strconv.ParseUint(strings.SplitN(elsewhereOwner, ":", 2)[0], 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			elsewhere := testRuntimeDirElsewhere(index)
			info, err := os.Lstat(elsewhere)
			if err != nil {
				t.Fatal(err)
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(elsewhereUID) || !info.IsDir() || info.Mode().Perm() != 0o755 {
				t.Fatalf("directory elsewhere = %v, want the directory of mode 0755 that %d owns", info, elsewhereUID)
			}
			if entries, err := os.ReadDir(elsewhere); err != nil || len(entries) != 0 {
				t.Fatalf("the refused check created %v in the directory elsewhere (err=%v)", entries, err)
			}
			info, err = os.Lstat(filepath.Dir(elsewhere))
			if err != nil {
				t.Fatal(err)
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 || !info.IsDir() || info.Mode().Perm() != 0o755 {
				t.Fatalf("parent of the directory elsewhere = %v, want the directory of mode 0755 that root owns", info)
			}
		}
	}
}

// testRuntimeDirElsewhere is ars-run/ars-runtime-elsewhere, a directory
// outside the one that holds the runtime directory and its link, and
// testRuntimeDirElsewhereLink is the relative path by which a link beside the
// runtime directory names it.
func testRuntimeDirElsewhere(index string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(testRuntimeDir(index))), "ars-run", "ars-runtime-elsewhere")
}

const testRuntimeDirElsewhereLink = "../ars-run/ars-runtime-elsewhere"

// testRuntimeDir is the ARS runtime directory of a fixture whose index is
// index: ars-runtime beside the index directory.
func testRuntimeDir(index string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(index)), "ars-runtime")
}

// testControlPlaneContainerName is control_plane_container_name for
// BRINGUP_DIR bringupDir.
func testControlPlaneContainerName(bringupDir, service string) string {
	digest := sha256.Sum256([]byte(bringupDir))
	return "execution-substrate-" + hex.EncodeToString(digest[:])[:12] + "-" + service
}

// testIndexSnapshot is what the ARS storage check may change about the index
// file: which file it is, its owner, its mode and its content.
type testIndexSnapshot struct {
	regular, readable bool
	ino               uint64
	uid               uint32
	mode              os.FileMode
	content           string
}

// snapshotTestIndex records the index as the caller can see it. A path the
// caller cannot reach, or one that is not a regular file, gives the zero
// snapshot.
func snapshotTestIndex(t *testing.T, index string) testIndexSnapshot {
	t.Helper()
	info, err := os.Lstat(index)
	if err != nil || !info.Mode().IsRegular() {
		return testIndexSnapshot{}
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no stat data for the index %s", index)
	}
	snapshot := testIndexSnapshot{regular: true, ino: uint64(stat.Ino), uid: stat.Uid, mode: info.Mode()}
	if content, err := os.ReadFile(index); err == nil {
		snapshot.readable, snapshot.content = true, string(content)
	}
	return snapshot
}

// requireTestIndexUntouched requires a refused check to leave the index as it
// found it, and nothing of its own behind.
func requireTestIndexUntouched(t *testing.T, storage, index string, before testIndexSnapshot) {
	t.Helper()
	if !before.regular || !before.readable {
		t.Fatalf("the index fixture %s was not a readable regular file", index)
	}
	if after := snapshotTestIndex(t, index); after != before {
		t.Fatalf("the refused storage check changed the index %s: before %+v, after %+v", index, before, after)
	}
	requireNoTestStorageCheckLeftovers(t, storage, index)
}

// setTestAttribute gives path the attribute "a" (append-only: nobody can
// remove a file from a directory) or "i" (immutable: nobody can replace a
// file) through passwordless sudo, and takes it away again when the test
// ends. It skips where the file system has no such attribute.
func setTestAttribute(t *testing.T, attribute, path string) {
	t.Helper()
	if _, err := exec.LookPath("chattr"); err != nil {
		t.Skip("needs chattr to make a path append-only or immutable")
	}
	output, err := exec.Command("sudo", "-n", "chattr", "+"+attribute, path).CombinedOutput()
	if err != nil {
		if strings.Contains(string(output), "Operation not supported") || strings.Contains(string(output), "Inappropriate ioctl") {
			t.Skipf("the test file system has no attribute %s: %s", attribute, strings.TrimSpace(string(output)))
		}
		t.Fatalf("sudo chattr +%s %s: %v: %s", attribute, path, err, output)
	}
	t.Cleanup(func() {
		if output, err := exec.Command("sudo", "-n", "chattr", "-"+attribute, path).CombinedOutput(); err != nil {
			t.Errorf("sudo chattr -%s %s: %v: %s", attribute, path, err, output)
		}
	})
}

// requireTestIndexUntouchedLeavingOneFileIn requires a check refused because
// it could not remove its own file from dir to leave the index as it found it,
// that one file in dir, and nothing else of its own.
func requireTestIndexUntouchedLeavingOneFileIn(t *testing.T, storage, index string, before testIndexSnapshot, dir string) {
	t.Helper()
	if !before.regular || !before.readable {
		t.Fatalf("the index fixture %s was not a readable regular file", index)
	}
	if after := snapshotTestIndex(t, index); after != before {
		t.Fatalf("the refused storage check changed the index %s: before %+v, after %+v", index, before, after)
	}
	var left []string
	for _, root := range []string{storage, filepath.Dir(index)} {
		_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && (strings.HasPrefix(entry.Name(), ".ars-storage-check.") || strings.HasPrefix(entry.Name(), ".artifact-index-check.")) {
				left = append(left, path)
			}
			return nil
		})
	}
	if len(left) != 1 || filepath.Dir(left[0]) != dir || !strings.HasPrefix(filepath.Base(left[0]), ".ars-storage-check.") {
		t.Fatalf("the refused storage check left %q behind, want one file of its own in %s", left, dir)
	}
}

// requireTestIndexRewrittenLikeARS requires a passing check, run as the
// caller's UID, to have written the index the way ARS does: a new regular
// file with mode 0600, owned by that UID, with the content it had.
func requireTestIndexRewrittenLikeARS(t *testing.T, storage, index string, before testIndexSnapshot) {
	t.Helper()
	if !before.regular || !before.readable {
		t.Fatalf("the index fixture %s was not a readable regular file", index)
	}
	after := snapshotTestIndex(t, index)
	if !after.regular || !after.readable || after.content != before.content || after.ino == before.ino ||
		after.mode != 0o600 || int(after.uid) != os.Getuid() {
		t.Fatalf("the storage check did not write the index %s the way ARS does: before %+v, after %+v", index, before, after)
	}
	requireNoTestStorageCheckLeftovers(t, storage, index)
}

// requireNoTestStorageCheckLeftovers requires that no file the check creates
// remains under the storage root or in the index directory.
func requireNoTestStorageCheckLeftovers(t *testing.T, storage, index string) {
	t.Helper()
	for _, dir := range []string{storage, filepath.Dir(index)} {
		_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && (strings.HasPrefix(entry.Name(), ".ars-storage-check.") || strings.HasPrefix(entry.Name(), ".artifact-index-check.")) {
				t.Errorf("the storage check left %s behind", path)
			}
			return nil
		})
	}
}

// shareTestStorageThroughGroup lets the caller's primary group, and no one
// else, use the storage the caller owns.
func shareTestStorageThroughGroup(t *testing.T, storage, index string) {
	t.Helper()
	for path, mode := range map[string]os.FileMode{storage: 0o770, filepath.Dir(index): 0o770, index: 0o640} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
}

// testSupplementaryGroup returns a supplementary group of this process other
// than its effective GID, or -1 when it has none.
func testSupplementaryGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group != os.Getegid() {
			return group
		}
	}
	return -1
}

// giveTestStorageToRoot puts a blob under storage, then gives storage and
// everything under it to root and group gid, with dirMode on directories and
// fileMode on files, through passwordless sudo. A cleanup hands it back to the
// caller so the temporary directory can be removed.
func giveTestStorageToRoot(t *testing.T, storage string, gid int, dirMode, fileMode os.FileMode) {
	t.Helper()
	dir := filepath.Join(storage, "sha256", "ab", "cd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256:abcd"), []byte("blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	caller := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "setfacl", "-R", "-b", storage).Run()
		_ = exec.Command("sudo", "-n", "chown", "-R", caller, storage).Run()
		_ = exec.Command("sudo", "-n", "chmod", "-R", "u+rwX", storage).Run()
	})
	runTestSudo(t, "chown", "-R", "0:"+strconv.Itoa(gid), storage)
	runTestSudo(t, "find", storage, "-type", "d", "-exec", "chmod", strconv.FormatUint(uint64(dirMode), 8), "{}", "+")
	runTestSudo(t, "find", storage, "-type", "f", "-exec", "chmod", strconv.FormatUint(uint64(fileMode), 8), "{}", "+")
}

func runTestSudo(t *testing.T, args ...string) {
	t.Helper()
	if output, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("sudo %s: %v: %s", strings.Join(args, " "), err, output)
	}
}
