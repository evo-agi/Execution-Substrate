package app_test

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The service upgrade (scripts/internal/remote_alpha_upgrade_service.py)
// moves no ARS, in either direction, while ARS's runtime record, its markers
// or its run mark say that a sync failed, did not end or may have failed
// unseen, and keeps a new ARS only with that record and its run mark in place.
// This program prints what the upgrade's own code reads of them under a host
// root.
const serviceUpgradeReadsARS = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
print(json.dumps({"folder": upgrade.runtime_dir_problems(running=True), "failed": upgrade.failed_sync_problems()}))
`

// serviceUpgradeRuntimeDir is /run/ars under a new host root, as systemd
// makes it.
func serviceUpgradeRuntimeDir(t *testing.T) (root, runtimeDir string) {
	t.Helper()
	root = t.TempDir()
	runtimeDir = filepath.Join(root, "run", "ars")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return root, runtimeDir
}

// What the upgrade says of an ARS that must not write before the host
// reboots, and of one that it takes for a build that keeps no run mark.
const (
	upgradeReadsAFailedSync   = "ARS recorded a failed sync in "
	upgradeReadsAnEndlessOne  = "ARS did not end the sync that "
	upgradeReadsALostRecord   = "ARS did not end in order (/storage/.ars-running is there), and /run/ars/ars-sync-state is gone, "
	upgradeReadsAnUndatedMark = "ARS may not have ended in order, and /storage/.ars-running, which it leaves then, does not tell in which boot "
	upgradeReadsAnotherRecord = "/storage/.ars-running says that ARS keeps its record of its syncs in /run/gone/ars-sync-state, not in "
	upgradeReadsNoRunMark     = "ARS runs without a run mark "
)

// serviceUpgradeStorage shows the upgrade ARS's storage as it is now: an
// ars.json, the boot ID and copies of what ARS left in its storage root and
// its index's folder. The upgrade sees root as the host's own, so the path of
// the runtime record in ARS's run mark loses it.
func serviceUpgradeStorage(t *testing.T, root, rootDir, indexDir string) {
	t.Helper()
	put := func(path string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(root, "etc", "execution-substrate", "ars.json"), []byte(`{"storage":{"root_dir":"/storage","index_file":"/index/index.json"}}`))
	put(filepath.Join(root, "proc", "sys", "kernel", "random", "boot_id"), []byte(hostBootID()+"\n"))
	for name, dir := range map[string]string{"storage": rootDir, "index": indexDir} {
		for _, left := range []string{".ars-sync-failed", ".ars-running"} {
			shown := filepath.Join(root, name, left)
			info, err := os.Lstat(filepath.Join(dir, left))
			if os.IsNotExist(err) {
				if err := os.Remove(shown); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, left))
			if os.IsPermission(err) {
				// The upgrade runs as root and reads a mark its user may not.
				if chmodErr := os.Chmod(filepath.Join(dir, left), info.Mode().Perm()|0o400); chmodErr != nil {
					t.Fatal(chmodErr)
				}
				data, err = os.ReadFile(filepath.Join(dir, left))
				if restoreErr := os.Chmod(filepath.Join(dir, left), info.Mode().Perm()); restoreErr != nil {
					t.Fatal(restoreErr)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			put(shown, []byte(strings.ReplaceAll(string(data), `"`+root+`/`, `"/`)))
			if err := os.Chmod(shown, info.Mode().Perm()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// serviceUpgradeReads is the command that has the upgrade read what ARS left
// under root. It gives a sync seconds to end.
func serviceUpgradeReads(t *testing.T, root, seconds string) *exec.Cmd {
	t.Helper()
	// The tests that call this also run in child processes with another
	// working directory.
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot find this test file")
	}
	script := filepath.Join(filepath.Dir(thisFile), "..", "..", "scripts", "internal", "remote_alpha_upgrade_service.py")
	cmd := exec.Command("python3", "-I", "-c", serviceUpgradeReadsARS, script, root)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "SERVICE_UPGRADE_TEST_WAIT_SECONDS="+seconds)
	return cmd
}

// requireServiceUpgradeReads requires the upgrade to say of ARS's syncs what
// failed starts, and of its runtime folder and run mark what folder starts, or
// nothing for "".
func requireServiceUpgradeReads(t *testing.T, root, folder, failed string) {
	t.Helper()
	out, err := serviceUpgradeReads(t, root, "1").CombinedOutput()
	requireServiceUpgradeRead(t, out, err, folder, failed)
}

func requireServiceUpgradeRead(t *testing.T, out []byte, err error, folder, failed string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var seen struct {
		Folder []string `json:"folder"`
		Failed []string `json:"failed"`
	}
	if err := json.Unmarshal(out, &seen); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	is := func(seen []string, want string) bool {
		return (want == "") == (len(seen) == 0) && strings.HasPrefix(strings.Join(seen, "\n"), want)
	}
	if !is(seen.Folder, folder) || !is(seen.Failed, failed) {
		t.Fatalf("the upgrade reads %s, want %q of the folder and %q of a sync", out, folder, failed)
	}
}

// The upgrade reads what the real ARS program leaves. While a sync is under
// way it waits for one that ends, and stops for one that hangs or that ARS was
// killed in, also once the next ARS runs. When the runtime record goes with a
// killed ARS, the run mark still stops it, and after an orderly end nothing
// does.
func TestServiceUpgradeReadsASyncUnderWayInARS(t *testing.T) {
	lostRecord := upgradeReadsALostRecord
	if hostBootID() == "" {
		lostRecord = upgradeReadsAnUndatedMark
	}
	l := newARSProcessLayout(t, buildARSWithHeldSyncs(t), 1)
	root, runtimeDir := serviceUpgradeRuntimeDir(t)
	config, err := os.ReadFile(l.configPath)
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.Replace(string(config), filepath.Dir(l.recordPath), runtimeDir, 1)
	if err := os.WriteFile(l.configPath, []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	l.recordPath = filepath.Join(runtimeDir, "ars-sync-state")
	requireReads := func(folder, failed string) {
		t.Helper()
		serviceUpgradeStorage(t, root, l.seeded.RootDir, filepath.Dir(l.seeded.IndexPath))
		requireServiceUpgradeReads(t, root, folder, failed)
	}
	// As systemd does with RuntimeDirectoryPreserve=no.
	removeRecord := func() {
		t.Helper()
		if err := os.Remove(l.recordPath); err != nil {
			t.Fatal(err)
		}
	}
	const noRecord = "/run/ars holds no ars-sync-state "

	process := l.start(t)
	process.address(t)
	requireReads("", "")
	process.signal(t, syscall.SIGTERM)
	process.requireExit(t, 0)
	removeRecord()
	requireReads(noRecord, "")

	process = l.start(t)
	address := process.address(t)
	requireReads("", "")

	release := l.holdSyncs(t)
	status := l.startUpload(t, address, "an upload during an upgrade")
	l.waitForHeldSync(t, process)
	requireReads("", upgradeReadsAnEndlessOne)

	marker := filepath.Join(t.TempDir(), "paused")
	waiting := serviceUpgradeReads(t, root, "60")
	waiting.Env = append(waiting.Env, "SERVICE_UPGRADE_TEST_PAUSE_AT=sync-under-way", "SERVICE_UPGRADE_TEST_PAUSE_MARKER="+marker)
	var out strings.Builder
	waiting.Stdout, waiting.Stderr = &out, &out
	if err := waiting.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = waiting.Process.Kill() })
	waitFor(t, "the upgrade to see the sync", process, func() bool {
		_, err := os.Stat(marker)
		return err == nil
	})
	release()
	if got := <-status; got != http.StatusCreated {
		t.Fatalf("the upload was answered %d, want 201:\n%s", got, process.log)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	err = waiting.Wait()
	requireServiceUpgradeRead(t, []byte(out.String()), err, "", "")

	release = l.holdSyncs(t)
	_ = l.startUpload(t, address, "an upload that a kill interrupts")
	l.waitForHeldSync(t, process)
	process.signal(t, syscall.SIGKILL)
	select {
	case <-process.exited:
	case <-time.After(60 * time.Second):
		t.Fatal("ARS outlived SIGKILL")
	}
	requireReads("", upgradeReadsAnEndlessOne)
	process = l.start(t)
	process.address(t)
	requireReads("", upgradeReadsAnEndlessOne)

	// killed ends ARS and takes the record with it.
	killed := func() {
		t.Helper()
		process.signal(t, syscall.SIGKILL)
		<-process.exited
		removeRecord()
	}
	started := func() {
		t.Helper()
		process = l.start(t)
		process.address(t)
	}
	killed()
	requireReads(noRecord, lostRecord)
	started()
	requireReads("", lostRecord)

	// An ARS that cannot believe the mark must not make a new record look like
	// the lost one: the mark may be mended.
	mark := filepath.Join(l.seeded.RootDir, ".ars-running")
	if err := os.Chmod(mark, 0o620); err != nil {
		t.Fatal(err)
	}
	killed()
	requireReads(noRecord, upgradeReadsAnUndatedMark)
	started()
	requireReads("", upgradeReadsAnUndatedMark)
	if err := os.Chmod(mark, 0o600); err != nil {
		t.Fatal(err)
	}
	requireReads("", lostRecord)

	// As a power cut can leave the mark.
	killed()
	release()
	if err := os.Truncate(mark, 0); err != nil {
		t.Fatal(err)
	}
	requireReads(noRecord, "")
	started()
	requireReads("", "")
}
