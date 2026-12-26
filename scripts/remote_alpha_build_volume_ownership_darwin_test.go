package scripts_test

// RT95-4 of the red-team of PR 95, on macOS itself: the shared build block
// reads statfs through libSystem with the layout of xnu's bsd/sys/mount.h,
// and refuses a folder on a volume mounted with ownership ignored. This
// file builds only on macOS, where the macOS job runs it; the Linux test
// TestScriptsBuildsRefuseAVolumeThatIgnoresOwnership reads crafted bytes.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// statfs of / reads as the root file system: mounted on /, local, the root
// (MNT_LOCAL 0x1000, MNT_ROOTFS 0x4000), without MNT_IGNORE_OWNERSHIP; a
// disk image attached with -owners off reads with MNT_IGNORE_OWNERSHIP and
// the path judge refuses a folder on it, while the same image attached with
// -owners on and a folder on the system's own volume pass.
func TestScriptsBuildsReadMacOSVolumeOwnership(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	image := filepath.Join(work, "volume.dmg")
	hdiutil := func(args ...string) {
		t.Helper()
		cmd := exec.Command("/usr/bin/hdiutil", args...)
		cmd.Dir = work
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("hdiutil %v: %v\n%s", args, err, out)
		}
	}
	hdiutil("create", "-quiet", "-size", "8m", "-fs", "HFS+", "-volname", "esowners", image)
	const probe = `
mnt = sys.argv[2]
me = os.geteuid()
flags, on = m.darwin_statfs("/")
vflags, von = m.darwin_statfs(mnt)
folder = os.path.join(mnt, "go")
os.makedirs(os.path.join(folder, "bin"), exist_ok=True)
os.chmod(folder, 0o755)
os.chmod(os.path.join(folder, "bin"), 0o755)
print(json.dumps({"root": [flags, on], "volume": [vflags, von],
  "on the volume": m.build_path_problems(folder, me, walk=True),
  "on the system": m.build_path_problems(sys.argv[3], me, walk=True)}))`
	system := filepath.Join(work, "system")
	if err := os.Mkdir(system, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, owners := range []string{"off", "on"} {
		t.Run("owners "+owners, func(t *testing.T) {
			mnt := filepath.Join(t.TempDir(), "mnt")
			if err := os.Mkdir(mnt, 0o755); err != nil {
				t.Fatal(err)
			}
			hdiutil("attach", "-quiet", "-nobrowse", "-noautoopen", "-noverify", "-owners", owners, "-mountpoint", mnt, image)
			t.Cleanup(func() { detachVolume(t, work, mnt) })
			realMnt, err := filepath.EvalSymlinks(mnt)
			if err != nil {
				t.Fatal(err)
			}
			for _, script := range sharedBuildBlockCarriers {
				t.Run(filepath.Base(script), func(t *testing.T) {
					var got map[string]any
					upgradeProbe(t, script, probe, &got, nil, mnt, system)
					root, _ := got["root"].([]any)
					if len(root) != 2 || root[1] != "/" {
						t.Fatalf("statfs of / does not read as mounted on /: %v", got["root"])
					}
					rootFlags, _ := root[0].(float64)
					if uint32(rootFlags)&0x5000 != 0x5000 || uint32(rootFlags)&0x00200000 != 0 {
						t.Errorf("statfs of / does not read as the local root without ignored ownership: %#x", uint32(rootFlags))
					}
					volume, _ := got["volume"].([]any)
					if len(volume) != 2 || volume[1] != realMnt {
						t.Fatalf("statfs of the image does not read as mounted on %s: %v", realMnt, got["volume"])
					}
					volumeFlags, _ := volume[0].(float64)
					ignores := uint32(volumeFlags)&0x00200000 != 0
					if ignores != (owners == "off") {
						t.Errorf("the image attached with -owners %s reads MNT_IGNORE_OWNERSHIP %v (flags %#x)", owners, ignores, uint32(volumeFlags))
					}
					onVolume, _ := json.Marshal(got["on the volume"])
					refused := strings.Contains(string(onVolume), fmt.Sprintf("lies on a volume that ignores ownership (mounted on %s)", realMnt))
					if refused != (owners == "off") {
						t.Errorf("a folder on the image attached with -owners %s: %s", owners, onVolume)
					}
					if onSystem, _ := json.Marshal(got["on the system"]); string(onSystem) != "[]" {
						t.Errorf("a folder on the system's volume: %s", onSystem)
					}
				})
			}
		})
	}
}

// detachVolume detaches the volume mounted at mnt. For a moment macOS can
// still use a volume that nothing of the test uses any more: hdiutil then
// answers "resource busy" (exit status 16), and the volume can be gone a
// moment later all the same, so that a second detach finds nothing to do and
// fails too. What counts is therefore whether the volume is still mounted.
func detachVolume(t *testing.T, work, mnt string) {
	t.Helper()
	var answers []string
	for try := 1; try <= 30; try++ {
		args := []string{"detach", "-quiet", mnt}
		if try > 5 {
			args = []string{"detach", "-quiet", "-force", mnt}
		}
		cmd := exec.Command("/usr/bin/hdiutil", args...)
		cmd.Dir = work
		out, err := cmd.CombinedOutput()
		if err == nil {
			return
		}
		answers = append(answers, fmt.Sprintf("hdiutil %v: %v %s", args, err, out))
		if !isMountPoint(t, mnt) {
			return
		}
		time.Sleep(time.Second)
	}
	t.Errorf("%s is still mounted after %d tries:\n%s", mnt, len(answers), strings.Join(answers, "\n"))
}

// isMountPoint says whether another file system is mounted at path than the
// one that holds its parent folder.
func isMountPoint(t *testing.T, path string) bool {
	t.Helper()
	var at, above syscall.Stat_t
	if err := syscall.Stat(path, &at); err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if err := syscall.Stat(filepath.Dir(path), &above); err != nil {
		t.Fatalf("stat %s: %v", filepath.Dir(path), err)
	}
	return at.Dev != above.Dev
}
