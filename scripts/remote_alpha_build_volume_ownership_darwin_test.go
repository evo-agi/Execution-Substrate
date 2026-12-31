package scripts_test

// RT95-4 of the red-team of PR 95, on macOS itself: the shared build block
// reads statfs through libSystem with the layout of xnu's bsd/sys/mount.h,
// and refuses a folder on a volume mounted with ownership ignored. This
// file builds only on macOS, where the macOS job runs it; the Linux test
// TestScriptsBuildsRefuseAVolumeThatIgnoresOwnership reads crafted bytes.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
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
	// The real path, because "hdiutil info" lists the image by it.
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(work, "volume.dmg")
	// Never with -quiet, which keeps back what hdiutil says of a failure.
	hdiutil := func(ctx context.Context, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "/usr/bin/hdiutil", args...)
		cmd.Dir = work
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// detach takes the image from the system again. Now and then something in
	// macOS still uses the disk for a moment. A detach then fails (exit status
	// 16, resource busy) and can have unmounted the volume all the same, so
	// the next one has to name the disk and not the folder where it was
	// mounted. detach tries for a minute, and only then does the test fail.
	detach := func(t *testing.T, disk string) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		said := ""
		for args := []string{"detach", disk}; ; args = []string{"detach", "-force", disk} {
			out, err := hdiutil(ctx, args...)
			if err == nil {
				return
			}
			said += fmt.Sprintf("hdiutil %v: %v\n%s\n", args, err, out)
			// Another disk can get the name once the image is gone, so look
			// for the image before each further try.
			attached, err := hdiutil(ctx, "info")
			if err == nil && !strings.Contains(attached, image) {
				return
			}
			select {
			case <-ctx.Done():
				t.Errorf("the disk image is still attached after a minute:\n%s", said)
				return
			case <-time.After(3 * time.Second):
			}
		}
	}
	if out, err := hdiutil(t.Context(), "create", "-size", "8m", "-fs", "HFS+", "-volname", "esowners", image); err != nil {
		t.Fatalf("hdiutil create: %v\n%s", err, out)
	}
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
			attached, err := hdiutil(t.Context(), "attach", "-nobrowse", "-noautoopen", "-noverify", "-owners", owners, "-mountpoint", mnt, image)
			if err != nil {
				t.Fatalf("hdiutil attach: %v\n%s", err, attached)
			}
			disk := regexp.MustCompile(`(?m)^/dev/disk[0-9]+`).FindString(attached)
			if disk == "" {
				detach(t, mnt)
				t.Fatalf("hdiutil attach names no disk:\n%s", attached)
			}
			t.Cleanup(func() { detach(t, disk) })
			// detach relies on this list.
			if listed, err := hdiutil(t.Context(), "info"); err != nil || !strings.Contains(listed, image) {
				t.Fatalf("hdiutil info does not list the attached image %s: %v\n%s", image, err, listed)
			}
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
