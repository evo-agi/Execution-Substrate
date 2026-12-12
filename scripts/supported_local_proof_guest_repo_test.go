package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Lima mounts the Mac's home at the same path in the guest, so the
// supported-local proof takes this checkout's own path as the path the guest
// sees it at, unless SUPPORTED_LOCAL_REPO_ROOT_IN_GUEST says otherwise. No
// one's home folder is built in.
func TestSupportedLocalProofTakesTheGuestRepoPathFromThisCheckout(t *testing.T) {
	script := filepath.Join(executionSubstrateRepoRoot, "scripts", "73_supported_local_proof.sh")
	for _, tc := range []struct {
		name, set, want string
	}{
		{"unset", "", executionSubstrateRepoRoot},
		{"set", "/opt/guest/repository", "/opt/guest/repository"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/bin/bash", "-c", `source "$1"; printf '%s' "${SUPPORTED_LOCAL_REPO_ROOT_IN_GUEST}"`, "bash", script)
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
			if tc.set != "" {
				cmd.Env = append(cmd.Env, "SUPPORTED_LOCAL_REPO_ROOT_IN_GUEST="+tc.set)
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("source the proof wrapper: %v\n%s", err, output)
			}
			if string(output) != tc.want {
				t.Fatalf("guest repo path %q, want %q", output, tc.want)
			}
		})
	}
}
