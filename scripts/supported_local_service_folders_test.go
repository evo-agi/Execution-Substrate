package scripts_test

import (
	"path/filepath"
	"strings"
	"testing"
)

// The proof folder lies directly in /tmp, which others can write, and no
// service accepts a mount there (.docs/system_overview/configuration.md,
// "Paths a service trusts"). So of all that the launchers mount for the
// configs that setup writes, nothing is the proof folder or lies beside it.
func TestSupportedLocalSetupKeepsWhatTheLaunchersMountBelowTheProofFolder(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	s := newSigningKeyRenderSetup(t)
	if output, err := s.bash(`generate_supported_local_signing_keys "$SUPPORTED_LOCAL_PROOF_DIR"`); err != nil {
		t.Fatalf("generate_supported_local_signing_keys: %v\n%s", err, output)
	}
	if output, err := s.render(); err != nil {
		t.Fatalf("render: %v\n%s", err, output)
	}
	for _, service := range []string{"ars", "egs", "ags", "es"} {
		output, err := s.bash(`source "${SCRIPT_DIR}/internal/control_plane.sh"
control_plane_mount_specs ` + service + ` "$SUPPORTED_LOCAL_PROOF_DIR/` + service + `.json"`)
		if err != nil {
			t.Fatalf("the mounts of %s: %v\n%s", service, err, output)
		}
		below := 0
		for _, spec := range strings.Split(strings.TrimSpace(output), "\n") {
			path, _, _ := strings.Cut(spec, ":")
			switch {
			case strings.HasPrefix(path, s.proof+"/"):
				below++
			case path == s.proof || filepath.Dir(path) == filepath.Dir(s.proof):
				t.Errorf("the launcher of %s mounts %s, which is not below the proof folder", service, path)
			}
		}
		if below == 0 {
			t.Errorf("the launcher of %s mounts nothing below the proof folder:\n%s", service, output)
		}
	}
}
