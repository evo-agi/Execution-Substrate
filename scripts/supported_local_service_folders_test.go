package scripts_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The proof folder lies directly in /tmp, which others can write, and no
// service accepts a mount there (.docs/system_overview/configuration.md,
// "Paths a service trusts"). So of all that the launchers mount for the
// configs that setup writes, nothing is the proof folder or lies beside it.
// AGS and EGS also get the three files that they reach the secret store with.
func TestSupportedLocalSetupKeepsWhatTheLaunchersMountBelowTheProofFolder(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	s := newSigningKeyRenderSetup(t)
	// What supported_local_secret_store.py leaves for the renderer. The files
	// that a service needs to reach the store are mounted too.
	store := filepath.Join(s.proof, "secret-store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"ags", "egs"} {
		text := fmt.Sprintf(`{"secret_store": {"type": "vault", "root_ca_file": %q, "client_cert_file": %q, "client_key_file": %q}, "signing_keys": [{"name": %q, "public_key_hex": %q}]}`,
			filepath.Join(store, "ca.pem"), filepath.Join(store, service+".pem"), filepath.Join(store, service+".key"), service+"-signing-1", strings.Repeat("a1", 32))
		if err := os.WriteFile(filepath.Join(store, service+".json"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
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
		mounted := map[string]bool{}
		for _, spec := range strings.Split(strings.TrimSpace(output), "\n") {
			path, _, _ := strings.Cut(spec, ":")
			mounted[path] = true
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
		if service != "ags" && service != "egs" {
			continue
		}
		for _, file := range []string{"ca.pem", service + ".pem", service + ".key"} {
			if path := filepath.Join(store, file); !mounted[path] {
				t.Errorf("the launcher of %s does not mount %s, which the service needs to reach the secret store:\n%s", service, path, output)
			}
		}
	}
}
