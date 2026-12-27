package scripts_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	agsconfig "execution-substrate/ags/config"
	arsconfig "execution-substrate/ars/config"
	egsconfig "execution-substrate/egs/config"
	"execution-substrate/internal/testutil"
)

// The ES binary deployment runs the config checks of ES, AGS and EGS, built
// from the same tree as the binaries it installs, before it installs
// anything (scripts/internal/remote_alpha_deploy_es_binaries.sh). Each check
// is a thin wrapper around its service's config.Load, as esconfigcheck is.

const agsConfigCheckMainBody = `{
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: agsconfigcheck <absolute path to ags.json>")
		os.Exit(2)
	}
	if _, err := config.Load(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "ags config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ags config accepted")
}`

const egsConfigCheckMainBody = `{
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: egsconfigcheck <absolute path to egs.json>")
		os.Exit(2)
	}
	if _, err := config.Load(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "egs config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("egs config accepted")
}`

// The service upgrade (scripts/remote_alpha_upgrade_service.sh) runs ARS's
// config check, and AGS's and EGS's too.
const arsConfigCheckMainBody = `{
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: arsconfigcheck <absolute path to ars.json>")
		os.Exit(2)
	}
	if _, err := config.Load(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "ars config refused: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ars config accepted")
}`

// TestServiceConfigChecksOnlyCallConfigLoad holds arsconfigcheck,
// agsconfigcheck and egsconfigcheck to the rules esconfigcheck follows: if
// one grew checks of its own, the deployment or the upgrade could pass a
// config its service refuses, or stop on one it accepts.
func TestServiceConfigChecksOnlyCallConfigLoad(t *testing.T) {
	requireThinConfigCheck(t, "arsconfigcheck", "scripts/internal/arsconfigcheck/main.go", "execution-substrate/ars/config", arsConfigCheckMainBody)
	requireThinConfigCheck(t, "agsconfigcheck", "scripts/internal/agsconfigcheck/main.go", "execution-substrate/ags/config", agsConfigCheckMainBody)
	requireThinConfigCheck(t, "egsconfigcheck", "scripts/internal/egsconfigcheck/main.go", "execution-substrate/egs/config", egsConfigCheckMainBody)
}

// TestAGSAndEGSConfigChecksAgreeWithConfigLoad runs each built check on its
// example with fresh keys and on configs config.Load refuses, among them the
// example with the repository's published keys and a copy others can read,
// and requires the check's answer and reason to be config.Load's own.
func TestAGSAndEGSConfigChecksAgreeWithConfigLoad(t *testing.T) {
	for _, svc := range []struct {
		name string
		load func(string) error
	}{
		{"ags", func(path string) error { _, err := agsconfig.Load(path); return err }},
		{"egs", func(path string) error { _, err := egsconfig.Load(path); return err }},
	} {
		t.Run(svc.name, func(t *testing.T) {
			helper := buildConfigCheck(t, svc.name+"configcheck")
			published := testutil.Read(t, ".examples/config/"+svc.name+".json")
			var fresh map[string]any
			if err := json.Unmarshal([]byte(published), &fresh); err != nil {
				t.Fatal(err)
			}
			example, err := json.MarshalIndent(testutil.WithFreshSigningKeys(t, fresh), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			mutate := func(edit func(map[string]any)) []byte {
				var doc map[string]any
				if err := json.Unmarshal(example, &doc); err != nil {
					t.Fatal(err)
				}
				edit(doc)
				out, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			signer := func(doc map[string]any) map[string]any { return doc["signer"].(map[string]any) }
			cases := []configCheckCase{
				{"example with fresh keys", example, 0o600},
				{"example with fresh keys, group-readable", example, 0o640},
				{"unknown field", mutate(func(d map[string]any) { d["extra"] = true }), 0o600},
				{"trailing data", append(append([]byte{}, example...), []byte("{}")...), 0o600},
				{"a known signing key", mutate(func(d map[string]any) {
					known := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
					signer(d)["public_key_hex"] = hex.EncodeToString(known.Public().(ed25519.PublicKey))
				}), 0o600},
				{"a private key", mutate(func(d map[string]any) {
					signer(d)["private_key_hex"] = strings.Repeat("5a", 32)
				}), 0o600},
				{"readable by others", example, 0o644},
				// A box still on the repository's published keys is refused
				// here, so the deployment stops until its keys are rotated.
				{"published signing keys", []byte(published), 0o600},
			}
			requireConfigCheckAgrees(t, svc.name, helper, svc.load, cases, 2)
		})
	}
}

// TestARSConfigCheckAgreesWithConfigLoad does for arsconfigcheck what
// TestAGSAndEGSConfigChecksAgreeWithConfigLoad does for the other two. ARS
// holds no key, so its config.Load reads no key and no file mode.
func TestARSConfigCheckAgreesWithConfigLoad(t *testing.T) {
	helper := buildConfigCheck(t, "arsconfigcheck")
	example := testutil.Read(t, ".examples/config/ars.json")
	replaced := func(old, new string) []byte {
		if strings.Count(example, old) != 1 {
			t.Fatalf(".examples/config/ars.json must hold %q once", old)
		}
		return []byte(strings.Replace(example, old, new, 1))
	}
	requireConfigCheckAgrees(t, "ars", helper, func(path string) error { _, err := arsconfig.Load(path); return err }, []configCheckCase{
		{"example", []byte(example), 0o600},
		{"example, readable by others", []byte(example), 0o644},
		{"unknown field", replaced(`"storage": {`, `"extra": true, "storage": {`), 0o600},
		{"trailing data", []byte(example + "{}"), 0o600},
		{"no runtime directory", replaced(`"runtime_dir": "/run/ars"`, `"runtime_dir": ""`), 0o600},
		{"an entry with one path segment", replaced(`"operator/local"`, `"operator"`), 0o600},
	}, 2)
}

type configCheckCase struct {
	name string
	data []byte
	mode os.FileMode
}

// requireConfigCheckAgrees runs the built check on each case and requires its
// answer and reason to be those of the service's config.Load, which must
// accept as many of the cases as accepted says.
func requireConfigCheckAgrees(t *testing.T, service, helper string, load func(string) error, cases []configCheckCase, accepted int) {
	t.Helper()
	got := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), service+".json")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			loadErr := load(path)
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(helper, path)
			cmd.Dir = t.TempDir()
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			runErr := cmd.Run()
			if loadErr == nil {
				got++
				if runErr != nil || stdout.String() != service+" config accepted\n" || stderr.Len() != 0 {
					t.Fatalf("config.Load accepts it but the check said %v, stdout %q, stderr %q", runErr, stdout.String(), stderr.String())
				}
				return
			}
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("config.Load refuses it (%v) but the check exited with %v", loadErr, runErr)
			}
			if want := service + " config refused: " + loadErr.Error() + "\n"; stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("the check said stdout %q, stderr %q; want stderr %q", stdout.String(), stderr.String(), want)
			}
		})
	}
	if got != accepted {
		t.Fatalf("config.Load accepted %d of the cases, want %d", got, accepted)
	}
}
