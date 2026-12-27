package scripts_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type sharedVaultAddressCase struct {
	Name       string   `json:"name"`
	Address    string   `json:"address"`
	Valid      bool     `json:"valid"`
	Error      string   `json:"error"`
	NotPrinted []string `json:"not_printed"`
}

func loadSharedVaultAddressCases(t *testing.T) []sharedVaultAddressCase {
	t.Helper()
	raw, err := os.ReadFile(repoPath("internal/contracts/runtimeconfig/testdata/workload_zone_vault_addresses.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []sharedVaultAddressCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("the shared workload-zone vault address table is empty")
	}
	return cases
}

type vaultAddressCheckWorkspace struct {
	esConfig   string
	fakeBinDir string
	cert       string
	key        string
	ca         string
}

func newVaultAddressCheckWorkspace(t *testing.T) vaultAddressCheckWorkspace {
	t.Helper()
	root := t.TempDir()
	esConfig := filepath.Join(root, "es-runtime-config.json")
	configBytes, err := json.Marshal(map[string]any{
		"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{
				"digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(esConfig, configBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBinDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeCurl := `#!/bin/bash
wformat=""
expect_write_out=""
for arg in "$@"; do
  if [ "$expect_write_out" = "yes" ]; then
    wformat="$arg"
    expect_write_out=""
    continue
  fi
  if [ "$arg" = "--write-out" ]; then
    expect_write_out="yes"
  fi
done
printf '%s' "$FAKE_ARS_BLOB"
if [ -n "$wformat" ]; then
  http_code='%{http_code}'
  printf '%s' "${wformat//"$http_code"/200}"
fi
`
	fakeCurlPath := filepath.Join(fakeBinDir, "curl")
	if err := os.WriteFile(fakeCurlPath, []byte(fakeCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{
		"ca":   filepath.Join(root, "ca.pem"),
		"cert": filepath.Join(root, "client.pem"),
		"key":  filepath.Join(root, "client.key"),
	}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("placeholder\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return vaultAddressCheckWorkspace{
		esConfig:   esConfig,
		fakeBinDir: fakeBinDir,
		cert:       paths["cert"],
		key:        paths["key"],
		ca:         paths["ca"],
	}
}

func (workspace vaultAddressCheckWorkspace) check(t *testing.T, blob string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "bash", "-c",
		`source scripts/internal/bringup.sh; check_workload_zone_vault_blob "$ES_CONFIG"`)
	command.Dir = executionSubstrateRepoRoot
	command.Env = environmentWithValues(os.Environ(),
		"PATH="+workspace.fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"ES_CONFIG="+workspace.esConfig,
		"ARS_URL=https://ars.internal:8443",
		"CA_CERT="+workspace.ca,
		"ARS_READ_CERT="+workspace.cert,
		"ARS_READ_KEY="+workspace.key,
		"FAKE_ARS_BLOB="+blob,
	)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("check_workload_zone_vault_blob did not finish within 60 s: %v\n%s", ctx.Err(), output)
	}
	return string(output), err
}

func TestBringupWorkloadZoneVaultAddressMatchesES(t *testing.T) {
	workspace := newVaultAddressCheckWorkspace(t)
	for _, test := range loadSharedVaultAddressCases(t) {
		t.Run(test.Name, func(t *testing.T) {
			blobBytes, err := json.Marshal(map[string]any{
				"vault_config": map[string]any{
					"address":      test.Address,
					"auth_mount":   "jwt",
					"auth_role":    "service_execution",
					"jwt_audience": "vault",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			output, err := workspace.check(t, string(blobBytes))
			if strings.Contains(output, "Traceback") {
				t.Fatalf("check_workload_zone_vault_blob printed a traceback: %s", output)
			}
			if test.Valid {
				if err != nil {
					t.Fatalf("check_workload_zone_vault_blob refused address %q: %v\n%s", test.Address, err, output)
				}
				if !strings.Contains(output, "ready=true") {
					t.Fatalf("check_workload_zone_vault_blob did not report ready for address %q: %s", test.Address, output)
				}
				return
			}
			if err == nil {
				t.Fatalf("check_workload_zone_vault_blob accepted address %q: %s", test.Address, output)
			}
			t.Logf("address %q refused with %q", test.Address, strings.TrimSpace(output))
			if got := strings.TrimSpace(output); got != test.Error {
				t.Fatalf("check_workload_zone_vault_blob refused address %q with %q, want %q", test.Address, got, test.Error)
			}
			if test.Address != "" && strings.Contains(output, test.Address) {
				t.Fatalf("check_workload_zone_vault_blob printed address %q in %q", test.Address, output)
			}
			for _, value := range test.NotPrinted {
				if strings.Contains(output, value) {
					t.Fatalf("check_workload_zone_vault_blob printed %q for address %q in %q", value, test.Address, output)
				}
			}
		})
	}
}

// The check reads the address rule from a file beside bringup.sh. Python
// would keep a compiled copy of it in a __pycache__ folder there, so a health
// check would leave a file behind in the checkout.
func TestBringupWorkloadZoneVaultCheckLeavesNoFileBesideTheScripts(t *testing.T) {
	scripts := filepath.Join(t.TempDir(), "internal")
	if err := os.CopyFS(scripts, os.DirFS(repoPath("scripts/internal"))); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(scripts, "__pycache__")); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(t.TempDir(), "blob.json")
	const config = `{"vault_config":{"address":"https://vault.example:8200","auth_mount":"jwt","auth_role":"r","jwt_audience":"vault"}}`
	if err := os.WriteFile(blob, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	names := func() []string {
		entries, err := os.ReadDir(scripts)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, entry := range entries {
			out = append(out, entry.Name())
		}
		return out
	}
	before := names()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "bash", "-c", `source "$1/bringup.sh"; workload_zone_vault_blob_summary "$2" sha256:test`,
		"vault-check", scripts, blob)
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "ready=true") {
		t.Fatalf("the check of a good blob: %v\n%s", err, output)
	}
	if after := names(); !slices.Equal(before, after) {
		t.Fatalf("the check left something beside the scripts:\nbefore %v\nafter %v", before, after)
	}
}
