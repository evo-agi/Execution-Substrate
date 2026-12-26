package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"

	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/contracts/runtimeconfig"
	"execution-substrate/internal/testutil"
)

func TestExecutionConfigValidateAllowsDefaultRuntimeIdentityTmpfsSize(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		RetainedResultAuth:         RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/tmp/es-auth/key"},
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
	}

	if err := cfg.Validate("execution"); err != nil {
		t.Fatalf("expected config to validate with default tmpfs size, got %v", err)
	}
	if got := cfg.EffectiveRuntimeIdentityTmpfsSize(); got != defaultRuntimeIdentityTmpfsSizeBytes {
		t.Fatalf("expected default tmpfs size %d, got %d", defaultRuntimeIdentityTmpfsSizeBytes, got)
	}
}

func TestExecutionConfigValidateRejectsTmpfsSizeAboveMax(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RuntimeIdentityTmpfsSize:   maxRuntimeIdentityTmpfsSizeBytes + 1,
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for tmpfs size above max")
	}
	if !strings.Contains(err.Error(), "runtime_identity_tmpfs_size") {
		t.Fatalf("expected runtime_identity_tmpfs_size validation error, got %v", err)
	}
}

func TestExecutionConfigEffectiveRuntimeIdentityTmpfsSizeUsesExplicitValue(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RuntimeIdentityTmpfsSize:   2 << 20,
	}

	if got := cfg.EffectiveRuntimeIdentityTmpfsSize(); got != 2<<20 {
		t.Fatalf("expected explicit tmpfs size to be preserved, got %d", got)
	}
}

func TestExecutionConfigValidateAllowsEnabledControlPlaneNormalShellProfile(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RuntimeProfiles: RuntimeProfilesConfig{
			ControlPlaneNormalShell: ControlPlaneNormalShellProfileConfig{
				Enabled:                    true,
				Image:                      "execution-substrate/control-plane-normal-shell:supported-local",
				CodexCLIPath:               "/usr/local/bin/codex",
				CredentialVaultSecretPath:  "proof-secrets/data/codex-runtime-profile",
				CredentialVaultSecretField: "api_key",
			},
		},
		RetainedResultAuth: RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/tmp/es-auth/key"},
	}

	if err := cfg.Validate("execution"); err != nil {
		t.Fatalf("expected enabled control-plane normal-shell profile to validate, got %v", err)
	}
}

func TestRetainedResultAuthConfigRequiresCanonicalExplicitInputs(t *testing.T) {
	valid := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RetainedResultAuth:         RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/tmp/es-auth/key"},
	}
	if err := valid.Validate("execution"); err != nil {
		t.Fatalf("valid explicit result auth config: %v", err)
	}
	tests := []struct {
		name string
		edit func(*ExecutionConfig)
	}{
		{"missing store", func(c *ExecutionConfig) { c.RetainedResultAuth.StoreID = "" }},
		{"invalid store", func(c *ExecutionConfig) { c.RetainedResultAuth.StoreID = "Upper" }},
		{"oversized key ID", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyID = strings.Repeat("a", 33) }},
		{"missing key path", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyFile = "" }},
		{"relative key path", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyFile = "key" }},
		{"unclean key path", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyFile = "/tmp/es-auth/../key" }},
		{"missing key id", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyID = "" }},
		{"key path with trailing whitespace", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyFile = "/tmp/es-auth/key " }},
		{"key path with NUL", func(c *ExecutionConfig) { c.RetainedResultAuth.KeyFile = "/tmp/es-auth/key\x00" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			test.edit(&cfg)
			if err := cfg.Validate("execution"); err == nil || !strings.Contains(err.Error(), "retained_result_auth") {
				t.Fatalf("unsafe result auth config accepted or misclassified: %v", err)
			}
		})
	}
}

func TestRetainedResultAuthIdentifierShapeAndBounds(t *testing.T) {
	for _, id := range []string{
		"a", "z", "a0", "a9", "az", "test_store", "a1", "a-b", "a_b", strings.Repeat("a", 32),
	} {
		cfg := RetainedResultAuthConfig{StoreID: id, KeyID: id, KeyFile: "/tmp/external-auth/key"}
		if err := cfg.Validate("execution.retained_result_auth"); err != nil {
			t.Fatalf("valid retained result identifier %q refused: %v", id, err)
		}
	}
	for _, tc := range []struct {
		name string
		id   string
	}{
		{"too long", strings.Repeat("a", 33)},
		{"starts with digit", "1a"},
		{"starts with punctuation above z", "{a"},
		{"uppercase letter later", "aB"},
		{"space", "a b"},
		{"brace later", "a{b"},
		{"colon later", "a:b"},
		{"slash later", "a/b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := RetainedResultAuthConfig{StoreID: tc.id, KeyID: "test_key", KeyFile: "/tmp/external-auth/key"}
			err := cfg.Validate("execution.retained_result_auth")
			t.Logf("retained result identifier %q error: %v", tc.id, err)
			if err == nil || !strings.Contains(err.Error(), "retained_result_auth.store_id") || !strings.Contains(err.Error(), "canonical 1-32 byte identifier") {
				t.Fatalf("Validate() = %v, want the store_id identifier refusal", err)
			}
		})
	}
}

func TestRetainedResultSubmitExamplesPassFullConfigValidation(t *testing.T) {
	for _, name := range []string{
		"es.json",
		"es.configured_literal_policy_demo.json",
		"es.operator_and_control_plane.json",
	} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(testutil.Path(filepath.Join(".examples", "config", name)))
			if err != nil {
				t.Fatal(err)
			}
			// The examples carry known verification keys, which ES refuses
			// (contracts.md section 3B); everything else validates.
			var asIs Config
			if err := json.Unmarshal(data, &asIs); err != nil {
				t.Fatalf("decode example: %v", err)
			}
			if err := asIs.Validate(); err == nil || !strings.Contains(err.Error(), "is a known key") {
				t.Fatalf("example with its known keys: got %v, want the known-key refusal", err)
			}
			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatalf("decode example: %v", err)
			}
			if data, err = json.Marshal(testutil.WithFreshSigningKeys(t, doc)); err != nil {
				t.Fatal(err)
			}
			var cfg Config
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatalf("decode example: %v", err)
			}
			if cfg.Nomad.BaseURL == "" || cfg.Execution.StagingRootDir == "" || cfg.Execution.RetainedResultAuth.KeyFile == "" {
				t.Fatal("Submit-enabled example lacks required configuration")
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("full example configuration rejected: %v", err)
			}
		})
	}
}

func TestRetainedResultRootParentIsOutsideSupportedPlacement(t *testing.T) {
	cfg := RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/tmp/external-auth/key"}
	if err := cfg.Validate("execution.retained_result_auth"); err != nil {
		t.Fatalf("nested external key rejected: %v", err)
	}
	for _, path := range []string{"/key", "/"} {
		cfg.KeyFile = path
		err := cfg.Validate("execution.retained_result_auth")
		if err == nil || !strings.Contains(err.Error(), "execution.retained_result_auth.key_file") ||
			!strings.Contains(err.Error(), "non-root parent") || strings.Contains(err.Error(), path) {
			t.Fatalf("root-parent key did not fail with bounded field reason: %v", err)
		}
	}
}

// The placement check compares paths with the execution roots as ES opens
// them: without white space around them.
func TestPlacementUsesExecutionRootsWithoutPadding(t *testing.T) {
	valid := validSubmitTestConfig()
	valid.Execution.StagingRootDir = "/tmp/es-stage "
	valid.Execution.ResultsRootDir = " /tmp/es-results "
	valid.Execution.RetainedResultAuth.KeyFile = "/tmp/es-auth /key"
	if err := valid.Validate(); err != nil {
		t.Fatalf("distinct canonical key parent was rejected: %v", err)
	}
	for _, keyPath := range []string{"/tmp/es-stage/auth/key", "/tmp/es-results/auth/key"} {
		cfg := valid
		cfg.Execution.RetainedResultAuth.KeyFile = keyPath
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "retained_result_auth.key_file") {
			t.Fatalf("key inside normalized execution root was accepted: %v", err)
		}
	}
}

func TestExecutionConfigValidateRejectsIncompleteControlPlaneNormalShellProfile(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RuntimeProfiles: RuntimeProfilesConfig{
			ControlPlaneNormalShell: ControlPlaneNormalShellProfileConfig{
				Enabled: true,
			},
		},
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for incomplete control-plane normal-shell profile")
	}
	if !strings.Contains(err.Error(), "control_plane_normal_shell.image") {
		t.Fatalf("expected profile image validation error, got %v", err)
	}

	cfg.RuntimeProfiles.ControlPlaneNormalShell.Image = "execution-substrate/control-plane-normal-shell:supported-local"
	cfg.RuntimeProfiles.ControlPlaneNormalShell.CodexCLIPath = "codex"
	err = cfg.Validate("execution")
	if err == nil || !strings.Contains(err.Error(), "codex_cli_path") {
		t.Fatalf("expected codex_cli_path validation error, got %v", err)
	}
}

func TestExecutionConfigValidateRejectsInvalidControlPlaneNormalShellCredentialFields(t *testing.T) {
	profile := ControlPlaneNormalShellProfileConfig{
		Enabled:                    true,
		Image:                      "execution-substrate/control-plane-normal-shell:supported-local",
		CodexCLIPath:               "/usr/local/bin/codex",
		CredentialVaultSecretPath:  "proof-secrets/data/codex-runtime-profile",
		CredentialVaultSecretField: "api_key",
	}
	for _, tc := range []struct {
		name string
		want string
		edit func(*ControlPlaneNormalShellProfileConfig)
	}{
		{"missing codex CLI path", "control_plane_normal_shell.codex_cli_path is required when enabled", func(p *ControlPlaneNormalShellProfileConfig) { p.CodexCLIPath = "" }},
		{"missing credential secret path", "control_plane_normal_shell.credential_vault_secret_path is required when enabled", func(p *ControlPlaneNormalShellProfileConfig) { p.CredentialVaultSecretPath = "" }},
		{"credential secret path with leading slash", "control_plane_normal_shell.credential_vault_secret_path must be a Vault API path without a leading slash", func(p *ControlPlaneNormalShellProfileConfig) {
			p.CredentialVaultSecretPath = "/proof-secrets/data/codex-runtime-profile"
		}},
		{"credential secret path with traversal", "control_plane_normal_shell.credential_vault_secret_path must not contain path traversal segments", func(p *ControlPlaneNormalShellProfileConfig) {
			p.CredentialVaultSecretPath = "proof-secrets/../codex-runtime-profile"
		}},
		{"missing credential secret field", "control_plane_normal_shell.credential_vault_secret_field is required when enabled", func(p *ControlPlaneNormalShellProfileConfig) { p.CredentialVaultSecretField = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validSubmitTestConfig().Execution
			cfg.RuntimeProfiles.ControlPlaneNormalShell = profile
			tc.edit(&cfg.RuntimeProfiles.ControlPlaneNormalShell)
			err := cfg.Validate("execution")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestExecutionConfigValidateChecksRequiredShapesAndBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
		edit func(*ExecutionConfig)
	}{
		{"missing staging root", "execution.staging_root_dir is required", func(c *ExecutionConfig) { c.StagingRootDir = "" }},
		{"missing base image", "execution.base_image is required", func(c *ExecutionConfig) { c.BaseImage = "" }},
		{"missing results root", "execution.results_root_dir is required", func(c *ExecutionConfig) { c.ResultsRootDir = "" }},
		{"relative staging root", "execution.staging_root_dir must be an absolute path", func(c *ExecutionConfig) { c.StagingRootDir = "relative/stage" }},
		{"relative results root", "execution.results_root_dir must be an absolute path", func(c *ExecutionConfig) { c.ResultsRootDir = "relative/results" }},
		{"missing runtime support binary", "execution.runtime_support_binary is required", func(c *ExecutionConfig) { c.RuntimeSupportBinary = "" }},
		{"relative runtime support binary", "execution.runtime_support_binary must be an absolute path", func(c *ExecutionConfig) { c.RuntimeSupportBinary = "bin/es-runtime-support" }},
		{"missing SPIRE socket path", "execution.spire_workload_api_socket_path is required", func(c *ExecutionConfig) { c.SPIREWorkloadAPISocketPath = "" }},
		{"relative SPIRE socket path", "execution.spire_workload_api_socket_path must be an absolute path", func(c *ExecutionConfig) { c.SPIREWorkloadAPISocketPath = "run/spire/agent.sock" }},
		{"negative tmpfs size", "execution.runtime_identity_tmpfs_size must be greater than or equal to 0", func(c *ExecutionConfig) { c.RuntimeIdentityTmpfsSize = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validSubmitTestConfig().Execution
			tc.edit(&cfg)
			err := cfg.Validate("execution")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestExecutionConfigRuntimeIdentityTmpfsSizeBoundsAndDefaultArePinned(t *testing.T) {
	cfg := validSubmitTestConfig().Execution
	cfg.RuntimeIdentityTmpfsSize = 8388608
	if err := cfg.Validate("execution"); err != nil {
		t.Fatalf("8 MiB runtime_identity_tmpfs_size refused: %v", err)
	}
	cfg.RuntimeIdentityTmpfsSize = 8388609
	if err := cfg.Validate("execution"); err == nil || !strings.Contains(err.Error(), "must not exceed 8388608 bytes") {
		t.Fatalf("8 MiB + 1 runtime_identity_tmpfs_size: %v, want the 8 MiB refusal", err)
	}
	cfg.RuntimeIdentityTmpfsSize = 0
	if got := cfg.EffectiveRuntimeIdentityTmpfsSize(); got != 1048576 {
		t.Fatalf("default runtime identity tmpfs size = %d, want 1048576", got)
	}
}

func TestExecutionConfigValidateRejectsMissingRuntimeSupportBinary(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for missing runtime support binary")
	}
	if !strings.Contains(err.Error(), "runtime_support_binary") {
		t.Fatalf("expected runtime_support_binary validation error, got %v", err)
	}
}

func TestExecutionConfigValidateRejectsMissingSPIRESocketPath(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:       "/tmp/es-stage",
		ResultsRootDir:       "/tmp/es-results",
		BaseImage:            "alpine:3.20",
		RuntimeSupportBinary: "/usr/local/bin/es-runtime-support",
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for missing spire workload api socket path")
	}
	if !strings.Contains(err.Error(), "spire_workload_api_socket_path") {
		t.Fatalf("expected spire_workload_api_socket_path validation error, got %v", err)
	}
}

func TestExecutionConfigValidateRejectsMissingResultsRootDir(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for missing results root dir")
	}
	if !strings.Contains(err.Error(), "results_root_dir") {
		t.Fatalf("expected results_root_dir validation error, got %v", err)
	}
}

func TestExecutionConfigValidateRejectsResultsRootDirEqualToStagingRootDir(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-stage",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for results root matching staging root")
	}
	if !strings.Contains(err.Error(), "results_root_dir") {
		t.Fatalf("expected results_root_dir validation error, got %v", err)
	}
}

func TestExecutionConfigValidateRejectsResultsRootDirUnderStagingRootDir(t *testing.T) {
	cfg := ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-stage/results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
	}

	err := cfg.Validate("execution")
	if err == nil {
		t.Fatalf("expected validation error for results root under staging root")
	}
	if !strings.Contains(err.Error(), "results_root_dir") {
		t.Fatalf("expected results_root_dir validation error, got %v", err)
	}
}

func TestRuntimeConfigValidateRejectsMissingWorkloadZoneVaultConfigRef(t *testing.T) {
	cfg := RuntimeConfigConfig{}

	err := cfg.Validate()
	if err == nil {
		t.Fatalf("expected missing workload-zone vault config ref to fail validation")
	}
	if !strings.Contains(err.Error(), "runtime_config.workload_zone_vault_config_ref") {
		t.Fatalf("expected runtime_config.workload_zone_vault_config_ref validation error, got %v", err)
	}
}

func TestRuntimeConfigValidateAcceptsValidWorkloadZoneVaultConfigRef(t *testing.T) {
	cfg := RuntimeConfigConfig{
		WorkloadZoneVaultConfigRef: runtimeconfig.WorkloadZoneVaultConfigRef{
			Digest: " sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ",
		},
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected workload-zone vault config ref to validate, got %v", err)
	}
}

func TestConfigValidateChecksRuntimeConfigAndWorkloadVaultAuth(t *testing.T) {
	cfg := validTestConfig()
	cfg.RuntimeConfig.WorkloadZoneVaultConfigRef.Digest = "not-a-digest"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "runtime_config.workload_zone_vault_config_ref") {
		t.Fatalf("invalid runtime_config: %v", err)
	}
	cfg = validTestConfig()
	cfg.WorkloadVaultAuth.DefaultMode = WorkloadVaultAuthMode("other")
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "workload_vault_auth.default_mode") {
		t.Fatalf("invalid workload_vault_auth.default_mode: %v", err)
	}
}

func TestWorkloadVaultAuthResolveUsesVaultRuntimeFields(t *testing.T) {
	cfg := WorkloadVaultAuthConfig{
		DefaultMode: WorkloadVaultAuthModeVaultIdentityJWT,
	}
	caBundle := testWorkloadVaultCABundle(t)

	plan, err := cfg.Resolve(runtimeconfig.WorkloadZoneVaultConfig{
		Address:     "https://vault.internal:8200",
		AuthMount:   "jwt",
		AuthRole:    "service_execution",
		JWTAudience: "vault",
		CABundlePEM: caBundle,
	})
	if err != nil {
		t.Fatalf("expected workload vault auth plan to resolve, got %v", err)
	}

	if plan.Mode != WorkloadVaultAuthModeVaultIdentityJWT {
		t.Fatalf("expected default auth mode to be preserved, got %q", plan.Mode)
	}
	if plan.Address != "https://vault.internal:8200" || plan.AuthMount != "jwt" || plan.AuthRole != "service_execution" ||
		plan.JWTAudience != "vault" || plan.CABundlePEM != strings.TrimSpace(caBundle) {
		t.Fatalf("unexpected resolved plan: %+v", plan)
	}
}

func TestWorkloadVaultAuthResolveNormalizesVaultRuntimeFields(t *testing.T) {
	cfg := WorkloadVaultAuthConfig{DefaultMode: WorkloadVaultAuthModeVaultIdentityJWT}
	caBundle := testWorkloadVaultCABundle(t)
	plan, err := cfg.Resolve(runtimeconfig.WorkloadZoneVaultConfig{
		Address:     " https://vault.internal:8200 ",
		AuthMount:   " jwt ",
		AuthRole:    " service_execution ",
		JWTAudience: " vault ",
		CABundlePEM: " \n" + caBundle + "\n ",
	})
	if err != nil {
		t.Fatalf("padded vault runtime config refused: %v", err)
	}
	if plan.Address != "https://vault.internal:8200" || plan.AuthMount != "jwt" || plan.AuthRole != "service_execution" ||
		plan.JWTAudience != "vault" || plan.CABundlePEM != strings.TrimSpace(caBundle) {
		t.Fatalf("resolved plan = %+v, want trimmed Vault fields", plan)
	}
}

func testWorkloadVaultCABundle(t *testing.T) string {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test vault ca"},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(3600, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatalf("create test CA certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestWorkloadVaultAuthPlanCarriesOnlyNonSecretVaultMetadata(t *testing.T) {
	checkWorkloadVaultAuthPlanFields(t, ResolvedWorkloadVaultAuthPlan{})
}

// checkWorkloadVaultAuthPlanFields fails t when a value of plan's type can carry
// a token, secret, lease or raw SPIRE field anywhere in it, or when plan's own
// type declares anything but exactly the non-secret Vault metadata fields, each
// holding a string.
func checkWorkloadVaultAuthPlanFields(t testing.TB, plan any) {
	t.Helper()
	metadata := []string{
		"Mode",
		"Address",
		"AuthMount",
		"AuthRole",
		"JWTAudience",
		"CABundlePEM",
	}
	for _, carried := range configFieldsCarried(t, plan,
		"VaultToken",
		"ClientToken",
		"RootToken",
		"UnsealKey",
		"JWTSVID",
		"X509SVID",
		"PrivateKey",
		"APIKey",
		"ProofSecret",
		"SecretPayload",
		"LeaseID",
		"LeaseDuration",
		"RawSPIRESocket",
	) {
		t.Errorf("resolved workload Vault auth plan must not carry token, secret, lease, or raw SPIRE field %q (carried as %s)", carried.name, carried.where)
	}
	for _, beyond := range configOwnFieldsBeyond(t, plan, metadata...) {
		t.Errorf("resolved workload Vault auth plan must declare only its non-secret Vault metadata fields, not field %q", beyond)
	}
	for _, missing := range configOwnFieldsMissing(t, plan, metadata...) {
		t.Errorf("expected non-secret workload Vault metadata field %q", missing)
	}
	for _, field := range configOwnFieldsNotStrings(t, plan, metadata...) {
		t.Errorf("resolved workload Vault auth plan field %q must hold a string, not %s", field.name, field.typ)
	}
}

func TestWorkloadVaultAuthResolveRejectsMissingVaultRole(t *testing.T) {
	cfg := WorkloadVaultAuthConfig{
		DefaultMode: WorkloadVaultAuthModeVaultIdentityJWT,
	}

	_, err := cfg.Resolve(runtimeconfig.WorkloadZoneVaultConfig{
		Address:     "https://vault.internal:8200",
		AuthMount:   "jwt",
		JWTAudience: "vault",
	})
	if err == nil {
		t.Fatalf("expected workload vault auth plan resolution to fail without auth role")
	}
	if !strings.Contains(err.Error(), "auth role") {
		t.Fatalf("expected missing auth role error, got %v", err)
	}
}

func TestConfigValidateAllowsPrepareOnlyConfiguration(t *testing.T) {
	cfg := validTestConfig()

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected prepare-only config to validate, got %v", err)
	}
}

func TestConfigValidateRequiresCoreFields(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field string
		edit  func(*Config)
	}{
		{"http.bind_address empty", "http.bind_address", func(c *Config) { c.HTTP.BindAddress = "" }},
		{"http.bind_address whitespace", "http.bind_address", func(c *Config) { c.HTTP.BindAddress = " \t" }},
		{"tls.cert_file empty", "tls.cert_file", func(c *Config) { c.TLS.CertFile = "" }},
		{"tls.cert_file whitespace", "tls.cert_file", func(c *Config) { c.TLS.CertFile = " \t" }},
		{"tls.key_file empty", "tls.key_file", func(c *Config) { c.TLS.KeyFile = "" }},
		{"tls.client_ca_file empty", "tls.client_ca_file", func(c *Config) { c.TLS.ClientCAFile = "" }},
		{"security.bootstrap_issuer_common_name empty", "security.bootstrap_issuer_common_name", func(c *Config) { c.Security.BootstrapIssuerCommonName = "" }},
		{"security.bootstrap_issuer_common_name whitespace", "security.bootstrap_issuer_common_name", func(c *Config) { c.Security.BootstrapIssuerCommonName = " \t" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.edit(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.field+" is required") {
				t.Fatalf("Validate() = %v, want %s is required", err, tc.field)
			}
		})
	}
}

func TestConfigValidateBoundsHTTPPort(t *testing.T) {
	for _, port := range []int{0, 65535} {
		cfg := validTestConfig()
		cfg.HTTP.Port = port
		if err := cfg.Validate(); err != nil {
			t.Fatalf("http.port %d refused: %v", port, err)
		}
	}
	for _, port := range []int{-1, 65536} {
		cfg := validTestConfig()
		cfg.HTTP.Port = port
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "http.port") {
			t.Fatalf("http.port %d: %v, want a port range refusal", port, err)
		}
	}
}

func TestConfigValidateChecksDependencySettings(t *testing.T) {
	dependencies := []struct {
		name string
		dep  func(*Config) *DependencyConfig
	}{
		{"artifact_registry", func(c *Config) *DependencyConfig { return &c.Dependencies.ArtifactRegistry }},
		{"execution_governance", func(c *Config) *DependencyConfig { return &c.Dependencies.ExecutionGovernance }},
	}
	for _, dependency := range dependencies {
		t.Run(dependency.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				want string
				edit func(*DependencyConfig)
			}{
				{"missing base URL", "base_url is required", func(d *DependencyConfig) { d.BaseURL = "" }},
				{"plain http base URL", "base_url must be a valid absolute https URL", func(d *DependencyConfig) { d.BaseURL = "http://ars.internal:8443" }},
				{"base URL without host", "base_url must be a valid absolute https URL", func(d *DependencyConfig) { d.BaseURL = "https://" }},
				{"malformed base URL", "base_url must be a valid absolute https URL", func(d *DependencyConfig) { d.BaseURL = "https://registry.example/%zz" }},
				{"missing server name", "server_name is required", func(d *DependencyConfig) { d.ServerName = "" }},
				{"whitespace server name", "server_name is required", func(d *DependencyConfig) { d.ServerName = " \t" }},
				{"missing client cert file", "client_cert_file is required", func(d *DependencyConfig) { d.ClientCertFile = "" }},
				{"missing client key file", "client_key_file is required", func(d *DependencyConfig) { d.ClientKeyFile = "" }},
				{"missing root CA file", "root_ca_file is required", func(d *DependencyConfig) { d.RootCAFile = "" }},
				{"negative timeout", "timeout_seconds must be greater than 0", func(d *DependencyConfig) { d.TimeoutSeconds = -1 }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cfg := validTestConfig()
					tc.edit(dependency.dep(&cfg))
					err := cfg.Validate()
					t.Logf("%s dependency error: %v", tc.name, err)
					want := "dependencies." + dependency.name + "." + tc.want
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("Validate() = %v, want an error containing %q", err, want)
					}
				})
			}
		})
	}
}

func TestAdmissionPolicyConfigValidateAcceptsHarmlessStaticScriptLiteralMarker(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()

	if err := cfg.Validate("admission_policy.configured_static_script_literal_deny"); err != nil {
		t.Fatalf("expected configured static-script literal deny policy to validate, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateChecksConfiguredLiteralDenyPolicy(t *testing.T) {
	policy := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	policy.Entries[0].Literal = ""
	cfg := AdmissionPolicyConfig{ConfiguredStaticScriptLiteralDeny: &policy}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("AdmissionPolicyConfig.Validate = %v, want an entries[0].literal refusal", err)
	}
}

func TestConfiguredLiteralDenyPolicyLimitsArePinned(t *testing.T) {
	entry := func(id, literal string) ConfiguredStaticScriptLiteralDenyEntryConfig {
		return ConfiguredStaticScriptLiteralDenyEntryConfig{
			ID:         id,
			InputClass: ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
			Literal:    literal,
		}
	}
	entries := make([]ConfiguredStaticScriptLiteralDenyEntryConfig, 0, 33)
	for i := 0; i < 32; i++ {
		entries = append(entries, entry(fmt.Sprintf("marker-%d", i), "literal"))
	}
	policy := ConfiguredStaticScriptLiteralDenyPolicyConfig{Mode: ConfiguredStaticScriptLiteralDenyModeEnforce, Entries: entries}
	if err := policy.Validate("policy"); err != nil {
		t.Fatalf("32 entries: %v", err)
	}
	policy.Entries = append(policy.Entries, entry("marker-32", "literal"))
	if err := policy.Validate("policy"); err == nil || !strings.Contains(err.Error(), "more than 32 entries") {
		t.Fatalf("33 entries: %v, want the 32-entry refusal", err)
	}

	policy = validConfiguredStaticScriptLiteralDenyPolicyConfig()
	policy.Entries[0].Literal = strings.Repeat("a", 256)
	if err := policy.Validate("policy"); err != nil {
		t.Fatalf("256-byte literal: %v", err)
	}
	policy.Entries[0].Literal = strings.Repeat("a", 257)
	if err := policy.Validate("policy"); err == nil || !strings.Contains(err.Error(), "must not exceed 256 bytes") {
		t.Fatalf("257-byte literal: %v, want the 256-byte refusal", err)
	}

	policy = validConfiguredStaticScriptLiteralDenyPolicyConfig()
	policy.Entries[0].ID = strings.Repeat("a", 64)
	if err := policy.Validate("policy"); err != nil {
		t.Fatalf("64-byte entry ID: %v", err)
	}
	policy.Entries[0].ID = strings.Repeat("a", 65)
	if err := policy.Validate("policy"); err == nil || !strings.Contains(err.Error(), "must not exceed 64 bytes") {
		t.Fatalf("65-byte entry ID: %v, want the 64-byte refusal", err)
	}
}

func TestConfiguredLiteralDenyEntryIDRules(t *testing.T) {
	for _, id := range []string{
		"a", "z", "0", "9", "0a", "a0", "z9", "9z", "marker", "A.b_c-9", strings.Repeat("a", 64),
	} {
		policy := validConfiguredStaticScriptLiteralDenyPolicyConfig()
		policy.Entries[0].ID = id
		if err := policy.Validate("policy"); err != nil {
			t.Fatalf("valid entry ID %q refused: %v", id, err)
		}
	}
	for _, tc := range []struct {
		name string
		id   string
		want string
	}{
		{"empty", "", "is required"},
		{"padded", " marker", "leading or trailing whitespace"},
		{"starts with hyphen", "-marker", "must start and end with an ASCII letter or digit"},
		{"ends with hyphen", "marker-", "must start and end with an ASCII letter or digit"},
		{"starts with dot", ".marker", "must start and end with an ASCII letter or digit"},
		{"ends with underscore", "marker_", "must start and end with an ASCII letter or digit"},
		{"brace later", "a{b", "may contain only ASCII letters, digits, dot, underscore, or hyphen"},
		{"at sign later", "a@b", "may contain only ASCII letters, digits, dot, underscore, or hyphen"},
		{"bracket later", "a[b", "may contain only ASCII letters, digits, dot, underscore, or hyphen"},
		{"slash later", "a/b", "may contain only ASCII letters, digits, dot, underscore, or hyphen"},
		{"colon later", "a:b", "may contain only ASCII letters, digits, dot, underscore, or hyphen"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := validConfiguredStaticScriptLiteralDenyPolicyConfig()
			policy.Entries[0].ID = tc.id
			err := policy.Validate("policy")
			t.Logf("policy entry ID %q error: %v", tc.id, err)
			if err == nil || !strings.Contains(err.Error(), "entries[0].id") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an entries[0].id error containing %q", err, tc.want)
			}
		})
	}
}

func TestConfiguredLiteralPolicyDemoExampleActivatesAdmissionPolicy(t *testing.T) {
	examplePath := testutil.Path(filepath.Join(".examples", "config", "es.configured_literal_policy_demo.json"))
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read configured literal policy demo example: %v", err)
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("decode configured literal policy demo example: %v", err)
	}
	if cfg.AdmissionPolicy == nil || cfg.AdmissionPolicy.ConfiguredStaticScriptLiteralDeny == nil {
		t.Fatalf("configured literal policy demo example must activate configured_static_script_literal_deny")
	}

	policy := cfg.AdmissionPolicy.ConfiguredStaticScriptLiteralDeny
	if policy.Mode != ConfiguredStaticScriptLiteralDenyModeEnforce {
		t.Fatalf("configured literal policy demo example must use enforce mode")
	}
	if len(policy.Entries) != 1 {
		t.Fatalf("configured literal policy demo example must carry exactly one placeholder entry")
	}
	entry := policy.Entries[0]
	if entry.InputClass != ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText {
		t.Fatalf("configured literal policy demo example must use static_script_payload_text")
	}
	if strings.TrimSpace(entry.ID) == "" || strings.TrimSpace(entry.Literal) == "" {
		t.Fatalf("configured literal policy demo example must use a safe ID and placeholder literal")
	}
	if err := cfg.AdmissionPolicy.Validate(); err != nil {
		t.Fatalf("configured literal policy demo admission policy must validate: %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsInvalidEntryID(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Entries[0].ID = "not safe"

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected invalid configured literal deny entry ID to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].id") {
		t.Fatalf("expected entry ID validation error, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsDuplicateEntryIDs(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Entries = append(cfg.Entries, ConfiguredStaticScriptLiteralDenyEntryConfig{
		ID:         cfg.Entries[0].ID,
		InputClass: ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
		Literal:    "ES_DEMO_LITERAL_MARKER_DUPLICATE",
	})

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected duplicate configured literal deny entry ID to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[1].id") || !strings.Contains(err.Error(), "unique") {
		t.Fatalf("expected duplicate entry ID validation error, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsOversizedLiteralWithoutEchoingValue(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	unsafeLiteral := "ES_PRIVATE_MARKER_" + strings.Repeat("X", maxConfiguredStaticScriptLiteralDenyLiteralBytes+1)
	cfg.Entries[0].Literal = unsafeLiteral

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected oversized configured literal to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("expected literal validation error, got %v", err)
	}
	if strings.Contains(err.Error(), unsafeLiteral) {
		t.Fatalf("configured literal validation error must not echo the literal value")
	}
}

func TestAdmissionPolicyConfigValidateRejectsEmptyLiteral(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Entries[0].Literal = ""

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected empty configured literal to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("expected literal validation error, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsWhitespaceOnlyLiteral(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	unsafeLiteral := "   "
	cfg.Entries[0].Literal = unsafeLiteral

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected whitespace-only configured literal to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("expected literal validation error, got %v", err)
	}
	assertConfigValidationErrorOmitsLiteral(t, err, unsafeLiteral)
}

func TestAdmissionPolicyConfigValidateRejectsTooManyEntries(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	for len(cfg.Entries) <= maxConfiguredStaticScriptLiteralDenyEntries {
		cfg.Entries = append(cfg.Entries, ConfiguredStaticScriptLiteralDenyEntryConfig{
			ID:         "marker-extra",
			InputClass: ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
			Literal:    "ES_DEMO_LITERAL_MARKER_EXTRA",
		})
	}

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected too many configured literal deny entries to fail validation")
	}
	if !strings.Contains(err.Error(), "entries") {
		t.Fatalf("expected entries validation error, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsEnforceWithoutEntries(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Entries = nil

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected enforce mode without configured literal entries to fail validation")
	}
	if !strings.Contains(err.Error(), "entries") {
		t.Fatalf("expected entries validation error, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsInvalidMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
	}{
		{"audit", "audit"},
		{"leading space", " enforce"},
		{"trailing space", "enforce "},
		{"trailing newline", "enforce\n"},
		{"disabled trailing space", "disabled "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
			cfg.Mode = ConfiguredStaticScriptLiteralDenyPolicyMode(tc.mode)
			err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
			t.Logf("invalid mode %q error: %v", tc.mode, err)
			if err == nil || !strings.Contains(err.Error(), "mode") {
				t.Fatalf("invalid mode %q error = %v, want a mode refusal", tc.mode, err)
			}
		})
	}
}

func TestAdmissionPolicyConfigValidateAllowsDisabledWithoutEntries(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Mode = ConfiguredStaticScriptLiteralDenyModeDisabled
	cfg.Entries = nil

	if err := cfg.Validate("admission_policy.configured_static_script_literal_deny"); err != nil {
		t.Fatalf("expected disabled configured literal deny policy without entries to validate, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateAllowsDisabledWithValidEntries(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Mode = ConfiguredStaticScriptLiteralDenyModeDisabled

	if err := cfg.Validate("admission_policy.configured_static_script_literal_deny"); err != nil {
		t.Fatalf("expected disabled configured literal deny policy with valid entries to validate, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsDisabledWithInvalidEntries(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Mode = ConfiguredStaticScriptLiteralDenyModeDisabled
	cfg.Entries[0].Literal = ""

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected disabled configured literal deny policy with invalid entries to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("expected literal validation error, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsUnsupportedInputClass(t *testing.T) {
	for _, tc := range []struct {
		name       string
		inputClass string
	}{
		{"unsupported", "workspace_archive"},
		{"leading space", " static_script_payload_text"},
		{"trailing space", "static_script_payload_text "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
			cfg.Entries[0].InputClass = ConfiguredStaticScriptLiteralDenyInputClass(tc.inputClass)
			err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
			t.Logf("input class %q error: %v", tc.inputClass, err)
			if err == nil || !strings.Contains(err.Error(), "entries[0].input_class") {
				t.Fatalf("input class %q error = %v, want an entries[0].input_class refusal", tc.inputClass, err)
			}
		})
	}
}

func TestAdmissionPolicyConfigValidateTreatsRegexLikeLiteralAsLiteralConfig(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	cfg.Entries[0].Literal = "^ES_DEMO_LITERAL_MARKER.*$"

	if err := cfg.Validate("admission_policy.configured_static_script_literal_deny"); err != nil {
		t.Fatalf("expected regex-looking configured literal to validate as literal text, got %v", err)
	}
}

func TestAdmissionPolicyConfigValidateRejectsControlCharactersWithoutEchoingValue(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	unsafeLiteral := "ES_PRIVATE_MARKER_WITH_CONTROL\n"
	cfg.Entries[0].Literal = unsafeLiteral

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected configured literal with control character to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("expected literal validation error, got %v", err)
	}
	if strings.Contains(err.Error(), unsafeLiteral) {
		t.Fatalf("configured literal validation error must not echo the literal value")
	}
}

func TestAdmissionPolicyConfigValidateRejectsUnicodeControlAndNonPrintableLiteralsWithoutEchoingValue(t *testing.T) {
	tests := []struct {
		name          string
		unsafeLiteral string
	}{
		{name: "non_ascii_control", unsafeLiteral: "ES_PRIVATE_MARKER_\u0085"},
		{name: "format_invisible", unsafeLiteral: "ES_PRIVATE_MARKER_\u200b"},
		{name: "unassigned_non_printable", unsafeLiteral: "ES_PRIVATE_MARKER_\u0378"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
			cfg.Entries[0].Literal = tt.unsafeLiteral

			err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
			if err == nil {
				t.Fatalf("expected configured literal with non-printable Unicode to fail validation")
			}
			if !strings.Contains(err.Error(), "entries[0].literal") {
				t.Fatalf("expected literal validation error, got %v", err)
			}
			assertConfigValidationErrorOmitsLiteral(t, err, tt.unsafeLiteral)
		})
	}
}

func TestAdmissionPolicyConfigValidateRejectsInvalidUTF8Literal(t *testing.T) {
	cfg := validConfiguredStaticScriptLiteralDenyPolicyConfig()
	unsafeLiteral := string([]byte{0xff})
	cfg.Entries[0].Literal = unsafeLiteral

	err := cfg.Validate("admission_policy.configured_static_script_literal_deny")
	if err == nil {
		t.Fatalf("expected configured literal with invalid UTF-8 to fail validation")
	}
	if !strings.Contains(err.Error(), "entries[0].literal") {
		t.Fatalf("expected literal validation error, got %v", err)
	}
	assertConfigValidationErrorOmitsLiteral(t, err, unsafeLiteral)
}

func assertConfigValidationErrorOmitsLiteral(t *testing.T, err error, unsafeLiteral string) {
	t.Helper()
	if unsafeLiteral != "" && strings.Contains(err.Error(), unsafeLiteral) {
		t.Fatalf("configured literal validation error must not echo the literal value")
	}
}

func TestConfigValidateAllowsNarrowSPIFFEPathPrefixes(t *testing.T) {
	cfg := validTestConfig()
	cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{
		"service/control-plane",
		"service/control-plane/provider",
		"operator/local",
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected narrow SPIFFE path prefixes to validate, got %v", err)
	}
}

func TestConfigValidateRejectsBroadOrMalformedSPIFFEPathPrefixes(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
	}{
		{name: "empty", prefix: ""},
		{name: "whitespace", prefix: " "},
		{name: "root", prefix: "/"},
		{name: "dot", prefix: "."},
		{name: "dotdot", prefix: ".."},
		{name: "single segment service", prefix: "service"},
		{name: "single segment operator", prefix: "operator"},
		{name: "leading slash", prefix: "/service/control-plane"},
		{name: "trailing slash", prefix: "service/control-plane/"},
		{name: "empty middle segment", prefix: "service//control-plane"},
		{name: "dot segment", prefix: "service/./control-plane"},
		{name: "dotdot segment", prefix: "service/../control-plane"},
		{name: "full spiffe uri", prefix: "spiffe://execution.internal/service/control-plane"},
		// Since the shared rule in internal/callerallowlist (PR 27 red-team R6):
		// prefixes no canonical caller path can match.
		{name: "leading whitespace", prefix: " service/control-plane"},
		{name: "space inside a segment", prefix: "service/control plane"},
		{name: "query", prefix: "service/control-plane?x"},
		{name: "percent encoding", prefix: "service/control%2Dplane"},
		{name: "non-ASCII letter", prefix: "service/contröl-plane"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{tt.prefix}

			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected SPIFFE prefix %q to fail validation", tt.prefix)
			}
			if !strings.Contains(err.Error(), "authorization.allowed_spiffe_path_prefixes") {
				t.Fatalf("expected authorization prefix validation error, got %v", err)
			}
		})
	}
}

func TestConfigValidateRequiresExecutionWhenSubmitConfigured(t *testing.T) {
	cfg := validTestConfig()
	cfg.Nomad = NomadConfig{
		BaseURL:          "https://127.0.0.1:4646",
		ServerName:       "server.global.nomad",
		RootCAFile:       "/etc/nomad.d/tls/ca.pem",
		ServerSPKISHA256: testNomadServerSPKISHA256,
		Datacenter:       "dc1",
		TimeoutSeconds:   5,
		TokenFile:        "/tmp/es-nomad/token",
	}
	cfg.Execution = ExecutionConfig{
		StagingRootDir: "/tmp/es-stage",
		ResultsRootDir: "/tmp/es-results",
		BaseImage:      "alpine:3.20",
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatalf("expected submit-configured validation failure")
	}
	if !strings.Contains(err.Error(), "execution.runtime_support_binary") {
		t.Fatalf("expected execution validation error, got %v", err)
	}
}

func TestConfigValidateRefusesNegativeHTTPTimeouts(t *testing.T) {
	fields := []struct {
		name string
		set  func(*Config, int)
	}{
		{"http.read_timeout_seconds", func(c *Config, seconds int) { c.HTTP.ReadTimeoutSeconds = seconds }},
		{"http.write_timeout_seconds", func(c *Config, seconds int) { c.HTTP.WriteTimeoutSeconds = seconds }},
		{"http.shutdown_timeout_seconds", func(c *Config, seconds int) { c.HTTP.ShutdownTimeoutSeconds = seconds }},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			cfg := validTestConfig()
			field.set(&cfg, -1)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), field.name+" must be greater than 0") {
				t.Fatalf("Validate() = %v, want %s must be greater than 0", err, field.name)
			}
		})
	}
}

func TestConfigTimeoutMethodsConvertSecondsToDurations(t *testing.T) {
	cfg := validTestConfig()
	cfg.HTTP.ReadTimeoutSeconds = 5
	cfg.HTTP.WriteTimeoutSeconds = 7
	cfg.HTTP.ShutdownTimeoutSeconds = 11
	if got := cfg.ReadTimeout(); got != 5*time.Second {
		t.Fatalf("ReadTimeout() = %v, want 5s", got)
	}
	if got := cfg.WriteTimeout(); got != 7*time.Second {
		t.Fatalf("WriteTimeout() = %v, want 7s", got)
	}
	if got := cfg.ShutdownTimeout(); got != 11*time.Second {
		t.Fatalf("ShutdownTimeout() = %v, want 11s", got)
	}
}

// When ES submits, the EGS timeout plus the Nomad timeout is at most
// MaxEGSAndNomadTimeoutSeconds: the revocation runbook's two-minute wait
// covers Submit's last trust read and the Nomad request after it
// (es/admission recheckTrustBeforeRegister). A prepare-only ES sends Nomad
// nothing, so its EGS timeout alone is not bounded by this rule.
func TestEGSAndNomadTimeoutsTogetherAreAtMostTheRevocationWaitAllows(t *testing.T) {
	if MaxEGSAndNomadTimeoutSeconds != 60 {
		t.Fatalf("MaxEGSAndNomadTimeoutSeconds = %d; the revocation runbook's two-minute wait is sized for 60", MaxEGSAndNomadTimeoutSeconds)
	}
	const refusalFormat = "dependencies.execution_governance.timeout_seconds plus nomad.timeout_seconds is %d, above the limit of 60: lower one of them"
	refusal := func(sum uint64) string {
		return fmt.Sprintf(refusalFormat, sum)
	}
	for _, pair := range [][2]int{{5, 5}, {1, 59}, {30, 30}, {59, 1}} {
		cfg := validSubmitTestConfig()
		cfg.Dependencies.ExecutionGovernance.TimeoutSeconds, cfg.Nomad.TimeoutSeconds = pair[0], pair[1]
		if err := cfg.Validate(); err != nil {
			t.Fatalf("EGS timeout %d and Nomad timeout %d refused: %v", pair[0], pair[1], err)
		}
	}
	// The last rows are pairs whose int sum wraps around to a negative
	// number (check 01 of the revocation-in-flight repair). A Nomad timeout
	// of math.MaxInt64 seconds would also give the Nomad client no timeout
	// at all: as a time.Duration it is below 0.
	for _, tc := range []struct {
		egs, nomad int
		sum        uint64
	}{
		{30, 31, 61},
		{31, 30, 61},
		{1, 60, 61},
		{60, 1, 61},
		{5, 1 << 31, 2147483653},
		{1 << 31, 5, 2147483653},
		{1, math.MaxInt64, 1 << 63},
		{math.MaxInt64, 1, 1 << 63},
		{5, math.MaxInt64 - 4, 1 << 63},
		{math.MaxInt64 / 2, math.MaxInt64/2 + 2, 1 << 63},
		{1 << 62, 1 << 62, 1 << 63},
		{math.MaxInt64, math.MaxInt64, 1<<64 - 2},
	} {
		cfg := validSubmitTestConfig()
		cfg.Dependencies.ExecutionGovernance.TimeoutSeconds, cfg.Nomad.TimeoutSeconds = tc.egs, tc.nomad
		want := refusal(tc.sum)
		if err := cfg.Validate(); err == nil || err.Error() != want {
			t.Fatalf("EGS timeout %d and Nomad timeout %d: got %v, want %q", tc.egs, tc.nomad, err, want)
		}
	}
	// The same refusal when ES starts from an es.json on disk.
	wraps := validSubmitTestConfig()
	wraps.Dependencies.ExecutionGovernance.TimeoutSeconds, wraps.Nomad.TimeoutSeconds = 1, math.MaxInt64
	raw, err := json.Marshal(wraps)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	wantRefusal := refusal(1 << 63)
	if _, err := Load(configPath); err == nil || err.Error() != wantRefusal {
		t.Fatalf("Load of EGS timeout 1 and Nomad timeout %d: got %v, want %q", math.MaxInt64, err, wantRefusal)
	}
	prepareOnly := validTestConfig()
	if prepareOnly.SubmitConfigured() {
		t.Fatal("control: the base test configuration must not submit")
	}
	prepareOnly.Dependencies.ExecutionGovernance.TimeoutSeconds = 120
	if err := prepareOnly.Validate(); err != nil {
		t.Fatalf("a prepare-only ES with a 120 s EGS timeout refused: %v", err)
	}
}

func TestConfigValidateRefusesTimeoutsAboveOneHour(t *testing.T) {
	const oneHour = 3600
	fields := []struct {
		name string
		set  func(*Config, int)
	}{
		{"http.read_timeout_seconds", func(c *Config, seconds int) { c.HTTP.ReadTimeoutSeconds = seconds }},
		{"http.write_timeout_seconds", func(c *Config, seconds int) { c.HTTP.WriteTimeoutSeconds = seconds }},
		{"http.shutdown_timeout_seconds", func(c *Config, seconds int) { c.HTTP.ShutdownTimeoutSeconds = seconds }},
		{"dependencies.artifact_registry.timeout_seconds", func(c *Config, seconds int) { c.Dependencies.ArtifactRegistry.TimeoutSeconds = seconds }},
		{"dependencies.execution_governance.timeout_seconds", func(c *Config, seconds int) { c.Dependencies.ExecutionGovernance.TimeoutSeconds = seconds }},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			cfg := validTestConfig()
			if cfg.SubmitConfigured() {
				t.Fatal("control: the base configuration must not submit")
			}
			field.set(&cfg, oneHour)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("%s = %d refused: %v", field.name, oneHour, err)
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Load(writeTempConfig(t, string(raw))); err != nil {
				t.Fatalf("Load with %s = %d refused: %v", field.name, oneHour, err)
			}
			for _, seconds := range []int{oneHour + 1, 9300000000} {
				cfg := validTestConfig()
				field.set(&cfg, seconds)
				want := fmt.Sprintf("%s is %d, above the limit of %d: lower it", field.name, seconds, oneHour)
				if err := cfg.Validate(); err == nil || err.Error() != want {
					t.Fatalf("%s = %d: got %v, want %q", field.name, seconds, err, want)
				}
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := Load(writeTempConfig(t, string(raw))); err == nil || err.Error() != want {
					t.Fatalf("Load with %s = %d: got %v, want %q", field.name, seconds, err, want)
				}
			}
		})
	}
}

func TestLoadRefusesEmptyMalformedAndWrongTypeTimeoutFields(t *testing.T) {
	timeoutPaths := []struct {
		name string
		path []string
	}{
		{"http.read_timeout_seconds", []string{"http", "read_timeout_seconds"}},
		{"http.write_timeout_seconds", []string{"http", "write_timeout_seconds"}},
		{"http.shutdown_timeout_seconds", []string{"http", "shutdown_timeout_seconds"}},
		{"dependencies.artifact_registry.timeout_seconds", []string{"dependencies", "artifact_registry", "timeout_seconds"}},
		{"dependencies.execution_governance.timeout_seconds", []string{"dependencies", "execution_governance", "timeout_seconds"}},
	}
	parentAt := func(doc map[string]any, path []string) map[string]any {
		for _, key := range path[:len(path)-1] {
			doc = doc[key].(map[string]any)
		}
		return doc
	}
	for _, field := range timeoutPaths {
		t.Run(field.name, func(t *testing.T) {
			lastKey := field.path[len(field.path)-1]
			for _, tc := range []struct {
				name    string
				change  func(map[string]any)
				want    string
				exactly bool
			}{
				{"missing", func(doc map[string]any) { delete(parentAt(doc, field.path), lastKey) }, field.name + " must be greater than 0", true},
				{"null", func(doc map[string]any) { parentAt(doc, field.path)[lastKey] = nil }, field.name + " must be greater than 0", true},
				{"string", func(doc map[string]any) { parentAt(doc, field.path)[lastKey] = "3600" }, "decode config: json: cannot unmarshal string", false},
				{"fractional number", func(doc map[string]any) { parentAt(doc, field.path)[lastKey] = 3600.5 }, "decode config: json: cannot unmarshal number 3600.5", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var doc map[string]any
					if err := json.Unmarshal([]byte(validTestConfigJSON()), &doc); err != nil {
						t.Fatal(err)
					}
					tc.change(doc)
					raw, err := json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
					_, err = Load(writeTempConfig(t, string(raw)))
					if err == nil {
						t.Fatalf("Load accepted %s %s", field.name, tc.name)
					}
					if tc.exactly && err.Error() != tc.want || !tc.exactly && !strings.HasPrefix(err.Error(), tc.want) {
						t.Fatalf("Load with %s %s: got %v, want %q", field.name, tc.name, err, tc.want)
					}
				})
			}
		})
	}
	t.Run("config document", func(t *testing.T) {
		for _, tc := range []struct{ name, raw string }{
			{"empty", ""},
			{"malformed", validTestConfigJSON()[:len(validTestConfigJSON())-1]},
			{"array", "[]"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := Load(writeTempConfig(t, tc.raw)); err == nil || !strings.HasPrefix(err.Error(), "decode config: ") {
					t.Fatalf("Load of %s config: got %v, want a decode config refusal", tc.name, err)
				}
			})
		}
	})
}

func TestLoadRejectsTrailingDataAfterFirstDocument(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(configPath, []byte(validTestConfigJSON()+"\n{}"), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	_, err := Load(configPath)
	if err == nil {
		t.Fatalf("expected trailing JSON data to be rejected")
	}
	if !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("expected trailing data error, got %v", err)
	}
}

func TestLoadRequiresAConfigPathAndReportsReadErrors(t *testing.T) {
	for _, path := range []string{"", strings.Repeat(" \t", 1)} {
		if _, err := Load(path); err == nil || err.Error() != "config path is required" {
			t.Fatalf("Load(%q) = %v, want config path is required", path, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.HasPrefix(err.Error(), "open config: ") {
		t.Fatalf("Load(missing) = %v, want an open config error", err)
	}
}

func TestWorkloadVaultAuthValidateRejectsUnsupportedMode(t *testing.T) {
	err := WorkloadVaultAuthConfig{DefaultMode: WorkloadVaultAuthMode("other")}.Validate()
	if err == nil {
		t.Fatalf("expected unsupported workload vault auth mode to fail validation")
	}
	if !strings.Contains(err.Error(), "workload_vault_auth.default_mode") {
		t.Fatalf("expected workload vault auth mode validation error, got %v", err)
	}
}

// configCarriedField is a forbidden name that a value of a type may carry, and
// the first place where configFieldsCarried found it.
type configCarriedField struct {
	name  string
	where string
}

// configFieldsCarried answers one question: may a value of value's type carry
// one of names anywhere in it? It returns each such name with the first place
// it is carried, in the order of names.
//
// It reads the whole type, and records too much on purpose:
//   - every field at any depth, exported or not, embedded or not, so a field
//     promoted from an embedded struct counts under its own name;
//   - through pointers, slices, arrays, maps (key and value) and channels;
//   - the name of each named type on the way, so a field of a type named
//     PrivateKey counts, and so does an embedded field;
//   - names compared with case folded and underscores dropped, so
//     vault_token and VAULTTOKEN count as VaultToken.
//
// It cannot see inside an interface or a function. Use configOwnFieldsMissing,
// never this, to ask whether a field is there.
func configFieldsCarried(t testing.TB, value any, names ...string) []configCarriedField {
	t.Helper()
	root := configStructType(t, value)
	where := map[string]string{}
	record := func(name, place string) {
		key := foldConfigFieldName(name)
		if _, ok := where[key]; !ok {
			where[key] = place
		}
	}
	seen := map[reflect.Type]bool{}
	var walk func(typ reflect.Type, place string)
	walk = func(typ reflect.Type, place string) {
		if typ.Name() != "" {
			record(typ.Name(), place+" of type "+typ.String())
		}
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
			walk(typ.Elem(), place+"[elem]")
		case reflect.Map:
			walk(typ.Key(), place+"[key]")
			walk(typ.Elem(), place+"[value]")
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				field := typ.Field(i)
				fieldPlace := place + "." + field.Name
				record(field.Name, fieldPlace)
				walk(field.Type, fieldPlace)
			}
		}
	}
	walk(root, root.String())

	var carried []configCarriedField
	for _, name := range names {
		if place, ok := where[foldConfigFieldName(name)]; ok {
			carried = append(carried, configCarriedField{name: name, where: place})
		}
	}
	return carried
}

// configOwnFieldsMissing answers one question: which of names is not a field
// of value's own struct type? A field counts only when the type itself
// declares it, not embedded, under exactly that name. A field promoted from an
// embedded struct, one at depth, one in another case, or an embedded field of
// a type with that name does not count.
func configOwnFieldsMissing(t testing.TB, value any, names ...string) []string {
	t.Helper()
	root := configStructType(t, value)
	own := map[string]bool{}
	for i := 0; i < root.NumField(); i++ {
		field := root.Field(i)
		if !field.Anonymous {
			own[field.Name] = true
		}
	}
	var missing []string
	for _, name := range names {
		if !own[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// configOwnFieldsBeyond answers one question: which fields does value's own
// struct type declare beyond names? Every field the type declares counts,
// exported or not, blank or not, of any type, in the order declared. An
// embedded field is always beyond names, even when its type has one of those
// names, because configOwnFieldsMissing does not count it as that field. A
// field at depth is not the type's own; configFieldsCarried reads those.
func configOwnFieldsBeyond(t testing.TB, value any, names ...string) []string {
	t.Helper()
	root := configStructType(t, value)
	allowed := map[string]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	var beyond []string
	for i := range root.NumField() {
		field := root.Field(i)
		if field.Anonymous || !allowed[field.Name] {
			beyond = append(beyond, field.Name)
		}
	}
	return beyond
}

// configOwnFieldType is a field of a struct type's own and the type it holds.
type configOwnFieldType struct {
	name string
	typ  string
}

// configOwnFieldsNotStrings answers one question: which of names is a field of
// value's own struct type that does not hold a string? A field counts as in
// configOwnFieldsMissing: the type itself declares it, not embedded, under
// exactly that name. A name the type lacks is not reported here, because
// configOwnFieldsMissing reports it. A field holds a string when its type is
// of kind string, so a named string type such as WorkloadVaultAuthMode does,
// and a pointer, slice, interface, function or struct does not. It returns
// each such field with its type, in the order of names.
func configOwnFieldsNotStrings(t testing.TB, value any, names ...string) []configOwnFieldType {
	t.Helper()
	root := configStructType(t, value)
	own := map[string]reflect.Type{}
	for i := range root.NumField() {
		if field := root.Field(i); !field.Anonymous {
			own[field.Name] = field.Type
		}
	}
	var notStrings []configOwnFieldType
	for _, name := range names {
		if typ, ok := own[name]; ok && typ.Kind() != reflect.String {
			notStrings = append(notStrings, configOwnFieldType{name: name, typ: typ.String()})
		}
	}
	return notStrings
}

func configStructType(t testing.TB, value any) reflect.Type {
	t.Helper()
	typ := reflect.TypeOf(value)
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == nil || typ.Kind() != reflect.Struct {
		t.Fatalf("expected a struct, got %v", typ)
	}
	return typ
}

// foldConfigFieldName drops underscores and maps each letter to the smallest
// letter of its case-folding orbit, so two names fold alike exactly when
// strings.EqualFold holds for them without their underscores.
func foldConfigFieldName(name string) string {
	var folded strings.Builder
	for _, r := range name {
		if r == '_' {
			continue
		}
		smallest := r
		for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
			smallest = min(smallest, other)
		}
		folded.WriteRune(smallest)
	}
	return folded.String()
}

func validTestConfig() Config {
	return Config{
		HTTP: HTTPConfig{
			BindAddress:            "127.0.0.1",
			Port:                   8443,
			ReadTimeoutSeconds:     5,
			WriteTimeoutSeconds:    5,
			ShutdownTimeoutSeconds: 5,
		},
		TLS: TLSConfig{
			CertFile:     "/tmp/es.crt",
			KeyFile:      "/tmp/es.key",
			ClientCAFile: "/tmp/ca.crt",
		},
		Security: SecurityConfig{
			BootstrapIssuerCommonName: "Execution Bootstrap",
		},
		Authorization: AuthorizationConfig{
			AllowedSPIFFEPathPrefixes: []string{"operator/local"},
		},
		Dependencies: DependenciesConfig{
			ArtifactRegistry: validTestDependencyConfig(),
			ExecutionGovernance: DependencyConfig{
				BaseURL:        "https://egs.internal:8443",
				ServerName:     "egs.internal",
				ClientCertFile: "/tmp/es-client.crt",
				ClientKeyFile:  "/tmp/es-client.key",
				RootCAFile:     "/tmp/ca.crt",
				TimeoutSeconds: 5,
			},
		},
		RuntimeConfig: RuntimeConfigConfig{
			WorkloadZoneVaultConfigRef: runtimeconfig.WorkloadZoneVaultConfigRef{
				Digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
		Verification: VerificationConfig{
			TrustModel:              validTestSignerVerifierConfig(),
			Provenance:              validTestSignerVerifierConfig(),
			DerivationAttestation:   validTestSignerVerifierConfig(),
			WorkloadIdentityBinding: validTestSignerVerifierConfig(),
		},
		WorkloadVaultAuth: WorkloadVaultAuthConfig{
			DefaultMode: WorkloadVaultAuthModeVaultIdentityJWT,
		},
	}
}

func validTestConfigJSON() string {
	return `{
  "http": {
    "bind_address": "127.0.0.1",
    "port": 8443,
    "read_timeout_seconds": 5,
    "write_timeout_seconds": 5,
    "shutdown_timeout_seconds": 5
  },
  "tls": {
    "cert_file": "/tmp/es.crt",
    "key_file": "/tmp/es.key",
    "client_ca_file": "/tmp/ca.crt"
  },
  "security": {
    "bootstrap_issuer_common_name": "Execution Bootstrap"
  },
  "authorization": {
    "allowed_spiffe_path_prefixes": ["operator/local"]
  },
  "dependencies": {
    "artifact_registry": {
      "base_url": "https://ars.internal:8443",
      "server_name": "ars.internal",
      "client_cert_file": "/tmp/es-client.crt",
      "client_key_file": "/tmp/es-client.key",
      "root_ca_file": "/tmp/ca.crt",
      "timeout_seconds": 5
    },
    "execution_governance": {
      "base_url": "https://egs.internal:8443",
      "server_name": "egs.internal",
      "client_cert_file": "/tmp/es-client.crt",
      "client_key_file": "/tmp/es-client.key",
      "root_ca_file": "/tmp/ca.crt",
      "timeout_seconds": 5
    }
  },
  "runtime_config": {
    "workload_zone_vault_config_ref": {
      "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  },
  "verification": {
    "trust_model": {
      "algorithm": "ed25519",
      "key_id": "test-key",
      "public_key_hex": "` + testVerificationPublicKeyHex + `"
    },
    "provenance": {
      "algorithm": "ed25519",
      "key_id": "test-key",
      "public_key_hex": "` + testVerificationPublicKeyHex + `"
    },
    "derivation_attestation": {
      "algorithm": "ed25519",
      "key_id": "test-key",
      "public_key_hex": "` + testVerificationPublicKeyHex + `"
    },
    "workload_identity_binding": {
      "algorithm": "ed25519",
      "key_id": "test-key",
      "public_key_hex": "` + testVerificationPublicKeyHex + `"
    }
  },
  "workload_vault_auth": {
    "default_mode": "vault_identity_jwt"
  }
}`
}

func validTestDependencyConfig() DependencyConfig {
	return DependencyConfig{
		BaseURL:        "https://ars.internal:8443",
		ServerName:     "ars.internal",
		ClientCertFile: "/tmp/es-client.crt",
		ClientKeyFile:  "/tmp/es-client.key",
		RootCAFile:     "/tmp/ca.crt",
		TimeoutSeconds: 5,
	}
}

func validTestSignerVerifierConfig() SignerVerifierConfig {
	return SignerVerifierConfig{
		Algorithm:    "ed25519",
		KeyID:        "test-key",
		PublicKeyHex: testVerificationPublicKeyHex,
	}
}

func validConfiguredStaticScriptLiteralDenyPolicyConfig() ConfiguredStaticScriptLiteralDenyPolicyConfig {
	return ConfiguredStaticScriptLiteralDenyPolicyConfig{
		Mode: ConfiguredStaticScriptLiteralDenyModeEnforce,
		Entries: []ConfiguredStaticScriptLiteralDenyEntryConfig{
			{
				ID:         "demo-marker",
				InputClass: ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
				Literal:    "ES_DEMO_LITERAL_MARKER",
			},
		},
	}
}

func validSubmitTestConfig() Config {
	cfg := validTestConfig()
	cfg.Nomad = NomadConfig{
		BaseURL:          "https://127.0.0.1:4646",
		ServerName:       "server.global.nomad",
		RootCAFile:       "/etc/nomad.d/tls/ca.pem",
		ServerSPKISHA256: testNomadServerSPKISHA256,
		Datacenter:       "dc1",
		TimeoutSeconds:   5,
		TokenFile:        "/external/private/nomad-acl/es-token",
	}
	cfg.Execution = ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RetainedResultAuth:         RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/external/private/retained-result-auth/key"},
	}
	return cfg
}

const testNomadServerSPKISHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ES reaches Nomad only over HTTPS on a loopback IP literal, verifies the
// configured server name against the configured CA, and pins the server key.
func TestNomadConfigRequiresHTTPSOnLoopbackWithAPinnedServerKey(t *testing.T) {
	if err := validSubmitTestConfig().Validate(); err != nil {
		t.Fatalf("valid submit configuration rejected: %v", err)
	}
	for _, accepted := range []string{"https://127.0.0.1:4646", "https://127.0.0.1:4646/", "https://[::1]:4646", "https://127.0.0.2:18646"} {
		cfg := validSubmitTestConfig()
		cfg.Nomad.BaseURL = accepted
		if err := cfg.Validate(); err != nil {
			t.Fatalf("nomad.base_url %q rejected: %v", accepted, err)
		}
	}
	longServerName := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61)}, ".")
	for _, name := range []string{
		"server.global.nomad", "nomad1.example", "nomad-node.example", longServerName,
		"a", "z", "0", "9", "a0.z9", "0a.9z", "a-0.z-9",
	} {
		cfg := validSubmitTestConfig()
		cfg.Nomad.ServerName = name
		if err := cfg.Validate(); err != nil {
			t.Fatalf("nomad.server_name %q rejected: %v", name, err)
		}
	}
	for _, test := range []struct {
		name   string
		edit   func(*NomadConfig)
		reason string
	}{
		{"no base URL", func(c *NomadConfig) { c.BaseURL = "" }, "nomad.base_url is required"},
		{"plain http", func(c *NomadConfig) { c.BaseURL = "http://127.0.0.1:4646" }, "nomad.base_url"},
		{"host name", func(c *NomadConfig) { c.BaseURL = "https://localhost:4646" }, "nomad.base_url"},
		{"server name as host", func(c *NomadConfig) { c.BaseURL = "https://server.global.nomad:4646" }, "nomad.base_url"},
		{"non-loopback address", func(c *NomadConfig) { c.BaseURL = "https://192.0.2.10:4646" }, "nomad.base_url"},
		{"unspecified address", func(c *NomadConfig) { c.BaseURL = "https://0.0.0.0:4646" }, "nomad.base_url"},
		{"no port", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1" }, "nomad.base_url"},
		{"port zero", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:0" }, "nomad.base_url"},
		{"port with leading zero", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:04646" }, "nomad.base_url"},
		{"port above range", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:65536" }, "nomad.base_url"},
		{"empty query marker", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:4646/?" }, "nomad.base_url"},
		{"path", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:4646/nomad" }, "nomad.base_url"},
		{"query", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:4646/?region=global" }, "nomad.base_url"},
		{"fragment", func(c *NomadConfig) { c.BaseURL = "https://127.0.0.1:4646#x" }, "nomad.base_url"},
		{"user", func(c *NomadConfig) { c.BaseURL = "https://user@127.0.0.1:4646" }, "nomad.base_url"},
		{"zoned address", func(c *NomadConfig) { c.BaseURL = "https://[fe80::1%25lo]:4646" }, "nomad.base_url"},
		{"zoned loopback address", func(c *NomadConfig) { c.BaseURL = "https://[::1%25lo]:4646" }, "nomad.base_url"},
		{"non-canonical IPv6 address", func(c *NomadConfig) { c.BaseURL = "https://[0:0:0:0:0:0:0:1]:4646" }, "nomad.base_url"},
		{"no server name", func(c *NomadConfig) { c.ServerName = "" }, "nomad.server_name"},
		{"server name is an IP", func(c *NomadConfig) { c.ServerName = "127.0.0.1" }, "nomad.server_name"},
		{"upper-case server name", func(c *NomadConfig) { c.ServerName = "Server.Global.Nomad" }, "nomad.server_name"},
		{"server name with space", func(c *NomadConfig) { c.ServerName = "server.global.nomad " }, "nomad.server_name"},
		{"server name with empty label", func(c *NomadConfig) { c.ServerName = "server..nomad" }, "nomad.server_name"},
		{"server name label starts with hyphen", func(c *NomadConfig) { c.ServerName = "-server.global.nomad" }, "nomad.server_name"},
		{"server name label ends with hyphen", func(c *NomadConfig) { c.ServerName = "nomad-.example" }, "nomad.server_name"},
		{"server name label too long", func(c *NomadConfig) { c.ServerName = strings.Repeat("a", 64) + ".example" }, "nomad.server_name"},
		{"server name with brace", func(c *NomadConfig) { c.ServerName = "server{global.nomad" }, "nomad.server_name"},
		{"server name with underscore", func(c *NomadConfig) { c.ServerName = "server_global.nomad" }, "nomad.server_name"},
		{"server name with colon", func(c *NomadConfig) { c.ServerName = "server:global.nomad" }, "nomad.server_name"},
		{"server name with slash", func(c *NomadConfig) { c.ServerName = "server/global.nomad" }, "nomad.server_name"},
		{"server name with tilde", func(c *NomadConfig) { c.ServerName = "server~global.nomad" }, "nomad.server_name"},
		{"server name with non-ASCII letter", func(c *NomadConfig) { c.ServerName = "server.global.nomäd" }, "nomad.server_name"},
		{"server name too long", func(c *NomadConfig) {
			c.ServerName = strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 62)}, ".")
		}, "nomad.server_name"},
		{"no root CA file", func(c *NomadConfig) { c.RootCAFile = "" }, "nomad.root_ca_file"},
		{"relative root CA file", func(c *NomadConfig) { c.RootCAFile = "tls/ca.pem" }, "nomad.root_ca_file"},
		{"unclean root CA file", func(c *NomadConfig) { c.RootCAFile = "/etc/nomad.d/tls/../ca.pem" }, "nomad.root_ca_file"},
		{"root CA file with trailing space", func(c *NomadConfig) { c.RootCAFile = "/etc/nomad.d/tls/ca.pem " }, "nomad.root_ca_file"},
		{"root CA file with NUL", func(c *NomadConfig) { c.RootCAFile = "/etc/nomad.d/tls/ca.pem\x00" }, "nomad.root_ca_file"},
		{"empty datacenter", func(c *NomadConfig) { c.Datacenter = "" }, "nomad.datacenter is required"},
		{"space datacenter", func(c *NomadConfig) { c.Datacenter = " " }, "nomad.datacenter is required"},
		{"zero timeout", func(c *NomadConfig) { c.TimeoutSeconds = 0 }, "nomad.timeout_seconds must be greater than 0"},
		{"negative timeout", func(c *NomadConfig) { c.TimeoutSeconds = -1 }, "nomad.timeout_seconds must be greater than 0"},
		{"no pin", func(c *NomadConfig) { c.ServerSPKISHA256 = "" }, "nomad.server_spki_sha256"},
		{"short pin", func(c *NomadConfig) { c.ServerSPKISHA256 = testNomadServerSPKISHA256[:62] }, "nomad.server_spki_sha256"},
		{"long pin", func(c *NomadConfig) { c.ServerSPKISHA256 = strings.Repeat("a", 65) }, "nomad.server_spki_sha256"},
		{"non-hex letter pin", func(c *NomadConfig) { c.ServerSPKISHA256 = strings.Repeat("g", 64) }, "nomad.server_spki_sha256"},
		{"dot pin", func(c *NomadConfig) { c.ServerSPKISHA256 = strings.Repeat(".", 64) }, "nomad.server_spki_sha256"},
		{"colon pin", func(c *NomadConfig) { c.ServerSPKISHA256 = strings.Repeat(":", 64) }, "nomad.server_spki_sha256"},
		{"upper-case pin", func(c *NomadConfig) { c.ServerSPKISHA256 = strings.ToUpper(testNomadServerSPKISHA256) }, "nomad.server_spki_sha256"},
		{"pin with prefix", func(c *NomadConfig) { c.ServerSPKISHA256 = "sha256:" + testNomadServerSPKISHA256[7:] }, "nomad.server_spki_sha256"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := validSubmitTestConfig()
			test.edit(&cfg.Nomad)
			err := cfg.Validate()
			t.Logf("%s error: %v", test.name, err)
			if err == nil || !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("configuration accepted or misreported: %v", err)
			}
		})
	}
}

func TestNomadTLSFieldsAloneMakeSubmitConfigured(t *testing.T) {
	for name, edit := range map[string]func(*NomadConfig){
		"server_name":        func(c *NomadConfig) { c.ServerName = "server.global.nomad" },
		"root_ca_file":       func(c *NomadConfig) { c.RootCAFile = "/etc/nomad.d/tls/ca.pem" },
		"server_spki_sha256": func(c *NomadConfig) { c.ServerSPKISHA256 = testNomadServerSPKISHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validTestConfig()
			edit(&cfg.Nomad)
			if !cfg.SubmitConfigured() {
				t.Fatalf("nomad.%s alone did not make the configuration submit-configured", name)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("a lone nomad.%s passed validation without the rest of the submit configuration", name)
			}
		})
	}
}

func TestEverySubmitSettingAloneMakesSubmitConfigured(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"nomad.base_url":                           func(c *Config) { c.Nomad.BaseURL = "https://127.0.0.1:4646" },
		"nomad.datacenter":                         func(c *Config) { c.Nomad.Datacenter = "dc1" },
		"nomad.timeout_seconds":                    func(c *Config) { c.Nomad.TimeoutSeconds = 5 },
		"execution.staging_root_dir":               func(c *Config) { c.Execution.StagingRootDir = "/tmp/es-stage" },
		"execution.results_root_dir":               func(c *Config) { c.Execution.ResultsRootDir = "/tmp/es-results" },
		"execution.base_image":                     func(c *Config) { c.Execution.BaseImage = "alpine:3.20" },
		"execution.runtime_support_binary":         func(c *Config) { c.Execution.RuntimeSupportBinary = "/usr/local/bin/es-runtime-support" },
		"execution.spire_workload_api_socket_path": func(c *Config) { c.Execution.SPIREWorkloadAPISocketPath = "/run/spire/sockets/agent.sock" },
		"execution.runtime_profiles.control_plane_normal_shell.enabled": func(c *Config) {
			c.Execution.RuntimeProfiles.ControlPlaneNormalShell.Enabled = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validTestConfig()
			edit(&cfg)
			if !cfg.SubmitConfigured() {
				t.Fatalf("%s alone did not make the configuration submit-configured", name)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("a lone %s passed validation without the rest of the submit configuration", name)
			}
		})
	}
}

func TestNomadTokenFileIsRequiredWhenSubmitIsConfigured(t *testing.T) {
	cfg := validSubmitTestConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid submit configuration rejected: %v", err)
	}
	cfg.Nomad.TokenFile = ""
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "nomad.token_file must be a clean absolute path") {
		t.Fatalf("submit configuration without nomad.token_file was not refused: %v", err)
	}
}

func TestNomadTokenFileAloneMakesSubmitConfigured(t *testing.T) {
	cfg := validTestConfig()
	if cfg.SubmitConfigured() {
		t.Fatal("prepare-only base configuration unexpectedly submit-configured")
	}
	cfg.Nomad.TokenFile = "/external/private/nomad-acl/es-token"
	if !cfg.SubmitConfigured() {
		t.Fatal("nomad.token_file alone did not make the configuration submit-configured")
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a lone nomad.token_file passed validation without the rest of the submit configuration")
	}
}

// These fields are for submit only. ES refuses to start when submit is not
// configured and one of them is set, rather than starting with submit off and
// saying nothing. None of them makes submit configured by itself.
func TestConfigValidateRefusesSubmitOnlyFieldsWhenSubmitIsNotConfigured(t *testing.T) {
	const refusalSuffix = " is set, but submit is not configured: configure submit, or remove the field"
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want bool
	}{
		{"execution.retained_result_auth.store_id", func(c *Config) { c.Execution.RetainedResultAuth.StoreID = "test_store" }, true},
		{"execution.retained_result_auth.store_id", func(c *Config) { c.Execution.RetainedResultAuth.StoreID = " " }, true},
		{"execution.retained_result_auth.key_id", func(c *Config) { c.Execution.RetainedResultAuth.KeyID = "test_key" }, true},
		{"execution.retained_result_auth.key_id", func(c *Config) { c.Execution.RetainedResultAuth.KeyID = " " }, true},
		{"execution.retained_result_auth.key_file", func(c *Config) { c.Execution.RetainedResultAuth.KeyFile = "/external/private/retained-result-auth/key" }, true},
		{"execution.retained_result_auth.key_file", func(c *Config) { c.Execution.RetainedResultAuth.KeyFile = " " }, true},
		{"execution.runtime_identity_tmpfs_size", func(c *Config) { c.Execution.RuntimeIdentityTmpfsSize = 2 << 20 }, true},
		{"prepare-only without them", func(c *Config) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			if cfg.SubmitConfigured() {
				t.Fatal("control: the base test configuration must not submit")
			}
			tc.edit(&cfg)
			if cfg.SubmitConfigured() {
				t.Fatalf("setting %s made the configuration submit-configured", tc.name)
			}
			err := cfg.Validate()
			if !tc.want {
				if err != nil {
					t.Fatalf("prepare-only configuration without submit-only fields refused: %v", err)
				}
				return
			}
			want := tc.name + refusalSuffix
			if err == nil || err.Error() != want {
				t.Fatalf("Validate = %v, want %q", err, want)
			}
		})
	}
}

func TestConfigLoadHandlesEmptyMalformedAndWrongTypeSubmitOnlyFields(t *testing.T) {
	loadWithExecution := func(t *testing.T, execution string) (Config, error) {
		t.Helper()
		document := strings.Replace(validTestConfigJSON(), `"workload_vault_auth": {`, `"execution": `+execution+`, "workload_vault_auth": {`, 1)
		if document == validTestConfigJSON() {
			t.Fatal("control: could not add execution to the test config")
		}
		path := filepath.Join(t.TempDir(), "es.json")
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}

	cfg, err := loadWithExecution(t, `{"retained_result_auth":{"store_id":"","key_id":"","key_file":""},"runtime_identity_tmpfs_size":0}`)
	if err != nil {
		t.Fatalf("empty submit-only fields refused: %v", err)
	}
	if cfg.SubmitConfigured() {
		t.Fatal("empty submit-only fields made the configuration submit-configured")
	}

	if _, err := loadWithExecution(t, `{"retained_result_auth":`); err == nil || !strings.HasPrefix(err.Error(), "decode config: ") {
		t.Fatalf("malformed execution config: got %v, want a decode error", err)
	}
	for _, tc := range []struct {
		name      string
		execution string
	}{
		{"store_id as number", `{"retained_result_auth":{"store_id":7}}`},
		{"key_id as list", `{"retained_result_auth":{"key_id":["test_key"]}}`},
		{"key_file as object", `{"retained_result_auth":{"key_file":{"path":"/external/private/key"}}}`},
		{"runtime_identity_tmpfs_size as string", `{"runtime_identity_tmpfs_size":"1024"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadWithExecution(t, tc.execution); err == nil || !strings.HasPrefix(err.Error(), "decode config: ") {
				t.Fatalf("Load = %v, want a decode error", err)
			}
		})
	}
}

func TestNomadTokenFileMustBeACleanAbsolutePathWithANonRootParent(t *testing.T) {
	for _, path := range []string{
		"relative/token",
		"/external/private/nomad-acl/../es-token",
		"/external/private/nomad-acl//es-token",
		"/external/private/nomad-acl/es-token/",
		" /external/private/nomad-acl/es-token",
		"/external/private/nomad-acl/es-token ",
		"/external/private/nomad-acl/es-\x00token",
		"/es-token",
		"/",
	} {
		t.Run(path, func(t *testing.T) {
			cfg := validSubmitTestConfig()
			cfg.Nomad.TokenFile = path
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "nomad.token_file") {
				t.Fatalf("unsafe nomad.token_file %q accepted or misreported: %v", path, err)
			}
		})
	}
}

func TestNomadTokenFileMustDifferFromTheResultKey(t *testing.T) {
	cfg := validSubmitTestConfig()
	cfg.Nomad.TokenFile = cfg.Execution.RetainedResultAuth.KeyFile
	if err := cfg.Validate(); err == nil || err.Error() != "nomad.token_file must differ from execution.retained_result_auth.key_file" {
		t.Fatalf("one file for the token and the key: %v", err)
	}
}

// SPIRE-DIR-PLACEMENT: one check keeps every path ES trusts out of the
// folders that runs can reach, and those folders out of it.
func TestTrustedPathsMustStayOutsideTheFoldersRunsReach(t *testing.T) {
	set := map[string]func(*Config, string){
		"tls.cert_file":      func(c *Config, v string) { c.TLS.CertFile = v },
		"tls.key_file":       func(c *Config, v string) { c.TLS.KeyFile = v },
		"tls.client_ca_file": func(c *Config, v string) { c.TLS.ClientCAFile = v },
		"dependencies.artifact_registry.client_cert_file":    func(c *Config, v string) { c.Dependencies.ArtifactRegistry.ClientCertFile = v },
		"dependencies.artifact_registry.client_key_file":     func(c *Config, v string) { c.Dependencies.ArtifactRegistry.ClientKeyFile = v },
		"dependencies.artifact_registry.root_ca_file":        func(c *Config, v string) { c.Dependencies.ArtifactRegistry.RootCAFile = v },
		"dependencies.execution_governance.client_cert_file": func(c *Config, v string) { c.Dependencies.ExecutionGovernance.ClientCertFile = v },
		"dependencies.execution_governance.client_key_file":  func(c *Config, v string) { c.Dependencies.ExecutionGovernance.ClientKeyFile = v },
		"dependencies.execution_governance.root_ca_file":     func(c *Config, v string) { c.Dependencies.ExecutionGovernance.RootCAFile = v },
		"nomad.root_ca_file":                                 func(c *Config, v string) { c.Nomad.RootCAFile = v },
		"nomad.token_file":                                   func(c *Config, v string) { c.Nomad.TokenFile = v },
		"execution.retained_result_auth.key_file":            func(c *Config, v string) { c.Execution.RetainedResultAuth.KeyFile = v },
		"execution.runtime_support_binary":                   func(c *Config, v string) { c.Execution.RuntimeSupportBinary = v },
		"state.dir":                                          func(c *Config, v string) { c.State.Dir = v },
		"environment variable SSL_CERT_FILE":                 func(c *Config, v string) { c.SystemCABundleFile = v },
	}
	base := validSubmitTestConfig()
	base.SystemCABundleFile = "/srv/es-own/ca.pem"
	names := map[string]bool{"state.dir": true}
	for _, path := range base.TrustedPaths() {
		if !path.MadeAtStart {
			names[path.Name] = true
		}
	}
	for name := range names {
		if set[name] == nil {
			t.Errorf("no case for %s", name)
		}
	}
	for name, setPath := range set {
		if !names[name] {
			t.Errorf("%s is not a trusted path", name)
		}
		control := validSubmitTestConfig()
		setPath(&control, "/srv/es-own/path")
		if err := control.Validate(); err != nil {
			t.Errorf("control: %s outside every folder runs reach: %v", name, err)
		}
		for _, folder := range []struct{ name, path string }{
			{"execution.staging_root_dir", "/srv/reached/es-stage"},
			{"execution.results_root_dir", "/srv/reached/es-results"},
			{"the folder of execution.spire_workload_api_socket_path", "/srv/reached/sockets"},
		} {
			want := name + " must be outside " + folder.name + ", and " + folder.name + " outside it: runs can reach that folder"
			for _, path := range []string{folder.path + "/own/path", folder.path, "/srv/reached"} {
				cfg := validSubmitTestConfig()
				switch folder.name {
				case "execution.staging_root_dir":
					cfg.Execution.StagingRootDir = folder.path
				case "execution.results_root_dir":
					cfg.Execution.ResultsRootDir = folder.path
				default:
					cfg.Execution.SPIREWorkloadAPISocketPath = folder.path + "/agent.sock"
				}
				setPath(&cfg, path)
				if err := cfg.Validate(); err == nil || err.Error() != want {
					t.Errorf("%s at %s, %s at %s: %v, want %q", name, path, folder.name, folder.path, err, want)
				}
			}
		}
	}
	// Without Submit no run reaches anything.
	prepareOnly := validTestConfig()
	prepareOnly.State.Dir = "/srv/reached"
	if err := prepareOnly.Validate(); err != nil {
		t.Errorf("control: a config without Submit: %v", err)
	}
}

// security.namespace_issuers binds caller namespaces to client CAs; ES
// refuses at startup any list the shared caller authentication rule refuses,
// and names the entry.
func TestSecurityNamespaceIssuersAreCheckedAtStartup(t *testing.T) {
	digestA := strings.Repeat("ab", 32)
	digestB := strings.Repeat("cd", 32)
	cfg := validTestConfig()
	cfg.Security.NamespaceIssuers = []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}}
	path := filepath.Join(t.TempDir(), "es.json")
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"namespace_issuers":[{"path_prefix":"user","issuer_certificate_sha256":"`+digestA+`"}]`) {
		t.Fatalf("security.namespace_issuers is not spelled as documented: %s", encoded)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load refuses a valid namespace_issuers list: %v", err)
	}
	issuers, err := loaded.Security.ParsedNamespaceIssuers()
	if err != nil || len(issuers) != 1 || issuers[0].PathPrefix() != "user" || issuers[0].CASHA256() != digestA {
		t.Fatalf("ParsedNamespaceIssuers = %v, %v", issuers, err)
	}

	cfg.Security.NamespaceIssuers = nil
	if issuers, err := cfg.Security.ParsedNamespaceIssuers(); err != nil || len(issuers) != 0 {
		t.Fatalf("no namespace_issuers: %v, %v", issuers, err)
	}

	for _, tc := range []struct {
		name    string
		entries []callerauth.NamespaceIssuerConfig
		want    string
	}{
		{"empty path", []callerauth.NamespaceIssuerConfig{{PathPrefix: "", IssuerCertificateSHA256: digestA}}, "security.namespace_issuers[0]: path_prefix"},
		{"leading slash", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}, {PathPrefix: "/operator", IssuerCertificateSHA256: digestB}}, "security.namespace_issuers[1]: path_prefix"},
		{"upper-case digest", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: strings.ToUpper(digestA)}}, "security.namespace_issuers[0]: issuer_certificate_sha256"},
		{"short digest", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA[:62]}}, "security.namespace_issuers[0]: issuer_certificate_sha256"},
		{"one CA for two namespaces", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}, {PathPrefix: "operator", IssuerCertificateSHA256: digestA}}, "security.namespace_issuers: entries 0 and 1 bind the same CA"},
		{"nested namespaces", []callerauth.NamespaceIssuerConfig{{PathPrefix: "user", IssuerCertificateSHA256: digestA}, {PathPrefix: "user/team", IssuerCertificateSHA256: digestB}}, "security.namespace_issuers: entries 0 and 1 bind overlapping namespaces"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.Security.NamespaceIssuers = tc.entries
			err := cfg.Validate()
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error starting %q", err, tc.want)
			}
		})
	}

	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatal(err)
	}
	raw["security"].(map[string]any)["namespace_issuers"] = []any{map[string]any{"path_prefix": "user", "issuer_certificate_sha256": digestA, "issuer": "x"}}
	extra, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, extra, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), `unknown field "issuer"`) {
		t.Fatalf("Load accepts an unknown field in a namespace_issuers entry: %v", err)
	}
}

// testVerificationPublicKeyHex is a key generated for this test run. A
// placeholder such as 32 zero bytes is not a key: it is a point of small
// order, for which anyone can sign, and ES refuses it (contracts.md, section
// 3B).
var testVerificationPublicKeyHex = func() string {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(public)
}()

// state.dir is optional when the config is loaded, and ES refuses to start
// without it (admission.NewService). When it is given, it is an absolute,
// clean path, neither inside nor around an execution root.
func TestStateDirIsOptionalAndOutsideTheExecutionRoots(t *testing.T) {
	if err := validTestConfig().Validate(); err != nil {
		t.Fatalf("a config without state.dir: %v", err)
	}
	// The values come as es.json gives them.
	withState := func(t *testing.T, cfg Config, state string) Config {
		t.Helper()
		if err := json.Unmarshal([]byte(state), &cfg.State); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for _, state := range []string{`{"dir": "relative/es-state"}`, `{"dir": " /abs/path/es-state"}`, `{"dir": "/abs/path/es-state/"}`,
		`{"dir": "/abs/path/./es-state"}`, `{"dir": "/abs/path/../es-state"}`} {
		if err := withState(t, validTestConfig(), state).Validate(); err == nil || !strings.Contains(err.Error(), "state.dir must be an absolute path") {
			t.Fatalf("state %s: %v", state, err)
		}
	}
	// RT3-N2 (red-team 03 of ES #160): a NUL character, which no path on
	// the host can hold, is refused at load, in a path that is otherwise
	// absolute and clean too.
	for _, state := range []string{`{"dir": "/abs/path/es-state\u0000"}`, `{"dir": "/abs/\u0000/es-state"}`} {
		if err := withState(t, validTestConfig(), state).Validate(); err == nil || err.Error() != "state.dir must not contain a NUL character" {
			t.Fatalf("state %s: %v", state, err)
		}
	}
	// RT4-N2 (red-team 04 of ES #160): a control character is refused too,
	// a line break above all, which would end the launcher's mount line
	// (scripts/05_start_es.sh); a space or a colon is not one. Check 07 of
	// ES #160: the C1 controls, U+0080 to U+009F, are control characters
	// too.
	for _, state := range []string{`{"dir": "/abs/path/es-state\n"}`, `{"dir": "/abs/path/es\tstate"}`, `{"dir": "/abs/path/es-state\r"}`,
		`{"dir": "/abs/\u001b/es-state"}`, `{"dir": "/abs/path/es-state\u007f"}`, `{"dir": "/abs/\u0001/es-state"}`, `{"dir": "/abs/\u001f/es-state"}`,
		`{"dir": "/abs/path/es-state\u0085"}`, `{"dir": "/abs/\u0080/es-state"}`, `{"dir": "/abs/\u009f/es-state"}`} {
		if err := withState(t, validTestConfig(), state).Validate(); err == nil || err.Error() != "state.dir must not contain a control character, such as a line break or a tab" {
			t.Fatalf("state %s: %v", state, err)
		}
	}
	// RT5-N1 (red-team 05 of ES #160): encoding/json reads bytes that are
	// not UTF-8, and an escaped lone surrogate, as U+FFFD, which is refused,
	// written as itself too; a pair of surrogates is one valid character.
	for _, state := range []string{`{"dir": "/abs/path/es-\udc80"}`, `{"dir": "/abs/path/es-\ud800"}`, "{\"dir\": \"/abs/path/es-\xff\"}",
		"{\"dir\": \"/abs/\x80/es-state\"}", `{"dir": "/abs/path/es-\ufffd"}`} {
		if err := withState(t, validTestConfig(), state).Validate(); err == nil || err.Error() != "state.dir must be valid UTF-8 and must not contain U+FFFD" {
			t.Fatalf("state %q: %v", state, err)
		}
	}
	for _, state := range []string{`{"dir": "/abs/path/es-state "}`, `{"dir": "/abs/path/es:state"}`, `{"dir": "/abs/path/\u00fc-state"}`, `{"dir": "/abs/path/es-\ud83d\ude00"}`} {
		if err := withState(t, validTestConfig(), state).Validate(); err != nil {
			t.Fatalf("state %s: %v", state, err)
		}
	}
	data, err := os.ReadFile(testutil.Path(filepath.Join(".examples", "config", "es.json")))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if data, err = json.Marshal(testutil.WithFreshSigningKeys(t, doc)); err != nil {
		t.Fatal(err)
	}
	var submit Config
	if err := json.Unmarshal(data, &submit); err != nil {
		t.Fatal(err)
	}
	if !submit.SubmitConfigured() || submit.State.Dir != "/abs/path/es-state" || submit.Validate() != nil {
		t.Fatalf("control: the example is not a valid Submit config with state.dir: %q %v", submit.State.Dir, submit.Validate())
	}
	for _, state := range []string{`{"dir": "/abs/path/es-staging"}`, `{"dir": "/abs/path/es-staging/state"}`, `{"dir": "/abs/path/es-results/state"}`,
		`{"dir": "/abs/path"}`, `{"dir": "/"}`} {
		if err := withState(t, submit, state).Validate(); err == nil || !strings.Contains(err.Error(), "state.dir must be outside execution.") {
			t.Fatalf("state %s with the execution roots: %v", state, err)
		}
	}
	paddedRoots := submit
	paddedRoots.Execution.StagingRootDir = " /abs/path/es-staging "
	paddedRoots.Execution.ResultsRootDir = " /abs/path/es-results "
	for _, state := range []string{`{"dir": "/abs/path/es-staging/state"}`, `{"dir": "/abs/path/es-results/state"}`} {
		if err := withState(t, paddedRoots, state).Validate(); err == nil || !strings.Contains(err.Error(), "state.dir must be outside execution.") {
			t.Fatalf("state %s with padded execution roots: %v", state, err)
		}
	}
	if err := withState(t, submit, `{"dir": "/abs/path/es-staging-state"}`).Validate(); err != nil {
		t.Fatalf("control: a sibling whose name starts with a root's name: %v", err)
	}
}

func TestConfigValidateChecksEveryVerificationSigner(t *testing.T) {
	groups := []struct {
		name  string
		group func(*Config) *SignerVerifierConfig
	}{
		{"verification.trust_model", func(c *Config) *SignerVerifierConfig { return &c.Verification.TrustModel }},
		{"verification.provenance", func(c *Config) *SignerVerifierConfig { return &c.Verification.Provenance }},
		{"verification.derivation_attestation", func(c *Config) *SignerVerifierConfig { return &c.Verification.DerivationAttestation }},
		{"verification.workload_identity_binding", func(c *Config) *SignerVerifierConfig { return &c.Verification.WorkloadIdentityBinding }},
	}
	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) {
			cfg := validTestConfig()
			g.group(&cfg).PublicKeyHex = "00"
			err := cfg.Validate()
			want := g.name + ".public_key_hex must be a 32-byte Ed25519 public key"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Validate() = %v, want %q", err, want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		want string
		edit func(*SignerVerifierConfig)
	}{
		{"unsupported algorithm", "verification.provenance.algorithm must be ed25519", func(s *SignerVerifierConfig) { s.Algorithm = "rsa" }},
		{"upper-case algorithm", "verification.provenance.algorithm must be ed25519", func(s *SignerVerifierConfig) { s.Algorithm = "ED25519" }},
		{"missing key ID", "verification.provenance.key_id is required", func(s *SignerVerifierConfig) { s.KeyID = "" }},
		{"missing public key", "verification.provenance.public_key_hex is required", func(s *SignerVerifierConfig) { s.PublicKeyHex = "" }},
		{"invalid hex public key", "verification.provenance.public_key_hex must be valid hex", func(s *SignerVerifierConfig) { s.PublicKeyHex = "zz" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.edit(&cfg.Verification.Provenance)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("padded signer fields accepted", func(t *testing.T) {
		cfg := validTestConfig()
		cfg.Verification.Provenance.Algorithm = " ed25519 "
		cfg.Verification.Provenance.KeyID = " test-key "
		cfg.Verification.Provenance.PublicKeyHex = " " + testVerificationPublicKeyHex + "\n"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("padded verification.provenance refused: %v", err)
		}
	})
}

func TestSignerVerifierConfigValidateRejectsWrongPublicKeyLength(t *testing.T) {
	const field = "verification.provenance"
	const wantErr = field + ".public_key_hex must be a 32-byte Ed25519 public key"

	control := validTestSignerVerifierConfig()
	if err := control.Validate(field); err != nil {
		t.Fatalf("control: valid signer verifier config rejected: %v", err)
	}

	tests := []struct {
		name         string
		publicKeyHex string
	}{
		{
			name:         "33-byte key",
			publicKeyHex: testVerificationPublicKeyHex + "00",
		},
		{
			name:         "31-byte key",
			publicKeyHex: testVerificationPublicKeyHex[:(ed25519.PublicKeySize-1)*2],
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestSignerVerifierConfig()
			cfg.PublicKeyHex = tt.publicKeyHex
			err := cfg.Validate(field)
			if err == nil || err.Error() != wantErr {
				t.Fatalf("Validate(%q) = %v, want %q", field, err, wantErr)
			}
		})
	}
}

func TestNomadBaseURLParseFailureNamesSettingWithoutPanic(t *testing.T) {
	for _, raw := range []string{
		"https://[::1:4646",
		"https://127.0.0.1:4646/\x00",
		"https://127.0.0.1:4646/%zz",
	} {
		t.Run(raw, func(t *testing.T) {
			cfg := validSubmitTestConfig()
			cfg.Nomad.BaseURL = raw
			err := cfg.Validate()
			t.Logf("nomad.base_url %q validation error: %v", raw, err)
			if err == nil || !strings.Contains(err.Error(), "nomad.base_url") {
				t.Fatalf("Validate() error = %v, want a nomad.base_url refusal", err)
			}
		})
	}
}

func TestConfiguredLiteralDenyEntryIDRangeBoundaries(t *testing.T) {
	for _, ch := range []string{"a", "z", "A", "Z", "0", "9"} {
		for _, id := range []string{ch, ch + "m", "m" + ch} {
			policy := validConfiguredStaticScriptLiteralDenyPolicyConfig()
			policy.Entries[0].ID = id
			if err := policy.Validate("policy"); err != nil {
				t.Fatalf("valid entry ID %q refused: %v", id, err)
			}
		}
	}
	boundaries := []struct {
		name string
		ch   string
	}{
		{"backtick before a", "`"},
		{"brace after z", "{"},
		{"at sign before A", "@"},
		{"bracket after Z", "["},
		{"slash before 0", "/"},
		{"colon after 9", ":"},
	}
	for _, boundary := range boundaries {
		for _, tc := range []struct {
			position string
			id       string
			want     string
		}{
			{"start", boundary.ch + "m", "must start and end with an ASCII letter or digit"},
			{"end", "m" + boundary.ch, "must start and end with an ASCII letter or digit"},
			{"middle", "m" + boundary.ch + "m", "may contain only ASCII letters, digits, dot, underscore, or hyphen"},
		} {
			t.Run(boundary.name+"/"+tc.position, func(t *testing.T) {
				policy := validConfiguredStaticScriptLiteralDenyPolicyConfig()
				policy.Entries[0].ID = tc.id
				err := policy.Validate("policy")
				t.Logf("boundary entry ID %q error: %v", tc.id, err)
				if err == nil || !strings.Contains(err.Error(), "entries[0].id") || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Validate() = %v, want an entries[0].id error containing %q", err, tc.want)
				}
			})
		}
	}
}

// CheckTrustedPathsWithMadeAtStart accepts a trusted path that apply itself
// makes, when missing, while still holding every folder above it to the
// rule; CheckTrustedPaths does not accept it, and an unknown path name is
// refused.
func TestCheckTrustedPathsWithMadeAtStart(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"tls", "nomad"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := func(name string) string {
		path := filepath.Join(base, name)
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := validSubmitTestConfig()
	cfg.SystemCABundleFile = ""
	cfg.TLS = TLSConfig{CertFile: file("tls/es.pem"), KeyFile: file("tls/es-key.pem"), ClientCAFile: file("tls/runtime-ca.pem")}
	cfg.Dependencies.ArtifactRegistry.ClientCertFile = file("tls/ars-client.pem")
	cfg.Dependencies.ArtifactRegistry.ClientKeyFile = file("tls/ars-client-key.pem")
	cfg.Dependencies.ArtifactRegistry.RootCAFile = file("tls/runtime-ca.pem")
	cfg.Dependencies.ExecutionGovernance.ClientCertFile = file("tls/egs-client.pem")
	cfg.Dependencies.ExecutionGovernance.ClientKeyFile = file("tls/egs-client-key.pem")
	cfg.Dependencies.ExecutionGovernance.RootCAFile = file("tls/runtime-ca.pem")
	cfg.Nomad.RootCAFile = filepath.Join(base, "nomad/tls/ca.pem")
	cfg.Nomad.TokenFile = file("nomad/token")
	cfg.Execution.RetainedResultAuth.KeyFile = file("retained-key")
	cfg.Execution.RuntimeSupportBinary = file("runtime-support")
	cfg.Execution.StagingRootDir = filepath.Join(base, "staging")
	cfg.Execution.ResultsRootDir = filepath.Join(base, "results")
	for _, name := range []string{"staging", "results"} {
		if err := os.Mkdir(filepath.Join(base, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := cfg.CheckTrustedPaths(); err == nil || !strings.Contains(err.Error(), cfg.Nomad.RootCAFile) {
		t.Fatalf("CheckTrustedPaths with the Nomad CA file missing = %v, want a refusal naming it", err)
	}
	if err := cfg.CheckTrustedPathsWithMadeAtStart("nomad.root_ca_file"); err != nil {
		t.Fatalf("CheckTrustedPathsWithMadeAtStart with the Nomad CA file missing = %v, want nil", err)
	}
	if err := cfg.CheckTrustedPathsWithMadeAtStart("no.such_path"); err == nil || !strings.Contains(err.Error(), "is not a trusted path") {
		t.Fatalf("CheckTrustedPathsWithMadeAtStart with an unknown path = %v, want a refusal naming it", err)
	}
	nomad := filepath.Join(base, "nomad")
	if err := os.Chmod(nomad, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckTrustedPathsWithMadeAtStart("nomad.root_ca_file"); err == nil || !strings.Contains(err.Error(), nomad) ||
		!strings.Contains(err.Error(), "has mode 0775") {
		t.Fatalf("CheckTrustedPathsWithMadeAtStart below a group-writable folder = %v, want a refusal naming %s", err, nomad)
	}
	if err := os.Chmod(nomad, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "nomad/tls"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Nomad.RootCAFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckTrustedPaths(); err != nil {
		t.Fatalf("CheckTrustedPaths with the Nomad CA file present = %v, want nil", err)
	}
	if err := cfg.CheckTrustedPathsWithMadeAtStart("nomad.root_ca_file"); err != nil {
		t.Fatalf("CheckTrustedPathsWithMadeAtStart with the Nomad CA file present = %v, want nil", err)
	}
}
