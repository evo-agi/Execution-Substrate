package admission

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/contracts/runtimeconfig"
)

func TestResolvedPlanRulesOutcomeEvidenceWireContract(t *testing.T) {
	projection := LifecycleProjection{
		Source:   lifecycleProjectionSourceNomad,
		Revision: "opaque-read-revision",
	}
	literalLabels := []struct {
		name string
		got  string
		want string
	}{
		{"logs media type", LogsMediaType, "text/plain; charset=utf-8"},
		{"outcome source header", OutcomeHeaderSource, "Execution-Substrate-Outcome-Source"},
		{"outcome observation header", OutcomeHeaderObservation, "Execution-Substrate-Outcome-Observation"},
		{"outcome access class header", OutcomeHeaderAccessClass, "Execution-Substrate-Outcome-Access-Class"},
		{"provider terminal header", OutcomeHeaderProviderTerminalObserved, "Execution-Substrate-Provider-Terminal-Observed"},
		{"lifecycle source header", OutcomeHeaderLifecycleProjectionSource, "Execution-Substrate-Lifecycle-Projection-Source"},
		{"lifecycle revision header", OutcomeHeaderLifecycleProjectionRev, "Execution-Substrate-Lifecycle-Projection-Revision"},
		{"nomad source", outcomeEvidenceSourceNomad, "nomad"},
		{"retained result source", outcomeEvidenceSourceRetainedResultStore, "es_retained_result_store"},
		{"nomad job observation", outcomeObservationNomadJobProjection, "nomad_job_projection"},
		{"nomad allocation observation", outcomeObservationNomadProjectedAllocation, "nomad_projected_allocation"},
		{"nomad task state observation", outcomeObservationNomadTaskStateProjection, "nomad_task_state_projection"},
		{"nomad stdout observation", outcomeObservationNomadTaskStdout, "nomad_task_stdout"},
		{"nomad stop observation", outcomeObservationNomadStopAccepted, "nomad_stop_request_accepted"},
		{"retained result observation", outcomeObservationRetainedResultBundle, "retained_result_bundle"},
		{"plaintext access class", outcomeAccessClassPlaintextStdout, "plaintext_stdout"},
		{"opaque result access class", outcomeAccessClassOpaqueResultBundle, "opaque_result_bundle"},
	}
	for _, row := range literalLabels {
		if row.got != row.want {
			t.Fatalf("%s = %q, want %q", row.name, row.got, row.want)
		}
	}

	wireCases := []struct {
		name     string
		evidence ExecutionOutcomeEvidence
		want     string
	}{
		{
			name:     "status with terminal observation",
			evidence: statusOutcomeEvidence(outcomeObservationNomadTaskStateProjection, projection, true),
			want: `{"source":"nomad","observation":"nomad_task_state_projection",` +
				`"lifecycle_projection":{"source":"nomad","revision":"opaque-read-revision"},` +
				`"provider_terminal_observed":true}`,
		},
		{
			name:     "status without terminal observation",
			evidence: statusOutcomeEvidence(outcomeObservationNomadJobProjection, projection, false),
			want: `{"source":"nomad","observation":"nomad_job_projection",` +
				`"lifecycle_projection":{"source":"nomad","revision":"opaque-read-revision"},` +
				`"provider_terminal_observed":false}`,
		},
		{
			name:     "logs without terminal observation",
			evidence: logsOutcomeEvidence(false),
			want:     `{"source":"nomad","observation":"nomad_task_stdout","access_class":"plaintext_stdout","provider_terminal_observed":false}`,
		},
		{
			name:     "logs with terminal observation",
			evidence: logsOutcomeEvidence(true),
			want:     `{"source":"nomad","observation":"nomad_task_stdout","access_class":"plaintext_stdout","provider_terminal_observed":true}`,
		},
		{
			name:     "cancel receipt",
			evidence: cancelOutcomeEvidence(),
			want:     `{"source":"nomad","observation":"nomad_stop_request_accepted","provider_terminal_observed":false}`,
		},
		{
			name:     "retained result",
			evidence: retainedResultOutcomeEvidence(),
			want:     `{"source":"es_retained_result_store","observation":"retained_result_bundle","access_class":"opaque_result_bundle"}`,
		},
	}
	for _, row := range wireCases {
		encoded, err := json.Marshal(row.evidence)
		if err != nil {
			t.Fatalf("marshal %s: %v", row.name, err)
		}
		if string(encoded) != row.want {
			t.Fatalf("%s raw body = %s, want %s", row.name, encoded, row.want)
		}
	}

	declaration := producerOutcomeEvidenceDeclaration()
	if declaration.LogsHeaders.MediaType != "text/plain; charset=utf-8" {
		t.Fatalf("declared logs media type = %q", declaration.LogsHeaders.MediaType)
	}
	if declaration.ResultHeaders.MediaType != "application/gzip" {
		t.Fatalf("declared result media type = %q", declaration.ResultHeaders.MediaType)
	}
}

func TestResolvedPlanRulesProducerContractDeclaresDisabledReasonMatrix(t *testing.T) {
	enabledConfig := producerContractSubmitConfig(true)
	enabledConfig.Execution.RuntimeProfiles.Agent.Enabled = true
	enabledDeclaration := producerContractDeclaration(enabledConfig)
	if !enabledDeclaration.GovernedExecution.Enabled {
		t.Fatalf("configured producer declaration is disabled: %+v", enabledDeclaration.GovernedExecution)
	}
	if enabledDeclaration.GovernedExecution.DisabledReason != "" {
		t.Fatalf("configured producer declaration names disabled reason %q", enabledDeclaration.GovernedExecution.DisabledReason)
	}
	if len(enabledDeclaration.GovernedExecution.RuntimeProfiles) != 3 {
		t.Fatalf("runtime profile count = %d, want 3", len(enabledDeclaration.GovernedExecution.RuntimeProfiles))
	}
	if enabledDeclaration.GovernedExecution.RuntimeProfiles[0].Name != runtimeProfileDefaultStaticScript ||
		enabledDeclaration.GovernedExecution.RuntimeProfiles[1].Name != runtimeProfileControlPlaneNormalShell ||
		enabledDeclaration.GovernedExecution.RuntimeProfiles[2].Name != runtimeProfileAgent {
		t.Fatalf("runtime profile order changed: %+v", enabledDeclaration.GovernedExecution.RuntimeProfiles)
	}
	for _, profile := range enabledDeclaration.GovernedExecution.RuntimeProfiles {
		if profile.Status != "enabled" || profile.DisabledReason != "" {
			t.Fatalf("configured profile %s = %+v", profile.Name, profile)
		}
	}

	disabledConfig := enabledConfig
	disabledConfig.Nomad = esconfig.NomadConfig{}
	disabledConfig.Execution.StagingRootDir = ""
	disabledConfig.Execution.ResultsRootDir = ""
	disabledConfig.Execution.BaseImage = ""
	disabledConfig.Execution.RuntimeSupportBinary = ""
	disabledConfig.Execution.SPIREWorkloadAPISocketPath = ""
	disabledConfig.Execution.RuntimeProfiles.ControlPlaneNormalShell.Enabled = false
	disabledConfig.Execution.RuntimeProfiles.Agent.Enabled = false
	disabledDeclaration := producerContractDeclaration(disabledConfig)
	if disabledDeclaration.GovernedExecution.Enabled {
		t.Fatal("unconfigured producer declaration is enabled")
	}
	if disabledDeclaration.GovernedExecution.DisabledReason != "submit_not_configured" {
		t.Fatalf("disabled reason = %q", disabledDeclaration.GovernedExecution.DisabledReason)
	}
	for _, profile := range disabledDeclaration.GovernedExecution.RuntimeProfiles {
		if profile.Status != "disabled" || profile.DisabledReason != "submit_not_configured" {
			t.Fatalf("unconfigured profile %s = %+v", profile.Name, profile)
		}
	}

	profileOffConfig := producerContractSubmitConfig(false)
	profileOffDeclaration := producerContractDeclaration(profileOffConfig)
	if !profileOffDeclaration.GovernedExecution.Enabled ||
		profileOffDeclaration.GovernedExecution.DisabledReason != "" {
		t.Fatalf("profile-off declaration governed execution = %+v", profileOffDeclaration.GovernedExecution)
	}
	if profileOffDeclaration.GovernedExecution.RuntimeProfiles[0].Status != "enabled" {
		t.Fatalf("default profile = %+v", profileOffDeclaration.GovernedExecution.RuntimeProfiles[0])
	}
	controlPlane := profileOffDeclaration.GovernedExecution.RuntimeProfiles[1]
	if controlPlane.Status != "disabled" || controlPlane.DisabledReason != "profile_not_enabled" {
		t.Fatalf("control-plane profile = %+v", controlPlane)
	}
	agent := profileOffDeclaration.GovernedExecution.RuntimeProfiles[2]
	if agent.Status != "disabled" || agent.DisabledReason != "profile_not_enabled" {
		t.Fatalf("agent profile = %+v", agent)
	}
}

func TestResolvedPlanRulesAuthorityHandoffTrimsAndDefaultsProjection(t *testing.T) {
	profile := executionRuntimeProfile{
		name: "  static-script/default  ",
		env: map[string]string{
			codexCLIPathEnvKey:                    "  /usr/local/bin/codex  ",
			codexCredentialSourceEnvKey:           "  workload_vault  ",
			codexCredentialVaultSecretPathEnvKey:  "  secret/data/codex  ",
			codexCredentialVaultSecretFieldEnvKey: "  api_key  ",
		},
	}
	identity := runtimeIdentityHandoff{
		endpointEnvKey: "  EXEC_WORKLOAD_IDENTITY_ENDPOINT  ",
		endpointURI:    "  unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint  ",
	}
	vaultPlan := esconfig.ResolvedWorkloadVaultAuthPlan{
		Mode:        esconfig.WorkloadVaultAuthMode("  vault_identity_jwt  "),
		Address:     "  https://vault.internal:8200  ",
		AuthMount:   "  jwt  ",
		AuthRole:    "  execution  ",
		JWTAudience: "  vault  ",
	}
	projection := newExecutionAuthorityHandoffProjection(
		profile,
		identity,
		vaultPlan,
		"  sha256:"+strings.Repeat("a", 64)+"  ",
		stagedWorkloadTrustMaterial{vaultCACert: true, workloadTLSBundle: true},
	)
	if projection.runtimeProfileName != runtimeProfileDefaultStaticScript {
		t.Fatalf("profile name = %q", projection.runtimeProfileName)
	}
	if projection.runtimeIdentity.endpointEnvKey != "EXEC_WORKLOAD_IDENTITY_ENDPOINT" {
		t.Fatalf("endpoint env key = %q", projection.runtimeIdentity.endpointEnvKey)
	}
	if projection.runtimeIdentity.endpointURI != "unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint" {
		t.Fatalf("endpoint URI = %q", projection.runtimeIdentity.endpointURI)
	}
	if projection.workloadVault.mode != "vault_identity_jwt" ||
		projection.workloadVault.address != "https://vault.internal:8200" ||
		projection.workloadVault.authMount != "jwt" ||
		projection.workloadVault.authRole != "execution" ||
		projection.workloadVault.jwtAudience != "vault" {
		t.Fatalf("workload vault plan = %+v", projection.workloadVault)
	}
	if projection.workloadZoneVaultConfigDigest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("vault config digest = %q", projection.workloadZoneVaultConfigDigest)
	}
	codex := projection.codexCredential
	if !codex.applicable || codex.cliPath != "/usr/local/bin/codex" ||
		codex.credentialSource != "workload_vault" || codex.vaultSecretPath != "secret/data/codex" ||
		codex.vaultSecretField != "api_key" {
		t.Fatalf("codex credential location = %+v", codex)
	}

	blank := newExecutionAuthorityHandoffProjection(
		executionRuntimeProfile{name: " \t "},
		identity,
		vaultPlan,
		"  sha256:"+strings.Repeat("b", 64)+"  ",
		stagedWorkloadTrustMaterial{},
	)
	if blank.runtimeProfileName != runtimeProfileDefaultStaticScript {
		t.Fatalf("blank profile name did not default: %q", blank.runtimeProfileName)
	}
	if blank.codexCredential != (resolvedCodexCredentialLocation{}) {
		t.Fatalf("blank profile produced codex location %+v", blank.codexCredential)
	}
}

func TestResolvedPlanRulesAuthorityHandoffEmitsTrustFieldsPerFlag(t *testing.T) {
	identity := runtimeIdentityHandoff{
		endpointEnvKey: "  EXEC_WORKLOAD_IDENTITY_ENDPOINT  ",
		endpointURI:    "  unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint  ",
	}
	cases := []struct {
		name string
		plan resolvedAuthorityPlan
		want resolvedAuthorityPlan
	}{
		{
			name: "no trust material",
			plan: resolvedAuthorityPlan{runtimeProfileName: runtimeProfileDefaultStaticScript},
			want: resolvedAuthorityPlan{runtimeProfileName: runtimeProfileDefaultStaticScript},
		},
		{
			name: "vault CA only",
			plan: resolvedAuthorityPlan{
				runtimeProfileName: runtimeProfileDefaultStaticScript,
				trustMaterial:      stagedWorkloadTrustMaterial{vaultCACert: true},
			},
			want: resolvedAuthorityPlan{
				runtimeProfileName: runtimeProfileDefaultStaticScript,
				trustMaterial:      stagedWorkloadTrustMaterial{vaultCACert: true},
			},
		},
		{
			name: "TLS bundle only",
			plan: resolvedAuthorityPlan{
				runtimeProfileName: runtimeProfileDefaultStaticScript,
				trustMaterial:      stagedWorkloadTrustMaterial{workloadTLSBundle: true},
			},
			want: resolvedAuthorityPlan{
				runtimeProfileName: runtimeProfileDefaultStaticScript,
				trustMaterial:      stagedWorkloadTrustMaterial{workloadTLSBundle: true},
			},
		},
		{
			name: "both trust bundles",
			plan: resolvedAuthorityPlan{
				runtimeProfileName: runtimeProfileDefaultStaticScript,
				trustMaterial:      stagedWorkloadTrustMaterial{vaultCACert: true, workloadTLSBundle: true},
			},
			want: resolvedAuthorityPlan{
				runtimeProfileName: runtimeProfileDefaultStaticScript,
				trustMaterial:      stagedWorkloadTrustMaterial{vaultCACert: true, workloadTLSBundle: true},
			},
		},
	}
	for _, row := range cases {
		t.Run(row.name, func(t *testing.T) {
			projection := newExecutionAuthorityHandoffProjectionFromResolvedPlan(row.plan, identity)
			if projection.trustMaterial != row.want.trustMaterial {
				t.Fatalf("projection trust material = %+v, want %+v", projection.trustMaterial, row.want.trustMaterial)
			}
			handoff := buildResolvedExecutionAuthorityHandoff(projection)
			vault := handoff.WorkloadVault
			wantCA := row.plan.trustMaterial.vaultCACert
			if (vault.CACertEnv != "") != wantCA || (vault.CACertPath != "") != wantCA {
				t.Fatalf("vault CA handoff fields = env %q path %q, want present %t", vault.CACertEnv, vault.CACertPath, wantCA)
			}
			if wantCA && (vault.CACertEnv != "VAULT_CACERT" ||
				vault.CACertPath != "/execution/run/platform/"+executionWorkloadVaultCAName) {
				t.Fatalf("vault CA handoff fields = env %q path %q", vault.CACertEnv, vault.CACertPath)
			}
			wantTLS := row.plan.trustMaterial.workloadTLSBundle
			if (vault.TLSBundleEnv != "") != wantTLS || (vault.TLSBundlePath != "") != wantTLS {
				t.Fatalf("TLS bundle handoff fields = env %q path %q, want present %t",
					vault.TLSBundleEnv, vault.TLSBundlePath, wantTLS)
			}
			if wantTLS && (vault.TLSBundleEnv != "SSL_CERT_FILE" ||
				vault.TLSBundlePath != "/execution/run/platform/"+executionWorkloadTLSBundleName) {
				t.Fatalf("TLS bundle handoff fields = env %q path %q", vault.TLSBundleEnv, vault.TLSBundlePath)
			}
			if handoff.RuntimeProfile.Name != runtimeProfileDefaultStaticScript ||
				handoff.IdentityHandoff.EndpointEnv != runtimeIdentityEndpointEnvKey ||
				handoff.IdentityHandoff.EndpointURI != "unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint" {
				t.Fatalf("authority handoff identity fields = %+v", handoff)
			}
		})
	}
}

func ResolvedPlanRulesRecoveryEnv() map[string]string {
	return map[string]string{
		runtimeIdentityEndpointEnvKey:      "unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint",
		"VAULT_ADDR":                       "https://vault.internal:8200",
		"EXEC_WORKLOAD_VAULT_AUTH_MODE":    "vault_identity_jwt",
		"EXEC_WORKLOAD_VAULT_AUTH_MOUNT":   "jwt",
		"EXEC_WORKLOAD_VAULT_AUTH_ROLE":    "execution",
		"EXEC_WORKLOAD_VAULT_JWT_AUDIENCE": "vault",
	}
}

func TestResolvedPlanRulesAuthorityHandoffRecoveryRequiresEverySubmittedFact(t *testing.T) {
	base := ResolvedPlanRulesRecoveryEnv()
	handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(
		runtimeProfileDefaultStaticScript,
		testWorkloadZoneVaultConfigDigest,
		base,
	)
	if !ok || handoff == nil || handoff.RuntimeProfile.Name != runtimeProfileDefaultStaticScript {
		t.Fatalf("control recovery failed: ok=%t handoff=%+v", ok, handoff)
	}

	for _, field := range []string{
		runtimeIdentityEndpointEnvKey,
		"VAULT_ADDR",
		"EXEC_WORKLOAD_VAULT_AUTH_MODE",
		"EXEC_WORKLOAD_VAULT_AUTH_MOUNT",
		"EXEC_WORKLOAD_VAULT_AUTH_ROLE",
		"EXEC_WORKLOAD_VAULT_JWT_AUDIENCE",
	} {
		for _, value := range []string{"", " \t "} {
			env := copyStringMap(base)
			if value == "" {
				delete(env, field)
			} else {
				env[field] = value
			}
			refused, refusedOK := executionAuthorityHandoffFromSubmittedRuntimeSpec(
				runtimeProfileDefaultStaticScript,
				testWorkloadZoneVaultConfigDigest,
				env,
			)
			t.Logf("recovery refusal for %s=%q: ok=%t handoff=%+v", field, value, refusedOK, refused)
			if refusedOK || refused != nil {
				t.Fatalf("recovery accepted %s=%q: handoff=%+v", field, value, refused)
			}
		}
	}

	for _, value := range []string{"", " \t "} {
		refused, refusedOK := executionAuthorityHandoffFromSubmittedRuntimeSpec(
			value,
			testWorkloadZoneVaultConfigDigest,
			base,
		)
		t.Logf("recovery refusal for profile name=%q: ok=%t handoff=%+v", value, refusedOK, refused)
		if refusedOK || refused != nil {
			t.Fatalf("recovery accepted profile name %q", value)
		}
		refused, refusedOK = executionAuthorityHandoffFromSubmittedRuntimeSpec(
			runtimeProfileDefaultStaticScript,
			value,
			base,
		)
		t.Logf("recovery refusal for vault digest=%q: ok=%t handoff=%+v", value, refusedOK, refused)
		if refusedOK || refused != nil {
			t.Fatalf("recovery accepted vault digest %q", value)
		}
	}
}

func TestResolvedPlanRulesAuthorityHandoffRecoveryTrimsAndEchoesSubmittedFacts(t *testing.T) {
	env := ResolvedPlanRulesRecoveryEnv()
	env[runtimeIdentityEndpointEnvKey] = "  unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint  "
	env["VAULT_ADDR"] = "  https://vault.internal:8200  "
	env["EXEC_WORKLOAD_VAULT_AUTH_MODE"] = "  vault_identity_jwt  "
	env["EXEC_WORKLOAD_VAULT_AUTH_MOUNT"] = "  jwt  "
	env["EXEC_WORKLOAD_VAULT_AUTH_ROLE"] = "  execution  "
	env["EXEC_WORKLOAD_VAULT_JWT_AUDIENCE"] = "  vault  "
	env["VAULT_CACERT"] = "  /custom/vault-ca.pem  "
	env["SSL_CERT_FILE"] = "  /custom/tls-ca.pem  "
	env[codexCLIPathEnvKey] = "  /usr/local/bin/codex  "
	env[codexCredentialSourceEnvKey] = "  workload_vault  "
	env[codexCredentialVaultSecretPathEnvKey] = "  secret/data/codex  "
	env[codexCredentialVaultSecretFieldEnvKey] = "  api_key  "

	handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(
		"  "+runtimeProfileControlPlaneNormalShell+"  ",
		"  "+testWorkloadZoneVaultConfigDigest+"  ",
		env,
	)
	if !ok || handoff == nil {
		t.Fatalf("padded recovery failed: ok=%t handoff=%+v", ok, handoff)
	}
	if handoff.RuntimeProfile.Name != runtimeProfileControlPlaneNormalShell {
		t.Fatalf("recovered profile name = %q", handoff.RuntimeProfile.Name)
	}
	if handoff.IdentityHandoff.EndpointEnv != runtimeIdentityEndpointEnvKey ||
		handoff.IdentityHandoff.EndpointURI != "unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint" {
		t.Fatalf("recovered identity handoff = %+v", handoff.IdentityHandoff)
	}
	vault := handoff.WorkloadVault
	if vault.AuthMode != "vault_identity_jwt" || vault.Address != "https://vault.internal:8200" ||
		vault.AuthMount != "jwt" || vault.AuthRole != "execution" || vault.JWTAudience != "vault" {
		t.Fatalf("recovered workload vault = %+v", vault)
	}
	if vault.CACertEnv != "VAULT_CACERT" || vault.CACertPath != "/custom/vault-ca.pem" {
		t.Fatalf("recovered vault CA fields = env %q path %q", vault.CACertEnv, vault.CACertPath)
	}
	if vault.TLSBundleEnv != "SSL_CERT_FILE" || vault.TLSBundlePath != "/custom/tls-ca.pem" {
		t.Fatalf("recovered TLS bundle fields = env %q path %q", vault.TLSBundleEnv, vault.TLSBundlePath)
	}
	if handoff.RuntimeConfigRefs.WorkloadZoneVaultConfig.Digest != testWorkloadZoneVaultConfigDigest {
		t.Fatalf("recovered vault config digest = %q", handoff.RuntimeConfigRefs.WorkloadZoneVaultConfig.Digest)
	}
	codex := handoff.CodexCredentialLocation
	if codex == nil || codex.CLIPath != "/usr/local/bin/codex" || codex.CredentialSource != "workload_vault" ||
		codex.VaultSecretPath != "secret/data/codex" || codex.VaultSecretField != "api_key" {
		t.Fatalf("recovered codex credential location = %+v", codex)
	}
	if handoff.Evidence.CodexCredentialLocation != executionAuthorityEvidenceCodexCredentialLocation {
		t.Fatalf("recovered codex evidence = %q", handoff.Evidence.CodexCredentialLocation)
	}

	optional := ResolvedPlanRulesRecoveryEnv()
	optional["VAULT_CACERT"] = "  \t  "
	optional["SSL_CERT_FILE"] = "  "
	optionalHandoff, optionalOK := executionAuthorityHandoffFromSubmittedRuntimeSpec(
		runtimeProfileDefaultStaticScript,
		testWorkloadZoneVaultConfigDigest,
		optional,
	)
	if !optionalOK || optionalHandoff == nil {
		t.Fatalf("optional trust recovery failed: ok=%t handoff=%+v", optionalOK, optionalHandoff)
	}
	if optionalHandoff.WorkloadVault.CACertEnv != "" || optionalHandoff.WorkloadVault.CACertPath != "" ||
		optionalHandoff.WorkloadVault.TLSBundleEnv != "" || optionalHandoff.WorkloadVault.TLSBundlePath != "" {
		t.Fatalf("whitespace trust env produced trust fields: %+v", optionalHandoff.WorkloadVault)
	}
	if optionalHandoff.CodexCredentialLocation != nil {
		t.Fatalf("absent codex env produced location %+v", optionalHandoff.CodexCredentialLocation)
	}
}

func TestResolvedPlanRulesTrustListsDigestMatchesCanonicalBytes(t *testing.T) {
	policy := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{
			AllowedSigners: []string{"signer-b", "signer-a"},
			RevokedSigners: []string{"revoked-signer"},
		},
		ArtifactPolicy: egscontract.ArtifactPolicy{
			RevokedArtifacts: []string{labeledDigest("11")},
		},
	}
	canonical, err := policy.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical policy bytes: %v", err)
	}
	want := sha256.Sum256(canonical)
	got, digestErr := trustListsDigest(policy)
	if digestErr != nil {
		t.Fatalf("trust lists digest: %v", digestErr)
	}
	if got != want {
		t.Fatalf("trust lists digest = %x, want sha256 of canonical bytes %x", got, want)
	}
	other, otherErr := trustListsDigest(egscontract.RuntimeTrustPolicy{})
	if otherErr != nil {
		t.Fatalf("empty policy digest: %v", otherErr)
	}
	if other == got {
		t.Fatal("distinct trust lists produced the same digest")
	}

	invalid := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"duplicate", "duplicate"}},
	}
	if _, invalidErr := invalid.CanonicalBytes(); invalidErr == nil {
		t.Fatal("control: invalid trust policy canonicalized")
	}
	invalidDigest, invalidDigestErr := trustListsDigest(invalid)
	t.Logf("unencodable trust lists refusal: %v", invalidDigestErr)
	if invalidDigestErr == nil {
		t.Fatalf("unencodable trust lists produced digest %x", invalidDigest)
	}
	if invalidDigest != ([32]byte{}) {
		t.Fatalf("unencodable trust lists produced non-zero digest %x", invalidDigest)
	}
}

func TestResolvedPlanRulesHoldTrustFloorOfStoresDigestAndRefusesUnencodableLists(t *testing.T) {
	ctx := context.Background()
	policy := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"signer-a"}},
	}
	canonical, err := policy.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical policy bytes: %v", err)
	}
	wantDigest := sha256.Sum256(canonical)
	start := controlstate.Floor{Value: 2, Digest: [32]byte{9}, DigestKnown: true, Revision: 4, Epoch: 1}
	port := &faultyTrustFloor{stored: start}
	service := &Service{trustFloor: port}
	service.setTrustFloor(start)
	if err := service.holdTrustFloorOf(ctx, policy, 3); err != nil {
		t.Fatalf("hold valid trust lists: %v", err)
	}
	if len(port.raises) != 1 || port.raises[0].Value != 3 || port.raises[0].Digest != wantDigest {
		t.Fatalf("trust floor raises = %+v, want sequence 3 with digest %x", port.raises, wantDigest)
	}

	invalid := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"duplicate", "duplicate"}},
	}
	refusal := service.holdTrustFloorOf(ctx, invalid, 4)
	t.Logf("holdTrustFloorOf unencodable lists refusal: %v", refusal)
	if refusal == nil {
		t.Fatal("unencodable trust lists were accepted")
	}
	if len(port.raises) != 1 || service.trustSequence != 3 {
		t.Fatalf("refused lists changed floor: raises=%d sequence=%d", len(port.raises), service.trustSequence)
	}
}

func TestResolvedPlanRulesTrustFloorWithoutStoreRemembersAcceptedAnswer(t *testing.T) {
	ctx := context.Background()
	first := sha256.Sum256([]byte("first"))
	second := sha256.Sum256([]byte("second"))
	service := &Service{
		trustSequence:   1,
		trustLists:      first,
		trustListsKnown: true,
	}
	if err := service.holdTrustFloor(ctx, 2, second); err != nil {
		t.Fatalf("higher sequence without stored floor: %v", err)
	}
	if service.trustSequence != 2 || service.trustLists != second || !service.trustListsKnown {
		t.Fatalf("in-memory floor = sequence %d lists %x known %t",
			service.trustSequence, service.trustLists[:4], service.trustListsKnown)
	}
	if err := service.holdTrustFloor(ctx, 2, second); err != nil {
		t.Fatalf("same accepted sequence and lists: %v", err)
	}
	otherLists := service.holdTrustFloor(ctx, 2, first)
	t.Logf("other trust lists refusal: %v", otherLists)
	if otherLists == nil {
		t.Fatal("different lists under the accepted sequence were accepted")
	}
	older := service.holdTrustFloor(ctx, 1, second)
	t.Logf("older trust refusal: %v", older)
	if !errors.Is(older, errTrustOlderThanFloor) {
		t.Fatalf("older sequence refusal = %v, want errTrustOlderThanFloor", older)
	}
}

func ResolvedPlanRulesFixtureWithArtifactType(t *testing.T, artifactType string) preparedArtifactFixture {
	t.Helper()
	fixture := newPreparedArtifactFixture(t)
	identity := fixture.evidence.Claims.Package.Identity
	rederived, err := evidence.NewArtifactIdentity(
		identity.PayloadDigest,
		artifactType,
		identity.IntentDigest,
		identity.PublisherPrincipal,
	)
	if err != nil {
		t.Fatalf("derive identity for artifact type %q: %v", artifactType, err)
	}
	fixture.evidence.Claims.Package.Identity = rederived
	return fixture.resealed(t)
}

func ResolvedPlanRulesServiceFixtures(t *testing.T, fixture preparedArtifactFixture, payload []byte) *Service {
	t.Helper()
	service, _, _ := newAdmissionTestService(t, fixture)
	service.arsClient = newResolvedPlanDependencyClient(t, resolvedPlanArtifactHandler(t, fixture, payload, nil))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("resolved plan resolution reached Nomad: %s %q", r.Method, r.URL.Path)
	}))
	return service
}

func TestResolvedPlanRulesSubmitRefusesUnsupportedArtifactTypeBeforeEffects(t *testing.T) {
	fixture := ResolvedPlanRulesFixtureWithArtifactType(t, "workspace-archive")
	service, stagingRoot, resultsRoot := newAdmissionTestService(t, fixture)
	nomadCalls := 0
	service.arsClient = newResolvedPlanDependencyClient(t, resolvedPlanArtifactHandler(t, fixture, nil, nil))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nomadCalls++
		_, _ = w.Write([]byte(`{"EvalID":"eval-unexpected"}`))
	}))
	result, refusal := service.Submit(testCallerContext(), fixture.prepareRequest())
	t.Logf("unsupported artifact type refusal: %+v", refusal)
	if refusal == nil || refusal.Status != http.StatusBadRequest || refusal.Code != codeUnsupportedArtifactType ||
		refusal.Message != "only static-script artifacts are supported in this execution slice" {
		t.Fatalf("unsupported artifact type refusal = %+v", refusal)
	}
	if result.Submitted || result.RunID != "" || nomadCalls != 0 {
		t.Fatalf("refused artifact type had effects: result=%+v nomadCalls=%d", result, nomadCalls)
	}
	assertDirectoryEmpty(t, stagingRoot)
	assertDirectoryEmpty(t, resultsRoot)
}

func TestResolvedPlanRulesSubmitPlanUsesDefaultedSupportedSchemaAndMode(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	policyPayload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, policyPayload)
	service, _, _ := newAdmissionTestService(t, fixture)
	baseHandler := resolvedPlanArtifactHandler(t, fixture, policyPayload, nil)
	payloadPath := "/v1/blobs/" + fixture.discovery.Payload.Digest + ":bytes"
	payloadReads := 0
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == payloadPath {
			payloadReads++
		}
		baseHandler.ServeHTTP(w, r)
	}))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("resolved plan resolution reached Nomad: %s %q", r.Method, r.URL.Path)
	}))
	request := fixture.prepareRequest()
	request.SchemaVersion = ""
	request.Invocation.SchemaVersion = ""
	request.Mode = ""
	resolved, refusal := service.resolveExecutionForSubmit(testCallerContext(), request)
	t.Logf("submit plan refusal: %+v", refusal)
	if refusal != nil {
		t.Fatalf("resolve submit plan: %+v", refusal)
	}
	if resolved.plan.requestSchemaVersion != "v1" || resolved.plan.invocationSchemaVersion != "v1" {
		t.Fatalf("plan schema versions = %q/%q",
			resolved.plan.requestSchemaVersion, resolved.plan.invocationSchemaVersion)
	}
	if resolved.plan.mode != ExecutionModeAsync {
		t.Fatalf("plan mode = %q, want %q", resolved.plan.mode, ExecutionModeAsync)
	}
	if payloadReads != 1 {
		t.Fatalf("payload acquisition reads = %d, want one reused policy read", payloadReads)
	}
}

func TestResolvedPlanRulesAdmissionSnapshotOwnsResourcesBothFields(t *testing.T) {
	request := PrepareRequest{Resources: &ExecutionResources{CPU: 10, MemoryMB: 128}}
	snapshot := snapshotAdmissionRequest(request)
	request.Resources.CPU = 999
	request.Resources.MemoryMB = 999
	if snapshot.Resources == nil || snapshot.Resources.CPU != 10 || snapshot.Resources.MemoryMB != 128 {
		t.Fatalf("snapshot resources = %+v, want CPU 10 and memory 128", snapshot.Resources)
	}
}

func TestResolvedPlanRulesSemanticEnvironmentEmitsTrustPathsPerFlag(t *testing.T) {
	vault := resolvedWorkloadVaultPlan{
		mode:        string(esconfig.WorkloadVaultAuthModeVaultIdentityJWT),
		address:     "https://vault.internal:8200",
		authMount:   "jwt",
		authRole:    "execution",
		jwtAudience: "vault",
	}
	cases := []struct {
		name  string
		trust stagedWorkloadTrustMaterial
	}{
		{name: "none", trust: stagedWorkloadTrustMaterial{}},
		{name: "vault CA only", trust: stagedWorkloadTrustMaterial{vaultCACert: true}},
		{name: "TLS bundle only", trust: stagedWorkloadTrustMaterial{workloadTLSBundle: true}},
		{name: "both", trust: stagedWorkloadTrustMaterial{vaultCACert: true, workloadTLSBundle: true}},
	}
	for _, row := range cases {
		t.Run(row.name, func(t *testing.T) {
			environment := resolvedSemanticRuntimeEnvironment(nil, nil, labeledDigest("11"), vault, row.trust)
			caPath, hasCA := environment["VAULT_CACERT"]
			tlsPath, hasTLS := environment["SSL_CERT_FILE"]
			if hasCA != row.trust.vaultCACert || hasTLS != row.trust.workloadTLSBundle {
				t.Fatalf("trust environment presence = CA %t TLS %t, flags %+v", hasCA, hasTLS, row.trust)
			}
			if hasCA && caPath != "/execution/run/platform/"+executionWorkloadVaultCAName {
				t.Fatalf("VAULT_CACERT = %q", caPath)
			}
			if hasTLS && tlsPath != "/execution/run/platform/"+executionWorkloadTLSBundleName {
				t.Fatalf("SSL_CERT_FILE = %q", tlsPath)
			}
		})
	}
}

func TestResolvedPlanRulesSubmitRefusesUnconfiguredRuntimeBeforeAdmission(t *testing.T) {
	nomadCalls := 0
	service := &Service{
		cfg: esconfig.Config{},
		arsClient: newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("unconfigured submit reached ARS: %s %q", r.Method, r.URL.Path)
		})),
		nomadClient: newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nomadCalls++
		})),
	}
	result, refusal := service.Submit(testCallerContext(), PrepareRequest{})
	t.Logf("unconfigured runtime refusal: %+v", refusal)
	if refusal == nil || refusal.Status != http.StatusServiceUnavailable ||
		refusal.Code != codeExecutionRuntimeUnavailable || refusal.Message != "execution runtime is unavailable" {
		t.Fatalf("unconfigured runtime refusal = %+v", refusal)
	}
	if result.Submitted || result.RunID != "" || nomadCalls != 0 {
		t.Fatalf("unconfigured runtime submit had effects: result=%+v nomadCalls=%d", result, nomadCalls)
	}
}

func TestResolvedPlanRulesSubmitPlanAndMaterialCaptureWorkloadTrust(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	policyPayload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, policyPayload)
	service, _, _ := newAdmissionTestService(t, fixture)
	pki := newTestNomadPKI(t)
	caPEM, err := os.ReadFile(pki.caFile)
	if err != nil {
		t.Fatalf("read test CA certificate: %v", err)
	}
	vaultBlob, err := json.Marshal(runtimeconfig.WorkloadZoneVaultConfigBlob{
		VaultConfig: runtimeconfig.WorkloadZoneVaultConfig{
			Address:     "https://vault.internal:8200",
			AuthMount:   "jwt",
			AuthRole:    "execution",
			JWTAudience: "vault",
			CABundlePEM: string(caPEM),
		},
	})
	if err != nil {
		t.Fatalf("marshal vault blob: %v", err)
	}
	vaultDigest := digestBytes(vaultBlob)
	service.cfg.RuntimeConfig.WorkloadZoneVaultConfigRef.Digest = vaultDigest
	service.workloadZoneVaultConfigRef = service.cfg.RuntimeConfig.WorkloadZoneVaultConfigRef
	systemPath := filepath.Join(physicalTestTempDir(t), "system-ca.pem")
	systemContent := []byte("-----BEGIN CERTIFICATE-----\nsubmit-plan-unique-system-ca\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(systemPath, systemContent, 0o600); err != nil {
		t.Fatalf("write system CA fixture: %v", err)
	}
	service.cfg.SystemCABundleFile = systemPath
	baseHandler := resolvedPlanArtifactHandler(t, fixture, policyPayload, nil)
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/blobs/"+vaultDigest+":json" {
			_, _ = w.Write(vaultBlob)
			return
		}
		baseHandler.ServeHTTP(w, r)
	}))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("resolved plan resolution reached Nomad: %s %q", r.Method, r.URL.Path)
	}))
	resolved, refusal := service.resolveExecutionForSubmit(testCallerContext(), fixture.prepareRequest())
	t.Logf("trust material plan resolution refusal: %+v", refusal)
	if refusal != nil {
		t.Fatalf("resolve plan with workload trust: %+v", refusal)
	}
	if resolved.plan.semanticEnvironment["VAULT_CACERT"] != "/execution/run/platform/"+executionWorkloadVaultCAName {
		t.Fatalf("plan VAULT_CACERT = %q", resolved.plan.semanticEnvironment["VAULT_CACERT"])
	}
	if resolved.plan.semanticEnvironment["SSL_CERT_FILE"] != "/execution/run/platform/"+executionWorkloadTLSBundleName {
		t.Fatalf("plan SSL_CERT_FILE = %q", resolved.plan.semanticEnvironment["SSL_CERT_FILE"])
	}
	if !resolved.plan.authority.trustMaterial.vaultCACert ||
		!resolved.plan.authority.trustMaterial.workloadTLSBundle {
		t.Fatalf("plan trust flags = %+v", resolved.plan.authority.trustMaterial)
	}
	if len(resolved.material.trust.vaultCACertBytes) == 0 ||
		len(resolved.material.trust.workloadTLSBundleBytes) == 0 {
		t.Fatal("resolved material did not capture workload trust bytes")
	}
	if !strings.Contains(string(resolved.material.trust.workloadTLSBundleBytes), string(systemContent)) {
		t.Fatalf("resolved material workload TLS bundle lacks the configured system CA: %q", resolved.material.trust.workloadTLSBundleBytes)
	}
}

func TestResolvedPlanRulesSubmitRefusesPayloadReadFailureBeforeEffects(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	policyPayload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, policyPayload)
	service, stagingRoot, resultsRoot := newAdmissionTestService(t, fixture)
	service.admissionPolicyEvaluator = payloadBlindAdmissionPolicy{}
	baseHandler := resolvedPlanArtifactHandler(t, fixture, policyPayload, nil)
	payloadPath := "/v1/blobs/" + fixture.discovery.Payload.Digest + ":bytes"
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == payloadPath {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		baseHandler.ServeHTTP(w, r)
	}))
	nomadCalls := 0
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nomadCalls++
		_, _ = w.Write([]byte(`{"EvalID":"eval-unexpected"}`))
	}))
	result, refusal := service.Submit(testCallerContext(), fixture.prepareRequest())
	t.Logf("payload read failure refusal: %+v", refusal)
	if refusal == nil || refusal.Status != http.StatusServiceUnavailable || refusal.Code != codePayloadUnavailable ||
		refusal.Message != "artifact payload read returned status 500" {
		t.Fatalf("payload read failure refusal = %+v", refusal)
	}
	if result.Submitted || result.RunID != "" || nomadCalls != 0 {
		t.Fatalf("payload read failure had effects: result=%+v nomadCalls=%d", result, nomadCalls)
	}
	assertDirectoryEmpty(t, stagingRoot)
	assertDirectoryEmpty(t, resultsRoot)
}

func TestResolvedPlanRulesSubmitFetchesPayloadOnceWhenPolicySkipsInspection(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	policyPayload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, policyPayload)
	service, _, _ := newAdmissionTestService(t, fixture)
	service.admissionPolicyEvaluator = payloadBlindAdmissionPolicy{}
	baseHandler := resolvedPlanArtifactHandler(t, fixture, policyPayload, nil)
	payloadPath := "/v1/blobs/" + fixture.discovery.Payload.Digest + ":bytes"
	payloadReads := 0
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == payloadPath {
			payloadReads++
		}
		baseHandler.ServeHTTP(w, r)
	}))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("resolved plan resolution reached Nomad: %s %q", r.Method, r.URL.Path)
	}))
	resolved, refusal := service.resolveExecutionForSubmit(testCallerContext(), fixture.prepareRequest())
	t.Logf("unavailable policy payload acquisition refusal: %+v", refusal)
	if refusal != nil {
		t.Fatalf("resolve payload when policy did not read it: %+v", refusal)
	}
	if string(resolved.material.payloadBytes) != string(policyPayload) || payloadReads != 1 {
		t.Fatalf("resolved payload bytes read %d times, bytes match %t",
			payloadReads, string(resolved.material.payloadBytes) == string(policyPayload))
	}
}

func TestResolvedPlanRulesSubmitPlanNormalizesPlacementPathsAndBaseImage(t *testing.T) {
	placement, err := normalizeSubmitPlacementFacts(submitConfigSnapshot{
		stagingRootDir:             "  /qualified/a/../b//staging/  ",
		resultsRootDir:             "\t/qualified/a/./results//\n",
		spireWorkloadAPISocketPath: " /run/spire/../spire/agent.sock ",
		datacenter:                 "  dc1\t",
	})
	if err != nil {
		t.Fatalf("normalize submit placement: %v", err)
	}
	if placement.stagingRootDir != "/qualified/b/staging" ||
		placement.resultsRootDir != "/qualified/a/results" ||
		placement.spireSourceDir != "/run/spire" || placement.datacenter != "dc1" {
		t.Fatalf("normalized placement = %+v", placement)
	}

	fixture := newPreparedArtifactFixture(t).withMountTargets(t, "/execution/mounts/config")
	policyPayload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, policyPayload)
	service, _, _ := newAdmissionTestService(t, fixture)
	service.cfg.Execution.BaseImage = "  alpine:3.20  "
	service.cfg.Execution.RuntimeProfiles.ControlPlaneNormalShell = esconfig.ControlPlaneNormalShellProfileConfig{
		Enabled: true,
	}
	service.arsClient = newResolvedPlanDependencyClient(t, resolvedPlanArtifactHandler(t, fixture, policyPayload, nil))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"EvalID":"eval-fallback-image"}`))
	}))
	request := fixture.prepareRequest()
	request.Mode = ExecutionModeAsync
	request.Invocation.Annotations = map[string]string{runtimeProfileAnnotationKey: runtimeProfileControlPlaneNormalShell}
	resolved, refusal := service.resolveExecutionForSubmit(testCallerContext(), request)
	t.Logf("fallback image resolution refusal: %+v", refusal)
	if refusal != nil {
		t.Fatalf("resolve fallback image: %+v", refusal)
	}
	if resolved.plan.runtimeProfile.image != "alpine:3.20" {
		t.Fatalf("fallback profile image = %q, want trimmed base image", resolved.plan.runtimeProfile.image)
	}
}

func TestResolvedPlanRulesOpenTrustFloorReportsInstallationEpochAndFloor(t *testing.T) {
	logs := captureLog(t)
	dir := newTestStateDir(t)
	store, floor, err := openTrustFloor(esconfig.StateConfig{Dir: dir})
	if err != nil {
		t.Fatalf("open trust floor: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close trust floor: %v", closeErr)
		}
	})
	installation, err := store.Installation(context.Background())
	if err != nil {
		t.Fatalf("read installation: %v", err)
	}
	want := fmt.Sprintf("es state: installation %x, epoch %d, trust floor sequence %d",
		installation.ID[:8], installation.Epoch, floor.Value)
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("startup log = %q, want line %q", logs.String(), want)
	}
}

func TestResolvedPlanRulesCaptureRuntimeSupportEnforcesLimit(t *testing.T) {
	root := physicalTestTempDir(t)
	path := filepath.Join(root, "runtime-support")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatalf("create runtime support fixture: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close runtime support fixture: %v", err)
	}
	if err := os.Truncate(path, maxRuntimeSupportBytes); err != nil {
		t.Fatalf("size runtime support at limit: %v", err)
	}
	content, identity, captureErr := captureRuntimeSupport(path)
	t.Logf("runtime support exact limit refusal: %v", captureErr)
	if captureErr != nil || int64(len(content)) != maxRuntimeSupportBytes || identity != digestBytes(content) {
		t.Fatalf("runtime support at limit: len=%d err=%v", len(content), captureErr)
	}
	if err := os.Truncate(path, maxRuntimeSupportBytes+1); err != nil {
		t.Fatalf("size runtime support over limit: %v", err)
	}
	over, overIdentity, overErr := captureRuntimeSupport(path)
	t.Logf("runtime support over limit refusal: %v", overErr)
	if overErr == nil || over != nil || overIdentity != "" {
		t.Fatalf("runtime support over limit accepted: len=%d identity=%q", len(over), overIdentity)
	}
}

func TestResolvedPlanRulesCaptureWorkloadTrustMaterialCombinesSourcesAndLimits(t *testing.T) {
	root := physicalTestTempDir(t)
	systemPath := filepath.Join(root, "system-ca.pem")
	systemContent := []byte("-----BEGIN CERTIFICATE-----\nsystem-ca\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(systemPath, systemContent, 0o600); err != nil {
		t.Fatalf("write system CA fixture: %v", err)
	}
	captured, captureErr := captureWorkloadTrustMaterial(esconfig.ResolvedWorkloadVaultAuthPlan{
		CABundlePEM: "  -----BEGIN CERTIFICATE-----\nvault-ca\n-----END CERTIFICATE-----  ",
	}, systemPath)
	t.Logf("workload trust capture refusal: %v", captureErr)
	if captureErr != nil {
		t.Fatalf("capture workload trust: %v", captureErr)
	}
	wantVault := []byte("-----BEGIN CERTIFICATE-----\nvault-ca\n-----END CERTIFICATE-----\n")
	wantCombined := append(append(append([]byte(nil), systemContent...), '\n'), wantVault...)
	if string(captured.vaultCACertBytes) != string(wantVault) {
		t.Fatalf("vault CA bytes = %q, want %q", captured.vaultCACertBytes, wantVault)
	}
	if string(captured.workloadTLSBundleBytes) != string(wantCombined) {
		t.Fatalf("combined TLS bundle = %q, want %q", captured.workloadTLSBundleBytes, wantCombined)
	}
	t.Run("takes the named system CA bundle", func(t *testing.T) {
		otherPath := filepath.Join(root, "other-system-ca.pem")
		otherContent := []byte("-----BEGIN CERTIFICATE-----\nother-system-ca\n-----END CERTIFICATE-----\n")
		if err := os.WriteFile(otherPath, otherContent, 0o600); err != nil {
			t.Fatalf("write other system CA fixture: %v", err)
		}
		t.Setenv("SSL_CERT_FILE", otherPath)
		named, namedErr := captureWorkloadTrustMaterial(esconfig.ResolvedWorkloadVaultAuthPlan{
			CABundlePEM: "  -----BEGIN CERTIFICATE-----\nvault-ca\n-----END CERTIFICATE-----  ",
		}, systemPath)
		t.Logf("named system CA refusal: %v", namedErr)
		if namedErr != nil {
			t.Fatalf("capture workload trust from named system CA: %v", namedErr)
		}
		if string(named.vaultCACertBytes) != string(wantVault) {
			t.Fatalf("vault CA bytes from named system CA = %q, want %q", named.vaultCACertBytes, wantVault)
		}
		if string(named.workloadTLSBundleBytes) != string(wantCombined) {
			t.Fatalf("combined TLS bundle from named system CA = %q, want %q", named.workloadTLSBundleBytes, wantCombined)
		}
	})

	exactVault := strings.Repeat("v", int(maxWorkloadVaultCABytes)-1)
	if err := os.WriteFile(systemPath, []byte(strings.Repeat("s", int(maxSystemCABundleBytes)-1)), 0o600); err != nil {
		t.Fatalf("write maximum system CA fixture: %v", err)
	}
	atLimit, atLimitErr := captureWorkloadTrustMaterial(esconfig.ResolvedWorkloadVaultAuthPlan{CABundlePEM: exactVault}, systemPath)
	t.Logf("workload trust exact limit refusal: %v", atLimitErr)
	if atLimitErr != nil || int64(len(atLimit.vaultCACertBytes)) != maxWorkloadVaultCABytes ||
		int64(len(atLimit.workloadTLSBundleBytes)) != maxWorkloadTLSBundleBytes {
		t.Fatalf("workload trust at exact limit: vault=%d combined=%d err=%v",
			len(atLimit.vaultCACertBytes), len(atLimit.workloadTLSBundleBytes), atLimitErr)
	}
	overVault, overVaultErr := captureWorkloadTrustMaterial(esconfig.ResolvedWorkloadVaultAuthPlan{
		CABundlePEM: exactVault + "v",
	}, systemPath)
	t.Logf("workload vault CA over limit refusal: %v", overVaultErr)
	if overVaultErr == nil || len(overVault.vaultCACertBytes) != 0 || len(overVault.workloadTLSBundleBytes) != 0 {
		t.Fatalf("vault CA over limit accepted: vault=%d combined=%d",
			len(overVault.vaultCACertBytes), len(overVault.workloadTLSBundleBytes))
	}
	missingPath := filepath.Join(root, "missing-system-ca.pem")
	missingSystem, missingErr := captureWorkloadTrustMaterial(esconfig.ResolvedWorkloadVaultAuthPlan{CABundlePEM: exactVault}, missingPath)
	t.Logf("missing system CA refusal: %v", missingErr)
	if missingErr == nil || len(missingSystem.vaultCACertBytes) != 0 || len(missingSystem.workloadTLSBundleBytes) != 0 {
		t.Fatal("missing system CA was accepted")
	}
}

func TestResolvedPlanRulesMaterialBudgetCountsEveryComponentAndRefusesOverLimit(t *testing.T) {
	bigPayload := make([]byte, maxResolvedExecutionMaterialBytes-3)
	componentFacts := func() resolvedMaterialFacts {
		return resolvedMaterialFacts{
			payloadBytes:        bigPayload,
			runtimeSupportBytes: []byte("r"),
			trust: resolvedTrustMaterial{
				vaultCACertBytes:       []byte("v"),
				workloadTLSBundleBytes: []byte("t"),
			},
		}
	}
	componentExact := componentFacts()
	componentMaterial, componentErr := newResolvedExecutionMaterial(&componentExact)
	if componentErr != nil {
		t.Fatalf("exact component material limit: %v", componentErr)
	}
	if componentMaterial.payloadBytes == nil || componentExact.payloadBytes != nil {
		t.Fatal("exact component material did not transfer payload ownership")
	}
	for _, row := range []struct {
		name   string
		mutate func(*resolvedMaterialFacts)
	}{
		{"runtime support", func(f *resolvedMaterialFacts) { f.runtimeSupportBytes = []byte("rr") }},
		{"vault CA", func(f *resolvedMaterialFacts) { f.trust.vaultCACertBytes = []byte("vv") }},
		{"TLS bundle", func(f *resolvedMaterialFacts) { f.trust.workloadTLSBundleBytes = []byte("tt") }},
	} {
		t.Run(row.name, func(t *testing.T) {
			over := componentFacts()
			row.mutate(&over)
			got, refusal := newResolvedExecutionMaterial(&over)
			t.Logf("aggregate component refusal for %s: %v", row.name, refusal)
			if refusal == nil {
				t.Fatalf("over-limit component material was accepted: %+v", got)
			}
			if got.payloadBytes != nil || got.runtimeSupportBytes != nil || got.mounts != nil ||
				got.trust.vaultCACertBytes != nil || got.trust.workloadTLSBundleBytes != nil {
				t.Fatalf("refused component material returned data: %+v", got)
			}
			if over.payloadBytes == nil || over.trust.vaultCACertBytes == nil {
				t.Fatal("refused component material cleared source facts")
			}
		})
	}

	exactFacts := func() resolvedMaterialFacts {
		return resolvedMaterialFacts{
			payloadBytes:        bigPayload[:maxResolvedExecutionMaterialBytes-6],
			runtimeSupportBytes: []byte("r"),
			mounts: []validatedMountArchive{{
				compressedBytes: []byte("c"),
				entries: []validatedMountEntry{{
					name:     "n",
					contents: []byte("b"),
				}},
			}},
			trust: resolvedTrustMaterial{
				vaultCACertBytes:       []byte("v"),
				workloadTLSBundleBytes: []byte("t"),
			},
		}
	}
	facts := exactFacts()
	material, err := newResolvedExecutionMaterial(&facts)
	if err != nil {
		t.Fatalf("exact aggregate material limit: %v", err)
	}
	if material.payloadBytes == nil || facts.payloadBytes != nil {
		t.Fatal("exact aggregate material did not transfer payload ownership")
	}

	overLimit := []struct {
		name   string
		mutate func(*resolvedMaterialFacts)
	}{
		{"archive bytes", func(f *resolvedMaterialFacts) {
			f.mounts[0].compressedBytes = []byte("cc")
		}},
		{"entry name", func(f *resolvedMaterialFacts) {
			f.mounts[0].entries[0].name = "nn"
		}},
		{"entry contents", func(f *resolvedMaterialFacts) {
			f.mounts[0].entries[0].contents = []byte("bb")
		}},
	}
	for _, row := range overLimit {
		t.Run(row.name, func(t *testing.T) {
			over := exactFacts()
			row.mutate(&over)
			got, refusal := newResolvedExecutionMaterial(&over)
			t.Logf("aggregate material refusal for %s: %v", row.name, refusal)
			if refusal == nil {
				t.Fatalf("over-limit material was accepted: %+v", got)
			}
			if got.payloadBytes != nil || got.runtimeSupportBytes != nil || got.mounts != nil ||
				got.trust.vaultCACertBytes != nil || got.trust.workloadTLSBundleBytes != nil {
				t.Fatalf("refused material returned data: %+v", got)
			}
			if over.payloadBytes == nil || over.mounts == nil || over.trust.vaultCACertBytes == nil {
				t.Fatal("refused material cleared source facts")
			}
		})
	}

	noFacts, nilRefusal := newResolvedExecutionMaterial(nil)
	t.Logf("nil material facts refusal: %v", nilRefusal)
	if nilRefusal == nil || noFacts.payloadBytes != nil || noFacts.runtimeSupportBytes != nil ||
		noFacts.mounts != nil || noFacts.trust.vaultCACertBytes != nil || noFacts.trust.workloadTLSBundleBytes != nil {
		t.Fatalf("nil material facts = %+v, %v", noFacts, nilRefusal)
	}
}

func TestResolvedPlanRulesRunAndNomadProjectionsOwnMutableFacts(t *testing.T) {
	plan := newResolvedExecutionPlan(resolvedPlanFacts{
		runtimeCommand: resolvedRuntimeCommand{
			executable: executionRuntimeSupportPath,
			arguments:  []string{"supervisor", "--", "first"},
		},
		semanticEnvironment: map[string]string{"APP_MODE": "test"},
		mounts: []resolvedMountPlan{{
			artifactDigest: labeledDigest("44"),
			targetPath:     "/execution/mounts/config",
			readOnly:       true,
		}},
		jobEnvelope: resolvedJobEnvelope{securityOptions: []string{"no-new-privileges"}},
	})
	host := newHostMaterializationContext(
		t.TempDir(),
		t.TempDir(),
		executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()},
		"/run/spire/sockets",
		"dc1",
	)
	run := newResolvedRunProjection(plan, host, grantCaller(testGrantCaller), newExecutionLocatorFromRunID("run-0123456789abcdef"))
	run.mounts[0].targetPath = "/execution/mounts/mutated"
	run.jobEnvelope.securityOptions[0] = "mutated"
	if plan.mounts[0].targetPath != "/execution/mounts/config" {
		t.Fatal("run mounts alias plan mounts")
	}
	if plan.jobEnvelope.securityOptions[0] != "no-new-privileges" {
		t.Fatal("run job envelope aliases plan security options")
	}
	stagedMounts := []stagedRuntimeMount{{
		sourceDir:  "/captured/source",
		targetPath: "/execution/mounts/config",
		readOnly:   true,
	}}
	job := run.nomadJobProjection(stagedMounts)
	job.jobEnvelope.securityOptions[0] = "job-mutated"
	job.datacenters[0] = "dc-mutated"
	if run.jobEnvelope.securityOptions[0] != "mutated" {
		t.Fatal("nomad job envelope aliases run security options")
	}
	if plan.jobEnvelope.securityOptions[0] != "no-new-privileges" {
		t.Fatal("nomad projection mutation reached plan security options")
	}
	if run.datacenters[0] != "dc1" {
		t.Fatal("nomad datacenters alias run datacenters")
	}
}

func TestResolvedPlanRulesResolvedExecutionRetainsMountTrustSubjectsInOrder(t *testing.T) {
	fixture := newTrustRecheckFixtureWithMountArtifacts(t, 2, "/execution/mounts/one", "/execution/mounts/two")
	resolved, refusal := fixture.service.resolveExecutionForSubmit(testCallerContext(), fixture.request)
	t.Logf("mount resolution refusal: %+v", refusal)
	if refusal != nil {
		t.Fatalf("resolve execution with two mounts: %+v", refusal)
	}
	if len(resolved.trustSubjects) != 3 {
		t.Fatalf("trust subjects = %d, want main and two mounts", len(resolved.trustSubjects))
	}
	if resolved.trustSubjects[0].artifactDigest != fixture.artifact.discovery.Artifact.ArtifactDigest ||
		resolved.trustSubjects[0].mount {
		t.Fatalf("main trust subject = %+v", resolved.trustSubjects[0])
	}
	for index, mount := range fixture.mounts {
		subject := resolved.trustSubjects[index+1]
		if subject.artifactDigest != mount.discovery.Artifact.ArtifactDigest ||
			subject.signerKeyID != mount.evidence.Seal.KeyID || !subject.mount {
			t.Fatalf("mount %d trust subject = %+v", index, subject)
		}
	}
}
