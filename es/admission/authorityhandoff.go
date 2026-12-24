package admission

import "strings"

const (
	executionAuthorityPathNone         = "none"
	executionAuthorityIdentityModeNone = "none"

	executionAuthorityEvidenceSourceSubmittedRuntimeSpec = "submitted_runtime_spec"
	executionAuthorityEvidenceRuntimeProfile             = "es_selected_runtime_profile"
	executionAuthorityEvidenceIdentityHandoff            = "submitted_runtime_environment"

	executionAuthorityMetadataSchemaKey         = "execution_substrate.authority_handoff.schema"
	executionAuthorityMetadataSchemaVersion     = "v1"
	executionAuthorityMetadataRuntimeProfileKey = "execution_substrate.authority_handoff.runtime_profile"
	// ES no longer writes this key. The job of a run that an ES from before
	// runs lost their shared identity submitted has it.
	executionAuthorityMetadataWorkloadZoneVaultConfigKey = "execution_substrate.authority_handoff.workload_zone_vault_config_digest"
)

// buildExecutionAuthorityHandoff is the authority handoff of a run on the
// named runtime profile. No run has a workload identity, so the handoff says
// that and nothing more.
func buildExecutionAuthorityHandoff(runtimeProfileName string) ExecutionAuthorityHandoff {
	return ExecutionAuthorityHandoff{
		AuthorityPath:   executionAuthorityPathNone,
		RuntimeProfile:  ExecutionAuthorityRuntimeProfile{Name: runtimeProfileName},
		IdentityHandoff: ExecutionAuthorityIdentityHandoff{Mode: executionAuthorityIdentityModeNone},
		Evidence: ExecutionAuthorityEvidence{
			Source:          executionAuthorityEvidenceSourceSubmittedRuntimeSpec,
			RuntimeProfile:  executionAuthorityEvidenceRuntimeProfile,
			IdentityHandoff: executionAuthorityEvidenceIdentityHandoff,
		},
	}
}

func executionAuthorityMetadata(authority resolvedAuthorityPlan) map[string]any {
	return map[string]any{
		executionAuthorityMetadataSchemaKey:         executionAuthorityMetadataSchemaVersion,
		executionAuthorityMetadataRuntimeProfileKey: authority.runtimeProfileName,
	}
}

// submittedIdentityEnvKeys are the environment variables that hand a run a
// workload identity or a Vault. The job of a run that an ES from before runs
// lost their shared identity submitted has the first six at least. No job of
// this ES has any, and no caller can set one (reservedRuntimeEnvKeys).
var submittedIdentityEnvKeys = []string{
	runtimeIdentityEndpointEnvKey,
	"VAULT_ADDR",
	"EXEC_WORKLOAD_VAULT_AUTH_MODE",
	"EXEC_WORKLOAD_VAULT_AUTH_MOUNT",
	"EXEC_WORKLOAD_VAULT_AUTH_ROLE",
	"EXEC_WORKLOAD_VAULT_JWT_AUDIENCE",
	"VAULT_CACERT",
	"SSL_CERT_FILE",
}

// executionAuthorityHandoffFromSubmittedRuntimeSpec recovers a run's handoff
// from its job. ES reports none for a job that carries any part of an
// identity: that run was submitted by an older ES and has the identity all
// runs shared, so "none" would be false.
func executionAuthorityHandoffFromSubmittedRuntimeSpec(jobMeta map[string]string, env map[string]string) (*ExecutionAuthorityHandoff, bool) {
	runtimeProfileName := strings.TrimSpace(jobMeta[executionAuthorityMetadataRuntimeProfileKey])
	if runtimeProfileName == "" {
		return nil, false
	}
	if _, present := jobMeta[executionAuthorityMetadataWorkloadZoneVaultConfigKey]; present {
		return nil, false
	}
	for _, key := range submittedIdentityEnvKeys {
		if _, present := env[key]; present {
			return nil, false
		}
	}
	handoff := buildExecutionAuthorityHandoff(runtimeProfileName)
	return &handoff, true
}
