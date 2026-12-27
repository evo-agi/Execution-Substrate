package admission

import (
	"fmt"
	"net/http"
	"strings"

	esconfig "execution-substrate/es/config"
)

const (
	runtimeProfileAnnotationKey           = "execution_substrate.runtime_profile"
	runtimeProfileDefaultStaticScript     = "static-script/default"
	runtimeProfileControlPlaneNormalShell = "control-plane-normal-shell/v1"
	runtimeProfileAgent                   = "agent/v1"
	codexCredentialSourceWorkloadVault    = "workload_vault"
	codexCLIPathEnvKey                    = "EXEC_CODEX_CLI_PATH"
	codexCredentialSourceEnvKey           = "EXEC_CODEX_CREDENTIAL_SOURCE"
	codexCredentialVaultSecretPathEnvKey  = "EXEC_CODEX_CREDENTIAL_VAULT_SECRET_PATH"
	codexCredentialVaultSecretFieldEnvKey = "EXEC_CODEX_CREDENTIAL_VAULT_SECRET_FIELD"
)

type executionRuntimeProfile struct {
	name  string
	image string
	env   map[string]string
	// agent holds the run's limits when the profile is the agent profile, and
	// is nil for every other profile. A run whose profile has it gets the
	// agent container and no workload identity (contracts.md section 6, agent
	// runtime profile).
	agent *agentRunLimits
}

// agentRunLimits are the limits of one run on the agent profile: what the
// request asks for, held to the owner's maxima, or the maxima themselves
// where it asks for nothing.
type agentRunLimits struct {
	timeoutSeconds int
	cpu            int
	memoryMB       int
	maxProcesses   int
}

func (s *Service) validateRuntimeProfileForPrepare(req PrepareRequest, prepared preparedAdmission) *Error {
	_, err := resolveExecutionRuntimeProfile(s.cfg.Execution, req, prepared.artifact)
	return err
}

func resolveExecutionRuntimeProfile(cfg esconfig.ExecutionConfig, req PrepareRequest, artifact preparedArtifact) (executionRuntimeProfile, *Error) {
	requested := strings.TrimSpace(req.Invocation.Annotations[runtimeProfileAnnotationKey])
	if requested == "" {
		return executionRuntimeProfile{
			name:  runtimeProfileDefaultStaticScript,
			image: strings.TrimSpace(cfg.BaseImage),
		}, nil
	}

	switch requested {
	case runtimeProfileControlPlaneNormalShell:
		return resolveControlPlaneNormalShellRuntimeProfile(cfg, artifact)
	case runtimeProfileAgent:
		return resolveAgentRuntimeProfile(cfg, req, artifact)
	default:
		return executionRuntimeProfile{}, unsupportedRuntimeProfileError(fmt.Sprintf("unsupported runtime profile %q", requested))
	}
}

func resolveControlPlaneNormalShellRuntimeProfile(cfg esconfig.ExecutionConfig, artifact preparedArtifact) (executionRuntimeProfile, *Error) {
	profileCfg := cfg.RuntimeProfiles.ControlPlaneNormalShell
	if !profileCfg.Enabled {
		return executionRuntimeProfile{}, unsupportedRuntimeProfileError("runtime profile control-plane-normal-shell/v1 is not enabled")
	}
	if artifact.manifest.ArtifactType != "static-script" {
		return executionRuntimeProfile{}, unsupportedRuntimeProfileError("runtime profile control-plane-normal-shell/v1 requires static-script artifacts")
	}
	if !artifact.networkAccess {
		return executionRuntimeProfile{}, unsupportedRuntimeProfileError("runtime profile control-plane-normal-shell/v1 requires network_access=true")
	}

	return executionRuntimeProfile{
		name:  runtimeProfileControlPlaneNormalShell,
		image: strings.TrimSpace(profileCfg.Image),
		env: map[string]string{
			codexCLIPathEnvKey:                    strings.TrimSpace(profileCfg.CodexCLIPath),
			codexCredentialSourceEnvKey:           codexCredentialSourceWorkloadVault,
			codexCredentialVaultSecretPathEnvKey:  strings.TrimSpace(profileCfg.CredentialVaultSecretPath),
			codexCredentialVaultSecretFieldEnvKey: strings.TrimSpace(profileCfg.CredentialVaultSecretField),
		},
	}, nil
}

func resolveAgentRuntimeProfile(cfg esconfig.ExecutionConfig, req PrepareRequest, artifact preparedArtifact) (executionRuntimeProfile, *Error) {
	profileCfg := cfg.RuntimeProfiles.Agent
	if !profileCfg.Enabled {
		return executionRuntimeProfile{}, unsupportedRuntimeProfileError("runtime profile agent/v1 is not enabled")
	}
	if artifact.manifest.ArtifactType != "static-script" {
		return executionRuntimeProfile{}, unsupportedRuntimeProfileError("runtime profile agent/v1 requires static-script artifacts")
	}
	// Until WI-4 there is no network an agent run may have: every lane is
	// realized as the bridge network, which reaches the workload-zone Vault.
	// ES startup refuses a grant of one (es/config,
	// validateRuntimeProfileMayUseLane). This check does not rely on it: it
	// refuses the run whatever the grants say.
	if artifact.networkAccess {
		return executionRuntimeProfile{}, networkAccessNotGrantedError()
	}
	limits, limitErr := resolveAgentRunLimits(profileCfg, req)
	if limitErr != nil {
		return executionRuntimeProfile{}, limitErr
	}
	return executionRuntimeProfile{
		name:  runtimeProfileAgent,
		image: profileCfg.Image,
		agent: &limits,
	}, nil
}

// resolveAgentRunLimits holds a request to the owner's maxima. It refuses a
// value above one and never lowers it: a run under other limits than its
// caller asked for could look like a result it is not.
func resolveAgentRunLimits(profileCfg esconfig.AgentRuntimeProfileConfig, req PrepareRequest) (agentRunLimits, *Error) {
	limits := agentRunLimits{
		timeoutSeconds: profileCfg.MaxTimeoutSeconds,
		cpu:            profileCfg.MaxCPU,
		memoryMB:       profileCfg.MaxMemoryMB,
		maxProcesses:   profileCfg.MaxProcesses,
	}
	if req.TimeoutSeconds > limits.timeoutSeconds {
		return agentRunLimits{}, resourceLimitExceededError("timeout_seconds", limits.timeoutSeconds)
	}
	if req.TimeoutSeconds > 0 {
		limits.timeoutSeconds = req.TimeoutSeconds
	}
	if req.Resources == nil {
		return limits, nil
	}
	if req.Resources.CPU > limits.cpu {
		return agentRunLimits{}, resourceLimitExceededError("resources.cpu", limits.cpu)
	}
	if req.Resources.CPU < esconfig.MinimumAgentCPU {
		return agentRunLimits{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeInvalidRequest,
			Message: fmt.Sprintf("resources.cpu must be at least %d for runtime profile agent/v1", esconfig.MinimumAgentCPU),
		}
	}
	if req.Resources.MemoryMB > limits.memoryMB {
		return agentRunLimits{}, resourceLimitExceededError("resources.memory_mb", limits.memoryMB)
	}
	limits.cpu = req.Resources.CPU
	limits.memoryMB = req.Resources.MemoryMB
	return limits, nil
}

func resourceLimitExceededError(field string, maximum int) *Error {
	return &Error{
		Status:  http.StatusForbidden,
		Code:    codeResourceLimitExceeded,
		Message: fmt.Sprintf("%s is above the owner's maximum for runtime profile agent/v1: ask for at most %d", field, maximum),
	}
}

func unsupportedRuntimeProfileError(message string) *Error {
	return &Error{
		Status:  http.StatusBadRequest,
		Code:    codeUnsupportedRuntimeProfile,
		Message: message,
	}
}
