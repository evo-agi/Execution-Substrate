package admission

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	esconfig "execution-substrate/es/config"
)

const (
	runtimeProfileAnnotationKey       = "execution_substrate.runtime_profile"
	runtimeProfileDefaultStaticScript = "static-script/default"
	runtimeProfileAgent               = "agent/v1"
)

type executionRuntimeProfile struct {
	name  string
	image string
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

// runLimits are the limits that the job of a run gets. timeoutSeconds is 0 for
// a run without a time limit.
type runLimits struct {
	timeoutSeconds int
	cpu            int
	memoryMB       int
}

// limits returns what a run on the profile gets for req, also where req asks
// for nothing. The job and the record of admission decisions both take it from
// here.
func (p executionRuntimeProfile) limits(req PrepareRequest) runLimits {
	if p.agent != nil {
		return runLimits{timeoutSeconds: p.agent.timeoutSeconds, cpu: p.agent.cpu, memoryMB: p.agent.memoryMB}
	}
	cpu, memoryMB := resolveTaskResources(req.Resources)
	return runLimits{timeoutSeconds: req.TimeoutSeconds, cpu: cpu, memoryMB: memoryMB}
}

func (s *Service) validateRuntimeProfileForPrepare(req PrepareRequest, prepared preparedAdmission) *Error {
	_, err := resolveExecutionRuntimeProfile(s.cfg.Execution, req, prepared.artifact)
	return err
}

func resolveExecutionRuntimeProfile(cfg esconfig.ExecutionConfig, req PrepareRequest, artifact preparedArtifact) (executionRuntimeProfile, *Error) {
	if err := validateRuntimeProfileAnnotationKeys(req.Invocation.Annotations); err != nil {
		return executionRuntimeProfile{}, err
	}
	requested := strings.TrimSpace(req.Invocation.Annotations[runtimeProfileAnnotationKey])
	if requested == "" {
		return executionRuntimeProfile{
			name:  runtimeProfileDefaultStaticScript,
			image: strings.TrimSpace(cfg.BaseImage),
		}, nil
	}

	switch requested {
	case runtimeProfileAgent:
		return resolveAgentRuntimeProfile(cfg, req, artifact)
	default:
		return executionRuntimeProfile{}, quotingRequestError(http.StatusBadRequest, codeUnsupportedRuntimeProfile, "unsupported runtime profile", fmt.Sprintf(" %q", requested), "")
	}
}

// validateRuntimeProfileAnnotationKeys refuses an annotation key that a caller
// mistook for the runtime profile annotation. It looks at every key before the
// profile is resolved, whatever the value is and whether or not the right key
// is also present. With more than one such key it names the first in sorted
// order, so the answer does not depend on map iteration.
func validateRuntimeProfileAnnotationKeys(annotations map[string]string) *Error {
	var lookalikes []string
	for key := range annotations {
		if key == runtimeProfileAnnotationKey {
			continue
		}
		if normalizedRuntimeProfileAnnotationKey(key) == runtimeProfileAnnotationKey {
			lookalikes = append(lookalikes, key)
		}
	}
	if len(lookalikes) == 0 {
		return nil
	}
	sort.Strings(lookalikes)
	return quotingRequestError(http.StatusBadRequest, codeUnsupportedRuntimeProfile, "annotation", fmt.Sprintf(" %q", lookalikes[0]), fmt.Sprintf(" is not a runtime profile annotation: write it as %q", runtimeProfileAnnotationKey))
}

// normalizedRuntimeProfileAnnotationKey copies key with ASCII letters A to Z
// made lower case, spaces and tabs removed wherever they stand, and each '-'
// written as '_'.
func normalizedRuntimeProfileAnnotationKey(key string) string {
	var normalized strings.Builder
	for i := 0; i < len(key); i++ {
		ch := key[i]
		switch {
		case ch >= 'A' && ch <= 'Z':
			normalized.WriteByte(ch + ('a' - 'A'))
		case ch == ' ' || ch == '\t':
		case ch == '-':
			normalized.WriteByte('_')
		default:
			normalized.WriteByte(ch)
		}
	}
	return normalized.String()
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
