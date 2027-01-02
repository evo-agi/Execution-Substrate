package app_test

import (
	"strings"

	"execution-substrate/es/admission"
	esconfig "execution-substrate/es/config"
)

// laneGrant returns an admission policy with one grant: a run on the agent
// profile gets the lane example-lane when ES's caller <callerPath> asks for it
// and operator/local published its artifact, signed with signerKeyID. ES admits a
// run that requests the network only with such a grant.
func laneGrant(callerPath string) func(signerKeyID string) *esconfig.AdmissionPolicyConfig {
	return func(signerKeyID string) *esconfig.AdmissionPolicyConfig {
		kind, address := "service", "10.77.0.1:8080"
		return &esconfig.AdmissionPolicyConfig{WorkloadGrants: &esconfig.WorkloadGrantsConfig{
			EgressLanes: []esconfig.EgressLaneConfig{{
				Name:      "example-lane",
				Endpoints: []esconfig.LaneEndpointConfig{{Type: &kind, Address: &address}},
			}},
			Rules: []esconfig.WorkloadGrantRuleConfig{{
				ID:                 "one-caller",
				PublisherPrincipal: "spiffe://execution.internal/operator/local",
				CallerPrincipal:    "spiffe://execution.internal/" + callerPath,
				SignerKeyID:        signerKeyID,
				ArtifactType:       "static-script",
				RuntimeProfile:     esconfig.WorkloadGrantRuntimeProfileAgent,
				EgressLane:         "example-lane",
			}},
		}}
	}
}

// agentProfileForTests is an agent profile for tests that start no run on it.
func agentProfileForTests() esconfig.AgentRuntimeProfileConfig {
	return esconfig.AgentRuntimeProfileConfig{
		Enabled: true, Image: "registry.example/agent@sha256:" + strings.Repeat("a", 64),
		MaxTimeoutSeconds: 60, MaxCPU: 500, MaxMemoryMB: 256, MaxProcesses: 64,
	}
}

// onAgentProfile makes a request ask for the agent profile, the only one on
// which a run may have a network.
func onAgentProfile(request *admission.PrepareRequest) {
	request.Invocation.Annotations = map[string]string{"execution_substrate.runtime_profile": esconfig.WorkloadGrantRuntimeProfileAgent}
}
