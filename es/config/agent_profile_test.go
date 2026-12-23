package config

import (
	"fmt"
	"strings"
	"testing"
)

const testAgentImageDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validAgentRuntimeProfileConfig() AgentRuntimeProfileConfig {
	return AgentRuntimeProfileConfig{
		Enabled:           true,
		Image:             "registry.example/agents/claude-code@sha256:" + testAgentImageDigest,
		MaxTimeoutSeconds: 3600,
		MaxCPU:            2000,
		MaxMemoryMB:       4096,
		MaxProcesses:      512,
	}
}

func executionConfigWithAgentProfile(profile AgentRuntimeProfileConfig) ExecutionConfig {
	return ExecutionConfig{
		StagingRootDir:             "/tmp/es-stage",
		ResultsRootDir:             "/tmp/es-results",
		BaseImage:                  "alpine:3.20",
		RuntimeSupportBinary:       "/usr/local/bin/es-runtime-support",
		SPIREWorkloadAPISocketPath: "/run/spire/sockets/agent.sock",
		RuntimeProfiles:            RuntimeProfilesConfig{Agent: profile},
		RetainedResultAuth:         RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: "/tmp/es-auth/key"},
	}
}

func TestAgentRuntimeProfileLimitsAreAcceptedAtTheirEdges(t *testing.T) {
	for name, change := range map[string]func(*AgentRuntimeProfileConfig){
		"typical":                  func(*AgentRuntimeProfileConfig) {},
		"shortest time":            func(c *AgentRuntimeProfileConfig) { c.MaxTimeoutSeconds = 1 },
		"longest time":             func(c *AgentRuntimeProfileConfig) { c.MaxTimeoutSeconds = 86400 },
		"least CPU":                func(c *AgentRuntimeProfileConfig) { c.MaxCPU = 100 },
		"most CPU":                 func(c *AgentRuntimeProfileConfig) { c.MaxCPU = 2147483647 },
		"most memory":              func(c *AgentRuntimeProfileConfig) { c.MaxMemoryMB = 2147483647 },
		"least memory":             func(c *AgentRuntimeProfileConfig) { c.MaxMemoryMB = 64 },
		"fewest processes":         func(c *AgentRuntimeProfileConfig) { c.MaxProcesses = 32 },
		"most processes":           func(c *AgentRuntimeProfileConfig) { c.MaxProcesses = 32768 },
		"disabled and left out":    func(c *AgentRuntimeProfileConfig) { *c = AgentRuntimeProfileConfig{} },
		"disabled with tagged img": func(c *AgentRuntimeProfileConfig) { *c = AgentRuntimeProfileConfig{Image: "agent:latest"} },
	} {
		profile := validAgentRuntimeProfileConfig()
		change(&profile)
		if err := executionConfigWithAgentProfile(profile).Validate("execution"); err != nil {
			t.Errorf("%s: Validate() = %v, want no error", name, err)
		}
	}
}

func TestAgentRuntimeProfileRefusesMissingAndOutOfRangeLimits(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*AgentRuntimeProfileConfig)
		want   string
	}{
		"no image":              {func(c *AgentRuntimeProfileConfig) { c.Image = "" }, "agent.image must be an image pinned by digest"},
		"no time limit":         {func(c *AgentRuntimeProfileConfig) { c.MaxTimeoutSeconds = 0 }, "agent.max_timeout_seconds must be from 1 to 86400"},
		"negative time limit":   {func(c *AgentRuntimeProfileConfig) { c.MaxTimeoutSeconds = -1 }, "agent.max_timeout_seconds must be from 1 to 86400"},
		"time over a day":       {func(c *AgentRuntimeProfileConfig) { c.MaxTimeoutSeconds = 86401 }, "agent.max_timeout_seconds must be from 1 to 86400"},
		"no CPU limit":          {func(c *AgentRuntimeProfileConfig) { c.MaxCPU = 0 }, "agent.max_cpu must be from 100 to 2147483647"},
		"CPU below the least":   {func(c *AgentRuntimeProfileConfig) { c.MaxCPU = 99 }, "agent.max_cpu must be from 100 to 2147483647"},
		"CPU above the most":    {func(c *AgentRuntimeProfileConfig) { c.MaxCPU = 2147483648 }, "agent.max_cpu must be from 100 to 2147483647"},
		"no memory limit":       {func(c *AgentRuntimeProfileConfig) { c.MaxMemoryMB = 0 }, "agent.max_memory_mb must be from 64 to 2147483647"},
		"memory below least":    {func(c *AgentRuntimeProfileConfig) { c.MaxMemoryMB = 63 }, "agent.max_memory_mb must be from 64 to 2147483647"},
		"memory above the most": {func(c *AgentRuntimeProfileConfig) { c.MaxMemoryMB = 2147483648 }, "agent.max_memory_mb must be from 64 to 2147483647"},
		"no process limit":      {func(c *AgentRuntimeProfileConfig) { c.MaxProcesses = 0 }, "agent.max_processes must be from 32 to 32768"},
		"too few processes":     {func(c *AgentRuntimeProfileConfig) { c.MaxProcesses = 31 }, "agent.max_processes must be from 32 to 32768"},
		"unlimited processes":   {func(c *AgentRuntimeProfileConfig) { c.MaxProcesses = -1 }, "agent.max_processes must be from 32 to 32768"},
		"too many processes":    {func(c *AgentRuntimeProfileConfig) { c.MaxProcesses = 32769 }, "agent.max_processes must be from 32 to 32768"},
		"image pinned by a tag": {func(c *AgentRuntimeProfileConfig) { c.Image = "agent:v1" }, "agent.image must be an image pinned by digest"},
	} {
		profile := validAgentRuntimeProfileConfig()
		tc.change(&profile)
		err := executionConfigWithAgentProfile(profile).Validate("execution")
		if err == nil || !strings.Contains(err.Error(), "execution.runtime_profiles."+tc.want) {
			t.Errorf("%s: Validate() = %v, want an error containing %q", name, err, tc.want)
		}
	}
}

// Only a name and a digest say which image runs. A tag moves, and Nomad drops
// a tag that stands before a digest.
func TestAgentRuntimeProfileImageMustBePinnedByDigestAlone(t *testing.T) {
	digest := "@sha256:" + testAgentImageDigest
	for _, image := range []string{
		"agent" + digest,
		"library/agent" + digest,
		"registry.example/agent" + digest,
		"registry.example:5000/team/agent" + digest,
		"localhost:5000/agent" + digest,
		"10.0.0.7:5000/agent" + digest,
		"Registry.Example/a/b/c__d.e-f--g_h" + digest,
		strings.Repeat("a", 255) + digest,
	} {
		if !isDigestPinnedImage(image) {
			t.Errorf("isDigestPinnedImage(%q) = false, want true", image)
		}
	}
	for _, image := range []string{
		"", "agent", "agent:latest", digest, "sha256:" + testAgentImageDigest, testAgentImageDigest,
		"agent:v1" + digest,
		"registry.example:5000/agent:v1" + digest,
		"registry.example:5000" + digest,
		"agent@sha256:" + testAgentImageDigest[:63],
		"agent@sha256:" + testAgentImageDigest + "0",
		"agent@sha256:" + strings.ToUpper(testAgentImageDigest),
		"agent@sha512:" + testAgentImageDigest + testAgentImageDigest,
		"agent" + digest + digest,
		" agent" + digest, "agent" + digest + " ", "agent" + digest + "\n", "ag ent" + digest,
		"Agent" + digest, "registry.example//agent" + digest, "/agent" + digest, "agent/" + digest,
		"team/agent:v1" + digest, "registry.example/team/agent:v1" + digest, "team/Agent" + digest, "agent-" + digest, "team./agent" + digest, "agent_/one" + digest,
		"registry.example/../agent" + digest, "https://registry.example/agent" + digest,
		"registry.example:/agent" + digest, "registry.example:123456/agent" + digest,
		"${attr.unique.hostname}/agent" + digest, "agent\x00" + digest,
		strings.Repeat("a", 256) + digest,
	} {
		if isDigestPinnedImage(image) {
			t.Errorf("isDigestPinnedImage(%q) = true, want false", image)
		}
	}
}

func TestAgentRuntimeProfileAloneMakesSubmitConfigured(t *testing.T) {
	var cfg Config
	cfg.Execution.RuntimeProfiles.Agent.Enabled = true
	if !cfg.SubmitConfigured() {
		t.Fatal("SubmitConfigured() = false with only the agent profile enabled: ES would start without the settings the profile needs")
	}
}

func agentGrantsConfig(lane string) *WorkloadGrantsConfig {
	grants := validWorkloadGrantsConfig()
	grants.Rules[0].RuntimeProfile = WorkloadGrantRuntimeProfileAgent
	grants.Rules[0].EgressLane = lane
	return grants
}

// Until WI-3, ES does not start when a grant gives the agent profile a lane
// that reaches the workload-zone Vault, whether or not the profile is
// enabled (contracts.md section 5B).
func TestStartupRefusesAnAgentProfileGrantOfALaneThatReachesVault(t *testing.T) {
	refusal := fmt.Sprintf("admission_policy.workload_grants.rules[0] must not give runtime_profile %q an egress_lane with reaches_workload_vault true: remove its egress_lane", WorkloadGrantRuntimeProfileAgent)
	for name, enabled := range map[string]bool{"profile disabled": false, "profile enabled": true} {
		t.Run(name, func(t *testing.T) {
			grants := fmt.Sprintf(`"admission_policy": {"workload_grants": {
    "egress_lanes": [{"name": "unrestricted", "reaches_workload_vault": true}],
    "rules": [{"id": "agent", "publisher_principal": "spiffe://execution.internal/operator/local",
      "caller_principal": "spiffe://execution.internal/operator/local", "signer_key_id": "test-key", "artifact_type": "static-script", "runtime_profile": "agent/v1",
      "egress_lane": "unrestricted"}]}},
  "workload_vault_auth"`)
			raw := strings.Replace(validTestConfigJSON(), `"workload_vault_auth"`, grants, 1)
			if enabled {
				raw = strings.Replace(raw, `"workload_vault_auth"`, fmt.Sprintf(`"execution": {
    "staging_root_dir": "/srv/es-stage", "results_root_dir": "/srv/es-results", "base_image": "alpine:3.20",
    "runtime_support_binary": "/usr/local/bin/es-runtime-support", "spire_workload_api_socket_path": "/run/spire/sockets/agent.sock",
    "retained_result_auth": {"store_id": "test_store", "key_id": "test_key", "key_file": "/srv/es-auth/key"},
    "runtime_profiles": {"agent": {"enabled": true, "image": "agent@sha256:%s", "max_timeout_seconds": 60, "max_cpu": 500, "max_memory_mb": 256, "max_processes": 64}}},
  "nomad": {"base_url": "https://127.0.0.1:4646", "server_name": "server.global.nomad", "root_ca_file": "/srv/nomad/ca.pem",
    "server_spki_sha256": "%s", "datacenter": "dc1", "timeout_seconds": 5, "token_file": "/srv/nomad/token"},
  "workload_vault_auth"`, testAgentImageDigest, testAgentImageDigest), 1)
			}
			if _, err := Load(writeTempConfig(t, raw)); err == nil || err.Error() != refusal && !strings.HasSuffix(err.Error(), refusal) {
				t.Fatalf("Load() = %v, want the refusal %q", err, refusal)
			}
			// The lane is what ES refuses: without it, the same file loads.
			withoutLane := strings.Replace(raw, `"runtime_profile": "agent/v1",
      "egress_lane": "unrestricted"}`, `"runtime_profile": "agent/v1"}`, 1)
			if withoutLane == raw {
				t.Fatal("removing the lane changed nothing")
			}
			cfg, err := Load(writeTempConfig(t, withoutLane))
			if err != nil {
				t.Fatalf("Load() without the lane = %v, want no error", err)
			}
			if cfg.Execution.RuntimeProfiles.Agent.Enabled != enabled {
				t.Fatalf("agent profile enabled = %v, want %v", cfg.Execution.RuntimeProfiles.Agent.Enabled, enabled)
			}
		})
	}
	if err := configWithWorkloadGrants(agentGrantsConfig("")).Validate(); err != nil {
		t.Fatalf("a rule for the agent profile without a lane: %v", err)
	}
	// Any rule is checked, not only the first.
	grants := agentGrantsConfig(WorkloadEgressLaneUnrestricted)
	grants.Rules[0], grants.Rules[1] = grants.Rules[1], grants.Rules[0]
	if err := configWithWorkloadGrants(grants).Validate(); err == nil || !strings.Contains(err.Error(), "rules[1] must not give runtime_profile") {
		t.Fatalf("Validate() with the agent rule last = %v, want its refusal", err)
	}
}

// The refusal follows what the lane reaches, not what it is called, so it
// also covers the lanes WI-4 adds.
func TestAgentProfileLaneRefusalFollowsWhatTheLaneReaches(t *testing.T) {
	for _, tc := range []struct {
		profile string
		reaches bool
		refused bool
	}{
		{WorkloadGrantRuntimeProfileAgent, true, true},
		{WorkloadGrantRuntimeProfileAgent, false, false},
		{WorkloadGrantRuntimeProfileDefault, true, false},
		{WorkloadGrantRuntimeProfileControlPlaneNormalShell, true, false},
	} {
		err := validateRuntimeProfileMayUseLane("rules[0]", tc.profile, tc.reaches)
		if (err != nil) != tc.refused {
			t.Errorf("profile %s, lane reaches Vault %v: error %v, want refused %v", tc.profile, tc.reaches, err, tc.refused)
		}
	}
}
