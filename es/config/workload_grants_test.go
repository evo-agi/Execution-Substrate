package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testLane is the name of the lane in the tests' configurations.
const testLane = "example-lane"

// testLaneConfig is a lane to some program at a private address.
func testLaneConfig(name string) EgressLaneConfig {
	kind, address := "service", "10.0.0.1:8080"
	return EgressLaneConfig{Name: name, Endpoints: []LaneEndpointConfig{{Type: &kind, Address: &address}}}
}

func validWorkloadGrantsConfig() *WorkloadGrantsConfig {
	return &WorkloadGrantsConfig{
		EgressLanes: []EgressLaneConfig{testLaneConfig(testLane)},
		Rules: []WorkloadGrantRuleConfig{
			{
				ID:                 "operator-default",
				PublisherPrincipal: "spiffe://execution.internal/operator/local",
				CallerPrincipal:    "spiffe://execution.internal/operator/local",
				SignerKeyID:        "test-key",
				ArtifactType:       "static-script",
				RuntimeProfile:     WorkloadGrantRuntimeProfileAgent,
				EgressLane:         testLane,
			},
			{
				ID:                 "alice-default",
				PublisherPrincipal: "spiffe://execution.internal/user/alice",
				CallerPrincipal:    "spiffe://execution.internal/user/alice",
				SignerKeyID:        "test-key",
				ArtifactType:       "static-script",
				RuntimeProfile:     WorkloadGrantRuntimeProfileAgent,
				EgressLane:         testLane,
			},
		},
	}
}

func configWithWorkloadGrants(grants *WorkloadGrantsConfig) Config {
	cfg := validTestConfig()
	cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{"operator/local", "user/alice"}
	cfg.AdmissionPolicy = &AdmissionPolicyConfig{WorkloadGrants: grants}
	return cfg
}

func TestWorkloadGrantsValidConfigurationValidates(t *testing.T) {
	if err := configWithWorkloadGrants(validWorkloadGrantsConfig()).Validate(); err != nil {
		t.Fatalf("valid workload grants: %v", err)
	}
	// No lanes and no rules is valid: it admits only runs without network.
	if err := configWithWorkloadGrants(&WorkloadGrantsConfig{}).Validate(); err != nil {
		t.Fatalf("empty workload grants: %v", err)
	}
	// A rule may grant nothing; it then admits only runs without network.
	grants := validWorkloadGrantsConfig()
	grants.Rules[0].EgressLane = ""
	if err := configWithWorkloadGrants(grants).Validate(); err != nil {
		t.Fatalf("rule without a lane: %v", err)
	}
}

func TestWorkloadGrantsLoadFromJSONAndRefuseIdentityFieldsUntilIdentitiesLand(t *testing.T) {
	grants := `"admission_policy": {"workload_grants": {
    "egress_lanes": [{"name": "example-lane", "endpoints": [{"type": "service", "address": "10.0.0.1:8080"}]}],
    "rules": [{"id": "operator-default", "publisher_principal": "spiffe://execution.internal/operator/local",
      "caller_principal": "spiffe://execution.internal/operator/local", "signer_key_id": "test-key", "artifact_type": "static-script", "runtime_profile": "agent/v1",
      "egress_lane": "example-lane"}]}},
  "workload_vault_auth"`
	raw := strings.Replace(validTestConfigJSON(), `"workload_vault_auth"`, grants, 1)
	cfg, err := Load(writeTempConfig(t, raw))
	if err != nil {
		t.Fatalf("load config with workload grants: %v", err)
	}
	if cfg.AdmissionPolicy == nil || cfg.AdmissionPolicy.WorkloadGrants == nil || len(cfg.AdmissionPolicy.WorkloadGrants.Rules) != 1 {
		t.Fatalf("workload grants not loaded: %#v", cfg.AdmissionPolicy)
	}

	// Named workload identities land with WI-3. Until then the identity
	// fields are unknown keys, which ES config refuses.
	for name, replace := range map[string][2]string{
		"workload_identities": {`"egress_lanes"`, `"workload_identities": ["codex-agent"], "egress_lanes"`},
		"workload_identity":   {`"egress_lane": "example-lane"}`, `"egress_lane": "example-lane", "workload_identity": "codex-agent"}`},
		"mode":                {`"egress_lanes"`, `"mode": "disabled", "egress_lanes"`},
	} {
		changed := strings.Replace(raw, replace[0], replace[1], 1)
		if changed == raw {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := Load(writeTempConfig(t, changed)); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: Load error = %v, want an unknown field refusal", name, err)
		}
	}
}

func TestWorkloadGrantsRefuseInvalidConfiguration(t *testing.T) {
	cases := map[string]struct {
		change func(*WorkloadGrantsConfig)
		want   string
	}{
		// What a lane has to look like is in egress_lane_test.go.
		"lane without an endpoint": {func(g *WorkloadGrantsConfig) { g.EgressLanes[0].Endpoints = nil }, "egress_lanes[0].endpoints must have exactly one entry"},
		"lane for a profile that may have none": {func(g *WorkloadGrantsConfig) {
			g.Rules[1].RuntimeProfile = WorkloadGrantRuntimeProfileDefault
		}, `rules[1] must not give runtime_profile "static-script/default" an egress_lane, because only runs on "agent/v1" may have one: remove its egress_lane`},
		"duplicate lane": {func(g *WorkloadGrantsConfig) {
			g.EgressLanes = append(g.EgressLanes, g.EgressLanes[0])
		}, "egress_lanes[1].name must be unique"},
		"bad lane name":    {func(g *WorkloadGrantsConfig) { g.EgressLanes[0].Name = "Example-lane" }, "must be 1 to 63 characters"},
		"lane name hyphen": {func(g *WorkloadGrantsConfig) { g.EgressLanes[0].Name = "-x" }, "must be 1 to 63 characters"},
		"empty lane name":  {func(g *WorkloadGrantsConfig) { g.EgressLanes[0].Name = "" }, "egress_lanes[0].name is required"},
		"rule lane not listed": {func(g *WorkloadGrantsConfig) {
			g.EgressLanes = nil
		}, "rules[0].egress_lane must name a lane listed"},
		"duplicate rule ID": {func(g *WorkloadGrantsConfig) { g.Rules[1].ID = g.Rules[0].ID }, "rules[1].id must be unique"},
		"unsafe rule ID":    {func(g *WorkloadGrantsConfig) { g.Rules[0].ID = "not safe" }, "rules[0].id may contain only"},
		"duplicate match": {func(g *WorkloadGrantsConfig) {
			g.Rules[1] = g.Rules[0]
			g.Rules[1].ID = "other"
		}, "at most one rule may match a run"},
		"missing principal":   {func(g *WorkloadGrantsConfig) { g.Rules[0].PublisherPrincipal = "" }, "publisher_principal is required"},
		"principal path only": {func(g *WorkloadGrantsConfig) { g.Rules[0].PublisherPrincipal = "operator/local" }, "publisher_principal must be a caller SPIFFE ID"},
		"principal foreign": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].PublisherPrincipal = "spiffe://other.internal/operator/local"
		}, "publisher_principal must be a caller SPIFFE ID"},
		"principal padded": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].PublisherPrincipal = " spiffe://execution.internal/operator/local"
		}, "publisher_principal must not contain leading or trailing whitespace"},
		"principal non-canonical scheme": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].PublisherPrincipal = "SPIFFE://execution.internal/operator/local"
		}, "publisher_principal must be a caller SPIFFE ID"},
		// No caller allowlist admits a one-segment caller, so AGS never
		// signs for one and ES is never called by one (red-team 11, OBS-5).
		"principal of one segment": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].PublisherPrincipal = "spiffe://execution.internal/operator"
		}, "publisher_principal must be a caller SPIFFE ID in trust domain execution.internal with at least 2 path segments"},
		// Workload identities are never callers (WI-3a), so AGS never signs
		// for one and ES is never called by one.
		"principal is a workload identity": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].PublisherPrincipal = "spiffe://execution.internal/workload/codex-agent"
		}, "rules[0].publisher_principal must not be a workload identity"},
		"principal is a workload identity in another letter case": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].PublisherPrincipal = "spiffe://execution.internal/WorkLoad/codex-agent"
		}, "rules[0].publisher_principal must not be a workload identity"},
		"caller is a workload identity": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].CallerPrincipal = "spiffe://execution.internal/workload/codex-agent"
		}, "rules[0].caller_principal must not be a workload identity"},
		"caller is a workload identity in another letter case": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].CallerPrincipal = "spiffe://execution.internal/WORKLOAD/codex-agent"
		}, "rules[0].caller_principal must not be a workload identity"},
		"missing caller":     {func(g *WorkloadGrantsConfig) { g.Rules[0].CallerPrincipal = "" }, "caller_principal is required"},
		"caller path only":   {func(g *WorkloadGrantsConfig) { g.Rules[0].CallerPrincipal = "operator/local" }, "caller_principal must be a caller SPIFFE ID"},
		"caller padded":      {func(g *WorkloadGrantsConfig) { g.Rules[0].CallerPrincipal += "\t" }, "caller_principal must not contain leading or trailing whitespace"},
		"caller one segment": {func(g *WorkloadGrantsConfig) { g.Rules[0].CallerPrincipal = "spiffe://execution.internal/operator" }, "caller_principal must be a caller SPIFFE ID"},
		"caller foreign": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].CallerPrincipal = "spiffe://other.internal/operator/local"
		}, "caller_principal must be a caller SPIFFE ID"},
		"caller ES does not admit": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].CallerPrincipal = "spiffe://execution.internal/user/claude"
		}, "rules[0].caller_principal must be a caller authorization.allowed_spiffe_path_prefixes admits"},
		"caller above an allowed prefix": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].CallerPrincipal = "spiffe://execution.internal/user/al"
		}, "rules[0].caller_principal must be a caller authorization.allowed_spiffe_path_prefixes admits"},
		"missing signer":     {func(g *WorkloadGrantsConfig) { g.Rules[0].SignerKeyID = "" }, "signer_key_id is required"},
		"padded signer":      {func(g *WorkloadGrantsConfig) { g.Rules[0].SignerKeyID = "test-key " }, "signer_key_id must not contain leading or trailing whitespace"},
		"missing type":       {func(g *WorkloadGrantsConfig) { g.Rules[0].ArtifactType = "" }, "artifact_type is required"},
		"invisible in type":  {func(g *WorkloadGrantsConfig) { g.Rules[0].ArtifactType = "static​-script" }, "artifact_type must contain only printable non-control text"},
		"unassigned in type": {func(g *WorkloadGrantsConfig) { g.Rules[0].ArtifactType = "static\u0378-script" }, "artifact_type must contain only printable non-control text"},
		"control in type":    {func(g *WorkloadGrantsConfig) { g.Rules[0].ArtifactType = "static\x00script" }, "artifact_type must contain only printable non-control text"},
		"invalid utf8 type":  {func(g *WorkloadGrantsConfig) { g.Rules[0].ArtifactType = "static\xffscript" }, "artifact_type must be valid UTF-8 text"},
		"long type": {func(g *WorkloadGrantsConfig) {
			g.Rules[0].ArtifactType = strings.Repeat("a", maxWorkloadGrantMatchValueBytes+1)
		}, "artifact_type must not exceed"},
		"unknown profile":     {func(g *WorkloadGrantsConfig) { g.Rules[0].RuntimeProfile = "static-script/other" }, `runtime_profile must be "static-script/default" or "agent/v1"`},
		"retired profile":     {func(g *WorkloadGrantsConfig) { g.Rules[0].RuntimeProfile = "control-plane-normal-shell/v1" }, "runtime_profile must be"},
		"profile case":        {func(g *WorkloadGrantsConfig) { g.Rules[0].RuntimeProfile = "Static-Script/Default" }, "runtime_profile must be"},
		"empty profile":       {func(g *WorkloadGrantsConfig) { g.Rules[0].RuntimeProfile = "" }, "runtime_profile must be"},
		"invalid rule lane":   {func(g *WorkloadGrantsConfig) { g.Rules[0].EgressLane = "Example-lane" }, "rules[0].egress_lane must be 1 to 63 characters"},
		"padded rule lane":    {func(g *WorkloadGrantsConfig) { g.Rules[0].EgressLane = "example-lane " }, "rules[0].egress_lane must be 1 to 63 characters"},
		"signer not verified": {func(g *WorkloadGrantsConfig) { g.Rules[0].SignerKeyID = "other-key" }, "rules[0].signer_key_id must be verification.provenance.key_id"},
		"too many rules": {func(g *WorkloadGrantsConfig) {
			g.Rules = nil
			for i := 0; i <= maxWorkloadGrantRules; i++ {
				g.Rules = append(g.Rules, WorkloadGrantRuleConfig{
					ID: fmt.Sprintf("rule-%d", i), PublisherPrincipal: fmt.Sprintf("spiffe://execution.internal/operator/p%d", i),
					CallerPrincipal: "spiffe://execution.internal/operator/local", SignerKeyID: "test-key", ArtifactType: "static-script", RuntimeProfile: WorkloadGrantRuntimeProfileDefault,
				})
			}
		}, "must not contain more than 32 rules"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			grants := validWorkloadGrantsConfig()
			tc.change(grants)
			err := configWithWorkloadGrants(grants).Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "admission_policy.workload_grants") {
				t.Fatalf("Validate() = %v, want the error to name admission_policy.workload_grants", err)
			}
		})
	}
}

// ES verifies evidence against the trimmed verification.provenance.key_id,
// so a rule naming the trimmed key matches that evidence and validates.
func TestWorkloadGrantSignerKeyIsComparedWithTheTrimmedProvenanceKey(t *testing.T) {
	cfg := configWithWorkloadGrants(validWorkloadGrantsConfig())
	cfg.Verification.Provenance.KeyID = " " + cfg.Verification.Provenance.KeyID + " "
	if err := cfg.Validate(); err != nil {
		t.Fatalf("padded provenance key: %v", err)
	}
}

func TestWorkloadGrantsAtTheRuleLimitValidate(t *testing.T) {
	grants := validWorkloadGrantsConfig()
	grants.Rules = nil
	for i := 0; i < maxWorkloadGrantRules; i++ {
		grants.Rules = append(grants.Rules, WorkloadGrantRuleConfig{
			ID: fmt.Sprintf("rule-%d", i), PublisherPrincipal: fmt.Sprintf("spiffe://execution.internal/operator/p%d", i),
			CallerPrincipal: "spiffe://execution.internal/operator/local", SignerKeyID: "test-key", ArtifactType: "static-script", RuntimeProfile: WorkloadGrantRuntimeProfileAgent,
			EgressLane: testLane,
		})
	}
	if err := configWithWorkloadGrants(grants).Validate(); err != nil {
		t.Fatalf("%d rules: %v", maxWorkloadGrantRules, err)
	}
}

func TestWorkloadGrantMatchValueLengthLimitIsPinned(t *testing.T) {
	grants := validWorkloadGrantsConfig()
	grants.Rules[0].ArtifactType = strings.Repeat("a", 256)
	if err := configWithWorkloadGrants(grants).Validate(); err != nil {
		t.Fatalf("256-byte artifact_type refused: %v", err)
	}
	grants.Rules[0].ArtifactType = strings.Repeat("a", 257)
	if err := configWithWorkloadGrants(grants).Validate(); err == nil || !strings.Contains(err.Error(), "must not exceed 256 bytes") {
		t.Fatalf("257-byte artifact_type: %v, want the 256-byte refusal", err)
	}
}

func TestWorkloadGrantMatchKeyKeepsPublisherAndCallerSeparate(t *testing.T) {
	grants := validWorkloadGrantsConfig()
	grants.Rules[0].PublisherPrincipal = "spiffe://execution.internal/operator/local/publisher"
	grants.Rules[0].CallerPrincipal = "spiffe://execution.internal/operator/local/caller"
	if err := configWithWorkloadGrants(grants).Validate(); err != nil {
		t.Fatalf("rule with distinct publisher and caller: %v", err)
	}
	rule := grants.Rules[0]
	want := [5]string{rule.PublisherPrincipal, rule.CallerPrincipal, rule.SignerKeyID, rule.ArtifactType, rule.RuntimeProfile}
	if got := rule.MatchKey(); got != want {
		t.Fatalf("MatchKey() = %q, want %q", got, want)
	}
}

func writeTempConfig(t *testing.T, raw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// A rule names its caller as well as its publisher, and a caller that the
// caller allowlist admits only through a prefix is named exactly: the rule
// for operator/local does not cover operator/local/x (red-team 11, RT73-4).
func TestWorkloadGrantRulesNameTheirCallerExactly(t *testing.T) {
	grants := validWorkloadGrantsConfig()
	grants.Rules[0].CallerPrincipal = "spiffe://execution.internal/operator/local/x"
	if err := configWithWorkloadGrants(grants).Validate(); err != nil {
		t.Fatalf("a caller the allowlist admits through its prefix: %v", err)
	}
	other := grants.Rules[0]
	other.ID = "operator-default-local"
	other.CallerPrincipal = "spiffe://execution.internal/operator/local"
	grants.Rules = append(grants.Rules, other)
	if err := configWithWorkloadGrants(grants).Validate(); err != nil {
		t.Fatalf("the same publisher with two callers is two rules: %v", err)
	}
	if grants.Rules[0].MatchKey() == grants.Rules[2].MatchKey() {
		t.Fatal("rules for two callers have the same match key")
	}
	if key := grants.Rules[2].MatchKey(); key != [5]string{other.PublisherPrincipal, other.CallerPrincipal, other.SignerKeyID, other.ArtifactType, other.RuntimeProfile} {
		t.Fatalf("match key order = %q", key)
	}
}

// ES had one open lane before, unrestricted, and its settings can still be in an
// owner's file. ES does not start with them: no lane reaches everything. The
// refusal is one line, and says what to do.
func TestTheOpenLaneIsRefusedWithTheNextStep(t *testing.T) {
	for name, lane := range map[string]string{
		"as it was":               `{"name": "unrestricted", "reaches_workload_vault": true}`,
		"with false":              `{"name": "unrestricted", "reaches_workload_vault": false}`,
		"under another name":      `{"name": "internet", "reaches_workload_vault": true}`,
		"with an endpoint":        `{"name": "unrestricted", "endpoints": [{"type": "service", "address": "10.0.0.1:8080"}], "reaches_workload_vault": true}`,
		"not named by any rule":   `{"name": "unrestricted", "reaches_workload_vault": true}`,
		"without the old setting": `{"name": "unrestricted"}`,
	} {
		t.Run(name, func(t *testing.T) {
			rules := `{"id": "operator", "publisher_principal": "spiffe://execution.internal/operator/local",
      "caller_principal": "spiffe://execution.internal/operator/local", "signer_key_id": "test-key", "artifact_type": "static-script", "runtime_profile": "static-script/default",
      "egress_lane": "unrestricted"}`
			if name == "not named by any rule" {
				rules = ""
			}
			raw := strings.Replace(validTestConfigJSON(), `"workload_vault_auth"`, `"admission_policy": {"workload_grants": {
    "egress_lanes": [`+lane+`], "rules": [`+rules+`]}},
  "workload_vault_auth"`, 1)
			want := "admission_policy.workload_grants.egress_lanes[0].reaches_workload_vault is no setting any more: give the lane the one address that its runs may reach, in endpoints, or remove the lane and each egress_lane that names it"
			if name == "without the old setting" {
				want = "admission_policy.workload_grants.egress_lanes[0].endpoints must have exactly one entry: give the lane the one address that its runs may reach"
			}
			_, err := Load(writeTempConfig(t, raw))
			if err == nil || !strings.HasSuffix(err.Error(), want) || strings.Contains(err.Error(), "\n") {
				t.Fatalf("Load() = %v, want the refusal %q", err, want)
			}
		})
	}
}
