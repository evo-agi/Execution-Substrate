package admission

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

// testOwnerPolicy is revision 1 of an owner policy that holds rules, as
// openOwnerPolicy returns one. Its document carries no signature: who may sign
// a policy is tested where it is installed and opened.
func testOwnerPolicy(t testing.TB, rules string) *ownerpolicy.Policy {
	t.Helper()
	document := ownerpolicytest.Encode(t, ownerpolicytest.First([32]byte{1}, rules,
		ownerpolicytest.NewKey(t, "test-everyday", ownerpolicy.RoleEveryday), ownerpolicytest.NewKey(t, "test-spare", ownerpolicy.RoleSpare)))
	policy, err := ownerpolicy.Load(document)
	if err != nil {
		t.Fatalf("load the test policy: %v", err)
	}
	return &policy
}

var permissive struct {
	once   sync.Once
	policy *ownerpolicy.Policy
}

// permissiveOwnerPolicy permits whatever ES asks about. It is for the tests
// of everything else ES checks.
func permissiveOwnerPolicy(t testing.TB) *ownerpolicy.Policy {
	t.Helper()
	permissive.once.Do(func() { permissive.policy = testOwnerPolicy(t, ownerpolicytest.PermitEverything) })
	return permissive.policy
}

// runRefusingOwnerPolicy permits mounts and the network and no run, so every
// run is refused.
func runRefusingOwnerPolicy(t testing.TB) *ownerpolicy.Policy {
	t.Helper()
	return testOwnerPolicy(t, ownerpolicytest.Rule("no-run", "", ownerpolicy.EffectMount, ownerpolicy.EffectUseNetwork))
}

// failingRule names every effect and fails on every run: the sum is larger
// than Cedar's integers.
var failingRule = ownerpolicytest.Rule("overflow", fmt.Sprintf("context.cpu + %d > 0", int64(math.MaxInt64)),
	ownerpolicy.EffectRun, ownerpolicy.EffectUseNetwork, ownerpolicy.EffectMount)

// deliveredBy is ctx as a delivery of the domain's caller carries it.
func deliveredBy(ctx context.Context, d *operationalDomain) context.Context {
	return withDeliveryCaller(ctx, d.callerFact)
}

// operationalFixtureRule permits the fixture's run and no other: every fact
// ES states about it is in the rule.
func operationalFixtureRule(t *testing.T, f *operationalFixture) string {
	t.Helper()
	record, plan := operationalFixtureEvidence(t, f), operationalV2Original(t, f).resolved.plan
	identity := record.Claims.Package.Identity
	if plan.timeoutSeconds != 0 {
		t.Fatal("control: the fixture's run has a time limit")
	}
	return fmt.Sprintf(`@id("exactly-this-run")
permit (principal == ES::Caller::%q, action == ES::Action::"run", resource == ES::Package::%q)
when {
  resource.artifact_type == "static-script" && resource.publisher == %q && resource.signer_key_id == %q &&
  context.runtime_profile == %q && context.cpu == %d && context.memory_mb == %d && !(context has timeout_seconds)
};
`, testGrantCaller, identity.ArtifactDigest, identity.PublisherPrincipal, record.Seal.KeyID,
		runtimeProfileDefaultStaticScript, plan.resources.cpu, plan.resources.memoryMB)
}

// requireFailedRuleLines requires that logs has count lines on a rule that
// failed, and that each names failingRule and nothing of its text.
func requireFailedRuleLines(t testing.TB, logs string, count int) {
	t.Helper()
	var lines []string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, "es policy: ") {
			lines = append(lines, line)
		}
	}
	if len(lines) != count {
		t.Fatalf("the log has %d lines on the owner policy, want %d: %q", len(lines), count, lines)
	}
	for _, line := range lines {
		if !strings.Contains(line, "es policy: refused a run: ") || !strings.Contains(line, "overflow") || strings.Contains(line, "context.cpu") {
			t.Fatalf("the log says %q", line)
		}
	}
}
