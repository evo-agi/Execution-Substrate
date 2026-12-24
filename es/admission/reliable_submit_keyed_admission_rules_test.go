package admission

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

func TestOperationalPolicyCopyAndEqualityRefuseUnnameableSets(t *testing.T) {
	selected := selectedDestructiveShellCommandPolicy{}
	configured := configuredStaticScriptLiteralDenyPolicy{
		entries: []configuredStaticScriptLiteralDenyEntry{{id: "rule", literal: "literal"}},
	}
	emptyConfigured := configuredStaticScriptLiteralDenyPolicy{}
	for name, set := range map[string]admissionPolicySet{
		"no policy":                         {},
		"duplicate selected policy":         {policies: []AdmissionPolicyEvaluator{selected, selected}},
		"configured policy first":           {policies: []AdmissionPolicyEvaluator{configured, selected}},
		"configured policy without entries": {policies: []AdmissionPolicyEvaluator{selected, emptyConfigured}},
		"unsupported policy":                {policies: []AdmissionPolicyEvaluator{selected, &rejectAllPolicy{}}},
		"nested policy set": {policies: []AdmissionPolicyEvaluator{selected,
			admissionPolicySet{policies: []AdmissionPolicyEvaluator{selected}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if copied, ok := copyOperationalPolicySet(set); ok {
				t.Fatalf("copyOperationalPolicySet accepted %+v as %+v", set, copied)
			}
		})
	}
	unknown := admissionPolicySet{policies: []AdmissionPolicyEvaluator{&rejectAllPolicy{}}}
	if operationalPolicyEquals(unknown, unknown) {
		t.Fatal("operationalPolicyEquals matched an unsupported policy")
	}
	configuredOnly := admissionPolicySet{policies: []AdmissionPolicyEvaluator{emptyConfigured}}
	selectedOnly := admissionPolicySet{policies: []AdmissionPolicyEvaluator{selected}}
	if operationalPolicyEquals(configuredOnly, selectedOnly) {
		t.Fatal("operationalPolicyEquals matched a configured policy against the selected policy")
	}
}

func TestOperationalReleaseRequiresEveryLowercaseHexDigit(t *testing.T) {
	revision := "0123456789abcdef0123456789abcdef01234567"
	hash := strings.Repeat("0123456789abcdef", 4)
	info := &debug.BuildInfo{GoVersion: "go1.26.5", Path: "execution-substrate/cmd/es",
		Main: debug.Module{Path: "execution-substrate", Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: revision},
			{Key: "vcs.modified", Value: "false"},
		}}
	release := operationalReleaseOf(func() (*debug.BuildInfo, bool) { return info, true },
		func() (string, error) { return hash, nil })
	if release == "" || !strings.Contains(release, "vcs.revision="+revision) || !strings.Contains(release, "sha256:"+hash) {
		t.Fatalf("a clean build with every hexadecimal digit has no release: %q", release)
	}
	if got := operationalReleaseOf(func() (*debug.BuildInfo, bool) { return nil, true },
		func() (string, error) {
			t.Fatal("read the executable without build information")
			return "", nil
		}); got != "" {
		t.Fatalf("nil build information named the release %q", got)
	}
}

func TestOperationalAdmissionInstallRefusesUnqualifiedCall(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	storeErr := errors.New("test store write refused")
	writes := 0
	write := func([32]byte, reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
		writes++
		return reliablesubmit.OperationalAdmissionToken{}, storeErr
	}
	control, _ := operationalUncommissionedService(t, f, nil)
	if err := control.installOperationalAdmission(ctx, f.domain, write); err != errOperationalAdmissionCommission || writes != 1 {
		t.Fatalf("control: qualified install err=%v write calls=%d", err, writes)
	}
	forgedSelf := *f.domain
	forgedSelf.self = f.domain
	noCustody := *f.domain
	noCustody.custody = nil
	noCustody.self = &noCustody
	zeroInstallation := *f.domain
	zeroInstallation.realm.installation = [32]byte{}
	zeroInstallation.self = &zeroInstallation
	zeroEpoch := *f.domain
	zeroEpoch.realm.epoch = 0
	zeroEpoch.self = &zeroEpoch
	ended, cancel := context.WithCancel(ctx)
	cancel()
	for name, call := range map[string]func(*Service) error{
		"nil domain":        func(s *Service) error { return s.installOperationalAdmission(ctx, nil, write) },
		"forged domain":     func(s *Service) error { return s.installOperationalAdmission(ctx, &forgedSelf, write) },
		"nil custody":       func(s *Service) error { return s.installOperationalAdmission(ctx, &noCustody, write) },
		"nil store write":   func(s *Service) error { return s.installOperationalAdmission(ctx, f.domain, nil) },
		"zero installation": func(s *Service) error { return s.installOperationalAdmission(ctx, &zeroInstallation, write) },
		"zero epoch":        func(s *Service) error { return s.installOperationalAdmission(ctx, &zeroEpoch, write) },
		"ended context":     func(s *Service) error { return s.installOperationalAdmission(ended, f.domain, write) },
	} {
		t.Run(name, func(t *testing.T) {
			writes = 0
			service, _ := operationalUncommissionedService(t, f, nil)
			err := call(service)
			if err != errOperationalAdmissionCommission || writes != 0 {
				t.Logf("refusal: %v", err)
				t.Fatalf("install with %s: err=%v write calls=%d", name, err, writes)
			}
		})
	}
	var nilService *Service
	writes = 0
	if err := nilService.installOperationalAdmission(ctx, f.domain, write); err != errOperationalAdmissionCommission || writes != 0 {
		t.Fatalf("nil service install: err=%v write calls=%d", err, writes)
	}
}

func TestOperationalAdmissionWithdrawRefusesUnqualifiedCall(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	f.confirm()
	before := operationalAdmissionRowAt(t, f)
	var nilService *Service
	if nilService.withdrawOperationalEffects(ctx, f.domain) {
		t.Fatal("nil Service withdrew the domain")
	}
	if f.service.withdrawOperationalEffects(ctx, nil) {
		t.Fatal("nil domain withdrew the domain")
	}
	forged := *f.domain
	forged.self = f.domain
	if f.service.withdrawOperationalEffects(ctx, &forged) {
		t.Fatal("forged domain withdrew the domain")
	}
	noCustody := *f.domain
	noCustody.custody = nil
	noCustody.self = &noCustody
	if f.service.withdrawOperationalEffects(ctx, &noCustody) {
		t.Fatal("domain without custody withdrew the domain")
	}
	if after := operationalAdmissionRowAt(t, f); after != before {
		t.Fatalf("refused withdrawal changed the row: before=%+v after=%+v", before, after)
	}
	if _, ok := f.service.currentOperationalAdmission(f.domain.realm); !ok {
		t.Fatal("refused withdrawal stopped the process")
	}
}

func TestOperationalAdmissionNilReceiversAndUnconfirmableView(t *testing.T) {
	ctx := context.Background()
	var nilService *Service
	if _, ok := nilService.currentOperationalAdmission(operationalRealm{}); ok {
		t.Fatal("nil Service held a current view")
	}
	nilService.confirmOperationalAdmission(ctx)
	f := makeOperationalFixture(t, "")
	f.confirm()
	if !f.service.withdrawOperationalEffects(ctx, f.domain) {
		t.Fatal("control: withdrawal was not confirmed")
	}
	requests := f.egs.count()
	f.service.confirmOperationalAdmission(ctx)
	if f.egs.count() != requests {
		t.Fatalf("confirmation of a withdrawn view asked EGS %d times", f.egs.count()-requests)
	}
	if _, ok := f.service.currentOperationalAdmission(f.domain.realm); ok {
		t.Fatal("withdrawn view is current after confirmation")
	}
}

func TestOperationalAdmissionSequencesTrustBeforeStoreWrite(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	storeErr := errors.New("test store write refused")
	writes := 0
	write := func([32]byte, reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
		writes++
		return reliablesubmit.OperationalAdmissionToken{}, storeErr
	}
	control, _ := operationalUncommissionedService(t, f, nil)
	if err := control.installOperationalAdmission(ctx, f.domain, write); err != errOperationalAdmissionCommission || writes != 1 {
		t.Fatalf("control: qualified install err=%v write calls=%d", err, writes)
	}
	other, egs := operationalUncommissionedService(t, f, nil)
	different := snapshotRuntimeTrustModel(*other.trustModel)
	different.SignerPolicy.AllowedSigners = []string{"another-signer"}
	egs.serveAt(different, operationalSequenceAfter(t, f, different))
	writes = 0
	if err := other.installOperationalAdmission(ctx, f.domain, write); err != errOperationalAdmissionCommission || writes != 0 {
		t.Logf("refusal: %v", err)
		t.Fatalf("install with other EGS trust wrote %d times", writes)
	}
	content := operationalViewContent(operationalInstalledView(f.service))
	content.Release = ""
	if _, _, _, ok := sequencedOperationalAdmission(content, content.Trust, content.Sequence); ok {
		t.Fatal("sequencedOperationalAdmission named content without a release")
	}
}

func TestOperationalAdmissionEvidenceRecordRefusesOverCapAndInvalidRecords(t *testing.T) {
	f := makeOperationalFixture(t, "")
	t.Run("one byte over the cap", func(t *testing.T) {
		record := operationalFixtureEvidence(t, f)
		baseline, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		record.Claims.Package.Publication.BuilderService += strings.Repeat("x", maxOperationalEvidenceBytes-len(baseline)+1)
		if err := record.Validate(); err != nil {
			t.Fatalf("control: over-cap record is otherwise valid: %v", err)
		}
		encoded, err := json.Marshal(record)
		if err != nil || len(encoded) != maxOperationalEvidenceBytes+1 {
			t.Fatalf("control: over-cap length=%d err=%v", len(encoded), err)
		}
		if _, err := decodeOperationalEvidence(string(encoded)); err == nil {
			t.Fatal("decodeOperationalEvidence accepted a record one byte over the cap")
		} else {
			t.Logf("evidence over cap: %v", err)
		}
	})
	t.Run("canonical record failing validation", func(t *testing.T) {
		record := operationalFixtureEvidence(t, f)
		record.Claims.SchemaVersion = ""
		if record.Validate() == nil {
			t.Fatal("control: record with empty schema version validated")
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeOperationalEvidence(string(encoded)); err == nil {
			t.Fatal("decodeOperationalEvidence accepted a canonical record failing validation")
		} else {
			t.Logf("evidence validation refusal: %v", err)
		}
	})
}

func TestOperationalRequestFromIntentPreservesFrozenRequest(t *testing.T) {
	f := makeOperationalFixture(t, "")
	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := parsePrivateReplayDelivery(f.raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	intent := delivery.originalIntent
	intent.invocationSchema = replayPresence[string]{present: true, value: "v1"}
	intent.mode = replayPresence[string]{present: true, value: string(ExecutionModeAsync)}
	intent.timeout = replayPresence[uint32]{present: true, value: 37}
	intent.resources = replayPresence[ExecutionResources]{present: true,
		value: ExecutionResources{CPU: 3, MemoryMB: 64}}
	intent.argv = replayPresence[[]string]{present: true, value: []string{"alpha", "beta"}}
	intent.env = replayPresence[map[string]string]{present: true, value: map[string]string{"MODE": "x"}}
	intent.annotations = replayPresence[map[string]string]{present: true,
		value: map[string]string{runtimeProfileAnnotationKey: runtimeProfileDefaultStaticScript}}
	request := operationalRequestFromIntent(intent)
	if request.SchemaVersion != "v1" || request.Mode != ExecutionModeAsync || request.TimeoutSeconds != 37 ||
		request.Invocation.SchemaVersion != "v1" ||
		request.Invocation.ArtifactDigest != intent.artifactDigest ||
		request.Invocation.DerivationSpecDigest != intent.derivationDigest ||
		request.Invocation.OutputID != intent.outputID ||
		!reflect.DeepEqual(request.Invocation.Argv, intent.argv.value) ||
		!reflect.DeepEqual(request.Invocation.Env, intent.env.value) ||
		!reflect.DeepEqual(request.Invocation.Annotations, intent.annotations.value) ||
		request.Resources == nil || *request.Resources != intent.resources.value {
		t.Fatalf("rebuilt request does not match frozen intent: %+v", request)
	}
	request.Invocation.Argv[0] = "changed"
	request.Invocation.Env["MODE"] = "changed"
	request.Invocation.Annotations["added"] = "changed"
	request.Resources.CPU = 9
	if intent.argv.value[0] != "alpha" || intent.env.value["MODE"] != "x" ||
		len(intent.annotations.value) != 1 || intent.resources.value.CPU != 3 {
		t.Fatal("rebuilt request shares memory with the frozen intent")
	}
}

func TestOperationalPolicyInputsEnforcePayloadBounds(t *testing.T) {
	payloadClass := []AdmissionPolicyInputClass{AdmissionPolicyInputPayloadDigestAndByteCount}
	exact := make([]byte, maxAdmissionPolicyPayloadBytes)
	var policyCtx AdmissionPolicyContext
	if !completeOperationalPolicyInputs(&policyCtx, payloadClass, exact) ||
		policyCtx.PayloadByteCount != int64(len(exact)) {
		t.Fatal("control: payload at the exact policy bound was refused")
	}
	over := make([]byte, maxAdmissionPolicyPayloadBytes+1)
	for name, tc := range map[string]struct {
		required []AdmissionPolicyInputClass
		payload  []byte
	}{
		"empty payload for payload class": {payloadClass, nil},
		"payload one byte over cap":       {payloadClass, over},
		"invalid static script payload": {
			[]AdmissionPolicyInputClass{AdmissionPolicyInputStaticScriptPayloadText}, []byte("not a static script archive")},
	} {
		t.Run(name, func(t *testing.T) {
			var ctx AdmissionPolicyContext
			if completeOperationalPolicyInputs(&ctx, tc.required, tc.payload) {
				t.Fatalf("completeOperationalPolicyInputs accepted %s", name)
			}
			t.Logf("%s refused", name)
		})
	}
}

func TestOperationalQualificationReportsCanceledContextFirst(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if reason := f.service.qualifyOperationalRetained(ctx, original, f.domain.realm); reason != reliablesubmit.OperationalCanceled {
		t.Fatalf("canceled qualification reason=%d, want Canceled", reason)
	}
}

func TestOperationalPlanRefusesEachUnsupportedRequirement(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	type candidate struct {
		delivery privateReplayDelivery
		resolved resolvedExecution
		realm    operationalRealm
	}
	fresh := func() candidate {
		return candidate{delivery: original.delivery, resolved: original.resolved, realm: f.domain.realm}
	}
	if !validateOperationalPlan(fresh().delivery, fresh().resolved, fresh().realm) {
		t.Fatal("control: the composed original does not satisfy the operational plan")
	}
	setProfile := func(c *candidate, value string) {
		c.delivery.originalIntent.profile = replayPresence[string]{present: true, value: value}
	}
	setArgv := func(c *candidate, argv []string) {
		c.delivery.originalIntent.argv = replayPresence[[]string]{present: true, value: argv}
	}
	setResources := func(c *candidate, cpu, memory int) {
		c.delivery.originalIntent.resources = replayPresence[ExecutionResources]{present: true, value: ExecutionResources{CPU: cpu, MemoryMB: memory}}
	}
	for name, change := range map[string]func(*candidate){
		"explicit empty profile":   func(c *candidate) { setProfile(c, "") },
		"explicit default profile": func(c *candidate) { setProfile(c, runtimeProfileDefaultStaticScript) },
		"arguments after the fixed twelve equal argv": func(c *candidate) {
			c.resolved.plan.runtimeCommand.arguments = append(append([]string(nil), c.resolved.plan.runtimeCommand.arguments...), "only")
			setArgv(c, []string{"only"})
		},
	} {
		t.Run("accepted/"+name, func(t *testing.T) {
			c := fresh()
			change(&c)
			if !validateOperationalPlan(c.delivery, c.resolved, c.realm) {
				t.Fatalf("validateOperationalPlan refused %s", name)
			}
		})
	}
	for name, change := range map[string]func(*candidate){
		"absent invocation": func(c *candidate) { c.delivery.originalIntent.invocationPresent = false },
		"intent carries a mount": func(c *candidate) {
			c.delivery.originalIntent.mounts = replayPresence[[]privateReplayOriginalMount]{present: true,
				value: []privateReplayOriginalMount{{}}}
		},
		"material carries a mount": func(c *candidate) {
			c.resolved.material.mounts = []validatedMountArchive{{}}
		},
		"plan carries a mount": func(c *candidate) {
			c.resolved.plan.mounts = []resolvedMountPlan{{}}
		},
		"network access":                    func(c *candidate) { c.resolved.plan.networkAccess = true },
		"synchronous mode":                  func(c *candidate) { c.resolved.plan.mode = ExecutionModeSync },
		"other runtime profile":             func(c *candidate) { c.resolved.plan.runtimeProfile.name = "other-profile" },
		"requested profile differs":         func(c *candidate) { setProfile(c, "other-profile") },
		"job type not batch":                func(c *candidate) { c.resolved.plan.jobEnvelope.jobType = "service" },
		"job group count not one":           func(c *candidate) { c.resolved.plan.jobEnvelope.groupCount = 2 },
		"job driver not docker":             func(c *candidate) { c.resolved.plan.jobEnvelope.driver = "exec" },
		"outer schema differs":              func(c *candidate) { c.delivery.originalIntent.outerSchema = "other-outer-schema" },
		"request schema version differs":    func(c *candidate) { c.resolved.plan.requestSchemaVersion = "v2" },
		"invocation schema version differs": func(c *candidate) { c.resolved.plan.invocationSchemaVersion = "v2" },
		"plan artifact digest differs":      func(c *candidate) { c.resolved.plan.artifactDigest = c.delivery.originalIntent.artifactDigest + "x" },
		"plan derivation digest differs": func(c *candidate) {
			c.resolved.plan.derivationSpecDigest = c.delivery.originalIntent.derivationDigest + "x"
		},
		"plan output id differs": func(c *candidate) { c.resolved.plan.outputID = "other-output" },
		"timeout differs": func(c *candidate) {
			c.delivery.originalIntent.timeout = replayPresence[uint32]{present: true, value: uint32(c.resolved.plan.timeoutSeconds + 1)}
		},
		"resources cpu differs": func(c *candidate) {
			setResources(c, c.resolved.plan.resources.cpu+1, c.resolved.plan.resources.memoryMB)
		},
		"resources memory differs": func(c *candidate) {
			setResources(c, c.resolved.plan.resources.cpu, c.resolved.plan.resources.memoryMB+1)
		},
		"arguments fewer than twelve": func(c *candidate) {
			c.resolved.plan.runtimeCommand.arguments = append([]string(nil), c.resolved.plan.runtimeCommand.arguments[:11]...)
			setArgv(c, []string{})
		},
		"arguments differ from argv": func(c *candidate) {
			c.resolved.plan.runtimeCommand.arguments = append(append([]string(nil), c.resolved.plan.runtimeCommand.arguments...), "other")
			setArgv(c, []string{"wanted"})
		},
		"host datacenter differs": func(c *candidate) { c.realm.datacenter += "-other" },
		"host owner differs":      func(c *candidate) { c.realm.owner.UID++ },
		"host spire directory differs": func(c *candidate) {
			c.realm.spireSocket = filepath.Join(filepath.Dir(c.realm.spireSocket), "other", "spire.sock")
		},
		"placement staging root differs":   func(c *candidate) { c.resolved.custodyPlacement.stagingRootDir += "-other" },
		"placement results root differs":   func(c *candidate) { c.resolved.custodyPlacement.resultsRootDir += "-other" },
		"empty image issuer":               func(c *candidate) { c.realm.imageIssuer = "" },
		"image does not name realm digest": func(c *candidate) { c.resolved.plan.runtimeProfile.image = "other-image" },
	} {
		t.Run("refused/"+name, func(t *testing.T) {
			c := fresh()
			change(&c)
			if validateOperationalPlan(c.delivery, c.resolved, c.realm) {
				t.Fatalf("validateOperationalPlan accepted %s", name)
			}
		})
	}
}

func TestOperationalRealmEncodingBoundsEachStringField(t *testing.T) {
	base := operationalRealm{host: "host", region: "region", datacenter: "dc",
		staging: "/staging", results: "/results", spireSocket: "/run/spire.sock"}
	for name, field := range map[string]struct {
		max int
		set func(*operationalRealm, int)
	}{
		"host":         {253, func(r *operationalRealm, n int) { r.host = strings.Repeat("h", n) }},
		"region":       {63, func(r *operationalRealm, n int) { r.region = strings.Repeat("r", n) }},
		"datacenter":   {63, func(r *operationalRealm, n int) { r.datacenter = strings.Repeat("d", n) }},
		"staging":      {512, func(r *operationalRealm, n int) { r.staging = "/" + strings.Repeat("s", n-1) }},
		"results":      {512, func(r *operationalRealm, n int) { r.results = "/" + strings.Repeat("o", n-1) }},
		"spire socket": {512, func(r *operationalRealm, n int) { r.spireSocket = "/" + strings.Repeat("p", n-1) }},
	} {
		t.Run(name, func(t *testing.T) {
			atLimit := base
			field.set(&atLimit, field.max)
			encoder := privateReplayEncoder{}
			_ = atLimit.encode(&encoder)
			if encoder.err != nil {
				t.Fatalf("control: %s at %d bytes was refused", name, field.max)
			}
			over := base
			field.set(&over, field.max+1)
			overEncoder := privateReplayEncoder{}
			_ = over.encode(&overEncoder)
			if overEncoder.err == nil {
				t.Fatalf("encoded %s at %d bytes", name, field.max+1)
			}
		})
	}
}

func TestOperationalOriginalKeysRefuseInvalidKeyMaterial(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	envelope := make([]byte, 32)
	for i := range envelope {
		envelope[i] = byte(255 - i)
	}
	if _, err := newOperationalOriginalKeys("binding", secret, "envelope", envelope); err != nil {
		t.Fatalf("control: valid keys refused: %v", err)
	}
	sameBytes := append([]byte(nil), secret...)
	for name, tc := range map[string]struct {
		id         string
		secret     []byte
		envelopeID string
		envelope   []byte
	}{
		"invalid binding id":             {" ", secret, "envelope", envelope},
		"short binding secret":           {"binding", secret[:31], "envelope", envelope},
		"same binding and envelope id":   {"same", secret, "same", envelope},
		"same binding and envelope data": {"binding", secret, "envelope", sameBytes},
		"short envelope secret":          {"binding", secret, "envelope", envelope[:31]},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newOperationalOriginalKeys(tc.id, tc.secret, tc.envelopeID, tc.envelope); err == nil {
				t.Fatalf("newOperationalOriginalKeys accepted %s", name)
			} else {
				t.Logf("key refusal: %v", err)
			}
		})
	}
}

func TestOperationalEncodeRefusesOwnerOutsideUint32(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	if _, err := encodeOperationalOriginal(original.delivery, original.resolved, original.assessment,
		f.domain.keys, f.domain.realm); err != nil {
		t.Fatalf("control: valid original not encoded: %v", err)
	}
	owner := f.domain.realm.owner
	for name, tc := range map[string]executionPlatformStateOwner{
		"negative uid":     {UID: -1, GID: owner.GID},
		"negative gid":     {UID: owner.UID, GID: -1},
		"uid above uint32": {UID: 1 << 32, GID: owner.GID},
		"gid above uint32": {UID: owner.UID, GID: 1 << 32},
	} {
		t.Run(name, func(t *testing.T) {
			realm := f.domain.realm
			realm.owner = tc
			resolved := original.resolved
			resolved.host.owner = tc
			if _, err := encodeOperationalOriginal(original.delivery, resolved, original.assessment,
				f.domain.keys, realm); err == nil {
				t.Fatalf("encodeOperationalOriginal accepted %s", name)
			} else {
				t.Logf("owner refusal: %v", err)
			}
		})
	}
}

func TestOperationalOriginalEncodingBoundsImageAndPlacement(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	suffix := "@sha256:" + hex.EncodeToString(f.domain.realm.image[:])
	imageName := func(n int) string {
		return strings.Repeat("i", n-len(suffix)) + suffix
	}
	path := func(c byte, n int) string {
		return "/" + strings.Repeat(string(c), n-1)
	}
	for name, field := range map[string]struct {
		max int
		set func(*operationalRealm, *resolvedExecution, int)
	}{
		"image name": {1024, func(_ *operationalRealm, r *resolvedExecution, n int) {
			r.plan.runtimeProfile.image = imageName(n)
		}},
		"image issuer": {1024, func(realm *operationalRealm, _ *resolvedExecution, n int) {
			realm.imageIssuer = strings.Repeat("g", n)
		}},
		"placement staging": {512, func(realm *operationalRealm, r *resolvedExecution, n int) {
			realm.staging = path('s', n)
			r.custodyPlacement.stagingRootDir = realm.staging
			r.host.stagingRootDir = realm.staging
		}},
		"placement results": {512, func(realm *operationalRealm, r *resolvedExecution, n int) {
			realm.results = path('o', n)
			r.custodyPlacement.resultsRootDir = realm.results
		}},
		"placement spire socket": {512, func(realm *operationalRealm, r *resolvedExecution, n int) {
			realm.spireSocket = path('p', n)
			r.host.spireSourceDir = filepath.Dir(realm.spireSocket)
		}},
		"placement datacenter": {63, func(realm *operationalRealm, r *resolvedExecution, n int) {
			realm.datacenter = strings.Repeat("d", n)
			r.host.datacenter = realm.datacenter
		}},
	} {
		t.Run(name, func(t *testing.T) {
			realm, resolved := f.domain.realm, original.resolved
			field.set(&realm, &resolved, field.max)
			if _, err := encodeOperationalOriginal(original.delivery, resolved, original.assessment,
				f.domain.keys, realm); err != nil {
				t.Fatalf("control: %s at %d bytes refused: %v", name, field.max, err)
			}
			overRealm, overResolved := f.domain.realm, original.resolved
			field.set(&overRealm, &overResolved, field.max+1)
			if _, err := encodeOperationalOriginal(original.delivery, overResolved, original.assessment,
				f.domain.keys, overRealm); err == nil {
				t.Fatalf("encoded %s at %d bytes", name, field.max+1)
			} else {
				t.Logf("%s over bound refused: %v", name, err)
			}
		})
	}
}

func TestOperationalVerifyRefusesMalformedOriginalField(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	fields := operationalVectorFields(t, original.wire[14:], 11)
	fields[1] = []byte{0, 0}
	body := operationalVectorObject(fields...)
	wire := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), operationalScope)
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(body)))
	wire = append(wire, body...)
	if _, err := verifyOperationalOriginal(wire, f.domain.keys, f.domain.realm); err == nil {
		t.Fatal("verifyOperationalOriginal accepted a malformed intent field")
	} else {
		t.Logf("malformed original field refused: %v", err)
	}
}

func TestOperationalDomainRefusesUnqualifiedConstruction(t *testing.T) {
	f := makeOperationalFixture(t, "")
	missingStage := *f.domain.provider
	missingStage.realm.staging = filepath.Join(t.TempDir(), "missing")
	wrongOwner := *f.domain.provider
	wrongOwner.realm.owner.UID++
	for name, build := range map[string]func() (*operationalDomain, error){
		"nil custody": func() (*operationalDomain, error) {
			return newOperationalDomain(nil, f.domain.provider, f.domain.keys, f.domain.caller)
		},
		"nil provider": func() (*operationalDomain, error) {
			return newOperationalDomain(f.domain.custody, nil, f.domain.keys, f.domain.caller)
		},
		"empty caller": func() (*operationalDomain, error) {
			return newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, spiffeid.ID{})
		},
		"unvalidated keys": func() (*operationalDomain, error) {
			return newOperationalDomain(f.domain.custody, f.domain.provider, operationalOriginalKeys{}, f.domain.caller)
		},
		"missing staging": func() (*operationalDomain, error) {
			return newOperationalDomain(f.domain.custody, &missingStage, f.domain.keys, f.domain.caller)
		},
		"stage parent owner mismatch": func() (*operationalDomain, error) {
			return newOperationalDomain(f.domain.custody, &wrongOwner, f.domain.keys, f.domain.caller)
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := build()
			if d != nil {
				_ = d.close()
			}
			if err != errPrivateReplayUnavailable || d != nil {
				t.Fatalf("newOperationalDomain with %s: domain=%v err=%v", name, d, err)
			}
		})
	}
	var nilDomain *operationalDomain
	if nilDomain.eligible() {
		t.Fatal("nil domain is eligible")
	}
	forged := *f.domain
	forged.self = f.domain
	noProvider := *f.domain
	noProvider.provider = nil
	noProvider.self = &noProvider
	changedRealm := *f.domain
	changedRealm.realm.datacenter += "-other"
	changedRealm.self = &changedRealm
	noStage := *f.domain
	noStage.stage = nil
	noStage.self = &noStage
	wrongOwnerProvider := *f.domain.provider
	wrongOwnerProvider.realm.owner.UID++
	stageParentMismatch := *f.domain
	stageParentMismatch.realm.owner.UID++
	stageParentMismatch.provider = &wrongOwnerProvider
	stageParentMismatch.self = &stageParentMismatch
	for name, domain := range map[string]*operationalDomain{
		"forged":                &forged,
		"nil provider":          &noProvider,
		"changed realm":         &changedRealm,
		"nil stage":             &noStage,
		"stage parent mismatch": &stageParentMismatch,
	} {
		if domain.eligible() {
			t.Fatalf("%s domain is eligible", name)
		}
	}
	if err := nilDomain.close(); err != errPrivateReplayUnavailable {
		t.Fatalf("nil domain close err=%v", err)
	}
	if err := forged.close(); err != errPrivateReplayUnavailable {
		t.Fatalf("forged domain close err=%v", err)
	}
	if err := noStage.close(); err != errPrivateReplayUnavailable {
		t.Fatalf("domain without stage close err=%v", err)
	}
}

func TestOperationalHandoffRefusesForeignDomainAndMalformedInput(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	var nilDomain *operationalDomain
	if out := f.service.handoffOperational(ctx, nilDomain, f.domain.caller, f.raw); out.kind != operationalUnauthorized {
		t.Fatalf("nil domain handoff kind=%d", out.kind)
	}
	forged := *f.domain
	forged.self = f.domain
	if out := f.service.handoffOperational(ctx, &forged, forged.caller, f.raw); out.kind != operationalUnauthorized {
		t.Fatalf("forged domain handoff kind=%d", out.kind)
	}
	for name, raw := range map[string][]byte{"empty": nil, "truncated JSON": []byte("{")} {
		out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, raw)
		if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalMalformed {
			t.Fatalf("%s delivery: kind=%d reason=%d", name, out.kind, out.reason)
		}
		t.Logf("%s delivery refused: reason=%d", name, out.reason)
	}
}

func TestOperationalRecoveryDoesNotCreateAClaimOnAbsentDomain(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	before := operationalPrestageStateAt(t, f)
	out := f.service.recoverOperational(ctx, f.domain, f.domain.caller, f.raw)
	after := operationalPrestageStateAt(t, f)
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		after != before || after.Claims != 0 || after.Posts != 0 {
		t.Fatalf("recovery of absent claim: %s before=%+v after=%+v", operationalResultText(out), before, after)
	}
}

func TestOperationalHandoffRefusesIneligibleDomainBeforeConfirmation(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	invalid := *f.domain
	invalid.realm.owner.UID++
	invalid.self = &invalid
	before := operationalPrestageStateAt(t, f)
	requests := f.egs.count()
	out := f.service.handoffOperational(ctx, &invalid, invalid.caller, f.raw)
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		operationalPrestageStateAt(t, f) != before || f.egs.count() != requests {
		t.Fatalf("ineligible domain handoff: %s trust requests=%d", operationalResultText(out), f.egs.count()-requests)
	}
}

func TestOperationalSenderConsumeRefusesUnqualifiedEntry(t *testing.T) {
	var nilSender *liveSender
	if ack := nilSender.consume(nil); !ack.refused || ack.reason != reliablesubmit.OperationalClosed {
		t.Fatalf("nil sender ack=%+v", ack)
	}
	for name, tc := range map[string]struct {
		reason  reliablesubmit.OperationalReason
		breakIn func(*liveSender, *handoffOwner) func()
	}{
		"prepare request error": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			domain := replaceField(&o.domain.realm.host, "bad\x00host")
			provider := replaceField(&o.domain.provider.realm.host, "bad\x00host")
			return func() {
				provider()
				domain()
			}
		}},
		"nil stage": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() { return replaceField(&o.stage, (*stagingCustody)(nil)) }},
		"ineligible domain": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			return replaceField(&o.domain.self, (*operationalDomain)(nil))
		}},
		"unvalidated key": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			return replaceField(&o.domain.keys.key.validated, false)
		}},
		"stage for another run": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			return replaceField(&o.stage.runID, "another-run")
		}},
		"zero original binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return zeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.original })
		}},
		"zero stamp binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return zeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.stamp })
		}},
		"zero marker binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return zeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.marker })
		}},
		"zero project binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return zeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.project })
		}},
		"zero locator binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return zeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.locator })
		}},
		"another issuer domain": {reliablesubmit.OperationalClosed, func(s *liveSender, o *handoffOwner) func() {
			old := s.issuer
			other := *o.domain
			s.issuer = &other
			return func() { s.issuer = old }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := makeOperationalFixture(t, "")
			var ack operationalAck
			called := false
			f.domain.proof = &operationalHandoffProofHooks{beforeConsume: func(s *liveSender, o *handoffOwner) {
				called = true
				restore := tc.breakIn(s, o)
				ack = s.consume(o)
				restore()
				o.open = true
			}}
			out := f.submit()
			if !called || !ack.refused || ack.reason != tc.reason {
				t.Fatalf("consume with %s: called=%t ack=%+v", name, called, ack)
			}
			assertOperationalCompleted(t, f, out, "control after "+name)
		})
	}
}

func zeroBinding(s *liveSender, o *handoffOwner, field func(*operationalDispatchBinding) *[32]byte) func() {
	oldS, oldO := *field(&s.binding), *field(&o.binding)
	*field(&s.binding), *field(&o.binding) = [32]byte{}, [32]byte{}
	return func() { *field(&s.binding), *field(&o.binding) = oldS, oldO }
}

func replaceField[T any](field *T, value T) func() {
	old := *field
	*field = value
	return func() { *field = old }
}

func TestOperationalRetainedClaimWithForgedIntentRefAnswersIntegrity(t *testing.T) {
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	f.forgeOperationalClaimColumn("effect_intent_ref")
	before := operationalPrestageStateAt(t, f)
	out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
	after := operationalPrestageStateAt(t, f)
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		out.run != "" || out.receipt.Valid() || after != before || after.Posts != 0 {
		t.Fatalf("forged intent reference: %s before=%+v after=%+v", operationalResultText(out), before, after)
	}
}

func TestOperationalOccupiedLoserCarriesOccupiedReason(t *testing.T) {
	f := makeOperationalFixture(t, "")
	winner, loser := f.domain, f.reopen()
	if err := winner.custody.ConfigureOperationalCommitFaultForProof(reliablesubmit.OperationalIntent, false); err != nil {
		t.Fatal(err)
	}
	loser.proof = &operationalHandoffProofHooks{beforeEstablish: func() {
		first := f.service.handoffOperational(context.Background(), winner, winner.caller, f.raw)
		if first.run == "" {
			t.Fatal("winner established no run")
		}
	}}
	out := f.service.handoffOperational(context.Background(), loser, loser.caller, f.raw)
	if out.kind != operationalPending || out.reason != reliablesubmit.OperationalOccupiedReason ||
		out.operation != reliablesubmit.OperationalEstablish || out.write != reliablesubmit.OperationalOccupied {
		t.Fatalf("occupied loser: %s write=%d", operationalResultText(out), out.write)
	}
}

func TestOperationalStoppedWriterReasonMappings(t *testing.T) {
	op := reliablesubmit.OperationalIntent
	for name, tc := range map[string]struct {
		status reliablesubmit.OperationalDisposition
		kind   operationalResultKind
		reason reliablesubmit.OperationalReason
	}{
		"conflict": {reliablesubmit.OperationalConflict, operationalConflict, reliablesubmit.OperationalIntentConflict},
		"refused":  {reliablesubmit.OperationalRefused, operationalUnavailable, reliablesubmit.OperationalIntegrity},
		"applied release failed": {reliablesubmit.OperationalAppliedReleaseFailed, operationalUnavailable,
			reliablesubmit.OperationalIntegrity},
		"unknown": {reliablesubmit.OperationalUnknown, operationalUnavailable, reliablesubmit.OperationalUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			out := stoppedOperational(context.Background(), op, tc.status, reliablesubmit.OperationalProjection{})
			if out.kind != tc.kind || out.reason != tc.reason || out.operation != op || out.write != tc.status {
				t.Fatalf("stopped %s: kind=%d reason=%d operation=%d write=%d", name, out.kind, out.reason, out.operation, out.write)
			}
		})
	}
}

func TestOperationalHandoffStampPrecheckRefusesBeforeWriter(t *testing.T) {
	ctx := context.Background()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalAssign)
	withdrawn := false
	f.egs.observe(func() {
		if !withdrawn {
			withdrawn = true
			if !f.service.withdrawOperationalEffects(ctx, f.domain) {
				t.Error("withdrawal was not confirmed")
			}
		}
	})
	before := f.claimState()
	out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	if !withdrawn || out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		out.operation != 0 || out.write != 0 || f.claimState() != before {
		t.Fatalf("stamp precheck: %s state=%+v before=%+v", operationalResultText(out), f.claimState(), before)
	}
}

func TestOperationalHandoffRefusesIneligibleDomainAtQualification(t *testing.T) {
	f := makeOperationalFixture(t, "")
	path := f.domain.stage.path
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(path, info.Mode().Perm()); err != nil {
			t.Error(err)
		}
	}()
	f.domain.proof = &operationalHandoffProofHooks{beforeEstablish: func() {
		if err := os.Chmod(path, info.Mode().Perm()|0o020); err != nil {
			t.Error(err)
		}
	}}
	out := f.submit()
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		out.operation != reliablesubmit.OperationalEstablish || out.write != reliablesubmit.OperationalApplied ||
		out.run != "" || out.receipt.Valid() {
		t.Fatalf("ineligible qualification: %s", operationalResultText(out))
	}
	if posts, _, _ := f.receiver.counts(); posts != 0 {
		t.Fatalf("ineligible qualification posted %d times", posts)
	}
}

func TestOperationalHandoffRefusesWithdrawnViewBeforeEstablish(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	withdrawn := false
	f.domain.proof = &operationalHandoffProofHooks{beforeEstablish: func() {
		withdrawn = f.service.withdrawOperationalEffects(ctx, f.domain)
	}}
	out := f.submit()
	if !withdrawn || out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		out.operation != 0 || out.write != 0 || out.run != "" || out.receipt.Valid() {
		t.Fatalf("withdrawn view before establish: %s", operationalResultText(out))
	}
}
