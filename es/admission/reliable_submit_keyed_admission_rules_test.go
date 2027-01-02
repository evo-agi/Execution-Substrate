package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"execution-substrate/es/admission/internal/admissionstate"
	"execution-substrate/es/admission/internal/reliablesubmit"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/contracts/evidence/evidencetest"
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
		"configured policy alone":           {policies: []AdmissionPolicyEvaluator{configured}},
		"configured policy without entries": {policies: []AdmissionPolicyEvaluator{selected, emptyConfigured}},
		"unsupported policy":                {policies: []AdmissionPolicyEvaluator{selected, &rejectAllPolicy{}}},
		"nested policy set": {policies: []AdmissionPolicyEvaluator{selected,
			admissionPolicySet{policies: []AdmissionPolicyEvaluator{selected}}}},
		"two configured policies": {policies: []AdmissionPolicyEvaluator{selected, configured, configured}},
		"three policies":          {policies: []AdmissionPolicyEvaluator{selected, configured, selected}},
	} {
		t.Run(name, func(t *testing.T) {
			if copied, ok := copyOperationalPolicySet(set); ok {
				t.Fatalf("copyOperationalPolicySet accepted %+v as %+v", set, copied)
			}
		})
	}
	if copied, ok := copyOperationalPolicySet(admissionPolicySet{policies: []AdmissionPolicyEvaluator{selected, configured}}); !ok ||
		len(copied.policies) != 2 {
		t.Fatal("valid selected and configured policy pair was not copied")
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
	wrongOwnerUser := *f.domain.provider
	wrongOwnerUser.realm.owner.UID++
	wrongOwnerGroup := *f.domain.provider
	wrongOwnerGroup.realm.owner.GID++
	foreignCaller := spiffeid.RequireFromString("spiffe://synthetic.test/ns/other")
	workloadCaller := spiffeid.RequireFromString("spiffe://execution.internal/workload/other")
	workloadUpperCaller := spiffeid.RequireFromString("spiffe://execution.internal/Workload/other")
	noPathCaller := spiffeid.RequireFromString("spiffe://execution.internal")
	for name, tc := range map[string]struct {
		build  func() (*operationalDomain, error)
		caller string
		want   error
	}{
		"nil custody": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(nil, f.domain.provider, f.domain.keys, f.domain.caller)
			},
			want: errPrivateReplayUnavailable,
		},
		"nil provider": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, nil, f.domain.keys, f.domain.caller)
			},
			want: errPrivateReplayUnavailable,
		},
		"empty caller": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, spiffeid.ID{})
			},
			want: errPrivateReplayUnavailable,
		},
		"unvalidated keys": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, f.domain.provider, operationalOriginalKeys{}, f.domain.caller)
			},
			want: errPrivateReplayUnavailable,
		},
		"missing staging": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, &missingStage, f.domain.keys, f.domain.caller)
			},
			want: errPrivateReplayUnavailable,
		},
		"stage parent owner user mismatch": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, &wrongOwnerUser, f.domain.keys, f.domain.caller)
			},
			want: errPrivateReplayUnavailable,
		},
		"stage parent owner group mismatch": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, &wrongOwnerGroup, f.domain.keys, f.domain.caller)
			},
			want: errPrivateReplayUnavailable,
		},
		"caller of another trust domain": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, foreignCaller)
			},
			caller: foreignCaller.String(),
			want:   errOperationalDomainCaller,
		},
		"caller with a workload identity": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, workloadCaller)
			},
			caller: workloadCaller.String(),
			want:   errOperationalDomainCaller,
		},
		"caller with a workload identity in another letter case": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, workloadUpperCaller)
			},
			caller: workloadUpperCaller.String(),
			want:   errOperationalDomainCaller,
		},
		"caller without a path": {
			build: func() (*operationalDomain, error) {
				return newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, noPathCaller)
			},
			caller: noPathCaller.String(),
			want:   errOperationalDomainCaller,
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := tc.build()
			if d != nil {
				_ = d.close()
			}
			if err == nil {
				t.Fatal("newOperationalDomain accepted an unqualified constructor")
			}
			t.Logf("newOperationalDomain with %s refused: %v", name, err)
			if !errors.Is(err, tc.want) {
				t.Fatalf("newOperationalDomain with %s: err=%v, want %v", name, err, tc.want)
			}
			other := errPrivateReplayUnavailable
			if tc.want == errPrivateReplayUnavailable {
				other = errOperationalDomainCaller
			}
			if errors.Is(err, other) {
				t.Fatalf("newOperationalDomain with %s: err=%v also matches %v", name, err, other)
			}
			if d != nil {
				t.Fatalf("newOperationalDomain with %s returned a domain", name)
			}
			if tc.want == errPrivateReplayUnavailable {
				if err != errPrivateReplayUnavailable {
					t.Fatalf("newOperationalDomain with %s: err=%v, want %v", name, err, errPrivateReplayUnavailable)
				}
				return
			}
			want := fmt.Sprintf("operational domain caller has no grant caller: caller %q "+
				"needs a canonical SPIFFE ID in trust domain %s "+
				"with a path whose first segment is not workload, in any letter case",
				tc.caller, callerauth.TrustDomain)
			if err.Error() != want {
				t.Fatalf("newOperationalDomain with %s: error=%q, want %q", name, err.Error(), want)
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
			domain := keyedAdmissionRuleReplaceField(&o.domain.realm.host, "bad\x00host")
			provider := keyedAdmissionRuleReplaceField(&o.domain.provider.realm.host, "bad\x00host")
			return func() {
				provider()
				domain()
			}
		}},
		"nil stage": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleReplaceField(&o.stage, (*stagingCustody)(nil))
		}},
		"ineligible domain": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleReplaceField(&o.domain.self, (*operationalDomain)(nil))
		}},
		"unvalidated key": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleReplaceField(&o.domain.keys.key.validated, false)
		}},
		"stage for another run": {reliablesubmit.OperationalIntegrity, func(_ *liveSender, o *handoffOwner) func() {
			old := o.stage
			copied := *old
			copied.runID = "another-run"
			o.stage = &copied
			return func() { o.stage = old }
		}},
		"empty prepared request with bound digest": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			oldPrepared := s.prepared
			oldSender := s.binding.request
			oldOwner := o.binding.request
			empty := sha256.Sum256(nil)
			s.prepared = nil
			s.binding.request = empty
			o.binding.request = empty
			return func() {
				s.prepared = oldPrepared
				s.binding.request = oldSender
				o.binding.request = oldOwner
			}
		}},
		"zero original binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleZeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.original })
		}},
		"zero stamp binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleZeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.stamp })
		}},
		"zero marker binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleZeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.marker })
		}},
		"zero project binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleZeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.project })
		}},
		"zero locator binding": {reliablesubmit.OperationalIntegrity, func(s *liveSender, o *handoffOwner) func() {
			return keyedAdmissionRuleZeroBinding(s, o, func(b *operationalDispatchBinding) *[32]byte { return &b.locator })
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

func keyedAdmissionRuleZeroBinding(s *liveSender, o *handoffOwner, field func(*operationalDispatchBinding) *[32]byte) func() {
	oldS, oldO := *field(&s.binding), *field(&o.binding)
	*field(&s.binding), *field(&o.binding) = [32]byte{}, [32]byte{}
	return func() { *field(&s.binding), *field(&o.binding) = oldS, oldO }
}

func keyedAdmissionRuleReplaceField[T any](field *T, value T) func() {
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

func keyedAdmissionRuleUseNomadHandler(t *testing.T, f *operationalFixture, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	target, err := netip.ParseAddrPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	oldRealm := f.domain.realm
	oldProvider := f.domain.provider
	realm := oldRealm
	realm.host = "127.0.0.1"
	realm.port = target.Port()
	realm.spki = sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	provider, err := newOperationalLoopbackProvider(realm, target, roots, f.template, testNomadToken)
	if err != nil {
		t.Fatal(err)
	}
	f.domain.realm = realm
	f.domain.provider = provider
	t.Cleanup(func() {
		f.domain.realm = oldRealm
		f.domain.provider = oldProvider
	})
}

func TestOperationalCancellationFromNomadAnswerKeepsMarker(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		ack    operationalAck
	}{
		{"403 refusal", http.StatusForbidden, operationalAck{nomadRefusal: http.StatusForbidden}},
		{"500 failure", http.StatusInternalServerError, operationalAck{reason: reliablesubmit.OperationalHTTPRefusal}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, "")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var posts atomic.Int32
			var digest [32]byte
			keyedAdmissionRuleUseNomadHandler(t, f, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
				if err != nil {
					t.Errorf("read Nomad request: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				posts.Add(1)
				digest = sha256.Sum256(body)
				cancel()
				w.WriteHeader(tc.status)
			})
			first := f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.raw)
			if posts.Load() != 1 || first.reason != reliablesubmit.OperationalCanceled {
				t.Fatalf("canceled exchange: posts=%d result=%s", posts.Load(), operationalResultText(first))
			}
			if state := f.claimState(); state.revision != 5 || state.observation != 0 {
				t.Fatalf("claim after canceled answer: %+v", state)
			}
			borrowed := false
			check, err := f.borrowOperationalClaim(context.Background(), func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
				ack := tc.ack
				if ack.nomadRefusal != 0 {
					ack.request = digest
				}
				got := f.domain.reconcileOperational(ctx, a, p, job, ack)
				run := first.run
				if run == "" {
					run, _, _ = p.Locator()
				}
				if got.kind != operationalAmbiguous || got.run != run || got.reason != reliablesubmit.OperationalCanceled ||
					got.operation != 0 || got.write != 0 {
					t.Errorf("direct reconcile: %s", operationalResultText(got))
				}
				if state := f.claimState(); state.revision != 5 || state.observation != 0 {
					t.Errorf("claim after direct reconcile: %+v", state)
				}
				borrowed = true
			})
			if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
				t.Fatalf("borrow canceled-answer claim: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
			}
		})
	}
}

func TestOperationalRefusalReportsAnEndedContext(t *testing.T) {
	f := makeOperationalFixture(t, "post-status-500")
	if out := f.submit(); out.kind != operationalAmbiguous {
		t.Fatalf("marker control: %s", operationalResultText(out))
	}
	if state := f.claimState(); state.revision != 5 || state.observation != 0 {
		t.Fatalf("marker control state: %+v", state)
	}
	for name, ack := range map[string]operationalAck{
		"invalid status": {nomadRefusal: 500, request: [32]byte{1}},
		"zero request":   {nomadRefusal: 403},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		borrowed := false
		check, err := f.borrowOperationalClaim(context.Background(), func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
			got := f.domain.recordOperationalRefusal(ctx, a, p, job, ack)
			if got.reason != reliablesubmit.OperationalCanceled {
				t.Errorf("%s: direct refusal reason=%d, want canceled: %s", name, got.reason, operationalResultText(got))
			}
			if state := f.claimState(); state.revision != 5 || state.observation != 0 {
				t.Errorf("%s: claim changed: %+v", name, state)
			}
			borrowed = true
		})
		if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
			t.Fatalf("%s: borrow err=%v disposition=%d borrowed=%t", name, err, check.Disposition(), borrowed)
		}
	}
}

func keyedAdmissionRuleBreakProviderTemplate(t *testing.T, f *operationalFixture) func() {
	t.Helper()
	old := f.domain.provider
	broken := *old
	parsed, err := parseOperationalJSON(f.template, 65536)
	if err != nil {
		t.Fatal(err)
	}
	top := parsed.(map[string]any)
	top["Unsupported"] = map[string]any{"$job0": "/NoSuchField"}
	broken.template = top
	f.domain.provider = &broken
	return func() { f.domain.provider = old }
}

func TestOperationalJobProjectionOfAnotherTemplateIsRefused(t *testing.T) {
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	original := operationalV2Original(t, f)
	var p reliablesubmit.OperationalProjection
	borrowed := false
	check, err := f.borrowOperationalClaim(context.Background(), func(_ *reliablesubmit.OperationalAccess, got reliablesubmit.OperationalProjection, _ operationalJob) {
		p = got
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
	restore := keyedAdmissionRuleBreakProviderTemplate(t, f)
	defer restore()
	job, ok := f.domain.operationalJobOf(original, p)
	if ok || job.project != [32]byte{} || job.locator != [32]byte{} {
		t.Fatalf("projection under broken template: ok=%t project=%x locator=%x", ok, job.project, job.locator)
	}
}

func TestOperationalExpirySkipsFinishedClaimUnderBrokenTemplate(t *testing.T) {
	for _, tc := range []struct{ name, mode string }{
		{"receipt", ""},
		{"refusal", "post-status-403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeOperationalFixture(t, tc.mode)
			if out := f.submit(); out.kind != operationalAccepted && out.kind != operationalNotAccepted {
				t.Fatalf("control delivery: %s", operationalResultText(out))
			}
			restore := keyedAdmissionRuleBreakProviderTemplate(t, f)
			defer restore()
			count, skips, check := f.domain.expireOperational(context.Background(), time.Now().Add(time.Hour), 8)
			if count != 0 || skips.Total() != 1 || check.Disposition() != reliablesubmit.OperationalNoChange {
				t.Fatalf("expiry under broken template: count=%d skips=%d disposition=%d", count, skips.Total(), check.Disposition())
			}
			if state := f.claimState(); state.revision != 6 || state.retention != 1 {
				t.Fatalf("finished claim state: %+v", state)
			}
		})
	}
}

func TestOperationalAdvanceSkipsEGSOnBrokenTemplateProvider(t *testing.T) {
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalAssign)
	f.egs.reset()
	restore := keyedAdmissionRuleBreakProviderTemplate(t, f)
	defer restore()
	out := f.service.handoffOperational(context.Background(), f.reopen(), f.domain.caller, f.raw)
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		out.operation != 0 || out.write != 0 || f.egs.count() != 0 {
		t.Fatalf("broken provider projection: %s trust requests=%d", operationalResultText(out), f.egs.count())
	}
}

func keyedAdmissionRuleBorrowDomain(ctx context.Context, f *operationalFixture, d *operationalDomain,
	fn func(*reliablesubmit.OperationalAccess, reliablesubmit.OperationalProjection, operationalJob)) (reliablesubmit.OperationalCheck, error) {
	caller, err := newSyntheticCallerFact(d.caller.String())
	if err != nil {
		return reliablesubmit.OperationalCheck{}, err
	}
	delivery, err := parsePrivateReplayDelivery(f.raw, caller)
	if err != nil {
		return reliablesubmit.OperationalCheck{}, err
	}
	canonical, err := privateIncomingIntent(delivery)
	if err != nil {
		return reliablesubmit.OperationalCheck{}, err
	}
	var original verifiedOperationalOriginal
	var projected error
	check := d.custody.WithOperationalOriginal(withDeliveryCaller(ctx, caller), delivery.refs.claimID, d.keys.storage,
		canonical, reliablesubmit.OperationalRetainedRead,
		func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch, error) {
			var match reliablesubmit.OperationalOriginalMatch
			var err error
			original, match, err = d.verifyStoredOperationalOriginal(view)
			return match, err
		}, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection) {
			job, ok := d.operationalJobOf(original, p)
			if !ok {
				projected = fmt.Errorf("the stored original projects no job")
				return
			}
			fn(a, p, job)
		})
	return check, projected
}

func keyedAdmissionRuleRefusalRequest(t *testing.T, f *operationalFixture, p reliablesubmit.OperationalProjection, job operationalJob) [32]byte {
	t.Helper()
	_, _, _, marker, _ := p.Bindings()
	body, err := job.request(job.carrierForMarker(f.domain.keys.key.bytes, p, marker))
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(body)
}

func TestOperationalExpiredProjectionAnswersItsClass(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-500")
	if out := f.submit(); out.kind != operationalAmbiguous {
		t.Fatalf("marker control: %s", operationalResultText(out))
	}
	borrowed := false
	check, err := f.borrowOperationalClaim(ctx, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
		request := keyedAdmissionRuleRefusalRequest(t, f, p, job)
		record, err := a.BindOperationalRefusal(p, job.project, job.locator, request, http.StatusForbidden)
		if err != nil {
			t.Errorf("bind refusal: %v", err)
			return
		}
		count, skips, expiry := f.domain.expireOperational(ctx, time.Now().Add(time.Hour), 8)
		if count != 1 || skips.Total() != 0 || expiry.Disposition() != reliablesubmit.OperationalApplied {
			t.Errorf("expire marker row: count=%d skips=%d disposition=%d", count, skips.Total(), expiry.Disposition())
			return
		}
		move, err := reliablesubmit.NewOperationalMutation()
		if err != nil {
			t.Errorf("mutation: %v", err)
			return
		}
		status, next := a.Apply(ctx, p, move, record, nil)
		if status != reliablesubmit.OperationalStale || next.ExpiredClass() == reliablesubmit.OperationalNotExpired {
			t.Errorf("apply over expired row: status=%d class=%d", status, next.ExpiredClass())
			return
		}
		got := operationalReadProjection(next)
		if got.kind != operationalExpired || got.expired != reliablesubmit.OperationalExpiredUnknown || got.run != "" ||
			got.reason != reliablesubmit.OperationalReasonNone || got.operation != 0 || got.write != 0 {
			t.Errorf("read expired projection: %s class=%d", operationalResultText(got), got.expired)
		}
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow expired row: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
}

func TestOperationalStoppedWriteAgainstRefusedRowDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-403")
	if out := f.submit(); out.kind != operationalNotAccepted || out.reason != reliablesubmit.OperationalRegistrationRefused {
		t.Fatalf("refusal control: %s", operationalResultText(out))
	}
	borrowed := false
	check, err := f.borrowOperationalClaim(ctx, func(_ *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, _ operationalJob) {
		direct := operationalReadProjection(p)
		if direct.kind != operationalUnavailable || direct.reason != reliablesubmit.OperationalIntegrity ||
			direct.run != "" || direct.receipt.Valid() {
			t.Errorf("direct read of refused projection: %s", operationalResultText(direct))
		}
		got := stoppedOperational(ctx, reliablesubmit.OperationalMark, reliablesubmit.OperationalOwnCommitConfirmed, p)
		if got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity ||
			got.run != "" || got.receipt.Valid() || got.operation != reliablesubmit.OperationalMark ||
			got.write != reliablesubmit.OperationalOwnCommitConfirmed {
			t.Errorf("stopped write over refused projection: %s", operationalResultText(got))
		}
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow refused row: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
}

func TestOperationalObservationWriteAgainstForgedReceiptDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	var second operationalHandoffResult
	f.domain.proof = &operationalHandoffProofHooks{beforeObservation: func() {
		d := f.reopen()
		second = f.service.handoffOperational(ctx, d, d.caller, f.raw)
		f.forgeOperationalClaimColumn("receipt_ref")
	}}
	out := f.submit()
	if second.kind != operationalAccepted {
		t.Fatalf("second delivery receipt: %s", operationalResultText(second))
	}
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		out.run != "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalAccept || out.write != reliablesubmit.OperationalStale {
		t.Fatalf("observation over forged receipt: %s", operationalResultText(out))
	}
}

func TestOperationalRefusalWriteAgainstForgedRefusalDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-500")
	if out := f.submit(); out.kind != operationalAmbiguous {
		t.Fatalf("marker control: %s", operationalResultText(out))
	}
	borrowed := false
	check, err := f.borrowOperationalClaim(ctx, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
		request := keyedAdmissionRuleRefusalRequest(t, f, p, job)
		d := f.reopen()
		var first operationalHandoffResult
		check, err := keyedAdmissionRuleBorrowDomain(ctx, f, d, func(a2 *reliablesubmit.OperationalAccess, p2 reliablesubmit.OperationalProjection, job2 operationalJob) {
			first = d.recordOperationalRefusal(ctx, a2, p2, job2, operationalAck{nomadRefusal: http.StatusForbidden, request: request})
		})
		if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent ||
			first.kind != operationalNotAccepted || first.reason != reliablesubmit.OperationalRegistrationRefused ||
			first.write != reliablesubmit.OperationalApplied {
			t.Errorf("control refusal record: err=%v disposition=%d result=%s", err, check.Disposition(), operationalResultText(first))
			return
		}
		f.forgeOperationalClaimColumn("provider_observation_ref")
		got := f.domain.recordOperationalRefusal(ctx, a, p, job, operationalAck{nomadRefusal: http.StatusForbidden, request: request})
		if got.kind != operationalUnavailable || got.reason != reliablesubmit.OperationalIntegrity ||
			got.run != "" || got.receipt.Valid() || got.operation != reliablesubmit.OperationalRefuse || got.write != reliablesubmit.OperationalStale {
			t.Errorf("refusal over forged refusal: %s", operationalResultText(got))
		}
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow marker row: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
}

func TestOperationalSenderConsumeNilOwnerIsRefusedWithoutPanic(t *testing.T) {
	f := makeOperationalFixture(t, "")
	called := false
	panicked := false
	var ack operationalAck
	f.domain.proof = &operationalHandoffProofHooks{beforeConsume: func(s *liveSender, _ *handoffOwner) {
		called = true
		oldOwner := s.owner
		s.owner = nil
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			ack = s.consume(nil)
		}()
		s.owner = oldOwner
	}}
	out := f.submit()
	if !called || panicked || !ack.refused || ack.reason != reliablesubmit.OperationalClosed {
		t.Fatalf("consume with nil owner: called=%t panicked=%t ack=%+v", called, panicked, ack)
	}
	assertOperationalCompleted(t, f, out, "control after nil owner refusal")
}

func TestOperationalConsumeTwiceWithSameOwnerSendsOneRequest(t *testing.T) {
	f := makeOperationalFixture(t, "")
	var first, second operationalAck
	postsAtSecond := -1
	called := false
	f.domain.proof = &operationalHandoffProofHooks{beforeConsume: func(s *liveSender, o *handoffOwner) {
		called = true
		first = s.consume(o)
		second = s.consume(o)
		posts, _, _ := f.receiver.counts()
		postsAtSecond = posts
	}}
	out := f.submit()
	if !called || first.refused || !second.refused || second.reason != reliablesubmit.OperationalClosed {
		t.Fatalf("two consumes: called=%t first=%+v second=%+v", called, first, second)
	}
	if first.request != ([32]byte{}) {
		t.Fatalf("a normal answer carries request digest: first=%+v", first)
	}
	posts, gets, _ := f.receiver.counts()
	if posts != 1 || postsAtSecond != 1 {
		t.Fatalf("Nomad exchanges after two consumes: posts=%d gets=%d postsAtSecond=%d result=%s",
			posts, gets, postsAtSecond, operationalResultText(out))
	}
	if out.kind != operationalAmbiguous || out.reason != reliablesubmit.OperationalClosed ||
		out.run == "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalMark ||
		out.write != reliablesubmit.OperationalMarkerDirect {
		t.Fatalf("outer consume after owner closed: %s", operationalResultText(out))
	}
}

func keyedAdmissionRuleOriginalWithAnnotations(t *testing.T, f *operationalFixture, pad int) ([]byte, error) {
	t.Helper()
	original := operationalV2Original(t, f)
	annotations := make(map[string]string, 16)
	for i := 0; i < 15; i++ {
		annotations[fmt.Sprintf("k%02d", i)] = strings.Repeat("x", 65536)
	}
	annotations["pad"] = strings.Repeat("y", pad)
	original.delivery.originalIntent.annotations = replayPresence[map[string]string]{present: true, value: annotations}
	return encodeOperationalOriginal(original.delivery, original.resolved, original.assessment, f.domain.keys, f.domain.realm)
}

func TestOperationalOriginalWireLengthBoundaries(t *testing.T) {
	f := makeOperationalFixture(t, "")
	first, err := keyedAdmissionRuleOriginalWithAnnotations(t, f, 0)
	if err != nil {
		t.Fatalf("first encoded original: %v", err)
	}
	limit := 1 << 20
	for name, delta := range map[string]int{"one byte below": -1, "at the limit": 0, "one byte above": 1} {
		t.Run(name, func(t *testing.T) {
			pad := limit + delta - len(first)
			if pad < 0 || pad > 65536 {
				t.Fatalf("computed payload padding %d is out of range for first encoded length %d", pad, len(first))
			}
			wire, err := keyedAdmissionRuleOriginalWithAnnotations(t, f, pad)
			wantLen := limit + delta
			if delta <= 0 {
				if err != nil || len(wire) != wantLen {
					t.Fatalf("encoded original at %d: len=%d err=%v, want len=%d", delta, len(wire), err, wantLen)
				}
				return
			}
			if !errors.Is(err, errPrivateReplayUnavailable) || wire != nil {
				t.Fatalf("encoded original over limit: len=%d err=%v", len(wire), err)
			}
		})
	}
}

func TestOperationalCreateStageConcurrentClaimReturnsOccupied(t *testing.T) {
	t.Run("foreign folder before a new keyed stage", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		staging := f.domain.realm.staging
		run := "foreign-new-stage"
		root := filepath.Join(staging, run)
		if err := os.Mkdir(root, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "marker"), []byte("foreign"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := stagedContent(t, staging)
		stage, err := f.domain.claimOperationalStage(run, newKeyedRunRoot)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("a new keyed stage adopted somebody else's folder")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || !errors.Is(err, errOperationalStageOccupied) {
			t.Fatalf("foreign new stage: stage=%v err=%v", stage, err)
		}
		if after := stagedContent(t, staging); after != before {
			t.Fatalf("a refused new keyed stage changed the folder:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
	t.Run("foreign folder before a stopped stage takeover", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		staging := f.domain.realm.staging
		run := "held-stopped-stage"
		held, err := f.domain.claimOperationalStage(run, newKeyedRunRoot)
		if err != nil {
			t.Fatal(err)
		}
		if held == nil {
			t.Fatal("control: claim returned no stage")
		}
		before := stagedContent(t, staging)
		stage, err := f.domain.takeOverOperationalStage(run)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if closeErr := held.close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err == nil {
			t.Fatal("a stopped stage takeover adopted a folder another live claim holds")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || !errors.Is(err, errOperationalStageOccupied) {
			t.Fatalf("held stopped stage: stage=%v err=%v", stage, err)
		}
		if after := stagedContent(t, staging); after != before {
			t.Fatalf("a refused takeover changed the folder:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
	t.Run("folder made after the look for a stopped stage", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		staging := f.domain.realm.staging
		run := "made-after-look"
		stage, err := f.domain.takeOverOperationalStage(run)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err != nil || stage != nil {
			t.Fatalf("no stage existed but takeover returned stage=%v err=%v", stage, err)
		}
		root := filepath.Join(staging, run)
		if err := os.Mkdir(root, 0o750); err != nil {
			t.Fatal(err)
		}
		before := stagedContent(t, staging)
		stage, err = f.domain.claimOperationalStage(run, newKeyedRunRoot)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("a new keyed stage adopted a folder made after the stopped-stage look")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || !errors.Is(err, errOperationalStageOccupied) {
			t.Fatalf("folder after the look: stage=%v err=%v", stage, err)
		}
		if after := stagedContent(t, staging); after != before {
			t.Fatalf("the refused claim changed the folder:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
	t.Run("external mkdir races a new keyed stage", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		domain := keyedAdmissionRuleDeepStagingDomain(t, f, 100)
		staging := domain.realm.staging
		rounds := raceRounds(t, 8)
		externalWon, claimWon, occupied := 0, 0, 0
		var firstRefusal error
		type raceResult struct {
			stage *stagingCustody
			err   error
		}
		for i := 0; i < rounds; i++ {
			run := fmt.Sprintf("race-%03d", i)
			start := make(chan struct{})
			results := make(chan raceResult, 1)
			go func() {
				<-start
				stage, err := domain.claimOperationalStage(run, newKeyedRunRoot)
				results <- raceResult{stage: stage, err: err}
			}()
			close(start)
			mkdirErr := os.Mkdir(filepath.Join(staging, run), 0o750)
			got := <-results
			if errors.Is(got.err, errOperationalStageOccupied) {
				occupied++
				if firstRefusal == nil {
					firstRefusal = got.err
				}
			}
			entry := filepath.Join(staging, run)
			switch {
			case mkdirErr == nil:
				externalWon++
				if got.stage != nil {
					if closeErr := got.stage.close(); closeErr != nil {
						t.Error(closeErr)
					}
					t.Fatalf("attempt %d returned a stage for somebody else's folder", i)
				}
				if !errors.Is(got.err, errOperationalStageOccupied) {
					t.Fatalf("attempt %d external mkdir won but claim answered %v", i, got.err)
				}
			case os.IsExist(mkdirErr):
				claimWon++
				if got.stage == nil || got.err != nil {
					t.Fatalf("attempt %d mkdir lost but claim returned stage=%v err=%v", i, got.stage, got.err)
				}
				var st unix.Stat_t
				if err := unix.Lstat(entry, &st); err != nil {
					t.Fatal(err)
				}
				identity := custodyIdentityFromStat(st)
				if !sameCustodyObject(identity, got.stage.rootIdentity) || got.stage.runID != run {
					t.Fatalf("attempt %d claim stage is not the folder: identity=%+v stage=%+v", i, identity, got.stage.rootIdentity)
				}
				second, secondErr := domain.claimOperationalStage(run, newKeyedRunRoot)
				if second != nil {
					if closeErr := second.close(); closeErr != nil {
						t.Error(closeErr)
					}
				}
				if second != nil || !errors.Is(secondErr, errOperationalStageOccupied) {
					t.Fatalf("attempt %d second claim: stage=%v err=%v", i, second, secondErr)
				}
			default:
				if got.stage != nil {
					if closeErr := got.stage.close(); closeErr != nil {
						t.Error(closeErr)
					}
				}
				t.Fatalf("attempt %d external mkdir: %v", i, mkdirErr)
			}
			if got.stage != nil {
				if closeErr := got.stage.close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
			if err := os.RemoveAll(entry); err != nil {
				t.Fatal(err)
			}
		}
		if firstRefusal != nil {
			t.Logf("refusal: %v", firstRefusal)
		}
		if externalWon+claimWon != rounds {
			t.Fatalf("race outcomes: externalWon=%d claimWon=%d rounds=%d", externalWon, claimWon, rounds)
		}
		t.Logf("race outcomes: external mkdir won %d, claim won %d, claim answered occupied %d, rounds %d",
			externalWon, claimWon, occupied, rounds)
	})
}

func TestOperationalQualificationRequiredHookCannotChangeDecision(t *testing.T) {
	f := makeOperationalFixture(t, "")
	hooks := operationalHooks(f.service)
	if hooks == nil {
		t.Fatal("fixture view has no proof hooks")
	}
	oldRequired := hooks.required
	mutated := false
	hooks.required = func(classes []AdmissionPolicyInputClass) {
		if len(classes) > 0 {
			classes[0] = AdmissionPolicyInputClass("keyedAdmissionRuleInvalid")
			mutated = true
		}
	}
	t.Cleanup(func() { hooks.required = oldRequired })
	out := f.submit()
	if !mutated || out.kind != operationalAccepted || !out.receipt.Valid() {
		t.Fatalf("required hook mutation affected decision: mutated=%t result=%s", mutated, operationalResultText(out))
	}
	assertOperationalCompleted(t, f, out, "control after required hook mutation")
}

func TestOperationalStageCreateFailureStopsBeforeMaterialize(t *testing.T) {
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	before := operationalPrestageStateAt(t, f)
	staging := f.domain.realm.staging
	info, err := os.Stat(staging)
	if err != nil {
		t.Fatal(err)
	}
	hookCalled := false
	f.domain.proof = &operationalHandoffProofHooks{
		beforeStageCreate: func() {
			if err := os.Chmod(staging, info.Mode().Perm()&^0o222); err != nil {
				t.Errorf("chmod staging: %v", err)
			}
		},
		beforeMaterialize: func() { hookCalled = true },
	}
	t.Cleanup(func() { _ = os.Chmod(staging, info.Mode().Perm()) })
	panicked := false
	var out operationalHandoffResult
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		out = f.service.handoffOperational(context.Background(), f.domain, f.domain.caller, f.raw)
	}()
	if panicked || hookCalled {
		t.Fatalf("stage create failure continued: panicked=%t beforeMaterialize=%t", panicked, hookCalled)
	}
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		out.run != "" || out.receipt.Valid() || out.operation != 0 || out.write != 0 {
		t.Fatalf("stage create failure result: %s", operationalResultText(out))
	}
	after := operationalPrestageStateAt(t, f)
	if after.Claims != before.Claims || after.Revision != before.Revision || after.StageEntries != before.StageEntries ||
		after.Posts != before.Posts {
		t.Fatalf("stage create failure effects: before=%+v after=%+v", before, after)
	}
}

func TestOperationalMaterializeFailureAfterLastFileStopsBeforeStamp(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	last := "run/platform/es-runtime-support"
	if len(original.resolved.material.trust.vaultCACertBytes) > 0 || len(original.resolved.material.trust.workloadTLSBundleBytes) > 0 {
		last = "run/platform/workload-ca-bundle.pem"
	}
	oldHook := beforeStagingChildRegistrationStatForTest
	hit := ""
	beforeStagingChildRegistrationStatForTest = func(relativePath string, fd int, directory bool) {
		if !directory && relativePath == last {
			hit = relativePath
			_ = unix.Fchmod(fd, 0)
		}
	}
	t.Cleanup(func() { beforeStagingChildRegistrationStatForTest = oldHook })
	stampHook := false
	f.domain.proof = &operationalHandoffProofHooks{beforeStamp: func() { stampHook = true }}
	out := f.submit()
	if hit != last {
		t.Fatalf("materialization did not reach last file %q (hit %q)", last, hit)
	}
	if stampHook {
		t.Fatalf("materialization failure continued to beforeStamp: %s", operationalResultText(out))
	}
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalIntegrity ||
		out.run != "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalIntent ||
		out.write != reliablesubmit.OperationalApplied {
		t.Fatalf("materialization failure result: %s", operationalResultText(out))
	}
	if state := f.claimState(); state.revision != 3 || state.latest != 3 {
		t.Fatalf("materialization failure store state: %+v", state)
	}
	entries, err := os.ReadDir(filepath.Join(f.domain.realm.staging))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].IsDir() != true {
		t.Fatalf("materialization failure stage residue: %v", entries)
	}
	payload := filepath.Join(f.domain.realm.staging, entries[0].Name(), "payload", "artifact.tar.gz")
	if _, err := os.Stat(payload); err != nil {
		t.Fatalf("last file was not after the payload: %v", err)
	}
}

func TestOperationalStageBindFailureStopsBeforeStampWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx = withDeliveryCaller(ctx, caller)
	original := operationalV2Original(t, f)
	borrowed := false
	hookCalled := false
	check, err := f.borrowOperationalClaim(ctx, func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, _ operationalJob) {
		oldProof := f.domain.proof
		f.domain.proof = &operationalHandoffProofHooks{beforeStamp: func() { hookCalled = true; cancel() }}
		out := f.service.advanceOperational(ctx, f.domain, a, p, original, true, true,
			func() { f.service.confirmOperationalAdmission(ctx) })
		f.domain.proof = oldProof
		t.Logf("hookCalled=%t ctxErr=%v outcome=%s", hookCalled, ctx.Err(), operationalResultText(out))
		if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalCanceled ||
			out.run != "" || out.receipt.Valid() || out.operation != 0 || out.write != 0 {
			t.Errorf("stage bind failure: %s", operationalResultText(out))
		}
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
	if !hookCalled || ctx.Err() == nil {
		t.Fatalf("beforeStamp did not cancel: called=%t ctxErr=%v", hookCalled, ctx.Err())
	}
	if state := f.claimState(); state.revision != 3 || state.latest != 3 {
		t.Fatalf("stage bind failure store state: %+v", state)
	}
}

func keyedAdmissionRuleSwapAdmissionState(t *testing.T, s *Service, realm operationalRealm) func() {
	t.Helper()
	old := s.operational
	oldView := operationalInstalledView(s)
	hooks := operationalHooks(s)
	content := operationalViewContent(oldView)
	fresh := admissionstate.New(s)
	if !fresh.Install(s, realm.installation, realm.epoch, oldView.Token(), content, hooks, nil) {
		t.Fatal("install second admission state")
	}
	view, ok := fresh.Confirmable(s)
	if !ok {
		t.Fatal("second admission state is not confirmable")
	}
	fresh.Confirm(s, view, oldView.Trust(), oldView.Sequence(), time.Now())
	if _, ok := fresh.Current(s, realm.installation, realm.epoch); !ok {
		t.Fatal("second admission state is not current")
	}
	s.operational = fresh
	return func() { s.operational = old }
}

func TestOperationalReleaseReadDoesNotObserveAfterUnknownEstablish(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "post-status-500")
	if err := f.domain.custody.ConfigureOperationalCommitFaultForProof(reliablesubmit.OperationalEstablish, false); err != nil {
		t.Fatal(err)
	}
	var second operationalHandoffResult
	f.domain.proof = &operationalHandoffProofHooks{afterEstablish: func() {
		d := f.reopen()
		second = f.service.handoffOperational(ctx, d, d.caller, f.raw)
	}}
	out := f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.raw)
	if second.kind != operationalAmbiguous || second.reason != reliablesubmit.OperationalHTTPRefusal ||
		second.operation != reliablesubmit.OperationalMark || second.write != reliablesubmit.OperationalMarkerDirect {
		t.Fatalf("second delivery to marker: %s", operationalResultText(second))
	}
	if out.kind != operationalAmbiguous || out.reason != reliablesubmit.OperationalReasonNone ||
		out.run == "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalEstablish ||
		out.write != reliablesubmit.OperationalOwnCommitConfirmed {
		t.Fatalf("release read after unknown establish: %s", operationalResultText(out))
	}
}

func TestOperationalQualificationSeesViewReplacedDuringCut(t *testing.T) {
	ctx := context.Background()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	oldHooks := operationalHooks(f.service)
	armed := false
	oldState := f.service.operational
	oldView := operationalInstalledView(f.service)
	oldHooks.skew = func() time.Duration {
		if armed {
			armed = false
			fresh := admissionstate.New(f.service)
			content := operationalViewContent(oldView)
			if !fresh.Install(f.service, f.domain.realm.installation, f.domain.realm.epoch, oldView.Token(), content, oldHooks, nil) {
				t.Error("install second admission state")
				return 0
			}
			view, ok := fresh.Confirmable(f.service)
			if !ok {
				t.Error("second admission state is not confirmable")
				return 0
			}
			fresh.Confirm(f.service, view, oldView.Trust(), oldView.Sequence(), time.Now())
			f.service.operational = fresh
		}
		return 0
	}
	t.Cleanup(func() {
		f.service.operational = oldState
		oldHooks.skew = nil
	})
	before := operationalPrestageStateAt(t, f)
	f.domain.proof = &operationalHandoffProofHooks{beforePrestage: func() { armed = true }}
	out := f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.raw)
	if armed || out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		out.run != "" || out.receipt.Valid() || out.operation != 0 || out.write != 0 {
		t.Fatalf("view replaced during qualification: armed=%t outcome=%s", armed, operationalResultText(out))
	}
	after := operationalPrestageStateAt(t, f)
	if after.Revision != before.Revision || after.StageEntries != before.StageEntries || after.Posts != before.Posts {
		t.Fatalf("view replaced during qualification effects: before=%+v after=%+v", before, after)
	}
}

func TestOperationalSenderAdmissionViewReplacedAfterMarker(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	called := false
	f.domain.proof = &operationalHandoffProofHooks{beforeEntrySample: func() {
		called = true
		keyedAdmissionRuleSwapAdmissionState(t, f.service, f.domain.realm)
	}}
	out := f.submit()
	if !called || out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		out.run != "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalMark ||
		out.write != reliablesubmit.OperationalMarkerDirect {
		t.Fatalf("view replaced before entry sample: called=%t outcome=%s", called, operationalResultText(out))
	}
	posts, gets, _ := f.receiver.counts()
	if posts != 0 || gets != 0 {
		t.Fatalf("view replaced before entry sample exchanges: posts=%d gets=%d", posts, gets)
	}
	if state := f.claimState(); state.revision != 5 || state.observation != 0 {
		t.Fatalf("view replaced before entry sample store: %+v", state)
	}
	_ = ctx
}

func TestOperationalSenderWithdrawnViewWithZeroOwnerAdmissionSendsNothing(t *testing.T) {
	f := makeOperationalFixture(t, "")
	var owner *handoffOwner
	f.domain.proof = &operationalHandoffProofHooks{
		beforeConsume: func(_ *liveSender, o *handoffOwner) { owner = o },
		beforeEntrySample: func() {
			if owner == nil {
				t.Error("owner was not captured")
				return
			}
			owner.admission = admissionstate.View{}
			owner.service = &Service{}
		},
	}
	out := f.submit()
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		out.run != "" || out.receipt.Valid() || out.operation != reliablesubmit.OperationalMark ||
		out.write != reliablesubmit.OperationalMarkerDirect {
		t.Fatalf("missing view with zero owner admission: %s", operationalResultText(out))
	}
	posts, gets, _ := f.receiver.counts()
	if posts != 0 || gets != 0 {
		t.Fatalf("missing view with zero owner admission exchanges: posts=%d gets=%d", posts, gets)
	}
	if state := f.claimState(); state.revision != 5 || state.observation != 0 {
		t.Fatalf("missing view with zero owner admission store: %+v", state)
	}
}

func TestOperationalAdmissionContentTrustModelSizeBoundaries(t *testing.T) {
	f := makeOperationalFixture(t, "")
	for name, delta := range map[string]int{"one byte below": -1, "at the limit": 0, "one byte above": 1} {
		t.Run(name, func(t *testing.T) {
			target := int(maxDependencyJSONResponseBytes) + delta
			trust := snapshotRuntimeTrustModel(*f.service.trustModel)
			trust.SignerPolicy.AllowedSigners = []string{"a"}
			base, err := json.Marshal(&trust)
			if err != nil {
				t.Fatal(err)
			}
			length := 1 + target - len(base)
			if length < 1 || length > target {
				t.Fatalf("computed signer length %d out of range for target %d", length, target)
			}
			trust.SignerPolicy.AllowedSigners = []string{strings.Repeat("a", length)}
			encoded, err := json.Marshal(&trust)
			if err != nil || len(encoded) != target {
				t.Fatalf("trust model JSON length=%d err=%v, want %d", len(encoded), err, target)
			}
			service, _ := operationalUncommissionedService(t, f, func(s *Service) { *s.trustModel = trust })
			service.mu.Lock()
			content, ok := service.operationalAdmissionContent()
			service.mu.Unlock()
			if delta <= 0 {
				if !ok || len(content.Trust.SignerPolicy.AllowedSigners) != 1 ||
					len(content.Trust.SignerPolicy.AllowedSigners[0]) != length {
					t.Fatalf("trust model at %d bytes: ok=%t content signers=%d", delta, ok, len(content.Trust.SignerPolicy.AllowedSigners))
				}
				return
			}
			if ok || len(content.Trust.SignerPolicy.AllowedSigners) != 0 {
				t.Fatalf("trust model over limit accepted: ok=%t", ok)
			}
		})
	}
}

func TestOperationalInstallStoreErrorAndWrongTokenInstallNoView(t *testing.T) {
	ctx := context.Background()
	t.Run("write error with matching token", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		service, _ := operationalUncommissionedService(t, f, nil)
		token := operationalInstalledView(f.service).Token()
		named := false
		err := service.installOperationalAdmission(ctx, f.domain, func(digest [32]byte, _ reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
			named = token.Names(f.domain.realm.installation, f.domain.realm.epoch, digest)
			return token, errors.New("injected store write failure")
		})
		if !named || err != errOperationalAdmissionCommission || operationalInstalledView(service).Installed() ||
			!service.operational.Installable(service) {
			t.Fatalf("write error with matching token: named=%t err=%v installed=%t installable=%t",
				named, err, operationalInstalledView(service).Installed(), service.operational.Installable(service))
		}
	})
	t.Run("token names another content", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		trust := snapshotRuntimeTrustModel(*f.service.trustModel)
		trust.ArtifactPolicy.RevokedArtifacts = append(trust.ArtifactPolicy.RevokedArtifacts, "sha256:"+strings.Repeat("e", 64))
		service, _ := operationalUncommissionedService(t, f, func(s *Service) { *s.trustModel = trust })
		token := operationalInstalledView(f.service).Token()
		err := service.installOperationalAdmission(ctx, f.domain, func([32]byte, reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
			return token, nil
		})
		if err != errOperationalAdmissionCommission || operationalInstalledView(service).Installed() ||
			!service.operational.Installable(service) {
			t.Fatalf("token naming another content: err=%v installed=%t installable=%t",
				err, operationalInstalledView(service).Installed(), service.operational.Installable(service))
		}
	})
	for name, mutate := range map[string]func(*operationalDomain){
		"token names another epoch":        func(d *operationalDomain) { d.realm.epoch++ },
		"token names another installation": func(d *operationalDomain) { d.realm.installation[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := makeOperationalFixture(t, "")
			service, _ := operationalUncommissionedService(t, f, nil)
			domain := *f.domain
			domain.self = &domain
			mutate(&domain)
			token := operationalInstalledView(f.service).Token()
			err := service.installOperationalAdmission(ctx, &domain, func([32]byte, reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
				return token, nil
			})
			if err != errOperationalAdmissionCommission || operationalInstalledView(service).Installed() ||
				!service.operational.Installable(service) {
				t.Fatalf("%s: err=%v installed=%t installable=%t",
					name, err, operationalInstalledView(service).Installed(), service.operational.Installable(service))
			}
		})
	}
}

func TestOperationalConfirmationDependencyFailuresKeepOlderConfirmation(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		breakIn func(*operationalFixture)
		egs     int
	}{
		"missing EGS client":      {func(f *operationalFixture) { f.service.egsClient = nil }, 0},
		"missing EGS HTTP client": {func(f *operationalFixture) { f.service.egsClient.client = nil }, 0},
		"missing trust verifier":  {func(f *operationalFixture) { f.service.trustModelVerifier = nil }, 0},
		"failed EGS fetch":        {func(f *operationalFixture) { f.egs.failing(true) }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := makeOperationalFixture(t, "")
			f.confirm()
			before := f.service.operational.Inspect(f.service)
			if _, ok := f.service.currentOperationalAdmission(f.domain.realm); !ok {
				t.Fatal("control: fixture view is not current")
			}
			f.egs.reset()
			tc.breakIn(f)
			panicked := false
			func() {
				defer func() {
					if recover() != nil {
						panicked = true
					}
				}()
				f.service.confirmOperationalAdmission(ctx)
			}()
			if panicked {
				t.Fatal("confirmation panicked with a missing dependency")
			}
			if got := f.egs.count(); got != tc.egs {
				t.Fatalf("EGS requests=%d, want %d", got, tc.egs)
			}
			after := f.service.operational.Inspect(f.service)
			if after.Confirmed != before.Confirmed || after.Withdrawn != before.Withdrawn || after.Superseded != before.Superseded ||
				after.View.Token() != before.View.Token() {
				t.Fatalf("older confirmation changed: before=%+v after=%+v", before, after)
			}
			if _, ok := f.service.currentOperationalAdmission(f.domain.realm); !ok {
				t.Fatal("older confirmation no longer counts")
			}
		})
	}
}

func TestOperationalQualificationMissingViewAgainstZeroStoredToken(t *testing.T) {
	ctx := context.Background()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	deniedService, _ := operationalProofServiceWithEGS(t, f, func(s *Service) {
		configureConfiguredStaticScriptLiteralDenyService(s, "policy-fixture-ok")
	})
	deniedView := operationalInstalledView(deniedService)
	if !deniedView.Installed() {
		t.Fatal("denied view was not installed")
	}
	if err := f.domain.custody.WithdrawOperationalAdmission(ctx, deniedView.Token()); err != nil {
		t.Fatal(err)
	}
	if row := operationalAdmissionRowAt(t, f); row.State == 1 {
		t.Fatalf("control: admission row still enabled: %+v", row)
	}
	oldState := f.service.operational
	hooks := operationalHooks(f.service)
	oldSkew := hooks.skew
	swapped := false
	hooks.skew = func() time.Duration {
		if !swapped {
			swapped = true
			fresh := admissionstate.New(f.service)
			content := operationalViewContent(deniedView)
			if !fresh.Install(f.service, f.domain.realm.installation, f.domain.realm.epoch, deniedView.Token(), content, nil, nil) {
				t.Error("install denied view into second state")
				return 0
			}
			view, ok := fresh.Confirmable(f.service)
			if !ok {
				t.Error("denied view is not confirmable")
				return 0
			}
			fresh.Confirm(f.service, view, deniedView.Trust(), deniedView.Sequence(), time.Now())
			f.service.operational = fresh
		}
		return admissionstate.ConfirmationLimit
	}
	t.Cleanup(func() {
		f.service.operational = oldState
		hooks.skew = oldSkew
	})
	before := operationalPrestageStateAt(t, f)
	out := f.service.handoffOperational(ctx, f.domain, f.domain.caller, f.raw)
	after := operationalPrestageStateAt(t, f)
	if !swapped || out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable ||
		out.run != "" || out.receipt.Valid() || out.operation != 0 || out.write != 0 {
		t.Fatalf("missing view against zero stored token: swapped=%t outcome=%s", swapped, operationalResultText(out))
	}
	if after.Revision != before.Revision || after.StageEntries != before.StageEntries || after.Posts != before.Posts {
		t.Fatalf("missing view against zero stored token effects: before=%+v after=%+v", before, after)
	}
}

func TestOperationalCreateStageIneligibleDomainAndInvalidRunNames(t *testing.T) {
	f := makeOperationalFixture(t, "")
	staging := f.domain.realm.staging
	invalid := *f.domain
	invalid.provider = nil
	invalid.self = &invalid
	if invalid.eligible() {
		t.Fatal("control: domain with nil provider is eligible")
	}
	t.Run("ineligible domain", func(t *testing.T) {
		t.Run("new keyed stage", func(t *testing.T) {
			before := stagedContent(t, staging)
			stage, err := invalid.claimOperationalStage("ineligible-domain-run", newKeyedRunRoot)
			if stage != nil {
				if closeErr := stage.close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			if err == nil {
				t.Fatal("ineligible domain returned no error")
			}
			t.Logf("refusal: %v", err)
			if stage != nil || err != errPrivateReplayUnavailable {
				t.Fatalf("ineligible domain new stage: stage=%v err=%v", stage, err)
			}
			if after := stagedContent(t, staging); after != before {
				t.Fatalf("ineligible domain changed staging:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
		t.Run("stage of a stopped attempt", func(t *testing.T) {
			run := "ineligible-domain-stopped"
			root := filepath.Join(staging, run)
			if err := os.Mkdir(root, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "left"), []byte("kept"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(root); err != nil {
					t.Errorf("remove stopped stage fixture: %v", err)
				}
			})
			before := stagedContent(t, staging)
			stage, err := invalid.takeOverOperationalStage(run)
			if stage != nil {
				if closeErr := stage.close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			if err == nil {
				t.Fatal("ineligible domain completed a stopped stage takeover")
			}
			t.Logf("refusal: %v", err)
			if stage != nil || err != errPrivateReplayUnavailable {
				t.Fatalf("ineligible domain takeover: stage=%v err=%v", stage, err)
			}
			if after := stagedContent(t, staging); after != before {
				t.Fatalf("ineligible domain changed a stopped stage:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
		t.Run("no stage to take over", func(t *testing.T) {
			before := stagedContent(t, staging)
			stage, err := invalid.takeOverOperationalStage("ineligible-domain-absent")
			if stage != nil {
				if closeErr := stage.close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			if err != nil || stage != nil {
				t.Fatalf("no stage existed but takeover returned stage=%v err=%v", stage, err)
			}
			if after := stagedContent(t, staging); after != before {
				t.Fatalf("ineligible domain changed staging:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	})
	for _, tc := range []struct {
		name                string
		run                 string
		newUnavailable      bool
		takeoverUnavailable bool
	}{
		{"empty", "", true, false},
		{"dot", ".", true, true},
		{"dot dot", "..", true, true},
		{"slash", "a/b", true, false},
		{"too long", strings.Repeat("x", 256), false, true},
	} {
		t.Run("invalid run name "+tc.name, func(t *testing.T) {
			t.Run("new keyed stage", func(t *testing.T) {
				before := stagedContent(t, staging)
				stage, err := f.domain.claimOperationalStage(tc.run, newKeyedRunRoot)
				if stage != nil {
					if closeErr := stage.close(); closeErr != nil {
						t.Error(closeErr)
					}
				}
				if err == nil {
					t.Fatalf("run name %q was accepted", tc.run)
				}
				t.Logf("refusal: %v", err)
				if stage != nil {
					t.Fatalf("run name %q returned a stage", tc.run)
				}
				if tc.newUnavailable && err != errPrivateReplayUnavailable {
					t.Fatalf("run name %q: err=%v", tc.run, err)
				}
				if !tc.newUnavailable && !errors.Is(err, unix.ENAMETOOLONG) {
					t.Fatalf("run name %q: err=%v, want file name too long", tc.run, err)
				}
				if after := stagedContent(t, staging); after != before {
					t.Fatalf("run name %q changed staging:\nbefore:\n%s\nafter:\n%s", tc.run, before, after)
				}
			})
			t.Run("stage of a stopped attempt", func(t *testing.T) {
				before := stagedContent(t, staging)
				stage, err := f.domain.takeOverOperationalStage(tc.run)
				if stage != nil {
					if closeErr := stage.close(); closeErr != nil {
						t.Error(closeErr)
					}
				}
				if tc.takeoverUnavailable {
					if err == nil {
						t.Fatalf("run name %q was accepted for takeover", tc.run)
					}
					t.Logf("refusal: %v", err)
					if stage != nil || err != errPrivateReplayUnavailable {
						t.Fatalf("run name %q takeover: stage=%v err=%v", tc.run, stage, err)
					}
				} else if err != nil || stage != nil {
					t.Fatalf("run name %q absent takeover: stage=%v err=%v", tc.run, stage, err)
				}
				if after := stagedContent(t, staging); after != before {
					t.Fatalf("run name %q changed staging:\nbefore:\n%s\nafter:\n%s", tc.run, before, after)
				}
			})
		})
	}
}

func keyedAdmissionRuleDeepStagingDomain(t *testing.T, f *operationalFixture, depth int) *operationalDomain {
	t.Helper()
	path := filepath.Join(t.TempDir(), "staging")
	for i := 0; i < depth; i++ {
		path = filepath.Join(path, "d")
	}
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatal(err)
	}
	provider := *f.domain.provider
	provider.realm.staging = path
	domain, err := newOperationalDomain(f.domain.custody, &provider, f.domain.keys, f.domain.caller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = domain.close() })
	return domain
}

func TestOperationalCreateStageExchangedStagingRootRefused(t *testing.T) {
	exchangeStagingRoot := func(t *testing.T, domain *operationalDomain) string {
		t.Helper()
		staging := domain.realm.staging
		info, err := os.Stat(staging)
		if err != nil {
			t.Fatal(err)
		}
		oldPath := staging + ".old"
		if err := os.Rename(staging, oldPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(staging, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(staging); err != nil {
				t.Errorf("remove exchanged staging root: %v", err)
			}
			if err := os.Rename(oldPath, staging); err != nil {
				t.Errorf("restore staging root: %v", err)
			}
		})
		return oldPath
	}
	t.Run("new keyed stage after exchanged root", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		domain := keyedAdmissionRuleDeepStagingDomain(t, f, 4)
		staging := domain.realm.staging
		oldPath := exchangeStagingRoot(t, domain)
		beforeNew := stagedContent(t, staging)
		beforeOld := stagedContent(t, oldPath)
		stage, err := domain.claimOperationalStage("after-exchange-new", newKeyedRunRoot)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("claim accepted the exchanged staging root")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || err != errPrivateReplayUnavailable {
			t.Fatalf("new stage after exchange: stage=%v err=%v", stage, err)
		}
		if stagedContent(t, staging) != beforeNew || stagedContent(t, oldPath) != beforeOld {
			t.Fatal("a refused new stage changed a staging root")
		}
	})
	t.Run("stage of a stopped attempt after exchanged root", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		domain := keyedAdmissionRuleDeepStagingDomain(t, f, 4)
		staging := domain.realm.staging
		run := "stopped-before-exchange"
		held, err := domain.claimOperationalStage(run, newKeyedRunRoot)
		if err != nil {
			t.Fatal(err)
		}
		if held == nil {
			t.Fatal("control: claim returned no stage")
		}
		if closeErr := held.close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		oldPath := exchangeStagingRoot(t, domain)
		beforeNew := stagedContent(t, staging)
		beforeOld := stagedContent(t, oldPath)
		stage, err := domain.takeOverOperationalStage(run)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("takeover accepted the exchanged staging root")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || err != errPrivateReplayUnavailable {
			t.Fatalf("stopped stage after exchange: stage=%v err=%v", stage, err)
		}
		if stagedContent(t, staging) != beforeNew || stagedContent(t, oldPath) != beforeOld {
			t.Fatal("a refused takeover changed a staging root")
		}
		newRun := "only-in-new-root"
		if err := os.Mkdir(filepath.Join(staging, newRun), 0o750); err != nil {
			t.Fatal(err)
		}
		beforeNew = stagedContent(t, staging)
		stage, err = domain.takeOverOperationalStage(newRun)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err != nil || stage != nil {
			t.Fatalf("takeover accepted a stage from the exchanged root: stage=%v err=%v", stage, err)
		}
		if stagedContent(t, staging) != beforeNew || stagedContent(t, oldPath) != beforeOld {
			t.Fatal("a refused takeover changed a staging root")
		}
		stage, err = domain.claimOperationalStage(newRun, newKeyedRunRoot)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("new claim accepted a stage from the exchanged root")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || err != errPrivateReplayUnavailable {
			t.Fatalf("new stage in exchanged root: stage=%v err=%v", stage, err)
		}
		if stagedContent(t, staging) != beforeNew || stagedContent(t, oldPath) != beforeOld {
			t.Fatal("a refused new claim changed a staging root")
		}
	})
	t.Run("opened parent is not the anchored root", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		domain := keyedAdmissionRuleDeepStagingDomain(t, f, 2)
		staging := domain.realm.staging
		info, err := os.Stat(staging)
		if err != nil {
			t.Fatal(err)
		}
		other := staging + "-other"
		if err := os.Mkdir(other, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Remove(other); err != nil {
				t.Errorf("remove other staging root: %v", err)
			}
		})
		if !domain.eligible() {
			t.Fatal("control: anchored staging root is not eligible")
		}
		domain.stage.path = other
		beforeA := stagedContent(t, staging)
		beforeB := stagedContent(t, other)
		t.Logf("opened parent path: %s", other)
		stage, err := domain.claimOperationalStage("other-root", newKeyedRunRoot)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("claim accepted a parent that is not the anchored staging root")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || err != errPrivateReplayUnavailable {
			t.Fatalf("other parent: stage=%v err=%v", stage, err)
		}
		if stagedContent(t, staging) != beforeA || stagedContent(t, other) != beforeB {
			t.Fatal("a refused claim changed a staging root")
		}
	})
	t.Run("missing staging path after eligibility", func(t *testing.T) {
		f := makeOperationalFixture(t, "")
		domain := keyedAdmissionRuleDeepStagingDomain(t, f, 2)
		staging := domain.realm.staging
		before := stagedContent(t, staging)
		if !domain.eligible() {
			t.Fatal("control: anchored staging root is not eligible")
		}
		domain.stage.path = staging + "-missing"
		stage, err := domain.claimOperationalStage("missing-root", newKeyedRunRoot)
		if stage != nil {
			if closeErr := stage.close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("claim accepted a missing staging root")
		}
		t.Logf("refusal: %v", err)
		if stage != nil || err != errPrivateReplayUnavailable {
			t.Fatalf("missing staging path: stage=%v err=%v", stage, err)
		}
		if stagedContent(t, staging) != before {
			t.Fatal("a refused claim changed the staging root")
		}
	})
	for _, tc := range []struct {
		name   string
		kind   runRootClaim
		folder bool
	}{
		{"new run root", newRunRoot, false},
		{"new keyed run root", newKeyedRunRoot, false},
		{"stopped keyed run root", stoppedKeyedRunRoot, true},
	} {
		t.Run("claimRunRoot with exchanged parent/"+tc.name, func(t *testing.T) {
			base := physicalTestTempDir(t)
			root := filepath.Join(base, "staging")
			if err := os.Mkdir(root, 0o750); err != nil {
				t.Fatal(err)
			}
			owner := executionPlatformStateOwner{UID: os.Getuid(), GID: os.Getgid()}
			run := "run"
			if tc.folder {
				if err := os.Mkdir(filepath.Join(root, run), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			parent, err := openQualifiedDirectoryExact(root)
			if err != nil {
				t.Fatal(err)
			}
			displaced := root + ".old"
			if err := os.Rename(root, displaced); err != nil {
				if closeErr := parent.close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal(err)
			}
			if err := os.Mkdir(root, 0o750); err != nil {
				if closeErr := parent.close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal(err)
			}
			beforeNew := stagedContent(t, root)
			beforeOld := stagedContent(t, displaced)
			custody, err := claimRunRoot(parent, run, owner, tc.kind)
			if custody != nil {
				if closeErr := custody.close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			if err == nil {
				t.Fatal("claimRunRoot accepted an exchanged parent")
			}
			t.Logf("refusal: %v", err)
			if !strings.Contains(err.Error(), "visible qualified directory") {
				t.Fatalf("claimRunRoot refusal is not the exchanged-parent check: %v", err)
			}
			if stagedContent(t, root) != beforeNew || stagedContent(t, displaced) != beforeOld {
				t.Fatal("a refused claimRunRoot changed a staging root")
			}
		})
	}
	for _, mode := range []struct {
		name     string
		takeOver bool
	}{
		{"new keyed stage", false},
		{"stopped attempt stage", true},
	} {
		t.Run("exchange race/"+mode.name, func(t *testing.T) {
			f := makeOperationalFixture(t, "")
			domain := keyedAdmissionRuleDeepStagingDomain(t, f, 250)
			staging := domain.realm.staging
			info, err := os.Stat(staging)
			if err != nil {
				t.Fatal(err)
			}
			rounds := raceRounds(t, 8)
			swapped, refused, accepted := 0, 0, 0
			var firstRefusal error
			type exchangeResult struct {
				stage *stagingCustody
				err   error
			}
			for i := 0; i < rounds; i++ {
				run := fmt.Sprintf("swap-%03d", i)
				oldPath := staging + ".old"
				if mode.takeOver {
					if err := os.Mkdir(filepath.Join(staging, run), 0o750); err != nil {
						t.Fatal(err)
					}
				}
				start := make(chan struct{})
				results := make(chan exchangeResult, 1)
				var entered atomic.Bool
				go func() {
					<-start
					entered.Store(true)
					var stage *stagingCustody
					var err error
					if mode.takeOver {
						stage, err = domain.takeOverOperationalStage(run)
					} else {
						stage, err = domain.claimOperationalStage(run, newKeyedRunRoot)
					}
					results <- exchangeResult{stage: stage, err: err}
				}()
				close(start)
				for !entered.Load() {
				}
				if err := os.Rename(staging, oldPath); err != nil {
					t.Fatalf("attempt %d rename: %v", i, err)
				}
				if err := os.Mkdir(staging, info.Mode().Perm()); err != nil {
					t.Fatalf("attempt %d mkdir: %v", i, err)
				}
				swapped++
				got := <-results
				if got.stage != nil {
					if closeErr := got.stage.close(); closeErr != nil {
						t.Error(closeErr)
					}
				}
				runInNew := false
				if _, statErr := os.Stat(filepath.Join(staging, run)); statErr == nil {
					runInNew = true
					if err := os.Remove(filepath.Join(staging, run)); err != nil {
						t.Fatalf("attempt %d cleanup new root: %v", i, err)
					}
				}
				if _, statErr := os.Stat(filepath.Join(oldPath, run)); statErr == nil {
					if err := os.Remove(filepath.Join(oldPath, run)); err != nil {
						t.Fatalf("attempt %d cleanup old root: %v", i, err)
					}
				}
				if runInNew {
					t.Fatalf("attempt %d accepted a run stage inside the exchanged root", i)
				}
				if got.err == nil {
					accepted++
				} else {
					refused++
					if firstRefusal == nil {
						firstRefusal = got.err
					}
					exchangeRefusal := got.err == errPrivateReplayUnavailable ||
						strings.Contains(got.err.Error(), "visible qualified directory")
					if !exchangeRefusal {
						t.Fatalf("attempt %d unexpected create error: %v", i, got.err)
					}
				}
				if err := os.Remove(staging); err != nil {
					t.Fatalf("attempt %d remove exchanged root: %v", i, err)
				}
				if err := os.Rename(oldPath, staging); err != nil {
					t.Fatalf("attempt %d restore root: %v", i, err)
				}
			}
			if firstRefusal != nil {
				t.Logf("refusal: %v", firstRefusal)
			}
			t.Logf("staging root exchange race: swapped=%d refused=%d accepted=%d rounds=%d", swapped, refused, accepted, rounds)
		})
	}
}

func keyedAdmissionRuleResignEvidence(t *testing.T, f *operationalFixture, record *evidence.ArtifactEvidence) string {
	t.Helper()
	verifier := operationalInstalledView(f.service).Verifier()
	canonical, err := record.Claims.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	record.Seal = evidencetest.Seal(t, canonical, verifier.KeyID, ed25519.PrivateKey(f.signerPrivateKey))
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := evidence.Verify(*record, verifier.KeyID, verifier.Algorithm, verifier.PublicKey); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestOperationalEvidenceMatchRefusesArtifactTypeTargetAndProfileMismatch(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	var positive evidence.ArtifactEvidence
	if err := json.Unmarshal([]byte(f.expectedEvidence), &positive); err != nil {
		t.Fatal(err)
	}
	t.Run("artifact type", func(t *testing.T) {
		record := positive
		identity, err := evidence.NewArtifactIdentity(record.Claims.Package.Identity.PayloadDigest, "other",
			record.Claims.Package.Identity.IntentDigest, record.Claims.Package.Identity.PublisherPrincipal)
		if err != nil {
			t.Fatal(err)
		}
		record.Claims.Package.Identity = identity
		candidate := original
		candidate.resolved.provenanceRecord = keyedAdmissionRuleResignEvidence(t, f, &record)
		candidate.delivery.originalIntent.artifactDigest = identity.ArtifactDigest
		candidate.delivery.request.Invocation.ArtifactDigest = identity.ArtifactDigest
		candidate.resolved.plan.artifactDigest = identity.ArtifactDigest
		if operationalEvidenceMatchesOriginal(record, candidate, f.domain.realm) {
			t.Fatal("artifact type other accepted by evidence association")
		}
	})
	t.Run("target platform whitespace", func(t *testing.T) {
		record := positive
		record.Claims.Admission.Execution.Workload.TargetPlatform = " docker "
		candidate := original
		candidate.resolved.provenanceRecord = keyedAdmissionRuleResignEvidence(t, f, &record)
		if operationalEvidenceMatchesOriginal(record, candidate, f.domain.realm) {
			t.Fatal("target platform with whitespace accepted by evidence association")
		}
	})
	t.Run("request profile", func(t *testing.T) {
		record := positive
		candidate := original
		candidate.resolved.provenanceRecord = keyedAdmissionRuleResignEvidence(t, f, &record)
		annotations := copyStringMap(candidate.delivery.request.Invocation.Annotations)
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[runtimeProfileAnnotationKey] = "another-profile"
		candidate.delivery.request.Invocation.Annotations = annotations
		if operationalEvidenceMatchesOriginal(record, candidate, f.domain.realm) {
			t.Fatal("requested profile mismatch accepted by evidence association")
		}
	})
}

func TestOperationalEncodeRefusesInvalidClaimAssessmentAndPreservesTrustFlags(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	t.Run("invalid claim identity returns error", func(t *testing.T) {
		candidate := original
		candidate.delivery.refs.claimID = reliablesubmit.ClaimID{}
		wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, f.domain.realm)
		if !errors.Is(err, errPrivateReplayUnavailable) || wire != nil {
			t.Fatalf("invalid claim identity: wire=%d err=%v", len(wire), err)
		}
	})
	t.Run("invalid assessment returns error", func(t *testing.T) {
		candidate := original
		candidate.assessment = admissionBindingAssessment{}
		wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, f.domain.realm)
		if !errors.Is(err, errPrivateReplayUnavailable) || wire != nil {
			t.Fatalf("invalid assessment: wire=%d err=%v", len(wire), err)
		}
	})
	t.Run("trust flags stay in order", func(t *testing.T) {
		candidate := original
		candidate.resolved.plan.authority.trustMaterial.vaultCACert = true
		candidate.resolved.plan.authority.trustMaterial.workloadTLSBundle = false
		wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, f.domain.realm)
		if err != nil {
			t.Fatal(err)
		}
		reader := privateReplayReader{}
		fields, err := reader.object(wire[14:], 11, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		provenance := privateReplayReader{}
		pfields, err := provenance.object(fields[7].value, 6, 2, 2)
		if err != nil {
			t.Fatal(err)
		}
		trust := privateReplayReader{}
		tfields, err := trust.object(pfields[5].value, 2, 2, 2)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(tfields[0].value, []byte{1}) || !bytes.Equal(tfields[1].value, []byte{0}) {
			t.Fatalf("trust flags encoded as vault=%v tls=%v", tfields[0].value, tfields[1].value)
		}
	})
	t.Run("256 byte runtime support digest", func(t *testing.T) {
		candidate := original
		candidate.resolved.plan.runtimeSupportDigest = strings.Repeat("a", 256)
		wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, f.domain.realm)
		if err != nil || len(wire) == 0 {
			t.Fatalf("256 byte runtime support digest: wire=%d err=%v", len(wire), err)
		}
	})
}

func TestOperationalDomainCloseReturnsStageCloseError(t *testing.T) {
	f := makeOperationalFixture(t, "")
	if err := unix.Close(f.domain.stage.fd); err != nil {
		t.Fatal(err)
	}
	if err := f.domain.close(); err == nil {
		t.Fatal("domain close hid the stage close error")
	}
}

func TestOperationalStoredOriginalVerificationErrorIsReturned(t *testing.T) {
	ctx := context.Background()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := parsePrivateReplayDelivery(f.raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := privateIncomingIntent(delivery)
	if err != nil {
		t.Fatal(err)
	}
	bad := *f.domain
	bad.realm.datacenter += "-other"
	bad.self = &bad
	seen := false
	check := f.domain.custody.WithOperationalOriginal(withDeliveryCaller(ctx, caller), delivery.refs.claimID,
		f.domain.keys.storage, canonical, reliablesubmit.OperationalRetainedRead,
		func(view *reliablesubmit.OperationalOriginalView) (reliablesubmit.OperationalOriginalMatch, error) {
			_, _, err := bad.verifyStoredOperationalOriginal(view)
			if err == nil {
				t.Error("stored original verification error was hidden")
			}
			seen = true
			return reliablesubmit.OperationalOriginalMatch{}, errPrivateReplayUnavailable
		},
		func(*reliablesubmit.OperationalAccess, reliablesubmit.OperationalProjection) {})
	if !seen || check.Disposition() != reliablesubmit.OperationalRefused {
		t.Fatalf("verification callback seen=%t disposition=%d", seen, check.Disposition())
	}
}

func TestOperationalJobProjectionRefusesMissingLocator(t *testing.T) {
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	original := operationalV2Original(t, f)
	var zero reliablesubmit.OperationalProjection
	job, ok := f.domain.operationalJobOf(original, zero)
	if ok || job.project != ([32]byte{}) || job.locator != ([32]byte{}) || job.name != "" {
		t.Fatalf("job projection without locator: ok=%t project=%x locator=%x name=%q", ok, job.project, job.locator, job.name)
	}
}

func TestOperationalRefusalWithLiveContextKeepsRefusedReason(t *testing.T) {
	f := makeOperationalFixture(t, "post-status-500")
	if out := f.submit(); out.kind != operationalAmbiguous {
		t.Fatalf("marker control: %s", operationalResultText(out))
	}
	borrowed := false
	check, err := f.borrowOperationalClaim(context.Background(), func(a *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, job operationalJob) {
		got := f.domain.recordOperationalRefusal(context.Background(), a, p, job, operationalAck{nomadRefusal: 500, request: [32]byte{1}})
		if got.kind != operationalAmbiguous || got.reason != reliablesubmit.OperationalRegistrationRefused {
			t.Errorf("refusal with invalid status and live context: %s", operationalResultText(got))
		}
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow marker row: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
}

func TestOperationalAdvanceWithMissingLocatorStops(t *testing.T) {
	ctx := context.Background()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalIntent)
	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx = withDeliveryCaller(ctx, caller)
	original := operationalV2Original(t, f)
	borrowed := false
	check, err := f.borrowOperationalClaim(ctx, func(a *reliablesubmit.OperationalAccess, _ reliablesubmit.OperationalProjection, _ operationalJob) {
		var zero reliablesubmit.OperationalProjection
		out := f.service.advanceOperational(ctx, f.domain, a, zero, original, true, true,
			func() { f.service.confirmOperationalAdmission(ctx) })
		if out.kind != operationalPending || out.reason != reliablesubmit.OperationalReasonNone ||
			out.run != "" || out.receipt.Valid() || out.operation != 0 || out.write != 0 {
			t.Errorf("advance with missing locator: %s", operationalResultText(out))
		}
		borrowed = true
	})
	if err != nil || check.Disposition() != reliablesubmit.OperationalCurrent || !borrowed {
		t.Fatalf("borrow: err=%v disposition=%d borrowed=%t", err, check.Disposition(), borrowed)
	}
}

func TestOperationalVerifyOriginalRejectsHeaderAndEvidenceEdits(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	if _, err := verifyOperationalOriginal(original.wire, f.domain.keys, f.domain.realm); err != nil {
		t.Fatalf("control: original wire did not verify: %v", err)
	}
	for name, edit := range map[string]func([]byte) []byte{
		"wire magic": func(wire []byte) []byte {
			out := append([]byte(nil), wire...)
			copy(out[:8], "ESRSPAYX")
			return out
		},
		"wire scope": func(wire []byte) []byte {
			out := append([]byte(nil), wire...)
			out[9] = 4
			return out
		},
		"wire length field": func(wire []byte) []byte {
			out := append([]byte(nil), wire...)
			out[13]++
			return out
		},
		"wire over one mebibyte": func(wire []byte) []byte {
			out := append(append([]byte(nil), wire...), make([]byte, (1<<20)+1-len(wire))...)
			binary.BigEndian.PutUint32(out[10:14], uint32(len(out)-14))
			return out
		},
		"evidence association": func(wire []byte) []byte {
			var record evidence.ArtifactEvidence
			if err := json.Unmarshal([]byte(f.expectedEvidence), &record); err != nil {
				t.Fatal(err)
			}
			record.Claims.Admission.Execution.Workload.TargetPlatform = ""
			record.Claims.Admission.Execution.Access.NetworkAccess = true
			replacement := []byte(keyedAdmissionRuleResignEvidence(t, f, &record))
			return operationalVectorReplaceProvenance(t, wire, operationalProvenanceVariant, replacement)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyOperationalOriginal(edit(original.wire), f.domain.keys, f.domain.realm); err == nil {
				t.Fatalf("edited original verified: %s", name)
			}
		})
	}
}

func TestOperationalAdmissionRedundantChecksReachTheirChecks(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	t.Run("current evaluator wrong type", func(t *testing.T) {
		service, _ := operationalUncommissionedService(t, f, nil)
		service.admissionPolicyEvaluator = &rejectAllPolicy{}
		service.mu.Lock()
		content, ok := service.operationalAdmissionContent()
		service.mu.Unlock()
		if ok || len(content.Policies) != 0 {
			t.Fatalf("wrong type evaluator accepted: ok=%t", ok)
		}
	})
	t.Run("unsupported policy content", func(t *testing.T) {
		set := admissionPolicySet{policies: []AdmissionPolicyEvaluator{selectedDestructiveShellCommandPolicy{}, &rejectAllPolicy{}}}
		if policies, ok := operationalPolicyContent(set); ok || policies != nil {
			t.Fatalf("unsupported policy content accepted: ok=%t policies=%d", ok, len(policies))
		}
	})
	t.Run("unencodable trust sequencing", func(t *testing.T) {
		content := operationalViewContent(operationalInstalledView(f.service))
		content.Trust.ArtifactPolicy.RevokedArtifacts = []string{"not-a-labeled-digest"}
		served := content.Trust
		if _, _, _, ok := sequencedOperationalAdmission(content, served, 1); ok {
			t.Fatal("unencodable trust sequenced")
		}
	})
	t.Run("zero sequence sequencing", func(t *testing.T) {
		content := operationalViewContent(operationalInstalledView(f.service))
		if _, _, _, ok := sequencedOperationalAdmission(content, content.Trust, 0); ok {
			t.Fatal("sequence zero admitted")
		}
	})
	t.Run("failed trust fetch install", func(t *testing.T) {
		service, _ := operationalUncommissionedService(t, f, nil)
		service.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		writes := 0
		err := service.installOperationalAdmission(ctx, f.domain, func([32]byte, reliablesubmit.OperationalTrustFloor) (reliablesubmit.OperationalAdmissionToken, error) {
			writes++
			return reliablesubmit.OperationalAdmissionToken{}, errors.New("unexpected write")
		})
		if err != errOperationalAdmissionCommission || writes != 0 || operationalInstalledView(service).Installed() {
			t.Fatalf("failed trust fetch install: err=%v writes=%d installed=%t", err, writes, operationalInstalledView(service).Installed())
		}
	})
	for name, record := range map[string]string{
		"empty evidence": "",
		"invalid utf8":   strings.Replace(f.expectedEvidence, "static-script", "static-script\xff", 1),
		"unknown member": strings.TrimSuffix(f.expectedEvidence, "}") + `,"unknown":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeOperationalEvidence(record); err == nil {
				t.Fatalf("decodeOperationalEvidence accepted %s", name)
			}
		})
	}
	var positive evidence.ArtifactEvidence
	if err := json.Unmarshal([]byte(f.expectedEvidence), &positive); err != nil {
		t.Fatal(err)
	}
	original := operationalV2Original(t, f)
	for name, alter := range map[string]func(*verifiedOperationalOriginal){
		"artifact digest vs plan": func(v *verifiedOperationalOriginal) {
			v.delivery.originalIntent.artifactDigest = positive.Claims.Package.Identity.ArtifactDigest
			v.resolved.plan.artifactDigest = "sha256:" + strings.Repeat("b", 64)
		},
		"artifact digest vs intent": func(v *verifiedOperationalOriginal) {
			v.resolved.plan.artifactDigest = positive.Claims.Package.Identity.ArtifactDigest
			v.delivery.originalIntent.artifactDigest = "sha256:" + strings.Repeat("b", 64)
		},
		"plan network access": func(v *verifiedOperationalOriginal) {
			v.resolved.plan.networkAccess = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			alter(&candidate)
			if operationalEvidenceMatchesOriginal(positive, candidate, f.domain.realm) {
				t.Fatalf("evidence association accepted %s", name)
			}
		})
	}
}

func TestOperationalFormatRedundantChecksReachTheirChecks(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original := operationalV2Original(t, f)
	t.Run("negative owner uid", func(t *testing.T) {
		candidate := original
		candidate.resolved.host.owner.UID = -1
		realm := f.domain.realm
		realm.owner = candidate.resolved.host.owner
		if wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, realm); err == nil || wire != nil {
			t.Fatalf("negative uid encoded: wire=%d err=%v", len(wire), err)
		}
	})
	t.Run("negative owner gid", func(t *testing.T) {
		candidate := original
		candidate.resolved.host.owner.GID = -1
		realm := f.domain.realm
		realm.owner = candidate.resolved.host.owner
		if wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, realm); err == nil || wire != nil {
			t.Fatalf("negative gid encoded: wire=%d err=%v", len(wire), err)
		}
	})
	t.Run("datacenter over placement bound", func(t *testing.T) {
		candidate := original
		candidate.resolved.host.datacenter = strings.Repeat("d", 4096)
		realm := f.domain.realm
		realm.datacenter = candidate.resolved.host.datacenter
		if wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, realm); err == nil || wire != nil {
			t.Fatalf("long datacenter encoded: wire=%d err=%v", len(wire), err)
		}
	})
	t.Run("evidence decode error in encode", func(t *testing.T) {
		candidate := original
		candidate.resolved.provenanceRecord = "{}"
		if wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, f.domain.realm); err == nil || wire != nil {
			t.Fatalf("undecodable evidence encoded: wire=%d err=%v", len(wire), err)
		}
	})
	t.Run("short wire", func(t *testing.T) {
		wire := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), operationalScope)
		wire = binary.BigEndian.AppendUint32(wire, 1)
		wire = append(wire, 0)
		if _, err := verifyOperationalOriginal(wire, f.domain.keys, f.domain.realm); err == nil {
			t.Fatal("15 byte wire verified")
		}
	})
	fields := operationalVectorFields(t, original.wire[14:], 11)
	provenance := operationalVectorFields(t, fields[7], 6)
	wireWith := func(body []byte) []byte {
		result := binary.BigEndian.AppendUint16([]byte("ESRSPAY3"), operationalScope)
		result = binary.BigEndian.AppendUint32(result, uint32(len(body)))
		return append(result, body...)
	}
	objectWithAbsent := func(values [][]byte, absent int) []byte {
		parts := make([]operationalVectorField, len(values))
		for i, value := range values {
			parts[i] = operationalVectorOptional(i != absent, value)
		}
		return operationalVectorTLV(parts...)
	}
	t.Run("absent body field", func(t *testing.T) {
		wire := wireWith(objectWithAbsent(fields, 3))
		if _, err := verifyOperationalOriginal(wire, f.domain.keys, f.domain.realm); err == nil {
			t.Fatal("wire with absent body field verified")
		}
	})
	for name, tc := range map[string]struct {
		provenance []byte
	}{
		"absent provenance version": {objectWithAbsent(provenance, 0)},
		"absent provenance record":  {objectWithAbsent(provenance, 4)},
		"removed provenance v1": {func() []byte {
			p := append([][]byte(nil), provenance...)
			p[0] = []byte("operational_local_v1")
			return operationalVectorObject(p...)
		}()},
	} {
		t.Run(name, func(t *testing.T) {
			bodyFields := append([][]byte(nil), fields...)
			bodyFields[7] = tc.provenance
			if _, err := verifyOperationalOriginal(wireWith(operationalVectorObject(bodyFields...)), f.domain.keys, f.domain.realm); err == nil {
				t.Fatalf("wire with %s verified", name)
			}
		})
	}
	t.Run("evidence decode error in verify", func(t *testing.T) {
		wire := operationalVectorReplaceProvenance(t, original.wire, operationalProvenanceVariant, []byte("{}"))
		if _, err := verifyOperationalOriginal(wire, f.domain.keys, f.domain.realm); err == nil {
			t.Fatal("wire with undecodable evidence verified")
		}
	})
	t.Run("invalid material in verify", func(t *testing.T) {
		bodyFields := append([][]byte(nil), fields...)
		bodyFields[3] = []byte{0, 0}
		if _, err := verifyOperationalOriginal(wireWith(operationalVectorObject(bodyFields...)), f.domain.keys, f.domain.realm); err == nil {
			t.Fatal("wire with invalid material verified")
		}
	})
	t.Run("unsupported intent family in verify", func(t *testing.T) {
		candidate := original
		candidate.delivery.originalIntent.contract = "another-contract"
		wire, err := encodeOperationalOriginal(candidate.delivery, candidate.resolved, candidate.assessment, f.domain.keys, f.domain.realm)
		if err != nil {
			t.Fatalf("control: unsupported family wire was not encoded: %v", err)
		}
		if _, err := verifyOperationalOriginal(wire, f.domain.keys, f.domain.realm); err == nil {
			t.Fatal("wire with unsupported intent family verified")
		}
	})
	t.Run("encode error in verify", func(t *testing.T) {
		realm := f.domain.realm
		realm.datacenter = strings.Repeat("d", 4096)
		if _, err := verifyOperationalOriginal(original.wire, f.domain.keys, realm); err == nil {
			t.Fatal("verify accepted a realm whose encode fails")
		}
	})
}

func TestOperationalHandoffRedundantChecksReachTheirChecks(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	t.Run("empty caller domain", func(t *testing.T) {
		if _, err := newOperationalDomain(f.domain.custody, f.domain.provider, f.domain.keys, spiffeid.ID{}); err != errPrivateReplayUnavailable {
			t.Fatalf("empty caller domain err=%v", err)
		}
	})
	t.Run("empty peer handoff", func(t *testing.T) {
		domain := *f.domain
		domain.caller = spiffeid.ID{}
		domain.self = &domain
		if out := f.service.handoffOperational(ctx, &domain, spiffeid.ID{}, f.raw); out.kind != operationalUnauthorized {
			t.Fatalf("empty peer handoff: %s", operationalResultText(out))
		}
	})
	t.Run("noncanonical delivery parser bounds", func(t *testing.T) {
		// Every parsed delivery intent fits the encoder's same bounds.
		outer := `{"schema_version":"execution-substrate.reliable-submit-request/v1","reliable_submit":{"contract":"` +
			reliableSubmitContract + `","submit_key":"` + strings.Repeat("A", 43) + `"},`
		invocation := `"invocation":{"artifact_digest":"x","derivation_spec_digest":"x","output_id":"x"`
		for name, raw := range map[string][]byte{
			"argv with 101 entries": []byte(outer + invocation + `,"argv":[` +
				strings.Repeat(`"a",`, 100) + `"a"]}}`),
			"unknown outer field": []byte(outer + invocation + `},"other":1}`),
		} {
			caller, err := newSyntheticCallerFact(f.domain.caller.String())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parsePrivateReplayDelivery(raw, caller); err == nil {
				t.Fatalf("%s parsed", name)
			}
		}
	})
}
