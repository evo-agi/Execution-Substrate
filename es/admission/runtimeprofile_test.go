package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"execution-substrate/es/admission/internal/reliablesubmit"
	esconfig "execution-substrate/es/config"
)

// retiredControlPlaneNormalShellProfile is the name of a runtime profile ES no
// longer has. Tests use it to prove that ES treats the name like any other it
// does not know.
const retiredControlPlaneNormalShellProfile = "control-plane-normal-shell/v1"

// TestResolveExecutionRuntimeProfileTrimsTheConfiguredImage: the image comes
// from execution.base_image, without white space around it.
func TestResolveExecutionRuntimeProfileTrimsTheConfiguredImage(t *testing.T) {
	profile, err := resolveExecutionRuntimeProfile(esconfig.ExecutionConfig{BaseImage: "  alpine:3.20\n"}, PrepareRequest{}, preparedArtifact{})
	if err != nil || profile != (executionRuntimeProfile{name: runtimeProfileDefaultStaticScript, image: "alpine:3.20"}) {
		t.Fatalf("got %+v, %+v", profile, err)
	}
}

func TestResolveExecutionRuntimeProfileKeepsDefaultWhenAnnotationAbsentOrBlank(t *testing.T) {
	cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
	for name, annotations := range map[string]map[string]string{
		"no annotations": nil,
		"other keys":     {"execution_substrate.other": "x"},
		"empty":          {runtimeProfileAnnotationKey: ""},
		"blank":          {runtimeProfileAnnotationKey: "   "},
	} {
		t.Run(name, func(t *testing.T) {
			profile, err := resolveExecutionRuntimeProfile(cfg, PrepareRequest{Invocation: ArtifactInvocation{Annotations: annotations}}, preparedArtifact{})
			if err != nil {
				t.Fatalf("expected the default profile to resolve, got %+v", err)
			}
			if want := (executionRuntimeProfile{name: runtimeProfileDefaultStaticScript, image: "alpine:3.20"}); profile != want {
				t.Fatalf("got %+v, want %+v", profile, want)
			}
		})
	}
}

// The one profile a request selects by its name is the agent profile
// (agent_profile_test.go). ES refuses every other name, also with that profile
// switched on.
func TestResolveExecutionRuntimeProfileRefusesEveryOtherName(t *testing.T) {
	cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
	cfg.RuntimeProfiles.Agent = agentTestProfileConfig()
	for _, requested := range []string{
		// The default is implicit: naming it is not a way to select it.
		runtimeProfileDefaultStaticScript,
		retiredControlPlaneNormalShellProfile,
		"future-runtime/v1",
		"unknown/v1",
		"Agent/v1",
		"agent",
		// An image is not a profile.
		"alpine:3.20",
	} {
		for _, spelling := range []string{requested, "  " + requested + "\t"} {
			t.Run(spelling, func(t *testing.T) {
				profile, err := resolveExecutionRuntimeProfile(cfg, PrepareRequest{Invocation: ArtifactInvocation{
					Annotations: map[string]string{runtimeProfileAnnotationKey: spelling},
				}}, preparedArtifact{manifest: Manifest{ArtifactType: "static-script"}})
				if profile != (executionRuntimeProfile{}) {
					t.Fatalf("a refused request still resolved %+v", profile)
				}
				if err == nil || err.Status != http.StatusBadRequest || err.Code != codeUnsupportedRuntimeProfile ||
					err.Message != `unsupported runtime profile "`+strings.TrimSpace(requested)+`"` {
					t.Fatalf("got %+v, want 400 %s that names %q", err, codeUnsupportedRuntimeProfile, requested)
				}
			})
		}
	}
}

func TestResolveExecutionRuntimeProfileRefusesLookalikeAnnotationKeys(t *testing.T) {
	cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
	cfg.RuntimeProfiles.Agent = agentTestProfileConfig()
	misspellings := []struct {
		name string
		key  string
	}{
		{name: "large letter", key: "Execution_Substrate.runtime_profile"},
		{name: "space in front", key: " execution_substrate.runtime_profile"},
		{name: "space behind", key: "execution_substrate.runtime_profile "},
		{name: "tab", key: "execution_substrate.runtime_profile\t"},
		{name: "tab in front", key: "\texecution_substrate.runtime_profile"},
		{name: "space inside", key: "execution_substrate .runtime_profile"},
		{name: "tab inside", key: "execution_substrate.\truntime_profile"},
		{name: "hyphen in first place", key: "execution-substrate.runtime_profile"},
		{name: "hyphen in second place", key: "execution_substrate.runtime-profile"},
		{name: "hyphen in both places", key: "execution-substrate.runtime-profile"},
	}
	type row struct {
		name           string
		annotations    map[string]string
		wantRefusalKey string
	}
	var rows []row
	for _, misspelling := range misspellings {
		rows = append(rows,
			row{name: misspelling.name + " with a value", annotations: map[string]string{misspelling.key: runtimeProfileAgent}, wantRefusalKey: misspelling.key},
			row{name: misspelling.name + " with an empty value", annotations: map[string]string{misspelling.key: ""}, wantRefusalKey: misspelling.key},
		)
	}
	rows = append(rows,
		row{
			name: "two wrong keys name the first sorted",
			annotations: map[string]string{
				"execution_substrate.runtime_profile ": "agent/v1",
				"execution-substrate.runtime_profile":  "",
			},
			wantRefusalKey: "execution-substrate.runtime_profile",
		},
		row{
			name: "wrong key beside the right key",
			annotations: map[string]string{
				runtimeProfileAnnotationKey:           runtimeProfileAgent,
				"Execution_Substrate.runtime_profile": "",
			},
			wantRefusalKey: "Execution_Substrate.runtime_profile",
		},
		row{
			name: "wrong key with an empty value beside the right key",
			annotations: map[string]string{
				runtimeProfileAnnotationKey:            "agent/v1",
				"execution_substrate.runtime_profile ": "",
			},
			wantRefusalKey: "execution_substrate.runtime_profile ",
		},
		row{
			name:        "allowed name execution_substrate.runtime_profile_note",
			annotations: map[string]string{"execution_substrate.runtime_profile_note": runtimeProfileAgent},
		},
		row{name: "allowed name runtime_profile", annotations: map[string]string{"runtime_profile": runtimeProfileAgent}},
		row{name: "allowed name other.runtime_profile", annotations: map[string]string{"other.runtime_profile": runtimeProfileAgent}},
		row{name: "other annotation with an empty key stays allowed", annotations: map[string]string{"": runtimeProfileAgent}},
		row{name: "right key with an empty value stays the default", annotations: map[string]string{runtimeProfileAnnotationKey: ""}},
	)
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			request := PrepareRequest{Invocation: ArtifactInvocation{Annotations: row.annotations}}
			attempts := 1
			if len(row.annotations) > 1 && row.wantRefusalKey != "" {
				attempts = 64
			}
			for attempt := 0; attempt < attempts; attempt++ {
				profile, err := resolveExecutionRuntimeProfile(cfg, request, preparedArtifact{})
				if row.wantRefusalKey == "" {
					want := executionRuntimeProfile{name: runtimeProfileDefaultStaticScript, image: "alpine:3.20"}
					if err != nil || profile != want {
						t.Fatalf("allowed annotation %v resolved to %+v, %+v, want %+v", row.annotations, profile, err, want)
					}
					continue
				}
				if attempt == 0 {
					assertRuntimeProfileAnnotationRefusal(t, err, row.wantRefusalKey)
				} else if !isRuntimeProfileAnnotationRefusal(err, row.wantRefusalKey) {
					t.Fatalf("attempt %d gave %+v, want the refusal of %q", attempt, err, row.wantRefusalKey)
				}
				if profile != (executionRuntimeProfile{}) {
					t.Fatalf("a refused request still resolved %+v", profile)
				}
			}
		})
	}
}

func TestNormalizedRuntimeProfileAnnotationKey(t *testing.T) {
	for _, test := range []struct {
		name string
		key  string
		want string
	}{
		{name: "empty key", key: "", want: ""},
		{name: "ASCII letters A to Z fold to lower case", key: "AZaz", want: "azaz"},
		{name: "characters outside ASCII letters stay", key: "@[`{", want: "@[`{"},
		{name: "spaces are removed", key: "a b  c", want: "abc"},
		{name: "tabs are removed", key: "a\tb\t\tc", want: "abc"},
		{name: "each hyphen becomes an underscore", key: "a-b-c", want: "a_b_c"},
		{name: "other characters stay as written", key: runtimeProfileAnnotationKey, want: runtimeProfileAnnotationKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := normalizedRuntimeProfileAnnotationKey(test.key); got != test.want {
				t.Fatalf("normalized %q = %q, want %q", test.key, got, test.want)
			}
		})
	}
}

func assertRuntimeProfileAnnotationRefusal(t *testing.T, err *Error, key string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected the refusal of key %q, got none", key)
	}
	t.Logf("refusal: %+v", err)
	if !isRuntimeProfileAnnotationRefusal(err, key) {
		t.Fatalf("got %+v, want 400 %s naming key %q and the right key", err, codeUnsupportedRuntimeProfile, key)
	}
}

func isRuntimeProfileAnnotationRefusal(err *Error, key string) bool {
	return err != nil && err.Status == http.StatusBadRequest && err.Code == codeUnsupportedRuntimeProfile &&
		err.Message == fmt.Sprintf("annotation %q is not a runtime profile annotation: write it as %q", key, runtimeProfileAnnotationKey)
}

func TestPrepareRefusesRuntimeProfileLookalikeKeyWithoutRunState(t *testing.T) {
	fixture, payload := signedStaticScriptFixture(t)
	service, stagingRoot, resultsRoot := newAdmissionTestService(t, fixture)
	service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, fixture, payload))
	nomad := &nomadRegistrationLog{}
	service.nomadClient = newCountingNomadClient(t, nomad)
	request := fixture.prepareRequest()
	const wrongKey = "Execution_Substrate.runtime_profile"
	request.Invocation.Annotations = map[string]string{wrongKey: runtimeProfileAgent}

	result, err := service.Prepare(testCallerContext(), request)
	assertRuntimeProfileAnnotationRefusal(t, err, wrongKey)
	if result != (PrepareResult{}) {
		t.Fatalf("a refused prepare returned %+v", result)
	}
	assertNoRunEffects(t, nomad, stagingRoot, resultsRoot)
}

func TestSubmitRefusesRuntimeProfileLookalikeKeyWithoutRunState(t *testing.T) {
	fixture, payload := signedStaticScriptFixture(t)
	service, stagingRoot, resultsRoot := newAdmissionTestService(t, fixture)
	service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, fixture, payload))
	nomad := &nomadRegistrationLog{}
	service.nomadClient = newCountingNomadClient(t, nomad)
	request := fixture.prepareRequest()
	request.Mode = ExecutionModeAsync
	const wrongKey = "Execution_Substrate.runtime_profile"
	request.Invocation.Annotations = map[string]string{wrongKey: runtimeProfileAgent}

	result, err := service.Submit(testCallerContext(), request)
	assertRuntimeProfileAnnotationRefusal(t, err, wrongKey)
	if result != (SubmitResult{}) {
		t.Fatalf("a refused submit returned a run receipt: %+v", result)
	}
	assertNoRunEffects(t, nomad, stagingRoot, resultsRoot)
}

func TestKeyedSubmitRefusesRuntimeProfileLookalikeKeyWithoutRunState(t *testing.T) {
	fixture := makeOperationalFixture(t, "")
	const wrongKey = "Execution_Substrate.runtime_profile"
	raw := keyedSubmitRawWithLookalikeAnnotation(t, fixture.raw, wrongKey)
	caller, err := newSyntheticCallerFact(fixture.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := parsePrivateReplayDelivery(raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withDeliveryCaller(context.Background(), caller)
	_, resolveErr := fixture.service.resolveExecutionForSubmit(ctx, delivery.request)
	assertRuntimeProfileAnnotationRefusal(t, resolveErr, wrongKey)
	before := operationalPrestageStateAt(t, fixture)
	out := fixture.service.handoffOperational(ctx, fixture.domain, fixture.domain.caller, raw)
	after := operationalPrestageStateAt(t, fixture)
	t.Logf("keyed refusal: %s", operationalResultText(out))
	if out.kind != operationalUnavailable || out.reason != reliablesubmit.OperationalUnavailable || out.run != "" ||
		out.receipt.Valid() || out.operation != 0 || out.write != 0 {
		t.Fatalf("keyed submit with lookalike key answered %s, run=%t, receipt=%t", operationalResultText(out), out.run != "", out.receipt.Valid())
	}
	if after.Claims != 0 || after.Revision != 0 || after.Grants != 0 || after.StageEntries != 0 || after.Posts != 0 ||
		after.Gets != 0 || after.Redirects != 0 || after != before {
		t.Fatalf("keyed submit with lookalike key had effects: before=%+v after=%+v", before, after)
	}
}

func keyedSubmitRawWithLookalikeAnnotation(t *testing.T, raw []byte, wrongKey string) []byte {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	invocation, ok := body["invocation"].(map[string]any)
	if !ok {
		t.Fatal("keyed submit body has no invocation object")
	}
	invocation["annotations"] = map[string]any{wrongKey: runtimeProfileAgent}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestStoredKeyedSubmitWithLookalikeAnnotationReplaysUnchanged(t *testing.T) {
	fixture := makeOperationalFixture(t, "")
	ctx := context.Background()
	caller, err := newSyntheticCallerFact(fixture.domain.caller.String())
	if err != nil {
		t.Fatal(err)
	}
	sanitized, err := parsePrivateReplayDelivery(fixture.raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	raw := keyedSubmitRawWithLookalikeAnnotation(t, fixture.raw, "Execution_Substrate.runtime_profile")
	stored, err := parsePrivateReplayDelivery(raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := fixture.service.composeOperationalOriginal(ctx, sanitized, fixture.domain.keys, fixture.domain.realm)
	if err != nil {
		t.Fatal(err)
	}
	oldWire, err := encodeOperationalOriginal(stored, baseline.resolved, baseline.assessment, fixture.domain.keys, fixture.domain.realm)
	if err != nil {
		t.Fatal(err)
	}
	established := fixture.domain.custody.EstablishOperational(ctx, stored.refs.claimID, baseline.assessment.boundPlan,
		fixture.domain.keys.storage, oldWire, operationalInstalledView(fixture.service).Token())
	if established.Disposition() != reliablesubmit.OperationalApplied {
		t.Fatalf("storing an old accepted original gave disposition %d", established.Disposition())
	}
	accepted := fixture.service.handoffOperational(ctx, fixture.domain, fixture.domain.caller, raw)
	if accepted.kind != operationalAccepted || accepted.run == "" || !accepted.receipt.Valid() {
		t.Fatalf("old accepted keyed submit with lookalike annotation changed answer: %s, run=%t, receipt=%t",
			operationalResultText(accepted), accepted.run != "", accepted.receipt.Valid())
	}
	posts, _, _ := fixture.receiver.counts()
	if posts != 1 {
		t.Fatalf("old accepted keyed submit made %d Nomad job posts, want 1", posts)
	}
	replayed := fixture.service.handoffOperational(ctx, fixture.reopen(), fixture.domain.caller, raw)
	replayedPosts, _, _ := fixture.receiver.counts()
	if replayed.kind != operationalAccepted || replayed.run != accepted.run || !replayed.receipt.Equal(accepted.receipt) || replayedPosts != posts {
		t.Fatalf("replay changed the answer: original=%s run=%t receipt=%t, replay=%s run=%t receipt=%t, posts=%d",
			operationalResultText(accepted), accepted.run != "", accepted.receipt.Valid(),
			operationalResultText(replayed), replayed.run != "", replayed.receipt.Valid(), replayedPosts)
	}
}
