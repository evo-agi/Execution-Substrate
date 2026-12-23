package admission

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	esconfig "execution-substrate/es/config"
)

func TestAdmissionPolicyDecisionShapeRecordsSafeMetadataOnly(t *testing.T) {
	allow := AllowAdmissionPolicyDecision(
		AdmissionPolicyInputInvocationArgv,
		AdmissionPolicyInputInvocationArgv,
		AdmissionPolicyInputClass("   "),
		AdmissionPolicyInputRuntimeProfileMetadata,
	)
	if !allow.Allow {
		t.Fatal("expected allow decision")
	}
	assertAdmissionPolicyInputClasses(t, allow.InspectedInputClasses,
		AdmissionPolicyInputInvocationArgv,
		AdmissionPolicyInputRuntimeProfileMetadata,
	)

	fixture := selectedPatternFixtureText()
	deny := DenyAdmissionPolicyDecision(
		selectedDestructiveShellCommandPolicyID,
		AdmissionPolicyReasonCode(codeDestructiveShellCommandDenied),
		"  "+selectedDestructiveShellCommandMessage+"\n",
		AdmissionPolicyInputStaticScriptPayloadText,
		AdmissionPolicyInputStaticScriptPayloadText,
		AdmissionPolicyInputClass(" \t "),
		AdmissionPolicyInputPayloadDigestAndByteCount,
	)
	if deny.Allow {
		t.Fatal("expected deny decision")
	}
	if deny.PolicyID != selectedDestructiveShellCommandPolicyID {
		t.Fatalf("unexpected policy id %q", deny.PolicyID)
	}
	if deny.ReasonCode != AdmissionPolicyReasonCode(codeDestructiveShellCommandDenied) {
		t.Fatalf("unexpected reason code %q", deny.ReasonCode)
	}
	if deny.SafeMessage != selectedDestructiveShellCommandMessage {
		t.Fatalf("unexpected safe message %q", deny.SafeMessage)
	}
	assertAdmissionPolicyInputClasses(t, deny.InspectedInputClasses,
		AdmissionPolicyInputStaticScriptPayloadText,
		AdmissionPolicyInputPayloadDigestAndByteCount,
	)
	decisionPayload := mustMarshalAdmissionTestJSON(t, deny)
	assertOmitsPolicyFixture(t, decisionPayload, fixture)
}

func TestAdmissionPolicyContractIdentifiersMatchTheDocumentedValues(t *testing.T) {
	for _, test := range []struct {
		name string
		got  string
		want string
	}{
		{"destructive policy ID", string(selectedDestructiveShellCommandPolicyID), "execution-substrate.admission.selected-destructive-shell-command/v1"},
		{"destructive reason code", codeDestructiveShellCommandDenied, "destructive_shell_command_denied"},
		{"destructive message", selectedDestructiveShellCommandMessage, "destructive shell command denied by admission policy"},
		{"configured policy ID", string(configuredStaticScriptLiteralDenyPolicyID), "execution-substrate.admission.configured-static-script-literal-deny/v1"},
		{"configured reason code", codeConfiguredStaticScriptDenied, "configured_static_script_content_denied"},
		{"configured message", configuredStaticScriptLiteralDenyMessage, "static script content denied by admission policy"},
		{"input unavailable code", codeAdmissionPolicyInputUnavailable, "admission_policy_input_unavailable"},
		{"input unavailable message", admissionPolicyInputUnavailableMessage, "admission policy input unavailable"},
		{"input class invocation argv", string(AdmissionPolicyInputInvocationArgv), "invocation_argv"},
		{"input class artifact evidence metadata", string(AdmissionPolicyInputArtifactEvidenceMetadata), "artifact_evidence_metadata"},
		{"input class runtime profile metadata", string(AdmissionPolicyInputRuntimeProfileMetadata), "runtime_profile_metadata"},
		{"input class payload digest and byte count", string(AdmissionPolicyInputPayloadDigestAndByteCount), "payload_digest_and_byte_count"},
		{"input class static script payload text", string(AdmissionPolicyInputStaticScriptPayloadText), "static_script_payload_text"},
	} {
		if test.got != test.want {
			t.Errorf("%s = %q, want %q", test.name, test.got, test.want)
		}
	}
}

func TestSelectedStaticScriptPolicyAllowsBenignAndDeniesSelectedPattern(t *testing.T) {
	policy := selectedDestructiveShellCommandPolicy{}
	benign := newStaticScriptPolicyContext(benignPolicyFixtureText())
	benignDecision := policy.Evaluate(context.Background(), benign)
	if !benignDecision.Allow {
		t.Fatalf("expected benign static-script text to be allowed with reason %q", benignDecision.ReasonCode)
	}
	assertAdmissionPolicyInputClasses(t, benignDecision.InspectedInputClasses,
		AdmissionPolicyInputArtifactEvidenceMetadata,
		AdmissionPolicyInputPayloadDigestAndByteCount,
		AdmissionPolicyInputStaticScriptPayloadText,
	)

	selectedFixture := selectedPatternFixtureText()
	denied := policy.Evaluate(context.Background(), newStaticScriptPolicyContext(selectedFixture))
	if denied.Allow {
		t.Fatal("expected selected-pattern fixture to be denied")
	}
	if denied.PolicyID != selectedDestructiveShellCommandPolicyID ||
		denied.ReasonCode != AdmissionPolicyReasonCode(codeDestructiveShellCommandDenied) ||
		denied.SafeMessage != selectedDestructiveShellCommandMessage {
		t.Fatalf("unexpected safe denial metadata id=%q code=%q message=%q", denied.PolicyID, denied.ReasonCode, denied.SafeMessage)
	}
	assertAdmissionPolicyInputClasses(t, denied.InspectedInputClasses,
		AdmissionPolicyInputArtifactEvidenceMetadata,
		AdmissionPolicyInputPayloadDigestAndByteCount,
		AdmissionPolicyInputStaticScriptPayloadText,
	)
	assertOmitsPolicyFixture(t, denied.SafeMessage, selectedFixture)
	decisionPayload := mustMarshalAdmissionTestJSON(t, denied)
	assertOmitsPolicyFixture(t, decisionPayload, selectedFixture)
}

func TestSelectedDestructiveShellPolicyMatchesQuotesSeparatorsAndReverseFlag(t *testing.T) {
	for _, text := range []string{
		"rm -fr /",
		`"rm" '-rf' "/"`,
		`rm "" -rf /`,
		"rm -rf /",
		"echo hi && rm -rf /",
	} {
		if !hasSelectedDestructiveShellPattern(text) {
			t.Errorf("selected pattern not detected in %q", text)
		}
	}
	for _, separator := range ";&|(){}[]<>" {
		text := "rm" + string(separator) + "-rf" + string(separator) + "/"
		if !hasSelectedDestructiveShellPattern(text) {
			t.Errorf("selected pattern not detected across separator %q", separator)
		}
	}
	for _, text := range []string{"rm -rf /tmp/scratch", "rm -rf"} {
		if hasSelectedDestructiveShellPattern(text) {
			t.Errorf("selected pattern matched %q", text)
		}
	}
}

func TestConfiguredStaticScriptLiteralDenyPolicyAllowsBenignPayload(t *testing.T) {
	policy := configuredStaticScriptLiteralDenyPolicyForTest(configuredPolicyFixtureMarker())

	decision := policy.Evaluate(context.Background(), newStaticScriptPolicyContext(benignPolicyFixtureText()))
	if !decision.Allow {
		t.Fatalf("expected configured literal deny policy to allow benign payload, got %s", decision.ReasonCode)
	}
	assertAdmissionPolicyInputClasses(t, decision.InspectedInputClasses,
		AdmissionPolicyInputArtifactEvidenceMetadata,
		AdmissionPolicyInputPayloadDigestAndByteCount,
		AdmissionPolicyInputStaticScriptPayloadText,
	)
}

func TestConfiguredStaticScriptLiteralDenyPolicyDeniesConfiguredMarkerWithSafeMetadata(t *testing.T) {
	marker := configuredPolicyFixtureMarker()
	policy := configuredStaticScriptLiteralDenyPolicyForTest(marker)

	denied := policy.Evaluate(context.Background(), newStaticScriptPolicyContext("echo before\n"+marker+"\necho after\n"))
	if denied.Allow {
		t.Fatal("expected configured literal marker to be denied")
	}
	if denied.PolicyID != configuredStaticScriptLiteralDenyPolicyID ||
		denied.ReasonCode != AdmissionPolicyReasonCode(codeConfiguredStaticScriptDenied) ||
		denied.SafeMessage != configuredStaticScriptLiteralDenyMessage {
		t.Fatalf("unexpected configured literal denial metadata: %s %s %q", denied.PolicyID, denied.ReasonCode, denied.SafeMessage)
	}
	assertOmitsPolicyFixture(t, denied.SafeMessage, marker)
	decisionPayload := mustMarshalAdmissionTestJSON(t, denied)
	assertOmitsPolicyFixture(t, decisionPayload, marker)
}

func TestConfiguredStaticScriptLiteralDenyPolicyTreatsRegexLikeEntryAsLiteral(t *testing.T) {
	regexLookingLiteral := "^ES_DEMO_LITERAL_MARKER.*$"
	policy := configuredStaticScriptLiteralDenyPolicyForTest(regexLookingLiteral)

	regexMatchOnly := policy.Evaluate(context.Background(), newStaticScriptPolicyContext("echo ES_DEMO_LITERAL_MARKER_SUFFIX"))
	if !regexMatchOnly.Allow {
		t.Fatalf("regex-looking configured entry must not act as regex, got %s", regexMatchOnly.ReasonCode)
	}

	exactLiteral := policy.Evaluate(context.Background(), newStaticScriptPolicyContext("echo "+regexLookingLiteral))
	if exactLiteral.Allow {
		t.Fatal("expected exact regex-looking literal text to be denied")
	}
	assertOmitsPolicyFixture(t, exactLiteral.SafeMessage, regexLookingLiteral)
}

func TestConfiguredStaticScriptLiteralDenyPolicyKeepsEmptyLiteralInertAndChecksAllEntries(t *testing.T) {
	blankLiteral := configuredStaticScriptLiteralDenyPolicyForTest("")
	if decision := blankLiteral.Evaluate(context.Background(), newStaticScriptPolicyContext(benignPolicyFixtureText())); !decision.Allow {
		t.Fatalf("empty configured literal denied benign text: %+v", decision)
	}
	multiple := configuredStaticScriptLiteralDenyPolicy{entries: []configuredStaticScriptLiteralDenyEntry{
		{id: "other", literal: "not-present"},
		{id: "marker", literal: configuredPolicyFixtureMarker()},
	}}
	if decision := multiple.Evaluate(context.Background(), newStaticScriptPolicyContext("echo "+configuredPolicyFixtureMarker())); decision.Allow ||
		decision.PolicyID != configuredStaticScriptLiteralDenyPolicyID {
		t.Fatalf("later configured literal entry was missed: %+v", decision)
	}
}

func TestConfiguredStaticScriptLiteralDenyPolicyIsBuiltFromESAdminConfigOnly(t *testing.T) {
	evaluator := admissionPolicyEvaluatorFromConfig(&esconfig.AdmissionPolicyConfig{
		ConfiguredStaticScriptLiteralDeny: &esconfig.ConfiguredStaticScriptLiteralDenyPolicyConfig{
			Mode: esconfig.ConfiguredStaticScriptLiteralDenyModeEnforce,
			Entries: []esconfig.ConfiguredStaticScriptLiteralDenyEntryConfig{
				{
					ID:         "demo-marker",
					InputClass: esconfig.ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
					Literal:    configuredPolicyFixtureMarker(),
				},
			},
		},
	})

	denied := evaluator.Evaluate(context.Background(), newStaticScriptPolicyContext(configuredPolicyFixtureMarker()))
	if denied.Allow || denied.PolicyID != configuredStaticScriptLiteralDenyPolicyID {
		t.Fatalf("expected ES-admin configured built-in policy denial, got allow=%v policy=%s", denied.Allow, denied.PolicyID)
	}
}

func TestConfiguredStaticScriptLiteralDenyPolicyDisabledModeDoesNotDenyMatchingLiteral(t *testing.T) {
	marker := configuredPolicyFixtureMarker()
	evaluator := admissionPolicyEvaluatorFromConfig(&esconfig.AdmissionPolicyConfig{
		ConfiguredStaticScriptLiteralDeny: &esconfig.ConfiguredStaticScriptLiteralDenyPolicyConfig{
			Mode: esconfig.ConfiguredStaticScriptLiteralDenyModeDisabled,
			Entries: []esconfig.ConfiguredStaticScriptLiteralDenyEntryConfig{
				{
					ID:         "configured-marker",
					InputClass: esconfig.ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
					Literal:    marker,
				},
			},
		},
	})

	decision := evaluator.Evaluate(context.Background(), newStaticScriptPolicyContext(marker))
	if !decision.Allow {
		t.Fatalf("expected disabled configured literal policy not to deny, got %s", decision.ReasonCode)
	}
}

func TestAdmissionPolicyPayloadInputExtractsBoundedStaticScriptText(t *testing.T) {
	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})

	text, err := staticScriptPayloadTextForAdmissionPolicy(payload)
	if err != nil {
		t.Fatalf("expected bounded static-script text extraction to succeed, got %+v", err)
	}
	if text != benignPolicyFixtureText() {
		t.Fatalf("unexpected extracted static-script text length %d", len(text))
	}
}

func TestAdmissionPolicyPayloadInputFailsSafelyWhenOversizedOrMalformed(t *testing.T) {
	oversized := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: bytes.Repeat([]byte("a"), maxAdmissionPolicyStaticScriptTextBytes+1),
	})
	if _, err := staticScriptPayloadTextForAdmissionPolicy(oversized); err == nil || err.Code != codeAdmissionPolicyInputUnavailable {
		t.Fatalf("expected oversized static-script input to fail safely, got %+v", err)
	}

	if _, err := staticScriptPayloadTextForAdmissionPolicy([]byte("not-a-supported-static-script-archive")); err == nil || err.Code != codeAdmissionPolicyInputUnavailable {
		t.Fatalf("expected malformed static-script input to fail safely, got %+v", err)
	}

	unsafe := buildAdmissionPolicyStaticScriptArchiveWithHeaderNames(t, map[string][]byte{
		"../entrypoint": []byte(benignPolicyFixtureText()),
	})
	if _, err := staticScriptPayloadTextForAdmissionPolicy(unsafe); err == nil || err.Code != codeAdmissionPolicyInputUnavailable {
		t.Fatalf("expected unsafe static-script archive path to fail safely, got %+v", err)
	}

	for _, test := range []struct {
		name  string
		files map[string][]byte
	}{
		{"missing entrypoint", map[string][]byte{"support/data": []byte("data")}},
		{"nul text", map[string][]byte{staticScriptEntrypointName: []byte("echo\x00before")}},
		{"invalid utf8", map[string][]byte{staticScriptEntrypointName: []byte{0xff, 0xfe}}},
	} {
		payload := buildAdmissionPolicyStaticScriptArchive(t, test.files)
		if _, err := staticScriptPayloadTextForAdmissionPolicy(payload); err == nil || err.Code != codeAdmissionPolicyInputUnavailable {
			t.Errorf("%s: expected unavailable error, got %+v", test.name, err)
		}
	}
	if _, err := staticScriptPayloadTextForAdmissionPolicy(nil); err == nil || err.Code != codeAdmissionPolicyInputUnavailable {
		t.Fatalf("expected empty static-script payload to fail safely, got %+v", err)
	}
}

func TestAdmissionPolicyPayloadInputDoesNotDecodeNestedArchives(t *testing.T) {
	nested := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(selectedPatternFixtureText()),
	})
	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
		"workspace/archive.tgz":    nested,
	})

	text, err := staticScriptPayloadTextForAdmissionPolicy(payload)
	if err != nil {
		t.Fatalf("expected top-level static-script text extraction, got %+v", err)
	}
	decision := selectedDestructiveShellCommandPolicy{}.Evaluate(context.Background(), newStaticScriptPolicyContext(text))
	if !decision.Allow {
		t.Fatalf("expected nested archive content to stay outside policy inspection, got safe code %q", decision.ReasonCode)
	}
}

func TestAdmissionPolicyFetchesPayloadThroughExplicitPayloadDigest(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	service, _, _ := newAdmissionTestService(t, fixture)
	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, payload)

	arsCalls := map[string]int{}
	service.arsClient = newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arsCalls[r.URL.Path]++
		switch r.URL.Path {
		case "/v1/blobs/" + fixture.discovery.Payload.Digest + ":bytes":
			_, _ = w.Write(payload)
		default:
			t.Fatalf("unexpected policy payload ARS path %q", r.URL.Path)
		}
	}))

	fetched, err := service.fetchAdmissionPolicyPayloadBytes(context.Background(), fixture.discovery.Payload.Digest)
	if err != nil {
		t.Fatalf("expected policy payload fetch to succeed, got %+v", err)
	}
	if len(fetched) != len(payload) {
		t.Fatalf("unexpected fetched payload length %d", len(fetched))
	}
	assertExactCallCount(t, arsCalls, "/v1/blobs/"+fixture.discovery.Payload.Digest+":bytes", 1)
	if len(arsCalls) != 1 {
		t.Fatalf("expected only explicit payload digest read, got %d ARS calls", len(arsCalls))
	}
}

func TestAdmissionPolicyEnforcementSuppliesOnlyRequiredInputs(t *testing.T) {
	text := benignPolicyFixtureText()
	scriptArchive := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(text),
	})
	opaque := []byte("opaque payload bytes")
	for _, test := range []struct {
		name      string
		classes   []AdmissionPolicyInputClass
		served    []byte
		fetched   bool
		byteCount int64
		text      string
		present   bool
	}{
		{
			name: "static script payload text",
			classes: []AdmissionPolicyInputClass{
				AdmissionPolicyInputArtifactEvidenceMetadata,
				AdmissionPolicyInputStaticScriptPayloadText,
			},
			served: scriptArchive, fetched: true, byteCount: int64(len(scriptArchive)), text: text, present: true,
		},
		{
			name:    "payload digest and byte count only",
			classes: []AdmissionPolicyInputClass{AdmissionPolicyInputPayloadDigestAndByteCount},
			served:  opaque, fetched: true, byteCount: int64(len(opaque)),
		},
		{
			name:    "static script text only",
			classes: []AdmissionPolicyInputClass{AdmissionPolicyInputStaticScriptPayloadText},
			served:  scriptArchive, fetched: true, byteCount: int64(len(scriptArchive)), text: text, present: true,
		},
		{
			name:    "metadata only",
			classes: []AdmissionPolicyInputClass{AdmissionPolicyInputArtifactEvidenceMetadata},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPreparedArtifactFixture(t).withPayload(t, test.served)
			recorder := &admissionPolicyTestStub{
				required: test.classes,
				decision: AllowAdmissionPolicyDecision(test.classes...),
			}
			arsCalls := 0
			service := &Service{admissionPolicyEvaluator: recorder}
			service.arsClient = newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				arsCalls++
				if r.URL.Path != "/v1/blobs/"+fixture.discovery.Payload.Digest+":bytes" {
					t.Fatalf("unexpected admission policy ARS path %q", r.URL.Path)
				}
				_, _ = w.Write(test.served)
			}))
			request := PrepareRequest{Invocation: ArtifactInvocation{
				Argv:           []string{"run"},
				ArtifactDigest: " " + fixture.discovery.Artifact.ArtifactDigest + " ",
				Annotations:    map[string]string{runtimeProfileAnnotationKey: " " + runtimeProfileControlPlaneNormalShell + "\t"},
			}}
			artifact := preparedArtifact{
				payloadDigest:  fixture.discovery.Payload.Digest,
				manifest:       Manifest{ArtifactType: " static-script "},
				targetPlatform: " docker ",
				networkAccess:  true,
			}
			payloadBytes, fetched, err := service.enforceAdmissionPolicy(context.Background(), request, artifact)
			if err != nil {
				t.Fatalf("enforce admission policy: %+v", err)
			}
			if fetched != test.fetched || len(payloadBytes) != len(test.served) ||
				(test.fetched && !bytes.Equal(payloadBytes, test.served)) {
				t.Fatalf("payload = %d bytes fetched=%t, want %d bytes fetched=%t",
					len(payloadBytes), fetched, len(test.served), test.fetched)
			}
			if test.fetched && arsCalls != 1 || !test.fetched && arsCalls != 0 {
				t.Fatalf("ARS payload calls = %d, fetched=%t", arsCalls, test.fetched)
			}
			if len(recorder.contexts) != 1 {
				t.Fatalf("evaluator observed %d contexts", len(recorder.contexts))
			}
			got := recorder.contexts[0]
			if got.InvocationArgv[0] != "run" || got.ArtifactDigest != fixture.discovery.Artifact.ArtifactDigest ||
				got.PayloadDigest != fixture.discovery.Payload.Digest || got.PayloadByteCount != test.byteCount ||
				got.ArtifactType != "static-script" || got.RuntimeProfileName != runtimeProfileControlPlaneNormalShell ||
				got.TargetPlatform != "docker" || !got.NetworkAccess ||
				got.StaticScriptPayloadText != test.text || got.StaticScriptPayloadTextPresent != test.present {
				t.Fatalf("policy context = %+v", got)
			}
			request.Invocation.Argv[0] = "changed-after-evaluation"
			if got.InvocationArgv[0] != "run" {
				t.Fatalf("policy context aliases the request argv: %q", got.InvocationArgv[0])
			}
			got.InvocationArgv[0] = "changed-context"
			if request.Invocation.Argv[0] != "changed-after-evaluation" {
				t.Fatalf("request argv aliases the policy context: %q", request.Invocation.Argv[0])
			}
		})
	}
}

func TestAdmissionPolicyAPIDenialErrorIsRedacted(t *testing.T) {
	fixture := selectedPatternFixtureText()
	err := policyDenialError(DenyAdmissionPolicyDecision(
		selectedDestructiveShellCommandPolicyID,
		AdmissionPolicyReasonCode(codeDestructiveShellCommandDenied),
		selectedDestructiveShellCommandMessage,
		AdmissionPolicyInputStaticScriptPayloadText,
	))
	body, marshalErr := json.Marshal(ErrorResponse{
		Success: false,
		Error:   err.Message,
		Code:    err.Code,
	})
	if marshalErr != nil {
		t.Fatalf("marshal redacted API error: %v", marshalErr)
	}
	if err.Status != http.StatusForbidden || err.Code != codeDestructiveShellCommandDenied || err.Message != selectedDestructiveShellCommandMessage {
		t.Fatalf("unexpected safe policy error status=%d code=%q message=%q", err.Status, err.Code, err.Message)
	}
	assertOmitsPolicyFixture(t, string(body), fixture)
	assertTextOmitsAll(t, string(body),
		`"policy_id"`,
		`"matched"`,
		`"prompt"`,
		`"workspace"`,
		`"model_output"`,
		`"logs"`,
		`"support_bundle"`,
		`"retained_bundle"`,
	)
}

func assertOmitsPolicyFixture(t *testing.T, text string, fixture string) {
	t.Helper()
	if strings.Contains(text, fixture) {
		t.Fatal("expected text to omit raw policy fixture content")
	}
}

func newStaticScriptPolicyContext(text string) AdmissionPolicyContext {
	return AdmissionPolicyContext{
		ArtifactDigest:                 labeledDigest("aa"),
		PayloadDigest:                  labeledDigest("bb"),
		PayloadByteCount:               int64(len(text)),
		ArtifactType:                   "static-script",
		RuntimeProfileName:             runtimeProfileDefaultStaticScript,
		StaticScriptPayloadText:        text,
		StaticScriptPayloadTextPresent: true,
	}
}

func benignPolicyFixtureText() string {
	return "#!/bin/sh\nprintf '%s\\n' policy-fixture-ok\n"
}

func configuredPolicyFixtureMarker() string {
	return "ES_DEMO_LITERAL_MARKER"
}

func configuredStaticScriptLiteralDenyPolicyForTest(literal string) configuredStaticScriptLiteralDenyPolicy {
	return configuredStaticScriptLiteralDenyPolicy{
		entries: []configuredStaticScriptLiteralDenyEntry{
			{
				id:      "demo-marker",
				literal: literal,
			},
		},
	}
}

type admissionPolicyTestStub struct {
	required []AdmissionPolicyInputClass
	decision AdmissionPolicyDecision
	contexts []AdmissionPolicyContext
}

func (stub *admissionPolicyTestStub) RequiredInputClasses(AdmissionPolicyContext) []AdmissionPolicyInputClass {
	return stub.required
}

func (stub *admissionPolicyTestStub) Evaluate(_ context.Context, ctx AdmissionPolicyContext) AdmissionPolicyDecision {
	stub.contexts = append(stub.contexts, ctx)
	return stub.decision
}

func configureConfiguredStaticScriptLiteralDenyService(service *Service, literal string) {
	configureConfiguredStaticScriptLiteralDenyServiceMode(service, esconfig.ConfiguredStaticScriptLiteralDenyModeEnforce, literal)
}

func configureConfiguredStaticScriptLiteralDenyServiceMode(service *Service, mode esconfig.ConfiguredStaticScriptLiteralDenyPolicyMode, literal string) {
	cfg := &esconfig.AdmissionPolicyConfig{
		ConfiguredStaticScriptLiteralDeny: &esconfig.ConfiguredStaticScriptLiteralDenyPolicyConfig{
			Mode: mode,
			Entries: []esconfig.ConfiguredStaticScriptLiteralDenyEntryConfig{
				{
					ID:         "demo-marker",
					InputClass: esconfig.ConfiguredStaticScriptLiteralDenyInputClassStaticScriptPayloadText,
					Literal:    literal,
				},
			},
		},
	}
	if service.cfg.AdmissionPolicy != nil {
		// Keep the workload grants the service was built with.
		cfg.WorkloadGrants = service.cfg.AdmissionPolicy.WorkloadGrants
	}
	service.cfg.AdmissionPolicy = cfg
	service.admissionPolicyEvaluator = admissionPolicyEvaluatorFromConfig(cfg)
}

func selectedPatternFixtureText() string {
	return strings.Join([]string{
		"#!/bin/sh",
		strings.Join([]string{"r", "m"}, ""),
		"-rf",
		"/",
		"# inert policy fixture; never executed",
	}, "\n")
}

func buildAdmissionPolicyStaticScriptArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	return buildAdmissionPolicyStaticScriptArchiveWithHeaderNames(t, files)
}

func buildAdmissionPolicyStaticScriptArchiveWithHeaderNames(t *testing.T, files map[string][]byte) []byte {
	t.Helper()

	var archiveBuffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&archiveBuffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for name, body := range files {
		header := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatalf("write policy fixture tar header: %v", err)
		}
		if _, err := tarWriter.Write(body); err != nil {
			t.Fatalf("write policy fixture tar body: %v", err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close policy fixture tar writer: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close policy fixture gzip writer: %v", err)
	}
	return archiveBuffer.Bytes()
}

func assertAdmissionPolicyInputClasses(t *testing.T, got []AdmissionPolicyInputClass, want ...AdmissionPolicyInputClass) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("expected %d inspected input classes, got %d", len(want), len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected inspected input class at index %d", i)
		}
	}
}
