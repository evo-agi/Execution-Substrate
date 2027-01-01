package app_test

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/es/admission"
	esconfig "execution-substrate/es/config"
)

// Box run 60 (2026-12-06): ES refused a run that asked for the network,
// and the prepare helper filed the refusal under the input category (then
// labelled "operator misuse / invalid input"). Against a real ES that has no
// grant for this caller, the helper now files it as an admission policy
// refusal and names the operator's workload grant.
func TestPrepareScriptCategorizesANetworkRefusalAsAnAdmissionPolicyRefusal(t *testing.T) {
	const operator, other = "operator/local", "user/alice"
	stack := startStack(t, stackOptions{
		AllowedExecutionCallerPrefixes: []string{operator, other},
		NetworkAccess:                  true,
		// The only grant names another ES caller, so operator/local's
		// network run is refused.
		AdmissionPolicy: func(keyID string) *esconfig.AdmissionPolicyConfig {
			reaches := true
			return &esconfig.AdmissionPolicyConfig{WorkloadGrants: &esconfig.WorkloadGrantsConfig{
				EgressLanes: []esconfig.WorkloadEgressLaneConfig{{Name: esconfig.WorkloadEgressLaneUnrestricted, ReachesWorkloadVault: &reaches}},
				Rules: []esconfig.WorkloadGrantRuleConfig{{
					ID:                 "other-caller-only",
					PublisherPrincipal: "spiffe://execution.internal/" + operator,
					CallerPrincipal:    "spiffe://execution.internal/" + other,
					SignerKeyID:        keyID,
					ArtifactType:       "static-service",
					RuntimeProfile:     esconfig.WorkloadGrantRuntimeProfileDefault,
					EgressLane:         esconfig.WorkloadEgressLaneUnrestricted,
				}},
			}}
		},
	})

	repoRoot := executionPlatformRepoRoot(t)
	scriptPath := filepath.Join(repoRoot, "scripts", "30_prepare.sh")
	operatorCertPath, operatorKeyPath := writeLeafCertificateFiles(
		t,
		t.TempDir(),
		"prepare-network-refusal-operator",
		stack.fixture.runtimeCA,
		stack.fixture.runtimeCAKey,
		"client.operator",
		[]*url.URL{mustSPIFFEURL(t, "spiffe://execution.internal/"+operator)},
	)
	esHost, esPort, err := splitHostPort(t, stack.es.Addr())
	if err != nil {
		t.Fatalf("split es addr: %v", err)
	}
	prepareJSONPath := writeBytesFile(t, t.TempDir(), "prepare.json", buildPrepareRequestBody(t, stack))

	cmd := exec.Command(scriptPath)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(),
		"ES_URL=https://"+stack.fixture.esServerName+":"+esPort,
		"ES_RESOLVE="+stack.fixture.esServerName+":"+esPort+":"+esHost,
		"CA_CERT="+stack.fixture.runtimeCAPath,
		"CALLER_CERT="+operatorCertPath,
		"CALLER_KEY="+operatorKeyPath,
		"PREPARE_JSON="+prepareJSONPath,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected prepare script to fail, output=%s", string(output))
	}
	text := string(output)
	for _, want := range []string{
		"failure category: admission policy refusal",
		"http status: 403",
		"service code: network_access_not_granted",
		"no workload grant in ES configuration (admission_policy.workload_grants) matches this run",
		"the signer key ID, the artifact type and the runtime profile, and grant an egress lane",
		"Only the operator can add or change one",
		"scripts/70_diagnostics.sh --category policy",
		".runbooks/system/Governed Execution ES System Bring-Up.md",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %q in prepare failure, got %s", want, text)
		}
	}
	if strings.Contains(text, "failure category: invalid input") {
		t.Fatalf("a policy refusal must not be filed as invalid input: %s", text)
	}
}

// Box run 59 (2026-12-06): the registry already held the artifact from an
// earlier publication, and AGS answered 503 artifact_registry_unavailable,
// which the publish helper filed as a readiness failure. Against a real AGS
// and ARS, a second publication of the same payload, type and intent with
// other evidence now comes back as a conflict that names the artifact.
func TestPublishScriptReportsARegistryConflictAsAnArtifactConflict(t *testing.T) {
	capture := startLogCapture(t)
	stack := startSubmitStackWithoutNomad(t)

	repoRoot := executionPlatformRepoRoot(t)
	scriptPath := filepath.Join(repoRoot, "scripts", "20_publish.sh")
	operatorCertPath, operatorKeyPath := writeLeafCertificateFiles(
		t,
		t.TempDir(),
		"publish-conflict-operator",
		stack.fixture.runtimeCA,
		stack.fixture.runtimeCAKey,
		"publish-conflict-operator-client",
		[]*url.URL{mustSPIFFEURL(t, "spiffe://execution.internal/operator/local")},
	)
	agsHost, agsPort, err := net.SplitHostPort(stack.ags.Addr())
	if err != nil {
		t.Fatalf("split ags addr: %v", err)
	}
	payload := base64.StdEncoding.EncodeToString(buildArchiveFromScript(t, "#!/bin/sh\necho registry conflict\n"))
	publish := func(buildLogDigest string) (string, error) {
		publishJSONPath := writeBytesFile(t, t.TempDir(), "publish.json", mustMarshalJSON(t, map[string]any{
			"artifact_payload_b64": payload,
			"artifact": map[string]any{
				"artifact_type": "static-script",
				"intent_digest": stack.intentDigest,
			},
			"publication": map[string]any{
				"policy_decisions": []map[string]any{{"rule": "allow", "result": "applied"}},
				"build_log_digest": buildLogDigest,
			},
			"admission": map[string]any{
				"runtime": map[string]any{
					"environment_variables": []string{"APP_MODE"},
					"required_capabilities": []string{},
				},
				"access":     map[string]any{"network_access": false},
				"derivation": map[string]any{"derivation_spec_digest": stack.derivationSpecDigest, "output_id": stack.outputID},
				"workload":   map[string]any{"target_platform": "docker"},
			},
		}))
		cmd := exec.Command(scriptPath)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(),
			"AGS_URL=https://"+stack.fixture.agsServerName+":"+agsPort,
			"AGS_RESOLVE="+stack.fixture.agsServerName+":"+agsPort+":"+agsHost,
			"CA_CERT="+stack.fixture.runtimeCAPath,
			"CALLER_CERT="+operatorCertPath,
			"CALLER_KEY="+operatorKeyPath,
			"PUBLISH_JSON="+publishJSONPath,
		)
		output, err := cmd.CombinedOutput()
		return string(output), err
	}

	first, err := publish(labeledDigest("e1"))
	if err != nil {
		t.Fatalf("first publication: %v output=%s", err, first)
	}
	var artifactDigest string
	for _, line := range strings.Split(first, "\n") {
		if value, ok := strings.CutPrefix(line, "ARTIFACT_DIGEST="); ok {
			artifactDigest = strings.TrimSpace(value)
		}
	}
	if !strings.HasPrefix(artifactDigest, "sha256:") {
		t.Fatalf("first publication printed no artifact digest: %s", first)
	}
	// The same publication again is idempotent.
	if again, err := publish(labeledDigest("e1")); err != nil {
		t.Fatalf("the same publication again: %v output=%s", err, again)
	}
	// Other evidence for the same payload, type and intent conflicts.
	capture.Reset()
	second, err := publish(labeledDigest("e2"))
	if err == nil {
		t.Fatalf("expected the second publication to fail, output=%s", second)
	}
	for _, want := range []string{
		"failure category: invalid input",
		"http status: 409",
		"service code: artifact_fact_conflict",
		"artifact " + artifactDigest + " is already registered with different evidence or manifest",
	} {
		if !strings.Contains(second, want) {
			t.Fatalf("expected %q in publish failure, got %s", want, second)
		}
	}
	for _, wrong := range []string{"artifact_registry_unavailable", "service health / readiness failure", "01_bringup.sh check"} {
		if strings.Contains(second, wrong) {
			t.Fatalf("a registry conflict must not read as %q: %s", wrong, second)
		}
	}

	// What the Bring-Up runbook's input row says ags.log shows for the
	// conflict (check 06 of PR #98, N06-1): a client_error line for the
	// publish and for its registry call, and never the status code or the
	// service code, which only the helper prints.
	events := capture.Events(t)
	for _, want := range []struct{ event, dependency, route string }{
		{"inbound_request_complete", "", "POST /v1/artifacts:publish"},
		{"outbound_dependency_complete", "artifact-registry", "POST /v1/artifacts:register"},
	} {
		if event := requireEvent(t, events, want.event, "artifact-governance", want.dependency, want.route); event.Status != "client_error" {
			t.Fatalf("expected ags.log to show client_error for %s, got %+v", want.route, event)
		}
	}
	// Every logged event holds only the bounded fields, and its status is a
	// class; a raw "409" match is not used, since IDs are random hex.
	bounded := map[string]bool{"event": true, "trace_id": true, "request_id": true, "service": true, "route": true, "dependency": true, "status": true, "duration": true}
	classes := map[string]bool{"success": true, "client_error": true, "server_error": true, "timeout": true, "dependency_failure": true}
	for _, line := range strings.Split(capture.buffer.String(), "\n") {
		if strings.Contains(line, "artifact_fact_conflict") {
			t.Fatalf("the service logs must not carry the service code, got %q", line)
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "{") {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		for key := range fields {
			if !bounded[key] {
				t.Fatalf("log line has field %q beyond the bounded event fields: %q", key, line)
			}
		}
		var status string
		if err := json.Unmarshal(fields["status"], &status); err != nil || !classes[status] {
			t.Fatalf("log line status is not a status class: %q", line)
		}
	}
}

// The policy bundle collects es.log, the log of the service that refused,
// and says where the grants live. This runs the real collector, as the
// other category bundle tests here do.
func TestDiagnosticsPolicyBundleCollectsTheESLog(t *testing.T) {
	bringupDir := t.TempDir()
	logsDir := filepath.Join(bringupDir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatalf("mkdir logs dir: %v", err)
	}
	for name, body := range map[string]string{"es.log": "ES-POLICY-REFUSAL-LOG\n", "ags.log": "AGS-LOG\n"} {
		if err := os.WriteFile(filepath.Join(logsDir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	repoRoot := executionPlatformRepoRoot(t)
	scriptPath := filepath.Join(repoRoot, "scripts", "70_diagnostics.sh")
	// The script refuses a folder that its group can write, as umask 002 leaves it.
	bundleBase := t.TempDir()
	if err := os.Chmod(bundleBase, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(scriptPath, "--category", "admission policy refusal", "--output-dir", bundleBase)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "BRINGUP_DIR="+bringupDir)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run diagnostics script: %v output=%s", err, string(output))
	}

	bundleDir := diagnosticsBundleDirFromOutput(t, string(output))
	bundle := readDiagnosticsBundleJSON(t, bundleDir)
	if bundle.Category != "admission policy refusal" || bundle.CategoryKey != "policy" {
		t.Fatalf("expected the policy bundle, got %+v", bundle)
	}
	assertDiagnosticsBundleComponent(t, bundle, "log:es", "collected", "optional")
	for _, component := range bundle.Components {
		if component.Name != "log:es" {
			t.Fatalf("the policy bundle collects only es.log, got component %+v", component)
		}
	}
	if !strings.Contains(readDiagnosticsBundleFile(t, bundleDir, "logs/es.log"), "ES-POLICY-REFUSAL-LOG") {
		t.Fatalf("expected copied es log in diagnostics bundle")
	}
	summary := readDiagnosticsBundleFile(t, bundleDir, "summary.txt")
	for _, want := range []string{"category_bundle=policy", "admission_policy.workload_grants", "only the operator can add one", "es policy show prints the newest one and says whether ES starts under it"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("expected %q in the policy bundle summary, got %s", want, summary)
		}
	}
}

// Red-team of PR #98, RT98-1, the box run 59/60 sequence for one publisher
// that has no workload grant: its network run is refused (403), a republish
// without network access under the same intent digest conflicts (409), and
// the artifact already registered is the refused one (403 again). Through
// the real helpers, the advice at each step names the way out, a publish
// under a new intent digest, and that way works (publish and prepare
// succeed). ES's log for the refusal shows only a status class.
func TestNetworkRefusalThenConflictAdviceLeadsToANewIntentDigest(t *testing.T) {
	capture := startLogCapture(t)
	// The grants name ".../operator/local" byte for byte, so the allowed
	// caller operator/local/ungranted matches no grant.
	const caller = "operator/local/ungranted"
	stack := startSubmitStackWithOptionsWithoutNomad(t, submitStackOptions{
		allowedAGSCallerPrefixes:       []string{"operator/local"},
		allowedExecutionCallerPrefixes: []string{"operator/local"},
	})

	repoRoot := executionPlatformRepoRoot(t)
	certPath, keyPath := writeLeafCertificateFiles(
		t,
		t.TempDir(),
		"ungranted-caller",
		stack.fixture.runtimeCA,
		stack.fixture.runtimeCAKey,
		"ungranted-caller-client",
		[]*url.URL{mustSPIFFEURL(t, "spiffe://execution.internal/"+caller)},
	)
	agsHost, agsPort, err := net.SplitHostPort(stack.ags.Addr())
	if err != nil {
		t.Fatalf("split ags addr: %v", err)
	}
	esHost, esPort, err := net.SplitHostPort(stack.es.Addr())
	if err != nil {
		t.Fatalf("split es addr: %v", err)
	}
	payload := base64.StdEncoding.EncodeToString(buildArchiveFromScript(t, "#!/bin/sh\necho network refusal then conflict\n"))
	run := func(script string, env ...string) (string, error) {
		cmd := exec.Command(filepath.Join(repoRoot, "scripts", script))
		cmd.Dir = repoRoot
		cmd.Env = append(append(os.Environ(),
			"CA_CERT="+stack.fixture.runtimeCAPath,
			"CALLER_CERT="+certPath,
			"CALLER_KEY="+keyPath,
		), env...)
		output, err := cmd.CombinedOutput()
		return string(output), err
	}
	publish := func(intentDigest string, networkAccess bool) (string, error) {
		publishJSONPath := writeBytesFile(t, t.TempDir(), "publish.json", mustMarshalJSON(t, map[string]any{
			"artifact_payload_b64": payload,
			"artifact":             map[string]any{"artifact_type": "static-script", "intent_digest": intentDigest},
			"publication": map[string]any{
				"policy_decisions": []map[string]any{{"rule": "allow", "result": "applied"}},
				"build_log_digest": labeledDigest("e1"),
			},
			"admission": map[string]any{
				"runtime":    map[string]any{"environment_variables": []string{"APP_MODE"}, "required_capabilities": []string{}},
				"access":     map[string]any{"network_access": networkAccess},
				"derivation": map[string]any{"derivation_spec_digest": stack.derivationSpecDigest, "output_id": stack.outputID},
				"workload":   map[string]any{"target_platform": "docker"},
			},
		}))
		return run("20_publish.sh",
			"AGS_URL=https://"+stack.fixture.agsServerName+":"+agsPort,
			"AGS_RESOLVE="+stack.fixture.agsServerName+":"+agsPort+":"+agsHost,
			"PUBLISH_JSON="+publishJSONPath,
		)
	}
	prepare := func(artifactDigest string) (string, error) {
		prepareJSONPath := writeBytesFile(t, t.TempDir(), "prepare.json", mustMarshalJSON(t, admission.PrepareRequest{
			SchemaVersion: "v1",
			Invocation: admission.ArtifactInvocation{
				SchemaVersion:        "v1",
				ArtifactDigest:       artifactDigest,
				DerivationSpecDigest: stack.derivationSpecDigest,
				OutputID:             stack.outputID,
				Env:                  map[string]string{"APP_MODE": "test"},
			},
			Mode: admission.ExecutionModeAsync,
		}))
		return run("30_prepare.sh",
			"ES_URL=https://"+stack.fixture.esServerName+":"+esPort,
			"ES_RESOLVE="+stack.fixture.esServerName+":"+esPort+":"+esHost,
			"PREPARE_JSON="+prepareJSONPath,
		)
	}
	artifactDigestIn := func(output string) string {
		for _, line := range strings.Split(output, "\n") {
			if value, ok := strings.CutPrefix(line, "ARTIFACT_DIGEST="); ok {
				return strings.TrimSpace(value)
			}
		}
		t.Fatalf("publish printed no artifact digest: %s", output)
		return ""
	}
	requireAll := func(step, output string, wants []string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(output, want) {
				t.Fatalf("%s: expected %q, got %s", step, want, output)
			}
		}
	}
	refusalAdvice := []string{
		"failure category: admission policy refusal",
		"http status: 403",
		"service code: network_access_not_granted",
		"publish the artifact again without network access under a new intent digest and run that one",
		"under the same intent digest that publish is refused with artifact_fact_conflict",
	}

	// Step 1: the networked artifact publishes, and its run is refused.
	first, err := publish(stack.intentDigest, true)
	if err != nil {
		t.Fatalf("networked publish: %v output=%s", err, first)
	}
	refused := artifactDigestIn(first)
	capture.Reset()
	step1, err := prepare(refused)
	if err == nil {
		t.Fatalf("step 1: expected the network run to be refused, output=%s", step1)
	}
	requireAll("step 1", step1, refusalAdvice)
	events := capture.Events(t)
	if event := requireEvent(t, events, "inbound_request_complete", "execution", "", "POST /v1/executions:prepare"); event.Status != "client_error" {
		t.Fatalf("expected es.log to show client_error for the refused prepare, got %+v", event)
	}
	if logged := capture.buffer.String(); strings.Contains(logged, "network_access_not_granted") {
		t.Fatalf("es.log must not carry the reason code: %s", logged)
	}

	// Step 2: the same payload, type and intent without network access
	// conflicts, and the advice does not offer the registered artifact as
	// an equal choice.
	step2, err := publish(stack.intentDigest, false)
	if err == nil {
		t.Fatalf("step 2: expected a conflict, output=%s", step2)
	}
	requireAll("step 2", step2, []string{
		"http status: 409",
		"service code: artifact_fact_conflict",
		"Publish under a new intent digest, or change the payload or the artifact type.",
		"if ES refused it, publish under a new intent digest",
	})
	if strings.Contains(step2, "or use the artifact already registered") {
		t.Fatalf("step 2: the advice offers the refused artifact as an equal choice: %s", step2)
	}

	// Step 3: the artifact already registered is the refused one.
	step3, err := prepare(refused)
	if err == nil {
		t.Fatalf("step 3: expected the registered artifact to be refused again, output=%s", step3)
	}
	requireAll("step 3", step3, refusalAdvice)

	// The way out the advice names: a new intent digest publishes a new
	// artifact without network access, and its run is admitted.
	again, err := publish(labeledDigest("a9"), false)
	if err != nil {
		t.Fatalf("publish under a new intent digest: %v output=%s", err, again)
	}
	if fresh := artifactDigestIn(again); fresh == refused {
		t.Fatalf("a new intent digest must give a new artifact digest, got %s again", fresh)
	} else if admitted, err := prepare(fresh); err != nil {
		t.Fatalf("prepare of the new artifact: %v output=%s", err, admitted)
	}
}
