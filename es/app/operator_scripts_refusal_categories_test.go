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

	esconfig "execution-substrate/es/config"
)

// Box run 60 (2026-12-06): ES refused a run that asked for the network,
// and the prepare helper filed the refusal under "operator misuse / invalid
// input". Against a real ES that has no grant for this caller, the helper
// now files it as an admission policy refusal and names the host owner's
// workload grant.
func TestPrepareScriptCategorizesANetworkRefusalAsAnAdmissionPolicyRefusal(t *testing.T) {
	const operator, controlPlane = "operator/local", "service/control-plane"
	stack := startStack(t, stackOptions{
		AllowedExecutionCallerPrefixes: []string{operator, controlPlane},
		NetworkAccess:                  true,
		// The only grant names another ES caller, so operator/local's
		// network run is refused.
		AdmissionPolicy: func(keyID string) *esconfig.AdmissionPolicyConfig {
			reaches := true
			return &esconfig.AdmissionPolicyConfig{WorkloadGrants: &esconfig.WorkloadGrantsConfig{
				EgressLanes: []esconfig.WorkloadEgressLaneConfig{{Name: esconfig.WorkloadEgressLaneUnrestricted, ReachesWorkloadVault: &reaches}},
				Rules: []esconfig.WorkloadGrantRuleConfig{{
					ID:                 "control-plane-only",
					PublisherPrincipal: "spiffe://execution.internal/" + operator,
					CallerPrincipal:    "spiffe://execution.internal/" + controlPlane,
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
		"OPERATOR_CERT="+operatorCertPath,
		"OPERATOR_KEY="+operatorKeyPath,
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
		"Only the host owner can add or change one",
		"scripts/70_diagnostics.sh --category policy",
		".runbooks/system/Governed Execution ES System Bring-Up.md",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %q in prepare failure, got %s", want, text)
		}
	}
	if strings.Contains(text, "operator misuse / invalid input") {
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
			"OPERATOR_CERT="+operatorCertPath,
			"OPERATOR_KEY="+operatorKeyPath,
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
		"failure category: operator misuse / invalid input",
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
	bundleBase := t.TempDir()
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
	for _, want := range []string{"category_bundle=policy", "admission_policy.workload_grants", "only the host owner can add one"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("expected %q in the policy bundle summary, got %s", want, summary)
		}
	}
}
