package admission

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"

	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/contracts/runtimeconfig"
)

// The values of the workload-zone Vault config that agentRun serves. A run on
// the agent profile must carry none of them.
const (
	agentTestVaultAddress  = "https://agent-must-not-see-vault.internal:8200"
	agentTestVaultMount    = "agent-must-not-see-mount"
	agentTestVaultRole     = "agent-must-not-see-role"
	agentTestVaultAudience = "agent-must-not-see-audience"
)

func agentTestImage() string {
	return "registry.example/agents/one@sha256:" + strings.Repeat("a", 64)
}

func agentTestProfileConfig() esconfig.AgentRuntimeProfileConfig {
	return esconfig.AgentRuntimeProfileConfig{
		Enabled:           true,
		Image:             agentTestImage(),
		MaxTimeoutSeconds: 900,
		MaxCPU:            1500,
		MaxMemoryMB:       2048,
		MaxProcesses:      300,
	}
}

func agentProfileAnnotation() map[string]string {
	return map[string]string{runtimeProfileAnnotationKey: runtimeProfileAgent}
}

func TestAgentProfileHoldsARunToTheOwnersLimits(t *testing.T) {
	owner := agentRunLimits{timeoutSeconds: 900, cpu: 1500, memoryMB: 2048, maxProcesses: 300}
	with := func(change func(*agentRunLimits)) agentRunLimits {
		limits := owner
		change(&limits)
		return limits
	}
	for _, test := range []struct {
		name      string
		timeout   int
		resources *ExecutionResources
		want      agentRunLimits
		status    int
		code      string
		message   string
	}{
		{name: "nothing asked for gets the maxima", want: owner},
		{name: "the maxima themselves", timeout: 900, resources: &ExecutionResources{CPU: 1500, MemoryMB: 2048}, want: owner},
		{name: "less time", timeout: 1, want: with(func(l *agentRunLimits) { l.timeoutSeconds = 1 })},
		{name: "less CPU and memory", resources: &ExecutionResources{CPU: 100, MemoryMB: 10}, want: with(func(l *agentRunLimits) { l.cpu, l.memoryMB = 100, 10 })},
		{name: "one second too long", timeout: 901,
			status: http.StatusForbidden, code: "resource_limit_exceeded",
			message: "timeout_seconds is above the owner's maximum for runtime profile agent/v1: ask for at most 900"},
		{name: "one second too long with resources", timeout: 901, resources: &ExecutionResources{CPU: 100, MemoryMB: 64},
			status: http.StatusForbidden, code: "resource_limit_exceeded",
			message: "timeout_seconds is above the owner's maximum for runtime profile agent/v1: ask for at most 900"},
		{name: "one MHz too much", resources: &ExecutionResources{CPU: 1501, MemoryMB: 64},
			status: http.StatusForbidden, code: "resource_limit_exceeded",
			message: "resources.cpu is above the owner's maximum for runtime profile agent/v1: ask for at most 1500"},
		{name: "one MiB too much", resources: &ExecutionResources{CPU: 100, MemoryMB: 2049},
			status: http.StatusForbidden, code: "resource_limit_exceeded",
			message: "resources.memory_mb is above the owner's maximum for runtime profile agent/v1: ask for at most 2048"},
		{name: "less CPU than Docker can limit", resources: &ExecutionResources{CPU: 99, MemoryMB: 64},
			status: http.StatusBadRequest, code: "invalid_request",
			message: "resources.cpu must be at least 100 for runtime profile agent/v1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
			cfg.RuntimeProfiles.Agent = agentTestProfileConfig()
			request := PrepareRequest{
				TimeoutSeconds: test.timeout,
				Resources:      test.resources,
				Invocation:     ArtifactInvocation{Annotations: agentProfileAnnotation()},
			}
			profile, err := resolveExecutionRuntimeProfile(cfg, request, preparedArtifact{manifest: Manifest{ArtifactType: "static-script"}})
			if test.status != 0 {
				if want := (&Error{Status: test.status, Code: test.code, Message: test.message}); !reflect.DeepEqual(err, want) {
					t.Fatalf("refusal = %+v, want %+v", err, want)
				}
				if profile.agent != nil || profile.name != "" {
					t.Fatalf("a refused run has a profile: %+v", profile)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %+v", err)
			}
			if profile.name != "agent/v1" || profile.image != agentTestImage() || len(profile.env) != 0 {
				t.Fatalf("profile = %+v", profile)
			}
			if profile.agent == nil || *profile.agent != test.want {
				t.Fatalf("limits = %+v, want %+v", profile.agent, test.want)
			}
		})
	}
}

func TestAgentProfileIsRefusedWhereItDoesNotApply(t *testing.T) {
	enabled := agentTestProfileConfig()
	disabled := agentTestProfileConfig()
	disabled.Enabled = false
	for _, test := range []struct {
		name     string
		profile  esconfig.AgentRuntimeProfileConfig
		artifact preparedArtifact
		timeout  int
		want     *Error
	}{
		{"not enabled", disabled, preparedArtifact{manifest: Manifest{ArtifactType: "static-script"}}, 0,
			&Error{Status: http.StatusBadRequest, Code: "unsupported_runtime_profile", Message: "runtime profile agent/v1 is not enabled"}},
		{"another artifact type", enabled, preparedArtifact{manifest: Manifest{ArtifactType: "workspace-archive"}}, 0,
			&Error{Status: http.StatusBadRequest, Code: "unsupported_runtime_profile", Message: "runtime profile agent/v1 requires static-script artifacts"}},
		{"a signed request for the network", enabled, preparedArtifact{manifest: Manifest{ArtifactType: "static-script"}, networkAccess: true}, 0,
			&Error{Status: http.StatusForbidden, Code: "network_access_not_granted", Message: "network access not granted by admission policy"}},
		{"a signed request for the network, and too much time", enabled, preparedArtifact{manifest: Manifest{ArtifactType: "static-script"}, networkAccess: true}, 901,
			&Error{Status: http.StatusForbidden, Code: "network_access_not_granted", Message: "network access not granted by admission policy"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := esconfig.ExecutionConfig{BaseImage: "alpine:3.20"}
			cfg.RuntimeProfiles.Agent = test.profile
			_, err := resolveExecutionRuntimeProfile(cfg, PrepareRequest{
				TimeoutSeconds: test.timeout,
				Invocation:     ArtifactInvocation{Annotations: agentProfileAnnotation()},
			}, test.artifact)
			if !reflect.DeepEqual(err, test.want) {
				t.Fatalf("refusal = %+v, want %+v", err, test.want)
			}
		})
	}
}

// agentRun is one submission on the agent profile against a workload-zone
// Vault config with a CA bundle, which every other run gets a copy of.
type agentRun struct {
	service     *Service
	fixture     preparedArtifactFixture
	request     PrepareRequest
	stagingRoot string
	submitted   [][]byte
}

func newAgentRun(t *testing.T, networkAccess bool) *agentRun {
	t.Helper()
	fixture := newPreparedArtifactFixture(t)
	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	fixture = fixture.withPayload(t, payload)
	fixture.evidence.Claims.Admission.Execution.Access.NetworkAccess = networkAccess
	resignPreparedArtifactFixture(t, &fixture)
	service, stagingRoot, _ := newAdmissionTestService(t, fixture)
	service.cfg.Execution.RuntimeProfiles.Agent = agentTestProfileConfig()

	certificates := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificates.TLS.Certificates[0].Certificate[0]
	certificates.Close()
	vaultConfig, err := json.Marshal(runtimeconfig.WorkloadZoneVaultConfigBlob{VaultConfig: runtimeconfig.WorkloadZoneVaultConfig{
		Address:     agentTestVaultAddress,
		AuthMount:   agentTestVaultMount,
		AuthRole:    agentTestVaultRole,
		JWTAudience: agentTestVaultAudience,
		CABundlePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
	}})
	if err != nil {
		t.Fatal(err)
	}
	service.cfg.RuntimeConfig.WorkloadZoneVaultConfigRef.Digest = digestBytes(vaultConfig)
	service.workloadZoneVaultConfigRef = service.cfg.RuntimeConfig.WorkloadZoneVaultConfigRef
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/artifacts/" + fixture.discovery.Artifact.ArtifactDigest + "/discovery":
			writeJSONResponse(t, w, http.StatusOK, fixture.discovery)
		case "/v1/blobs/" + fixture.discovery.Evidence.Digest + ":json":
			writeJSONResponse(t, w, http.StatusOK, fixture.evidence)
		case "/v1/blobs/" + digestBytes(vaultConfig) + ":json":
			_, _ = w.Write(vaultConfig)
		case "/v1/blobs/" + fixture.discovery.Payload.Digest + ":bytes":
			_, _ = w.Write(payload)
		default:
			t.Errorf("unexpected dependency path %q", request.URL.Path)
		}
	}))
	run := &agentRun{service: service, fixture: fixture, stagingRoot: stagingRoot, request: fixture.prepareRequest()}
	run.request.Invocation.Argv = []string{"--task", "one"}
	run.request.Invocation.Annotations = agentProfileAnnotation()
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/v1/jobs" {
			t.Errorf("unexpected Nomad request %s %s", request.Method, request.URL.Path)
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
		}
		run.submitted = append(run.submitted, body)
		_, _ = w.Write([]byte(`{"EvalID":"eval-agent"}`))
	}))
	return run
}

func (run *agentRun) submit(t *testing.T) (SubmitResult, any) {
	t.Helper()
	result, err := run.service.Submit(testCallerContext(), run.request)
	if err != nil {
		t.Fatalf("submit: %+v", err)
	}
	if len(run.submitted) != 1 {
		t.Fatalf("Nomad got %d jobs, want 1", len(run.submitted))
	}
	var job any
	if err := json.Unmarshal(run.submitted[0], &job); err != nil {
		t.Fatal(err)
	}
	return result, job
}

// agentJob is the complete Nomad job of a run on the agent profile, as the
// contract describes it. A field ES adds, drops or changes fails the test.
func (run *agentRun) agentJob(t *testing.T, runID string, limits agentRunLimits) any {
	t.Helper()
	info, err := os.Stat(run.stagingRoot)
	if err != nil {
		t.Fatal(err)
	}
	owner := info.Sys().(*syscall.Stat_t)
	stage := filepath.Join(run.stagingRoot, runID)
	bind := func(source string, target string, readOnly bool) map[string]any {
		return map[string]any{"type": "bind", "source": filepath.Join(stage, source), "target": target, "readonly": readOnly}
	}
	identity := run.fixture.evidence.Claims.Package.Identity
	derivation := run.fixture.evidence.Claims.Admission.Authorization.Derivation
	return planGenericJSON(t, map[string]any{"Job": map[string]any{
		"ID":          "exec-" + runID,
		"Name":        "exec-" + runID,
		"Namespace":   "es-submit-v1",
		"Type":        "batch",
		"Datacenters": []string{"dc1"},
		"Meta": map[string]any{
			"execution_substrate.authority_handoff.schema":          "v1",
			"execution_substrate.authority_handoff.runtime_profile": "agent/v1",
			"execution_substrate.run_submitter":                     testGrantCaller,
			"run_id":                                                runID,
		},
		"Constraints": []any{map[string]any{"LTarget": "${attr.nomad.version}", "Operand": "semver", "RTarget": ">= 2.1.1"}},
		"TaskGroups": []any{map[string]any{
			"Name":             "group",
			"Count":            1,
			"MaxRunDuration":   int64(limits.timeoutSeconds+600) * 1_000_000_000,
			"RestartPolicy":    map[string]any{"Attempts": 0, "Mode": "fail", "Interval": 60_000_000_000, "Delay": 10_000_000_000},
			"ReschedulePolicy": map[string]any{"Attempts": 0, "Unlimited": false, "Delay": 0, "DelayFunction": "constant", "MaxDelay": 0},
			"Tasks": []any{map[string]any{
				"Name":   "task",
				"Driver": "docker",
				"User":   "0:0",
				// The workload's 20 seconds and 10 for the supervisor.
				"KillTimeout": int64(30_000_000_000),
				"KillSignal":  "SIGTERM",
				"LogConfig":   map[string]any{"MaxFiles": 10, "MaxFileSizeMB": 10},
				"Resources":   map[string]any{"CPU": limits.cpu, "MemoryMB": limits.memoryMB},
				"Env": map[string]any{
					"APP_MODE":                         "test",
					"EXEC_ARTIFACT_DIGEST":             identity.ArtifactDigest,
					"EXEC_PLATFORM_STATE_OWNER_GID":    fmt.Sprint(owner.Gid),
					"EXEC_PLATFORM_STATE_OWNER_SCHEMA": "v1",
					"EXEC_PLATFORM_STATE_OWNER_UID":    fmt.Sprint(owner.Uid),
					"EXEC_RUN_ID":                      runID,
					"EXEC_WORK_DIR":                    "/execution/run/work",
					"HOME":                             "/execution/run/home",
					"SERVICE_ID":                       "execution",
					"TMPDIR":                           "/execution/run/tmp",
				},
				"Meta": map[string]any{
					"artifact_digest":        identity.ArtifactDigest,
					"derivation_spec_digest": derivation.DerivationSpecDigest,
					"output_id":              derivation.OutputID,
					"run_id":                 runID,
				},
				"Config": map[string]any{
					"image":           agentTestImage(),
					"entrypoint":      []string{"/execution/run/platform/es-runtime-support"},
					"network_mode":    "none",
					"privileged":      false,
					"security_opt":    []string{"no-new-privileges"},
					"readonly_rootfs": true,
					"cap_drop":        []string{"all"},
					"cap_add":         []string{"chown", "dac_override", "fowner", "kill", "setgid", "setpcap", "setuid"},
					"pids_limit":      limits.maxProcesses,
					"cpu_hard_limit":  true,
					"init":            true,
					"healthchecks":    map[string]any{"disable": true},
					"logging":         map[string]any{"type": "json-file", "config": []any{map[string]any{"max-file": "2", "max-size": "256m"}}},
					"args": []string{
						"supervisor",
						"--payload-archive", "/execution/staged/artifact.tar.gz",
						"--work-dir", "/execution/run/work",
						"--result-dir", "/execution/run/result",
						"--entrypoint", "/execution/run/work/entrypoint",
						"--timeout-seconds", fmt.Sprint(limits.timeoutSeconds),
						"--no-identity",
						"--time-to-finish-seconds", "20",
						"--private-dir", "/execution/run/home",
						"--private-dir", "/execution/run/tmp",
						"--closed-dir", "/alloc",
						"--closed-dir", "/local",
						"--closed-dir", "/secrets",
						"--", "--task", "one",
					},
					"mounts": []any{
						bind("payload", "/execution/staged", true),
						bind("run", "/execution/run", false),
						map[string]any{"type": "tmpfs", "target": "/tmp", "readonly": false, "tmpfs_options": map[string]any{
							"size": limits.memoryMB * 1024 * 1024 / 2, "mode": 0o1777,
						}},
					},
				},
			}},
		}},
	}})
}

func TestAgentProfileLiteralNomadJob(t *testing.T) {
	for _, test := range []struct {
		name      string
		timeout   int
		resources *ExecutionResources
		want      agentRunLimits
	}{
		{name: "the owner's maxima", want: agentRunLimits{timeoutSeconds: 900, cpu: 1500, memoryMB: 2048, maxProcesses: 300}},
		{name: "what the caller asked for", timeout: 17, resources: &ExecutionResources{CPU: 123, MemoryMB: 257},
			want: agentRunLimits{timeoutSeconds: 17, cpu: 123, memoryMB: 257, maxProcesses: 300}},
	} {
		t.Run(test.name, func(t *testing.T) {
			run := newAgentRun(t, false)
			run.request.TimeoutSeconds = test.timeout
			run.request.Resources = test.resources
			result, job := run.submit(t)
			want := run.agentJob(t, result.RunID, test.want)
			if !reflect.DeepEqual(job, want) {
				var differences []string
				planJSONDifferences(job, want, "", &differences)
				sort.Strings(differences)
				got, _ := json.MarshalIndent(job, "", " ")
				t.Fatalf("the agent job differs at %v:\n%s", differences, got)
			}
		})
	}
}

// Everything ES hands a run is in its Nomad job and its staging tree. For a
// run on the agent profile neither may hold a value of the workload-zone
// Vault config, its digest or CA, an identity endpoint or the SPIRE socket.
func TestAgentRunIsHandedNothingOfIdentityOrVault(t *testing.T) {
	// The CA bundle of the ES host is unreadable, which fails every run that
	// is handed one.
	t.Setenv("SSL_CERT_FILE", filepath.Join(physicalTestTempDir(t), "missing.pem"))
	run := newAgentRun(t, false)
	result, _ := run.submit(t)

	forbidden := []string{
		agentTestVaultAddress, agentTestVaultMount, agentTestVaultRole, agentTestVaultAudience,
		run.service.workloadZoneVaultConfigRef.Digest,
		"BEGIN CERTIFICATE", "SSL_CERT_FILE", "VAULT", "vault", "EXEC_WORKLOAD", "EXEC_CODEX",
		"spire", "SPIRE", "unix://", "/execution/identity", runtimeIdentityWorkspaceRoot,
	}
	for _, value := range forbidden {
		if strings.Contains(string(run.submitted[0]), value) {
			t.Errorf("the agent job holds %q", value)
		}
	}

	var files []string
	root := filepath.Join(run.stagingRoot, result.RunID)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, relative)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"payload/artifact.tar.gz", "run/platform/es-runtime-support"}; !slices.Equal(files, want) {
		t.Errorf("the agent run's staging tree holds %q, want %q", files, want)
	}
}

func TestAgentRunWithoutAnIdentityReportsThat(t *testing.T) {
	const want = `{"authority_path":"none","runtime_profile":{"name":"agent/v1"},"identity_handoff":{"mode":"none"},` +
		`"evidence":{"source":"submitted_runtime_spec","runtime_profile":"es_selected_runtime_profile","identity_handoff":"submitted_runtime_environment"}}`
	run := newAgentRun(t, false)
	result, _ := run.submit(t)
	encoded, err := json.Marshal(result.AuthorityHandoff)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != want {
		t.Fatalf("submit reports %s, want %s", encoded, want)
	}

	// Status recovers it from the job Nomad holds.
	var submitted struct{ Job nomadJobSummary }
	if err := json.Unmarshal(run.submitted[0], &submitted); err != nil {
		t.Fatal(err)
	}
	recovered, ok := authorityHandoffFromNomadJob(submitted.Job)
	if !ok {
		t.Fatal("status recovers no handoff from the submitted job")
	}
	encoded, err = json.Marshal(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != want {
		t.Fatalf("status reports %s, want %s", encoded, want)
	}
}

// A job that says it has no identity and carries part of one contradicts
// itself, so ES reports no handoff.
func TestAgentHandoffIsNotRecoveredFromAContradictoryJob(t *testing.T) {
	if _, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(runtimeProfileAgent, "", map[string]string{"HOME": "/execution/run/home"}); !ok {
		t.Fatal("no handoff for a job without an identity")
	}
	for _, digest := range []string{testWorkloadZoneVaultConfigDigest, "x"} {
		if handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(runtimeProfileAgent, digest, nil); ok {
			t.Errorf("a job with the workload-zone Vault config digest %q reports %+v", digest, handoff)
		}
	}
	for _, key := range []string{
		"EXEC_WORKLOAD_IDENTITY_ENDPOINT",
		"VAULT_ADDR", "VAULT_CACERT", "SSL_CERT_FILE",
		"EXEC_WORKLOAD_VAULT_AUTH_MODE", "EXEC_WORKLOAD_VAULT_AUTH_MOUNT", "EXEC_WORKLOAD_VAULT_AUTH_ROLE", "EXEC_WORKLOAD_VAULT_JWT_AUDIENCE",
		"EXEC_CODEX_CLI_PATH", "EXEC_CODEX_CREDENTIAL_SOURCE", "EXEC_CODEX_CREDENTIAL_VAULT_SECRET_PATH", "EXEC_CODEX_CREDENTIAL_VAULT_SECRET_FIELD",
	} {
		// An empty value is still a variable the run has.
		for _, value := range []string{"x", ""} {
			if handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(runtimeProfileAgent, "", map[string]string{key: value}); ok {
				t.Errorf("a job with %s=%q reports %+v", key, value, handoff)
			}
		}
	}
}

// :prepare and :submit give the same refusals, and a refused :submit reaches
// neither the staging root nor Nomad.
func TestAgentProfileRefusalsOnPrepareAndSubmit(t *testing.T) {
	for _, test := range []struct {
		name          string
		networkAccess bool
		change        func(*agentRun)
		status        int
		code          string
	}{
		{"over the time limit", false, func(run *agentRun) { run.request.TimeoutSeconds = 901 }, http.StatusForbidden, "resource_limit_exceeded"},
		{"over the memory limit", false, func(run *agentRun) { run.request.Resources = &ExecutionResources{CPU: 100, MemoryMB: 2049} }, http.StatusForbidden, "resource_limit_exceeded"},
		{"not enabled", false, func(run *agentRun) { run.service.cfg.Execution.RuntimeProfiles.Agent.Enabled = false }, http.StatusBadRequest, "unsupported_runtime_profile"},
		{"a network without a grant", true, func(*agentRun) {}, http.StatusForbidden, "network_access_not_granted"},
		// ES startup refuses such a rule (es/config). The run must be refused
		// even in a configuration that got past it.
		{"a network with a grant", true, func(run *agentRun) {
			grants := *run.service.cfg.AdmissionPolicy.WorkloadGrants
			rule := grants.Rules[0]
			rule.ID, rule.RuntimeProfile = "agent-network", runtimeProfileAgent
			grants.Rules = append(slices.Clone(grants.Rules), rule)
			policy := *run.service.cfg.AdmissionPolicy
			policy.WorkloadGrants = &grants
			run.service.cfg.AdmissionPolicy = &policy
		}, http.StatusForbidden, "network_access_not_granted"},
	} {
		t.Run(test.name, func(t *testing.T) {
			run := newAgentRun(t, test.networkAccess)
			test.change(run)
			_, prepareErr := run.service.Prepare(testCallerContext(), run.request)
			assertAdmissionError(t, prepareErr, test.status, test.code)
			_, submitErr := run.service.Submit(testCallerContext(), run.request)
			if !reflect.DeepEqual(submitErr, prepareErr) {
				t.Fatalf(":submit answers %+v and :prepare %+v", submitErr, prepareErr)
			}
			if len(run.submitted) != 0 {
				t.Fatalf("a refused run reached Nomad: %s", run.submitted)
			}
			assertDirectoryEmpty(t, run.stagingRoot)
		})
	}
}

// The network mode of a run without an identity does not depend on the
// checks before it: the projection itself keeps such a run off the network.
func TestRunWithoutAnIdentityIsNeverProjectedOntoANetwork(t *testing.T) {
	for _, withoutIdentity := range []bool{true, false} {
		plan := newResolvedExecutionPlan(resolvedPlanFacts{
			networkAccess: true,
			authority:     resolvedAuthorityPlan{withoutIdentity: withoutIdentity},
			jobEnvelope:   defaultResolvedJobEnvelope(),
		})
		locator, err := resolveExecutionLocator("run-0123456789abcdef")
		if err != nil {
			t.Fatal(err)
		}
		run := newResolvedRunProjection(plan, hostMaterializationContext{}, grantCaller(testGrantCaller), locator)
		if want := map[bool]string{true: "none", false: "bridge"}[withoutIdentity]; run.networkMode != want {
			t.Errorf("without an identity = %t: network mode %q, want %q", withoutIdentity, run.networkMode, want)
		}
	}
}

// The plan of a run without an identity holds nothing that admission read of
// the workload-zone Vault, so no later step can pass some of it on.
func TestPlanOfARunWithoutAnIdentityHoldsNothingOfTheVault(t *testing.T) {
	run := newAgentRun(t, false)
	resolved, err := run.service.resolveExecutionForSubmit(testCallerContext(), run.request)
	if err != nil {
		t.Fatalf("resolve: %+v", err)
	}
	if want := (resolvedAuthorityPlan{runtimeProfileName: "agent/v1", withoutIdentity: true}); !reflect.DeepEqual(resolved.plan.authority, want) {
		t.Error("the authority plan holds more than the profile's name and that the run has no identity")
	}
	if resolved.plan.runtimeIdentityTmpfsSize != 0 {
		t.Errorf("the plan has a runtime identity folder of %d bytes", resolved.plan.runtimeIdentityTmpfsSize)
	}
	if material := resolved.material.trust; len(material.vaultCACertBytes) > 0 || len(material.workloadTLSBundleBytes) > 0 {
		t.Error("the plan's material holds the workload-zone Vault's certificates")
	}
}

// The private keyed submit path records no agent container and no run
// without an identity, so it must refuse the profile, each of its checks on
// its own.
func TestReliableBindingRefusesTheAgentProfile(t *testing.T) {
	run := newAgentRun(t, false)
	resolved, err := run.service.resolveExecutionForSubmit(testCallerContext(), run.request)
	if err != nil {
		t.Fatalf("resolve: %+v", err)
	}
	if bindingProfileValid(resolved) {
		t.Error("the profile check accepts the agent profile")
	}
	if bindingAuthorityValid(resolved) {
		t.Error("the authority check accepts a run without an identity")
	}
	if bindingJobEnvelopeValid(resolved) {
		t.Error("the envelope check accepts the agent profile")
	}
	for name, want := range map[string]bool{"static-script/default": true, "agent/v1": false, "": false} {
		if _, ok := bindingExpectedJobEnvelope(name); ok != want {
			t.Errorf("the binding expects a job envelope for profile %q = %t, want %t", name, ok, want)
		}
	}

	ordinary := newAgentRun(t, false)
	ordinary.request.Invocation.Annotations = nil
	resolved, err = ordinary.service.resolveExecutionForSubmit(testCallerContext(), ordinary.request)
	if err != nil {
		t.Fatalf("resolve: %+v", err)
	}
	if !bindingProfileValid(resolved) || !bindingAuthorityValid(resolved) || !bindingJobEnvelopeValid(resolved) {
		t.Fatal("the binding refuses a default run")
	}
	withAgentContainer := resolved
	withAgentContainer.plan.jobEnvelope.agentContainer = resolvedAgentContainer{processLimit: 1}
	if bindingJobEnvelopeValid(withAgentContainer) {
		t.Error("the envelope check accepts an agent container on the default profile")
	}
	withoutIdentity := resolved
	withoutIdentity.plan.authority.withoutIdentity = true
	if bindingAuthorityValid(withoutIdentity) {
		t.Error("the authority check accepts a default run without an identity")
	}
}
