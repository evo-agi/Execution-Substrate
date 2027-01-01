package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/es/admission"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/callerauth/callerauthtest"
)

func TestLifecycleHeadersExposeOutcomeEvidenceForLogsAndResult(t *testing.T) {
	service := fakeLifecycleService{
		logsResult: admission.ExecutionLogsResult{
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_task_stdout",
				AccessClass:              "plaintext_stdout",
				ProviderTerminalObserved: boolPtr(true),
				LifecycleProjection:      &admission.LifecycleProjection{Source: "nomad", Revision: "opaque-read-token"},
			},
			Payload: []byte("hello\n"),
		},
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "es_retained_result_store",
				Observation: "retained_result_bundle",
				AccessClass: "opaque_result_bundle",
			},
			WorkloadEnd: "exited",
			Payload:     []byte("bundle"),
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	logsRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(logsRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"))
	if logsRecorder.Code != http.StatusOK {
		t.Fatalf("expected logs 200, got %d body=%s", logsRecorder.Code, logsRecorder.Body.String())
	}
	assertHeader(t, logsRecorder.Result(), "Content-Type", admission.LogsMediaType)
	assertHeader(t, logsRecorder.Result(), headerOutcomeSource, "nomad")
	assertHeader(t, logsRecorder.Result(), headerOutcomeObservation, "nomad_task_stdout")
	assertHeader(t, logsRecorder.Result(), headerOutcomeAccessClass, "plaintext_stdout")
	assertHeader(t, logsRecorder.Result(), headerProviderTerminalObserved, "true")
	assertHeader(t, logsRecorder.Result(), headerLifecycleProjectionSource, "nomad")
	assertHeader(t, logsRecorder.Result(), headerLifecycleProjectionRev, "opaque-read-token")
	if logsRecorder.Body.String() != "hello\n" {
		t.Fatalf("expected logs payload to remain plain text, got %q", logsRecorder.Body.String())
	}

	resultRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(resultRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if resultRecorder.Code != http.StatusOK {
		t.Fatalf("expected result 200, got %d body=%s", resultRecorder.Code, resultRecorder.Body.String())
	}
	assertHeader(t, resultRecorder.Result(), "Content-Type", "application/gzip")
	assertHeader(t, resultRecorder.Result(), headerOutcomeSource, "es_retained_result_store")
	assertHeader(t, resultRecorder.Result(), headerOutcomeObservation, "retained_result_bundle")
	assertHeader(t, resultRecorder.Result(), headerOutcomeAccessClass, "opaque_result_bundle")
	assertHeader(t, resultRecorder.Result(), "Execution-Substrate-Workload-End", "exited")
	if resultRecorder.Body.String() != "bundle" {
		t.Fatalf("expected result payload bytes unchanged, got %q", resultRecorder.Body.String())
	}
}

// Only allow_incomplete=true asks for a log that may have parts missing. A
// request that says it in any other way is refused, so nobody believes to have
// asked for the one kind of log and gets the other. Every log says what it is.
func TestLogsReadAllowIncompleteFromTheQuery(t *testing.T) {
	for _, test := range []struct {
		query      string
		allowed    bool
		refused    bool
		unreadable bool
	}{
		{query: ""},
		{query: "?"},
		{query: "?other=1"},
		{query: "?allow_incomplete=true", allowed: true},
		{query: "?other=1&allow_incomplete=true", allowed: true},
		{query: "?allow_incomplete=%74rue", allowed: true},
		{query: "?allow_incomplete", refused: true},
		{query: "?allow_incomplete=", refused: true},
		{query: "?allow_incomplete=false", refused: true},
		{query: "?allow_incomplete=1", refused: true},
		{query: "?allow_incomplete=TRUE", refused: true},
		{query: "?allow_incomplete=true&allow_incomplete=true", refused: true},
		{query: "?allow_incomplete=true&allow_incomplete=false", refused: true},
		// url.ParseQuery leaves out what it cannot read, and goes on.
		{query: "?allow_incomplete=%ZZ", unreadable: true},
		{query: "?allow_incomplete=false%ZZ", unreadable: true},
		{query: "?allow_incomplete=true&allow_incomplete=%ZZ", unreadable: true},
		{query: "?allow_incomplete=%ZZ&allow_incomplete=true", unreadable: true},
		{query: "?allow_incomplete=true&allow_incomplete=false;x", unreadable: true},
		{query: "?allow_incomplete=true;allow_incomplete=true", unreadable: true},
		{query: "?allow_%ZZ=false&allow_incomplete=true", unreadable: true},
		{query: "?other=%ZZ", unreadable: true},
	} {
		for _, complete := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s complete=%t", test.query, complete), func(t *testing.T) {
				calls, incompleteAllowed := 0, 0
				server := NewServer(fakeLifecycleService{
					logsResult:        admission.ExecutionLogsResult{Complete: complete, Payload: []byte("log")},
					logsCalls:         &calls,
					incompleteAllowed: &incompleteAllowed,
				}, "bootstrap", []string{"operator/local"}, func() bool { return true })
				recorder := httptest.NewRecorder()
				server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"+test.query))
				if test.refused || test.unreadable {
					message := "allow_incomplete must be given once, as allow_incomplete=true, or left out"
					if test.unreadable {
						message = "the query cannot be read: give allow_incomplete=true, or no query"
					}
					if recorder.Code != http.StatusBadRequest || calls != 0 ||
						!strings.Contains(recorder.Body.String(), `"code":"invalid_request"`) ||
						!strings.Contains(recorder.Body.String(), message) {
						t.Fatalf("HTTP %d after %d calls: %s", recorder.Code, calls, recorder.Body.String())
					}
					return
				}
				if recorder.Code != http.StatusOK || recorder.Body.String() != "log" || calls != 1 || (incompleteAllowed == 1) != test.allowed {
					t.Fatalf("HTTP %d, %q, %d calls, %d of them allow an incomplete log", recorder.Code, recorder.Body.String(), calls, incompleteAllowed)
				}
				assertHeader(t, recorder.Result(), "Execution-Substrate-Logs-Complete", strconv.FormatBool(complete))
			})
		}
	}
}

// Only allow_incomplete=true asks for an incomplete result. A
// request that says it in any other way is refused, so nobody believes to have
// asked for the one kind of result and gets the other.
func TestResultReadsAllowIncompleteFromTheQuery(t *testing.T) {
	for _, test := range []struct {
		query      string
		allowed    bool
		refused    bool
		unreadable bool
	}{
		{query: ""},
		{query: "?"},
		{query: "?other=1"},
		{query: "?allow_incomplete=true", allowed: true},
		{query: "?other=1&allow_incomplete=true", allowed: true},
		{query: "?allow_incomplete=%74rue", allowed: true},
		{query: "?allow_incomplete", refused: true},
		{query: "?allow_incomplete=", refused: true},
		{query: "?allow_incomplete=false", refused: true},
		{query: "?allow_incomplete=1", refused: true},
		{query: "?allow_incomplete=TRUE", refused: true},
		{query: "?allow_incomplete=true&allow_incomplete=true", refused: true},
		{query: "?allow_incomplete=true&allow_incomplete=false", refused: true},
		{query: "?allow_incomplete=%ZZ", unreadable: true},
		{query: "?allow_incomplete=true&allow_incomplete=false;x", unreadable: true},
		{query: "?other=%ZZ", unreadable: true},
	} {
		t.Run(test.query, func(t *testing.T) {
			calls, incompleteAllowed := 0, 0
			server := NewServer(fakeLifecycleService{
				resultBundle:      admission.ExecutionResultBundle{MediaType: "application/gzip", WorkloadEnd: "timed_out", Payload: []byte("bundle")},
				resultCalls:       &calls,
				incompleteAllowed: &incompleteAllowed,
			}, "bootstrap", []string{"operator/local"}, func() bool { return true })
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"+test.query))
			if test.refused || test.unreadable {
				message := "allow_incomplete must be given once, as allow_incomplete=true, or left out"
				if test.unreadable {
					message = "the query cannot be read: give allow_incomplete=true, or no query"
				}
				if recorder.Code != http.StatusBadRequest || calls != 0 ||
					!strings.Contains(recorder.Body.String(), `"code":"invalid_request"`) ||
					!strings.Contains(recorder.Body.String(), message) {
					t.Fatalf("HTTP %d after %d calls: %s", recorder.Code, calls, recorder.Body.String())
				}
				return
			}
			if recorder.Code != http.StatusOK || calls != 1 || (incompleteAllowed == 1) != test.allowed {
				t.Fatalf("HTTP %d, %d calls, %d of them allow an incomplete result", recorder.Code, calls, incompleteAllowed)
			}
			assertHeader(t, recorder.Result(), "Execution-Substrate-Workload-End", "timed_out")
		})
	}
}

func TestRetainedResultAuthHandlerDoesNotEmitSuccessBodyOnServiceFailure(t *testing.T) {
	service := fakeLifecycleService{
		resultBundle: admission.ExecutionResultBundle{MediaType: "application/gzip", Payload: []byte("synthetic-unverified-bundle")},
		resultErr:    &admission.Error{Status: http.StatusConflict, Code: "result_unavailable", Message: "execution result bundle is not readable"},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if recorder.Code != http.StatusConflict || strings.Contains(recorder.Body.String(), "synthetic-unverified-bundle") ||
		recorder.Header().Get("Content-Type") == "application/gzip" ||
		recorder.Header().Get(headerOutcomeSource) != "" {
		t.Fatalf("handler emitted result body or headers before service eligibility: status=%d body=%q headers=%v", recorder.Code, recorder.Body.String(), recorder.Header())
	}
}

func TestStatusLogsResultCancelCompatibilityShapesStayUnchanged(t *testing.T) {
	service := fakeLifecycleService{
		statusResult: admission.ExecutionStatusResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "running",
			LifecycleProjection: admission.LifecycleProjection{
				Source:   "nomad",
				Revision: "opaque-c2-read-token",
			},
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "nomad",
				Observation: "nomad_projected_allocation",
				LifecycleProjection: &admission.LifecycleProjection{
					Source:   "nomad",
					Revision: "opaque-c2-read-token",
				},
				ProviderTerminalObserved: boolPtr(false),
			},
		},
		logsResult: admission.ExecutionLogsResult{
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_task_stdout",
				AccessClass:              "plaintext_stdout",
				ProviderTerminalObserved: boolPtr(false),
			},
			Payload: []byte("hello\n"),
		},
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "es_retained_result_store",
				Observation: "retained_result_bundle",
				AccessClass: "opaque_result_bundle",
			},
			Payload: []byte("bundle"),
		},
		cancelResult: admission.ExecutionCancelResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "cancel_requested",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_stop_request_accepted",
				ProviderTerminalObserved: boolPtr(false),
			},
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	statusRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/status"))
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", statusRecorder.Code, statusRecorder.Body.String())
	}
	assertJSONFieldsExactForAPI(t, statusRecorder.Body.Bytes(),
		"success",
		"run_id",
		"status",
		"lifecycle_projection",
		"outcome_evidence",
		"terminal",
	)
	assertTextOmitsAllForAPI(t, statusRecorder.Body.String(),
		`"job_id"`,
		`"allocation_id"`,
		`"task_id"`,
		`"workflow"`,
		`"checkpoint"`,
		`"finalization"`,
		`"write_guard"`,
		`"retained_result_id"`,
	)

	logsRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(logsRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"))
	if logsRecorder.Code != http.StatusOK {
		t.Fatalf("expected logs 200, got %d body=%s", logsRecorder.Code, logsRecorder.Body.String())
	}
	assertHeader(t, logsRecorder.Result(), "Content-Type", admission.LogsMediaType)
	assertHeader(t, logsRecorder.Result(), headerOutcomeSource, "nomad")
	assertHeader(t, logsRecorder.Result(), headerOutcomeObservation, "nomad_task_stdout")
	assertHeader(t, logsRecorder.Result(), headerOutcomeAccessClass, "plaintext_stdout")
	assertHeader(t, logsRecorder.Result(), headerProviderTerminalObserved, "false")
	if logsRecorder.Body.String() != "hello\n" {
		t.Fatalf("expected logs payload unchanged, got %q", logsRecorder.Body.String())
	}

	resultRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(resultRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if resultRecorder.Code != http.StatusOK {
		t.Fatalf("expected result 200, got %d body=%s", resultRecorder.Code, resultRecorder.Body.String())
	}
	assertHeader(t, resultRecorder.Result(), "Content-Type", "application/gzip")
	assertHeader(t, resultRecorder.Result(), headerOutcomeSource, "es_retained_result_store")
	assertHeader(t, resultRecorder.Result(), headerOutcomeObservation, "retained_result_bundle")
	assertHeader(t, resultRecorder.Result(), headerOutcomeAccessClass, "opaque_result_bundle")
	if resultRecorder.Body.String() != "bundle" {
		t.Fatalf("expected result payload bytes unchanged, got %q", resultRecorder.Body.String())
	}

	cancelRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelRecorder, authorizedLifecycleRequest(http.MethodPost, "/v1/executions/run-0123456789abcdef:cancel"))
	if cancelRecorder.Code != http.StatusOK {
		t.Fatalf("expected cancel 200, got %d body=%s", cancelRecorder.Code, cancelRecorder.Body.String())
	}
	assertJSONFieldsExactForAPI(t, cancelRecorder.Body.Bytes(), "success", "run_id", "status", "outcome_evidence")
	assertTextOmitsAllForAPI(t, cancelRecorder.Body.String(),
		`"job_id"`,
		`"allocation_id"`,
		`"task_id"`,
		`"workflow"`,
		`"checkpoint"`,
		`"finalization"`,
		`"write_guard"`,
	)
}

func TestResultRouteCompatibilityReturnsOpaqueGzipWithoutRunControlShape(t *testing.T) {
	opaquePayload := []byte(`{"review":"opaque workload content","checkpoint":"not ES grammar","finalization":"not ES grammar"}`)
	service := fakeLifecycleService{
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "es_retained_result_store",
				Observation: "retained_result_bundle",
				AccessClass: "opaque_result_bundle",
			},
			Payload: opaquePayload,
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected result 200, got %d body=%s", recorder.Code, recorder.Body.String())
	}
	assertHeader(t, recorder.Result(), "Content-Type", "application/gzip")
	assertHeader(t, recorder.Result(), headerOutcomeSource, "es_retained_result_store")
	assertHeader(t, recorder.Result(), headerOutcomeObservation, "retained_result_bundle")
	assertHeader(t, recorder.Result(), headerOutcomeAccessClass, "opaque_result_bundle")
	if string(recorder.Body.Bytes()) != string(opaquePayload) {
		t.Fatalf("expected opaque result bytes unchanged, got %q", recorder.Body.String())
	}

	headers := compactHeaderText(recorder.Result().Header)
	assertTextOmitsAllForAPI(t, headers,
		"review",
		"checkpoint",
		"finalization",
		"approval",
		"intervention",
		"hold",
		"resume",
		"reject",
		"Temporal",
		"workflow",
		"scheduler",
		"credential",
		"token",
		"lease",
	)
}

func TestRetainedResultRouteStaysSeparateFromSubmitStatusLogsAndCancel(t *testing.T) {
	submitCalls := 0
	statusCalls := 0
	logsCalls := 0
	resultCalls := 0
	cancelCalls := 0
	resultPayload := []byte("opaque retained bundle")
	service := fakeLifecycleService{
		submitCalls: &submitCalls,
		statusCalls: &statusCalls,
		logsCalls:   &logsCalls,
		resultCalls: &resultCalls,
		cancelCalls: &cancelCalls,
		logsResult: admission.ExecutionLogsResult{
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_task_stdout",
				AccessClass:              "plaintext_stdout",
				ProviderTerminalObserved: boolPtr(true),
			},
			Payload: []byte("raw log payload\n"),
		},
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "es_retained_result_store",
				Observation: "retained_result_bundle",
				AccessClass: "opaque_result_bundle",
			},
			Payload: resultPayload,
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected result 200, got %d body=%s", recorder.Code, recorder.Body.String())
	}
	if resultCalls != 1 || submitCalls != 0 || statusCalls != 0 || logsCalls != 0 || cancelCalls != 0 {
		t.Fatalf("result route must call only result service, got submit=%d status=%d logs=%d result=%d cancel=%d", submitCalls, statusCalls, logsCalls, resultCalls, cancelCalls)
	}
	assertHeader(t, recorder.Result(), "Content-Type", "application/gzip")
	assertHeader(t, recorder.Result(), headerOutcomeSource, "es_retained_result_store")
	assertHeader(t, recorder.Result(), headerOutcomeObservation, "retained_result_bundle")
	assertHeader(t, recorder.Result(), headerOutcomeAccessClass, "opaque_result_bundle")
	assertHeaderOmitsRunControlCredentialAndBackendAuthority(t, recorder.Result().Header)
	if string(recorder.Body.Bytes()) != string(resultPayload) {
		t.Fatalf("expected retained result bytes, got %q", recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "raw log payload") {
		t.Fatalf("result route must not expose logs payload through result")
	}
}

func TestRetainedResultRouteRejectsPathLikeReferencesBeforeService(t *testing.T) {
	statusCalls, logsCalls, resultCalls, cancelCalls := 0, 0, 0, 0
	service := fakeLifecycleService{
		statusCalls: &statusCalls,
		logsCalls:   &logsCalls,
		resultCalls: &resultCalls,
		cancelCalls: &cancelCalls,
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			Payload:   []byte("bundle"),
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	for _, tt := range []struct{ name, method, target string }{
		{"result path-like", http.MethodGet, "/v1/executions/run-0123456789abcdef/result.tar.gz/result"},
		{"result path-like", http.MethodGet, "/v1/executions/run-0123456789abcdef/retained/run-fedcba9876543210/result"},
		{"result path-like", http.MethodGet, "/v1/executions/run-0123456789abcdef/result/extra"},
		{"GET cancel", http.MethodGet, "/v1/executions/run-1:cancel"},
		{"POST status", http.MethodPost, "/v1/executions/run-1/status"},
		{"POST logs", http.MethodPost, "/v1/executions/run-1/logs"},
		{"POST result", http.MethodPost, "/v1/executions/run-1/result"},
		{"GET unknown action", http.MethodGet, "/v1/executions/run-1/unknown"},
		{"POST empty run id", http.MethodPost, "/v1/executions/:cancel"},
		{"GET path in run id", http.MethodGet, "/v1/executions/run/one/status"},
	} {
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(tt.method, tt.target))
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("expected %s %s (%s) to fail with 404, got %d body=%s", tt.method, tt.target, tt.name, recorder.Code, recorder.Body.String())
		}
	}
	if statusCalls+logsCalls+resultCalls+cancelCalls != 0 {
		t.Fatalf("refused lifecycle requests reached service: status=%d logs=%d result=%d cancel=%d",
			statusCalls, logsCalls, resultCalls, cancelCalls)
	}
}

func TestPublicRuntimeIdentityVaultResponsesExcludeCredentialLeaseAndRawSPIREMaterial(t *testing.T) {
	handoff := &admission.ExecutionAuthorityHandoff{
		AuthorityPath: "workload_identity_endpoint/workload_vault",
		RuntimeProfile: admission.ExecutionAuthorityRuntimeProfile{
			Name: "static-script/default",
		},
		IdentityHandoff: admission.ExecutionAuthorityIdentityHandoff{
			Mode:          "workload_identity_endpoint",
			EndpointEnv:   "EXEC_WORKLOAD_IDENTITY_ENDPOINT",
			EndpointURI:   "unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint",
			JWTSVIDTarget: "workload_vault",
		},
		WorkloadVault: admission.ExecutionAuthorityWorkloadVault{
			AuthMode:    "vault_identity_jwt",
			Address:     "https://vault.internal:8200",
			AuthMount:   "jwt",
			AuthRole:    "service_execution",
			JWTAudience: "vault",
			CACertEnv:   "VAULT_CACERT",
			CACertPath:  "/execution/run/platform/workload-vault-ca.pem",
		},
		RuntimeConfigRefs: admission.ExecutionAuthorityRuntimeConfigRefs{
			WorkloadZoneVaultConfig: admission.ExecutionAuthorityRuntimeConfigRef{
				Digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
		Evidence: admission.ExecutionAuthorityEvidence{
			Source:            "submitted_runtime_spec",
			RuntimeProfile:    "es_selected_runtime_profile",
			IdentityHandoff:   "submitted_runtime_environment",
			WorkloadVault:     "submitted_runtime_environment",
			RuntimeConfigRefs: "submitted_runtime_metadata",
		},
	}
	service := fakeLifecycleService{
		submitResult: admission.SubmitResult{
			Success:          true,
			Submitted:        true,
			RunID:            "run-0123456789abcdef",
			Status:           "submitted",
			AuthorityHandoff: handoff,
		},
		statusResult: admission.ExecutionStatusResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "running",
			LifecycleProjection: admission.LifecycleProjection{
				Source:   "nomad",
				Revision: "opaque-c4-read-token",
			},
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "nomad",
				Observation: "nomad_task_state_projection",
				LifecycleProjection: &admission.LifecycleProjection{
					Source:   "nomad",
					Revision: "opaque-c4-read-token",
				},
				ProviderTerminalObserved: boolPtr(false),
			},
			AuthorityHandoff: handoff,
			Terminal:         false,
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })
	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"},"mode":"async"}`

	submitRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(submitRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:submit", body))
	if submitRecorder.Code != http.StatusAccepted {
		t.Fatalf("expected submit 202, got %d body=%s", submitRecorder.Code, submitRecorder.Body.String())
	}
	assertPublicResponseOmitsCredentialLeaseAndRawSPIRE(t, submitRecorder.Body.String())

	statusRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/status"))
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", statusRecorder.Code, statusRecorder.Body.String())
	}
	assertPublicResponseOmitsCredentialLeaseAndRawSPIRE(t, statusRecorder.Body.String())
}

func TestLifecycleEnvelopesAndHeadersExcludeRunControlAndCredentialFields(t *testing.T) {
	handoff := &admission.ExecutionAuthorityHandoff{
		AuthorityPath: "workload_identity_endpoint/workload_vault",
		RuntimeProfile: admission.ExecutionAuthorityRuntimeProfile{
			Name: "static-script/default",
		},
		IdentityHandoff: admission.ExecutionAuthorityIdentityHandoff{
			Mode:          "workload_identity_endpoint",
			EndpointEnv:   "EXEC_WORKLOAD_IDENTITY_ENDPOINT",
			EndpointURI:   "unix:///run/es-runtime-identity/run-0123456789abcdef/endpoint",
			JWTSVIDTarget: "workload_vault",
		},
		WorkloadVault: admission.ExecutionAuthorityWorkloadVault{
			AuthMode:    "vault_identity_jwt",
			Address:     "https://vault.internal:8200",
			AuthMount:   "jwt",
			AuthRole:    "service_execution",
			JWTAudience: "vault",
		},
		RuntimeConfigRefs: admission.ExecutionAuthorityRuntimeConfigRefs{
			WorkloadZoneVaultConfig: admission.ExecutionAuthorityRuntimeConfigRef{
				Digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
		Evidence: admission.ExecutionAuthorityEvidence{
			Source:            "submitted_runtime_spec",
			RuntimeProfile:    "es_selected_runtime_profile",
			IdentityHandoff:   "submitted_runtime_environment",
			WorkloadVault:     "submitted_runtime_environment",
			RuntimeConfigRefs: "submitted_runtime_metadata",
		},
	}
	logPayload := "raw log payload keeps review/checkpoint/vault_token words as content only\n"
	resultPayload := []byte("raw result bundle bytes keep finalization/private_key words as content only\n")
	service := fakeLifecycleService{
		statusResult: admission.ExecutionStatusResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "running",
			LifecycleProjection: admission.LifecycleProjection{
				Source:   "nomad",
				Revision: "opaque-c5-read-token",
			},
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "nomad",
				Observation: "nomad_task_state_projection",
				LifecycleProjection: &admission.LifecycleProjection{
					Source:   "nomad",
					Revision: "opaque-c5-read-token",
				},
				ProviderTerminalObserved: boolPtr(false),
			},
			AuthorityHandoff: handoff,
		},
		logsResult: admission.ExecutionLogsResult{
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_task_stdout",
				AccessClass:              "plaintext_stdout",
				ProviderTerminalObserved: boolPtr(false),
			},
			Payload: []byte(logPayload),
		},
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "es_retained_result_store",
				Observation: "retained_result_bundle",
				AccessClass: "opaque_result_bundle",
			},
			Payload: resultPayload,
		},
		cancelResult: admission.ExecutionCancelResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "cancel_requested",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_stop_request_accepted",
				ProviderTerminalObserved: boolPtr(false),
			},
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	statusRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/status"))
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", statusRecorder.Code, statusRecorder.Body.String())
	}
	assertJSONFieldsExactForAPI(t, statusRecorder.Body.Bytes(),
		"success",
		"run_id",
		"status",
		"lifecycle_projection",
		"outcome_evidence",
		"authority_handoff",
		"terminal",
	)
	assertEnvelopeOmitsRunControlCredentialAndBackendAuthority(t, statusRecorder.Body.String())

	logsRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(logsRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"))
	if logsRecorder.Code != http.StatusOK {
		t.Fatalf("expected logs 200, got %d body=%s", logsRecorder.Code, logsRecorder.Body.String())
	}
	assertHeader(t, logsRecorder.Result(), "Content-Type", admission.LogsMediaType)
	assertHeader(t, logsRecorder.Result(), headerOutcomeSource, "nomad")
	assertHeader(t, logsRecorder.Result(), headerOutcomeObservation, "nomad_task_stdout")
	assertHeader(t, logsRecorder.Result(), headerOutcomeAccessClass, "plaintext_stdout")
	assertHeader(t, logsRecorder.Result(), headerProviderTerminalObserved, "false")
	assertHeaderOmitsRunControlCredentialAndBackendAuthority(t, logsRecorder.Result().Header)
	if logsRecorder.Body.String() != logPayload {
		t.Fatalf("expected logs payload bytes unchanged, got %q", logsRecorder.Body.String())
	}

	resultRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(resultRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if resultRecorder.Code != http.StatusOK {
		t.Fatalf("expected result 200, got %d body=%s", resultRecorder.Code, resultRecorder.Body.String())
	}
	assertHeader(t, resultRecorder.Result(), "Content-Type", "application/gzip")
	assertHeader(t, resultRecorder.Result(), headerOutcomeSource, "es_retained_result_store")
	assertHeader(t, resultRecorder.Result(), headerOutcomeObservation, "retained_result_bundle")
	assertHeader(t, resultRecorder.Result(), headerOutcomeAccessClass, "opaque_result_bundle")
	assertHeaderOmitsRunControlCredentialAndBackendAuthority(t, resultRecorder.Result().Header)
	if string(resultRecorder.Body.Bytes()) != string(resultPayload) {
		t.Fatalf("expected result payload bytes unchanged, got %q", resultRecorder.Body.String())
	}

	cancelRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelRecorder, authorizedLifecycleRequest(http.MethodPost, "/v1/executions/run-0123456789abcdef:cancel"))
	if cancelRecorder.Code != http.StatusOK {
		t.Fatalf("expected cancel 200, got %d body=%s", cancelRecorder.Code, cancelRecorder.Body.String())
	}
	assertJSONFieldsExactForAPI(t, cancelRecorder.Body.Bytes(), "success", "run_id", "status", "outcome_evidence")
	assertEnvelopeOmitsRunControlCredentialAndBackendAuthority(t, cancelRecorder.Body.String())
}

func TestLifecycleProjectionAuthorityLabelsStaySeparatedAtAPIBoundary(t *testing.T) {
	statusCalls := 0
	logsCalls := 0
	resultCalls := 0
	cancelCalls := 0
	logPayload := "raw log payload with workflow/private_key words remains logs body only\n"
	resultPayload := []byte("opaque retained bundle with checkpoint/vault_token words remains result body only\n")
	service := fakeLifecycleService{
		statusCalls: &statusCalls,
		logsCalls:   &logsCalls,
		resultCalls: &resultCalls,
		cancelCalls: &cancelCalls,
		statusResult: admission.ExecutionStatusResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "running",
			LifecycleProjection: admission.LifecycleProjection{
				Source:   "nomad",
				Revision: "opaque-authority-read-token",
			},
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "nomad",
				Observation: "nomad_task_state_projection",
				LifecycleProjection: &admission.LifecycleProjection{
					Source:   "nomad",
					Revision: "opaque-authority-read-token",
				},
				ProviderTerminalObserved: boolPtr(false),
			},
			Terminal: false,
		},
		logsResult: admission.ExecutionLogsResult{
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_task_stdout",
				AccessClass:              "plaintext_stdout",
				ProviderTerminalObserved: boolPtr(false),
			},
			Payload: []byte(logPayload),
		},
		resultBundle: admission.ExecutionResultBundle{
			MediaType: "application/gzip",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:      "es_retained_result_store",
				Observation: "retained_result_bundle",
				AccessClass: "opaque_result_bundle",
			},
			Payload: resultPayload,
		},
		cancelResult: admission.ExecutionCancelResult{
			Success: true,
			RunID:   "run-0123456789abcdef",
			Status:  "cancel_requested",
			OutcomeEvidence: admission.ExecutionOutcomeEvidence{
				Source:                   "nomad",
				Observation:              "nomad_stop_request_accepted",
				ProviderTerminalObserved: boolPtr(false),
			},
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	statusRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/status"))
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d body=%s", statusRecorder.Code, statusRecorder.Body.String())
	}
	if statusCalls != 1 || logsCalls != 0 || resultCalls != 0 || cancelCalls != 0 {
		t.Fatalf("status route must call only status service, got status=%d logs=%d result=%d cancel=%d", statusCalls, logsCalls, resultCalls, cancelCalls)
	}
	assertJSONFieldsExactForAPI(t, statusRecorder.Body.Bytes(),
		"success",
		"run_id",
		"status",
		"lifecycle_projection",
		"outcome_evidence",
		"terminal",
	)
	var statusPayload admission.ExecutionStatusResult
	if err := json.Unmarshal(statusRecorder.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("decode status payload: %v", err)
	}
	if statusPayload.LifecycleProjection.Source != "nomad" ||
		statusPayload.LifecycleProjection.Revision != "opaque-authority-read-token" ||
		statusPayload.OutcomeEvidence.LifecycleProjection == nil ||
		*statusPayload.OutcomeEvidence.LifecycleProjection != statusPayload.LifecycleProjection {
		t.Fatalf("unexpected lifecycle projection authority labels %+v", statusPayload)
	}
	assertLifecycleAuthorityEnvelopeOmitsForbidden(t, statusRecorder.Body.String())
	assertTextOmitsAllForAPI(t, statusRecorder.Body.String(),
		logPayload,
		string(resultPayload),
		`"retained_result_bundle":`,
		`"raw_logs":`,
		`"result_bundle":`,
	)

	logsRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(logsRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"))
	if logsRecorder.Code != http.StatusOK {
		t.Fatalf("expected logs 200, got %d body=%s", logsRecorder.Code, logsRecorder.Body.String())
	}
	if statusCalls != 1 || logsCalls != 1 || resultCalls != 0 || cancelCalls != 0 {
		t.Fatalf("logs route must call only logs after status, got status=%d logs=%d result=%d cancel=%d", statusCalls, logsCalls, resultCalls, cancelCalls)
	}
	assertHeader(t, logsRecorder.Result(), "Content-Type", admission.LogsMediaType)
	assertHeader(t, logsRecorder.Result(), headerOutcomeSource, "nomad")
	assertHeader(t, logsRecorder.Result(), headerOutcomeObservation, "nomad_task_stdout")
	assertHeader(t, logsRecorder.Result(), headerOutcomeAccessClass, "plaintext_stdout")
	assertLifecycleAuthorityHeaderOmitsForbidden(t, logsRecorder.Result().Header)
	if logsRecorder.Body.String() != logPayload {
		t.Fatalf("expected logs body to remain separate payload content, got %q", logsRecorder.Body.String())
	}
	assertTextOmitsAllForAPI(t, logsRecorder.Body.String(), string(resultPayload))

	resultRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(resultRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/result"))
	if resultRecorder.Code != http.StatusOK {
		t.Fatalf("expected result 200, got %d body=%s", resultRecorder.Code, resultRecorder.Body.String())
	}
	if statusCalls != 1 || logsCalls != 1 || resultCalls != 1 || cancelCalls != 0 {
		t.Fatalf("result route must call only result after status/logs, got status=%d logs=%d result=%d cancel=%d", statusCalls, logsCalls, resultCalls, cancelCalls)
	}
	assertHeader(t, resultRecorder.Result(), "Content-Type", "application/gzip")
	assertHeader(t, resultRecorder.Result(), headerOutcomeSource, "es_retained_result_store")
	assertHeader(t, resultRecorder.Result(), headerOutcomeObservation, "retained_result_bundle")
	assertHeader(t, resultRecorder.Result(), headerOutcomeAccessClass, "opaque_result_bundle")
	assertLifecycleAuthorityHeaderOmitsForbidden(t, resultRecorder.Result().Header)
	if string(resultRecorder.Body.Bytes()) != string(resultPayload) {
		t.Fatalf("expected result body to remain separate opaque payload content, got %q", resultRecorder.Body.String())
	}
	assertTextOmitsAllForAPI(t, resultRecorder.Body.String(), logPayload)

	cancelRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelRecorder, authorizedLifecycleRequest(http.MethodPost, "/v1/executions/run-0123456789abcdef:cancel"))
	if cancelRecorder.Code != http.StatusOK {
		t.Fatalf("expected cancel 200, got %d body=%s", cancelRecorder.Code, cancelRecorder.Body.String())
	}
	if statusCalls != 1 || logsCalls != 1 || resultCalls != 1 || cancelCalls != 1 {
		t.Fatalf("cancel route must call only cancel after status/logs/result, got status=%d logs=%d result=%d cancel=%d", statusCalls, logsCalls, resultCalls, cancelCalls)
	}
	assertJSONFieldsExactForAPI(t, cancelRecorder.Body.Bytes(), "success", "run_id", "status", "outcome_evidence")
	var cancelPayload admission.ExecutionCancelResult
	if err := json.Unmarshal(cancelRecorder.Body.Bytes(), &cancelPayload); err != nil {
		t.Fatalf("decode cancel payload: %v", err)
	}
	if cancelPayload.OutcomeEvidence.Source != "nomad" ||
		cancelPayload.OutcomeEvidence.Observation != "nomad_stop_request_accepted" ||
		cancelPayload.OutcomeEvidence.ProviderTerminalObserved == nil ||
		*cancelPayload.OutcomeEvidence.ProviderTerminalObserved {
		t.Fatalf("unexpected cancel authority labels %+v", cancelPayload)
	}
	assertLifecycleAuthorityEnvelopeOmitsForbidden(t, cancelRecorder.Body.String())
}

func TestProducerContractEndpointRequiresAuthorizedCallerAndReturnsDeclaration(t *testing.T) {
	service := fakeLifecycleService{
		producerContract: admission.ProducerContractDeclaration{
			SchemaVersion: "execution-substrate.producer-contract/v1",
			Service:       "execution",
			GovernedExecution: admission.GovernedExecutionProducerContractDeclaration{
				Contract: "governed-execution-producer/v1",
				Enabled:  true,
			},
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	unauthorizedRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(unauthorizedRecorder, httptest.NewRequest(http.MethodGet, "/v1/executions:contract", nil))
	if unauthorizedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthorized contract probe 401, got %d body=%s", unauthorizedRecorder.Code, unauthorizedRecorder.Body.String())
	}

	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions:contract"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected contract probe 200, got %d body=%s", recorder.Code, recorder.Body.String())
	}

	var payload admission.ProducerContractDeclaration
	if err := json.NewDecoder(recorder.Result().Body).Decode(&payload); err != nil {
		t.Fatalf("decode contract declaration: %v", err)
	}
	if payload.SchemaVersion != "execution-substrate.producer-contract/v1" ||
		payload.GovernedExecution.Contract != "governed-execution-producer/v1" ||
		!payload.GovernedExecution.Enabled {
		t.Fatalf("unexpected contract declaration %+v", payload)
	}
}

// ES is ready only when nothing it would refuse every request for is missing,
// and the answer names each part.
func TestHealthIsReadyOnlyWhenEveryPartIs(t *testing.T) {
	for parts := range 1 << 4 {
		started := parts&1 != 0
		snapshot := admission.HealthSnapshot{
			ArtifactRegistryHealthy: parts&2 != 0,
			TrustModelLoaded:        parts&4 != 0,
			DecisionRecordAvailable: parts&8 != 0,
		}
		either := func(ok bool, yes, no string) string {
			if ok {
				return yes
			}
			return no
		}
		ready := parts == 1<<4-1
		want := fmt.Sprintf(`{"status":"%s","ready":%t,"service":"execution","additional_properties":{"dependencies":{"artifact_registry":"%s"},"readiness":{"server_started":"%s","trust_model":"%s","decision_record":"%s"}}}`+"\n",
			either(ready, "healthy", "unhealthy"), ready,
			either(snapshot.ArtifactRegistryHealthy, "healthy", "unhealthy"),
			either(started, "started", "not_started"),
			either(snapshot.TrustModelLoaded, "loaded", "missing"),
			either(snapshot.DecisionRecordAvailable, "available", "unavailable"))
		server := NewServer(fakeLifecycleService{healthSnapshot: snapshot}, "", nil, func() bool { return started })
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
		if recorder.Code != http.StatusOK || recorder.Body.String() != want {
			t.Errorf("started %t, %+v: %d %s, want %s", started, snapshot, recorder.Code, recorder.Body, want)
		}
	}
}

func TestProducerContractEndpointStaysReadOnlyProducerDeclaration(t *testing.T) {
	healthCalls := 0
	contractCalls := 0
	prepareCalls := 0
	submitCalls := 0
	statusCalls := 0
	logsCalls := 0
	resultCalls := 0
	cancelCalls := 0
	service := fakeLifecycleService{
		healthCalls:           &healthCalls,
		producerContractCalls: &contractCalls,
		prepareCalls:          &prepareCalls,
		submitCalls:           &submitCalls,
		statusCalls:           &statusCalls,
		logsCalls:             &logsCalls,
		resultCalls:           &resultCalls,
		cancelCalls:           &cancelCalls,
		producerContract: admission.ProducerContractDeclaration{
			SchemaVersion: "execution-substrate.producer-contract/v1",
			Service:       "execution",
			GovernedExecution: admission.GovernedExecutionProducerContractDeclaration{
				Contract: "governed-execution-producer/v1",
				Enabled:  true,
				RuntimeProfiles: []admission.ProducerRuntimeProfileDeclaration{
					{Name: "static-script/default", Status: "enabled"},
				},
				OutcomeEvidence: admission.ProducerOutcomeEvidenceDeclaration{
					Required: true,
					StatusJSON: admission.ProducerOutcomeEvidenceSurfaceDeclaration{
						Required: true,
						Carrier:  "json_field",
						Field:    "outcome_evidence",
						Source:   "nomad",
					},
					CancelJSON: admission.ProducerOutcomeEvidenceSurfaceDeclaration{
						Required: true,
						Carrier:  "json_field",
						Field:    "outcome_evidence",
						Source:   "nomad",
					},
					LogsHeaders: admission.ProducerOutcomeEvidenceSurfaceDeclaration{
						Required:    true,
						Carrier:     "http_headers",
						MediaType:   admission.LogsMediaType,
						Source:      "nomad",
						AccessClass: "plaintext_stdout",
					},
					ResultHeaders: admission.ProducerOutcomeEvidenceSurfaceDeclaration{
						Required:    true,
						Carrier:     "http_headers",
						MediaType:   "application/gzip",
						Source:      "es_retained_result_store",
						AccessClass: "opaque_result_bundle",
					},
				},
			},
			NonAuthority: []string{
				"not_service_health",
				"not_submit_readiness",
				"not_artifact_admission_proof",
				"not_run_authority",
				"not_run_existence_proof",
				"not_lifecycle_truth",
				"not_lifecycle_write_coordination",
				"not_credential_truth",
				"not_policy_truth",
				"not_scheduler_api",
			},
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions:contract"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected contract probe 200, got %d body=%s", recorder.Code, recorder.Body.String())
	}
	assertJSONFieldsExactForAPI(t, recorder.Body.Bytes(), "schema_version", "service", "governed_execution", "non_authority")
	if contractCalls != 1 {
		t.Fatalf("expected exactly one producer contract call, got %d", contractCalls)
	}
	for name, calls := range map[string]int{
		"health":  healthCalls,
		"prepare": prepareCalls,
		"submit":  submitCalls,
		"status":  statusCalls,
		"logs":    logsCalls,
		"result":  resultCalls,
		"cancel":  cancelCalls,
	} {
		if calls != 0 {
			t.Fatalf("contract endpoint must not call %s, got %d calls", name, calls)
		}
	}

	body := recorder.Body.String()
	assertTextOmitsAllForAPI(t, body,
		`"ready":`,
		`"health":`,
		`"submit_ready":`,
		`"run_id":`,
		`"status": "running"`,
		`"lifecycle_projection":`,
		`"authority_handoff":`,
		`"nomad_job_id":`,
		`"job_id":`,
		`"allocation_id":`,
		`"task_id":`,
		`"scheduler_id":`,
		`"vault_token":`,
		`"client_token":`,
		`"jwt_svid":`,
		`"x509_svid":`,
		`"private_key":`,
		`"pem_body":`,
		`"raw_cert_body":`,
		`"env":`,
		`"endpoint_secret":`,
		`"raw_payload":`,
		`"raw_logs":`,
		`"support_bundle_payload":`,
		`"proof_payload":`,
		`"host_path":`,
		`"result_path":`,
		`"workflow":`,
		`"checkpoint":`,
		`"finalization":`,
	)
	for _, required := range []string{
		"not_service_health",
		"not_submit_readiness",
		"not_run_existence_proof",
		"not_scheduler_api",
		"static-script/default",
	} {
		if !strings.Contains(body, required) {
			t.Fatalf("expected contract declaration to include %q, got %s", required, body)
		}
	}
}

func TestContractPrepareAndSubmitRemainSeparatedAtAPIBoundary(t *testing.T) {
	contractCalls := 0
	prepareCalls := 0
	submitCalls := 0
	var prepareRequest admission.PrepareRequest
	service := fakeLifecycleService{
		producerContractCalls: &contractCalls,
		prepareCalls:          &prepareCalls,
		submitCalls:           &submitCalls,
		prepareRequestSink:    &prepareRequest,
		producerContract: admission.ProducerContractDeclaration{
			SchemaVersion: "execution-substrate.producer-contract/v1",
			Service:       "execution",
			GovernedExecution: admission.GovernedExecutionProducerContractDeclaration{
				Contract: "governed-execution-producer/v1",
				Enabled:  true,
			},
			NonAuthority: []string{"not_submit_readiness", "not_run_existence_proof"},
		},
		prepareResult: admission.PrepareResult{
			Success: true,
		},
		submitResult: admission.SubmitResult{
			Success:   true,
			Submitted: true,
			RunID:     "run-0123456789abcdef",
			Status:    "submitted",
		},
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	contractRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(contractRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions:contract"))
	if contractRecorder.Code != http.StatusOK {
		t.Fatalf("expected contract 200, got %d body=%s", contractRecorder.Code, contractRecorder.Body.String())
	}
	if contractCalls != 1 || prepareCalls != 0 || submitCalls != 0 {
		t.Fatalf("contract must not imply prepare or submit, got contract=%d prepare=%d submit=%d", contractCalls, prepareCalls, submitCalls)
	}

	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime","annotations":{"execution_substrate.runtime_profile":"requested-profile/v1"}},"mode":"async"}`
	prepareRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(prepareRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:prepare", body))
	if prepareRecorder.Code != http.StatusOK {
		t.Fatalf("expected prepare 200, got %d body=%s", prepareRecorder.Code, prepareRecorder.Body.String())
	}
	if prepareCalls != 1 || submitCalls != 0 {
		t.Fatalf("prepare must not submit, got prepare=%d submit=%d", prepareCalls, submitCalls)
	}
	if prepareRequest.Invocation.Annotations["execution_substrate.runtime_profile"] != "requested-profile/v1" {
		t.Fatalf("prepare must preserve runtime-profile annotation, got %+v", prepareRequest.Invocation.Annotations)
	}
	assertJSONFieldsExactForAPI(t, prepareRecorder.Body.Bytes(), "success")
	assertTextOmitsAllForAPI(t, prepareRecorder.Body.String(),
		`"run_id":`,
		`"submitted":`,
		`"status":`,
		`"authority_handoff":`,
		`"lifecycle_projection":`,
		`"outcome_evidence":`,
		`"retained_result_bundle":`,
		`"nomad_job_id":`,
		`"allocation_id":`,
		`"scheduler_id":`,
		`"workflow":`,
		`"checkpoint":`,
		`"finalization":`,
	)
}

func TestPrepareFailureEnvelopeIsAdmissionBoundaryNotCPRunFailure(t *testing.T) {
	prepareCalls := 0
	submitCalls := 0
	server := NewServer(fakeLifecycleService{
		prepareCalls: &prepareCalls,
		submitCalls:  &submitCalls,
		prepareErr: &admission.Error{
			Status:  http.StatusBadRequest,
			Code:    "unsupported_runtime_profile",
			Message: "unsupported runtime profile",
		},
	}, "bootstrap", []string{"operator/local"}, func() bool { return true })

	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime","annotations":{"execution_substrate.runtime_profile":"unsupported/v1"}},"mode":"async"}`
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:prepare", body))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected prepare runtime profile rejection 400, got %d body=%s", recorder.Code, recorder.Body.String())
	}
	if prepareCalls != 1 || submitCalls != 0 {
		t.Fatalf("prepare failure must not submit, got prepare=%d submit=%d", prepareCalls, submitCalls)
	}
	assertJSONFieldsExactForAPI(t, recorder.Body.Bytes(), "success", "error", "code")
	var payload admission.ErrorResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode prepare failure envelope: %v", err)
	}
	if payload.Success || payload.Code != "unsupported_runtime_profile" {
		t.Fatalf("unexpected prepare failure envelope %+v", payload)
	}
	assertTextOmitsAllForAPI(t, recorder.Body.String(),
		`"run_id":`,
		`"status":`,
		`"terminal":`,
		`"exit_code":`,
		`"submitted":`,
		`"authority_handoff":`,
		`"lifecycle_projection":`,
		`"outcome_evidence":`,
		`"provider_run_id":`,
		`"workflow":`,
		`"checkpoint":`,
		`"finalization":`,
		`"review":`,
		`"approval":`,
		`"nomad_job_id":`,
		`"allocation_id":`,
		`"scheduler_id":`,
		`"vault_token":`,
		`"private_key":`,
		`"raw_payload":`,
		`"raw_logs":`,
	)
}

func TestPrepareRejectsUpstreamAndControlPlaneGrammarFields(t *testing.T) {
	baseInvocation := `"invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"}`
	tests := []struct {
		name string
		body string
	}{
		{
			name: "ARS descriptor tuple",
			body: `{"schema_version":"v1","descriptor_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",` + baseInvocation + `}`,
		},
		{
			name: "ARS manifest tuple",
			body: `{"schema_version":"v1","manifest":{"digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},` + baseInvocation + `}`,
		},
		{
			name: "ARS index support tuple",
			body: `{"schema_version":"v1","index_entry":{"kind":"manifest"},"supporting":[{"name":"manifest"}],` + baseInvocation + `}`,
		},
		{
			name: "AGS publication fields",
			body: `{"schema_version":"v1","publication":{"builder_service":"artifact-governance","policy_decisions":[{"rule":"allow","result":"applied"}]},` + baseInvocation + `}`,
		},
		{
			name: "CP attempt fields",
			body: `{"schema_version":"v1","attempt":{"provider_run_id":"provider-1","workflow_id":"workflow-1"},` + baseInvocation + `}`,
		},
		{
			name: "CP review checkpoint finalization fields",
			body: `{"schema_version":"v1","review":{"state":"pending"},"checkpoint":{"id":"cp-checkpoint"},"finalization":{"state":"pending"},` + baseInvocation + `}`,
		},
		{
			name: "nested payload digest as public invocation grammar",
			body: `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","payload_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prepareCalls := 0
			server := NewServer(fakeLifecycleService{
				prepareCalls: &prepareCalls,
				prepareResult: admission.PrepareResult{
					Success: true,
				},
			}, "bootstrap", []string{"operator/local"}, func() bool { return true })

			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:prepare", tt.body))
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("expected prepare to reject %s grammar with 400, got %d body=%s", tt.name, recorder.Code, recorder.Body.String())
			}
			if prepareCalls != 0 {
				t.Fatalf("prepare service must not receive rejected %s grammar", tt.name)
			}
			var payload admission.ErrorResponse
			if err := json.NewDecoder(recorder.Result().Body).Decode(&payload); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if payload.Success || payload.Error != "invalid request body" || payload.Code != "invalid_request" {
				t.Fatalf("expected invalid_request envelope for rejected public grammar, got %+v", payload)
			}
		})
	}
}

func TestSubmitRejectsControlPlaneRunControlGrammarBeforeServiceCall(t *testing.T) {
	baseInvocation := `"invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"}`
	tests := []struct {
		name string
		body string
	}{
		{
			name: "CP attempt and provider run id",
			body: `{"schema_version":"v1","attempt":{"provider_run_id":"provider-1"},` + baseInvocation + `}`,
		},
		{
			name: "CP review checkpoint finalization intervention",
			body: `{"schema_version":"v1","review":{"state":"pending"},"checkpoint":{"id":"cp-checkpoint"},"finalization":{"state":"pending"},"intervention":{"state":"open"},` + baseInvocation + `}`,
		},
		{
			name: "CP approval hold resume reject",
			body: `{"schema_version":"v1","approval":{"state":"pending"},"hold":{"reason":"review"},"resume":{"by":"operator"},"reject":{"reason":"policy"},` + baseInvocation + `}`,
		},
		{
			name: "Temporal workflow grammar",
			body: `{"schema_version":"v1","temporal":{"workflow_id":"workflow-1"},"workflow":{"revision":"cp-rev"},"workflow_id":"workflow-1",` + baseInvocation + `}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			submitCalls := 0
			server := NewServer(fakeLifecycleService{
				submitCalls: &submitCalls,
				submitResult: admission.SubmitResult{
					Success:   true,
					Submitted: true,
					RunID:     "run-0123456789abcdef",
					Status:    "submitted",
				},
			}, "bootstrap", []string{"operator/local"}, func() bool { return true })

			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:submit", tt.body))
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("expected submit to reject %s grammar with 400, got %d body=%s", tt.name, recorder.Code, recorder.Body.String())
			}
			if submitCalls != 0 {
				t.Fatalf("submit service must not receive rejected %s grammar", tt.name)
			}
			var payload admission.ErrorResponse
			if err := json.NewDecoder(recorder.Result().Body).Decode(&payload); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if payload.Success || payload.Error != "invalid request body" || payload.Code != "invalid_request" {
				t.Fatalf("expected invalid_request envelope for rejected submit grammar, got %+v", payload)
			}
		})
	}
}

func TestExecutionCompatibilityRoutesRemainAvailable(t *testing.T) {
	var prepareRequest admission.PrepareRequest
	var submitRequest admission.PrepareRequest
	service := fakeLifecycleService{
		producerContract: admission.ProducerContractDeclaration{
			SchemaVersion: "execution-substrate.producer-contract/v1",
			Service:       "execution",
			GovernedExecution: admission.GovernedExecutionProducerContractDeclaration{
				Contract: "governed-execution-producer/v1",
				Enabled:  true,
			},
		},
		prepareResult: admission.PrepareResult{
			Success: true,
		},
		submitResult: admission.SubmitResult{
			Success:   true,
			Submitted: true,
			RunID:     "run-0123456789abcdef",
			Status:    "submitted",
		},
		prepareRequestSink: &prepareRequest,
		submitRequestSink:  &submitRequest,
	}
	server := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true })

	contractRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(contractRecorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions:contract"))
	if contractRecorder.Code != http.StatusOK {
		t.Fatalf("expected contract compatibility route 200, got %d body=%s", contractRecorder.Code, contractRecorder.Body.String())
	}

	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime","annotations":{"execution_substrate.runtime_profile":"requested-profile/v1"}},"mode":"async"}`
	prepareRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(prepareRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:prepare", body))
	if prepareRecorder.Code != http.StatusOK {
		t.Fatalf("expected prepare compatibility route 200, got %d body=%s", prepareRecorder.Code, prepareRecorder.Body.String())
	}
	var preparePayload admission.PrepareResult
	if err := json.NewDecoder(prepareRecorder.Result().Body).Decode(&preparePayload); err != nil {
		t.Fatalf("decode prepare payload: %v", err)
	}
	if !preparePayload.Success {
		t.Fatalf("expected prepare success payload, got %+v", preparePayload)
	}
	if prepareRequest.Invocation.Annotations["execution_substrate.runtime_profile"] != "requested-profile/v1" {
		t.Fatalf("expected runtime profile annotation to remain accepted by decode boundary, got %+v", prepareRequest.Invocation.Annotations)
	}

	submitRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(submitRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:submit", body))
	if submitRecorder.Code != http.StatusAccepted {
		t.Fatalf("expected submit compatibility route 202, got %d body=%s", submitRecorder.Code, submitRecorder.Body.String())
	}
	var submitPayload admission.SubmitResult
	if err := json.NewDecoder(submitRecorder.Result().Body).Decode(&submitPayload); err != nil {
		t.Fatalf("decode submit payload: %v", err)
	}
	if !submitPayload.Success || !submitPayload.Submitted || submitPayload.Status != "submitted" {
		t.Fatalf("expected bounded submit compatibility receipt, got %+v", submitPayload)
	}
	if submitRequest.Invocation.Annotations["execution_substrate.runtime_profile"] != "requested-profile/v1" {
		t.Fatalf("expected runtime profile annotation to remain accepted by submit decode boundary, got %+v", submitRequest.Invocation.Annotations)
	}
}

func TestAdmissionPolicyPrepareAndSubmitErrorsUseRedactedEnvelope(t *testing.T) {
	rawFixture := apiPolicyFixtureText()
	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"},"mode":"async"}`
	policyErr := &admission.Error{
		Status:  http.StatusForbidden,
		Code:    "destructive_shell_command_denied",
		Message: "destructive shell command denied by admission policy",
	}
	server := NewServer(fakeLifecycleService{
		prepareErr: policyErr,
		submitErr:  policyErr,
	}, "bootstrap", []string{"operator/local"}, func() bool { return true })

	prepareRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(prepareRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:prepare", body))
	if prepareRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected prepare policy denial 403, got %d", prepareRecorder.Code)
	}
	assertJSONFieldsExactForAPI(t, prepareRecorder.Body.Bytes(), "success", "error", "code")
	assertPolicyErrorEnvelopeForAPI(t, prepareRecorder.Body.String(), rawFixture)

	submitRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(submitRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:submit", body))
	if submitRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected submit policy denial 403, got %d", submitRecorder.Code)
	}
	assertJSONFieldsExactForAPI(t, submitRecorder.Body.Bytes(), "success", "error", "code")
	assertPolicyErrorEnvelopeForAPI(t, submitRecorder.Body.String(), rawFixture)
}

func TestConfiguredAdmissionPolicyPrepareAndSubmitErrorsUseRedactedEnvelope(t *testing.T) {
	rawFixture := apiConfiguredPolicyFixtureText()
	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime"},"mode":"async"}`
	policyErr := &admission.Error{
		Status:  http.StatusForbidden,
		Code:    "configured_static_script_content_denied",
		Message: "static script content denied by admission policy",
	}
	server := NewServer(fakeLifecycleService{
		prepareErr: policyErr,
		submitErr:  policyErr,
	}, "bootstrap", []string{"operator/local"}, func() bool { return true })

	prepareRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(prepareRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:prepare", body))
	if prepareRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected prepare configured policy denial 403, got %d", prepareRecorder.Code)
	}
	assertJSONFieldsExactForAPI(t, prepareRecorder.Body.Bytes(), "success", "error", "code")
	assertConfiguredPolicyErrorEnvelopeForAPI(t, prepareRecorder.Body.String(), rawFixture)

	submitRecorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(submitRecorder, authorizedLifecycleRequestWithBody(http.MethodPost, "/v1/executions:submit", body))
	if submitRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected submit configured policy denial 403, got %d", submitRecorder.Code)
	}
	assertJSONFieldsExactForAPI(t, submitRecorder.Body.Bytes(), "success", "error", "code")
	assertConfiguredPolicyErrorEnvelopeForAPI(t, submitRecorder.Body.String(), rawFixture)
}

func TestExecutionCallerAuthorizationMatchesExactOrSubpathOnly(t *testing.T) {
	server := NewServer(fakeLifecycleService{}, "bootstrap", []string{"service/release-bot"}, func() bool { return true })

	tests := []struct {
		name       string
		callerPath string
		wantStatus int
	}{
		{name: "exact match", callerPath: "service/release-bot", wantStatus: http.StatusOK},
		{name: "subpath match", callerPath: "service/release-bot/provider", wantStatus: http.StatusOK},
		{name: "same prefix text without path boundary", callerPath: "service/release-bot-evil", wantStatus: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, lifecycleRequestWithCaller(http.MethodGet, "/v1/executions:contract", tt.callerPath))
			if recorder.Code != tt.wantStatus {
				t.Fatalf("expected status %d, got %d body=%s", tt.wantStatus, recorder.Code, recorder.Body.String())
			}
		})
	}
}

// Both :prepare and :submit hand admission the caller that the request's
// connection authenticated, the one workload grants match on (contracts.md,
// section 5B): the caller's own SPIFFE ID, not the allowlist entry that
// admitted it, and never a caller named in the body, a header or the
// request's TLS state.
func TestPrepareAndSubmitHandAdmissionTheCallerOfTheConnection(t *testing.T) {
	const otherCaller = "spiffe://execution.internal/service/release-bot"
	body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","derivation_spec_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","output_id":"runtime","annotations":{"caller":"` + otherCaller + `","caller_principal":"` + otherCaller + `","zz_caller":"` + otherCaller + `"}},"mode":"async"}`
	for _, route := range []string{"prepare", "submit"} {
		for _, callerPath := range []string{"operator/local", "operator/local/x", "operator/local/x/y"} {
			t.Run(route+" as "+callerPath, func(t *testing.T) {
				var captured context.Context
				service := fakeLifecycleService{
					prepareResult: admission.PrepareResult{Success: true},
					submitResult:  admission.SubmitResult{Success: true, Submitted: true, RunID: "run-0123456789abcdef", Status: "submitted"},
				}
				if route == "prepare" {
					service.prepareContextSink = &captured
				} else {
					service.submitContextSink = &captured
				}
				server := NewServer(service, "bootstrap", []string{"operator/local", "service/release-bot"}, func() bool { return true })
				request := lifecycleRequestWithCallerAndBody(http.MethodPost, "/v1/executions:"+route, callerPath, body)
				for _, header := range []string{"X-Caller", "X-Caller-Principal", "X-Forwarded-Client-Cert", "X-SPIFFE-ID"} {
					request.Header.Set(header, otherCaller)
				}
				request.TLS = callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, otherCaller))
				recorder := httptest.NewRecorder()
				server.Handler().ServeHTTP(recorder, request)
				wantStatus := http.StatusOK
				if route == "submit" {
					wantStatus = http.StatusAccepted
				}
				if recorder.Code != wantStatus {
					t.Fatalf("%s: status %d, body %s", route, recorder.Code, recorder.Body.String())
				}
				if captured == nil {
					t.Fatalf("%s: the service was not called", route)
				}
				want := "spiffe://execution.internal/" + callerPath
				if got := admission.AuthenticatedCallerPrincipal(captured); got != want {
					t.Fatalf("%s: admission got caller %q, want the connection's caller %q", route, got, want)
				}
			})
		}
	}
}

// The four lifecycle routes hand admission the caller that the request's
// connection authenticated, which admission compares with the run's
// submitter (contracts.md, section 4, run submitter): the connection's own
// SPIFFE ID, never a caller named in a header or the request's TLS state.
// A request the API refuses reaches no route.
func TestLifecycleRoutesHandAdmissionTheCallerOfTheConnection(t *testing.T) {
	const otherCaller = "spiffe://execution.internal/service/release-bot"
	routes := []struct{ name, method, target string }{
		{"status", http.MethodGet, "/v1/executions/run-0123456789abcdef/status"},
		{"logs", http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"},
		{"result", http.MethodGet, "/v1/executions/run-0123456789abcdef/result"},
		{"cancel", http.MethodPost, "/v1/executions/run-0123456789abcdef:cancel"},
	}
	for _, route := range routes {
		for _, callerPath := range []string{"operator/local", "operator/local/x"} {
			t.Run(route.name+" as "+callerPath, func(t *testing.T) {
				var captured context.Context
				service := fakeLifecycleService{
					statusResult:         admission.ExecutionStatusResult{Success: true, RunID: "run-0123456789abcdef", Status: "submitted"},
					resultBundle:         admission.ExecutionResultBundle{MediaType: "application/gzip", Payload: []byte("bundle")},
					cancelResult:         admission.ExecutionCancelResult{Success: true, RunID: "run-0123456789abcdef", Status: "cancel_requested"},
					lifecycleContextSink: &captured,
				}
				server := NewServer(service, "bootstrap", []string{"operator/local", "service/release-bot"}, func() bool { return true })
				request := lifecycleRequestWithCaller(route.method, route.target, callerPath)
				for _, header := range []string{"X-Caller", "X-Caller-Principal", "X-Forwarded-Client-Cert", "X-SPIFFE-ID"} {
					request.Header.Set(header, otherCaller)
				}
				recorder := httptest.NewRecorder()
				server.Handler().ServeHTTP(recorder, request)
				if captured == nil {
					t.Fatalf("%s: the service was not called: status %d, body %s", route.name, recorder.Code, recorder.Body.String())
				}
				want := "spiffe://execution.internal/" + callerPath
				if got := admission.AuthenticatedCallerPrincipal(captured); got != want {
					t.Fatalf("%s: admission got caller %q, want the connection's caller %q", route.name, got, want)
				}
			})
		}
		t.Run(route.name+" refused", func(t *testing.T) {
			var captured context.Context
			server := NewServer(fakeLifecycleService{lifecycleContextSink: &captured}, "bootstrap", []string{"operator/local"}, func() bool { return true })
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, lifecycleRequestWithCaller(route.method, route.target, "service/release-bot"))
			if recorder.Code != http.StatusForbidden || captured != nil {
				t.Fatalf("%s: a caller outside the allowlist got status %d and reached the service: %t", route.name, recorder.Code, captured != nil)
			}
		})
	}
}

func TestHealthReportsReadinessFromStartedTrustAndRegistry(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	healthy := admission.HealthSnapshot{TrustModelLoaded: true, ArtifactRegistryHealthy: true, DecisionRecordAvailable: true}
	for _, tt := range []struct {
		name, wantStatus, wantStarted, wantTrust, wantRegistry string
		isStarted                                              func() bool
		snapshot                                               admission.HealthSnapshot
		wantReady                                              bool
	}{
		{"ready", "healthy", "started", "loaded", "healthy", yes, healthy, true},
		{"not started", "unhealthy", "not_started", "loaded", "healthy", no, healthy, false},
		{"trust missing", "unhealthy", "started", "missing", "healthy", yes, admission.HealthSnapshot{ArtifactRegistryHealthy: true, DecisionRecordAvailable: true}, false},
		{"registry unhealthy", "unhealthy", "started", "loaded", "unhealthy", yes, admission.HealthSnapshot{TrustModelLoaded: true, DecisionRecordAvailable: true}, false},
		{"no starter probe", "unhealthy", "not_started", "loaded", "healthy", nil, healthy, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			NewServer(fakeLifecycleService{healthSnapshot: tt.snapshot}, "bootstrap", []string{"operator/local"}, tt.isStarted).Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/health"))
			if recorder.Code != http.StatusOK {
				t.Fatalf("health answered %d, want 200 even when not ready: %s", recorder.Code, recorder.Body.String())
			}
			var got map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode health answer %q: %v", recorder.Body.String(), err)
			}
			want := map[string]any{
				"status": tt.wantStatus, "ready": tt.wantReady, "service": "execution",
				"additional_properties": map[string]any{
					"dependencies": map[string]any{"artifact_registry": tt.wantRegistry},
					"readiness":    map[string]any{"server_started": tt.wantStarted, "trust_model": tt.wantTrust, "decision_record": "available"},
				},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("health answer = %s, want %v", recorder.Body.String(), want)
			}
		})
	}
}

func TestNewServerCopiesAllowedCallerPathPrefixes(t *testing.T) {
	prefixes := make([]string, 1, 2)
	prefixes[0] = "operator/local"
	server := NewServer(fakeLifecycleService{}, "bootstrap-ca", prefixes, func() bool { return true })
	prefixes[0] = "service/release-bot"
	prefixes = append(prefixes, "service/release-bot/provider")
	for _, tc := range []struct {
		caller string
		want   int
	}{
		{"operator/local", http.StatusOK},
		{"service/release-bot", http.StatusForbidden},
		{"service/release-bot/provider", http.StatusForbidden},
	} {
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, lifecycleRequestWithCaller(http.MethodGet, "/v1/executions:contract", tc.caller))
		if recorder.Code != tc.want {
			t.Fatalf("caller %q answered %d %q, want %d", tc.caller, recorder.Code, recorder.Body.String(), tc.want)
		}
	}
}

func TestNewServerCopiesNamespaceIssuerList(t *testing.T) {
	credential := callerauthtest.IssueCredential(t, callerauthtest.RuntimeIssuer, callerauthtest.LeafProfile{}, callerauthtest.SPIFFEID("operator/local"))
	sum := sha256.Sum256(credential.CA.Raw)
	digest := hex.EncodeToString(sum[:])
	bound, err := callerauth.ParseNamespaceIssuer("operator", digest)
	if err != nil {
		t.Fatal(err)
	}
	other, err := callerauth.ParseNamespaceIssuer("service", digest)
	if err != nil {
		t.Fatal(err)
	}
	issuers := make([]callerauth.NamespaceIssuer, 1, 2)
	issuers[0] = bound
	server := NewServer(fakeLifecycleService{}, "bootstrap-ca", []string{"operator/local"}, func() bool { return true }, issuers...)
	issuers[0] = other
	issuers = append(issuers, other)
	response := callerauthtest.ServeConnection(t, server.Handler(), http.MethodGet, "/v1/executions:contract", "", credential)
	if response.Code != http.StatusOK {
		t.Fatalf("caller under the copied namespace issuer got %d %q, want 200", response.Code, response.Body.String())
	}
}

func TestNewServerUsesLiveServiceAndStartedProbe(t *testing.T) {
	started := false
	service := &fakeLifecycleService{healthSnapshot: admission.HealthSnapshot{TrustModelLoaded: true, ArtifactRegistryHealthy: true, DecisionRecordAvailable: true}}
	server := NewServer(service, "bootstrap-ca", []string{"operator/local"}, func() bool { return started })
	health := func() (string, bool) {
		t.Helper()
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
		var got HealthResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode health answer %q: %v", recorder.Body.String(), err)
		}
		return got.Status, got.Ready
	}
	if status, ready := health(); status != "unhealthy" || ready {
		t.Fatalf("health before start = %q %t, want unhealthy false", status, ready)
	}
	started = true
	if status, ready := health(); status != "healthy" || !ready {
		t.Fatalf("health after start = %q %t, want healthy true", status, ready)
	}
	service.healthSnapshot = admission.HealthSnapshot{TrustModelLoaded: true, DecisionRecordAvailable: true}
	if status, ready := health(); status != "unhealthy" || ready {
		t.Fatalf("health after service change = %q %t, want unhealthy false", status, ready)
	}
}

func TestLifecycleServiceErrorsUseAdmissionEnvelopeWithoutPayloadOrEvidenceHeaders(t *testing.T) {
	tests := []struct {
		name, method, target string
		err                  *admission.Error
	}{
		{"status", http.MethodGet, "/v1/executions/run-0123456789abcdef/status", &admission.Error{Status: http.StatusConflict, Code: "status_unavailable", Message: "status is unavailable"}},
		{"logs", http.MethodGet, "/v1/executions/run-0123456789abcdef/logs", &admission.Error{Status: http.StatusGone, Code: "logs_unavailable", Message: "logs are unavailable"}},
		{"result", http.MethodGet, "/v1/executions/run-0123456789abcdef/result", &admission.Error{Status: http.StatusPreconditionFailed, Code: "result_unavailable", Message: "result is unavailable"}},
		{"cancel", http.MethodPost, "/v1/executions/run-0123456789abcdef:cancel", &admission.Error{Status: http.StatusUnprocessableEntity, Code: "cancel_unavailable", Message: "cancel is unavailable"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := fakeLifecycleService{
				statusErr: tt.err, logsErr: tt.err, resultErr: tt.err, cancelErr: tt.err,
				statusResult: admission.ExecutionStatusResult{Success: true, RunID: "status payload must not appear", Status: "running"},
				logsResult:   admission.ExecutionLogsResult{OutcomeEvidence: admission.ExecutionOutcomeEvidence{Source: "nomad", Observation: "nomad_task_stdout"}, Payload: []byte("logs payload must not appear")},
				resultBundle: admission.ExecutionResultBundle{MediaType: "application/gzip", OutcomeEvidence: admission.ExecutionOutcomeEvidence{Source: "es_retained_result_store"}, Payload: []byte("result payload must not appear")},
				cancelResult: admission.ExecutionCancelResult{Success: true, RunID: "cancel payload must not appear", Status: "cancel_requested"},
			}
			recorder := httptest.NewRecorder()
			NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler().ServeHTTP(recorder, authorizedLifecycleRequest(tt.method, tt.target))
			if recorder.Code != tt.err.Status || recorder.Result().Header.Get("Content-Type") != "application/json" {
				t.Fatalf("%s answered %d %q, want %d application/json", tt.name, recorder.Code, recorder.Body.String(), tt.err.Status)
			}
			var payload map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode %s error envelope %q: %v", tt.name, recorder.Body.String(), err)
			}
			want := map[string]any{"success": false, "error": tt.err.Message, "code": tt.err.Code}
			if !reflect.DeepEqual(payload, want) {
				t.Fatalf("%s error envelope = %s, want %v", tt.name, recorder.Body.String(), want)
			}
			for _, key := range []string{headerOutcomeSource, headerOutcomeObservation, headerOutcomeAccessClass, headerProviderTerminalObserved, headerLifecycleProjectionSource, headerLifecycleProjectionRev} {
				if _, ok := recorder.Result().Header[http.CanonicalHeaderKey(key)]; ok {
					t.Fatalf("%s error wrote outcome header %s", tt.name, key)
				}
			}
		})
	}
}

func TestOutcomeEvidenceHeadersOmitBlankValuesAndNilPointers(t *testing.T) {
	service := fakeLifecycleService{logsResult: admission.ExecutionLogsResult{
		OutcomeEvidence: admission.ExecutionOutcomeEvidence{Source: "   ", Observation: "\t", AccessClass: " ", LifecycleProjection: &admission.LifecycleProjection{Source: " ", Revision: "\n"}},
		Payload:         []byte("hello\n"),
	}}
	recorder := httptest.NewRecorder()
	NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler().ServeHTTP(recorder, authorizedLifecycleRequest(http.MethodGet, "/v1/executions/run-0123456789abcdef/logs"))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "hello\n" {
		t.Fatalf("logs answered %d %q", recorder.Code, recorder.Body.String())
	}
	for _, key := range []string{headerOutcomeSource, headerOutcomeObservation, headerOutcomeAccessClass, headerProviderTerminalObserved, headerLifecycleProjectionSource, headerLifecycleProjectionRev} {
		if _, ok := recorder.Result().Header[http.CanonicalHeaderKey(key)]; ok {
			t.Fatalf("blank outcome field wrote header %s=%q", key, recorder.Result().Header.Get(key))
		}
	}
}

type fakeLifecycleService struct {
	// refusals receives each refusal the server hands RefuseRequest, and
	// refuseWith, when set, answers in its place.
	refusals              *[]fakeRefusal
	refuseWith            *admission.Error
	logsResult            admission.ExecutionLogsResult
	resultBundle          admission.ExecutionResultBundle
	resultErr             *admission.Error
	statusErr             *admission.Error
	logsErr               *admission.Error
	cancelErr             *admission.Error
	statusResult          admission.ExecutionStatusResult
	cancelResult          admission.ExecutionCancelResult
	producerContract      admission.ProducerContractDeclaration
	prepareResult         admission.PrepareResult
	submitResult          admission.SubmitResult
	prepareErr            *admission.Error
	submitErr             *admission.Error
	healthSnapshot        admission.HealthSnapshot
	prepareRequestSink    *admission.PrepareRequest
	submitRequestSink     *admission.PrepareRequest
	prepareContextSink    *context.Context
	submitContextSink     *context.Context
	lifecycleContextSink  *context.Context
	healthCalls           *int
	producerContractCalls *int
	prepareCalls          *int
	submitCalls           *int
	statusCalls           *int
	logsCalls             *int
	incompleteAllowed     *int
	resultCalls           *int
	cancelCalls           *int
}

func (f fakeLifecycleService) Health(context.Context) admission.HealthSnapshot {
	if f.healthCalls != nil {
		*f.healthCalls = *f.healthCalls + 1
	}
	return f.healthSnapshot
}

func (f fakeLifecycleService) ProducerContract(context.Context) admission.ProducerContractDeclaration {
	if f.producerContractCalls != nil {
		*f.producerContractCalls = *f.producerContractCalls + 1
	}
	return f.producerContract
}

func (f fakeLifecycleService) Prepare(ctx context.Context, request admission.PrepareRequest) (admission.PrepareResult, *admission.Error) {
	if f.prepareContextSink != nil {
		*f.prepareContextSink = ctx
	}
	if f.prepareCalls != nil {
		*f.prepareCalls = *f.prepareCalls + 1
	}
	if f.prepareRequestSink != nil {
		*f.prepareRequestSink = request
	}
	if f.prepareErr != nil {
		return f.prepareResult, f.prepareErr
	}
	return f.prepareResult, nil
}

func (f fakeLifecycleService) Submit(ctx context.Context, request admission.PrepareRequest) (admission.SubmitResult, *admission.Error) {
	if f.submitContextSink != nil {
		*f.submitContextSink = ctx
	}
	if f.submitCalls != nil {
		*f.submitCalls = *f.submitCalls + 1
	}
	if f.submitRequestSink != nil {
		*f.submitRequestSink = request
	}
	if f.submitErr != nil {
		return f.submitResult, f.submitErr
	}
	return f.submitResult, nil
}

type fakeRefusal struct {
	ctx       context.Context
	operation string
	refusal   admission.Error
}

func (f fakeLifecycleService) RefuseRequest(ctx context.Context, operation string, refusal *admission.Error) *admission.Error {
	if f.refusals != nil {
		*f.refusals = append(*f.refusals, fakeRefusal{ctx, operation, *refusal})
	}
	if f.refuseWith != nil {
		return f.refuseWith
	}
	return refusal
}

func (f fakeLifecycleService) Status(ctx context.Context, _ string) (admission.ExecutionStatusResult, *admission.Error) {
	if f.lifecycleContextSink != nil {
		*f.lifecycleContextSink = ctx
	}
	if f.statusCalls != nil {
		*f.statusCalls = *f.statusCalls + 1
	}
	if f.statusErr != nil {
		return f.statusResult, f.statusErr
	}
	return f.statusResult, nil
}

func (f fakeLifecycleService) Logs(ctx context.Context, _ string) (admission.ExecutionLogsResult, *admission.Error) {
	if f.lifecycleContextSink != nil {
		*f.lifecycleContextSink = ctx
	}
	if f.logsCalls != nil {
		*f.logsCalls = *f.logsCalls + 1
	}
	if f.logsErr != nil {
		return f.logsResult, f.logsErr
	}
	return f.logsResult, nil
}

func (f fakeLifecycleService) LogsAllowingIncomplete(ctx context.Context, runID string) (admission.ExecutionLogsResult, *admission.Error) {
	if f.incompleteAllowed != nil {
		*f.incompleteAllowed = *f.incompleteAllowed + 1
	}
	return f.Logs(ctx, runID)
}

func (f fakeLifecycleService) Result(ctx context.Context, _ string) (admission.ExecutionResultBundle, *admission.Error) {
	if f.lifecycleContextSink != nil {
		*f.lifecycleContextSink = ctx
	}
	if f.resultCalls != nil {
		*f.resultCalls = *f.resultCalls + 1
	}
	return f.resultBundle, f.resultErr
}

func (f fakeLifecycleService) ResultAllowingIncomplete(ctx context.Context, runID string) (admission.ExecutionResultBundle, *admission.Error) {
	if f.incompleteAllowed != nil {
		*f.incompleteAllowed = *f.incompleteAllowed + 1
	}
	return f.Result(ctx, runID)
}

func (f fakeLifecycleService) Cancel(ctx context.Context, _ string) (admission.ExecutionCancelResult, *admission.Error) {
	if f.lifecycleContextSink != nil {
		*f.lifecycleContextSink = ctx
	}
	if f.cancelCalls != nil {
		*f.cancelCalls = *f.cancelCalls + 1
	}
	if f.cancelErr != nil {
		return f.cancelResult, f.cancelErr
	}
	return f.cancelResult, nil
}

func authorizedLifecycleRequest(method string, target string) *http.Request {
	return lifecycleRequestWithCaller(method, target, "operator/local")
}

func authorizedLifecycleRequestWithBody(method string, target string, body string) *http.Request {
	return lifecycleRequestWithCallerAndBody(method, target, "operator/local", body)
}

func lifecycleRequestWithCaller(method string, target string, callerPath string) *http.Request {
	return lifecycleRequestWithCallerAndBody(method, target, callerPath, "")
}

// lifecycleRequestWithCallerAndBody returns a request that arrived on a TLS
// connection whose client presented a verified certificate naming callerPath,
// as ES's server hands it to the handler: the connection, accepted through
// callerauth.NewListener, is in the request's context, where callerauth's
// ConnContext hook keeps it, and the request carries no TLS state.
func lifecycleRequestWithCallerAndBody(method string, target string, callerPath string, body string) *http.Request {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	credential, err := callerauthtest.IssueCredentialOrError(callerauthtest.RuntimeIssuer, callerauthtest.LeafProfile{}, callerauthtest.SPIFFEID(callerPath))
	if err != nil {
		panic(fmt.Sprintf("caller %q: %v", callerPath, err))
	}
	ctx, err := callerauthtest.ConnectionContext(request.Context(), credential)
	if err != nil {
		panic(fmt.Sprintf("caller %q: %v", callerPath, err))
	}
	return request.WithContext(ctx)
}

func assertHeader(t *testing.T, response *http.Response, key string, want string) {
	t.Helper()

	if got := response.Header.Get(key); got != want {
		t.Fatalf("expected header %s=%q, got %q", key, want, got)
	}
}

func assertJSONFieldsExactForAPI(t *testing.T, data []byte, want ...string) {
	t.Helper()

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("decode json payload: %v", err)
	}
	if len(fields) != len(want) {
		t.Fatalf("expected JSON fields %v, got %s", want, string(data))
	}
	for _, field := range want {
		if _, ok := fields[field]; !ok {
			t.Fatalf("expected JSON field %q in %s", field, string(data))
		}
	}
}

func assertTextOmitsAllForAPI(t *testing.T, text string, forbidden ...string) {
	t.Helper()

	for _, item := range forbidden {
		if strings.Contains(text, item) {
			t.Fatalf("expected text to omit %q, got %s", item, text)
		}
	}
}

func assertPolicyErrorEnvelopeForAPI(t *testing.T, body string, rawFixture string) {
	t.Helper()

	var payload admission.ErrorResponse
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("decode policy error envelope: %v", err)
	}
	if payload.Success || payload.Error != "destructive shell command denied by admission policy" || payload.Code != "destructive_shell_command_denied" {
		t.Fatalf("unexpected policy error envelope success=%t code=%q message=%q", payload.Success, payload.Code, payload.Error)
	}
	if strings.Contains(body, rawFixture) {
		t.Fatal("expected policy error envelope to omit raw policy fixture content")
	}
	assertTextOmitsAllForAPI(t, body,
		`"policy_id"`,
		`"matched"`,
		`"prompt"`,
		`"workspace"`,
		`"model_output"`,
		`"logs"`,
		`"result_bundle"`,
		`"support_bundle"`,
	)
}

func assertConfiguredPolicyErrorEnvelopeForAPI(t *testing.T, body string, rawFixture string) {
	t.Helper()

	var payload admission.ErrorResponse
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("decode configured policy error envelope: %v", err)
	}
	if payload.Success || payload.Error != "static script content denied by admission policy" || payload.Code != "configured_static_script_content_denied" {
		t.Fatalf("unexpected configured policy error envelope success=%t code=%q message=%q", payload.Success, payload.Code, payload.Error)
	}
	if strings.Contains(body, rawFixture) {
		t.Fatal("expected configured policy error envelope to omit configured literal content")
	}
	assertTextOmitsAllForAPI(t, body,
		`"policy_id"`,
		`"matched"`,
		`"prompt"`,
		`"workspace"`,
		`"model_output"`,
		`"logs"`,
		`"result_bundle"`,
		`"support_bundle"`,
	)
}

func apiPolicyFixtureText() string {
	return strings.Join([]string{
		"#!/bin/sh",
		strings.Join([]string{"r", "m"}, ""),
		"-rf",
		"/",
		"# inert API redaction fixture; never executed",
	}, "\n")
}

func apiConfiguredPolicyFixtureText() string {
	return "ES_DEMO_LITERAL_MARKER"
}

func compactHeaderText(header http.Header) string {
	parts := make([]string, 0, len(header))
	for key, values := range header {
		parts = append(parts, key)
		parts = append(parts, values...)
	}
	return strings.Join(parts, " ")
}

func boolPtr(value bool) *bool {
	return &value
}

func assertPublicResponseOmitsCredentialLeaseAndRawSPIRE(t *testing.T, text string) {
	t.Helper()

	for _, field := range []string{
		"vault_token",
		"client_token",
		"root_token",
		"unseal_key",
		"jwt_svid",
		"x509_svid",
		"private_key",
		"api_key",
		"proof_secret",
		"secret_payload",
		"lease_id",
		"lease_duration",
		"raw_spire_socket",
	} {
		assertTextOmitsAllForAPI(t, text, `"`+field+`":`)
	}
	assertTextOmitsAllForAPI(t, text,
		"/run/spire/sockets/agent.sock",
		"/run/spire/server/private/api.sock",
		"/run/es-runtime-identity/run-0123456789abcdef/internal/spire-agent.sock",
	)
}

func assertEnvelopeOmitsRunControlCredentialAndBackendAuthority(t *testing.T, text string) {
	t.Helper()

	assertTextOmitsAllForAPI(t, text, forbiddenEnvelopeTermsForAPI()...)
	assertTextOmitsAllForAPI(t, text,
		"exec-run-0123456789abcdef",
		"alloc-",
		`"nomad_job_id":`,
		`"job_id":`,
		`"allocation_id":`,
		`"task_id":`,
		`"scheduler_id":`,
		`"write_guard":`,
		`"write_precondition":`,
		`"lifecycle_store":`,
		`"retained_result_id":`,
	)
}

func assertHeaderOmitsRunControlCredentialAndBackendAuthority(t *testing.T, header http.Header) {
	t.Helper()

	assertTextOmitsAllForAPI(t, compactHeaderText(header), forbiddenHeaderTermsForAPI()...)
}

func forbiddenEnvelopeTermsForAPI() []string {
	terms := []string{
		`"review":`,
		`"checkpoint":`,
		`"finalization":`,
		`"intervention":`,
		`"approval":`,
		`"hold":`,
		`"resume":`,
		`"reject":`,
		`"temporal":`,
		`"Temporal":`,
		`"workflow":`,
		`"workflow_id":`,
		`"cp_workflow_id":`,
	}
	for _, field := range forbiddenCredentialFieldNamesForAPI() {
		terms = append(terms, `"`+field+`":`)
	}
	return terms
}

func forbiddenHeaderTermsForAPI() []string {
	return append([]string{
		"review",
		"checkpoint",
		"finalization",
		"intervention",
		"approval",
		"hold",
		"resume",
		"reject",
		"Temporal",
		"workflow",
		"nomad_job_id",
		"job_id",
		"allocation_id",
		"task_id",
		"scheduler_id",
		"write_guard",
		"lifecycle_store",
		"retained_result_id",
	}, forbiddenCredentialFieldNamesForAPI()...)
}

func forbiddenCredentialFieldNamesForAPI() []string {
	return []string{
		"vault_token",
		"client_token",
		"root_token",
		"unseal_key",
		"jwt_svid",
		"x509_svid",
		"private_key",
		"api_key",
		"proof_secret",
		"secret_payload",
		"lease_id",
		"lease_duration",
	}
}

func assertLifecycleAuthorityEnvelopeOmitsForbidden(t *testing.T, text string) {
	t.Helper()

	assertTextOmitsAllForAPI(t, text, lifecycleAuthorityForbiddenJSONTermsForAPI()...)
	assertTextOmitsAllForAPI(t, text,
		"exec-run-0123456789abcdef",
		"alloc-",
		"cp-workflow-version",
		"global_freshness",
		"support payload",
		"proof payload",
	)
}

func assertLifecycleAuthorityHeaderOmitsForbidden(t *testing.T, header http.Header) {
	t.Helper()

	assertTextOmitsAllForAPI(t, compactHeaderText(header), lifecycleAuthorityForbiddenHeaderTermsForAPI()...)
}

func lifecycleAuthorityForbiddenJSONTermsForAPI() []string {
	fields := []string{
		"nomad_job_id",
		"job_id",
		"allocation_id",
		"nomad_allocation_id",
		"task_id",
		"scheduler_id",
		"scheduler_revision",
		"lifecycle_store",
		"write_guard",
		"write_precondition",
		"cp_workflow_id",
		"cp_workflow_version",
		"workflow_version",
		"workflow_revision",
		"cp_workflow_revision",
		"global_freshness",
		"freshness_proof",
		"retained_result_id",
		"retained_result_path",
		"retained_bundle_internals",
		"support_payload",
		"proof_payload",
		"env_values",
		"endpoint_secret",
		"pem_body",
		"raw_cert_body",
		"vault_token",
		"client_token",
		"root_token",
		"unseal_key",
		"jwt_svid",
		"x509_svid",
		"private_key",
		"api_key",
	}
	terms := make([]string, 0, len(fields))
	for _, field := range fields {
		terms = append(terms, `"`+field+`":`)
	}
	return terms
}

func lifecycleAuthorityForbiddenHeaderTermsForAPI() []string {
	return []string{
		"nomad_job_id",
		"job_id",
		"allocation_id",
		"nomad_allocation_id",
		"task_id",
		"scheduler_id",
		"scheduler_revision",
		"lifecycle_store",
		"write_guard",
		"write_precondition",
		"cp_workflow_id",
		"cp_workflow_version",
		"workflow_version",
		"workflow_revision",
		"cp_workflow_revision",
		"global_freshness",
		"freshness_proof",
		"retained_result_id",
		"retained_result_path",
		"retained_bundle_internals",
		"support_payload",
		"proof_payload",
		"env_values",
		"endpoint_secret",
		"pem_body",
		"raw_cert_body",
		"vault_token",
		"client_token",
		"root_token",
		"unseal_key",
		"jwt_svid",
		"x509_svid",
		"private_key",
		"api_key",
	}
}
