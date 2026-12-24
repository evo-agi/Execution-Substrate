package admission

import (
	"encoding/json"
	"testing"
)

// Submit and status report the same handoff: the run has a runtime profile
// and no identity. Status recovers it from the job Nomad holds.
func TestRunReportsThatItHasNoIdentity(t *testing.T) {
	for _, profile := range []string{runtimeProfileDefaultStaticScript, runtimeProfileAgent} {
		t.Run(profile, func(t *testing.T) {
			want := `{"authority_path":"none","runtime_profile":{"name":"` + profile + `"},"identity_handoff":{"mode":"none"},` +
				`"evidence":{"source":"submitted_runtime_spec","runtime_profile":"es_selected_runtime_profile","identity_handoff":"submitted_runtime_environment"}}`
			run := newAgentRun(t, false)
			if profile != runtimeProfileAgent {
				run.request.Invocation.Annotations = nil
			}
			result, _ := run.submit(t)
			encoded, err := json.Marshal(result.AuthorityHandoff)
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != want {
				t.Fatalf("submit reports %s, want %s", encoded, want)
			}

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

			submitted.Job.Meta[executionAuthorityMetadataSchemaKey] = ""
			if handoff, ok := authorityHandoffFromNomadJob(submitted.Job); ok {
				t.Fatalf("a job without the ES metadata marker reports %+v", handoff)
			}
		})
	}
}

// The job of a run that an ES from before runs lost their shared identity
// submitted has that identity. "None" would be false for it, so status
// reports no handoff. Each part of the identity decides that on its own.
func TestJobWithAnyPartOfAnIdentityReportsNoHandoff(t *testing.T) {
	meta := func() map[string]string {
		return map[string]string{executionAuthorityMetadataRuntimeProfileKey: runtimeProfileDefaultStaticScript}
	}
	if _, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(meta(), map[string]string{"HOME": "/execution/run/home"}); !ok {
		t.Fatal("no handoff for a job without an identity")
	}
	for _, profile := range []string{"", " "} {
		named := map[string]string{executionAuthorityMetadataRuntimeProfileKey: profile}
		if handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(named, nil); ok {
			t.Fatalf("a job with the runtime profile %q reports %+v", profile, handoff)
		}
	}
	// An empty value is still a part the job has.
	for _, value := range []string{"x", ""} {
		withDigest := meta()
		withDigest["execution_substrate.authority_handoff.workload_zone_vault_config_digest"] = value
		if handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(withDigest, nil); ok {
			t.Errorf("a job with the workload-zone Vault config digest %q reports %+v", value, handoff)
		}
		for _, key := range []string{
			"EXEC_WORKLOAD_IDENTITY_ENDPOINT",
			"VAULT_ADDR", "VAULT_CACERT", "SSL_CERT_FILE",
			"EXEC_WORKLOAD_VAULT_AUTH_MODE", "EXEC_WORKLOAD_VAULT_AUTH_MOUNT", "EXEC_WORKLOAD_VAULT_AUTH_ROLE", "EXEC_WORKLOAD_VAULT_JWT_AUDIENCE",
		} {
			if handoff, ok := executionAuthorityHandoffFromSubmittedRuntimeSpec(meta(), map[string]string{key: value}); ok {
				t.Errorf("a job with %s=%q reports %+v", key, value, handoff)
			}
		}
	}
}

// A caller that could set one of these would decide what status says about
// the run's identity.
func TestCallerCannotSetTheVariablesOfAnIdentity(t *testing.T) {
	for _, key := range submittedIdentityEnvKeys {
		if !isReservedRuntimeEnvKey(key) {
			t.Errorf("a caller can set %s", key)
		}
	}
}
