package executionsubstrate_test

import (
	"strings"
	"testing"
)

// TestClientHelpersDocsSentences pins, in full, every sentence and table row
// that the client credential rename (gap 8, CALLER_CERT and CALLER_KEY),
// the loop's run by digest (--artifact-digest) and the client helpers' run
// under macOS's bash 3.2 added or reworded in the docs and runbooks. Each
// must appear as often as it is listed.
func TestClientHelpersDocsSentences(t *testing.T) {
	for path, sentences := range map[string][]string{
		// The category lists name the input category by its label.
		".docs/execution_lifecycle/implementation.md": {
			"- execution failure after successful submit - invalid input - admission policy refusal (ES admission policy reason codes such as `network_access_not_granted` and `owner_policy_refused`)",
		},
		".docs/supported_local_cp_consumer_runbook.md": {
			"Use `.runbooks/system/Governed Execution ES System Bring-Up.md` for the broader troubleshooting matrix and diagnostics collection.",
			// Only 503 submission_failed can leave a run behind that the caller
			// does not know of; every other refusal of a submit comes earlier.
			"| `:submit` returns `execution_runtime_unavailable`, `submission_failed`, or a Nomad/Docker runtime placement problem after readiness | `execution_runtime_unavailable` or `500 submission_failed`: ES stopped before it sent the job to Nomad. `503 submission_failed`: ES could not confirm whether Nomad took the job, so the run may have started; the operator must look in Nomad before anyone submits again, as \"What do the failures mean?\" in `.runbooks/system/Governed Execution ES System Bring-Up.md` says. A placement problem: the substrate has the job, but could not place or run that workload shape.",
		},
		".docs/system_overview/configuration.md": {
			"- execution failure after successful submit - invalid input - admission policy refusal (ES admission policy reason codes such as `network_access_not_granted` and `owner_policy_refused`)",
			"the AGS and ES operator-facing helpers call as the caller identity whose SPIFFE client cert/key `CALLER_CERT` and `CALLER_KEY` name (the operator identity on the repo-owned path, or a user caller's own): - `CA_CERT` - `CALLER_CERT` - `CALLER_KEY` -",
			"the compact troubleshooting matrix for those classes now lives in `.runbooks/system/Governed Execution ES System Bring-Up.md`; it maps each surfaced category to the authoritative check, the most relevant service logs, when retained staging is actually useful, and the next operator action",
		},
		".runbooks/execution/Governed Execution ES Submit Runtime Identity Reference Workload.md": {
			"If the later publish / prepare / submit / lifecycle helpers fail, first re-run `scripts/01_bringup.sh check`, then use the troubleshooting matrix in [.runbooks/system/Governed Execution ES System Bring-Up.md](../system/Governed%20Execution%20ES%20System%20Bring-Up.md) to choose the right logs, readiness checks, staging inspection path, and next action for the surfaced failure category.",
			"**2026-12-11:** step 7 calls the bring-up runbook's matrix the troubleshooting matrix, no longer the operator troubleshooting matrix, because a user caller runs the helpers too.",
			"No command changed (PR #119).",
		},
		".runbooks/execution/Governed Execution ES Submit Static Script Workload.md": {
			"To run an artifact that is already published, without publishing it again, give the loop its digest, for example the `artifact_digest` of an earlier run's `summary.json`:",
			"```bash scripts/60_execute_loop.sh --artifact-digest sha256:… .examples/execution_loop/static_script_success.input.json ```",
			"The loop then makes no request to AGS, so `AGS_URL` is not needed, and from the input spec it uses only `name` (for the work folder), `derivation_spec`, `publish.derivation.output_id`, `prepare` and `submit`.",
			"ES refuses the run with `400 invalid_request` if that derivation spec or output ID does not match the artifact's evidence.",
			"`CA_CERT`, `CALLER_CERT`, `CALLER_KEY`, `ARS_URL`, `AGS_URL`, `EGS_URL`, `ES_URL`, `NOMAD_ADDR` (`https://127.0.0.1:4646`), and `NOMAD_CACERT` (Nomad's CA, `/etc/nomad.d/tls/ca.pem`) are exported",
			"then use the troubleshooting matrix in [.runbooks/system/Governed Execution ES System Bring-Up.md](../system/Governed%20Execution%20ES%20System%20Bring-Up.md) to choose the right logs, readiness checks, staging inspection path, and next action for the surfaced failure category",
			"`TestExecuteLoopScriptRunsAPublishedArtifactByDigest` publishes a workload the same way, runs it again with `--artifact-digest` and a spec that has no payload, intent, build log or publish request, and checks that the second run published nothing and that ES refuses, with `400 invalid_request` at prepare, a derivation spec or output ID the evidence does not hold.",
			"**2026-12-11:** the helpers read the caller's certificate and key from `CALLER_CERT` and `CALLER_KEY`, which replace `OPERATOR_CERT` and `OPERATOR_KEY`, so What do I need? names the new variables;",
			"`scripts/60_execute_loop.sh --artifact-digest` runs an artifact that is already published (PR #119).",
		},
		".runbooks/system/Governed Execution ES System Bring-Up.md": {
			"Its section [What do the failures mean?](#what-do-the-failures-mean) is the troubleshooting matrix.",
			"`bash`: the client helpers (`scripts/10_health_check.sh` and `scripts/20_publish.sh` to `scripts/71_diagnostics_summary.sh`, except `scripts/70_linux_setup.sh`) also run under the `/bin/bash` that macOS ships, bash 3.2",
			"```bash export CA_CERT=\"/abs/path/runtime-ca.pem\" export CALLER_CERT=\"/abs/path/operator-client.pem\" export CALLER_KEY=\"/abs/path/operator-client-key.pem\" ```",
			"The helpers call AGS and ES with the certificate and key that `CALLER_CERT` and `CALLER_KEY` name, the caller identity; on this path that is the operator identity above.",
			"If `ARS_READ_CERT` and `ARS_READ_KEY` are omitted, those checks fall back to `CALLER_CERT` and `CALLER_KEY`.",
			"| caller authorization / credential failure | The helper reached AGS or ES, but the caller cert/key was wrong for that operation or TLS auth failed before the request was accepted (curl exit `35` or `58`, or exit `55` or `56` with a TLS alert about the certificate). | The failing helper itself (`scripts/20_publish.sh`, `scripts/30_prepare.sh`, `scripts/40_submit.sh`, or `scripts/50_lifecycle.sh`). This is not a bring-up readiness failure. | `ags.log` for publish; `es.log` for prepare / submit / lifecycle. | No. There is no admitted run to inspect. | Verify that `CALLER_CERT` and `CALLER_KEY` are your caller identity's certificate and key, confirm the caller SPIFFE path is allowed by the current `authorization.allowed_spiffe_path_prefixes` in AGS or ES config, and remember that the repo-owned operator path keeps those allowlists operator-only by default. Then retry. |",
			"| invalid input | The helper caught missing env vars, unreadable files, malformed JSON, or an invalid `run_id`, or curl could not verify the service's certificate (exit `51`, `60` or `77`), or the service returned a bounded input-validation error, or AGS refused a publish with `409 artifact_fact_conflict`: the artifact registry already holds this artifact digest with other evidence or manifest, or AGS or ES refused a request as too long with `413 request_too_large`: from AGS, an artifact payload over 32 MiB (the most the artifact registry stores as one blob), a publish request over 45,005,484 bytes, an artifact, publication and admission over 256 KiB together, or an artifact type, output ID, runtime interface and policy decisions long enough to make a blob AGS builds from them (evidence, manifest, discovery record, descriptor) over 256 KiB, the most ES reads of one; from ES, a `:prepare` or `:submit` request over 256 KiB. | The failing helper itself. | Usually none: the helper's output says what was wrong, with its `http status` and `service code` when a service answered. If the request reached a service, `ags.log` or `es.log` shows only a `client_error` line for it, never the status code or the service code. For the conflict, `ags.log` shows `client_error` for `POST /v1/artifacts:publish` and for its call to the registry, `POST /v1/artifacts:register`. | No. Fix the input first. | Validate request JSON, env vars, readable file paths, and `run_id`, then retry. For curl exit `51`, `60` or `77`, check that `CA_CERT` is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator. For exit `60`: If curl names no reason, also check that your own `CALLER_CERT` has not expired. For `artifact_fact_conflict`, retrying unchanged is refused again, because the registry keeps the first registration of an artifact digest, and the digest comes from the payload, the artifact type, the intent digest and the publisher, so only your own earlier publication of the same artifact holds it: publish under a new intent digest, or change the payload or the artifact type. Use the artifact already registered only if its signed claims are the ones you need; if ES refused it, publish under a new intent digest. For `request_too_large`, do what its message says: publish a smaller payload, publish with a shorter artifact type, output ID, runtime interface and policy decisions, or pass large run inputs in the artifact payload or a mount, not in `argv`, `env` or `annotations`. |",
			"| admission policy refusal | ES admission policy refused the run as requested: the run asks for the network and no workload grant matches its publisher, ES caller, signer key ID, artifact type and runtime profile with an egress lane (`network_access_not_granted`; `workload_identity_not_granted` is the same kind of refusal once WI-3 lands); no rule of the owner policy permits the run, its network or one of its mounts (`owner_policy_refused`); a rule of the owner policy failed on the request (`owner_policy_rule_failed`); or the artifact's payload is not a static-script ES can run (`payload_invalid`). | The failing prepare / submit helper. This is not a readiness, trust or input failure. | Usually none: the helper's `service code` names the refusal. `es.log` shows only a `client_error` line for the prepare or submit, never the reason code; for `owner_policy_rule_failed` it also has a line `es policy: refused a run`, with the rule that failed and why, and for `payload_invalid` a line `es admission: refused the payload`, with what is wrong with it. | No. ES refused before any run existed. | Retrying unchanged is refused again. For a network refusal, only the operator can add or change a workload grant (`admission_policy.workload_grants` in ES configuration: a grant names exactly the publisher, the ES caller, the signer key ID, the artifact type and the runtime profile, and grants an egress lane); otherwise publish the artifact again without network access under a new intent digest, and run that one: under the same intent digest that publish is refused with `artifact_fact_conflict`, because the registry keeps the first registration, which is the artifact ES just refused. For `owner_policy_refused`, only the owner can permit the run, with a new revision of the owner policy; the message says whether it is the run, its network or a mount. For `owner_policy_rule_failed`, the owner corrects the rule that `es.log` names. For `payload_invalid`, publish a payload with the shape the message gives. |",
			"The macOS workflow `go-macos.yml`, whose required check is \"test on macOS\", runs only in the merge queue and on pull requests that are not drafts; on a draft that check passes without running a test.",
			"It runs `TestClientScriptsRunUnderTheBashOfMacOS`, which parses every numbered script a caller may run on a Mac, and every file one of them sources, with that runner's `/bin/bash` (bash 3.2), and runs the client helpers with it against a stand-in `curl`;",
			"`TestClientHelpersRunAgainstStandInServices` runs the same helper checks with the runner's `bash` on both workflows.",
			"**2026-12-19:** Test Evidence says that the macOS workflow runs only in the merge queue and on pull requests that are not drafts, where a draft's \"test on macOS\" passes without running a test (PR #153).",
			"**2026-12-11:** the helpers and the bring-up health checks read the caller's certificate and key from `CALLER_CERT` and `CALLER_KEY`, which replace `OPERATOR_CERT` and `OPERATOR_KEY`, so step 2 exports the new names; the input category's label is now `invalid input`, the policy row says that the operator adds or changes a workload grant, and the auth row no longer assumes the operator identity; the helpers parse and run under the `/bin/bash` that macOS ships, bash 3.2, which `scripts/internal/bringup.sh` failed to parse before (PR #119).",
		},
		".runbooks/system/Governed Execution ES Remote Alpha User Identity.md": {
			"The macOS workflow `go-macos.yml`, whose required check is \"test on macOS\", runs only in the merge queue and on pull requests that are not drafts; on a draft that check passes without running a test.",
			"**2026-12-19:** Test Evidence says that the macOS workflow runs only in the merge queue and on pull requests that are not drafts, where a draft's \"test on macOS\" passes without running a test (PR #153).",
		},
		"README.md": {
			"For those operator-facing helpers, the caller credentials are `CALLER_CERT` and `CALLER_KEY`, the certificate and key of the caller identity they call AGS and ES as;",
		},
	} {
		document := compactText(mustRead(t, path))
		listed := map[string]int{}
		for _, sentence := range sentences {
			listed[sentence]++
		}
		for sentence, want := range listed {
			if got := strings.Count(document, sentence); got != want {
				t.Errorf("%s says %q %d times, want %d", path, sentence, got, want)
			}
		}
	}
}
