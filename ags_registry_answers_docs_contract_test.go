package executionsubstrate_test

import (
	"testing"
)

// TestAGSRegistryAnswersDocsContract pins what the AGS publication contract,
// the observability page and the Bring-Up runbook say about how AGS treats
// ARS's answers: the caller's 503 message names the step and ARS's status but
// never ARS's answer or the transport error, AGS logs the operator's details
// without the answer itself, and AGS reads a bounded part of any answer. The
// sizes, the event name and the messages are checked against the code.
func TestAGSRegistryAnswersDocsContract(t *testing.T) {
	agsSection := compactText(systemOverviewContractSection(t, "## 5. AGS Publication Contract", "## 6. ARS Storage And Discoverability Contract"))
	assertContainsAll(t, "contracts.md section 5 AGS registry answers", agsSection,
		"When an upload or registration fails while AGS's own time remains, the `503` `artifact_registry_unavailable` message names the step that failed (the upload of blob `<digest>`, or the registration of discovery record `<digest>`) and either ARS's HTTP status or that ARS did not answer, and tells the caller to publish again once ARS is healthy or reachable",
		"It never carries ARS's answer body or the transport error",
		"AGS logs one JSON event `artifact_registry_failure` with the inbound request's `trace_id` and `request_id` and the step, and either ARS's status, the `error` and `digest` fields of ARS's JSON answer and the answer's size, or the transport error",
		"It never logs the answer itself",
		"AGS reads at most 64 KiB of any ARS answer body, and one byte more to tell whether the answer is longer. It does not read the fields of a refusal that is longer, so it neither answers `409` for one nor logs its `error` and `digest`, and ARS's health answer counts as healthy only when it is no longer and holds one JSON document with nothing after it but white space.",
	)
	assertContainsAll(t, ".docs/system_overview/observability.md AGS registry failure event", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"AGS logs one more event at its outbound boundary to ARS: `artifact_registry_failure`, when an upload or "+
			"registration failed and AGS answered its caller `503 artifact_registry_unavailable` without ARS's details "+
			"(`.docs/system_overview/contracts.md`, section 5). Besides `trace_id`, `request_id`, `service`, `dependency` and "+
			"the step, it carries ARS's HTTP status, the `error` and `digest` fields of ARS's JSON answer when AGS read it "+
			"whole, and the number of answer bytes AGS read, or the transport error, and when AGS's own time was over it says "+
			"so in `error`, also when AGS had not asked ARS at all because the request itself took the time; each text field is "+
			"cut at 512 bytes. It does not carry ARS's answer.",
		"logging full request or response bodies by default",
	)
	assertContainsAll(t, "Bring-Up runbook readiness row", compactText(mustRead(t, ".runbooks/system/Governed Execution ES System Bring-Up.md")),
		"When AGS answered `503 artifact_registry_unavailable`, its message names the step and ARS's status, and the `artifact_registry_failure` line in `ags.log` holds the error and digest of ARS's answer, or the transport error.",
	)

	service := compactText(mustRead(t, "ags/publish/service.go"))
	assertContainsAll(t, "ags/publish/service.go registry answers", service,
		"maxRegistryAnswerBytes = 64 << 10",
		"const maxLogFieldBytes = 512",
		`"artifact_registry_failure"`,
		`"the artifact registry answered %d to %s; publish again once the artifact registry is healthy"`,
		`"the artifact registry did not answer %s; publish again once the artifact registry is reachable"`,
		`"the upload of blob " + digest`,
		`"the registration of discovery record " + requestBody.DiscoveryDigest`,
		`body, err := io.ReadAll(io.LimitReader(response.Body, maxRegistryAnswerBytes+1)) if err != nil || len(body) > maxRegistryAnswerBytes { return false }`,
		`if err := decoder.Decode(&trailing); err != io.EOF { return false } return payload.Status == "healthy" && payload.Ready`,
		`if !refused.truncated && json.Unmarshal([]byte(refused.body), &answer) == nil {`,
		`if e.status != http.StatusConflict || e.truncated {`,
	)
}
