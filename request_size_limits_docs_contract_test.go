package executionsubstrate_test

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

// TestRequestSizeLimitsDocsContract pins what the AGS publication and ARS
// storage contracts, the execution lifecycle contracts, the admission and
// custody standing rules and the Bring-Up runbook say about the largest request AGS, ARS and ES read and the largest
// blob ARS stores and AGS uploads, and ties each number they give to the
// constant it comes from.
func TestRequestSizeLimitsDocsContract(t *testing.T) {
	const (
		maxBlobBytes       = 32 << 20
		maxRunRequestBytes = 256 << 10
	)
	maxPublishRequestBytes := base64.StdEncoding.EncodedLen(maxBlobBytes) + maxBlobBytes

	assertContainsAll(t, "ars/contract/types.go blob limit", compactText(mustRead(t, "ars/contract/types.go")),
		"const MaxBlobBytes int64 = 32 << 20",
	)
	assertContainsAll(t, "ags/publish/service.go publish request limit", compactText(mustRead(t, "ags/publish/service.go")),
		"MaxRequestBytes = (arscontract.MaxBlobBytes+2)/3*4 + arscontract.MaxBlobBytes",
	)
	assertContainsAll(t, "es/admission/resource_limits.go run request and payload limits", compactText(mustRead(t, "es/admission/resource_limits.go")),
		"const MaxRunRequestBytes = maxDependencyJSONResponseBytes",
		"maxDependencyJSONResponseBytes int64 = 256 << 10",
		"maxPrimaryPayloadBytes int64 = arscontract.MaxBlobBytes",
	)

	blob := groupedDigits(maxBlobBytes)
	publishRequest := groupedDigits(maxPublishRequestBytes)
	runRequest := groupedDigits(maxRunRequestBytes)

	agsSection := compactText(systemOverviewContractSection(t, "## 5. AGS Publication Contract", "## 6. ARS Storage And Discoverability Contract"))
	assertContainsAll(t, "contracts.md section 5 AGS request and blob limits", agsSection,
		"AGS reads at most "+publishRequest+" bytes of a publish request (`ags/publish.MaxRequestBytes`): room for a payload of 32 MiB in base64 and 32 MiB more for the rest of the request.",
		"It refuses a longer request with `413` and code `request_too_large` before it decodes it: before it reads any of it when the request declares a longer `Content-Length`, and otherwise as soon as the body passes the limit.",
		"AGS uploads no blob longer than "+blob+" bytes (32 MiB, `ars/contract.MaxBlobBytes`), the most ARS stores as one blob (section 6).",
		"A publish whose payload, or any blob AGS builds from the request's metadata (evidence, manifest, discovery record, descriptor), is longer is refused with `413 request_too_large` before AGS uploads any of its blobs, so it leaves nothing in ARS.",
	)
	arsSection := compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract"))
	assertContainsAll(t, "contracts.md section 6 ARS request limit", arsSection,
		"ARS reads at most "+blob+" bytes (32 MiB, `ars/contract.MaxBlobBytes`) of any request body, a blob upload or a registration request, and refuses a longer one with `413` before it stores or registers anything (`error` `blob too large` for an upload, `registration request too large` for a registration): before it reads any of it when the request declares a longer `Content-Length`, and otherwise as soon as the body passes the limit.",
		"32 MiB is the largest primary payload ES runs (`.docs/execution_lifecycle/contracts.md`, \"Tranche A resource and filesystem custody contract\"), so ARS stores no blob that ES could not run as a payload.",
		"AGS, ARS and ES each hold a whole blob in memory, so a larger limit needs them to stream blobs first.",
		"ARS serves a blob it stored before this limit whatever its size.",
	)

	lifecycle := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	prepare := compactText(docSection(t, lifecycle, "## 5. Prepare contract", "## 5A. ARS blob byte verification contract"))
	assertContainsAll(t, "lifecycle contracts section 5 run request limit", prepare,
		"ES reads at most "+runRequest+" bytes (256 KiB, `es/admission.MaxRunRequestBytes`) of a `:prepare` or `:submit` request body, the bound it gives each JSON answer from ARS and EGS, and refuses a longer one with `413 request_too_large` before it decodes it: before it reads any of it when the request declares a longer `Content-Length`, and otherwise as soon as the body passes the limit.",
		"Large inputs go in the artifact payload or a mount, not in `argv`, `env` or `annotations`.",
		"| Request body longer than 256 KiB | `413` | `request_too_large` |",
	)
	submit := compactText(docSection(t, lifecycle, "## 6. Submit contract", "## 7. Status contract"))
	assertContainsAll(t, "lifecycle contracts section 6 run request limit", submit,
		"| `:prepare` and `:submit` request body | 256 KiB | request bytes before strict JSON decode |",
		"| primary Submit payload | 32 MiB, the most ARS stores as one blob | response bytes before resolved material ownership |",
		"Per-submission byte limits: 256 KiB for the request body, each dependency JSON body and admission policy payload; 32 MiB for primary Submit payload;",
		"| Request body longer than 256 KiB | `413` | `request_too_large` |",
	)
	matrix := compactText(docSection(t, lifecycle, "## 13. Failure and status-code matrix", "## 14. Runtime identity and lifecycle edge"))
	assertContainsAll(t, "lifecycle contracts section 13 run request limit", matrix,
		"| Request body longer than 256 KiB | `:prepare`, `:submit` | `413` | JSON | `request_too_large` |",
	)

	standingRules := compactText(mustRead(t, ".docs/standing_rules/execution_admission_and_custody.md"))
	assertContainsAll(t, "standing admission and custody rules run request limit", standingRules,
		"**Bounded material and custody rules:** `:prepare` and `:submit` request bodies, dependency JSON and admission-policy payloads are each limited to 256 KiB; primary Submit payload to 32 MiB, the most ARS stores as one blob;",
		"ES bounds each `:prepare` and `:submit` request body to the same 256 KiB before strict decoding and refuses a longer one with `413 request_too_large`.",
		"the primary Submit payload is bounded to 32 MiB, the most ARS stores as one blob.",
	)

	runbook := compactText(mustRead(t, ".runbooks/system/Governed Execution ES System Bring-Up.md"))
	assertContainsAll(t, "Bring-Up runbook request size limits", runbook,
		"or AGS or ES refused a request as too long with `413 request_too_large`: an artifact payload over 32 MiB, the most the artifact registry stores as one blob, or a `:prepare` or `:submit` request over 256 KiB. |",
		"For `request_too_large`, publish a smaller payload, or pass large run inputs in the artifact payload or a mount, not in `argv`, `env` or `annotations`. |",
		"the input row says what `413 request_too_large` means: AGS refuses an artifact payload over 32 MiB, the most the artifact registry stores as one blob, and ES refuses a `:prepare` or `:submit` request over 256 KiB, before either decodes it. No step's commands changed (PR #126).",
	)
}

// groupedDigits writes n in decimal with a comma between each group of three
// digits, as the docs write byte counts.
func groupedDigits(n int) string {
	digits := strconv.Itoa(n)
	var grouped strings.Builder
	for i, digit := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			grouped.WriteByte(',')
		}
		grouped.WriteRune(digit)
	}
	return grouped.String()
}
