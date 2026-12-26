package executionsubstrate_test

import (
	"encoding/base64"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestRequestSizeLimitsDocsContract pins what the system overview contracts
// and boundaries, the execution lifecycle docs, the admission and custody
// standing rules and the Bring-Up runbook say about the largest request AGS,
// ARS and ES accept, how much of a longer one they read and that they check
// the caller first, and about the largest blob ARS stores and AGS uploads,
// and ties each number they give to the constant it comes from.
func TestRequestSizeLimitsDocsContract(t *testing.T) {
	const (
		maxBlobBytes       = 32 << 20
		maxRunRequestBytes = 256 << 10
		maxOutputIDBytes   = 256
		maxMountBytes      = 8 << 20
		maxMountEntries    = 4096
		maxMountPathNames  = 64
		maxMountNameBytes  = 255
	)
	const maxMetadataBytes = 256 << 10
	maxPublishRequestBytes := base64.StdEncoding.EncodedLen(maxBlobBytes) + maxMetadataBytes + 4<<10

	assertContainsAll(t, "ars/contract/types.go blob limit", compactText(mustRead(t, "ars/contract/types.go")),
		"const MaxBlobBytes int64 = 32 << 20",
		"const MaxJSONBlobBytes int64 = 256 << 10",
	)
	assertContainsAll(t, "ags/publish/service.go publish request limit", compactText(mustRead(t, "ags/publish/service.go")),
		"MaxMetadataBytes = arscontract.MaxJSONBlobBytes",
		"maxRequestFramingBytes = 4 << 10",
		"MaxRequestBytes = (arscontract.MaxBlobBytes+2)/3*4 + MaxMetadataBytes + maxRequestFramingBytes",
	)
	assertContainsAll(t, "internal/contracts/evidence output_id limit", compactText(mustRead(t, "internal/contracts/evidence/admission_authorization_claims.go")),
		fmt.Sprintf("const MaxOutputIDBytes = %d", maxOutputIDBytes),
	)
	assertContainsAll(t, "ags/publish/service.go output_id limit", compactText(mustRead(t, "ags/publish/service.go")),
		"len(req.Admission.Derivation.OutputID) > evidence.MaxOutputIDBytes",
	)
	assertContainsAll(t, "es/admission/service.go output_id limit", compactText(mustRead(t, "es/admission/service.go")),
		"len(invocation.OutputID) > evidence.MaxOutputIDBytes",
	)
	assertContainsAll(t, "es/admission/mounts.go mount limits", compactText(mustRead(t, "es/admission/mounts.go")),
		fmt.Sprintf("maxRuntimeMountBytes int64 = %d << 20", maxMountBytes>>20),
		fmt.Sprintf("maxRuntimeMountEntries = %d", maxMountEntries),
		fmt.Sprintf("maxRuntimeMountPathNames = %d", maxMountPathNames),
		fmt.Sprintf("maxLinuxNameBytes = %d", maxMountNameBytes),
	)
	assertContainsAll(t, "es/admission/resource_limits.go run request and payload limits", compactText(mustRead(t, "es/admission/resource_limits.go")),
		"const MaxRunRequestBytes = maxDependencyJSONResponseBytes",
		"maxDependencyJSONResponseBytes int64 = 256 << 10",
		"maxPrimaryPayloadBytes int64 = arscontract.MaxBlobBytes",
	)

	blob := groupedDigits(maxBlobBytes)
	metadata := groupedDigits(maxMetadataBytes)
	publishRequest := groupedDigits(maxPublishRequestBytes)
	runRequest := groupedDigits(maxRunRequestBytes)
	// What net/http may read and discard of a refused body that declares no
	// length, as TestARefusedBodyGetsItsAnswerAndTheServerReadsABoundedPartOfIt
	// bounds it over a real connection.
	assertContainsAll(t, "internal/httpx/body_limit_test.go discarded bytes", compactText(mustRead(t, "internal/httpx/body_limit_test.go")),
		"afterHandler = 2*(256<<10) + 1",
	)
	discarded := groupedDigits(2*(256<<10) + 1)
	goDiscards := "Of a refused body that declares no length, Go's HTTP server may then read and discard up to " + discarded + " more bytes (2 × 256 KiB + 1); it reads no more than that, and closes the connection if the body is longer."

	callerSection := compactText(systemOverviewContractSection(t, "## 3A. Caller Authentication Contract", "## 3B. Known Signing Key Contract"))
	assertContainsAll(t, "contracts.md section 3A caller check before the body", callerSection,
		"ARS, AGS, and ES read a request body only after they have authenticated the caller and authorized it for the route. A refused caller gets its `401` or `403` before the service reads any of its body, so a caller that may not use a route never learns its size limit (sections 5 and 6, and `.docs/execution_lifecycle/contracts.md` for ES).",
		"Go's HTTP server may then read and discard up to "+discarded+" bytes of the unread body (all of a declared body under 256 KiB), as it does for any refused request.",
	)
	assertContainsAll(t, "contracts.md job lookup", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"Nomad job lookup remains explicitly unbounded but one-document because the job summary echoes `Task.Env` and the rest of the job, and no rule bounds that echo: caller-environment aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body, but the echo also carries ES's own job fields and environment entries.",
	)
	assertContainsAll(t, "boundaries.md job lookup", compactText(mustRead(t, ".docs/system_overview/boundaries.md")),
		"Job lookup remains explicitly unbounded but one-document because no rule bounds Nomad's echo of the job in the job summary: caller-environment aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body, but the echo also carries ES's own job fields and environment entries.",
	)
	assertContainsAll(t, "lifecycle design job lookup", compactText(mustRead(t, ".docs/execution_lifecycle/design.md")),
		"Job lookup remains unbounded but one-document because no rule bounds Nomad's echo of the job: caller-environment aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body, but the echo also carries ES's own job fields and environment entries.",
	)

	agsSection := compactText(systemOverviewContractSection(t, "## 5. AGS Publication Contract", "## 6. ARS Storage And Discoverability Contract"))
	assertContainsAll(t, "contracts.md section 5 AGS request and blob limits", agsSection,
		"AGS accepts a publish request of at most "+publishRequest+" bytes (`ags/publish.MaxRequestBytes`): room for a payload of 32 MiB in base64, 256 KiB for its `artifact`, `publication` and `admission`, and 4 KiB for their keys and the white space around them.",
		"It refuses a longer request with `413` and code `request_too_large` before it decodes it, having read none of the body when the request declares a longer `Content-Length`, and otherwise at most one byte past the limit.",
		goDiscards,
		"AGS refuses a publish request whose `artifact`, `publication` and `admission` are together longer than "+metadata+" bytes (256 KiB, `ags/publish.MaxMetadataBytes`) as sent, white space inside them included, with `413 request_too_large`, before it decodes any of them, so it builds no list in them (policy decisions, environment variables, capabilities, mount targets) from more than 256 KiB.",
		"It decodes the three parts as strictly as the request: it refuses an unknown field, anything after the request's one JSON document, and a request that names one of its four parts twice.",
		"What one request makes AGS allocate is then a small multiple of the request limit, whatever the request holds; a test holds it to six times the limit for the largest payload and for a request filled with empty policy decisions or empty environment variable names.",
		"AGS does not bound how many requests it serves at once, and their costs add up.",
		"AGS uploads no payload longer than "+blob+" bytes (32 MiB, `ars/contract.MaxBlobBytes`), the most ARS stores as one blob (section 6), and no JSON blob it builds from the request's metadata (evidence, manifest, discovery record, descriptor) longer than "+metadata+" bytes (256 KiB, `ars/contract.MaxJSONBlobBytes`), the most ES reads of an artifact's evidence and discovery record, so it publishes no artifact whose records ES cannot read.",
		"A publish with a longer one is refused with `413 request_too_large` before AGS uploads any of its blobs, so it leaves nothing in ARS.",
		"A policy decision takes more room in the evidence than in the request: an empty one, `{}`, becomes 24 bytes.",
	)
	outputIDLimit := fmt.Sprintf(
		"AGS refuses a publish request whose `admission.derivation.output_id` is longer than %d bytes, "+
			"with `400 invalid_request` and a message saying how long it may be and to publish the artifact "+
			"with a shorter `output_id`, before it uploads any blob or contacts ARS. "+
			"The limit counts bytes, not letters: %d bytes pass and %d do not.",
		maxOutputIDBytes, maxOutputIDBytes, maxOutputIDBytes+1,
	)
	mountLimits := fmt.Sprintf(
		"AGS does not know whether an artifact will be used as a mount, and the publish request does not say. "+
			"ES limits a mount archive to %s MiB for one mount, %s files and folders over all mounts of a request, "+
			"%d names in a path, and %d bytes in a name, and ES checks those limits only at Submit, "+
			"so AGS can publish an artifact that ES refuses as a mount "+
			"(`.docs/execution_lifecycle/contracts.md`, \"Tranche A resource and filesystem custody contract\").",
		groupedDigits(maxMountBytes>>20), groupedDigits(maxMountEntries), maxMountPathNames, maxMountNameBytes,
	)
	assertContainsAll(t, "contracts.md section 5 AGS output_id and mount archive limits", agsSection,
		outputIDLimit,
		mountLimits,
	)
	arsSection := compactText(systemOverviewContractSection(t, "## 6. ARS Storage And Discoverability Contract", "## 7. ES Admission And Execution Contract"))
	assertContainsAll(t, "contracts.md section 6 ARS request limit", arsSection,
		"ARS accepts a request body of at most "+blob+" bytes (32 MiB, `ars/contract.MaxBlobBytes`), a blob upload or a registration request, and refuses a longer one with `413` before it stores or registers anything (`error` `blob too large` for an upload, `registration request too large` for a registration), having read none of the body when the request declares a longer `Content-Length`, and otherwise at most one byte past the limit.",
		"Go's HTTP server may then read and discard more of a refused body that declares no length, up to the bound section 5 gives for AGS.",
		"32 MiB is the largest primary payload ES runs (`.docs/execution_lifecycle/contracts.md`, \"Tranche A resource and filesystem custody contract\"), so ARS stores no blob that ES could not run as a payload.",
		"AGS, ARS and ES each hold a whole blob in memory, so a larger limit needs them to stream blobs first.",
		"ARS serves a blob it stored before this limit whatever its size.",
	)

	lifecycle := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	prepare := compactText(docSection(t, lifecycle, "## 5. Prepare contract", "## 5A. ARS blob byte verification contract"))
	assertContainsAll(t, "lifecycle contracts section 5 run request limit", prepare,
		"ES accepts a `:prepare` or `:submit` request body of at most "+runRequest+" bytes (256 KiB, `es/admission.MaxRunRequestBytes`), the bound it gives each JSON answer from ARS and EGS, and refuses a longer one with `413 request_too_large` before it decodes it, having read none of the body when the request declares a longer `Content-Length`, and otherwise at most one byte past the limit.",
		goDiscards,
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
	status := compactText(docSection(t, lifecycle, "## 7. Status contract", "## 8. Logs contract"))
	assertContainsAll(t, "lifecycle contracts section 7 job lookup", status,
		"Job lookup remains explicitly unbounded but exactly one compatible JSON document. The caller environment comes from a `:prepare` or `:submit` request body of at most 256 KiB, but Nomad's job summary echoes `Task.Env` and the rest of the job, including ES's own job fields and environment entries, and no rule bounds that echo. A universal job-summary cap requires a separate decision on that bound.",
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
		"`fetchJob` remains explicitly unbounded but one-document because Nomad job summaries echo `Task.Env` and the rest of the job, and no rule bounds that echo: caller-environment aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body, but the echo also carries ES's own job fields and environment entries.",
	)
	assertContainsAll(t, "lifecycle implementation job-summary reads", compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md")),
		"Job-summary reads remain explicitly unbounded but one-document because Nomad echoes `Task.Env` and the rest of the job, and no rule bounds that echo: caller-environment aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body, but the echo also carries ES's own job fields and environment entries.",
	)
	assertContainsAll(t, "submit recovery job summaries", compactText(mustRead(t, ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md")),
		"job summaries remain explicitly unbounded but one-document because no rule bounds Nomad's echo of the job, which carries ES's own job fields and environment entries besides caller-environment aggregates (those are bounded by the 256 KiB `:prepare` and `:submit` request body);",
	)
	assertContainsAll(t, "admission model fetchJob", compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md")),
		"`fetchJob` remains explicitly unbounded but one-document because no rule bounds Nomad's echo of the job, which carries ES's own job fields and environment entries besides caller-environment aggregates (those are bounded by the 256 KiB `:prepare` and `:submit` request body);",
	)
	runbook := compactText(mustRead(t, ".runbooks/system/Governed Execution ES System Bring-Up.md"))
	assertContainsAll(t, "Bring-Up runbook request size limits", runbook,
		"or AGS or ES refused a request as too long with `413 request_too_large`: from AGS, an artifact payload over 32 MiB (the most the artifact registry stores as one blob), a publish request over "+publishRequest+" bytes, an artifact, publication and admission over 256 KiB together, or an artifact type, output ID, runtime interface and policy decisions long enough to make a blob AGS builds from them (evidence, manifest, discovery record, descriptor) over 256 KiB, the most ES reads of one; from ES, a `:prepare` or `:submit` request over 256 KiB. |",
		"For `request_too_large`, do what its message says: publish a smaller payload, publish with a shorter artifact type, output ID, runtime interface and policy decisions, or pass large run inputs in the artifact payload or a mount, not in `argv`, `env` or `annotations`. |",
		"the input row says what `413 request_too_large` means: AGS refuses an artifact payload over 32 MiB, the most the artifact registry stores as one blob, a publish request over "+publishRequest+" bytes or one whose artifact, publication and admission are over 256 KiB together, both before it decodes them, or metadata that would make a blob it builds over 256 KiB, the most ES reads of one, and ES refuses a `:prepare` or `:submit` request over 256 KiB before it decodes it. No step's commands changed (PR #126).",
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

// staleCallerEnvironmentClaim matches the wordings that gave the caller
// environment's totals as unbounded, in a document's compacted text: with
// or without the hyphen, in any letter case, and with a line break at a
// space or right after the hyphen or a slash, where compacting leaves a
// space.
// ES's 256 KiB :prepare and :submit request body bounds those totals.
var staleCallerEnvironmentClaim = regexp.MustCompile(`(?i)caller(?:- ?| )environment (?:aggregates? |totals? )?(?:are|is|remains?|stays?) (?:currently |still )?unbounded|caller(?:- ?| )environment count/ ?value/ ?aggregate`)

// TestNoDocGivesCallerEnvironmentTotalsAsUnbounded searches every Markdown
// file of the repository for the old wordings, in every form its rows list,
// so that a copy of one fails wherever it is, with its lines broken at a
// space or right after the hyphen or a slash.
func TestNoDocGivesCallerEnvironmentTotalsAsUnbounded(t *testing.T) {
	for _, stale := range []string{
		"caller-environment aggregates are unbounded",
		"admitted caller-environment aggregates are currently unbounded",
		"caller environment aggregates are unbounded",
		"Caller Environment Aggregates Remain Unbounded",
		"caller-environment aggregates remain\n  unbounded",
		"a separate caller-environment count/value/aggregate budget decision",
		// Lines broken right after the hyphen or a slash, as these docs
		// wrap; the last is the lifecycle contract's sentence at ce7ff80.
		"admitted caller-\nenvironment aggregates are currently unbounded",
		"a separate caller-environment count/\nvalue/aggregate budget decision",
		"A universal job-\n  summary cap requires\n  a separate caller-environment count/value/\n  aggregate budget decision.",
		"a separate caller-\n  environment count/value/aggregate budget decision",
		"a separate caller environment count/value/aggregate budget decision",
		// One row for each other form the pattern names.
		"caller-environment totals are unbounded",
		"the caller-environment aggregate is unbounded",
		"the caller environment remains unbounded",
		"caller-environment aggregates stay unbounded",
		"caller-environment aggregates are still unbounded",
		"the caller-environment total is unbounded",
		"the caller environment stays unbounded",
	} {
		if !staleCallerEnvironmentClaim.MatchString(compactText(stale)) {
			t.Errorf("the search misses %q", stale)
		}
	}
	if current := "caller-environment aggregates are bounded by the 256 KiB `:prepare` and `:submit` request body"; staleCallerEnvironmentClaim.MatchString(current) {
		t.Errorf("the search refuses the current wording %q", current)
	}

	var searched []string
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".md") {
			return nil
		}
		path = filepath.ToSlash(path)
		searched = append(searched, path)
		if claim := staleCallerEnvironmentClaim.FindString(compactText(mustRead(t, path))); claim != "" {
			t.Errorf("%s gives the caller environment's totals as unbounded: %q", path, claim)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the repository: %v", err)
	}
	for _, want := range []string{
		"AGENTS.md",
		"PLANS.md",
		".docs/system_overview/contracts.md",
		".docs/system_overview/boundaries.md",
		".docs/execution_lifecycle/design.md",
		".docs/execution_lifecycle/contracts.md",
		".docs/standing_rules/execution_admission_and_custody.md",
		".runbooks/system/Governed Execution ES System Bring-Up.md",
	} {
		if !slices.Contains(searched, want) {
			t.Errorf("the search did not read %s (it read %d files)", want, len(searched))
		}
	}
}
