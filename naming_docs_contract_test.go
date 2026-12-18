package executionsubstrate_test

import (
	"strings"
	"testing"
)

const namingRulesDoc = ".docs/system_overview/naming.md"

// namingRulesText is the whole naming rules page, one heading or paragraph
// per entry, with its whitespace collapsed. Every rule on the page is an
// owner decision, so the test holds the page word for word: a change that
// adds, drops or rewords a rule fails here until the change updates this
// list too, which puts the edit in front of review.
var namingRulesText = []string{
	"# Naming Rules",
	"This page collects the rules for the names chosen in this repository: folders, files, Go names, tests, API routes and fields, error codes, schema identifiers, configuration keys and docs terms. Where another document states a rule in full, this page points to it.",
	"## 1. Who chooses a name",
	"The owner agrees to each product-facing name before it is adopted. A product-facing name is one that a user of ES or a reader of its docs meets, such as an API route, a request or response field, an error code, a schema or contract identifier, a configuration key, a Nomad job metadata key or a docs term. The author of the change brings the candidates, what each one costs and a recommendation, explained in plain words, and waits for agreement; answering an objection does not settle a new name. Work may go on in the meantime with the name kept easy to change.",
	"These names are the author's choice, made without the owner: everything under `scripts/` (script names, their options and flags, and their output), tests, test helpers and test files, and internal Go names. A name of any other kind that is debated is settled with the owner too.",
	"## 2. Name a thing after what it does",
	"A test, test helper or test file is named after what it checks, and other code after what it does or holds, never after the ticket, task, tranche, workstream, review round, red-team pass, finding or pull request it came from: `TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors`, not `TestRedTeamFixedStepsChangeOwnersOnlyThroughDescriptors`. A comment may still cite the finding or pull request that a check came from.",
	"## 3. Plain words",
	"A product-facing name says plainly what it names. Do not use a catch-all word such as `details`, which could mean a status, a timing, an image or anything else. A name may lean on the endpoint it appears in and on well-known conventions instead of spelling everything out: in the answer of ES's `GET /health`, the names `status` and `ready` are enough.",
	"## 4. Fields of an answer",
	"One fact goes in one field: an answer does not carry two fields that say the same thing. The keyed submit answer carries `submission_outcome` and no `submitted` or `status` field. This rule is about real duplicates, not about a pair of fields that a well-known convention expects: the answer of ES's `GET /health` keeps both `status` and `ready`, although `status` is `healthy` exactly when `ready` is true. Do not add a field, or split one into several, only to make an answer more explicit.",
	"A field lives inside the thing it describes. When the payload is that thing, its parts sit at the payload's top level. When the thing is only one part of the payload, it becomes a named object that holds its parts, even when it has only one or two of them, instead of fields that share a prefix: `\"run\": {\"id\": …, \"authority\": {…}}`, not `\"run_id\"` and `\"run_authority\"`.",
	"Every ES answer about a run is to carry the run as a `run` object. The keyed submit answer is the first to do so; the existing answers keep their shape until they are migrated (section 8).",
	"## 5. Versions in names",
	"[`AGENTS.md`](../../AGENTS.md) section 8 states where a version may appear in a name and what the guards in `artifact_hygiene_test.go` check. A message of the outside-observer protocol carries its version in its `version` field, not in its name ([outside-observer protocol](../execution_lifecycle/outside_observer_protocol.md)).",
	"## 6. Where decided names are recorded",
	"A product-facing name the owner agreed to is recorded in the document that owns its contract, not on this page. The names of the reliable keyed submit (answer fields, outcomes, error codes, schema identifiers and configuration keys) are in section 18 of [submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md).",
	"## 7. Rules set by the programming languages",
	"The rules in this section are not ours: each comes with a programming language that ES uses, or with that language's standard library or tools, and we cannot change it. Code that breaks one of them either does not build, or builds and does something other than its names suggest. We adopted these rules as rules of this repository instead of ignoring them or working around them. Where we add a practice of our own on top of one, the text says so.",
	"### Go",
	"The first character of a name decides who can use it. A name declared at the top level of a package, or the name of a field or method, is exported when it starts with an upper-case letter, and then other packages can use it: the ES program in `cmd/es` calls `config.Load` from the `es/config` package. Any other name, such as `validateNomadBaseURL` in the same package, can be used only inside its own package. Go has no `public` or `private` keyword, so the case of the first letter shows at every use of a name whether it is public. Our own practice on top of this rule: a name starts with a lower-case letter unless another package needs it, which keeps each package's public surface small and lets private code change without breaking other code. Some older names start with an upper-case letter although only their own package uses them.",
	"Go's standard JSON package reads and writes only exported fields, so a Go field that it maps to a JSON field starts with an upper-case letter. The key in the JSON is the name that the field's `json` tag gives, or the Go field name when the tag gives none, and a tag of `-` leaves the field out: the Go field `Ready` with the tag `json:\"ready\"` in ES's `GET /health` answer is `ready` in JSON. When it reads JSON, the package also accepts a key in any letter case, so `READY` fills `Ready` too; this is why ES's configuration loader (`es/config`) refuses a key whose letter case differs from the way ES spells it. Under our section 1 rule, the JSON name of a request or response field is its product-facing name, and its Go field name is an internal Go name.",
	"A folder named `internal` limits who can import the code in it. Code in or below a folder named `internal` can be imported only by code in the folder that holds `internal`, or below that folder: code under `es/` can use `es/internal/ownershipnorm`, and code under `scripts/` cannot.",
	"`go test`, Go's test tool, looks for the functions it runs only in files whose names end in `_test.go`, and picks them by name. A function named `Test` followed by anything but a lower-case letter, such as `TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors`, is run as a test. The same rule names two other kinds that plain `go test` runs: `Fuzz`, a fuzz test such as `FuzzPrefixRule`, which runs on the inputs saved with it, and `Example`, an example, which runs when its last comment starts with `Output:` or `Unordered output:`. Plain `go test` runs nothing else: a benchmark, named `Benchmark` in the same way, runs only when asked for with `-bench`, and a function such as `testFolderSteps` never runs. So these function names start with an upper-case letter, although no other package calls them. Files whose names end in `_test.go` are left out of the regular build.",
	"A file name can limit where the file builds. When the part of a Go file's name before its first dot, less a final `_test`, ends in `_` and the name of an operating system, a processor or both, the file is built only for that system or processor, even when nothing inside the file says so. Go counts some systems as others here: for example, a `_linux` file also builds for Android, and a `_darwin` file for iOS (`darwin` is Go's name for macOS). So `es/app/nomad_setup_acl_linux_test.go` builds only for Linux and Android, and `scripts/remote_alpha_build_volume_ownership_darwin_test.go` only for macOS and iOS. Giving a file such an ending by accident limits where it builds, and renaming such a file can widen where it builds.",
	"## 8. Open naming questions",
	"- How ES names the JSON fields that carry a schema name. Today they are spelled `schema_version`, `schema` or `version`. Most of their values are full schema names such as `execution-substrate.reliable-submit-response/v1`; the outside-observer protocol puts a short message name in `schema` and a number in `version`. The candidates are `schema` with the full name, or `schema` with a separate `version` number, and none is chosen yet. Some of these fields sit inside signed or digested bytes, so a rename changes digests and needs a migration plan. The field that carries the keyed submit answer's schema waits on this choice.",
	"- Which existing names and answers must change to follow sections 3 and 4, and how. The unkeyed submit answer and the status answer, for example, carry `run_id` and `authority_handoff` at their top level instead of a `run` object. A review will list what moves.",
	"- Docs terms and identifiers named after a tranche, workstream or route ID: \"Tranche\", \"Workstream\", the Remote Alpha route IDs `P0c` to `P0v`, the status token `A2_AND_COMPOSITION_SOURCE_ACCEPTED_RUNTIME_GATES_OPEN`, and \"slice 0\" and \"slice 1\". These terms are product-facing, so they keep their names until the owner answers.",
	"- Whether some API routes should be a newer version of an existing resource rather than a route of their own, such as `/v1/executions:submit`.",
}

// TestNamingRulesDocsContract holds the naming rules page to the rules the
// owner agreed, keeps AGENTS.md pointing at it, and keeps the page's examples
// real: its good test name is a real test, ES's /health answer is the pair
// sections 3 and 4 describe, and the names, fields, folder, fuzz test and
// files its Go section uses as examples exist as it describes them.
func TestNamingRulesDocsContract(t *testing.T) {
	got := compactText(mustRead(t, namingRulesDoc))
	want := strings.Join(namingRulesText, " ")
	if got != want {
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		t.Errorf("%s differs from the agreed naming rules at byte %d:\n got: %q\nwant: %q\nchange a rule only with the owner's agreement, and update namingRulesText in the same change", namingRulesDoc, i, got[i:min(len(got), i+120)], want[i:min(len(want), i+120)])
	}
	assertContainsAll(t, "AGENTS.md section 8", compactText(mustRead(t, "AGENTS.md")),
		"- follow the naming rules in `.docs/system_overview/naming.md` when you choose a name")
	assertContainsAll(t, "example test", mustRead(t, "scripts/remote_alpha_root_service_paths_test.go"),
		"func TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors(t *testing.T) {")
	assertContainsAll(t, "example health answer fields", compactText(mustRead(t, "es/api/types.go")),
		"Status string `json:\"status\"`",
		"Ready bool `json:\"ready\"`")
	assertContainsAll(t, "example health answer", compactText(mustRead(t, "es/api/server.go")),
		`mux.HandleFunc("GET /health", s.handleHealth)`,
		`status := "unhealthy" if ready { status = "healthy" }`,
		"Status: status, Ready: ready,")
	assertContainsAll(t, "example exported and package-private names", mustRead(t, "es/config/config.go"),
		"package config\n",
		"func Load(path string) (Config, error) {",
		"func validateNomadBaseURL(")
	assertContainsAll(t, "example caller of an exported name", mustRead(t, "cmd/es/main.go"),
		"\"execution-substrate/es/config\"",
		"config.Load(")
	assertContainsAll(t, "example internal folder", mustRead(t, "es/internal/ownershipnorm/marker.go"),
		"package ownershipnorm\n")
	assertContainsAll(t, "example configuration loader that refuses keys in another letter case", compactText(mustRead(t, "es/config/exact_keys.go")),
		"func refuseAmbiguousKeys(document []byte, decoded any) error {",
		"if strings.EqualFold(name, key) {")
	assertContainsAll(t, "example configuration loader calls the key check", compactText(mustRead(t, "es/config/config.go")),
		"if err := refuseAmbiguousKeys(document, cfg); err != nil {")
	assertContainsAll(t, "example fuzz test with saved inputs", compactText(mustRead(t, "internal/callerallowlist/callerallowlist_test.go")),
		"func FuzzPrefixRule(f *testing.F) {",
		"f.Add(")
	for _, file := range []string{
		"es/app/nomad_setup_acl_linux_test.go",
		"scripts/remote_alpha_build_volume_ownership_darwin_test.go",
	} {
		assertContainsNone(t, "example file limited by its name alone, "+file, mustRead(t, file),
			"//go:build", "// +build")
	}
}
