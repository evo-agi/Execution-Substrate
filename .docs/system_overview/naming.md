# Naming Rules

This page collects the rules for the names chosen in this repository: folders,
files, Go names, tests, API routes and fields, error codes, schema
identifiers, configuration keys and docs terms. Where another document states a
rule in full, this page points to it.

## 1. Who chooses a name

The owner agrees to each product-facing name before it is adopted. A
product-facing name is one that a user of ES or a reader of its docs meets,
such as an API route, a request or response field, an error code, a schema or
contract identifier, a configuration key, a Nomad job metadata key or a docs
term. The author of the change brings the candidates, what each one costs and a
recommendation, explained in plain words, and waits for agreement; answering an
objection does not settle a new name. Work may go on in the meantime with the
name kept easy to change.

These names are the author's choice, made without the owner: everything under
`scripts/` (script names, their options and flags, and their output), tests,
test helpers and test files, and internal Go names. A name of any other kind
that is debated is settled with the owner too.

## 2. Name a thing after what it does

A test, test helper or test file is named after what it checks, and other code
after what it does or holds, never after the ticket, task, tranche, workstream,
review round, red-team pass, finding or pull request it came from:
`TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors`, not
`TestRedTeamFixedStepsChangeOwnersOnlyThroughDescriptors`. A comment may still
cite the finding or pull request that a check came from.

## 3. Plain words

A product-facing name says plainly what it names. Do not use a catch-all word
such as `details`, which could mean a status, a timing, an image or anything
else. A name may lean on the endpoint it appears in and on well-known
conventions instead of spelling everything out: in the answer of ES's
`GET /health`, the names `status` and `ready` are enough.

## 4. Fields of an answer

One fact goes in one field: an answer does not carry two fields that say the
same thing. The keyed submit answer carries `submission_outcome` and no
`submitted` or `status` field. This rule is about real duplicates, not about a
pair of fields that a well-known convention expects: the answer of ES's
`GET /health` keeps both `status` and `ready`, although `status` is `healthy`
exactly when `ready` is true. Do not add a field, or split one into several,
only to make an answer more explicit.

A field lives inside the thing it describes. When the payload is that thing,
its parts sit at the payload's top level. When the thing is only one part of
the payload, it becomes a named object that holds its parts, even when it has
only one or two of them, instead of fields that share a prefix:
`"run": {"id": …, "authority": {…}}`, not `"run_id"` and `"run_authority"`.

Every ES answer about a run is to carry the run as a `run` object. The keyed
submit answer is the first to do so; the existing answers keep their shape
until they are migrated (section 8).

## 5. Versions in names

[`AGENTS.md`](../../AGENTS.md) section 8 states where a version may appear in
a name and what the guards in `artifact_hygiene_test.go` check. A message of
the outside-observer protocol carries its version in its `version` field, not
in its name ([outside-observer protocol](../execution_lifecycle/outside_observer_protocol.md)).

## 6. Where decided names are recorded

A product-facing name the owner agreed to is recorded in the document that
owns its contract, not on this page. The names of the reliable keyed submit
(answer fields, outcomes, error codes, schema identifiers and configuration
keys) are in section 18 of
[submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md).

## 7. Rules set by the programming languages

The rules in this section are not ours: each comes with a programming language
that ES uses, or with that language's standard library or tools, and we cannot
change it. We adopted them as rules of this repository instead of ignoring them
or working around them. Each paragraph describes only the part of a rule that
ES meets, which may not be the whole rule, and links the language's own
documentation for the rest. Where we add a practice of our own on top of a
rule, the text says so.

### Go

The first character of a name decides who can use it. A name declared at the
top level of a package, or the name of a field or method, is exported when it
starts with an upper-case letter, and then other packages can use it: the ES
program in `cmd/es` calls `config.Load` from the `es/config` package. Any other
name, such as `validateNomadBaseURL` in the same package, can be used only
inside its own package. Go has no `public` or `private` keyword, so the case of
the first letter shows at every use of a name whether it is public. Our own
practice on top of this rule: a name starts with a lower-case letter unless
another package needs it, which keeps each package's public surface small and
lets private code change without breaking other code. Some older names start
with an upper-case letter although only their own package uses them. Go's rule:
[exported identifiers](https://go.dev/ref/spec#Exported_identifiers).

The same rule shapes ES's JSON. `Ready`, the Go field behind `ready` in ES's
`GET /health` answer, starts with an upper-case letter because Go's standard
JSON package leaves out a field such as `ready`, whose name starts with a
lower-case letter. The field's tag, `json:"ready"`, sets its JSON key. When it
reads JSON, the package also matches a key whose letter case differs, so
`{"READY": true}` sets `Ready` too; this is why ES's configuration loader
(`es/config`) refuses a key whose letter case differs from the way ES spells it.
Under our section 1 rule, the JSON name of a request or response field is its
product-facing name, and its Go field name is an internal Go name. Go's rules:
[`json.Marshal`](https://pkg.go.dev/encoding/json#Marshal) and
[`json.Unmarshal`](https://pkg.go.dev/encoding/json#Unmarshal).

A folder named `internal` limits which code can import the code in it: code
under `es/` can import `es/internal/ownershipnorm`, and code under `scripts/`
cannot. Go's rule:
[internal packages](https://pkg.go.dev/cmd/go#hdr-Internal_packages).

`go test`, Go's test tool, finds the tests it runs by their names, in files
whose names end in `_test.go`, and leaves those files out of the regular build.
In ES, a test is a function such as
`TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors`, whose name is
`Test` followed by an upper-case letter, or a fuzz test such as
`FuzzPrefixRule`, named the same way with `Fuzz`, which `go test` runs on the
inputs saved with it. So these names start with an upper-case letter, although
no other package calls them. One such name is reserved:
`TestMain(m *testing.M)` is not a test. `go test` calls it instead of running a
package's tests directly, and the tests run when it calls `m.Run`. Every ES
test package has one (see `internal/testtmpdir`). A function whose name starts
with a lower-case letter, such as `testFolderSteps`, is not a test. Go's rules,
also for benchmarks and examples:
[testing functions](https://pkg.go.dev/cmd/go#hdr-Testing_functions).

A file name can limit where the file builds.
`es/app/nomad_setup_acl_linux_test.go` holds nothing that limits where it
builds, but its name ends in `_linux` before `_test.go`, which works like a
`//go:build linux` line in the file. So by default Go builds it for Linux, and
for Android, which Go counts as Linux, but not for macOS. Likewise, by default
`scripts/remote_alpha_build_volume_ownership_darwin_test.go` builds for macOS,
which Go calls `darwin`, and not for Linux. Giving a file such an ending by
accident can limit where it builds, and renaming such a file can widen where it
builds. Go's rule:
[build constraints](https://pkg.go.dev/cmd/go#hdr-Build_constraints).

## 8. Open naming questions

- How ES names the JSON fields that carry a schema name. Today they are spelled
  `schema_version`, `schema` or `version`. Most of their values are full schema
  names such as `execution-substrate.reliable-submit-response/v1`; the
  outside-observer protocol puts a short message name in `schema` and a number
  in `version`. The candidates are `schema` with the full name, or `schema`
  with a separate `version` number, and none is chosen yet. Some of these
  fields sit inside signed or digested bytes, so a rename changes digests and
  needs a migration plan. The field that carries the keyed submit answer's
  schema waits on this choice.
- Which existing names and answers must change to follow sections 3 and 4, and
  how. The unkeyed submit answer and the status answer, for example, carry
  `run_id` and `authority_handoff` at their top level instead of a `run`
  object. A review will list what moves.
- Docs terms and identifiers named after a tranche, workstream or route ID:
  "Tranche", "Workstream", the Remote Alpha route IDs `P0c` to `P0v`, the
  status token `A2_AND_COMPOSITION_SOURCE_ACCEPTED_RUNTIME_GATES_OPEN`, and
  "slice 0" and "slice 1". These terms are product-facing, so they keep their
  names until the owner answers.
- Whether some API routes should be a newer version of an existing resource
  rather than a route of their own, such as `/v1/executions:submit`.
