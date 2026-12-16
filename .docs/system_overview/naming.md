# Naming Rules

This page collects the rules for the names chosen in this repository: folders,
files, Go names, tests, API routes and fields, error codes, schema
identifiers, configuration keys and docs terms. Where another document states a
rule in full, this page points to it.

## 1. Who chooses a name

A product-facing name is a name that a user of ES or a reader of its docs
meets: an API route, a request or response field, an error code, a schema or
contract identifier, a configuration key, a Nomad job metadata key or a docs
term. The owner agrees to each product-facing name before it is adopted. The
author of the change brings the candidates, what each one costs and a
recommendation, explained in plain words, and waits for agreement; answering an
objection does not settle a new name. Work may go on in the meantime with the
name kept easy to change.

Every other name is the author's choice, made without the owner: everything
under `scripts/` (script names, their options and flags, and their output),
tests, test helpers and test files, and internal Go names.

## 2. Name a thing after what it does

A test, test helper or test file is named after what it checks, and other code
after what it does or holds, never after the ticket, task, tranche, workstream,
review round, red-team pass, finding or pull request it came from:
`TestServiceFolderStepsChangeOwnersOnlyThroughDescriptors`, not
`TestRedTeamFixedStepsChangeOwnersOnlyThroughDescriptors`. A comment may still
cite the finding or pull request that a check came from.

## 3. Versions in names

[`AGENTS.md`](../../AGENTS.md) section 8 states where a version may appear in
a name and what the guards in `artifact_hygiene_test.go` check. A message of
the outside-observer protocol carries its version in its `version` field, not
in its name ([outside-observer protocol](../execution_lifecycle/outside_observer_protocol.md)).

## 4. Where decided names are recorded

A product-facing name the owner agreed to is recorded in the document that
owns its contract, not on this page. The names of the reliable keyed submit
(answer fields, outcomes, error codes, schema identifiers and configuration
keys) are in section 18 of
[submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md).

## 5. Open naming questions

- How ES names the JSON fields that carry a schema name. Today they are spelled
  `schema_version`, `schema` or `version`, and their values are full schema
  names such as `execution-substrate.reliable-submit-response/v1`. The
  candidates are `schema` with the full name, or `schema` with a separate
  `version` number. Some of these fields sit inside signed or digested bytes,
  so a rename changes digests and needs a migration plan. The field that
  carries the keyed submit answer's schema waits on this choice.
- Docs terms and identifiers named after a tranche, workstream or route ID:
  "Tranche", "Workstream", the Remote Alpha route IDs `P0c` to `P0v`, the
  status token `A2_AND_COMPOSITION_SOURCE_ACCEPTED_RUNTIME_GATES_OPEN`, and
  "slice 0" and "slice 1". They are product-facing, so they keep their names
  until the owner answers.
- Whether some API routes should be a newer version of an existing resource
  rather than a route of their own, such as `/v1/executions:submit`.
