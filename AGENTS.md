# Execution Substrate Agent Rules

## 1. Scope

These rules apply to the entire repository.

## 2. Purpose

This file defines how agents must operate during the current redesign phase.

The repository is in a controlled mixed state:

- some surfaces are stable enough to treat as `Current invariants`
- some active behavior is only a `Bounded slice rule`
- some active shapes exist only as a `Temporary compatibility edge`
- some architecture-defining surfaces are intentionally open as a `Reopened redesign seam`

Agents must not treat everything as frozen.
Agents must not treat everything as mutable.

## 3. Authority hierarchy

Use authority in this order:

1. `AGENTS.md` for agent operating rules
2. `PLANS.md` for allowed redesign work, active workstreams, priorities, and reopened seams
3. `.docs/system_overview/*` for architecture, contracts, boundaries, and change-governance rules
4. `.docs/execution_lifecycle/*` for lifecycle design, contract, and implementation guidance
5. current Go code and tests for factual implemented behavior

Additional rules:

- This section is the one place that states the authority order, the rank of a file in it, and which source wins when two disagree. Other documents say what they govern and which document owns a topic; they do not restate the order or say that one file or source ranks above, controls, or wins over another.
- A repository test refuses a list of known wordings of a rank in the other Markdown files, except the closed record `.docs/history/plans-record.md`. It is a regression backstop for those wordings, not a complete check: review is what keeps other documents to the rule above.
- The Remote Alpha route design records directly under `.docs/` (the `remote_alpha_operator_healthcheck_*.md` files) rank after `.docs/system_overview/*`.
- Do not use `README.md` as design authority.
- Do not treat code as design authority for cross-service behavior.
- If docs and code disagree on factual behavior, code and tests win for current behavior, and the docs must be realigned.
- If docs disagree on design intent and code does not settle it, surface a design-governance conflict instead of guessing.
- `.docs/history/plans-record.md`, the closed dated record that moved out of `PLANS.md`, is historical evidence and holds no current authority: where it differs from `PLANS.md` or from an owning `.docs/` contract, they win. It is not part of the read-first path; consult it when a change touches a surface one of its entries names.
- The files in `.docs/standing_rules/` hold standing rules that moved unreworded out of `PLANS.md`: `execution_admission_and_custody.md` holds the Workstream C admission and custody rules, `remote_alpha_operator_routes.md` holds the Remote Alpha operator route rules P0i to P0v and the Remote Alpha access contract v1, `workstream_decisions.md` holds the decision records of Workstreams A to F, and `host_and_runtime_boundary.md` holds the host and runtime boundary slice rules. They keep `PLANS.md`'s authority, second in the list above: only their location changed, and the rules above apply to them as they apply to `PLANS.md`.

## 4. Required terminology

Agents must use the redesign-phase classification model from the core docs.

- `Current invariant`: Active behavior that must not change silently.
- `Bounded slice rule`: Active behavior that is real today but may be revised explicitly.
- `Temporary compatibility edge`: Active behavior retained for continuity and required to be labeled as temporary.
- `Reopened redesign seam`: An active architecture-defining surface that `PLANS.md` explicitly keeps open for re-derivation.

Rules for use:

- Do not call a surface frozen unless an authoritative doc explicitly names it as fixed.
- Do not treat a `Reopened redesign seam` as settled architecture.
- Do not treat a `Bounded slice rule` as optional or undocumented.
- Do not preserve a `Temporary compatibility edge` by inertia.

## 5. Required workflow before changes

Before making changes:

- consult `PLANS.md`
- consult the `.docs/standing_rules/` file that holds the rules of the surface you change
- consult the relevant `.docs/` pages
- identify the affected contracts, invariants, boundaries, lifecycle rules, and seam classifications
- confirm whether the change is an extension, refinement, or re-derivation
- confirm whether the affected surface is a `Current invariant`, `Bounded slice rule`, `Temporary compatibility edge`, or `Reopened redesign seam`
- surface conflicts instead of working around them

Agents must consult `PLANS.md` before making structural changes.

## 6. Redesign-phase behavior rules

- Do not preserve a contract, boundary, DTO, path convention, or shared package role just because it already exists.
- Do not assume the current architecture is final unless the authoritative docs explicitly retain it.
- Prefer structural clarity over backward familiarity.
- Treat reopened seams as intentional change points, not as off-limits areas.
- Re-derive a surface only when `PLANS.md` marks it as reopened.
- Do not introduce a new shared kernel or shared grammar casually.
- Do not let one service's convenience leak into another service's public contract without documentation.
- Label compatibility-heavy behavior explicitly.
- Prefer explicit ownership and non-ownership over implied coupling.

## 7. Doc-first change discipline

Doc-first discipline is mandatory for:

- slice extension
- slice refinement
- re-derivation of reopened seams

Required order:

1. update `PLANS.md` when redesign scope, seam status, sequencing, or design intent changes
2. update the authoritative `.docs/` pages that define the affected contract, boundary, lifecycle rule, or ownership split
3. update or add tests that express the intended behavior
4. implement code to match

Enforcement rules:

- No architectural change without corresponding doc update.
- Docs must be updated before code changes are treated as complete.
- Code must not become the first or only statement of cross-service behavior.
- Do not silently change an invariant, boundary, or lifecycle rule.
- Do not silently widen a shared package into a new de facto kernel.

## 8. During implementation

During implementation:

- prefer documented contracts over implementation convenience
- do not bypass governance, storage, policy, or lifecycle authority boundaries
- do not introduce undocumented behavior
- do not introduce implicit coupling between services
- do not rely on implementation shortcuts as justification for architecture
- keep private details of the people and machines that run ES out of the repository, which is public: in an example, a LAN address comes from the example LAN `10.0.0.0/24` (box `10.0.0.10`, operator Mac `10.0.0.20`, gateway `10.0.0.1`) or a documentation range (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), and a home folder is `$HOME` or a placeholder account (`alice`). A real host's own addresses and paths belong in its settings files, not in the repository. The guard in `public_files_privacy_test.go` refuses any address in `192.168.0.0/16` other than that range itself, and any `/Users/<name>` or `/home/<name>` path whose name is not a placeholder account (`alice`, `intruder`, `go`)
- keep compatibility edges explicit and narrow when they are intentionally retained
- follow the naming rules in `.docs/system_overview/naming.md` when you choose a name
- keep versions out of the names you choose: a folder, a code file (`.go`, `.sh`, `.py`, an extensionless script, a Dockerfile), a Go package and an import alias carry no version; only a data file (a fixture, schema or wire sample, or any file under a `testdata` folder) may carry one, as `_vN` (`replay_header_v1.hex`). A doc, workflow or config carries its version in a field inside it, not in its name. IPv4 and IPv6 are not versions, and an API route such as `/v1/`, a contract ID or a module import path is not a name you choose. A Go type or constant name carries a version only where two versions of it coexist; otherwise the version goes in its value or a field (`reliableSubmitRequestSchema = "execution-substrate.reliable-submit-request/v1"`). The guards in `artifact_hygiene_test.go` check folder names, Go package names, import aliases, package-level type and constant names, and the name of every file that is not a data file; for them a data file is one under a `testdata` folder or one with a data-only extension (`.golden`, `.hex`, `.pem`, `.stdout`), so a JSON fixture or schema that carries a version goes under `testdata`. Function and variable names are not checked.

If a change touches a `Current invariant`, the related authoritative docs must be revised explicitly.

If a change touches a `Bounded slice rule`, the docs must still be updated explicitly.

If a change touches a `Temporary compatibility edge`, the reason, scope, and removal condition must remain documented.

If a change touches a `Reopened redesign seam`, ensure the redesign is allowed by `PLANS.md` and documented before implementation.

## 9. After changes

After changes:

- update `PLANS.md` when redesign intent, seam status, or active workstream implications changed, by editing the section that states them; do not add a dated status entry to `PLANS.md` or to its closed record, and say what the change did in its pull request description instead
- update the `.docs/standing_rules/` file in place when a standing rule it holds changed, also without a dated status entry
- update `.docs/system_overview/` when architecture, contracts, boundaries, or governance changed
- update `.docs/execution_lifecycle/` when lifecycle design, contract, or implementation behavior changed
- ensure docs, tests, and code describe the same current reality

Do not leave the repository in a state where code, tests, and docs disagree about authoritative semantics.

## 10. Conflict handling

If you discover drift or a design conflict:

- stop broadening the affected surface
- identify whether the issue touches an invariant, bounded rule, compatibility edge, or reopened seam
- classify the issue as unintended drift, temporary compatibility behavior, deliberate redesign change, or design-governance conflict
- realign docs before treating the implementation as complete

Do not work around a conflict by adding more hidden behavior.

## 11. Specific enforcement rules

- ALWAYS consult `PLANS.md` and `.docs/` before making changes.
- NEVER implement structural redesign without first checking whether the surface is reopened in `PLANS.md`.
- NEVER let code become the design source of truth for cross-service behavior.
- NEVER preserve an existing structure solely because it is already implemented.
- NEVER introduce implicit cross-service coupling.
- PREFER documented ownership boundaries over convenience reuse.
- PREFER explicit compatibility labeling over silent shape retention.

## 12. Capability probing rules

- ALWAYS consult `.docs/system_overview/capability_probing.md` when adding or changing capability-sensitive validation.
- NEVER introduce OS-based branching for capability-sensitive behavior.
- ALWAYS validate capability by behavior or static resource checks, not by platform labels.
- ENFORCE capability only at validation boundaries.
- FAIL fast when a required capability cannot be proven; do not add fallback behavior.
