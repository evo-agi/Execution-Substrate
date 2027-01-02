# Execution Substrate

Execution Substrate (ES) decides whether an exact, published piece of software
may run on a Linux machine you operate. If it may, ES runs it there through
Nomad and Docker and reports back what is actually known about the run.

The project's longer-term aim is to let any vendor's AI agent run on hardware
its owner controls, admitted under the owner's rules before it starts. That is
a goal, not a current capability. See [Current status](#current-status) for
what works today.

## How it works

```mermaid
flowchart LR
    Publisher(["Publisher"])
    Caller(["Caller"])

    subgraph Host["Your Linux host or VM"]
        AGS["AGS"]
        ES["ES"]
        ARS["ARS"]
        EGS["EGS"]
        Nomad["Nomad"]
        SPIRE["SPIRE"]
        Vault["Vault"]
        Task["Docker container<br/>(workload)"]
    end

    Publisher -->|"publish"| AGS
    AGS -->|"sign and store"| ARS
    Caller -->|"prepare<br/>submit<br/>status<br/>cancel"| ES
    ES -->|"read package<br/>read evidence"| ARS
    ES -->|"read trust<br/>(each admission)"| EGS
    ES -->|"submit job"| Nomad
    Nomad -->|"schedule"| Task
    Task --> |"read identity"| SPIRE
    Task --> |"log in<br/>read secrets"| Vault
```

ARS is the Artifact Registry Service, AGS the Artifact Governance Service, EGS
the Execution Governance Service, and ES the Execution Substrate service
itself. [Components](#components) below says what each part does.

1. **Publish.** A publisher sends a workload package to AGS: an archive with
   the code to run, plus what it declares (the environment variables and mount
   points a caller may fill in, whether it needs the network, and so on). AGS
   records signed evidence of exactly what was published and stores both in
   ARS. A caller can set or mount only what the package declares.
2. **Admit.** A caller asks ES to run that exact package. ES reads the package
   and its evidence from ARS and checks them against the signed runtime trust
   that EGS publishes. ES asks EGS for that trust at each admission, so a
   revocation applies to the next request. Missing or
   corrupt evidence means the request is refused. `prepare` runs these checks
   on the requested package without starting anything; `submit` runs them and
   then hands the run off. For a mount, `prepare` checks only the form of the
   mount request: its digest, target path and declared target. It does not look
   up a mounted artifact, its signature or a revocation; `submit` does.
3. **Run.** ES submits a job to Nomad, which starts the workload in a Docker
   container. Every run but those on the agent runtime profile gets an identity
   from SPIRE before its workload starts. A workload that needs secrets logs in
   to Vault with it itself, so ES does not handle the workload's tokens or
   secrets.
4. **Observe.** The caller reads status, logs and the retained result through
   ES, and can ask ES to cancel. Status is derived from what Nomad reports. A
   cancel is a request to stop, not proof that the workload has stopped.

Each of the four services in this repository (ARS, AGS, EGS and ES)
requires mutual TLS on every connection. MAGS, an optional add-on, does too,
but for the address where runs call it and for the vendor, to which it shows no
certificate. Routes that check who is calling read a SPIFFE ID from the
caller's certificate, and each service allows only the identities named for it.

## Current status

ES is a working, bounded platform. It is not a finished product.

- **Works today:** the publish, admit, run and observe path above, on one
  Linux host or VM with Nomad and Docker on the same machine. GitHub Actions
  builds, vets and tests the Go module on Linux on every pull request, and
  runs the tests of the operator scripts package on macOS as well.
- **Not yet done:** no real AI coding agent has been run through ES end to
  end. Live agent proof is an open gap (G-06 in the [claim
  ledger](.docs/commercialization/claim-ledger.md)).
- **Not claimed:** production readiness, high availability, multi-tenant use,
  a general remote deployment architecture, or a complete installer for a
  fresh host (see the [MVP claim](.docs/mvp.md)).
- **In progress:** current work and open design questions are tracked in
  [PLANS.md](PLANS.md).

## Components

| Part | What it does |
| --- | --- |
| ARS (Artifact Registry Service) | Artifact storage. Keeps published packages and their evidence, checks their integrity, and lets ES find them. |
| AGS (Artifact Governance Service) | Publication. Accepts a package, records signed evidence of exactly what it is, and writes both to ARS. |
| EGS (Execution Governance Service) | Runtime trust. Publishes the signed statement of which signers and artifacts ES may trust. |
| ES (Execution Substrate) | Admission and execution. Checks a request, submits the run to Nomad, and reports status, logs, results and cancellation. |
| Nomad | Schedules runs. Once a run is submitted, Nomad is the source of truth for its lifecycle. |
| Docker | Runs the workload's container under Nomad. |
| SPIRE | Issues workload identities (SPIFFE IDs). |
| Vault | Holds secrets. A workload gets them by logging in with its own identity. |

Optional add-ons live in `addons/`. ES and every run that does not use an add-on
work without it, and no other code in this repository may need it.

| Add-on | What it does |
| --- | --- |
| MAGS (Model Access Governance Service) | The way from a run to a model API, for runs such as coding agents. Holds the vendor keys, lets a run use only the models that the owner listed, and stops it at its spending cap. A run reaches it only when the owner grants it an egress lane that leads there. |

ARS, AGS, EGS and ES are the Go services in this repository. Nomad,
Docker, SPIRE and Vault are third-party software that ES uses. In the terms of
the design docs, this repository contains the current Go implementation of the
platform's governed publication, storage, policy, admission, and bounded
execution system.

Words used here:

- **Workload:** the program a caller wants to run, packaged and published
  through AGS.
- **Admission:** ES's decision, before anything starts, that this exact
  package may run with this request.
- **Evidence:** the signed record AGS writes about a package, which ES checks
  before admission.
- **Retained result:** files the workload writes under
  `/execution/run/result`, which ES may keep as one opaque bundle for the
  caller to download.

## Operator Quick Start

You need one Linux host or VM with Docker and Nomad, plus `curl`, `python3`,
`tar` and `gzip`, and the TLS material and service config described in the
bring-up runbook. A Mac is not a supported ES host: the owner retired the
Ubuntu VM on a Mac that ran the supported local setup as an ES host on
2026-12-18.

For the current bounded execution slice, the preferred operator path is:

1. Follow [.runbooks/system/Governed Execution ES System Bring-Up.md](.runbooks/system/Governed%20Execution%20ES%20System%20Bring-Up.md)
2. Use `scripts/01_bringup.sh up` for the cohesive local bring-up path
3. Use `scripts/01_bringup.sh check` to re-check service health, prepare-ready state, and submit-ready state
4. Use `scripts/60_execute_loop.sh .examples/execution_loop/static_script_success.input.json` for the bounded end-to-end smoke path
5. Use `scripts/01_bringup.sh down` to stop the managed stack

### Operator notes

The lower-level readiness helper remains `scripts/10_health_check.sh`. In the current slice, ES `/health` proves only admission-oriented service health; the operator path now layers workload-zone Vault runtime-config validation plus Nomad/Docker checks on top before claiming submit readiness.
For those operator-facing helpers, the caller credentials are `CALLER_CERT` and `CALLER_KEY`, the certificate and key of the caller identity they call AGS and ES as; `service/deployment` is no longer a co-equal hot-path caller identity for AGS or ES in this bounded slice.
The operator-facing publish / prepare / submit / lifecycle helpers now classify failures into bounded categories and point back to the compact troubleshooting matrix in [.runbooks/system/Governed Execution ES System Bring-Up.md](.runbooks/system/Governed%20Execution%20ES%20System%20Bring-Up.md). That matrix is the current operator reference for:

- which readiness check is authoritative
- which service logs matter most
- when retained staging is useful
- what next action to take

The bounded diagnostics collector is `scripts/70_diagnostics.sh`. Use `--category auth|trust|runtime-config|readiness|substrate|execution|input|policy` or `--run-id run-...` to gather the exact logs/check outputs already named by that troubleshooting matrix. Then use `scripts/71_diagnostics_summary.sh <bundle_dir|bundle.json>` to print a compact summary of the collected bundle.

When a later helper reports a readiness or substrate problem, re-run `scripts/01_bringup.sh check` first instead of inferring readiness from a single endpoint call, then use that troubleshooting matrix or `scripts/70_diagnostics.sh`.

In the current bounded execution slice, every exclusively created
`execution.staging_root_dir/<run_id>` remains retained after claim, including
failed, ambiguous, accepted, successful, canceled, lost, and result-publication
outcomes. Workloads may write terminal result files under
`/execution/run/result`; ES may retain those as an independent opaque bundle
under `execution.results_root_dir`, but result publication never authorizes
staging deletion. Automatic whole-run-root reclamation is not implemented.

Remote Alpha existing-host ES writable-state readiness, readiness staging,
service-user migration, ownership preparation, rollback generation, and
old-root planning routes are retired fixed tombstones. Archived v1 artifacts
are historical evidence only, no live operator route parses or projects their
retired schemas, and no v2 replacement exists for that retired ES writable-
state/service-user migration family. The unrelated current EGS hardening v2
schema remains current. Future infrastructure recovery requires a separately
selected fresh-host setup contract, but this
repository does not currently provide a complete supported fresh-host ES
provisioner; old or nonempty host reuse remains blocked without a separately
governed migration contract.

## Repo Structure

High-level layout:

- `ars/`, `ags/`, `egs/`, `es/` for the four Go services, one folder each
- `addons/` for optional add-ons, one folder each: `addons/mags/`
- `cmd/` for the programs: one per service, plus `es-runtime-support` and `es-workload-api-mock`. An add-on keeps its programs in its own folder, such as `addons/mags/cmd/mags`
- `internal/` for code that several services share: the shared contracts in `internal/contracts/`, caller authentication in `internal/callerauth/` and `internal/callerallowlist/`, the exact-key check of config files in `internal/exactkeys/`, HTTP and logging helpers in `internal/httpx/` and `internal/observability/`, the refusal of signing keys anyone can know in `internal/knownkeys/`, the services' way to the store that holds their secrets in `internal/secretstore/`, the limit for configured timeouts in `internal/timeoutlimit/`, and test helpers in `internal/testacl/`, `internal/testports/`, `internal/testroot/`, `internal/testtmpdir/` and `internal/testutil/`
- `.docs/` for authoritative design, contract, boundary, lifecycle, and governance docs
- `.runbooks/` for operator-facing bring-up and verification steps
- `scripts/` and `.examples/` for local verification helpers and inputs

The folder of every service and add-on has the same shape:

- `api/` holds the HTTP handlers.
- `app/` starts the service.
- `config/` holds the config file format and its loader.
- `contract/` holds the types that another service's code needs, and imports no service code. Only a service that others read has one: `ars/contract` (artifact discovery records) and `egs/contract` (the signed trust policy).
- Other packages are named for what they do, such as `ars/store` or `es/admission`.
- `internal/` holds packages that only that service may use. For example, `es/internal/staticarchive` is shared by ES's admission code and its runtime helper.

Apart from the repository-wide tests at the repository root, Go code lives only in the four service folders, `addons/`, `cmd/`, `internal/` and `scripts/`. Nothing outside the folder of an add-on may import from it, not even a test, so everything else builds without it. One service's code reaches another service only through that service's `contract/` package. A test may also start another service in-process through its `app/` and `config/` packages. `service_layout_test.go` checks these rules and lists by file, each with its reason, the few imports that go further: some test files, and a few tools under `scripts/internal/` that check or read a service's files with that service's own code, such as the ES upgrade script's config check (`scripts/internal/esconfigcheck`).

## Where To Start

This section is an index for contributors and coding agents. Use the README as a navigation entrypoint only. For architecture, contracts, boundaries, lifecycle semantics, and redesign intent, read the docs below.

The repository is operating as a bounded platform with explicit reopened
seams. The current system is coherent and implemented. Some
architecture-defining seams remain intentionally reopened in `PLANS.md`, but
rewrite-by-default is no longer the operating stance. Design intent lives in
`PLANS.md` and `.docs/`.

Read these in order:

1. [AGENTS.md](AGENTS.md) for repository operating rules
2. [PLANS.md](PLANS.md) for current work, redesign scope, and reopened seams
3. [.docs/system_overview/architecture.md](.docs/system_overview/architecture.md) for the top-level system map
4. [.docs/system_overview/contracts.md](.docs/system_overview/contracts.md) for cross-service contracts
5. [.docs/system_overview/boundaries.md](.docs/system_overview/boundaries.md) for ownership and non-ownership
6. [.docs/system_overview/evolution.md](.docs/system_overview/evolution.md) for change-governance rules
7. [.docs/execution_lifecycle/design.md](.docs/execution_lifecycle/design.md) for lifecycle design
8. [.docs/execution_lifecycle/contracts.md](.docs/execution_lifecycle/contracts.md) for lifecycle public contract
9. [.docs/execution_lifecycle/implementation.md](.docs/execution_lifecycle/implementation.md) for lifecycle implementation paths

Supporting references:

- `.docs/standing_rules/` for the standing rules that moved out of `PLANS.md`: [the Workstream C admission and custody rules](.docs/standing_rules/execution_admission_and_custody.md), [the Remote Alpha operator route rules P0i to P0v and access contract v1](.docs/standing_rules/remote_alpha_operator_routes.md), [the decision records of Workstreams A to F](.docs/standing_rules/workstream_decisions.md) and [the host and runtime boundary slice rules](.docs/standing_rules/host_and_runtime_boundary.md)
- [.docs/history/plans-record.md](.docs/history/plans-record.md) for the closed dated record that moved out of `PLANS.md` on 2026-11-24 (status entries and selection history); it is historical evidence, so read it only when a change touches a surface it names
- [.docs/execution_lifecycle/run_record.md](.docs/execution_lifecycle/run_record.md) for the run record: what ES itself keeps about each run it admits, and what it is to keep later
- [.docs/system_overview/configuration.md](.docs/system_overview/configuration.md) for current config requirements
- [.docs/system_overview/egress_lanes.md](.docs/system_overview/egress_lanes.md) for the planned egress lanes: what a run may reach over the network
- [.docs/system_overview/egress_lanes_on_a_host.md](.docs/system_overview/egress_lanes_on_a_host.md) for the closed networks and firewall rules of egress lanes on a Linux host, and the tool that makes them
- [.docs/system_overview/addons.md](.docs/system_overview/addons.md) for the planned add-ons: optional services that give runs something, and what ES and an add-on ask each other
- [.docs/system_overview/model_access_governance.md](.docs/system_overview/model_access_governance.md) for the first add-on, MAGS: the service that holds the model keys and stops a run at its spending cap
- [.docs/system_overview/secret_store.md](.docs/system_overview/secret_store.md) for how the services get their secrets and signatures from a secret store
- [.docs/system_overview/named_workload_identities.md](.docs/system_overview/named_workload_identities.md) for the planned build of named workload identities: the order of the work, SPIRE, Vault and what the owner has to do
- [.docs/system_overview/observability.md](.docs/system_overview/observability.md) for observability rules
- [.docs/system_overview/capability_probing.md](.docs/system_overview/capability_probing.md) for capability-sensitive validation rules
