# Commercialization Claim Ledger

## 1. Purpose and status

This ledger lists what may be said in public about Execution Substrate (ES),
what must be said with it, and what must not be said. Use it before writing a
page, a deck or a demo script.

It records claims. It makes none true, it changes no contract, and it is not a
plan. When this ledger and a contract differ, the contract is right and the
ledger needs an edit.

Claims about buyers and demand live in
[First Buyer And Failure Mode](first-buyer-and-failure-mode.md) as hypotheses.

References cite sections, never lines, because lines move with every edit. A
source without a repository name is in this repository. Infrastructure Manager
(IM) is a separate repository; its sections were read at its commit
`9623f5c59d4290ff0e07d9ffd46b2f20e0c246aa`.

Claim and gap numbers are never used again for something else. With three
exceptions, numbers missing from the lists below belonged to claims about Control
Plane, a console and orchestrator that is retired as a client of ES, or were
folded into another claim. The exceptions belonged to gaps that are closed: ES
now keeps a record of what it admits and refuses (B12), and it runs only what a
rule that the owner signed permits, which can be one exact package (B13).

## 2. Statuses

| Status | Meaning |
| --- | --- |
| `can say now` | A contract or a shipped document of this repository supports it. |
| `say with qualifier` | True only within the limit in the "Say with it" column. The limit is part of the claim. |
| `show, then say` | True in general, but a demo may say it only about a run whose evidence was collected for that demo. |
| `later` | A direction. Say that it does not exist yet. |
| `unproven` | Needs evidence from outside this repository, such as customer conversations or a dated source. |
| `must not say` | It contradicts a contract or promises something ES does not do. |

## 3. Claims

### Positioning

| ID | Claim | Status | Say with it | Source |
| --- | --- | --- | --- | --- |
| A1 | ES is a gate that decides whether an exact, published package may run on a Linux machine its owner operates, and that reports what is actually known about the run. | `say with qualifier` | One Linux host with Nomad and Docker. Not production-ready. | [README § Current status](../../README.md#current-status); [MVP § Frozen MVP claim](../mvp.md#frozen-mvp-claim) |
| A2 | ES is not an AI agent. It decides whether an agent's package may run. | `can say now` | No real coding agent has been run through ES yet (G-06). | [README § Components](../../README.md#components) and [§ Current status](../../README.md#current-status) |
| A3 | ES is for teams that let agents or other automation work on machines they run themselves. | `unproven` | "Our first buyer hypothesis". | [First buyer hypothesis](first-buyer-and-failure-mode.md#3-first-buyer-hypothesis) |
| A4 | Agents can act faster than the controls, logs and approvals around them. | `unproven` | "The problem we want to test". | [Failure mode hypothesis](first-buyer-and-failure-mode.md#4-failure-mode-hypothesis) |
| A6 | ES works with the tools that run a workload and does not replace them: Nomad schedules, Docker runs the container, SPIRE issues the identity, Vault keeps the secrets. | `can say now` | These four are what ES works with today. | [README § Components](../../README.md#components); [boundaries § 8](../system_overview/boundaries.md#8-es-boundary) |

### Admission

| ID | Claim | Status | Say with it | Source |
| --- | --- | --- | --- | --- |
| B1 | ES admits a run only after it has verified the package's signed evidence and checked the package against the runtime trust that the owner publishes. | `show, then say` | Only for runs that go through ES. | [Lifecycle contracts § 5](../execution_lifecycle/contracts.md#5-prepare-contract) and [§ 6](../execution_lifecycle/contracts.md#6-submit-contract) |
| B8 | When a check fails or cannot be made, ES refuses the run. | `show, then say` | An allowed caller gets a code with each refusal. A caller that is not allowed gets a plain 403 without one. A refusal by the owner's rules does not say what they say. | [Lifecycle contracts § 13](../execution_lifecycle/contracts.md#13-failure-and-status-code-matrix) |
| B12 | ES keeps a record of what it admits and refuses, and why. | `say with qualifier` | The record is private to the owner of the host and not signed. It is no proof to anyone else, because the owner can write a new one. Some requests have no entry, such as those of a caller that is not allowed. | [Lifecycle contracts § 5C](../execution_lifecycle/contracts.md#5c-admission-decision-record-contract) |
| B13 | ES runs only what a rule that the owner signed permits. | `show, then say` | Only for runs that go through ES. The rules see who asks, which package it is and who published it, and the limits, network and mounts of the run. They do not see what is in the package, so the owner trusts its publisher for that. They approve one exact package only where a rule names it. | [Lifecycle contracts § 5D](../execution_lifecycle/contracts.md#5d-owner-policy-contract) |
| B9 | ES refuses a revoked package or signer from the next request on. | `show, then say` | It counts once EGS has restarted with the new list, and it does not stop a run that has already started. It names one package or one signer: the same bytes published by someone else, or with another intent or type, are a new package. | [Lifecycle contracts § 5](../execution_lifecycle/contracts.md#5-prepare-contract); runbook "Governed Execution ES Revoke An Artifact Or Signer" |
| B10 | A run has no network unless its package asks for one, the owner's grant names both the publisher and the caller, and a rule that the owner signed permits it. | `say with qualifier` | A granted run gets the whole network of its host configuration. There is no list of allowed destinations yet (G-14). | [Lifecycle contracts § 5B](../execution_lifecycle/contracts.md#5b-workload-grants-contract) and [§ 5D](../execution_lifecycle/contracts.md#5d-owner-policy-contract) |
| B2 | ES runs a package with a runtime profile that it selects, and refuses a request for any other profile. | `can say now` | There are two profiles: `static-script/default`, and `agent/v1` where the owner has enabled it. | [Lifecycle contracts § 4B](../execution_lifecycle/contracts.md#4b-runtime-profile-compatibility-matrix) |
| C1 | ES owns the admission decision and the handoff to the scheduler. | `can say now` | For runs that go through ES. | [Boundaries § 8](../system_overview/boundaries.md#8-es-boundary) |
| C2 | The contract endpoint says which contract an ES instance supports. | `can say now` | It is not health, readiness or permission to run. | [Lifecycle contracts § 4A](../execution_lifecycle/contracts.md#4a-producer-contract-declaration) |
| C3 | Prepare runs the admission checks and starts nothing. | `can say now` | It creates no run and reserves nothing. Submit checks again. | [Lifecycle contracts § 5](../execution_lifecycle/contracts.md#5-prepare-contract) |
| C11 | ES checks what a host can do by trying it or by reading a fixed resource, not by the name of its operating system. | `say with qualifier` | Only for checks that depend on a capability of the host. | [Capability probing § Core Principle](../system_overview/capability_probing.md#core-principle) and [§ Placement Rules](../system_overview/capability_probing.md#placement-rules) |

### Runs, results and cancel

| ID | Claim | Status | Say with it | Source |
| --- | --- | --- | --- | --- |
| C4 | Submit hands an admitted run to Nomad and returns a run ID. | `can say now` | The receipt confirms the handoff, not that the run finished. | [Lifecycle contracts § 6](../execution_lifecycle/contracts.md#6-submit-contract) |
| B3 | ES reports what Nomad says about a run and names that source. | `show, then say` | Status is a projection. ES keeps no second version of the run's state. | [Lifecycle contracts § 7](../execution_lifecycle/contracts.md#7-status-contract) |
| C6 | The revision in a status answer tells a caller that ES saw something new about the same run. | `can say now` | It is opaque. It orders nothing, compares only within one run and permits no write. | [Lifecycle contracts § 7](../execution_lifecycle/contracts.md#7-status-contract) |
| B11 | Only the caller that submitted a run can read its status, logs and result, or cancel it. | `can say now` | The operator of the host can still read and stop it there. | [Lifecycle contracts § 4](../execution_lifecycle/contracts.md#4-caller-authorization-contract) |
| B4 | A caller can ask ES to cancel its run. | `show, then say` | "Requests a stop", never "stopped". Only a later status shows that the run ended. | [Lifecycle contracts § 10](../execution_lifecycle/contracts.md#10-cancel-contract) |
| B5 | ES can keep the files a workload leaves in its result folder as one bundle for the caller. | `show, then say` | "When the workload wrote any". ES does not interpret or judge them. | [Lifecycle contracts § 9](../execution_lifecycle/contracts.md#9-result-contract) |
| B6 | Status, logs and the retained result help a person review a run. | `say with qualifier` | They are evidence, not approval, and no audit certificate. What ES decided on a request is in a record of its own (B12). | [MVP § Explicit non-claims](../mvp.md#explicit-non-claims); [lifecycle contracts § 16](../execution_lifecycle/contracts.md#16-deliberate-absences) |

### Identity and secrets

| ID | Claim | Status | Say with it | Source |
| --- | --- | --- | --- | --- |
| D1 | ES hands a workload an identity that SPIRE issues. | `say with qualifier` | Every run that gets an identity gets the same one today (G-15). A run on the profile `agent/v1` gets none. | [Runtime identity handoff § 2](../system_overview/runtime_identity_handoff.md#2-decision-summary) and [§ 11.1](../system_overview/runtime_identity_handoff.md#111-what-f1-changes-and-why) |
| D3 | A workload logs in to Vault itself. ES does not handle its tokens or secrets. | `can say now` | For workloads that use Vault, which a run on the profile `agent/v1` cannot. Such a run needs a network grant, and that opens the whole network of its host configuration (G-14). | [Runtime identity handoff § 2](../system_overview/runtime_identity_handoff.md#2-decision-summary) and [§ 5](../system_overview/runtime_identity_handoff.md#5-ownership-and-non-ownership) |
| C7 | The authority handoff in a submit or status answer says which profile, identity endpoint and Vault settings ES chose for the run. | `can say now` | It is evidence without secrets. It proves no login, lease or approval. For a run on the profile `agent/v1` it says that the run has no identity. | [Lifecycle contracts § 6](../execution_lifecycle/contracts.md#6-submit-contract) and [§ 7](../execution_lifecycle/contracts.md#7-status-contract) |
| D4 | ES replaces an identity provider or an enterprise access system. | `must not say` | No qualifier makes it true. | [Runtime identity handoff § 5](../system_overview/runtime_identity_handoff.md#5-ownership-and-non-ownership) |

### Remote Alpha and Infrastructure Manager

| ID | Claim | Status | Say with it | Source |
| --- | --- | --- | --- | --- |
| F4 | Remote Alpha is a test setup of ES on one remote Linux host, reached directly over mutual TLS. | `can say now` | Not production, not highly available, not for several tenants, and no general way to deploy ES. | [MVP § Explicit non-claims](../mvp.md#explicit-non-claims); [Remote Alpha § Non-Goals](../system_overview/remote_supported_host_alpha.md#non-goals) |
| F2 | IM collects readiness evidence about that host and packs it into a redacted support bundle. | `say with qualifier` | Evidence only: it controls no run and proves none. IM still builds its profile and readiness report for Control Plane (G-19), and a bundle is shared only after its own check (G-12). | IM `.docs/remote-supported-host-alpha.md`, "IM Role" and "Boundaries"; IM `.docs/remote-supported-host-support-bundle.md`, "Bundle Ownership" and "Redaction Policy" |

### Later

| ID | Claim | Status | Say with it | Source |
| --- | --- | --- | --- | --- |
| G1 | ES can send its evidence to observability tools. | `later` | Nothing is exported today. | none |
| G2 | ES can work with an enterprise identity provider. | `later` | Nothing is designed yet. ES would still decide admission itself. | none |
| G12 | ES can start runs through other runtimes, such as an agent sandbox. | `later` | Nomad with Docker is the only runtime today. | none |

## 4. Wording that is safe to use

- Decide whose packages may run on your machine and who may start them. ES
  checks the exact package before it starts.
- If a check fails or cannot be made, the run does not start.
- A revoked package is refused from the next request on. Runs that already
  started have to be canceled.
- ES works with Nomad, Docker, SPIRE and Vault, and replaces none of them.
- A workload that uses Vault fetches its secrets itself. ES does not handle
  them. All workloads that get an identity share one today, so their secrets
  are not separated from each other.
- A cancel is a request. A later status shows what happened.
- Logs, results and reports are evidence. They decide nothing.
- ES works today on one Linux machine with Nomad and Docker. No real coding
  agent has been run through it yet.

## 5. Wording to avoid

| Do not say | Why | Say instead |
| --- | --- | --- |
| Production-ready platform for autonomous work | ES claims no production readiness, high availability or multi-tenant use. | A working, bounded gate on one Linux machine. |
| Makes agents safe; every agent action is checked | ES checks what starts. It does not watch each step of an admitted workload. | ES decides which exact package may start, for whom, and with what access. |
| Runs any vendor's agent | That is the goal. No real agent has been run through ES yet (G-06). | Built toward running any vendor's agent. |
| Sandbox; least privilege; rootless | Docker isolates the container, and the runtime still starts as root before it drops to the workload's user. | Runs admitted workloads in Docker containers. |
| Blocks dangerous commands; detects malware | ES does not look at what a script does, and the owner's rules do not see it. | Refuses a package whose signed evidence is missing or not valid, and a run that no rule of the owner permits. |
| Stops an agent at once; canceled means stopped | A cancel is a request to Nomad. | Requests a stop, and shows later whether the run ended. |
| Revocation kills running agents | It refuses the next request. | Refuses a revoked package from the next request on. |
| Audit trail; proof for auditors; compliant | ES does not sign its record of what it decided, the owner can write a new one, and no auditor has reviewed it. | A private record of what ES admits and refuses, and status, logs and results that help a person review a run. |
| Keeps a record of every decision | A caller that is not allowed gets no entry, and an ES that is killed while it judges a request can leave none. | Keeps a record of what it admits and refuses, with its limits (B12). |
| Limits where an agent can connect, or what it may spend | A granted run is not limited by destination, and ES counts no spending. | No network unless the owner grants it. |
| Replaces an identity provider, a workflow engine, an observability product or a deployment platform | ES does none of these jobs. | Works beside them. |
| Open source | The repository has no license file. | The source can be read on GitHub. |
| Remote Alpha is remote deployment | It is one test host. | A bounded test setup on one remote Linux host. |
| Logs, reports or bundles prove what happened | They are evidence with a named source. | They support a review of the run. |

## 6. Gaps

Each gap blocks a claim. Remove the block only when the named proof exists.

| ID | Blocks | Missing | What would close it |
| --- | --- | --- | --- |
| G-01 | "Production-ready" | A production contract, operations guidance, reliability proof and an independent security review. | A production-readiness milestone of its own. |
| G-02 | "Highly available", "multi-tenant" | A design for more than one host and for tenants that do not trust each other. | An accepted design, then proof. |
| G-03 | "Deploys to any remote host" | Installing and maintaining ES on a fresh host. | A contract for it and a repeatable proof. |
| G-04 | "Works with your identity provider" | An integration and its contract. | One working integration, named with its limits. |
| G-05 | "Exports to your observability tools" | A stable export format and one consumer. | One working export. |
| G-06 | "Runs coding agents" | One real AI coding agent, run through ES end to end: published, admitted, run, observed, with its result retained. | A recorded run, together with one refused run of the same agent package. |
| G-07 | "Least privilege", "sandbox" | A runtime that needs no root at the start, and proof of what an admitted workload can reach. | Hardening work with behavior-based proof. |
| G-08 | "Guaranteed stop" | Proof that a cancel ends a run within a known time. | Tests that define the conditions and measure it. |
| G-11 | Any statement about the buyer, the market or how common the problem is | Customer conversations or dated outside sources. | Notes from conversations about past events, or cited research. |
| G-12 | Showing or sharing an IM support bundle | Proof for that bundle that its redaction, its list of denied content and its labels are right. | The checks that IM documents, run on the bundle that is shared. |
| G-14 | "Limits where a workload can connect" | An allowed list of destinations for a granted run. | Egress lanes, shown to block a destination that is not listed. |
| G-15 | "Each workload has its own identity and secrets" | A separate identity for each named workload. | The identity part of the workload grants contract, implemented. |
| G-16 | "Limits what an agent spends" | A spending limit on the model key of a run. | A run that is refused more spending at its limit. |
| G-19 | Showing an IM readiness report as evidence for ES | An IM report that does not need Control Plane. Today it accepts only a setup with the runtime profile that ES has retired. | A change in the IM repository. |

## 7. Demo checklist

Check every line before a demo. Each claim shown needs evidence from the run
that is shown, and its qualifier said aloud.

| Shown in the demo | Claims | Evidence collected | Qualifier said |
| --- | --- | --- | --- |
| The exact package and its signed evidence | A1, B1 | [ ] | [ ] |
| Prepare succeeds and starts nothing | C3 | [ ] | [ ] |
| A refusal, with its code or its plain 403 | B8, B9 | [ ] | [ ] |
| A run that a rule of the owner permits, and one that no rule permits | B13 | [ ] | [ ] |
| The submit receipt | C4 | [ ] | [ ] |
| Status with its source | B3 | [ ] | [ ] |
| A cancel, and a later status that shows the end | B4 | [ ] | [ ] |
| The retained result, without its raw contents | B5 | [ ] | [ ] |
| Any identity or secret handling | D1, D3 | [ ] | [ ] |
| Remote Alpha, if it is the host | F4 | [ ] | [ ] |

Before anyone outside sees it:

- Nothing on screen shows a secret, a key, a token, a certificate, an
  environment value, a prompt, a private path or a home network address.
- No statement about buyers, markets or other products is made without a dated
  source.
- What ES does not do is said before someone asks.
