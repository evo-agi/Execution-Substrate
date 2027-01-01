# First Buyer And Failure Mode

## 1. Purpose and status

This document is a working hypothesis about who would first want Execution
Substrate (ES), which problem it solves for them, and what they would have to
see. It is not a plan, and it changes no contract of ES.

Nothing here about buyers, demand or how often the problem occurs is proven.
Those statements stay hypotheses until customer conversations or dated outside
research support them. What this document says about ES itself comes from the
[claim ledger](claim-ledger.md), which names the source of each claim, its
allowed wording and its required qualifier. If the two differ, the ledger is
right.

## 2. Positioning hypothesis

For engineering teams that let AI agents work on their systems, ES is a gate
between their pipeline and their machines. The owner of the machine decides, in
rules that the owner signs, whose signed packages may run there, who may start
them, and whether they get a network. The owner can also revoke one exact
package. ES checks the exact package against that before anything starts,
refuses when a check fails or cannot be made, and reports what is actually known
about the run.

Always say with it:

- This describes the direction. No real AI coding agent has been run through
  ES end to end yet ([gap G-06](claim-ledger.md#6-gaps)).
- ES works today on one Linux machine, with Nomad and Docker on that machine.
  It is not production-ready.
- ES decides what may start. It does not make an admitted workload safe.
- The owner's rules do not see what is in a package, and they approve one exact
  package only where a rule names it ([claim B13](claim-ledger.md#3-claims)).
- ES keeps a record of what it admits and refuses, for the owner of the machine
  only. The record is not signed and is no proof to anyone else
  ([claim B12](claim-ledger.md#3-claims)).

## 3. First buyer hypothesis

The first buyer is a platform, security or infrastructure team that already
lets coding agents or other automation work without a person watching every
step, on machines that the team itself runs.

| Reader | What they must decide | What they need to see | What loses their trust |
| --- | --- | --- | --- |
| Economic buyer | Whether agents may do riskier work without adding exposure that nobody controls. | One run that was admitted and one that was refused, each with its reason, and a plain list of what ES does not do. | "Production-ready", "guaranteed safe agents", "compliance out of the box". |
| Technical champion | Whether ES fits between the pipeline and the machine without replacing the tools they have. | Which part decides what: ES admits, Nomad schedules, Docker runs the container, Vault keeps the secrets. | "Replaces your scheduler", "replaces your identity provider", "replaces your observability". |
| Day-to-day operator | What is running, who asked for it, and what to do when it must stop. | Status that says where it comes from, a cancel that is honest about being a request, and the steps to revoke a package. | "Cancel means stopped", "the log proves what happened". |
| Security reviewer | Whether the gate can be bypassed, and what happens when a check cannot be made. | Refusals for a revoked package, for changed bytes, for a caller that is not allowed and for evidence that is missing. | "Full sandbox", "least privilege solved", any claim without its limit. |
| Likely blocker | Whether this adds one more unclear authority or one more place that leaks secrets. | That ES does not handle the secrets a workload fetches from Vault, and that logs, reports and bundles decide nothing. | "Trust us", silent fallbacks, limits found only after asking. |

## 4. Failure mode hypothesis

Agents can act faster than the controls, logs and approvals around them. In
the setups this document has in mind, what an agent may reach is decided by its
own settings or instructions, and not by the owner of the machine it runs on.

| Situation | What usually exists already | What stays open | What ES does about it today | What ES does not do |
| --- | --- | --- | --- | --- |
| An agent changes code or a build script, and the result runs somewhere. | Branch protection, code review, CI. | A review shows that a change was approved. It does not decide which exact bytes may start on a machine. | Admits a package only by its digest, with verified evidence from an allowed signer, and only for a run that a rule of the owner permits. | Judge whether the code is good, or read what the agent was asked to do. |
| A package turns out to be bad after it was approved. | Reverting the change, rotating keys. | The old package can often still be started. | Refuses a revoked package or signer from the next request on. | Stop a run that has already started. Its submitter cancels it, or the operator stops its Nomad job. |
| A task needs a credential. | A secret store, access logs. | The tool that starts the task often holds the secret too. | Hands the workload an identity, and the workload logs in to Vault itself. ES does not handle what it fetches there. | Separate one workload's secrets from another's: every run that gets an identity gets the same one today ([gap G-15](claim-ledger.md#6-gaps)). Open Vault alone: such a run gets the whole network ([gap G-14](claim-ledger.md#6-gaps)). |
| A task reaches the network when it should not. | Firewalls, proxies. | Access is often given to the machine, not to the task. | Starts a run without a network unless the package asks for one, the owner's grant names both its publisher and its caller, and a rule of the owner permits it. | Limit which destinations a granted run can reach ([gap G-14](claim-ledger.md#6-gaps)). |
| Someone must explain later what ran. | Pull requests, pipeline logs, tickets. | These show the change, and not always what then ran on the machine. | Reports status, logs and a retained result to the caller that submitted the run. Keeps a record of what it admits and refuses, which only the owner of the machine can read. | Sign that record or make it proof for anyone else ([claim B12](claim-ledger.md#3-claims)), or certify anything for an audit. |

## 5. What ES promises each reader

**Security.** For runs that go through ES, the owner's configuration, signed
rules and signed trust decide what may start, and a check that fails or cannot be
made refuses the run. Say with it: this covers only runs that go through ES, and
an admitted workload can still do harm within its access.

**Platform.** ES sits in front of the scheduler and the container runtime that
the team already understands. It has a small HTTP interface: prepare, submit,
status, logs, result and cancel. Say with it: Nomad with Docker is the only
runtime today, and Nomad stays the source of truth for a submitted run.

**Operator.** ES says what it knows and where that comes from. Say with it:
status is a projection of what Nomad reports, a cancel is a request, and only a
later status shows that a run ended.

## 6. What ES is not

| ES is not | Why someone may think so | Say instead |
| --- | --- | --- |
| An AI agent | The first examples are about coding agents. | ES decides whether an agent's package may run. It adds no intelligence. |
| A user interface | Demos need something to look at. | ES is an HTTP API and operator scripts. A client can put any interface on top; that interface decides nothing for ES. |
| An identity provider | ES hands workloads an identity. | SPIRE issues that identity and Vault acts on it. ES connects them for one run. |
| A workflow engine | A run has a status and can be canceled. | ES starts one run for each submit. Planning, review, retries and acceptance belong to its client. |
| An observability product | ES returns status, logs and results. | These are evidence about one run, for the caller that submitted it. |
| A deployment platform | ES starts software on a machine. | ES admits and starts bounded runs. It does not keep services running. |
| A sandbox | ES runs workloads in containers. | Docker runs the container. ES decides whether it starts, and with what access. |

## 7. What a demo has to show

Each step needs evidence from the run that is shown, collected before the demo
([demo checklist](claim-ledger.md#7-demo-checklist)).

| Step | Question it answers | Evidence | Say aloud |
| --- | --- | --- | --- |
| Publish a package | What exactly would run? | The package digest and the signed evidence for it. | A signature says who published these bytes, not that they are good. |
| Prepare | Would this run be admitted? | A prepare that succeeds for that digest. | Prepare starts nothing and reserves nothing. |
| Refuse | What happens when something is wrong? | A refusal with its code for a revoked package, or the plain 403 for a caller that is not allowed. | A refusal is the product working. |
| Submit | Who hands the run to the scheduler? | The submit receipt with its run ID. | The receipt confirms the handoff, not that the run finished. |
| Observe | What is known now? | Status, with the source it names. | Status comes from Nomad. ES keeps no second version. |
| Cancel | Can it be stopped? | The cancel receipt, then a later status that shows the end. | The receipt alone does not prove that the run stopped. |
| Read the result | What did it leave behind? | The retained result bundle, without showing its raw contents. | ES keeps the bundle. What it means is for the client to judge. |

A demo with a real coding agent waits for gap G-06. Until then, say that the
workload shown is a script.

## 8. Signs that this is right or wrong

Signs that the buyer and the failure mode are right:

- Teams can name an agent action that surprised them, and what it cost.
- They cannot say today who may decide what an agent runs on a given machine,
  or where that rule is written.
- They ask what was refused, and not only what ran.
- They accept that ES works beside their scheduler, identity provider and
  observability tools.

Signs that they are wrong:

- The pipeline and the pull request already answer every question they have.
- They mainly want agents to write better code or to work faster.
- They need high availability, several tenants or a managed service before
  anything else matters.
- They want every single action of an agent checked. ES checks what starts, not
  each step inside it.

If most conversations show the second list, the positioning has to change, not
only its wording.

## 9. What still has to be validated

- **The buyer and the problem.** Conversations with platform, security and
  infrastructure teams about what has already happened to them. Until then,
  sections 3 and 4 are hypotheses ([gap G-11](claim-ledger.md#6-gaps)).
- **The market.** Current, dated sources for every statement about how common
  the problem is, about regulation or about other products. This document names
  no market figure and compares no product, and no public text may do so
  without a source.
- **A real agent.** One coding agent, run through ES end to end
  ([gap G-06](claim-ledger.md#6-gaps)).
- **The record.** Whether a record of each decision is worth something to a
  buyer or an auditor, before more than a first version is built.

Update the [claim ledger](claim-ledger.md) before any public text claims more
than it allows.
