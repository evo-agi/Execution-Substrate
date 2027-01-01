package executionsubstrate_test

import "testing"

const namedWorkloadIdentitiesDoc = ".docs/system_overview/named_workload_identities.md"

// namedWorkloadIdentitiesText is the whole page on building named workload
// identities, one heading, paragraph, list item or table row per entry, with
// its whitespace collapsed. The page is a security design, most of it written
// before its code, so the test holds it word for word: a change that adds,
// drops or rewords a rule fails here until the change updates this list too,
// which puts the edit in front of review.
var namedWorkloadIdentitiesText = []string{
	"# Building Named Workload Identities",
	"A named workload identity lets one workload log in to the workload-zone Vault and read its own secrets and no other workload's. What such an identity is, who picks it and what cutting one off means is fixed in `.docs/system_overview/runtime_identity_handoff.md`, section 11, and in `.docs/execution_lifecycle/contracts.md`, section 5B, called the decision and the grants contract below. This page says how it is built: in which order, with which parts, and what the owner has to do.",
	"## 1. Status",
	"The first step of section 2, WI-3b, has landed in ES and in the scripts that set it up: no run has an identity. What is left of it is on a host that still has the SPIRE entry of the shared identity (section 3). Nothing else on this page is implemented. Each step moves its part of this page, and of the two pages above, to current behavior in the same change.",
	"## 2. Take away first, then add",
	"Before WI-3b every run on the default profile got the same identity. One that reached Vault could log in there with the same role as any other, and so read whatever any other could read.",
	"Giving each workload its own identity closes that gap. So does giving no identity to a run that has no use for one, and this is far less work: it needs no new service, no change to Vault and no key from the owner. It comes first.",
	"| Step | What it lands | Gate |",
	"| --- | --- | --- |",
	"| WI-3b | A run without a granted identity gets none. The shared identity is gone, and nothing can log in with its Vault role (section 3) | Audit, red-team and the merge gate |",
	"| WI-3c | A SPIRE version that does not trust a process's own list of mounts (section 4) | Audit, red-team and the merge gate |",
	"| WI-3d | The setup side: one SPIRE entry, Vault role and Vault policy per name, the container lookup service, the key publisher and the cut-off login (sections 4 and 5) | Together with WI-3f |",
	"| WI-3e | The ES side: configuration, grants, the values a run gets, and the helper's check (section 6) | Together with WI-3f |",
	"| WI-3f | The cut-off of one named workload, with its tests and runbook (section 7) | Audit, red-team and the merge gate, over WI-3d to WI-3f as a whole |",
	"| WI-3g | Named identities on the Remote Supported Host Alpha box | A box run with scripted rollback, and the rehearsal of the cut-off |",
	"Since WI-3b ES gives no run anything of SPIRE or Vault, so ES itself needs no SPIRE. On the Remote Alpha box the ES service and the ES upgrade still need SPIRE to be running (`.docs/system_overview/remote_supported_host_alpha.md`), so do not stop it there. Vault stays, for the secrets of the services themselves (section 5).",
	"WI-3b does not open the network to code the owner does not trust. A run that can reach Vault can send it the requests that need no login, and named identities are not there yet. So the rule stays that no such code gets a lane that reaches Vault before WI-3f has landed, unless the owner decides otherwise. ES refuses to start when a grant gives the runtime profile for agents, `agent/v1`, such a lane, and that refusal stays until WI-3f.",
	"This page recommends that WI-3c to WI-3g wait until a run needs a secret inside the run. The owner has not decided it. A key for a service on the network does not count: it belongs in a service outside the run, which adds the key to the run's requests, because a run cannot leak a key it never holds. What remains is a secret the run itself has to work with.",
	"Nothing can use a named identity by accident in the meantime. ES refuses to start when its configuration names one (the grants contract). WI-3d, WI-3e and WI-3f reach `trunk_dev` together, so that ES never accepts a name that the owner could not cut off.",
	"An identity also needs an egress lane that reaches Vault: ES refuses to start when a rule names an identity without one (the grants contract). The egress lanes of WI-4 replace the lane `unrestricted`, and from then on no lane reaches Vault. If that happens first, WI-3d to WI-3g wait for a new one, because their tests admit runs that hold an identity. Designing that lane is then the first part of WI-3d, and its design goes into the grants contract before any code.",
	"## 3. Runs without an identity",
	"This holds for every run today, because no grant can name an identity yet.",
	"What ES does not give such a run:",
	"- the runtime helper and its endpoint: the supervisor starts only the workload;",
	"- the mount of the folder that holds the SPIRE agent's socket, and the memory-backed folder for tokens;",
	"- the variables `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, `VAULT_ADDR`, `VAULT_CACERT` and `SSL_CERT_FILE`, and every variable that starts with `EXEC_WORKLOAD_VAULT_`.",
	"What the answer says about it. `authority_handoff` keeps only what is true of such a run:",
	"```json { \"authority_path\": \"none\", \"runtime_profile\": {\"name\": \"static-script/default\"}, \"identity_handoff\": {\"mode\": \"none\"}, \"evidence\": { \"source\": \"submitted_runtime_spec\", \"runtime_profile\": \"es_selected_runtime_profile\", \"identity_handoff\": \"submitted_runtime_environment\" } } ```",
	"What goes with it:",
	"- ES reads no configuration of the workload-zone Vault. It refuses the four settings that only an identity needs: `runtime_config.workload_zone_vault_config_ref`, `workload_vault_auth`, `execution.spire_workload_api_socket_path` and `execution.runtime_identity_tmpfs_size`. `sudo scripts/remote_alpha_upgrade_es.sh drop-retired-settings` takes them out of a Remote Alpha box's configuration, and `put-back-identity-settings` puts them back for an older ES. WI-3e brings them back, required exactly when the configuration lists an identity.",
	"- The stored formats of reliable submit have no field for an identity. They hold no live state yet, so no old record has to be read. WI-3e adds the fields it needs.",
	"- The supported-local scripts start no SPIRE, and no Vault for runs. The Vault that they start holds the signing keys of AGS and EGS, and no run can reach it. The helper's code stays, with its tests, for WI-3e.",
	"- `authority_handoff` changed its shape without a transition. Infrastructure Manager does not read it in its code, and ES no longer supports the Control Plane caller.",
	"Tests hold ES to this. `TestNoRunIsHandedAnIdentityOrAVault` in `es/admission` searches the job and the files of a run with a network, of one without and of an agent's run, each with and without a mounted artifact. It finds none of the items above and no mount from outside the run's own folder, and it fails for any key in a run's Nomad job that it does not know. `TestSubmitFlowStartsTheWorkloadConfinedAndWithoutAnIdentity` in `es/app` looks inside a real container.",
	"What is left is a step of its own on a host that has the shared SPIRE entry, as the Remote Supported Host Alpha box does:",
	"- It deletes the entry after the ES upgrade, once no run of the older ES is left. The upgrade does not do it, because its rollback can bring the older ES back much later. That ES starts the helper in every run on the default profile, and without the entry each of them fails while ES's health still answers ready. So once the entry is gone, the rollback refuses a backup of such an ES before it stops anything. The box run proves this.",
	"- Without the entry SPIRE issues no identity that the shared Vault role accepts. So the role can stay in Vault until Vault is set up again, and this step needs no access to Vault. Whoever may use the SPIRE server's own socket could create the entry again. The same step therefore leaves that socket to root and the SPIRE server's own account.",
	"- Where ES's service is set up to stop with the SPIRE agent, the same step ends that.",
	"- The scripts that set up and check the shared Vault role leave with it. Infrastructure Manager counts two summaries they write toward readiness, `runtime-identity-helper-summary.json` and `vault-workload-auth-summary.json`. It stops asking for them first.",
	"After it, a test proves that the setup scripts leave no SPIRE entry that selects a workload by user or group alone.",
	"## 4. How SPIRE tells runs apart",
	"ES puts the name on the run's container as a label, and SPIRE gives a process the identity that belongs to the label of its container (the decision, section 11.7). A run cannot change the label of its container. It can come from two places: from whoever starts the container, and from the image. So from WI-3e on, ES sets the label on every run, and leaves it empty for a run without an identity. ES's label replaces the image's, and no entry selects an empty one. A test starts a run without an identity from an image that carries another workload's label.",
	"### Posing as another container",
	"The SPIRE agent has to find out which container a process is in. A process with enough rights can mislead it in two ways:",
	"- **The list of mounts.** Before version 1.16.0 the agent could take the container from the process's own list of mounts. A process with the right to mount can rewrite that list. Later versions do not read it. Named identities therefore need SPIRE 1.16.0 or later, and the setup scripts refuse an older one.",
	"- **The control group.** Every version takes the container from the path of the process's control group. That path can be trusted only while no process in a container can create control groups. No SPIRE version closes this.",
	"So SPIRE's version alone does not keep workloads apart. What keeps them apart is what a run may do, and that makes this a rule for every runtime profile: a run never gets the right to mount (`CAP_SYS_ADMIN`), a privileged container, a control group file system it can write to, or the means to give itself such a right in a namespace of its own. So no profile adds a capability to the ones that Nomad's supported setup allows (`allow_caps`), and none loosens Docker's own filter for system calls (seccomp). A profile that needs any of this, for example for an agent that builds a sandbox of its own, is not added to a host with named identities until there is another answer to this section.",
	"Four tests hold ES and Nomad to the rule. In `es/admission`, two compare ES's whole Nomad job: `TestDefaultProfileLiteralNomadJobAndAuthorityHandoff` for a run without a network, and `TestDefaultProfileNomadJobWithANetworkDiffersOnlyInTheNetwork` for a run with one, the only kind that can hold an identity. Every other runtime profile needs such a test for each kind of run it allows: for `agent/v1`, whose runs get no network, it is `TestAgentProfileLiteralNomadJob`. In `es/app`, `TestRealNomadOffersOnlyTheLimitedDockerDriver` shows that a real Nomad refuses a privileged container and a capability it is not set up to allow, and `TestNomadRuntimePostureCheckRefusesLoosenedDockerLimits` that the readiness check refuses a Nomad whose limits are looser. Nomad refuses nothing else that the rule names (`.docs/system_overview/configuration.md`, \"Known limits of this lock\"), so for the rest ES's own job is the only wall. The red-teams of WI-3c and WI-3f try both ways with the rights a run has, directly and from a namespace of the run's own.",
	"### The container lookup service",
	"To read a label, the SPIRE agent asks Docker. Access to Docker's own socket is as good as root on the host, so the agent does not get it. A small service of its own stands in between:",
	"- It runs under its own account, and only that account may use Docker's socket.",
	"- It listens on a socket that only the SPIRE agent's account can open. That socket and the SPIRE server's are outside the folder of the SPIRE agent's socket, because ES mounts that folder into runs with an identity.",
	"- It answers four read requests, the only ones the agent makes: is Docker there, which version, one container by its full ID, and one image. It refuses everything else.",
	"- From a container it returns the ID, the image and the one label that carries the name. It leaves out the rest, above all the environment, which can hold secrets.",
	"- When it is down, no run gets an identity.",
	"### One root process per container",
	"A label speaks for every process in the container, so the SPIRE entry also requires root, which only ES's helper is meant to be. The caller's program is not root, so SPIRE gives it no identity, not even that of its own run. A run with an identity therefore starts ES's supervisor as the first process of the container. The image's own entrypoint and health check never run, because both would run as root next to the helper.",
	"### Accounts",
	"The SPIRE server and the SPIRE agent run under two accounts. The helper of a run talks to the agent, while the server holds the keys that sign every identity.",
	"## 5. Vault",
	"### The services' Vault comes first",
	"The owner has decided that Vault stays, that the secrets of ES's services move from files into it, and that the services reach it through one interface, so that another store can take its place. That is work of its own, and it comes before WI-3c to WI-3g. Its setup starts Vault from empty ([secret store](secret_store.md), section 7).",
	"It gives a run nothing. Since WI-3b ES gives no run a login for Vault, and the services' Vault listens on the host's loopback address only, which no run reaches.",
	"So WI-3d starts with one more decision: whether the runs with an identity share that Vault, which would then have to listen where a lane can reach it, or get a Vault of their own. This page recommends a Vault of their own. Then a mistake in the role or policy of a run cannot give away a secret of a service, and the services' Vault stays out of the reach of every run. The owner has not decided it. In the rest of this page, \"Vault\" is the one that runs log in to.",
	"### Following SPIRE's signing keys",
	"SPIRE replaces its signing keys regularly and on its own. The setup scripts write a copy of them to Vault once, so logins stop working after the next change. Instead, Vault gets the address of a key publisher and fetches the current keys itself.",
	"- The key publisher is SPIRE's own OIDC Discovery Provider. It listens on the host's loopback address, runs under its own account and gets the keys from the SPIRE agent.",
	"- Its certificate is made for this one purpose, valid for ten years, and is the only one Vault accepts there (`jwks_url` with `jwks_ca_pem`). Otherwise a program that takes the port while the publisher is down could hand Vault its own keys.",
	"- `bound_issuer` stays `spiffe://execution.internal`, and the accepted signing algorithms are listed.",
	"- While the publisher is down, logins with keys that Vault already knows go on working, and all others fail.",
	"- Vault keeps a key it has fetched until it fetches again. It fetches when a login names a key it does not know. So to withdraw a stolen signing key, the owner's script revokes it in SPIRE, waits until the publisher no longer offers it, and then makes one login that names an unknown key. That login fails, and the stolen key stops working.",
	"### Who may change Vault",
	"Vault's first root token is revoked at the end of the first setup. After that there are two ways in, one for adding and one for taking away.",
	"**Adding takes the owner's unseal key.** To add a name, or to enter or change a secret, the owner runs the setup script and types the unseal key and the secret. The script makes a root token from the key, uses it for this one run and revokes it at the end. The script that sets up the shared role today can already do this (`.docs/system_overview/remote_supported_host_alpha.md`, \"Bootstrap authority\"). It leaves with the last part of WI-3b, and the setup script of the services' Vault does it anew. So nothing stored on the host can add a name or write a secret.",
	"**Cutting off does not.** An emergency must not wait for the key. The setup of WI-3d therefore creates one more Vault role, `cut-off-workload-identities`. Root on the SPIRE host asks the SPIRE server for a token of one minute for `spiffe://execution.internal/setup/cut-off` and logs in with it.",
	"- The login is good for five minutes, only from the host itself, and only for the audience `vault-cut-off`.",
	"- It may list the names of all roles and policies, and delete those whose names start with `workload-`. It may do nothing else: it cannot read or write a secret, a role or a policy, make another token, or change how Vault checks logins. The role leaves out Vault's `default` policy, which a login gets unless its role says otherwise. The check for leftovers uses it too.",
	"- Whoever misuses it can cut off every name, which stops the runs that need one and gives away nothing. The owner then adds names again with the unseal key.",
	"- There is no password or token to keep for it: the right to log in is the right to use the SPIRE server's own socket, which WI-3b leaves to root and the SPIRE server's own account. That socket matters more than this role: whoever may use it can ask for the identity of any registered name and read that name's secrets. So can whoever reads the file in which the SPIRE server keeps its signing keys, because they can sign such an identity themselves. The same goes for the SPIRE agent's own key and for the key of the publisher's certificate. The socket and these three key files stay closed to every account but root and the one that uses them, and tests check all four.",
	"The two new SPIFFE IDs, this one and the key publisher's `spiffe://execution.internal/jwks`, are not callers. The key publisher's entry carries no label, so any process of its account can get its ID. Tests check that no service accepts either ID, and that Vault accepts only the first, for the role above.",
	"### Another store in Vault's place",
	"The interface of the services does not cover this page. A run logs in to Vault itself, and names are added and cut off with Vault's own requests. So a store that is to replace Vault here has to answer the same requests.",
	"OpenBao, the open-source continuation of Vault, does. Everything in this section and in section 7 works on both, with one known difference. Neither makes a root token from the unseal key unless a setting allows it. Vault takes that setting up while it runs. OpenBao takes it up only when it restarts, and then the owner has to unseal it as well.",
	"## 6. ES",
	"- **Admission.** Steps 4 and 5 of the evaluation in the grants contract land as they are written there.",
	"- **One value.** Admission yields a name or nothing. Realization turns a name into one value that holds the SPIFFE ID, the container label, the Vault role and the environment. A run has the whole value or none of it, so no run can have half an identity.",
	"- **One switch.** ES passes the supervisor the expected SPIFFE ID as an argument. With it, the supervisor starts the helper. Without it, it does not.",
	"- **The helper's check.** The helper asks SPIRE for that ID and no other, at the start and at every renewal, and compares the ID in the answer before it serves the token.",
	"- **The socket's folder.** Only a run with an identity gets the folder of the SPIRE agent's socket. Whoever can replace that folder decides which program answers the helper. So ES refuses to start when anyone but root and the SPIRE agent's account can replace the folder or one above it.",
	"- **The Vault configuration.** The version 2 blob has no `auth_role`, because the role follows from the name.",
	"- **The answer.** For a run with an identity `authority_handoff` keeps today's fields, with `workload_vault.auth_role` set to `workload-<name>`, and `identity_handoff` gains `workload_identity` and `spiffe_id`.",
	"- **Stored formats.** The formats of reliable submit carry the name and the SPIFFE ID from this step on. That leaves the lane name and the credential slot to WI-5.",
	"- **The record of cut-off names.** ES reads it at startup, as the decision requires (section 11.7).",
	"## 7. The cut-off",
	"The decision fixes its steps, its order and its proofs (section 11.7). This page adds how the steps get their access and their limits:",
	"- Steps 2 and 3 use the cut-off login and the SPIRE server's socket. They need no unseal key.",
	"- While Vault is sealed, step 2 fails, but then no run can read a secret either. Readiness keeps refusing `submit-ready`, and running the cut-off again after Vault is unsealed finishes it.",
	"- The SPIRE agent sees a deleted entry a few seconds later. The cut-off does not wait for that, because step 2 has already closed Vault for the name.",
	"- The secrets of the name stay in Vault. Replacing one that may have leaked happens where it was issued. Entering the new one, under a new name, takes the unseal key (section 5).",
	"- A run in flight has two minutes from its cancellation to reach a terminal status. After that the step reports its run ID and fails.",
	"## 8. What the owner has to do",
	"| When | What | Why |",
	"| --- | --- | --- |",
	"| WI-3b | Nothing | It changes neither Vault nor SPIRE's keys |",
	"| The services' Vault, before WI-3c | Run its setup on the box once, and keep the new unseal key | The setup starts Vault from empty, so the old unseal key is not needed. Vault's first root token exists only during the setup, which revokes it at the end |",
	"| Start of WI-3d | Choose whether runs with an identity share the services' Vault or get one of their own | A Vault of their own keeps the secrets of the services out of the reach of runs (section 5) |",
	"| WI-3g | Run the setup of named identities on the box once, and enter the secrets of the named workloads | The setup starts SPIRE from empty. Writing to Vault takes the unseal key. If the runs get a Vault of their own, this step sets it up, and its unseal key is one more to keep |",
	"| Each restart of Vault | Enter the unseal key | Vault starts sealed. Until then runs with an identity fail |",
	"| Adding a name, or entering or changing a secret | Run the setup script, and enter the unseal key and the secret | Nothing else may write to Vault (section 5) |",
	"| Cutting off a name, or a change of SPIRE's keys | No unseal key | The cut-off login and the key publisher cover it |",
	"| The unseal key is lost | Set Vault up from empty and enter every secret again | Vault goes on until its next restart and then stays sealed. Until then names can be cut off, but none can be added |",
	"Changing an existing Vault instead would take its unseal key once. Starting from empty is better: ES gives no run a login for the older Vault any more, and SPIRE does not have to go through every version between the old one and the new one.",
	"## 9. What was tried",
	"These parts were run against real programs before they were written down: SPIRE 1.14.4 and 1.16.1, Vault 2.0.0, OpenBao 2.7.4 and Docker 29.10.1.",
	"| Question | Result |",
	"| --- | --- |",
	"| Does a container get its own name's identity and no other? | Yes. A container without a label, one with an unregistered name, one that spells the label in its environment, a process that is not root, and a root process on the host all get nothing |",
	"| Can a container pose as another through its list of mounts? | With the right to mount, yes on SPIRE 1.14.4 and no on 1.16.1. With the rights a run has, no on both |",
	"| Can it do so through its control group? | With the right to mount, yes on SPIRE 1.16.1. With the rights a run has, no |",
	"| Does a label in the image count? | Yes, unless the container is started with a label of its own, even an empty one |",
	"| Can the agent work with the lookup service alone, under its own account and without access to Docker? | Yes |",
	"| Can one name log in with another name's role, or read its secret? | No |",
	"| Do logins survive a change of SPIRE's signing key? | Yes, with no write to Vault |",
	"| Does a revoked signing key stop working by itself? | No. It stops after one login that names an unknown key |",
	"| Does a Vault token lose its secrets when its policy is deleted? | Yes, at once. After the role is deleted too, it can neither be renewed nor replaced |",
	"| What can the cut-off login do after the first root token is gone? | List the roles and policies, and cut off a name. Reading and writing roles, policies and secrets, making a token and changing how Vault checks logins are all refused |",
	"| Can the unseal key alone make a new root token? | Only when a setting allows it. Vault takes the setting up while it runs, OpenBao only when it restarts. With that token a name and its secret can be added |",
	"Apart from the last row, Vault and OpenBao gave the same result in every row that concerns them. The host used cgroup version 1. The tests of WI-3d and WI-3f repeat these checks on cgroup version 2.",
	"## 10. What this does not protect against",
	"- Root on the SPIRE host, and anything that can start containers there, can act as any workload. That includes whoever may submit jobs to the scheduler.",
	"- A run can misuse or give away the secrets of its own identity.",
	"- Runs with the same name share one identity. Vault cannot tell them apart.",
	"## 11. Not chosen",
	"| Alternative | Why not |",
	"| --- | --- |",
	"| A separate Linux user per name, and no label | It needs no access to Docker, but a root process in any container that reaches the agent could become that user, and ES would have to hand out and track user numbers |",
	"| The SPIRE agent in Docker's own group | A mistake in the agent, which every run with an identity can talk to, would then give away the host |",
	"| Tokens handed out by ES | ES would hold credentials for every workload. It is built to hold none |",
	"| Identity tokens signed by the scheduler | Fewer parts, but the identity would belong to one scheduler, and ES is to work with more than one runtime |",
	"| A timer that copies SPIRE's keys to Vault | It needs a stored Vault token that may change how Vault checks every login |",
	"## 12. Still open",
	"- Which lane reaches Vault once `unrestricted` is gone (section 2). WI-3d to WI-3g need one.",
	"- Whether the runs with an identity share the services' Vault or get a Vault of their own (section 5).",
	"- How a runtime other than Docker reports which run is asking.",
}

// TestNamedWorkloadIdentitiesDesignIsDocumented holds the page to its text,
// and the pages that point to it to what they say about it.
func TestNamedWorkloadIdentitiesDesignIsDocumented(t *testing.T) {
	blocks := markdownBlocks(mustRead(t, namedWorkloadIdentitiesDoc))
	for i := range max(len(blocks), len(namedWorkloadIdentitiesText)) {
		got, want := "", ""
		if i < len(blocks) {
			got = compactText(blocks[i])
		}
		if i < len(namedWorkloadIdentitiesText) {
			want = namedWorkloadIdentitiesText[i]
		}
		if got != want {
			t.Errorf("%s differs from the reviewed text at entry %d:\n got: %q\nwant: %q\nupdate namedWorkloadIdentitiesText in the same change", namedWorkloadIdentitiesDoc, i, got, want)
			break
		}
	}

	decision := mustRead(t, ".docs/system_overview/runtime_identity_handoff.md")
	assertContainsAll(t, "the decision points to the design of the agent's Docker access", compactDocSection(t, decision, "### 11.7 SPIRE and Vault posture", "#### Cutting off one named workload"),
		"That attestor reads container labels through the Docker API, which is root-equivalent access. How the agent gets that access, and how it is limited, is designed in `.docs/system_overview/named_workload_identities.md`, section 4, and red-teamed in the pull request that builds it.",
	)
	assertContainsAll(t, "the delivery table names the steps of WI-3", compactDocSection(t, decision, "### 11.10 Delivery", ""),
		"| WI-3 | Named identities: sections 11.2 to 11.7, in the steps WI-3b to WI-3g of `.docs/system_overview/named_workload_identities.md`, the rewrite of the tests",
		"| WI-5 | Durable replay and operational formats carry the lane name, with the runtime catalogue's vendor-neutral credential slot. WI-3e puts the identity name and the realized SPIFFE ID string there before it |",
	)
	assertContainsAll(t, "the decision names the step that puts the realized ID into durable formats", compactDocSection(t, decision, "### 11.8 Adding per-run identities later", "### 11.9"),
		"the realized ID string in durable formats (section 11.10, WI-3) and the `<name>/shared/` folder are what keep that path open.",
	)
	assertContainsAll(t, "the grants contract names the step that puts the identity name into durable formats", compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")),
		"WI-3e hands the identity name to runtime realization and carries it into durable formats, and WI-5 does the latter for the lane name.",
	)
	assertContainsAll(t, "the Workstream F record names the steps of WI-3", workstreamRecord(t, "F"),
		namedWorkloadIdentitiesRecord,
	)
	assertContainsAll(t, "the README points to the design", mustRead(t, "README.md"),
		"- [.docs/system_overview/named_workload_identities.md](.docs/system_overview/named_workload_identities.md) for the planned build of named workload identities: the order of the work, SPIRE, Vault and what the owner has to do",
	)
}

const namedWorkloadIdentitiesRecord = "- WI-3 lands in steps, WI-3b to WI-3g (`.docs/system_overview/named_workload_identities.md`). " +
	"The first has landed in ES and its setup scripts: no run has an identity. " +
	"What is left of it is on a host that still has the shared SPIRE entry (section 3 of that page). " +
	"Until the others land, ES refuses a configuration that names an identity. " +
	"The first step alone does not open a lane that reaches Vault to code the owner does not trust. " +
	"Vault stays: the owner has decided that the secrets of ES's services move from files into it, behind one interface. " +
	"That work sets Vault up from empty and comes before the other steps. " +
	"The page makes two recommendations that the owner has not decided: the other steps wait until a run needs a secret inside the run, and the runs with an identity then get a Vault of their own."
