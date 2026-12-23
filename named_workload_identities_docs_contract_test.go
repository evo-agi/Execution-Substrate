package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const namedWorkloadIdentitiesDoc = ".docs/system_overview/named_workload_identities.md"

// namedWorkloadIdentitiesText is the whole page on building named workload
// identities, one heading, paragraph, list item or table row per entry, with
// its whitespace collapsed. The page is a security design that is written
// before its code, so the test holds it word for word: a change that adds,
// drops or rewords a rule fails here until the change updates this list too,
// which puts the edit in front of review.
var namedWorkloadIdentitiesText = []string{
	"# Building Named Workload Identities",
	"A named workload identity lets one workload log in to the workload-zone Vault and read its own secrets and no other workload's. What such an identity is, who picks it and what cutting one off means is fixed in `.docs/system_overview/runtime_identity_handoff.md`, section 11, and in `.docs/execution_lifecycle/contracts.md`, section 5B, called the decision and the grants contract below. This page says how it is built: in which order, with which parts, and what the owner has to do.",
	"## 1. Status",
	"Nothing on this page is implemented. Each step of section 2 moves its part of this page, and of the two pages above, to current behavior in the same change.",
	"## 2. Take away first, then add",
	"Today every run gets the same identity and may log in to Vault with the same role. So a run that reaches Vault can read whatever any other run can read there.",
	"Giving each workload its own identity closes that gap. So does giving no identity to a run that has no use for one, and this is far less work: it needs no new service, no change to Vault and no key from the owner. It comes first.",
	"| Step | What it lands | Gate |",
	"| --- | --- | --- |",
	"| WI-3b | A run without a granted identity gets none, and the shared identity and its Vault role are gone (section 3) | Audit, red-team and the merge gate |",
	"| WI-3c | A SPIRE version that cannot be misled about which container is asking (section 4) | Audit and the merge gate |",
	"| WI-3d | The setup side: one SPIRE entry, Vault role and Vault policy per name, the container lookup service, the key publisher and the setup login (sections 4 and 5) | Together with WI-3f |",
	"| WI-3e | The ES side: configuration, grants, the values a run gets, and the helper's check (section 6) | Together with WI-3f |",
	"| WI-3f | The cut-off of one named workload, with its tests and runbook (section 7) | Audit, red-team and the merge gate, over WI-3d to WI-3f as a whole |",
	"| WI-3g | Named identities on the Remote Supported Host Alpha box | A box run with scripted rollback, and the rehearsal of the cut-off |",
	"After WI-3b no run uses SPIRE or Vault, so a host that runs ES needs neither.",
	"WI-3c to WI-3g wait until a run needs a secret inside the run. A key for a service on the network does not count: it belongs in a service outside the run, which adds the key to the run's requests, because a run cannot leak a key it never holds. What remains is a secret the run itself has to work with.",
	"Nothing can use a named identity by accident in the meantime. ES refuses to start when its configuration names one (the grants contract). WI-3d, WI-3e and WI-3f reach `trunk_dev` together, so that ES never accepts a name that the owner could not cut off.",
	"An identity also needs an egress lane that reaches Vault. Once the egress lanes of WI-4 replace the lane `unrestricted`, no such lane exists until one is designed, so WI-3g waits for that design too.",
	"## 3. Runs without an identity",
	"After WI-3b this holds for every run, because no grant can name an identity yet. It lands after the runtime profile `control-plane-normal-shell/v1` is removed. That profile needs a credential, so ES would have to refuse each of its runs.",
	"What the run no longer gets:",
	"- the runtime helper and its endpoint: the supervisor starts only the workload;",
	"- the mount of the SPIRE socket and the memory-backed folder for tokens;",
	"- the variables `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, `VAULT_ADDR`, `VAULT_CACERT` and `SSL_CERT_FILE`, and every variable that starts with `EXEC_WORKLOAD_VAULT_`.",
	"What the answer says about it. `authority_handoff` keeps only what is true of such a run:",
	"```json { \"authority_path\": \"none\", \"runtime_profile\": {\"name\": \"static-script/default\"}, \"identity_handoff\": {\"mode\": \"none\"}, \"evidence\": { \"source\": \"submitted_runtime_spec\", \"runtime_profile\": \"es_selected_runtime_profile\" } } ```",
	"What changes around it:",
	"- ES no longer reads the workload-zone Vault configuration during admission. It refuses the four settings that only an identity needs: `runtime_config.workload_zone_vault_config_ref`, `workload_vault_auth`, `execution.spire_workload_api_socket_path` and `execution.runtime_identity_tmpfs_size`. The ES upgrade takes them out of a configuration that has them, and its rollback puts the old file back. WI-3e brings them back, required exactly when the configuration lists an identity.",
	"- The stored formats of reliable submit gain a form for a run without an identity. They hold no live state yet, so no old record has to be read.",
	"- The setup scripts no longer create the shared SPIRE entry, the shared Vault role or its policy. The scripts that set up and check that role leave with it. The helper's code stays, with its tests, for WI-3e.",
	"- On a host that has the shared SPIRE entry, the ES upgrade deletes it once no run of the older ES is left. From then on the shared Vault role is of no use, because SPIRE issues no identity that it accepts. So the role can stay in Vault until Vault is set up again, and this step needs no access to Vault.",
	"- Infrastructure Manager counts two summaries about the shared role toward readiness, `runtime-identity-helper-summary.json` and `vault-workload-auth-summary.json`. It stops asking for them before the scripts that write them leave.",
	"- The compatibility plan that the decision asks for (section 11.9) is short. Neither Control Plane nor Infrastructure Manager reads `authority_handoff` in its code, so the new shape needs no transition. WI-3b checks that again before it lands.",
	"Tests prove, for a run with a network and for one without, that neither the job nor the container holds any of the items above, and that the setup scripts leave no SPIRE entry that selects a workload by user or group alone.",
	"## 4. How SPIRE tells runs apart",
	"ES puts the name on the run's container as a label, and SPIRE gives a process the identity that belongs to the label of its container (the decision, section 11.7). A run cannot change its own label. Only something that can start containers can set one.",
	"### The SPIRE version",
	"The SPIRE agent has to find out which container a process is in. Before version 1.16.0 it could take that from the process's own list of mounts. A process with the right to mount can rewrite that list, and so be taken for another container. Named identities therefore need SPIRE 1.16.0 or later, and the setup scripts refuse an older one. The rights that runs get today do not allow the trick, but which workload is asking must not depend on that alone.",
	"### The container lookup service",
	"To read a label, the SPIRE agent asks Docker. Access to Docker's own socket is as good as root on the host, so the agent does not get it. A small service of its own stands in between:",
	"- It runs under its own account, and only that account may use Docker's socket.",
	"- It listens on a socket that only the SPIRE agent's account can open.",
	"- It answers four read requests, the only ones the agent makes: is Docker there, which version, one container by its full ID, and one image. It refuses everything else.",
	"- From a container it returns the ID, the image and the one label that carries the name. It leaves out the rest, above all the environment, which can hold secrets.",
	"- When it is down, no process gets an identity.",
	"### One root process per container",
	"A label speaks for every process in the container, so the SPIRE entry also requires root, which only ES's helper is meant to be. A run with an identity therefore starts ES's supervisor as the first process of the container. The image's own entrypoint and health check never run, because both would run as root next to the helper.",
	"### Accounts",
	"The SPIRE server and the SPIRE agent run under two accounts. The helper of a run talks to the agent, while the server holds the keys that sign every identity.",
	"## 5. Vault",
	"### Following SPIRE's signing keys",
	"SPIRE replaces its signing keys regularly and on its own. The setup scripts write a copy of them to Vault once, so logins stop working after the next change. Instead, Vault gets the address of a key publisher and fetches the current keys itself.",
	"- The key publisher is SPIRE's own OIDC Discovery Provider. It listens on the host's loopback address, runs under its own account and gets the keys from the SPIRE agent.",
	"- Its certificate is made for this one purpose, valid for ten years, and is the only one Vault accepts there (`jwks_url` with `jwks_ca_pem`). Otherwise a program that takes the port while the publisher is down could hand Vault its own keys.",
	"- `bound_issuer` stays `spiffe://execution.internal`, and the accepted signing algorithms are listed.",
	"- While the publisher is down, logins with keys that Vault already knows go on working, and all others fail.",
	"- Vault keeps a key it has fetched until it fetches again. It fetches when a login names a key it does not know. So to withdraw a stolen signing key, the owner's script revokes it in SPIRE, waits until the publisher no longer offers it, and then makes one login that names an unknown key. That login fails, and the stolen key stops working.",
	"### The setup login",
	"Adding a name, cutting one off and checking for leftovers all need access to Vault's roles and policies. Without a further step each of them would need a new root token, and so the owner's unseal key. In an emergency that is too slow.",
	"So the first setup creates one more Vault role, `setup-workload-identities`. Root on the SPIRE host asks the SPIRE server for a token of one minute for `spiffe://execution.internal/setup/workload-identities` and logs in with it.",
	"- The login is good for five minutes, only from the host itself, and only for the audience `vault-setup`.",
	"- It may list the names of all roles and policies, and read, write and delete those whose names start with `workload-`. It may do nothing else: it cannot read a secret, change its own policy or change how Vault checks tokens.",
	"- Nothing is stored: the right to log in is the right to use the SPIRE server's own socket. Before this role exists, no account but root and the SPIRE server's own may open that socket.",
	"- It is still a powerful login. Whoever has it can write a policy that reads every secret. Root on the SPIRE host can do that anyway, because it can ask for the identity of any workload. The role adds no new power, but it is why the socket matters.",
	"The two new SPIFFE IDs, this one and the key publisher's `spiffe://execution.internal/jwks`, are not callers. A test checks that no service accepts them.",
	"### Vault or OpenBao",
	"OpenBao is the open-source continuation of Vault. Everything in this section and in section 7 behaves the same on both. The choice is the owner's, and it is best made before WI-3g, because that step sets Vault up from empty.",
	"## 6. ES",
	"- **Admission.** Steps 4 and 5 of the evaluation in the grants contract land as they are written there.",
	"- **One value.** Admission yields a name or nothing. Realization turns a name into one value that holds the SPIFFE ID, the container label, the Vault role and the environment. A run has the whole value or none of it, so no run can have half an identity.",
	"- **One switch.** ES passes the supervisor the expected SPIFFE ID as an argument. With it, the supervisor starts the helper. Without it, it does not.",
	"- **The helper's check.** The helper asks SPIRE for that ID and no other, at the start and at every renewal, and compares the ID in the answer before it serves the token.",
	"- **The Vault configuration.** The version 2 blob has no `auth_role`, because the role follows from the name.",
	"- **The answer.** For a run with an identity `authority_handoff` keeps today's fields, with `workload_vault.auth_role` set to `workload-<name>`, and `identity_handoff` gains `workload_identity` and `spiffe_id`.",
	"- **Stored formats.** The formats of reliable submit carry the name and the SPIFFE ID from this step on. That leaves the lane name and the credential slot to WI-5.",
	"- **The record of cut-off names.** ES reads it at startup, as the decision requires (section 11.7).",
	"## 7. The cut-off",
	"The decision fixes its steps, its order and its proofs (section 11.7). This page adds how the steps get their access and their limits:",
	"- Steps 2 and 3 use the setup login and the SPIRE server's socket. They need no unseal key.",
	"- While Vault is sealed, step 2 fails, but then no run can read a secret either. Readiness keeps refusing `submit-ready`, and running the cut-off again after Vault is unsealed finishes it.",
	"- The SPIRE agent sees a deleted entry a few seconds later. The cut-off does not wait for that, because step 2 has already closed Vault for the name.",
	"- A run in flight has two minutes from its cancellation to reach a terminal status. After that the step reports its run ID and fails.",
	"## 8. What the owner has to do",
	"| When | What | Why |",
	"| --- | --- | --- |",
	"| WI-3b | Nothing | It changes neither Vault nor SPIRE's keys |",
	"| Before WI-3g | Choose between Vault and OpenBao | A setup from empty is the moment at which changing costs least |",
	"| WI-3g | Run the setup on the box once, enter the secrets of the named workloads, and keep the new unseal key shares | The setup starts SPIRE and Vault from empty, so the old unseal key is not needed. Vault's first root token exists only during the setup, which revokes it at the end |",
	"| Each restart of Vault | Enter enough unseal key shares | Vault starts sealed. Until then runs with an identity fail, and all others go on |",
	"| Adding or cutting off a name, or a change of SPIRE's keys | No unseal key | The setup login and the key publisher cover it |",
	"Changing an existing Vault instead would take its unseal key once, to make a root token that is revoked at the end. Starting from empty is better: after WI-3b no run needs anything that an older Vault holds, and SPIRE does not have to go through every version between the old one and the new one.",
	"## 9. What was tried",
	"These parts were run against real programs before they were written down: SPIRE 1.14.4 and 1.16.1, Vault 2.0.0, OpenBao 2.7.4 and Docker 29.10.1.",
	"| Question | Result |",
	"| --- | --- |",
	"| Does a container get its own name's identity and no other? | Yes. A container without a label, one with an unregistered name, one that spells the label in its environment, a process that is not root, and a root process on the host all get nothing |",
	"| Can a container pose as another? | With the right to mount, yes on SPIRE 1.14.4 and no on 1.16.1. With the rights a run has, no on both |",
	"| Can the agent work with the lookup service alone, under its own account and without access to Docker? | Yes |",
	"| Can one name log in with another name's role, or read its secret? | No |",
	"| Do logins survive a change of SPIRE's signing key? | Yes, with no write to Vault |",
	"| Does a revoked signing key stop working by itself? | No. It stops after one login that names an unknown key |",
	"| Does a Vault token lose its secrets when its policy is deleted? | Yes, at once. After the role is deleted too, it can neither be renewed nor replaced |",
	"| Can names be added and removed after the root token is gone? | Yes, with the setup login |",
	"Vault and OpenBao gave the same result in every row that concerns them. The host used cgroup version 1. The tests of WI-3d and WI-3f repeat these checks on cgroup version 2.",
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
	"- Which lane reaches Vault once `unrestricted` is gone. It needs its own design before WI-3g.",
	"- Whether ES's Vault scripts run unchanged on OpenBao. That is tried before the owner is asked to choose.",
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
	)
	assertContainsAll(t, "the Workstream F record names the steps of WI-3", workstreamRecord(t, "F"),
		namedWorkloadIdentitiesRecord,
	)
	assertContainsAll(t, "the README points to the design", mustRead(t, "README.md"),
		"- [.docs/system_overview/named_workload_identities.md](.docs/system_overview/named_workload_identities.md) for the planned build of named workload identities: the order of the work, SPIRE, Vault and what the owner has to do",
	)
}

const namedWorkloadIdentitiesRecord = "- WI-3 lands in steps, WI-3b to WI-3g (`.docs/system_overview/named_workload_identities.md`). " +
	"The first gives no identity to a run without a grant and removes the shared one. " +
	"The others wait until a run needs a secret inside the run; until they land, ES refuses a configuration that names an identity."

// TestNamedWorkloadIdentitiesStatusHoldsWhileRunsShareOneVaultRole fails when
// ES admission stops handing the shared Vault role to runs, which is the
// first step of the design, while the page still says that nothing on it is
// implemented. f1PartMarkers covers the steps after it.
func TestNamedWorkloadIdentitiesStatusHoldsWhileRunsShareOneVaultRole(t *testing.T) {
	if !slices.ContainsFunc(markdownBlocks(mustRead(t, namedWorkloadIdentitiesDoc)), func(block string) bool {
		return strings.HasPrefix(block, "Nothing on this page is implemented.")
	}) {
		return
	}
	shared := false
	err := filepath.WalkDir("es/admission", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			shared = shared || strings.Contains(mustRead(t, path), "\"EXEC_WORKLOAD_VAULT_AUTH_ROLE\"")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk es/admission: %v", err)
	}
	if !shared {
		t.Errorf("%s says that nothing on it is implemented, but ES admission no longer gives runs a Vault role: move the text of the step that landed to current behavior", namedWorkloadIdentitiesDoc)
	}
}
