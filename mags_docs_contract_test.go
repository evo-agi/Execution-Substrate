package executionsubstrate_test

import (
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

// magsConfigurationText and magsBoundaryText are the sections about MAGS
// outside its contract page, one entry for each heading, paragraph, bullet and
// table row. They say what protects the vendor keys and the spend ledgers, so a
// change to them fails here until it updates these lists too, which puts the
// edit in front of review.
var magsConfigurationText = []string{
	"## MAGS",
	"MAGS, the Model Access Governance Service, is the way from a run to a model API ([model_access_governance.md](model_access_governance.md)). It is an optional add-on: its code and its program are in `addons/mags`. ES does not use it yet, so no bring-up runbook starts it. `mags -config <file>` starts it, and `.examples/config/mags.json` is a template.",
	"MAGS reads its config with exact keys, as ES does: it refuses a key that it does not know, a key repeated in one object and a key in another letter case.",
	"### Required config groups",
	"- `http`: where others ask MAGS whether it is ready. No run may reach it, so `bind_address` is one IP address of this host that no scope has, and never `0.0.0.0` or `::`. After a stop, requests in progress have `shutdown_timeout_seconds` to end. MAGS then cuts them off and charges them in full",
	"- `tls`: the certificate that MAGS shows there, and the CA of the callers that it lets in",
	"- `run_lookup`: where MAGS asks about a run, and with which certificate",
	"- `secret_store`: where the vendor keys are",
	"- `scopes`: what the runs that come in at each address may do, at least one",
	"- `state`: the spend ledgers",
	"### Required fields",
	"- every field of `http`, `tls` and `run_lookup`",
	"- every field of `secret_store` ([secret_store.md](secret_store.md#4-configuration))",
	"- every field of each scope but `max_answer_age_seconds`, which is 300 when it is left out",
	"- `state.dir`, the folder of the spend ledgers",
	"- `state.max_bytes`, the most that they may take together",
	"What the fields of `run_lookup` and of a scope mean is in [model_access_governance.md](model_access_governance.md), section 3. No field changes where a vendor is, which certificates MAGS trusts there, or a limit of section 5 of that page.",
	"### Required external dependencies",
	"- the platform that answers at `run_lookup.url` ([addons.md](addons.md), section 6). MAGS starts without it and refuses every run until it answers",
	"- the secret store, with every vendor key that a scope names (below)",
	"- the vendor's API on port 443, and a name resolver that finds it. MAGS trusts the certificate authorities of its operating system for the vendor, so its host or image must have them. It ignores `SSL_CERT_FILE`, `SSL_CERT_DIR` and proxy variables",
	"### Minimal valid configuration",
	"- `state.dir` is an absolute path to a folder of the user that runs MAGS. Make it once, before the first start, with mode `0700`. MAGS never makes it: a folder that is gone would look like runs that have spent nothing. So would an empty one: when `state.dir` lies on a volume of its own, start MAGS only after that volume is mounted",
	"- `http.port` and the `port` of each scope are at least 1. MAGS picks no free port by itself",
	"- No account but root and the one that runs MAGS may be able to replace the config file, a file that `tls`, `run_lookup` or `secret_store` names, or `state.dir`, by its own mode or that of a folder above it (\"Paths a service trusts\"). MAGS checks this when it starts",
	"- Only one MAGS may use a `state.dir`. A second one does not start",
	"### Vendor keys",
	"- The key is an API key that starts with `sk-ant-api`. MAGS refuses the token of a subscription login.",
	"- The operator puts it into the store. In Vault it is the field `value` of the secret `<role>/<key_name>` in the engine `secrets/`, such as `mags/agent-runs` ([secret_store.md](secret_store.md#6-vault)). MAGS's role may read that folder and nothing else. `scripts/vault_setup.sh` does not make this role yet.",
	"- To replace a key, store the new one under the same name. MAGS needs no restart: while the store answers, the new key serves every request that starts after that.",
	"- To take a key away, delete the secret. Once the store has told MAGS that it is gone, MAGS refuses every request that needs it with `vendor_key_unavailable`, and says that it is not ready. While the store is unavailable, MAGS goes on with the key that it read last. So also end a key at the vendor.",
	"- There is no file, variable or command that gives MAGS a key.",
	"### How much memory MAGS needs",
	"Give MAGS 2 GiB of memory for each scope. When the host ends MAGS because the memory is used up, each run with a request in progress loses its budget ([model_access_governance.md](model_access_governance.md#6-spending), \"Restart\").",
	"MAGS holds the body of a request, of up to 8 MiB, until the answer has ended, and at most one line of each answer, of up to 2 MiB. One run has at most 8 requests in progress, and MAGS checks one body of it at a time, so a single run takes only a small part of the memory. Measured on Linux with the largest bodies, MAGS took 0.2 GiB with the requests of one run, and 1.3 GiB with 8 runs on all 64 connections of a scope.",
	"### How much `state.max_bytes` must allow",
	"A run may write a ledger of up to 40 MiB, so MAGS counts that much for each run whose `expires_at` has not passed. It counts the real size for each other run. It begins no new ledger, and refuses that run with `spend_record_unavailable`, when the total would pass `state.max_bytes` or the disk has no room for 40 MiB and two files more. While one more would not fit, MAGS says that it is not ready. For example, 4 GiB is room for about 100 runs at the same time.",
	"- MAGS deletes no ledger. Remove the file `<state.dir>/<run ID>.jsonl` only after the `expires_at` in its first line. Without it, the run can get its cap once more after a restart of MAGS.",
	"- After a restart or a failed write MAGS writes a run's ledger anew before it goes on, so for a moment that ledger is there twice. Leave that room on the disk. Without it MAGS refuses the requests of that run. A crash in that moment leaves the second one behind, as `<run ID>.jsonl.new`. MAGS removes it when it next writes the ledger anew. If it is still there when you remove the ledger, remove it too.",
}

var magsBoundaryText = []string{
	"## 10A. MAGS boundary",
	"**Purpose**",
	"Be the only way from a run on an egress lane to a model API, so that a run never holds a vendor key and is stopped at its cap. MAGS is an optional add-on in `addons/mags`. ES does not depend on it: a run that calls no model needs no MAGS, and nothing outside `addons/mags` may import from it. MAGS's code names no platform either. The contract is `model_access_governance.md`.",
	"**Current ownership**",
	"- What a scope means: the models of its runs, the vendor key, and the most that one run may spend",
	"- The closed list of requests, headers, and answer headers of each model API",
	"- The use of the vendor keys, which it reads from its folder of the secret store",
	"- The price table, the reservation and charge of each request, and the spend ledger of each run",
	"**Explicit non-ownership**",
	"- Whether a run is active, which scope it has, and when it ends: MAGS asks ES (`addons.md`, section 6) and does not read a run identity itself",
	"- Which run gets a lane: ES decides that from owner configuration",
	"- The network of a lane and the host's rules around it: the runtime and the host own them",
	"- A run's status, admission, or result: the ledger decides nothing in ES",
	"- Storing or making a vendor key: the operator puts it into the secret store",
	"- Workload identity, the workload-zone Vault, and any credential other than the vendor keys and its own certificates",
	"**Current consumers / collaborators**",
	"- ES, or another platform, which says what an identity stands for. ES has no such answer yet",
	"- Runs on a lane, once ES gives them one",
	"- The secret store",
	"- The vendor of each model API",
	"**Temporary compatibility edges**",
	"- None.",
	"**Reopened seams**",
	"- None. `model_access_governance.md`, section 10, lists what is still open.",
}

func TestTheSectionsAboutMAGSAreDocumented(t *testing.T) {
	const (
		configuration = ".docs/system_overview/configuration.md"
		boundaries    = ".docs/system_overview/boundaries.md"
	)
	assertReviewedText(t, configuration+", MAGS", testutil.Section(t, mustRead(t, configuration), "\n## MAGS\n", "\n## Nomad And Docker"), magsConfigurationText)
	assertReviewedText(t, boundaries+", section 10A", testutil.Section(t, mustRead(t, boundaries), "\n## 10A. MAGS boundary\n", "\n## 11. Cross-cutting"), magsBoundaryText)

	assertContainsAll(t, "architecture MAGS", compactText(mustRead(t, ".docs/system_overview/architecture.md")),
		"| MAGS | Optional add-on in `addons/mags`: the way from a run to a model API, with the vendor keys, models, and spending cap. Implemented, and not yet in use by ES |",
		"With the optional add-on MAGS, once ES gives runs a lane: ```text run -> MAGS -> model API MAGS -> ES ```",
		"- MAGS is an optional add-on that runs as a service of its own. ES and every run that calls no model work without it. No run reaches it yet: ES gives a run a lane with an endpoint only when the later changes of `.docs/system_overview/runtime_identity_handoff.md`, section 11.10, land. The contract is `.docs/system_overview/model_access_governance.md`.",
		"- `internal/exactkeys` is the cross-cutting check that a config file repeats no key and spells every key exactly, used by ES and MAGS.",
	)
	assertContainsAll(t, "boundaries MAGS", compactText(mustRead(t, boundaries)),
		"| MAGS (optional add-on) | Door from runs to model APIs | What each scope may do, the closed list of requests to a model API, the price table, and the spend ledger of each run |",
		"- MAGS is an optional add-on: the way from a run on an egress lane to a model API. It decides which models a run may use and how much it may spend, from its own configuration. It is implemented, and ES does not use it yet (`model_access_governance.md`, section 1).",
		"| `internal/exactkeys` | Cross-cutting check of JSON config files for ES and MAGS: refuses a key repeated in one object and a key that differs from its field in letter case only | Support layer only; which files a service holds to it stays service-local |",
	)
	assertContainsAll(t, "README MAGS", compactText(mustRead(t, "README.md")),
		"MAGS, an optional add-on, does too, but for the address where runs call it and for the vendor, to which it shows no certificate.",
		"Optional add-ons live in `addons/`. ES and every run that does not use an add-on work without it, and no other code in this repository may need it.",
		"| MAGS (Model Access Governance Service) | The way from a run to a model API, for runs such as coding agents. Holds the vendor keys, lets a run use only the models that the owner listed, and stops it at its spending cap. A run reaches it only when the owner grants it an egress lane that leads there. |",
		"- `addons/` for optional add-ons, one folder each: `addons/mags/`",
		"An add-on keeps its programs in its own folder, such as `addons/mags/cmd/mags`",
		"The folder of every service and add-on has the same shape:",
		"the exact-key check of config files in `internal/exactkeys/`",
		"Nothing outside the folder of an add-on may import from it, not even a test, so everything else builds without it.",
	)
	assertContainsAll(t, "example configs MAGS", compactText(mustRead(t, ".examples/config/README.md")),
		"`mags.json` is the template of MAGS, the Model Access Governance Service. ES does not use MAGS yet. The file holds no vendor key: the operator puts the key into the secret store (`.docs/system_overview/configuration.md`, \"MAGS\"). The network of its scope, `10.0.0.0/24`, is a placeholder.",
	)
}

// What Go says about a refused connection can quote the client, so both kinds
// of servers of MAGS log it as those of the other services do.
func TestTheServersOfMAGSLogTheirErrorsAsEveryService(t *testing.T) {
	t.Parallel()

	const app = "addons/mags/app/app.go"
	testutil.ContainsAll(t, app, testutil.Read(t, app),
		`observability.NewServerErrorLog("mags-http: ")`,
		`observability.NewServerErrorLog("mags-scope-" + scope.Name + ": ")`,
	)
	testutil.ContainsNone(t, app, testutil.Read(t, app), "log.New(")
}

// The pages say that the setup of Vault makes no role for MAGS. The change that
// gives it one has to change them.
func TestTheMissingVaultRoleOfMAGSIsDocumentedWhileItIsMissing(t *testing.T) {
	made := strings.Contains(strings.ToLower(mustRead(t, "scripts/internal/vault_setup.py")), "mags")
	for doc, sentence := range map[string]string{
		".docs/system_overview/configuration.md": "`scripts/vault_setup.sh` does not make this role yet.",
		secretStoreDoc:                           "`scripts/vault_setup.sh` sets Vault up for this contract (section 7), but not yet for MAGS.",
	} {
		if says := strings.Contains(compactText(mustRead(t, doc)), sentence); says == made {
			t.Errorf("%s says %q: %v, and scripts/internal/vault_setup.py names MAGS: %v", doc, sentence, says, made)
		}
	}
}
