package executionsubstrate_test

import (
	"strings"
	"testing"
)

// magsSections are the sections about MAGS outside its contract page, which
// egress_lanes_docs_contract_test.go holds, one heading, paragraph or list
// item per entry, with its whitespace collapsed. They say what protects the
// vendor keys and the spend ledger, so a change to them fails here until it
// updates this list too, which puts the edit in front of review.
var magsSections = []struct {
	doc, start, end string
	text            []string
}{
	{
		".docs/system_overview/configuration.md", "## MAGS", "## Nomad And Docker",
		[]string{
			"## MAGS",
			"MAGS, the Model Access Governance Service, is the door from a run to a model API (`.docs/system_overview/egress_lanes.md`). ES does not use it yet, so no bring-up runbook starts it. `.examples/config/mags.json` is a template.",
			"MAGS reads its config with exact keys, as ES does: it refuses a key repeated in one object and a key in another letter case.",
			"### Required config groups",
			"- `http`: where ES reaches MAGS. No run may reach it. After a stop, requests in progress have `shutdown_timeout_seconds` to end. MAGS then cuts them off and charges them in full",
			"- `tls`",
			"- `security`",
			"- `lanes`: at least one",
			"- `state`",
			"- `vendor_keys`",
			"### Required fields",
			"- `security.bootstrap_issuer_common_name`",
			"- for each lane:",
			"- `name`, the name of the lane in the ES config: 1 to 63 lower-case letters, digits and hyphens, and not starting with a hyphen",
			"- `bind_address` and `port`, where the runs of the lane reach MAGS. The address is one IP address of this host. `0.0.0.0` and `::` are refused, because other networks would reach the door too",
			"- `client_subnet`, the network of the lane's runs, such as `10.0.0.0/24`. MAGS closes a connection from any other address. No two lanes may overlap",
			"- `state.dir`, the folder of the allowances and spend ledgers",
			"- `state.max_bytes`, the most that they may take together",
			"- `vendor_keys.dir`, the folder of the vendor keys",
			"Every field is required but `port`: without it MAGS takes any free port and names it in its log. No field changes where a vendor is, which certificates MAGS trusts there, or a limit of `egress_lanes.md`, section 8.",
			"### Required external dependencies",
			"- an API key of the vendor, which the owner imports (below)",
			"- the vendor's API on port 443, and a name resolver that finds it. MAGS trusts the certificate authorities of its operating system for the vendor, so its host or image must have them. It ignores `SSL_CERT_FILE`, `SSL_CERT_DIR` and proxy variables",
			"### Minimal valid configuration",
			"- `state.dir` and `vendor_keys.dir` are absolute paths, and neither is inside the other. MAGS makes each when it is missing, with mode `0700`, but not the folder around it",
			"- No account but root and the one that runs MAGS may be able to replace the config file, a file that `tls` names, or either folder, by its own mode or that of a folder above it. MAGS checks this when it starts",
			"- Only one MAGS may use a `state.dir`. A second one does not start",
			"### Vendor keys",
			"- `mags key import -config <config file> -api anthropic-messages -name <key name> < <key file>` stores a key under the name that a lane's `key_name` in the ES config uses. Run it as the account that runs MAGS. It takes the key from standard input only, never as an argument and never typed at a terminal, and prints a fingerprint.",
			"- The key is an API key that starts with `sk-ant-api`. MAGS refuses the token of a subscription login.",
			"- Importing a key under a name that exists replaces it. MAGS needs no restart: the new key serves every request that starts after the import.",
			"- Remove a key by deleting its file, `<vendor_keys.dir>/anthropic-messages/<key name>`. Every request that needs it is then refused with `vendor_key_unavailable`.",
			"### How much `state.max_bytes` must allow",
			"A run may write a ledger of up to 40 MiB, so MAGS counts that much for each run whose allowance is in force. It counts the real size for each run whose allowance has ended. It refuses a new allowance with `503` when the total would pass `state.max_bytes`. For example, 4 GiB is room for about 100 runs at the same time.",
			"- MAGS deletes nothing. Remove a run's folder, `<state.dir>/runs/<run ID>`, only after its allowance has ended. The same allowance would otherwise get a new budget when ES sends it again.",
			"- After a restart or a failed write MAGS writes a run's ledger anew before it goes on, so for a moment that ledger is there twice. Leave that room on the disk.",
		},
	},
	{
		".docs/system_overview/contracts.md", "## 9A.", "## 10. Runtime",
		[]string{
			"## 9A. MAGS Allowance Contract",
			"### Purpose",
			"Tell MAGS, the Model Access Governance Service, what one run may ask of a model API and how much it may spend, before the run starts.",
			"### Current producers / consumers",
			"- No service writes allowances yet. ES will, when it gives runs lanes (`.docs/system_overview/runtime_identity_handoff.md`, section 11.10, WI-4d).",
			"- `MAGS` stores and enforces them.",
			"### Public surface",
			"`Observed current contract`",
			"- `PUT /v1/allowances/{run_id}`, with the fields and the answers of `.docs/system_overview/egress_lanes.md`, section 7. An error answer is the JSON object `{\"error\": \"<one line>\"}`, and an answer of `200` or `201` has no body.",
			"- `GET /health`, whose `additional_properties.lanes` holds, for each lane, its `name` and `refused_run_tokens`: how many requests its door has refused for their run token since MAGS started.",
			"- The Go types, the run token, the price table and the one accepted encoding of an allowance are in `mags/contract`.",
			"- A run does not use this surface. What a run may send to the door of its lane, and what it gets back, is in `.docs/system_overview/egress_lanes.md`, sections 8 to 10.",
			"### Current invariants",
			"`Current invariant`",
			"- MAGS authenticates `PUT /v1/allowances/{run_id}` callers under the caller authentication contract in section 3A and accepts only `service/execution`. Any other caller gets `403`.",
			"- `GET /health` needs a client certificate that the TLS listener accepts, and no particular caller.",
			"- An accepted allowance never changes and never goes away while its record is kept.",
			"### Ownership boundary",
			"- MAGS owns the vendor keys, the closed list of requests, the price table and the spend ledger. ES owns which run gets an allowance, and with what values.",
			"- The ledger decides nothing in ES.",
		},
	},
	{
		".docs/system_overview/boundaries.md", "## 10A.", "## 11. Cross",
		[]string{
			"## 10A. MAGS boundary",
			"**Purpose**",
			"Be the only way from a run on an egress lane to a model API, so that a run never holds a vendor key and never spends more than its cap. The contract is `egress_lanes.md`.",
			"**Current ownership**",
			"- `PUT /v1/allowances/{run_id}` and the stored allowances",
			"- The door of each lane: the closed list of requests, headers, and answer headers of each model API",
			"- The vendor keys and their import (`mags key import`)",
			"- The price table, the reservation and charge of each request, and the spend ledger of each run",
			"**Explicit non-ownership**",
			"- Which run gets a lane, an allowance, a cap, or a time limit: ES decides that from owner configuration",
			"- The network of a lane and the host's rules around it: the runtime and the host own them",
			"- A run's status, admission, or result: the ledger decides nothing in ES",
			"- Workload identity, Vault tokens, and any credential other than the vendor keys",
			"**Current consumers / collaborators**",
			"- ES is the only caller that may write an allowance. It does not do so yet",
			"- Runs on a lane, once ES gives them one",
			"- The vendor of each model API",
			"**Temporary compatibility edges**",
			"- None.",
			"**Reopened seams**",
			"- None. `egress_lanes.md`, section 13, lists what the changes that connect ES to MAGS must settle.",
		},
	},
}

func TestTheSectionsAboutMAGSAreDocumented(t *testing.T) {
	for _, section := range magsSections {
		assertDocIs(t, section.doc+" "+section.start, compactDocSection(t, mustRead(t, section.doc), section.start, section.end), section.text, "magsSections")
	}
	assertContainsAll(t, "architecture MAGS", compactText(mustRead(t, ".docs/system_overview/architecture.md")),
		"| MAGS | The door from a run to a model API: vendor keys, models, and spending cap. Implemented, and not yet in use by ES |",
		"run on a lane (later) -> MAGS -> model API",
		"- MAGS runs as a service of its own. No run reaches it yet: ES gives a run a lane with a door only when the later changes of `.docs/system_overview/runtime_identity_handoff.md`, section 11.10, land. The contract is `.docs/system_overview/egress_lanes.md`.",
	)
	assertContainsAll(t, "README MAGS", compactText(mustRead(t, "README.md")),
		"| MAGS (Model Access Governance Service) | The way from a run to a model API. Holds the vendor keys, lets a run use only the models it was given, and stops it at its spending cap. No run uses it yet: ES gives no run a way to it. |",
	)
	assertContainsAll(t, "example configs MAGS", compactText(mustRead(t, ".examples/config/README.md")),
		"`mags.json` is the template of MAGS, the Model Access Governance Service. ES does not use MAGS yet. The file holds no vendor key: `mags key import` takes the key from standard input (`.docs/system_overview/configuration.md`, \"MAGS\"). Its lane network, `10.0.0.0/24`, is a placeholder.",
	)
}

// assertDocIs fails unless a text of the docs is exactly the entries of the
// list called pinned.
func assertDocIs(t *testing.T, name, got string, entries []string, pinned string) {
	t.Helper()

	want := strings.Join(entries, " ")
	if got == want {
		return
	}
	i := 0
	for i < len(got) && i < len(want) && got[i] == want[i] {
		i++
	}
	t.Errorf("%s differs from the reviewed text at byte %d:\n got: %q\nwant: %q\nupdate %s in the same change", name, i, got[i:min(len(got), i+120)], want[i:min(len(want), i+120)], pinned)
}
