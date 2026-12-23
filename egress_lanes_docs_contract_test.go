package executionsubstrate_test

import (
	"regexp"
	"strings"
	"testing"
)

const egressLanesDoc = ".docs/system_overview/egress_lanes.md"

// egressLanesText is the whole egress lanes page, one heading, paragraph,
// list item or table row per entry, with its whitespace collapsed. The page
// is a security contract that is written before its code, so the test holds
// it word for word: a change that adds, drops or rewords a rule fails here
// until the change updates this list too, which puts the edit in front of
// review.
var egressLanesText = []string{
	"# Egress Lanes",
	"This page is the contract for what a run may reach over the network: which doors a lane has, what a runtime must guarantee before it runs anything on a lane, and what the service behind the first door must do. It names no runtime, scheduler or firewall product, so that more than one runtime can meet it.",
	"## 1. Status",
	"Nothing on this page is implemented. The owner decided its main lines: a run reaches only listed destinations, the first lanes reach only a model API, vendor keys stay out of the run, and each run has a hard spending cap. The rest is the design that the implementing changes build and test.",
	"Until those changes merge, `.docs/execution_lifecycle/contracts.md`, section 5B, describes what a run reaches today and how grants work. Each implementing change moves its part of this page to current behavior and updates section 5B in the same change. The order of those changes is in `.docs/system_overview/runtime_identity_handoff.md`, section 11.10. Section 13 lists what is still open.",
	"## 2. Terms",
	"- **Egress lane**: a named answer to the question \"what can this run reach over the network?\". The owner lists lanes in ES configuration, and a grant rule gives a run at most one.",
	"- **Door**: one destination that a lane lets a run reach.",
	"- **Runtime**: whatever starts and stops a run for ES on a host.",
	"- **MAGS**, the Model Access Governance Service: the door to model APIs. It decides which models a run may use and how much it may spend on them. It holds the vendor keys, checks every request, counts what each run spends, and sends the request on to the vendor.",
	"- **Model API**: one vendor's request and answer format that MAGS knows in full. The first is `anthropic-messages`.",
	"- **Run token**: a random value that ES makes for one run. The run shows it to MAGS in the place where the vendor's key would go.",
	"- **Allowance**: what ES tells MAGS about one run before the run starts.",
	"- **Ledger**: MAGS's record of one run's requests and spending.",
	"## 3. What a lane lets a run reach",
	"- A run without a lane has no network.",
	"- A run on a lane reaches the lane's doors and nothing else: no other address on the internet or the local network, no service of the host, no other run, by name or by address, over any protocol.",
	"- The only kind of door is MAGS. A lane without a door is refused at startup, because a run that should reach nothing gets no lane.",
	"- Inside a lane, looking up a name outside it fails, because a lookup can carry data out. The run gets the address of its door as a setting.",
	"- No lane reaches everything. The lane `unrestricted` ends when runs move to these lanes.",
	"## 4. What a runtime must guarantee",
	"A runtime may put a run on a lane only when all of the following hold on that host. Each has a test that tries to break it from inside a run.",
	"1. **Only the doors.** Every other connection fails. The test tries at least a public address, a public name, each address of the host on every port where the host serves something, the workload-zone Vault included, other ports at the door's own address, the local network, the metadata address that cloud hosts offer, the door of another lane, IPv6, and a protocol other than TCP.",
	"2. **No change from inside.** Nothing a run does, as any user it can become, changes what it can reach. The test tries item 1 again with sockets bound to the lane's interface and, as a user that may, with added addresses and routes.",
	"3. **Runs stay apart.** A run cannot reach another run, on its own lane or on any other. A runtime that cannot separate two runs on one lane gives each run its own copy of the lane.",
	"4. **From the first instruction to the last.** The lane is in force before the run's first process starts and until its last one has ended. When part of the lane fails, the run reaches less, never more.",
	"5. **The door knows the lane.** MAGS can tell which lane a connection came from without trusting anything the run sends.",
	"6. **A second wall.** Rules on the host, separate from MAGS's code and from the lane itself, let a lane reach only the address and port of its door, and let MAGS reach only public addresses on port 443 and the name resolver it uses. They come before every rule of the host that lets something else through, and are in force before the first run after a restart of the host.",
	"7. **Proof before use.** ES can check that the lane is in place as configured, and checks it before each run that uses it.",
	"When a check in item 7 fails, ES starts no run on that lane, and reports the lane as not ready. It treats this as an unavailable dependency and not as a refused grant. Runs without a network go on. There is no weaker mode and no setting that skips a check.",
	"## 5. What the owner configures",
	"A lane in `admission_policy.workload_grants.egress_lanes` gains its doors and its limit:",
	"```json { \"name\": \"claude-coding\", \"reaches_workload_vault\": false, \"model_apis\": [ { \"api\": \"anthropic-messages\", \"key_name\": \"agent-runs\", \"models\": [\"claude-sonnet-5-5\"] } ], \"max_run_spend_usd\": \"5.00\" } ```",
	"- `model_apis` lists the model APIs the lane reaches, each at most once. `api` names the model API.",
	"- `key_name` names a vendor key that the owner gave MAGS (section 8). ES never sees the key itself.",
	"- `models` lists the exact model names a run may ask for. There is no pattern and no default.",
	"- `max_run_spend_usd` is the most that one run may spend, over all model APIs of the lane. It is an amount in US dollars, written as a string with two decimals, and more than zero. It is required. The unit is part of the name, as in `timeout_seconds`. A cap in another currency is a change to this contract, which would make the amount an object that names its currency.",
	"- The grant rule does not change: it names a lane, and admission still decides in names only.",
	"- ES startup refuses an unknown model API, one listed twice, an empty or repeated model name, a model without a current price (section 9), a lane without a cap, and `reaches_workload_vault=true`. No door to the workload-zone Vault exists yet, so a run on one of these lanes gets no workload identity.",
	"- A run on a lane needs a time limit, because its allowance needs an end. ES refuses one without.",
	"## 6. What the run sees",
	"- `EXEC_MODEL_API_URL` is the address of MAGS, one for all model APIs of the lane. The path of a request tells which API it is for.",
	"- `EXEC_MODEL_API_TOKEN` is the run token.",
	"- The runtime profile hands both to the agent under the names that the agent reads. Callers cannot set or replace them.",
	"- The run holds no vendor key. The run token is worth nothing at a vendor, and MAGS accepts it only from the lane of its run.",
	"- Every process in the run can use the token. The allowance, not secrecy inside the run, limits what the token can do.",
	"- The connection from the run to MAGS is plain HTTP and stays on one host. A runtime in which it would cross a network must encrypt it, which is a change to this contract.",
	"## 7. The allowance",
	"ES hands MAGS one allowance before the run starts: the run ID, the SHA-256 of the run token, the lane, the model APIs with their key names and models, the cap, and the time at which the allowance ends. That time is the run's time limit plus a fixed margin for starting.",
	"- The run token has at least 256 random bits. ES keeps it out of its answers, logs and evidence. MAGS never stores it.",
	"- Only ES can write an allowance, and a run can neither read nor change one.",
	"- One run ID has one allowance for good. MAGS refuses a second one that differs, so a submit delivered twice never gives a run a second budget.",
	"- A request without an allowance in force is refused. When MAGS cannot read its allowances, it refuses every request.",
	"- ES takes no part in a request. MAGS alone enforces the allowance.",
	"## 8. What MAGS does with a request",
	"MAGS is a program of its own, not part of ES. It takes these steps in this order, and stops at the first that fails:",
	"1. It takes the lane from the connection and the allowance from the run token, which is in exactly one of the headers the vendor accepts a key in. The allowance must name that lane.",
	"2. It accepts only the methods, paths and query strings on the closed list of the model API.",
	"3. It reads the whole body, which must be a single JSON object in valid UTF-8 with nothing after it. It refuses a repeated key at any depth, so that the vendor cannot read the request differently from the way MAGS did.",
	"4. It accepts only headers, fields, field values and content types on the closed list of the model API. The list is closed at every depth: only the parts that it calls free may hold anything. The names of JSON fields are compared exactly, upper and lower case included. The names of headers are compared without regard to case, as HTTP defines them. Anything new is refused until the list gains it.",
	"5. It checks that the allowance lists the model.",
	"6. It reserves the most the request can cost (section 9).",
	"7. It builds a new request to the vendor from the accepted headers, the unchanged body and the vendor key. Nothing else the run sent goes on.",
	"8. It passes the answer back piece by piece as it arrives, with only the headers on the closed list.",
	"9. It settles the cost and writes the record (sections 9 and 10).",
	"These never go on a closed list:",
	"- anything that makes the vendor run a tool, open an address or read a stored file, because that is a way out of the lane;",
	"- a list of other models to fall back on;",
	"- a choice that changes the price in a way the price table does not hold;",
	"- content whose number of tokens has no known upper bound from the request itself, such as an image or a document, until such a bound is tested.",
	"### The first closed list",
	"The list for `anthropic-messages` starts from what the first agent sent in a measurement:",
	"| Part | On the list |",
	"| --- | --- |",
	"| Request | `POST /v1/messages`, with the query `beta=true` |",
	"| Headers | `accept`, `content-type`, `user-agent`, `anthropic-version`, `anthropic-beta`, `anthropic-dangerous-direct-browser-access`, `x-app`, `x-claude-code-session-id`, and eight that start with `x-stainless-`: `arch`, `lang`, `os`, `package-version`, `retry-count`, `runtime`, `runtime-version` and `timeout` |",
	"| Body | `model`, `messages`, `system`, `tools`, `metadata`, `max_tokens`, `thinking`, `context_management`, `output_config`, and `stream` with the value `true` |",
	"| `messages`, each | `role` with `user`, `assistant` or `system`; `content`, a string or a list of blocks; `output_config` |",
	"| Block of `content` | `type`, `cache_control`, and the fields of its type. `text`: `text`. `thinking`: `thinking` and `signature`. `tool_use`: `id`, `name` and `input`, which is free. `tool_result`: `tool_use_id`, `is_error` and `content`, a string |",
	"| Block of `system` | `type` with `text`; `text`; `cache_control` |",
	"| `cache_control` | `type` with `ephemeral` |",
	"| `tools`, each | `name`, `description`, and `input_schema`, which is free. A tool with a `type` is not on the list, because the vendor defines it |",
	"| `metadata` | `user_id` |",
	"| `thinking` | `type` with `adaptive`; `display` with `updates` |",
	"| `output_config` | `effort` with `medium` |",
	"| `context_management` | `edits`, each with `type` as `clear_thinking_20251015` and `keep` as `all` |",
	"- The measurement used a stand-in for the vendor, which never sent `thinking`. It is on the list because a real answer can hold it, and the agent then sends it back.",
	"- The header that carries the run token, and headers about the connection itself, such as the host, the length and the compression, are accepted but not passed on. MAGS sets its own.",
	"- A value of `anthropic-beta` can turn on a feature that this section forbids. So each value goes on the list by itself, after a check of what it turns on.",
	"- Left out on purpose: `defer_loading` on a tool and a probe of the base address, which the agent sends only with settings that its runtime profile has to turn off, and a token count, which its program can ask for but did not.",
	"### Limits",
	"Every limit is always on. These are starting values, to be tuned when MAGS is built:",
	"| Limit | Value |",
	"| --- | --- |",
	"| Headers of a request | 32 KiB |",
	"| Time to send the headers | 10 seconds |",
	"| Body of a request | 8 MiB |",
	"| Time to send the body | 60 seconds |",
	"| Time to connect to the vendor | 10 seconds |",
	"| Wait for the vendor's first answer | 10 minutes |",
	"| Silence within an answer | 5 minutes |",
	"| One request from start to end | 1 hour |",
	"| Idle connection | 2 minutes |",
	"| Requests at the same time for one run | 8 |",
	"| Connections at the same time for one lane | 64 |",
	"| Requests of one run in total, refused ones included | 10,000, then its allowance ends |",
	"| One line of a ledger | 2 KiB |",
	"MAGS checks the numbers of connections and requests before it reads a body.",
	"### The connection to the vendor",
	"- The host name of each vendor is fixed in the code of MAGS, with port 443. No setting changes it.",
	"- MAGS checks the vendor's certificate chain and exact host name before it sends anything. No setting turns this off or adds a trusted issuer, and neither do variables in its environment.",
	"- It follows no redirect, uses no proxy, and never sends a request twice. The agent decides whether to try again.",
	"### Vendor keys",
	"- Each key is in a file of its own that only MAGS can read. The owner imports it through standard input, and the import shows only a fingerprint.",
	"- A replaced key serves every request that starts after the import returns.",
	"- A key appears in no log, record, error or answer.",
	"## 9. Spending",
	"- **Reserve.** Before a request goes out, MAGS reserves the most it can cost. For the input it takes one token for each byte of the body, plus the tokens the vendor adds on its own, but no more than the model's context limit, at the highest input price this request can trigger. For the output it takes the request's own output limit, or the most the model can write when the request has none, at the highest output price this request can trigger.",
	"- **Compare.** What the run has spent, what is reserved, and the new reservation together must not exceed the cap. Otherwise the request is refused and nothing is sent. Comparing and reserving are one step, so two requests cannot both take the last of the money.",
	"- **Write first.** The reservation is safely on disk before the request goes out. When it cannot be written, the request is refused.",
	"- **Settle.** When the answer is complete, the vendor's own token counts replace the reservation. The full reservation is charged when the answer breaks off, when the run hangs up, when the counts are missing, or when it is unclear whether the vendor did the work. A reservation is released only for answers on a closed list: those the vendor documents, or a test shows, as not billed.",
	"- **Stop on surprise.** When a charge is above its reservation, or the answer names a price the table does not hold, the bound was wrong, and the allowance ends at once. Requests already sent run to their end and are charged.",
	"- **Restart.** After a restart, open reservations count as spent. A last line that a crash cut off is dropped. If it was a reservation, nothing was sent for it. If it was the end of a request, the reservation stays open and counts as spent. A ledger that is damaged in any other way refuses its run's requests.",
	"One price table serves ES and MAGS. For each model it holds the price of each kind of token, every prompt size from which a higher price applies and the prices from there, the context limit, the most the model can write in one answer, the tokens the vendor adds for each tool type, and the date until which the row is valid. A model without a valid row is refused.",
	"The reservation is much higher than the usual cost, because most tokens are longer than one byte. So a run can be refused although some money is left. An agent that asks for the model's highest output limit on every request makes this much worse, so its runtime profile sets a lower limit.",
	"The cap is only as good as the price table and the vendor's token counts. The monthly limit that the owner sets at the vendor stays as the backstop.",
	"## 10. Records and refusals",
	"The ledger is also the access record. It has one line when a request is reserved and one when it ends. Together they hold the run, the lane, the start time and duration, the model API and path, the model asked for and the model the vendor reports, the status, the refusal code, the bytes in each direction, the reservation, the token counts, the charge, and the vendor's request ID. They never hold a body, a header, a run token or a key.",
	"- A refused request leaves one line. When its run token is what MAGS refuses, it leaves none, and MAGS only counts it for the lane.",
	"- A run must not choose what fills the disk. So the path and the model asked for are recorded only when the closed list and the allowance hold them, and a value from the vendor that would make a line too long is left out.",
	"- With two lines at most for each request, the ledger of one run stays under 40 MiB.",
	"Every stored allowance and ledger names its format in a `schema` object (`.docs/system_overview/naming.md`, section 5). MAGS refuses the requests of a run whose record is in a format it does not know.",
	"The ledger is evidence of what a run asked for and spent. It decides nothing in ES: not the run's status, and not whether another run is admitted. To learn whether a run was refused anything, read the ledger: some agents end as if they had succeeded after a refusal.",
	"A refusal comes in the error format of the model API, so that the agent shows it. Its message starts with the code and says in one line what is wrong and what to do next.",
	"| Code | Status | When |",
	"| --- | --- | --- |",
	"| `run_token_refused` | `403` | The token is missing, unknown, sent twice, from another lane, or past its end |",
	"| `model_not_allowed` | `403` | The allowance does not list the model, or the model has no current price |",
	"| `spend_limit_reached` | `403` | The reservation does not fit under the cap |",
	"| `request_not_supported` | `400` | The request is not on the closed list, or is not one clean JSON object |",
	"| `request_too_large` | `413` | The body is over its limit |",
	"| `too_many_requests` | `429` | Too many requests at the same time |",
	"| `vendor_unreachable` | `502` | No verified connection to the vendor, or no answer in time |",
	"| `spend_record_unavailable` | `503`, or `403` when it will not change | The allowance or the ledger cannot be read, or the reservation cannot be written. It will not change when a record is damaged or in a format that MAGS does not know |",
	"A request that is not valid HTTP, whose headers are over their limit, or that is sent too slowly gets a plain HTTP error or a closed connection, without a code.",
	"Agents try again after `429` and `5xx`. So a refusal that will not change on a second try never uses them. An answer from the vendor keeps its own status and body.",
	"## 11. When a lane needs another door",
	"A new kind of door is a change to this contract, with its own design and red-team. Two events bring the question of a general filtering proxy in front of the doors back to the owner:",
	"- a run needs a destination other than a model API;",
	"- the red-team of MAGS asks for one.",
	"A door to the workload-zone Vault is such a change too. Until it exists, no run on these lanes gets a workload identity, and no runtime profile that needs a credential can run on them. `control-plane-normal-shell/v1` is such a profile. So the lane `unrestricted` stays until a documented plan has retired that profile, or until this door exists.",
	"## 12. What a lane does not stop",
	"- Data can leave through an open door. A run can write anything it can read into a request to the model API.",
	"- A run can spend its whole cap, and many runs can each spend theirs.",
	"- A runtime may answer the names of the runs on a lane. A run can then learn which other runs share its lane, but still cannot connect to them.",
	"- A run token works until its allowance ends, even when its run has ended sooner, but only from the same lane.",
	"- Runs that share a vendor key share its limits at the vendor, so a busy run can slow another.",
	"- A lane does not protect against someone who controls the host.",
	"## 13. Still open",
	"These are settled by the change that needs them:",
	"- which values of `anthropic-beta` go on the first closed list, and what a long run against the real vendor adds to it, since the measurement used short runs (section 8);",
	"- whether the runs of a lane share it or each get a copy (section 4, item 3);",
	"- how a run on a lane gets its time limit, and the code of the refusal when it has none;",
	"- how a repeated delivery of a reliable submit finds the token of its run;",
	"- whether the run token may appear in the scheduler's own record of the run;",
	"- which headers of the vendor's answer go back to the run (section 8, step 8);",
	"- how long ledgers are kept, what keeps all of them together from filling the disk, and whether ES copies a summary into its evidence of the run.",
}

// egressLanesRuntimeTerm matches the names of runtimes, schedulers and host
// firewalls that ES uses or has considered, in any letter case. It is a best
// effort: it catches these names and no others.
var egressLanesRuntimeTerm = regexp.MustCompile(`(?i)envoy|docker|containerd?|nomad|kubernetes|openshell|firecracker|nftables|iptables|systemd|\bbridge\b|\bspire\b|network_mode`)

// TestEgressLanesContractIsDocumented holds the egress lanes page to its
// text and free of the names of the runtime that meets it today, and holds
// the pages that point to it to what they say about it.
func TestEgressLanesContractIsDocumented(t *testing.T) {
	raw := mustRead(t, egressLanesDoc)
	got := compactText(raw)
	want := strings.Join(egressLanesText, " ")
	if got != want {
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		t.Errorf("%s differs from the reviewed contract at byte %d:\n got: %q\nwant: %q\nupdate egressLanesText in the same change", egressLanesDoc, i, got[i:min(len(got), i+120)], want[i:min(len(want), i+120)])
	}
	if term := egressLanesRuntimeTerm.FindString(raw); term != "" {
		t.Errorf("%s names %q: the contract must stay free of runtime terms, so that another runtime can meet it", egressLanesDoc, term)
	}

	delivery := compactDocSection(t, mustRead(t, ".docs/system_overview/runtime_identity_handoff.md"), "### 11.10 Delivery", "")
	assertContainsAll(t, "egress lanes delivery", delivery,
		"| WI-4 | Egress lanes: a run reaches only the doors of its lane (`.docs/system_overview/egress_lanes.md`). The first lanes have one door, the Model Access Governance Service (MAGS), and no general-purpose proxy. It starts with a measurement on the box and lands as WI-4a to WI-4e below. | The gates of WI-4a to WI-4e | | WI-4a | The contract for lanes and MAGS. No behavior change. | Audit and the merge gate | | WI-4b | MAGS, with the `anthropic-messages` model API | Audit, a red-team of its own and the merge gate | | WI-4c | One Docker `internal` network for each lane, or for each run on it, whose only exit is MAGS, and the host firewall rules for both | Audit, red-team and the merge gate | | WI-4d | ES puts a granted run on its lane (`network_mode` chosen by lane), checks that the lane is in place, and refuses `unrestricted`. It waits until a documented plan has retired `control-plane-normal-shell/v1`, or until a lane has a door to the workload-zone Vault, because that profile needs a credential | Audit, red-team and the merge gate | | WI-4e | Lanes on the Remote Supported Host Alpha box, with tests that try to get around them | An architecture review of WI-4b to WI-4d, then audit, a box run with scripted rollback, and the merge gate |",
	)
	assertContainsAll(t, "Workstream F record egress lanes", workstreamRecord(t, "F"),
		"- Lanes: on 2026-12-22 the owner decided that the first lanes have one door, the Model Access Governance Service (MAGS), and no general-purpose proxy. This replaces the earlier plan of a pinned Envoy proxy as the only exit. The contract, `.docs/system_overview/egress_lanes.md`, names the two events that bring the question of such a proxy back to the owner.",
		"- Delivery, one pull request each: WI-1 docs and contracts; WI-2 network grants; WI-3a caller refusal; WI-3 named identities; WI-4a to WI-4e egress lanes; WI-5 the durable format revision, before D3 makes those formats live state.",
	)
	assertContainsAll(t, "workload grants point to the egress lanes", compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md")),
		"The lanes that replace it, and the fields a lane gains with them, are in `.docs/system_overview/egress_lanes.md`.",
	)
	assertContainsAll(t, "host network slice egress lanes", hostRuntimeSection(t, raHostNetworkHeading),
		"WI-4 keeps the firewall as the second wall under egress lanes: it limits what a lane network reaches and what MAGS, the service behind a lane's door, reaches (`.docs/system_overview/egress_lanes.md`, section 4). Once a lane has a door to the workload-zone Vault, each workload Vault role's bound CIDRs cover that lane's subnet.",
	)
	assertContainsAll(t, "remote alpha firewall egress lanes", compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"F1 keeps its container rules as a second wall under the egress lanes: WI-4 gives lane networks and MAGS, the service behind a lane's door, matching rules, so a mistake in a lane or in that service still cannot reach the home LAN.",
	)
	assertContainsAll(t, "README points to the egress lanes", compactText(mustRead(t, "README.md")),
		"- [.docs/system_overview/egress_lanes.md](.docs/system_overview/egress_lanes.md) for the planned egress lanes: what a run may reach over the network, and MAGS, the Model Access Governance Service that holds the model keys",
	)
}
