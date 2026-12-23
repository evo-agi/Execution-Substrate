# Egress Lanes

This page is the contract for what a run may reach over the network: which
doors a lane has, what a runtime must guarantee before it runs anything on a
lane, and what the service behind the first door must do. It names no runtime,
scheduler or firewall product, so that more than one runtime can meet it.

## 1. Status

The owner decided the main lines of this page: a run reaches only listed
destinations, the first lanes reach only a model API, vendor keys stay out of
the run, and each run has a hard spending cap.

MAGS, the service behind the first door, is implemented as an optional add-on
in `opt/mags`: what sections 7 to 10 say about it is current behavior. Its
settings are in
`.docs/system_overview/configuration.md`, section "MAGS". It has been tested
against a stand-in for the vendor only, never with a real key.

No run uses MAGS yet. What a lane, a runtime and ES do on this page is not
implemented: it is the design that later changes build and test. Until those
changes merge, `.docs/execution_lifecycle/contracts.md`, section 5B, describes
what a run reaches today and how grants work. Each implementing change moves
its part of this page to current behavior and updates section 5B in the same
change. The order of those changes is in
`.docs/system_overview/runtime_identity_handoff.md`, section 11.10. Section 13
lists what is still open.

## 2. Terms

- **Egress lane**: a named answer to the question "what can this run reach
  over the network?". The owner lists lanes in ES configuration, and a grant
  rule gives a run at most one.
- **Door**: one destination that a lane lets a run reach.
- **Runtime**: whatever starts and stops a run for ES on a host.
- **MAGS**, the Model Access Governance Service: the door to model APIs. It
  decides which models a run may use and how much it may spend on them. It
  holds the vendor keys, checks every request, counts what each run spends,
  and sends the request on to the vendor.
- **Model API**: one vendor's request and answer format that MAGS knows in
  full. The first is `anthropic-messages`.
- **Run token**: a secret that ES makes for one run. The run shows it to MAGS
  in the place where the vendor's key would go.
- **Allowance**: what ES tells MAGS about one run before the run starts.
- **Ledger**: MAGS's record of one run's requests and spending.

## 3. What a lane lets a run reach

- A run without a lane has no network.
- A run on a lane reaches the lane's doors and nothing else: no other address
  on the internet or the local network, no service of the host, no other run,
  by name or by address, over any protocol.
- The only kind of door is MAGS. A lane without a door is refused at startup,
  because a run that should reach nothing gets no lane.
- ES does not depend on MAGS. ES starts, admits and runs everything that calls
  no model while MAGS is down or not installed. The change that connects ES to
  MAGS tests this.
- Inside a lane, looking up a name outside it fails, because a lookup can
  carry data out. The run gets the address of its door as a setting.
- No lane reaches everything. The lane `unrestricted` ends when runs move to
  these lanes.

## 4. What a runtime must guarantee

A runtime may put a run on a lane only when all of the following hold on that
host. Each has a test that tries to break it from inside a run.

1. **Only the doors.** Every other connection fails. The test tries at least a
   public address, a public name, each address of the host on every port where
   the host serves something, the workload-zone Vault included, other ports at
   the door's own address, the local network, the metadata address that cloud
   hosts offer, the door of another lane, IPv6, and a protocol other than TCP.
2. **No change from inside.** Nothing a run does, as any user it can become,
   changes what it can reach. The test tries item 1 again with sockets bound
   to the lane's interface and, as a user that may, with added addresses and
   routes.
3. **Runs stay apart.** A run cannot reach another run, on its own lane or on
   any other. A runtime that cannot separate two runs on one lane gives each
   run its own copy of the lane.
4. **From the first instruction to the last.** The lane is in force before the
   run's first process starts and until its last one has ended. When part of
   the lane fails, the run reaches less, never more.
5. **The door knows the lane.** MAGS can tell which lane a connection came
   from without trusting anything the run sends.
6. **A second wall.** Rules on the host, separate from MAGS's code and from
   the lane itself, let a lane reach only the address and port of its door,
   and let MAGS reach only public addresses on port 443 and the name resolver
   it uses. They come before every rule of the host that lets something else
   through, and are in force before the first run after a restart of the host.
7. **Proof before use.** ES can check that the lane is in place as configured,
   and checks it before each run that uses it.

When a check in item 7 fails, ES starts no run on that lane, and reports the
lane as not ready. It treats this as an unavailable dependency and not as a
refused grant. Runs without a network go on. There is no weaker mode and no
setting that skips a check.

## 5. What the owner configures

A lane in `admission_policy.workload_grants.egress_lanes` gains the settings of
its door:

```json
{
  "name": "claude-coding",
  "reaches_workload_vault": false,
  "door_settings": {
    "model_apis": [
      {
        "api": "anthropic-messages",
        "key_name": "agent-runs",
        "models": ["claude-sonnet-5-5"]
      }
    ],
    "max_run_spend_usd": "5.00"
  }
}
```

- `door_settings` says what the door may do for a run of the lane. It belongs
  to the door. ES checks only that it is there and is one JSON object, and
  puts it into the allowance unread (section 7). So ES knows nothing about
  models or money, and a change to the settings of a door changes no code of
  ES.
- MAGS judges the settings when an allowance arrives. It refuses a setting that
  it does not know, one that appears twice, one that is missing, and one with a
  value that it cannot serve. Then the run of that allowance does not start,
  and ES and every other run go on. So a mistake in the settings shows at the
  first run on the lane, not when ES starts.
- The settings of MAGS are `model_apis` and `max_run_spend_usd`, in any order.
  Both are required.
- `model_apis` lists the model APIs the lane reaches, at least one and each at
  most once. `api` names the model API.
- `key_name` names a vendor key that the owner gave MAGS (section 8). ES never
  sees the key itself.
- `models` lists the exact model names a run may ask for, each once. There is
  no pattern and no default.
- `max_run_spend_usd` is the most that one run may spend, over all model APIs
  of the lane. It is an amount in US dollars, written as a string with two
  decimals, more than zero and at most `1000000.00`. The unit is part of the
  name, as in `timeout_seconds`. A cap in another currency is a change to this
  contract, which would make the amount an object that names its currency.
- The grant rule does not change: it names a lane, and admission still decides
  in names only.
- ES holds no list of model APIs, models or prices. MAGS alone knows them, and
  refuses an allowance with one that it does not know or that has no current
  price.
- ES startup refuses `reaches_workload_vault=true`. No door to the
  workload-zone Vault exists yet, so a run on one of these lanes gets no
  workload identity.
- A run on a lane needs a time limit, because its allowance needs an end. ES
  refuses one without.

## 6. What the run sees

- `EXEC_DOOR_URL` is the address of the lane's door. MAGS has one for all model
  APIs of the lane, and the path of a request tells which API it is for.
- `EXEC_DOOR_TOKEN` is the run token.
- The runtime profile hands both to the agent under the names that the agent
  reads. Callers cannot set or replace them.
- The run holds no vendor key. The run token is worth nothing at a vendor, and
  MAGS accepts it only from the lane of its run.
- Every process in the run can use the token. The allowance, not secrecy
  inside the run, limits what the token can do.
- The connection from the run to MAGS is plain HTTP and stays on one host. A
  runtime in which it would cross a network must encrypt it, which is a change
  to this contract.

## 7. The allowance

ES hands MAGS one allowance before the run starts, with
`PUT /v1/allowances/{run_id}`. MAGS takes it only from ES, which shows its
certificate (`.docs/system_overview/contracts.md`, section 3A), and at an
address that is no lane's door. So a run can neither write, read nor change
one. An allowance is one JSON object with these fields, all required:

| Field | What it holds |
| --- | --- |
| `schema` | The name `execution-substrate.run-allowance` and the version `v1` |
| `run` | An object with the run ID as `id`, and as `token_digest` `sha256:` and the SHA-256 of the whole run token in hexadecimal digits |
| `lane` | The name of the run's lane |
| `door_settings` | The settings of the lane's door from section 5, with every key and value as the owner wrote it and in the same order |
| `ends_at` | The time from which MAGS refuses the run, in UTC and whole seconds, such as `2027-01-02T15:04:05Z`. It is the run's time limit plus a fixed margin for starting |

- The run token is the run ID, a dot, and 256 random bits. MAGS finds the
  allowance by the run ID and compares the digest of the whole token. ES keeps
  the token out of its answers, logs and evidence. MAGS never stores it.
- Every allowance ends. MAGS refuses one without an end, and one that would
  end more than 7 days after it arrives.
- One run ID has one allowance for good. MAGS answers `201` when it stores a
  new one, `200` when it already holds the same one, and `409` when it holds
  one that differs. So a submit delivered twice never gives a run a second
  budget.
- MAGS answers `400` to an allowance that it cannot serve: one in another form
  or encoding, one whose end has passed, one for a lane that MAGS does not
  have, one whose door settings MAGS refuses (section 5), one with a model that
  has no current price, and one with a key that MAGS cannot use. It answers
  `413` to one of more than 16 KiB, and `503` when it cannot store one now.
  Without a stored allowance ES does not start the run.
- A request without an allowance in force is refused. When MAGS cannot read
  its allowances, it refuses every request.
- A request in progress when the allowance ends is cut off, and its full
  reservation is charged.
- ES takes no part in a request. MAGS alone enforces the allowance.

## 8. What MAGS does with a request

MAGS is a program of its own, not part of ES. It takes these steps in this
order, and stops at the first that fails:

1. It takes the lane from the connection and the allowance from the run token,
   which is in exactly one of the headers the vendor accepts a key in. The
   allowance must name that lane.
2. It accepts only the methods, paths and query strings on the closed list of
   the model API.
3. It reads the whole body, which must be a single JSON object in valid UTF-8
   with nothing after it. It refuses a repeated key at any depth, so that the
   vendor cannot read the request differently from the way MAGS did, and more
   than 200 levels of nesting.
4. It accepts only headers, fields, field values and content types on the
   closed list of the model API. The list is closed at every depth: only the
   parts that it calls free may hold anything. The names of JSON fields are
   compared exactly, upper and lower case included. The names of headers are
   compared without regard to case, as HTTP defines them. Anything new is
   refused until the list gains it.
5. It checks that the allowance lists the model, that the model has a current
   price, that the request asks for no more output than the model can write,
   and that MAGS can use the vendor key.
6. It reserves the most the request can cost (section 9).
7. It builds a new request to the vendor from the accepted headers, the
   unchanged body and the vendor key. Nothing else the run sent goes on.
8. It passes the answer back piece by piece as it arrives, with only the
   headers on the closed list.
9. It settles the cost and writes the record (sections 9 and 10).

These never go on a closed list:

- anything that makes the vendor run a tool, open an address or read a stored
  file, because that is a way out of the lane;
- a list of other models to fall back on;
- a choice that changes the price in a way the price table does not hold;
- content whose number of tokens has no known upper bound from the request
  itself, such as an image or a document, until such a bound is tested.

### The first closed list

The list for `anthropic-messages` starts from what the first agent sent in a
measurement. A request needs the parts that the table calls required:

| Part | On the list |
| --- | --- |
| Request | `POST /v1/messages?beta=true`, in this spelling only |
| Headers, each at most once | `content-type` with `application/json` and `anthropic-version` with `2023-06-01`, both required; `anthropic-beta` with the values below; `accept`, `user-agent`, `anthropic-dangerous-direct-browser-access`, `x-app`, `x-claude-code-session-id`, and eight that start with `x-stainless-`: `arch`, `lang`, `os`, `package-version`, `retry-count`, `runtime`, `runtime-version` and `timeout` |
| Body | `model` and `messages`, both required; `stream` with the value `true`, required, because MAGS reads the token counts from a stream; `system`, `tools`, `metadata`, `max_tokens`, a whole number, `thinking`, `context_management` and `output_config` |
| `messages`, each | `role` with `user`, `assistant` or `system`, and `content`, a string or a list of blocks, both required; `output_config` |
| Block of `content` | `type`, `cache_control`, and the fields of its type. `text`: `text`. `thinking`: `thinking` and `signature`. `tool_use`: `id`, `name` and `input`, which is free. `tool_result`: `tool_use_id`, `is_error` and `content`, a string. All are required but `cache_control`, `is_error` and the `content` of a `tool_result` |
| Block of `system` | `type` with `text` and `text`, both required; `cache_control` |
| `cache_control` | `type` with `ephemeral`, so the vendor's cache keeps the text for 5 minutes and never for an hour |
| `tools`, each | `name` and `input_schema`, which is free, both required; `description`. A tool with a `type` is not on the list, because the vendor defines it |
| `metadata` | `user_id` |
| `thinking` | `type` with `adaptive`; `display` with `updates` |
| `output_config` | `effort` with `medium` |
| `context_management` | `edits`, each with `type` as `clear_thinking_20251015` and `keep` as `all` |

- The measurement used a stand-in for the vendor, which never sent `thinking`.
  It is on the list because a real answer can hold it, and the agent then
  sends it back.
- The header that carries the run token, and headers about the connection
  itself, such as the host, the length and the compression, are accepted but
  not passed on. MAGS sets its own. A request with trailers, which are headers
  after the body, is refused.
- These headers of the vendor's answer go back to the run, and no others:
  `content-type`, `request-id`, `retry-after` and `x-should-retry`.
- Left out on purpose: `defer_loading` on a tool and a probe of the base
  address, which the agent sends only with settings that its runtime profile
  has to turn off, and a token count, which its program can ask for but did
  not.

A value of `anthropic-beta` can turn on a feature that this section forbids.
So each value goes on the list by itself, after a check of what it turns on:

| Value of `anthropic-beta` | What it turns on |
| --- | --- |
| `claude-code-20250219` | Not documented by the vendor. The first agent sends it with every request |
| `context-management-2025-06-27` | `context_management` in the body |
| `effort-2025-11-24` | `effort` in `output_config` |
| `interleaved-thinking-2025-05-14` | Thinking between two uses of a tool |
| `per-turn-control-2026-07-01` | `output_config` in one message |
| `thinking-display-updates-2026-08-18` | `display` with `updates` in `thinking` |
| `thinking-token-count-2026-05-13` | An estimate of the thinking tokens while the answer arrives |

The first value is a judgment, not a check. It is on the list for two reasons:
each feature that this section forbids needs a field or a value that the list
refuses, and an answer with a price outside the price table ends the allowance
(section 9).

### Limits

Every limit is always on:

| Limit | Value |
| --- | --- |
| Headers of a request | 32 KiB |
| Time to send the headers | 10 seconds |
| Body of a request | 8 MiB |
| Time to send the body | 60 seconds |
| Time to connect to the vendor | 10 seconds |
| Wait for the vendor's first answer | 10 minutes |
| Silence within an answer | 5 minutes |
| Time for the run to take the next piece of an answer | 5 minutes |
| One request from start to end | 1 hour, or until its allowance ends when that comes first |
| Idle connection | 2 minutes |
| Headers of the vendor's answer | 64 KiB |
| Requests at the same time for one run | 8 |
| Bodies that MAGS checks at the same time, over all runs | 4. More wait |
| Connections at the same time for one lane | 64, of which one address has at most 16 |
| Requests of one run in total, refused ones included | 10,000, then its allowance ends |
| One line of a ledger | 2 KiB |

MAGS checks the numbers of connections and requests before it reads a body. It
closes a connection at once when it is one too many, and when it comes from an
address outside the lane's own network.

### The connection to the vendor

- The host name of each vendor is fixed in the code of MAGS, with port 443. No
  setting changes it.
- MAGS checks the vendor's certificate chain and exact host name before it
  sends anything. No setting turns this off or adds a trusted issuer, and
  neither do variables in its environment.
- It follows no redirect, uses no proxy, and never sends a request twice. Each
  request gets a new connection. The agent decides whether to try again.

### Vendor keys

- Each key is in a file of its own that only MAGS can read. The owner imports
  it through standard input with `mags key import`, and the import shows only
  a fingerprint.
- MAGS takes API keys only. It refuses the token of a subscription login.
- A replaced key serves every request that starts after the import returns.
- A key appears in no log, record, error or answer.

## 9. Spending

- **Reserve.** Before a request goes out, MAGS reserves the most it can cost.
  For the input it takes one token for each byte of the body, plus what the
  body can gain when the vendor rewrites it, plus what the vendor adds on its
  own, but no more than the model's context limit, at the highest input price
  this request can trigger. For the output it takes the request's own output
  limit, or the most the model can write when the request has none, at the
  highest output price this request can trigger.
- **What the vendor rewrites and adds.** The vendor may bring text into the
  Unicode form NFKC, which makes some characters longer, and may write the
  free parts, and the names and descriptions of tools, as JSON in a form of
  its own. MAGS counts the bytes that this can add, with the longest escaped
  form for every character that a common JSON writer escapes. For a request
  with tools the price table holds the tokens that the vendor adds. For the
  text that the vendor adds while a model thinks, whose length it does not
  publish, MAGS takes 4,096 tokens.
- **Compare.** What the run has spent, what is reserved, and the new
  reservation together must not exceed the cap. Otherwise the request is
  refused and nothing is sent. Comparing and reserving are one step, so two
  requests cannot both take the last of the money.
- **Write first.** The reservation is safely on disk before the request goes
  out. When it cannot be written, the request is refused.
- **Settle.** When the answer is complete, the vendor's own token counts
  replace the reservation, before the run sees the end of the answer. The full
  reservation is charged when the answer breaks off, when the run hangs up,
  when a count is missing or MAGS cannot read it, or when it is unclear
  whether the vendor did the work. If the counts that MAGS has read by then
  cost more than the reservation, that cost is charged instead.
- **Release.** A reservation is released only when MAGS sent nothing, or for
  answers on a closed list: those the vendor documents, or a test shows, as
  not billed. That list is empty today, because the vendor does not say which
  failed requests are free. So an answer with an error, such as `429` or
  `529`, costs the full reservation, and an agent that keeps trying can use up
  its cap.
- **Stop on surprise.** When a charge is above its reservation, or the answer
  names a price the table does not hold, the bound was wrong, and the
  allowance ends at once. Such a price is another model than the one asked
  for, another speed, service tier or region, a tool that the vendor ran, or a
  cache time that the table lacks. A dated version of the model asked for is
  that model. Requests already sent run to their end and are charged.
- **Restart.** After a restart, open reservations count as spent. A last line
  that a crash cut off is dropped. If it was a reservation, nothing was sent
  for it. If it was the end of a request, the reservation stays open and
  counts as spent. A ledger that is missing, or damaged in any other way,
  refuses its run's requests.
- **When the disk fails.** When the end of a request cannot be written, MAGS
  keeps it in memory and writes it before it accepts another request of the
  run, or when it stops. A crash before that loses it: its reservation then
  counts as spent, and an allowance that it ended is in force again.

MAGS has one price table. For each model it holds the price of each kind of
token, every prompt size from which a higher price applies and the prices from
there, the context limit, the most the model can write in one answer, the
tokens the vendor adds to a request with tools, and the date until which the
row is valid. A model has a row only when the vendor publishes every value of
it. A model without a valid row is refused.

The reservation is much higher than the usual cost, because most tokens are
longer than one byte. So a run can be refused although some money is left. An
agent that asks for the model's highest output limit on every request makes
this much worse, so its runtime profile sets a lower limit.

The cap is only as good as the price table and the vendor's token counts. The
monthly limit that the owner sets at the vendor stays as the backstop.

## 10. Records and refusals

The ledger is also the access record. It is a file of JSON lines. The first
line names the format, the run and the lane. A request that goes out has one
line when it is reserved and one when it ends, and a request that MAGS refuses
has one line:

```jsonl
{"schema":{"name":"execution-substrate.model-spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef"},"lane":"claude-coding"}
{"event":"reserved","request":1,"started_at":"2027-01-02T15:04:05Z","model_api":"anthropic-messages","path":"/v1/messages","model":"claude-sonnet-5-5","request_bytes":61234,"reserved_usd":"0.335040000"}
{"event":"ended","request":1,"duration_ms":8120,"status":200,"response_bytes":20480,"vendor":{"model":"claude-sonnet-5-5","request_id":"req_011CExample"},"tokens":{"input_tokens":12,"cache_write_5m_tokens":15020,"cache_write_1h_tokens":0,"cache_read_tokens":0,"output_tokens":640},"charged_usd":"0.043974000"}
{"event":"refused","request":2,"started_at":"2027-01-02T15:04:31Z","duration_ms":3,"model_api":"anthropic-messages","path":"/v1/messages","request_bytes":812,"status":403,"refusal":"model_not_allowed"}
```

`tokens` in a line of an end are there when the answer is complete, or when
the charge comes from the counts of an incomplete one. `ends_allowance` says
why that request ended the run's allowance. A ledger never holds a body, a header, a run token or a key.

- When its run token is what MAGS refuses, a request leaves no line, and MAGS
  only counts it for the lane. `GET /health` shows the count as
  `refused_run_tokens`. A request that MAGS refuses because it cannot read or
  write the ledger leaves no line either, only one in MAGS's own log.
- A line has no `status` when the run hung up, or MAGS stopped, before the
  vendor answered, and no `refusal` when a refusal has no code.
- A run must not choose what fills the disk. So the path and the model asked
  for are recorded only when the closed list and the allowance hold them, and
  a value from the vendor that is too long or in an unexpected form is left
  out.
- With two lines at most for each request, the ledger of one run stays under
  40 MiB. The owner sets the most that all ledgers and allowances may take.
  MAGS refuses a new allowance when the longest ledgers of all runs in
  progress might not fit. It deletes nothing: the owner removes the records of
  ended runs.

Every stored allowance and ledger names its format in a `schema` object
(`.docs/system_overview/naming.md`, section 5). MAGS refuses the requests of a
run whose record is in a format it does not know.

The ledger is evidence of what a run asked for and spent. It decides nothing
in ES: not the run's status, and not whether another run is admitted. To learn
whether a run was refused anything, read the ledger: some agents end as if
they had succeeded after a refusal.

A refusal comes in the error format of the model API, so that the agent shows
it. Its message starts with the code and says in one line what is wrong and
what to do next.

| Code | Status | When |
| --- | --- | --- |
| `run_token_refused` | `403` | The token is missing, unknown, sent twice, or from another lane, or its allowance has ended |
| `model_not_allowed` | `403` | The allowance does not list the model, or the model has no current price |
| `vendor_key_unavailable` | `403` | MAGS cannot use the vendor key that the allowance names |
| `spend_limit_reached` | `403` | The reservation does not fit under the cap |
| `request_not_supported` | `400` | The request is not on the closed list, is not one clean JSON object, or asks for more output than the model can write |
| `request_too_large` | `413` | The body is over its limit |
| `too_many_requests` | `429` | Too many requests at the same time |
| `vendor_unreachable` | `502` | No verified connection to the vendor, no answer in time, or one that MAGS cannot read |
| `spend_record_unavailable` | `503`, or `403` when it will not change | The allowance or the ledger cannot be read, or the reservation cannot be written. It will not change when a record is damaged or in a format that MAGS does not know |

A request that is not valid HTTP, whose headers are over their limit, or that
is sent too slowly gets a plain HTTP error or a closed connection, without a
code. So does one over HTTP/1.0, where a run could take a part of an answer
for all of it.

Agents try again after `429` and `5xx`. So a refusal that will not change on a
second try never uses them. An answer from the vendor keeps its own status and
body.

## 11. When a lane needs another door

A new kind of door is a change to this contract, with its own design and
red-team. Two events bring the question of a general filtering proxy in front
of the doors back to the owner:

- a run needs a destination other than a model API;
- the red-team of MAGS asks for one.

A door to the workload-zone Vault is such a change too. Until it exists, no
run on these lanes gets a workload identity, and no runtime profile that needs
a credential can run on them. `control-plane-normal-shell/v1` is such a
profile. So the lane `unrestricted` stays until a documented plan has retired
that profile, or until this door exists.

## 12. What a lane does not stop

- Data can leave through an open door. A run can write anything it can read
  into a request to the model API.
- A run can spend its whole cap, and many runs can each spend theirs.
- A runtime may answer the names of the runs on a lane. A run can then learn
  which other runs share its lane, but still cannot connect to them.
- A run token works until its allowance ends, even when its run has ended
  sooner, but only from the same lane.
- Runs that share a vendor key share its limits at the vendor, so a busy run
  can slow another.
- A lane does not protect against someone who controls the host.

## 13. Still open

These are settled by the change that needs them:

- what a long run against the real vendor adds to the first closed list, since
  the measurement used short runs (section 8), and whether the vendor's counts
  stay under the reservations of section 9;
- which failed requests the vendor does not bill (section 9, "Release");
- whether the runs of a lane share it or each get a copy (section 4, item 3);
- how a run on a lane gets its time limit, and the code of the refusal when it
  has none;
- how a repeated delivery of a reliable submit finds the token of its run;
- whether the run token may appear in the scheduler's own record of the run;
- whether ES copies a summary of the ledger into its evidence of the run.
