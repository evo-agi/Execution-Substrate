# Model Access Governance Service (MAGS)

MAGS is the way from a run to a model API. It holds the vendor keys, lets a run
use only the models that the owner listed, and stops it at a spending cap. This
page is its contract.

MAGS is an optional add-on and a program of its own, not part of ES. What it
and ES ask each other is in `.docs/system_overview/addons.md`. What keeps a run
from going around it is in `.docs/system_overview/egress_lanes.md`.

## 1. Status

MAGS is implemented, in `addons/mags`. No run reaches it yet: ES gives no run a
lane or an identity to show, and does not answer when MAGS asks about one. The
changes that bring this are in
`.docs/system_overview/runtime_identity_handoff.md`, section 11.10. All that
its configuration has to hold, and what it needs to start, is in
`.docs/system_overview/configuration.md`, "MAGS".

## 2. Terms

- **Model API**: one vendor's request and answer format that MAGS knows in
  full. The first is `anthropic-messages`.
- **Scope**: a name for what a group of runs may do: which models, with which
  key, and for how much money. A lane in ES's configuration names a scope, and
  MAGS's own configuration says what it means.
- **Run identity**: the signed value that a run shows instead of a vendor key.
  MAGS does not read it. It asks ES what it stands for.
- **Budget**: what one run may still ask and spend. It starts with the cap of
  the scope.
- **Ledger**: MAGS's record of one run's requests and spending.

## 3. What the owner configures

These groups are what is special to MAGS:

```json
{
  "run_lookup": {
    "url": "https://127.0.0.1:8445/v1/executions:lookup",
    "server_name": "server.execution-substrate.internal",
    "client_cert_file": "/abs/path/tls/mags-client-cert.pem",
    "client_key_file": "/abs/path/tls/mags-client-key.pem",
    "root_ca_file": "/abs/path/tls/runtime-ca.pem",
    "timeout_seconds": 5
  },
  "scopes": [
    {
      "name": "anthropic-coding",
      "bind_address": "10.0.0.1",
      "port": 8080,
      "client_subnet": "10.0.0.0/24",
      "model_apis": [
        {
          "api": "anthropic-messages",
          "key_name": "agent-runs",
          "models": ["claude-sonnet-5-5"]
        }
      ],
      "max_run_spend_usd": "5.00",
      "max_answer_age_seconds": 300
    }
  ]
}
```

It also has the group `secret_store` of `.docs/system_overview/secret_store.md`,
section 4.

- `run_lookup` says where MAGS asks about a run. The address is a setting, and
  MAGS's code names no product, so any platform that answers the call of
  `.docs/system_overview/addons.md`, section 6, will do. `timeout_seconds` is
  the time for an answer that is not held back. MAGS adds the `wait` to it for a
  question that may be.
- Each scope has an address of its own. `bind_address` and `port` are the
  `address` in the endpoint of the lanes that name it. MAGS closes a
  connection from an address outside `client_subnet`. No two scopes share an
  address or a part of a network.
- `model_apis` lists the model APIs of the scope, at least one and each at most
  once. `api` names the model API.
- `key_name` is the name of the vendor key in MAGS's folder of the secret
  store.
- `models` lists the exact model names a run may ask for, each once. There is
  no pattern and no default.
- `max_run_spend_usd` is the most that may be spent in the name of one run,
  over all model APIs of the scope. It is an amount in US dollars, written as a
  string with two decimals, more than zero and at most `1000000.00`. The unit is
  part of the name, as in `timeout_seconds`. A cap in another currency is a
  change to this contract, which would make the amount an object that names its
  currency.
- `max_answer_age_seconds` is how old ES's last answer about a run may become
  while ES does not answer: 0 to 604800, and 300 when it is left out. MAGS looks
  at it only once a question has gone without an answer. So with a low value, 0
  included, a run can still go on until the last answer is as old as 30 seconds
  and `run_lookup.timeout_seconds` together: it may be 15 seconds old before
  MAGS asks, and ES may hold the next one back for 15 more. A very high value
  lets a run go on until its `expires_at`.

MAGS startup refuses a setting that it does not know, one that appears twice, a
required one that is missing, a model without a current price, and a key that it
cannot read. It reads its configuration only at start. A changed cap counts for
runs in progress too, and what they have spent stays spent.

## 4. Which run is calling

- A run shows its run identity in exactly one of the headers that the vendor
  accepts a key in. A program that knows only the vendor needs no change: it
  gets the identity where it expects its key.
- MAGS takes the scope from the address where the connection arrived, and never
  from the request.
- MAGS follows the rules of `.docs/system_overview/addons.md`, section 7. It
  serves a request only when ES calls the run active and names the scope of
  that address.
- It asks ES before a request when it has no answer about the run or the last
  one is older than 15 seconds, unless it began a question about the identity
  within the last second, or one without `wait` is still open. It waits for the
  answer of that one then, however long ago the question began. After this MAGS
  needs the run's ledger, which can take long when the disk is slow, and may not
  hear of the end of the run meanwhile. So it looks again once it has the
  ledger, by the same rule. It then asks also when a second or more has passed
  since it looked first, with the same two exceptions. While it does something
  for a run, it keeps one question waiting that ES answers when the run ends. As
  soon as ES says that the run is not active, or its `expires_at` passes, MAGS
  cuts the vendor's request off, also when the connection from the run stays
  open. Section 6 says what the request then costs.
- An add-on can have 256 questions open at ES. So MAGS can have a question
  waiting for at most that many runs at the same time. It begins such a question
  only after it has compared the address (below), and works for at most two
  identities of one run from one address at a time. So a run keeps at most two
  questions waiting. What another address shows takes no place from it and keeps
  no question waiting. Beside them come short ones: about a value that MAGS does
  not know yet (section 5 limits how many), and about an identity that it knows,
  when the last answer is too old or the ledger took long (above). A question
  that is waiting when the last request of a run ends goes on, and keeps its
  place. So the limit of connections for one scope (section 5) does not limit
  these questions, and the runs of one scope can take all 256 places. Then ES
  has none for the next question, whichever run it is about, and MAGS goes on as
  if ES had not answered (section 3). With a low `max_answer_age_seconds`, 0
  included, that can cut off what is in progress for the run.
- MAGS serves a run at one address only (`.docs/system_overview/addons.md`,
  section 7, rule 8): that of the request with which it begins the ledger of
  the run, or first tries to. The first line of the ledger keeps it. A request
  with the same identity from another address is refused, as a rule with `403`
  and `run_identity_refused`. MAGS compares the address before it counts a
  request, so this one takes none of the run's requests, none of its places for
  identities, nothing of its cap and no line in its ledger. For the first `403`
  of this kind for each run since MAGS started, it writes one line with both
  addresses into its own log. When the address of the run itself changes, the
  same happens: the run has to be started anew. While MAGS has not been able to
  read the ledger and write it anew since its start, it cannot tell the
  addresses apart. It refuses every request then, and each counts toward the
  10,000 of section 6, "When the disk fails".
- When ES gives no answer, a run that ES has called active goes on for as long
  as `max_answer_age_seconds` lets it (section 3). Then MAGS refuses it and cuts
  off what is in progress. It refuses a run that it does not know.
  After a restart MAGS knows no run.
- MAGS asks nothing for a value that is longer than 16 KiB or has a character
  that no signed identity has.
- MAGS keeps the identity in memory only, and for later only its SHA-256. It
  takes it from the header into no ledger, log, record, error or answer, and
  never sends that header on.
- Every process in a run can use its identity, and the run can give it away
  (`.docs/system_overview/addons.md`, section 9).

## 5. What MAGS does with a request

MAGS takes these steps in this order, and stops at the first that fails:

1. It finds out which run is calling, that the run may go on (section 4), that
   MAGS can read or begin its ledger, that its budget has not ended (section 6),
   and that it has at most 8 requests in progress, this one included.
2. It accepts only the methods, paths and query strings on the closed list of
   the model API.
3. It reads the whole body, which must be a single JSON object in valid UTF-8
   with nothing after it. It refuses a repeated key at any depth and half of a
   Unicode pair, such as `\ud800`, so that the vendor cannot read the request
   differently from the way MAGS did. It also refuses more than 200 levels of
   nesting.
4. It accepts only headers, fields, field values and content types on the
   closed list of the model API. The list is closed at every depth: only the
   parts that it calls free may hold anything. The names of JSON fields are
   compared exactly, upper and lower case included. The names of headers are
   compared without regard to case, as HTTP defines them. Anything new is
   refused until the list gains it.
5. It checks that the scope lists the model, that the model has a current
   price, that the request asks for no more output than the model can write,
   and that MAGS has the vendor key.
6. It reserves the most the request can cost (section 6).
7. It builds a new request to the vendor from the accepted headers, the
   unchanged body and the vendor key. Nothing else the run sent goes on.
8. It passes the answer back piece by piece as it arrives, with only the
   headers on the closed list. It keeps the piece with the end of the answer
   until the vendor has sent all of it.
9. It settles the cost and writes the record (sections 6 and 7). Then it passes
   that last piece on.

These never go on a closed list:

- anything that makes the vendor run a tool, open an address or read a stored
  file, because that is a way out of the lane;
- a list of other models to fall back on;
- a choice that changes the price in a way the price table does not hold;
- content whose number of tokens has no known upper bound from the request
  itself, such as an image or a document, until such a bound is tested.

Everything that depends on the vendor is behind one interface in the code: the
closed list, the check of a body, the prices, the closed form of an answer, the
header for the key and the form of an error. A test runs MAGS with a second
model API that is made up for it, so a second vendor needs no change to the
steps above.

### The first closed list

The list for `anthropic-messages` starts from what the first agent sent in a
measurement. A request needs the parts that the table calls required:

| Part | On the list |
| --- | --- |
| Request | `POST /v1/messages?beta=true`, in this spelling only |
| Headers, each at most once | `content-type` with `application/json` and `anthropic-version` with `2023-06-01`, both required; `anthropic-beta` with the values below; `accept`, `user-agent`, `anthropic-dangerous-direct-browser-access`, `x-app`, `x-claude-code-session-id`, `x-claude-code-agent-id`, `x-claude-code-parent-agent-id`, and eight that start with `x-stainless-`: `arch`, `lang`, `os`, `package-version`, `retry-count`, `runtime`, `runtime-version` and `timeout` |
| Body | `model` and `messages`, both required; `stream` with the value `true`, required, because MAGS reads the token counts from a stream; `system`, `tools`, `metadata`, `max_tokens`, a whole number, `thinking`, `context_management` and `output_config` |
| `messages`, each | `role` with `user`, `assistant` or `system`, and `content`, a string or a list of blocks, both required; `output_config` |
| Block of `content` | `type` and the fields of its type. `text`: `text` and `cache_control`. `thinking`: `thinking` and `signature`. `redacted_thinking`: `data`. `tool_use`: `id`, `name`, `input`, which is free, and `cache_control`. `tool_result`: `tool_use_id`, `is_error`, `content`, a string, and `cache_control`. All are required but `cache_control`, `is_error` and the `content` of a `tool_result` |
| Block of `system` | `type` with `text` and `text`, both required; `cache_control` |
| `cache_control` | `type` with `ephemeral`, so the vendor's cache keeps the text for 5 minutes and never for an hour |
| `tools`, each | `name` and `input_schema`, which is free, both required; `description`. A tool with a `type` is not on the list, because the vendor defines it |
| `metadata` | `user_id` |
| `thinking` | `type` with `adaptive`; `display` with `updates` |
| `output_config` | `effort` with `low`, `medium`, `high`, `xhigh` or `max`. More effort writes more, but never more than the output limit that the reservation counts |
| `context_management` | `edits`, each with `type` as `clear_thinking_20251015` and `keep` as `all` |

- The measurement used a stand-in for the vendor, which never sent `thinking`
  or `redacted_thinking`. They are on the list because a real answer can hold
  them, and the agent then has to send them back unchanged.
- The header that carries the run identity, and headers about the connection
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
| `per-turn-control-2026-07-01` | Not documented by the vendor. The first agent sends it with `output_config` in one message |
| `thinking-display-updates-2026-08-18` | `display` with `updates` in `thinking` |
| `thinking-token-count-2026-05-13` | An estimate of the thinking tokens while the answer arrives |

The two values without documentation are a judgment, not a check. They are on
the list for two reasons: each feature that this section forbids needs a field
or a value that the list refuses, and an answer with a price outside the price
table ends the budget (section 6).

### The closed form of an answer

An answer with status `200` is a stream of events. MAGS charges by the vendor's
token counts only when all of the answer has the form below. Any other answer
costs the full reservation (section 6, "Settle"), still reaches the run, and
leaves the first reason in MAGS's log:

| Part | In the form |
| --- | --- |
| Event | Three lines: `event:` with its name, `data:` with one JSON object in valid UTF-8 whose `type` is that name, and an empty line. Each line ends with a line feed, or with a carriage return and a line feed |
| Order | `message_start` once; any number of `content_block_start`, `content_block_delta` and `content_block_stop`; `message_delta` at least once; `message_stop` once, and nothing after it. `ping` may stand anywhere before the end. There is no other event |
| `message_start` | `type` and `message` |
| `message` | `usage`, required, and `model`, which has to be the model asked for or a dated version of it; `type`, `id`, `role`, `content`, `incomplete_content`, `stop_reason`, `stop_sequence`, `stop_details`, `container`, `context_management`, `diagnostics` and `input_transformations` |
| `content_block_start` | `content_block` with a `type` of `text`, `thinking`, `redacted_thinking` or `tool_use`. Its other fields are free |
| `content_block_delta` | `delta` with a `type` of `text_delta`, `thinking_delta`, `signature_delta` or `input_json_delta`. Its other fields are free |
| `content_block_stop` | Its fields are free |
| `message_delta` | `type`; `delta`, required, with `stop_reason`, `stop_sequence`, `stop_details` and `container`; `usage`, required, with a number as `output_tokens`; `context_management` and `input_transformations` |
| `message_stop` and `ping` | `type` |
| `usage` | The counts `input_tokens`, `output_tokens`, `cache_creation_input_tokens` and `cache_read_input_tokens`; `cache_creation`, `output_tokens_details`, `iterations`, `service_tier`, `speed`, `inference_geo`, `server_tool_use` and `fallback_credit` |
| `cache_creation` | The counts `ephemeral_5m_input_tokens` and `ephemeral_1h_input_tokens`, together at most as many as `cache_creation_input_tokens` |
| `output_tokens_details` | The count `thinking_tokens`, at most as many as `output_tokens` |
| `iterations`, each | `type` with `message`; `model`, as in `message`; `input_tokens`, `output_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens` and `cache_creation`. All entries together say no more than `usage` does |
| `server_tool_use` | `web_search_requests` and `web_fetch_requests`, each 0 |
| `service_tier` and `speed` | `standard` |
| `inference_geo` | `global`, `not_available` or an empty text |
| `container` and `fallback_credit` | Nothing but `null` |

- A count is one whole number from 0 up, in digits alone and at most
  1,000,000,000. `null` says the same as a field that is not there: for a count
  none, and for any other field nothing about the cost. The answer needs at
  least one count of its input that is above 0, and `input_tokens` has to be
  there.
- Counts are totals of the whole answer up to there. When two events give the
  same count, the higher one counts.
- No object in an event names a field twice, at any depth. Two names that
  differ only in upper and lower case count as the same.
- Counts stand in `usage` of `message` and of `message_delta`, and nowhere
  else. So no other field, at any depth, is named `usage` or has `_tokens` in
  its name, in any letter case. Two names are excepted, because they count
  nothing of this request: `estimated_tokens`, the vendor's estimate while a
  model thinks, and `cleared_input_tokens`, what it left out of the input.
- The events that carry counts are closed at every name that the table gives.
  Inside `stop_details`, `context_management` and the other parts about which
  the table says nothing, only the two rules before this one hold.
- The fields of the content are free but for the same two rules, and that is a
  choice. The vendor documents that it adds fields to its answers without a new
  version. MAGS charges nothing by the content, only by the counts. So were the
  form closed there too, every request would cost its full reservation from the
  day of such a change, although its cost is as clear as before. The types of
  content are closed, because the run sends the content back with its next
  request, and the closed list above takes only those types.
- Some parts outside the form are a price that the table does not hold, and
  end the budget too (section 6, "Stop on surprise"): another `model`, another
  value of `service_tier`, `speed`, `inference_geo`, `server_tool_use`,
  `container` or `fallback_credit`, an entry of `iterations` with another `type`
  or `model`, and another field of `cache_creation`, `output_tokens_details` or
  `server_tool_use` whose value is neither 0 nor `null`.

### Limits

Every limit is always on:

| Limit | Value |
| --- | --- |
| Headers of a request | 32 KiB |
| Time to send the headers | 10 seconds |
| Body of a request | 8 MiB |
| Time to send the body, from when MAGS has the run's ledger and has looked at the run again | 60 seconds |
| Time to connect to the vendor, name lookup and TLS handshake included | 10 seconds |
| Wait for the vendor's first answer, from when the request is sent | 10 minutes |
| Silence within an answer | 5 minutes |
| Time for the run to take the next piece of an answer | 5 minutes |
| One request from start to end | 1 hour, or until ES says that the run is not active, or until its `expires_at` |
| Idle connection | 2 minutes |
| Headers of the vendor's answer | 64 KiB |
| One line of an answer | 2 MiB. A longer one still reaches the run, but the answer does not have the closed form then |
| Requests at the same time for one run | 8 |
| Bodies that MAGS checks at the same time | 4 over all runs, and 1 for one run. More wait |
| Connections at the same time for one scope | 64, of which one address has at most 16 |
| Identities of one run that MAGS works for at the same time | 2 for each address that shows them |
| Questions to ES about identities that MAGS does not know, open or begun in the last second | 8 for one scope, of which one address has at most 2 |
| Requests of one run with a line in its ledger, refused ones included | 10,000, then its budget ends |
| One line of a ledger | 2 KiB |

MAGS checks the numbers of connections, questions and requests before it reads
a body. It closes a connection at once when it is one too many, and when it
comes from an address outside the scope's own network.

### The connection to the vendor

- The host name of each vendor is fixed in the code of MAGS, with port 443. No
  setting changes it.
- MAGS checks the vendor's certificate chain and exact host name before it sends
  any part of a request. No setting turns this off or adds a trusted issuer, and
  neither do variables in its environment.
- It follows no redirect, uses no proxy, and never sends a request twice. Each
  request gets a new connection. The agent decides whether to try again.
- A vendor address that accepts a connection and then says nothing costs
  nothing that lasts: MAGS gives the connection up when its time is over.

### Vendor keys

- A vendor key is only in the secret store. MAGS reads it there through the
  interface of `.docs/system_overview/secret_store.md` and with a login of its
  own, which opens MAGS's folder and nothing else. There is no file, no
  environment variable and no command that takes a key, and nothing to fall
  back on. The operator puts the key into the store.
- At start MAGS reads every key that a scope names, and exits when it cannot
  read one, as every service does.
- After that it reads the key again for each request, just before it reserves.
  So while the store answers, a replaced key serves every request that starts
  after the store has it, without a restart. This is an exception to
  `.docs/system_overview/secret_store.md`, section 5, by which a service reads
  a secret once. An owner replaces a vendor key when it may have leaked, and
  then every run in progress would stand in the way of a restart.
- While the store is unavailable, MAGS goes on with the key that it read last.
  It holds it in memory only. When the store says that the key is gone, or that
  MAGS may not have it, MAGS drops it and refuses every request that needs it.
- MAGS takes API keys only. It refuses the token of a subscription login.
- MAGS takes a key from the store into no log, record, error or answer. It does
  not search what the vendor sends for one: it passes the answer on to the run,
  and the ledger keeps the ID of the request and the name of the model from it
  (section 7).
- `GET /health` says that MAGS is ready only while it has every key that its
  scopes need, the longest ledger of one more run fits (section 7), and every
  scope has a model with a current price (section 6). It asks the store for the
  keys at most once in 10 seconds. It looks at the room for a ledger as often,
  and again after each new run. It is one answer for all of MAGS, so one missing
  key stops new runs on every scope.

## 6. Spending

- **Reserve.** Before a request goes out, MAGS reserves the most it can cost.
  For the input it takes one token for each byte of the body, plus what the next
  point counts for the vendor's rewriting, plus what the vendor adds on its
  own, but no more than the model's context limit, at the highest input price
  this request can trigger. For the output it takes the request's own output
  limit, or the most the model can write when the request has none, at the
  highest output price this request can trigger.
- **What the vendor rewrites and adds.** The vendor may bring text into the
  Unicode form NFKC, which makes some characters longer, and may write the
  free parts, and the names and descriptions of tools, as JSON in a form of
  its own. MAGS counts the bytes that this can add without indentation: the
  longest escaped form for every character that a common JSON writer escapes,
  all digits of a number with an exponent, and two blanks for every name and
  every value. Whether the vendor indents is not known (section 10). If it
  does, a charge can be above its reservation, and then the budget ends ("Stop
  on surprise"). For a request with tools the price table holds the tokens that
  the vendor adds. For the text that the vendor adds while a model thinks,
  whose length it does not publish, MAGS takes 4,096 tokens.
- **Compare.** What the run has spent, what is reserved, and the new
  reservation together must not exceed the cap. Otherwise the request is
  refused and nothing is sent. Comparing and reserving are one step, so two
  requests cannot both take the last of the money.
- **Write first.** The reservation is safely on disk before the request goes
  out. When it cannot be written, the request is refused.
- **Settle.** When the answer is complete and has the closed form of section 5,
  the vendor's own token counts replace the reservation, before the run sees
  the end of the answer. Any other request that went out costs the full
  reservation, also when its answer breaks off, or the run hangs up or is not
  active any more. If the counts that MAGS has read by then cost more than the
  reservation, that cost is charged instead.
- **Release.** A reservation is released only when MAGS sent nothing, or for
  answers on a closed list of those that are not billed. That list is empty.
  The vendor documents that a refusal before any output is free in some
  categories, but those categories can change, and about other failed requests
  it does not say. So an answer with an error, such as `429` or `529`, costs
  the full reservation, and an agent that keeps trying can use up its cap.
- **Stop on surprise.** When a charge is above its reservation, or the answer
  names a price the table does not hold, the bound was wrong. The budget then
  ends when that answer ends. Until then the run can send further requests. Such
  a price is another model than the one asked for, another speed, service tier
  or region, a tool or a program that the vendor ran, or a cache time that the
  table lacks. A dated version of the model asked for is that model. Requests
  that are out when the budget ends run to their own end and are charged.
- **One run, one budget.** The ledger goes by the run ID that ES names, so a
  run has one budget however many identities of its own it shows. A budget that
  has ended stays ended.
- **Restart.** After a start, MAGS knows only what is in the ledger. When the
  end of a request is missing there, for whatever reason, MAGS cannot know what
  the request cost, or whether its answer ended the budget. So it charges the
  full reservation and ends the budget of that run. A crash while a request has
  a reservation does this, for example. A last line that a crash cut off is
  dropped. If it was a reservation, nothing was sent for it. A ledger that is
  damaged in any other way refuses its run's requests.
- **When the disk fails.** When the end of a request cannot be written, MAGS
  keeps it in memory. It writes it at the latest before it accepts another
  request of the run, and tries to when it stops. While MAGS cannot read or
  write the ledger of a run, it refuses the requests of that run. After 10,000
  of them it refuses the run until MAGS restarts (section 8,
  `spend_record_unavailable`), and writes nothing more into that ledger, also
  no end that it has kept.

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

The cap is only as good as the price table and the vendor's token counts. A
monthly limit that the owner sets at the vendor slows a larger loss. It is no
second cap, because a bill can pass it.

## 7. Records

The ledger is also the access record. It is a file of JSON lines. The first
line names the format, the run, its address, its scope and its end. A request
with a reservation has one line when it is reserved and one when it ends, also
when nothing could be sent. Where the second one is missing, the request is
still going on, or MAGS has not written its end. A request that MAGS refuses
before it has a reservation has one line:

```jsonl
{"schema":{"name":"model-access-governance.spend-ledger","version":"v1"},"run":{"id":"run-0123456789abcdef","address":"10.0.0.7"},"scope":"anthropic-coding","expires_at":"2027-01-02T16:04:05Z"}
{"event":"reserved","request":1,"started_at":"2027-01-02T15:04:05Z","model_api":"anthropic-messages","path":"/v1/messages","model":"claude-sonnet-5-5","request_bytes":61234,"reserved_usd":"0.335040000"}
{"event":"ended","request":1,"duration_ms":8120,"status":200,"response_bytes":20480,"vendor":{"model":"claude-sonnet-5-5","request_id":"req_011CExample"},"tokens":{"input_tokens":12,"cache_write_5m_tokens":15020,"cache_write_1h_tokens":0,"cache_read_tokens":0,"output_tokens":640},"charged_usd":"0.043974000"}
{"event":"refused","request":2,"started_at":"2027-01-02T15:04:31Z","duration_ms":3,"model_api":"anthropic-messages","path":"/v1/messages","request_bytes":812,"status":403,"refusal":"model_not_allowed"}
```

`tokens` in a line of an end are there when an answer with status `200` is
complete, or when the charge comes from the counts of an incomplete one.
`ends_budget` says why that request ended the run's budget. Beside `event` and
`request`, an end that MAGS writes for a reservation that was open after a
start has only `charged_usd` and `ends_budget`.

MAGS itself writes no body, no run identity and no key into a ledger. Of the
text in the vendor's answer it keeps the ID of the request and the name of the
model, as the vendor wrote them (section 5).

- MAGS begins a ledger only for a run that ES calls active. A request that MAGS
  refuses because of its identity, or because ES gives no answer, leaves no
  line. MAGS counts it for the scope, as it does one that it refuses because of
  too many identities or questions. `GET /health` shows the count as
  `refused_run_identities`. MAGS's own log has a line for each question that it
  asks ES. A request that MAGS refuses because it cannot read or write the
  ledger may be missing in the ledger too.
- The request that ends a budget by being the 10,000th is the last one with a
  line. A later request of that run leaves none.
- A line of an end has no `status` when the run hung up or was cut off, or MAGS
  stopped, before the vendor answered. A line has no `refusal` when the refusal
  has no code.
- A run must not choose what fills the disk. So the path and the model asked
  for are recorded only when the closed list and the scope hold them, and a
  value from the vendor that is too long or in an unexpected form is left out.
- With two lines at most for each request, the ledger of one run stays under
  40 MiB. The owner sets the most that all ledgers may take. MAGS begins no new
  ledger, and so refuses a new run, when the longest ledgers of all runs in
  progress might not fit under that limit, or when the disk has no room for the
  longest ledger of one more run.
- MAGS deletes no ledger. The owner removes the ledgers of runs whose
  `expires_at` has passed.

After a restart, a ledger that is missing looks like a run that never called. So
whoever deletes the ledger of a run in progress can give that run its cap once
more. The address that the run is held to goes with it, so the next address that
shows the run's identity counts as the run's. MAGS makes this harder in one way:
it does not start when its folder of ledgers is missing, and never makes that
folder itself.

Every ledger names its format in a `schema` object
(`.docs/system_overview/naming.md`, section 5). MAGS refuses the requests of a
run whose ledger is in a format it does not know, or names another scope than
ES does.

The ledger is evidence of what a run asked for and spent. It decides nothing
in ES: not the run's status, and not whether another run is admitted. To learn
whether a run was refused anything, read the ledger: some agents end as if
they had succeeded after a refusal.

## 8. Refusals

A refusal comes in the error format of the model API, so that the agent shows
it. Its message starts with the code and says in one line what is wrong and
what to do next.

| Code | Status | When |
| --- | --- | --- |
| `run_identity_refused` | `403` | The run identity is missing, sent twice, too long or in a wrong form, ES does not call the run active, its scope is not the one of this address, or the run is known at another address |
| `run_lookup_unavailable` | `503` | ES gives no answer about the run, and MAGS may not go on without one |
| `model_not_allowed` | `403` | The scope does not list the model, or the model has no current price |
| `vendor_key_unavailable` | `403`, or `503` when it may work later | MAGS does not have the vendor key of the scope. It may work later when the secret store is unavailable |
| `spend_limit_reached` | `403` | The reservation does not fit under the cap, or the run's budget has ended |
| `request_not_supported` | `400` | The request is not on the closed list, is not one clean JSON object, or asks for more output than the model can write |
| `request_too_large` | `413` | The body is over its limit |
| `too_many_requests` | `429` | Too many requests or identities of the run, or too many questions about unknown identities, at the same time |
| `vendor_unreachable` | `502` | No verified connection to the vendor, no answer in time, or one that MAGS cannot read |
| `spend_record_unavailable` | `503`, or `403` when it will not change | The ledger cannot be read or begun, or the reservation cannot be written. It will not change when a ledger is damaged, in a format that MAGS does not know, or of another scope. It will not change before MAGS restarts when a ledger went missing, or when MAGS could not read or write it 10,000 times |

A request that is not valid HTTP, whose headers are over their limit, or that
is sent too slowly gets a plain HTTP error or a closed connection, without a
code. So does one over HTTP/1.0, where a run could take a part of an answer
for all of it.

Agents try again after `429` and `5xx`. So a refusal with a code that will not
change on a second try never uses them. An answer of the vendor that MAGS passes
on keeps its own status and body.

## 9. What MAGS does not stop

- A run can spend its whole cap, and many runs can each spend theirs.
- A run can use the identity of another run that gave it away, as far as the
  rules of `.docs/system_overview/addons.md`, section 7, leave it
  (section 9 there).
- A run can write anything it can read into a request to the model API.
- Runs that share a vendor key share its limits at the vendor, so a busy run
  can slow another. They also share the vendor's prompt cache: the cache counts
  in an answer can show a run that another one sent the same long text. Runs of
  owners who do not trust each other need keys of separate accounts or
  workspaces.
- While ES gives no answer, a stopped run that has already called can go on for
  as long as `max_answer_age_seconds` lets it (section 3).
- MAGS does not protect against someone who controls its host.

## 10. Still open

These are settled by the change that needs them:

- what a long run against the real vendor adds to the first closed list, since
  the measurement used short runs (section 5), whether the vendor's answers
  keep to the closed form there, which is made from its documentation and its
  client libraries, and whether the vendor's counts stay under the
  reservations of section 6, above all for thinking that the agent sends back,
  and for nested parts such as the schema of a tool, if the vendor indents them;
- which failed requests the vendor does not bill (section 6, "Release");
- whether ES copies a summary of the ledger into its evidence of the run.
