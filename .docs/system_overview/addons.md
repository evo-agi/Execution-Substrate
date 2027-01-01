# Add-ons

An add-on is an optional service that gives runs something, such as a way to a
model API. This page is the contract between ES and any add-on: how the owner
names one, what ES asks it before a run, and what it may ask ES about a run.

The contract is general. ES's code names no add-on, and an add-on's code does
not name ES: each knows the other only through its own configuration. MAGS, the
Model Access Governance Service, is the first add-on
(`.docs/system_overview/model_access_governance.md`).

## 1. Status

MAGS keeps its side of this page (sections 4 and 7). ES has the settings `addons`
of section 3, can ask an add-on whether it is ready as section 4 describes, and
answers `POST /v1/executions:lookup` as sections 5 and 6 say. Nothing asks an
add-on when a run starts yet, and no lane can name an add-on, so no run has a run
identity. The change that brings both is in
`.docs/system_overview/runtime_identity_handoff.md`, section 11.10.

## 2. What passes between them

There are two calls, and no others:

| Call | Who asks | When |
| --- | --- | --- |
| `GET` on the add-on's health address (section 4) | ES | Before it starts a run on a lane that names the add-on |
| `POST /v1/executions:lookup` (section 6) | The add-on | When a run calls it, and while it does something for a run |

On both, the side that connects accepts nothing older than TLS 1.3.

ES sends an add-on nothing about a run in advance: no run ID, no limit and no
permission. An add-on learns of a run only when the run calls it. What an
add-on allows a run is written in the add-on's own configuration, under the
name of a scope.

So a program that needs neither call is no add-on. It needs no entry here, only
a lane with an endpoint of the type `service`
(`.docs/system_overview/egress_lanes.md`, section 5).

## 3. What the owner configures

ES has a list `addons`, which may be empty or left out:

```json
{
  "addons": [
    {
      "name": "mags",
      "health_url": "https://127.0.0.1:8447/health",
      "spiffe_id": "spiffe://execution.internal/service/model-access-governance",
      "client_cert_file": "/abs/path/tls/es-client-cert.pem",
      "client_key_file": "/abs/path/tls/es-client-key.pem",
      "root_ca_file": "/abs/path/tls/runtime-ca.pem",
      "timeout_seconds": 5
    }
  ]
}
```

- `name` is what the `name` in a lane's endpoint refers to: 1 to 63
  lower-case letters, digits and hyphens, with no hyphen at either end.
- `health_url` is the whole `https` address of the add-on's health answer.
- `spiffe_id` is who the add-on is, in both directions: the server certificate
  at `health_url` must carry it, and so must the client certificate of a caller
  that asks about a run.
- The other four fields mean what they mean in `dependencies`: with which
  certificate ES connects, which certificate authorities may vouch for the
  add-on, and how long ES waits.

ES startup refuses two add-ons with the same name or the same `spiffe_id`, a
`spiffe_id` that the caller authentication contract would not accept as a
caller, and one that an entry of `authorization.allowed_spiffe_path_prefixes`
admits. An add-on faces runs, so it must never be able to submit, read or
cancel one.

A lane names the add-on and one scope in its endpoint: `"name": "mags",
"scope": "anthropic-coding"` (`.docs/system_overview/egress_lanes.md`, section
5). A scope is a name that the add-on's own configuration
gives a meaning to, with the same rule as `name`. ES hands it on unread.

## 4. Before a run: is the add-on ready?

- ES asks `GET health_url` after admission and before it hands the run to the
  scheduler, for each run anew. A run on a lane without an add-on needs no
  answer.
- The add-on is ready only when the answer is `200` and its JSON body has
  `status` with `healthy` and `ready` with `true`. ES reads at most 64 KiB of
  it, follows no redirect and uses no proxy.
- Otherwise ES starts no run and answers `503` with the code
  `addon_unavailable`. Its message names the add-on. This is an unavailable
  dependency, not a refused grant, and nothing of the run is left behind.
- An add-on is ready only while nothing that it checks keeps it from serving a
  new run. MAGS checks that it has every key that its scopes need, that the
  longest ledger of one more run fits under the owner's limit and on the disk,
  and that every scope has a model with a current price.
- The answer opens nothing. When an add-on wrongly says that it is ready, the
  run starts and reaches a service that does not serve it.

## 5. The run identity

A run shows an add-on who it is with a value that its runtime signed. ES signs
nothing and makes no token (`.docs/system_overview/architecture.md`, section
7), and holds no list of the identities that it has seen.

- Only a run whose lane has a variable with a `reference` to `run_identity`
  gets one.
- It names exactly one run, and an audience that only ES's lookup accepts. A
  scheduler signs it when it starts the run, with a key that no run can read.
- Only ES reads it. An add-on treats it as text without a meaning and asks ES.
  So another runtime can bring an identity in another form, and no add-on
  changes.
- ES accepts it only as the runtime wrote it. The same value in another
  spelling is none, so one identity is one text, and an add-on can count by it.
- ES takes the signature algorithm from its own list, which the code keeps in
  one place, and never from the identity alone. A new algorithm is one more
  entry, and an old one is taken out the same way, without a change to this
  contract. ES accepts an identity of up to 16 KiB, so that the longer
  signatures of algorithms that resist quantum computers fit.
- It is a secret: whoever gets it can use it, as far as section 7 lets them
  (section 9).
- ES and an add-on never write it into a log, a record, an answer or an error
  themselves.
- The scheduler may accept it for something of its own. So ES stores nothing in
  the scheduler that such an identity opens, and no run that gets one can reach
  the scheduler (`.docs/system_overview/egress_lanes.md`, section 5).
- A good signature does not prove that the run is still going. Only the lookup
  says that.

It is no workload identity (`.docs/system_overview/runtime_identity_handoff.md`,
section 11) and no workload credential: it is not a SPIFFE ID, opens no Vault,
and no service takes it as a caller. A run without a workload identity can have
one. What other pages say about the handoff of workload identities and
credentials does not speak of it.

What ES gives the runtime for it, and how it checks it, is in
`.docs/execution_lifecycle/contracts.md`, section 10A.

## 6. Asking about a run: `POST /v1/executions:lookup`

### The request

The body is a form (`application/x-www-form-urlencoded`) of at most 64 KiB:

| Field | Meaning |
| --- | --- |
| `token` | The run identity as the run sent it. Required |
| `wait` | How many seconds ES may hold the answer back, a whole number from 1 to 15. Without it ES answers at once |

```http
POST /v1/executions:lookup HTTP/1.1
Content-Type: application/x-www-form-urlencoded

token=<run identity>&wait=15
```

ES refuses any other field, a field sent twice, and a query string. The
identity never goes into an address, because addresses end up in logs.

### The answer

An active run gets `200` with its facts:

```json
{
  "active": true,
  "run": {"id": "run-0123456789abcdef"},
  "scope": "anthropic-coding",
  "expires_at": "2027-01-02T16:04:05Z"
}
```

| Field | Meaning |
| --- | --- |
| `active` | Whether the add-on may still do something for this run |
| `run.id` | The run, as in every answer of ES: 1 to 63 lower-case letters, digits and hyphens, with no hyphen at either end. So an add-on can use it as the name of a file |
| `scope` | The scope that the run's lane named when ES started the run, in the same form |
| `expires_at` | The time at which the runtime begins to end the run at the latest, in UTC and rounded down to a whole second. So the runtime can begin up to a second later |

Everything else gets `200` with `{"active": false}` and no more. That is the
one answer for an identity that is made up, changed, badly signed or for
another audience, for a run that has ended, for one that ES did not start, and
for one whose lane does not name the add-on that asks. So the answer tells an
add-on nothing about a run that is not its own.

The answer is never stored: it has the header `Cache-Control: no-store`.

**"May this run still use the add-on?" is not "is this run over?".** ES answers
the first question here, and it is careful the other way round than in a run's
status. A run is not active as soon as ES has asked the scheduler to stop it,
the scheduler has it as ended, or `expires_at` has passed, also while a part of
it still runs.

### When there is no answer about the run

| Status | Code | When |
| --- | --- | --- |
| `400` | `invalid_request` | The request does not have the form above |
| `403` | none | The caller is no add-on of the list |
| `429` | `too_many_requests` | The add-on already has 256 questions under way |
| `503` | `execution_runtime_unavailable` | The scheduler does not answer, or ES is about to stop |

None of these says that a run is active or that it is not. ES never answers
`active` with a guess.

### Waiting for the end of a run

With `wait`, ES holds the answer "still active" back and gives it when the time
is over. Every other answer comes at once: `{"active": false}` as soon as the
run is stopped, ends or reaches its `expires_at`, and `503` as soon as ES
notices that it can no longer tell. So an add-on that always has one question
waiting learns of the end of a run within a second.

- A waiting question has its own time limit for the answer, so it does not
  change the one of ES's other routes.
- ES watches the scheduler once for all waiting questions, not once for each.
- When ES stops, it answers every waiting question with `503` and does not wait
  for them.

### Who may ask

- Only a caller whose SPIFFE ID is an add-on's `spiffe_id`, under the caller
  authentication contract (`.docs/system_overview/contracts.md`, section 3A).
- An add-on may use this route and no other. Every other route that checks its
  caller refuses it, and this route refuses every caller that is no add-on.

## 7. What an add-on has to do

These rules are what makes ES's stop of a run count at the add-on too. Each
add-on tests them.

1. It serves a run only on ES's word: `active` with `true`, the `scope` of the
   address where the run came in, and a time before `expires_at`.
2. It asks before it starts something for a run when ES's last answer about the
   run is older than 15 seconds.
3. While it does something for a run that takes longer, it keeps one question
   with `wait=15` open. It stops at once when ES says that the run is not
   active, and at `expires_at`. It does not rely on the run's connection to
   end.
4. It does not begin two questions about one run identity within one second. A
   platform that does not know `wait` answers at once. Only a question whose
   connection breaks before the answer may go out again at once.
5. When it gets no answer about a run, it goes on only for a run that ES has
   already called active, and only for a time that the owner has set. It
   refuses a run that it does not know.
6. It limits how many questions one run can cause, because all its runs share
   the 256 questions of section 6. A run that shows several identities is one
   run. A request from another address than that of the run (rule 8) keeps no
   question waiting. About identities that it does not know, it also limits how
   many questions one scope and one address can cause. A value that is too long
   or cannot be an identity causes no question.
7. It counts and records under the `run.id` that ES named, never under
   something that the run says about itself.
8. It serves a run at one network address only: that of the request with which
   it begins its record of the run, or first tries to. It keeps that address in
   the record, so that from the first record on a restart changes nothing, and
   refuses the identity from every other address until the run ends. Once it
   has read that record and written it anew, it compares the address before it
   counts a request or a cost for the run. A runtime gives a run one address
   for as long as it lasts (`.docs/system_overview/egress_lanes.md`, section 4,
   item 3). Should it change all the same, the add-on refuses the run from then
   on and says why.

## 8. What ES does not take on

This interface keeps the deliberate absences of
`.docs/system_overview/architecture.md`, section 7:

- ES mints no token. The scheduler signs the identity of a run that it starts
  anyway. ES has it put into the run's environment and checks it when an add-on
  asks. That is the one exception to the rule that ES handles no credential
  material (`PLANS.md`, "Primary Program Orientation").
- ES issues nothing of Vault. The run identity opens no Vault, and an add-on
  reads its own secrets with a login of its own.
- ES keeps no store of the state of runs. It answers a lookup from the
  scheduler.
- ES decides nothing about what an add-on allows, and passes nothing on for
  it.
- What an add-on records about a run is the add-on's evidence. It decides
  nothing in ES: not the run's status, and not whether another run is admitted.

The design of named workload identities turned down identity tokens signed by
the scheduler, because such an identity would belong to one scheduler, and ES is
to work with more than one runtime
(`.docs/system_overview/named_workload_identities.md`, section 11). The run
identity keeps to that aim in another way: only ES reads it. Another runtime can
bring an identity in another form, and no add-on changes.

## 9. What this does not stop

- An add-on that breaks the rules of section 7 can serve a run that ES has
  stopped. The add-on's own tests hold it to them, not ES.
- Every process of a run can use its identity, and a run can give it away: in a
  request to the endpoint, in its output, or in any other way that data
  leaves a run. The rules of section 7 limit what it is worth then, not the
  leak. The tables below say what is left.
- An add-on that is taken over can use the identities of the runs that call it,
  while they last. It can ask about them, and nothing else, at ES.

### A run identity that was given away

The first run is the one that the identity names. It has ended here as soon as it
is not active any more (section 6). The other run got the identity from it. It
can use it only from a lane whose endpoint serves the scope of the first run
(section 7, rule 1, and `.docs/system_overview/egress_lanes.md`, section 4,
item 5).

| The first run | Is the other run served? | Does it show? |
| --- | --- | --- |
| has used the add-on | No, at no other address | Yes: the add-on refuses the other run and says why |
| has used it and has ended, and the other run was given its address | Yes, for the time below | It can stay unseen: nobody is refused |
| has not used it yet, and calls later | Yes, until the first run has ended, and then for the time below | Once it calls: the add-on refuses the first run and says why |
| never uses it | Yes, as in the line above | It can stay unseen: nobody is refused. The add-on's record has the other run's address, but ES keeps no record of the address that a run had |

| After the first run has ended | The identity still works |
| --- | --- |
| while ES answers | for up to 15 seconds and twice the longest time that an answer of ES takes (section 7, rules 2 and 3) |
| while ES gives no answer | until the last answer is as old as the owner allows or, when the owner allows less than 30 seconds and the time that the add-on waits for an answer, as old as that. Its age counts from when it came (section 7, rules 2, 3 and 5) |

It never works past the `expires_at` of the first run. What the other run uses
counts toward the limits that the add-on has for the first run. Its own limits
stay beside them.
