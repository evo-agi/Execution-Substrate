# System Observability Model

## Purpose

This document defines the bounded observability model for the current repository.

It exists to make observability explicit without introducing hidden state, cross-service trace reconstruction, or lifecycle drift.

This is a system-level contract document, not a service-local implementation note.

## 1. Trace Model

The system uses W3C `traceparent` only for cross-service trace propagation.

The bounded trace model contains only:

- `trace_id`
- `request_id`

`trace_id` is the cross-service correlation identifier.

`request_id` is the local hop identifier for one service handling one request.

Trace ownership is bounded:

- the first internal service that receives a request without a valid `traceparent` generates the root `trace_id`
- downstream internal services must continue that trace
- downstream internal services must not create a new root trace when a valid upstream `traceparent` is present

`request_id` semantics are also bounded:

- `request_id` is unique per service hop
- a new `request_id` is generated for each inbound request handled by a service
- a new `request_id` is also generated for each outbound dependency call emitted as a separate boundary event in this slice

The system does not define:

- span trees
- in-process trace graphs
- function-level tracing
- cross-service trace reconstruction
- a trace ingestion pipeline

Observability in this slice is correlation-oriented, not distributed-tracing-platform-oriented.

## 2. Propagation

### Inbound HTTP

For inbound HTTP requests:

- if a valid `traceparent` header is present, the service continues that trace
- if no valid `traceparent` is present, the service creates a new trace
- the service generates a new local `request_id` for the current hop

The current request's `trace_id` and `request_id` must remain request-scoped.

### Outbound HTTP

For outbound HTTP requests:

- the caller propagates `traceparent`
- the outbound `traceparent` must be derived from the current inbound request context
- `traceparent` must propagate across internal service-to-service calls
- `traceparent` must not be propagated to external systems unless that propagation is explicitly allowed by contract
- `GET /health` requests of AGS, EGS, or ES that share one check share its outbound calls too: these carry the `trace_id` of the request that waited longest for the check

Services must not invent parallel propagation formats or service-specific trace headers for primary correlation.

Retry semantics are undefined in this slice.

The current observability model does not define a retry-aware trace contract or any guaranteed correlation model across retries.

## 3. Logging

Logging is bounded to service-edge observability.

Primary logging points are:

- inbound request completion
- outbound dependency calls

Structured logs for those events should include only the minimal correlation and operational fields needed to understand boundary behavior:

- `trace_id`
- `request_id`
- `service`
- `route` or operation
- `dependency` for outbound calls
- `status`
- `duration`

Additional bounded fields may be included only if they remain operational and non-sensitive.

Text that a caller chose stands in a service's log only as short printable ASCII: every other character is written as an escape, such as `\n` or `\u202e`, and a text that is longer than 2,048 bytes then is cut there, or just before an escape that does not fit, and ends with `...` (`LogText` in `internal/observability`). So such a text cannot begin a log line of its own, not even where long lines are cut, by Docker after 16 KiB or by journald after 48 KiB, and it brings no terminal command with it. This holds for `route`, for `digest` and `error` in ARS's failure line (below), and for the error log of each service's HTTP server (its lines begin with `ars-http:`, `ags-http:`, `egs-http:` or `es-http:`), where Go says why it refused a connection and can quote a name from the client's certificate. In that error log each further line of one message, as in the stack trace of a panic, begins with `| `. The rule holds too in two places where a service logs what another one sent. ES logs why it got no valid trust model from EGS, after `trust model unavailable:` or, when it does not start, after `start app:`, and that reason can quote whoever answers at EGS's address: a name from the certificate, or a part of the answer. The text fields of AGS's `artifact_registry_failure` (below) can quote ARS in the same way.

AGS logs one more event at its outbound boundary to ARS: `artifact_registry_failure`, when an upload or registration failed and AGS answered its caller `503 artifact_registry_unavailable` without ARS's details (`.docs/system_overview/contracts.md`, section 5). Besides `trace_id`, `request_id`, `service`, `dependency` and the step, it carries ARS's HTTP status, the `error` and `digest` fields of ARS's JSON answer when AGS read it whole, and the number of answer bytes AGS read, or the transport error; each text field is cut at 512 bytes. It does not carry ARS's answer.

AGS and EGS log one more event when they get no signature from the secret store: `signing_failure`. Besides `trace_id`, `request_id`, `service` and `dependency` (`secret-store`) it carries the `error`, one line that says which operation failed and what to do, and nothing that the store sent (`.docs/system_overview/secret_store.md`, section 3). Their callers read only that there is no signature, and whether another try can work.

ARS logs one more JSON event, its failure line, for each request that it answers `500`, whatever its route, and for each registration that it refuses with `409` because a blob it needs is damaged. The event's name says what failed:

- `blob_store_failure`: ARS's blob store failed, or a stored blob is damaged (`store.BlobCorruptError`). `operation` is `exists` for `HEAD /v1/blobs/{digest}`, `upload` for `PUT /v1/blobs/{digest}`, and `read` for every other request that needs a stored blob: `GET /v1/blobs/{digest}:bytes`, `GET /v1/blobs/{digest}:json`, the reads of an artifact (`GET /v1/artifacts/{artifact_digest}/...`) and its registration (`POST /v1/artifacts:register`).
- `artifact_index_failure`: ARS could not write a registration into its index (`operation` `register`), or a registered artifact leads to a blob that is not valid JSON or, for its discovery record or descriptor, holds a value of the wrong type (`read`).
- `request_body_failure`: ARS could not read the body of an upload to its end (`upload`), for example because the connection broke.

The event carries `event`, `service`, `operation`, `digest` and `error`, and nothing else. `digest` is the blob's, or for `register` the artifact's. `error` is the error of the store, the index or the connection, which can name a path or the connection's addresses; it carries no blob bytes and nothing from the request's headers or trailers. The caller's answer does not carry it. No other answer leaves a failure line: a blob that is not there, a digest that is not valid or does not match the uploaded bytes, a body larger than the limit, a registration that ARS refuses for what its caller sent, or a read of a registered artifact whose discovery record or descriptor is of another schema version or names another artifact.

ARS logs one plain line outside this event model when a sync of a file or directory it wrote fails and it starts refusing every upload and registration, and when it starts with its writes still stopped by such a failure, or by a sync that an earlier ARS was killed in, or because an earlier ARS did not end in order and its runtime record is gone, in the same boot of the host (`.docs/system_overview/contracts.md`, section 6): `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then restart ARS`, or, where ARS cannot see a reboot (it cannot read the host's boot ID, or a record names none), `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then remove <files> and restart ARS`. For each file it could not record the failure in, it logs `ARS could not record its stopped writes in <file> (<error>); reboot the host before ARS restarts`. In the line of the process whose sync failed, `<error>` is the operating system's error for that sync, or for opening the directory it was to sync, which names the path. In the line of a process that starts with its writes stopped, it is `recorded by an earlier ARS process since the host started: <errors>`, or `recorded by an earlier ARS process: <errors>` where ARS cannot see a reboot, and each of `<errors>` is the error a record holds or ARS's own reason that a record stops writes (`cannot read <file>: <error>`, `<file> is not a marker ARS wrote`, `<file> is not a run mark ARS wrote`, `<file> is not a record ARS wrote`). For a sync that an earlier ARS was killed in, the line is `ARS stopped writing: an earlier ARS process in this boot ended while a sync of its storage was under way (<path>), so ARS cannot tell whether that sync failed; reboot the host, then restart ARS`, or, where ARS cannot see a reboot, `ARS stopped writing: an earlier ARS process ended while a sync of its storage was under way (<path>), so ARS cannot tell whether that sync failed; reboot the host, then remove <files> and restart ARS`, where `<path>` is the file or directory that was being synced. For a runtime record that is gone, the line is `ARS stopped writing: an earlier ARS process in this boot did not end in order, and ARS does not have its runtime record <path>, so ARS cannot tell whether a sync of its storage failed; reboot the host, then restart ARS`, or, where ARS cannot see a reboot, the same without `in this boot` and with `then remove <files> and restart ARS` at its end; `<path>` is the runtime record that the earlier ARS used. An ARS that ends in order but cannot remove its run mark logs `ARS could not remove its run mark (<error>); an ARS that starts without this one's runtime record keeps its writes stopped until the host reboots`. The lines carry nothing else. The text of an `ARS stopped writing` line also stands in the `error` of the failure line (above) of each upload and registration that ARS then refuses because its writes are stopped, so a search for `ARS stopped writing` finds those lines too.

ES logs one plain line outside this event model for each entry of its record of admission decisions (`.docs/execution_lifecycle/contracts.md`, section 5C): `es decision: entry <n>, <hash>: <operation>, <outcome>, trace <trace ID>`. When it cannot store an entry it logs `es decision: ES could not record a decision (<operation>, <outcome>, trace <trace ID>): <error>`, and once the record has little room left, in all or for one caller, it logs how much, every 1,000 entries. When a check for `GET /health` finds that the record takes no entry, it logs `es health: the record of admission decisions takes no entry: <error>`. The line about one caller's room, and the error once that caller has none left, name the caller by its SPIFFE ID. The lines carry nothing else of the request or the decision: the record is where the decision is kept, and a log line is no decision.

Go's HTTP client writes to a service's log too, when a server sends something that no request asked for: `Unsolicited response received on idle HTTP channel starting with ...`, with what the client's read buffer holds as a quoted text. Every HTTP client of a service has a read buffer of 2,048 bytes (`ClientReadBufferBytes` in `internal/observability`), so that this line stays below 16 KiB, where Docker cuts long lines. Go writes it past `LogText`: letters outside ASCII stay as they are in it, and it can have about 8,300 bytes.

The minimal status classification for observability events is:

- `success`
- `client_error`
- `server_error`
- `timeout`
- `dependency_failure`

This classification is intentionally minimal. It exists to support bounded operational visibility, not to define a broader execution-state model.

Services must not use this observability model as a reason to add broad business-logic logging.

The following are explicitly forbidden in this model:

- logging inside business logic purely for tracing purposes
- logging sensitive data
- logging secrets
- logging raw payloads
- logging artifact bytes
- logging policy blobs
- logging full request or response bodies by default

Observability logs must remain boundary-focused and safe.

## 4. ES Constraint

ES has an additional observability constraint because execution lifecycle is Nomad-backed.

ES must not:

- use logs to reconstruct lifecycle state
- use trace data to reconstruct lifecycle state
- synthesize lifecycle phases from observability signals
- treat observability output as a secondary lifecycle store

Nomad remains the only source of truth for submitted execution lifecycle state.

Observability may describe what ES did at submission time or when serving lifecycle endpoints, but it must not become an alternative execution-state system.

## 5. Metrics

Metrics are optional and deferred in the current system slice.

If metrics are introduced later, they must remain bounded and explicit.

The current system does not adopt:

- decorator-based metric systems
- dynamic metric-definition systems
- background collectors
- process-wide observability frameworks that hide state or behavior

Any future metrics slice must be added explicitly through `PLANS.md`, authoritative docs, and tests before implementation.

## 6. Boundaries

The observability model must preserve the existing system invariants.

The following are explicitly forbidden:

- hidden global state for trace or request correlation
- runtime context stores that act as ambient observability state
- trace ingestion pipelines
- cross-service trace reconstruction systems
- background observability workers that change service behavior
- observability layers that bypass service boundaries

Correlation data must remain explicit and request-scoped.

Observability must not:

- introduce new ownership boundaries
- weaken existing service contracts
- create an implicit execution-state model
- become a substitute for ARS, EGS, Nomad, or any other authoritative boundary

## 7. Change Discipline

Because observability can easily create hidden coupling, changes to this model must follow the same contract discipline as other system-wide behaviors.

Any change to:

- trace propagation rules
- required log fields
- observability ownership boundaries
- any future metrics contract

must update:

- `PLANS.md` when system scope changes
- `.docs/system_overview/`
- `.docs/execution_lifecycle/` if lifecycle behavior is implicated
- tests when implementation is added

Observability must evolve as an explicit bounded slice, not as incidental framework drift.
