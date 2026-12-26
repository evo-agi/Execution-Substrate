# Cross-Service Contracts

## 1. Purpose And Scope

This document inventories the current cross-service contracts in the Go repository.

A system contract, for this document, is any rule, DTO, route, shared payload, or ownership boundary that crosses service or runtime boundaries and that another component can rely on.

This document describes the repo's active cross-service behavior in the current bounded platform phase. A contract may be active today without being treated as a permanent endpoint.

## 2. How To Read This Document

This file uses four status labels.

| Label | Meaning |
| --- | --- |
| `Observed current contract` | A behavior, surface, or payload shape enforced by the current Go code and tests. |
| `Current invariant` | An active cross-service rule that other components currently depend on and that must not change silently during redesign. |
| `Temporary compatibility edge` | An active field, shape, or behavior retained for continuity or consumer compatibility, but not treated as a long-term architectural endpoint. |
| `Reopened redesign seam` | A currently active surface that `PLANS.md` explicitly reopens for redesign. Its present shape must not be mistaken for settled architecture. |

The labels are intentionally different:

- `Observed current contract` says what exists now.
- `Current invariant` says what must remain explicit and aligned while redesign is underway.
- `Temporary compatibility edge` says the system still uses it, but future work must not preserve it by inertia.
- `Reopened redesign seam` says the surface is live today and also explicitly under architectural review.

## 3. Shared Cross-Service Kernel

### Purpose

Describe the current shared kernel that multiple services use directly today.

The authoritative Workstream A classification of kernel-level shared contract,
service-owned contract, temporary compatibility edge,
implementation-only/current-slice detail, and reopened seam lives in
`shared_kernel.md`.

The shared kernel is not a standalone service boundary and not a cross-service
semantic dumping ground. A contract becomes kernel-level only when the
Workstream A decision explicitly classifies it that way.

### Current producers / consumers

- `AGS` produces aggregate artifact evidence using `internal/contracts/evidence` for the publish path.
- `ES` treats the `internal/contracts/evidence` artifact record as the canonical admission input.
- `ARS` stores and serves the evidence record as the first-class artifact representation, and ARS does not interpret signing semantics.
- `EGS` does not use that package; it has its own runtime-trust signing surface.
- AGS and EGS sign, and ES and everyone else who checks their signatures rebuilds, the statement of `internal/contracts/signedstatement`.

### Public surface

`Observed current contract`

- The repo now has one active shared artifact evidence kernel:
  - `internal/contracts/evidence`
- `internal/contracts/evidence` defines one aggregate `ArtifactEvidence` record with these top-level sections:
  - `claims`
  - `seal`
- The `claims` section currently carries:
  - `schema_version`
  - `package`
  - `admission`
- The `package` section currently carries:
  - `identity`
  - `publication`
- The aggregate evidence claims carry explicit `artifact_digest` and `payload_digest` fields inside `claims.package.identity`.
- Claims schema `v2` is the current schema. `claims.package.identity` carries `artifact_digest`, `payload_digest`, `artifact_type`, `intent_digest` and `publisher_principal`, the AGS caller that published the artifact; `publisher_principal` must equal `claims.package.publication.invoker.principal`. `artifact_digest` is the SHA-256 (labeled `sha256:`) of the canonical JSON `{"schema_version":"v2","payload_digest":…,"artifact_type":…,"intent_digest":…,"publisher_principal":…}` (`internal/contracts/evidence`, `DeriveArtifactDigest`). The publisher is part of the digest so that no publisher can take or block another publisher's artifact digest in ARS; two publishers of the same payload, artifact type and intent get two artifacts.
- Claims schema `v1` is retired: its `artifact_digest` did not name the publisher. A `v1` record fails validation, and an artifact published under it must be published again (section 7).
- `claims.package.identity` is the current kernel-level shared package-identity surface for the `AGS -> ARS -> ES` path.
- `claims.package.identity` is the shared-kernel identity surface ES consumes.
  `payload_digest` identifies payload bytes or payload content identity, while
  `artifact_digest` identifies artifact/package identity as currently derived
  and documented.
- `claims.package.publication` remains AGS-owned publish-time meaning carried inside the signed record; ES must not treat those publication claims as ES public admission grammar. Workload grants (`.docs/execution_lifecycle/contracts.md`, section 5B) read one of them, `claims.package.publication.invoker.principal`, as an exact-match fact against ES configuration; that read adds nothing to ES request or response grammar, and no other publication claim reaches ES admission.
- `claims.admission.authorization` is intentionally limited to `derivation_spec_digest` and `output_id`.
- `claims.admission.execution` is intentionally limited to runtime env allowlist, declared mount targets, required capabilities, `target_platform`, and `network_access`. The env allowlist and the declared mount targets are the only source of what a caller may set or mount in a run of the artifact (`.docs/execution_lifecycle/contracts.md`, section 5).

### Current invariants

`Current invariant`

- AGS signs a statement about the canonical aggregate evidence bytes ("Signed statements" below), and ES reconstructs those bytes and the statement before verifying the evidence `seal`.
- When ES uses `internal/contracts/evidence`, it verifies:
  - `claims.schema_version == "v2"`; a `v1` record is refused with HTTP 403 and code `artifact_evidence_invalid`, saying that the publisher must publish the artifact again
  - `claims.package.identity.publisher_principal` equals `claims.package.publication.invoker.principal`, and `artifact_digest` equals the digest re-derived from the identity facts
  - expected `algorithm`
  - expected `key_id`
  - recomputed `content_digest`
  - signature over the statement about the canonical aggregate bytes
- The aggregate evidence canonicalization is typed and normalizes current set-like collections such as:
  - publication `policy_decisions`
  - runtime allowlists and capability lists
- `artifact_digest` and `payload_digest` remain separate facts. ES cross-checks payload discoverability against evidence claims; it does not assume package identity and payload identity are the same thing.
- EGS runtime-trust signing is a separate contract and must not be conflated with either artifact kernel.

### Signed statements

`Current invariant`

- AGS and EGS don't sign a document itself. They sign a short statement that says what kind of document it is about and holds the SHA-256 of the document's canonical bytes. The message is less than 256 bytes long however long the document is, so the key can lie in a store that signs only short messages (`.docs/system_overview/secret_store.md`, section 3).
- The statement is compact JSON with its keys in this order (`internal/contracts/signedstatement`, `Bytes`):

  `{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"<kind>","digest":"sha256:<64 lowercase hex digits>"}}`

- The kinds are:

  | Kind | Document | Signed by |
  | --- | --- | --- |
  | `artifact-evidence` | the canonical aggregate evidence bytes (this section) | AGS |
  | `trust-model` | the canonical bytes of a v2 trust model, with its nonce (section 8) | EGS |
  | `runtime-trust` | the canonical bytes of the v1 trust model's `runtime_trust` (section 8) | EGS |

- The statement is not sent and not stored. Whoever checks a signature builds the document's canonical bytes from what they received, then the statement, and checks the signature over it. A signature over one kind never passes for another.
- The signature is Ed25519 over the statement's bytes, in standard base64.
- Before, AGS signed the canonical evidence bytes themselves. ES refuses such a record like any other whose signature does not verify. ARS keeps the first record of an `artifact_digest`, so the same artifact can be published again only into a new index: rotate the AGS signing key (section 3B) when AGS, EGS and ES are updated to this rule, and publish the artifacts again. The three are updated together, because an ES of either side of the change verifies nothing that a signer of the other side signed. `scripts/internal/revocationcarryover` still reads the older records, so that no revocation of one gets lost.

### Ownership boundary

- `AGS` owns aggregate evidence production.
- `ES` owns verification of the aggregate evidence record that now drives its first-class admission path.
- `ARS` owns storage and retrieval, not signature semantics.
- Shared packages are transport for explicitly classified shared contract logic,
  not owners of broader system policy, publication semantics, discovery
  semantics, ES lifecycle grammar, CP orchestration semantics, or generated
  evidence/projection outputs.
- Generated evidence, `.out` workspaces, support bundles, retained bundles,
  reports, traces, logs, summaries, and proof artifacts are not shared-kernel
  authority.

### Temporary compatibility edges

- The current ES evidence verification path reuses the AGS artifact signer trust settings already configured for provenance verification. That reuse is a first-cut compatibility choice, not a statement that the two verifier surfaces are permanently identical.

### Reopened seams

`Reopened redesign seam`

- The shared-kernel role of `internal/contracts/evidence` remains explicitly reopened by `PLANS.md`.
- The new aggregate evidence record is active today, but it is still a first migration cut rather than the declared end-state kernel.

## 3A. Caller Authentication Contract

### Purpose

Define once what "authenticated SPIFFE caller identity" means for every
current service boundary: ARS, AGS, EGS, CGS, and ES. Authentication answers
who is calling. Authorization, which authenticated callers may use which
route, stays with each service and is described in that service's section.

### Current producers / consumers

- Callers present an X.509 client certificate on a mutual-TLS connection.
  Each service's TLS listener requires a client certificate that verifies
  against that service's configured client CA bundle, including on `/health`.
- ARS, AGS, EGS, CGS, and ES authenticate the caller of every route that
  checks a caller with the one shared package `internal/callerauth`. No
  service keeps its own copy of these rules.
- ES reads the caller from the TLS connection its server accepted: its
  server accepts each connection through `internal/callerauth`, which does
  a full TLS handshake on every connection (it resumes no session, and
  refuses a server configuration whose callbacks could see or decide the
  verified chains), hands the connection's TLS state to no other code and
  keeps the connection with its requests (the `http.Server` ConnContext
  hook); its API reads the caller from that connection, never from the
  request, which carries no TLS state. ARS, AGS, EGS, and CGS read it from
  the TLS state Go's TLS server records on the request. The rules below are
  the same on both paths.

### Public surface

`Observed current contract`

- `401` plain text `Authenticated caller identity required` when the
  request carries no acceptable caller identity.
- `403` plain text
  `Bootstrap PKI callers are not accepted; use a SPIRE-issued identity`
  when the client certificate was issued by the configured bootstrap issuer.
- Neither response says which rule refused the request.

### Current invariants

`Current invariant`

- The caller identity is read from the leaf certificate of the first verified
  client certificate chain. A request without a verified chain, or whose
  first chain has no leaf, has no caller identity.
- The verified chain must still be within its validity period at the time of
  each request, not only at the TLS handshake. A request has a caller
  identity only if at least one verified chain that starts with the leaf has
  every certificate between its `notBefore` and `notAfter` at the time the
  request is authenticated. Go's TLS server checks the chain once per
  connection, so without this rule a client that keeps its connection busy
  would stay authenticated after its certificate expired, which defeats
  short-lived certificates as the way to cut a caller off.
- The leaf must be an end-entity certificate. A leaf whose basic constraints
  mark it as a CA, or whose key usage includes `keyCertSign` or `cRLSign`,
  has no caller identity: the SPIFFE X.509-SVID standard requires every
  validator to refuse such a leaf, and a CA certificate that carries an ES
  identity would otherwise authenticate as that caller. The
  `digitalSignature` key usage is an issuer rule and is not checked.
- The leaf must carry exactly one URI SAN. A certificate with no URI SAN has
  no caller identity. A certificate with more than one URI SAN is refused
  even when one of them would be acceptable: the SPIFFE X.509-SVID standard
  allows exactly one URI SAN, and no service picks one of several.
  DNS-name, IP-address, and e-mail SANs are not read.
- That URI must be a SPIFFE ID in the trust domain `execution.internal`,
  written as `spiffe://execution.internal/<segment>[/<segment>...]`, where
  every segment is one or more of `A-Z`, `a-z`, `0-9`, `.`, `-`, and `_` and
  is not `.` or `..`. These are the SPIFFE ID rules of the SPIFFE standard,
  plus the requirement of a path, because the trust domain's own ID names no
  workload.
- Therefore refused: any other trust domain (including names that contain
  `execution.internal`), user information, a port, upper-case letters in the
  trust domain, a query, a fragment, percent encoding, an empty segment, a
  trailing slash, `.` and `..` segments, and an ID without a path.
- A caller whose path starts with the segment `workload`, in any letter
  case, has no caller identity, at every service. That covers the shared
  workload ID `spiffe://execution.internal/workload`, the named workload
  identities `spiffe://execution.internal/workload/<name>`, and the per-run
  identities reserved below them (`runtime_identity_handoff.md`, section
  11.2). Workload identities exist so that workloads can log in to the
  workload-zone Vault; they are never callers, and a later design that lets a
  workload call a service must change this rule explicitly. A path that only
  contains the word later, such as `service/workload`, or whose first segment
  is longer, such as `workloads`, is not affected. The comparison ignores
  letter case on purpose, so no configuration can name a workload identity
  in another letter case. It closes letter-case variants only: a different
  word, such as `workloads/x` or `work-load/x`, is a different SPIFFE ID and
  stays a valid path.
- The rule applies to the URI as Go's certificate parser hands it over. That
  parser lower-cases the URI scheme and drops an empty fragment (a trailing
  `#`), so such a SAN names the same ID as without them. go-spiffe's
  `x509svid.IDFromCert` reads a certificate the same way.
- Identity failures return `401` before the bootstrap-issuer rule runs. A
  caller whose leaf certificate names the configured bootstrap issuer common
  name (`security.bootstrap_issuer_common_name`, compared exactly after
  trimming surrounding white space from the configured value) gets `403`.
- Every service's startup configuration refuses an empty bootstrap issuer
  common name. A service whose authenticator has none refuses every request
  with `401`.
- AGS and ES also apply namespace issuer bindings, configured in
  `security.namespace_issuers`. Each binding names a path namespace
  (`path_prefix`, the path of a SPIFFE ID that this section accepts, without
  its leading slash, such as `user`) and one CA certificate of the service's
  client CA bundle by the SHA-256 of its DER encoding
  (`issuer_certificate_sha256`, 64 lower-case hexadecimal characters). The
  binding holds in both directions. A CA bound to a namespace vouches for no
  path outside it, and a path in a bound namespace needs that namespace's CA:
  a caller gets `401` when a verified chain of its certificate that starts
  with the leaf ends at a bound CA while its path is neither that namespace
  nor a path continuing it after a `/`, and when its path is in a bound
  namespace while any such chain ends at another certificate. So a CA bound
  to `user` can never vouch for `operator/local`, and no other CA can vouch
  for `user/claude`. The rule runs after the bootstrap-issuer rule. Without
  bindings it changes nothing. An X.509 URI name constraint cannot do this:
  it can hold a CA to the trust domain but not to a path inside it.
- Startup refuses a malformed binding, a binding of a `workload` namespace
  (workload identities are never callers, so no CA vouches for one), two
  bindings of one CA, and two bindings whose namespaces are equal or one
  lies within the other, and names the entry. Startup does not check that a bound CA is in the client
  CA bundle: a binding whose CA is absent leaves its namespace with no CA
  that can vouch for it. ARS, EGS, and CGS have no such field and their
  client CA bundles must not hold a bound CA. On the Remote Alpha box,
  `scripts/remote_alpha_user_identity.sh` writes the one binding, `user` to
  the user CA, with every `allow`, and removes it with `revoke --remove-ca`
  (`.docs/system_overview/remote_supported_host_alpha.md`, section "Remote
  Alpha User Caller Identities").
- After authentication, services authorize the canonical identity only: the
  path after `spiffe://execution.internal/` for path-prefix and exact-path
  allowlists, and the full canonical SPIFFE ID where a service compares
  whole identities (AGS publication caller binding, CGS caller/workload
  match). A path that is not in canonical form never reaches authorization.
- ARS, AGS, and ES read a request body only after they have authenticated the
  caller and authorized it for the route. A refused caller gets its `401` or
  `403` before the service reads any of its body, so a caller that may not use
  a route never learns its size limit (sections 5 and 6, and
  `.docs/execution_lifecycle/contracts.md` for ES). Go's HTTP server may then
  read and discard up to 524,289 bytes of the unread body (all of a declared
  body under 256 KiB), as it does for any refused request.
- ARS, AGS, and ES check and match their path-prefix allowlists with the one
  shared package `internal/callerallowlist`. A configured prefix must be the
  path of a SPIFFE ID that this section accepts, without its leading slash,
  and must have at least two segments. Each of those services refuses any
  other prefix at startup: no authenticated caller could ever match it, or a
  one-segment prefix such as `service` would grant every identity below it. A
  prefix matches the caller path that equals it and every caller path that
  continues it after a `/`, so `operator/local` matches `operator/local/a` but
  not `operator/local-evil`. A prefix that fails the rule matches nothing.
- A configured prefix whose first segment is `workload`, in any letter case,
  is refused at startup like any other prefix no caller could match, with
  its own message, and `id.conf` loading refuses a workload identity as a
  principal the same way.

### Ownership boundary

- `internal/callerauth` owns caller authentication only, including the
  namespace issuer rule, and, because it alone reads ES's accepted
  connections, tells ES when a caller sends more before its request is
  answered. It does not own any allowlist, route, policy decision, or service
  grammar, nor which bindings a service configures.
- `internal/callerallowlist` owns only the shape of a valid path prefix and
  the prefix match that ARS, AGS, and ES share. It owns no allowlist content
  and no route: which prefixes each of those services configures, and which
  routes they open, stay with that service.
- Each service owns its authorization: ARS read prefixes and its writer
  path, AGS and ES configured prefixes, EGS's fixed caller list, and CGS's
  caller/workload match plus `id.conf`.

### Temporary compatibility edges

- The bootstrap issuer is recognized by the issuer common name string in the
  leaf certificate, not by the issuing key. The rule lives in one place so a
  stronger rule can replace it in one change.

### Reopened seams

`Reopened redesign seam`

- One trust domain is accepted. Federation with other trust domains is not
  designed; adding it requires an explicit contract change, not a list in
  configuration.
- The inert outside-observer protocol
  (`.docs/execution_lifecycle/outside_observer_protocol.md`) names fixed
  SPIFFE ID values in the trust domain `governed-execution.local`. They are
  message field values, not callers of any service today. If that observer
  ever authenticates to an ES service over mutual TLS, this contract refuses
  it until the trust-domain rule is changed explicitly.

## 3B. Known Signing Key Contract

### Purpose

Define once which Ed25519 signing keys no service may sign or verify with,
because anyone can know their private halves or sign for them without one.
AGS evidence signatures and EGS runtime-trust signatures are the only proof
ES has of who published an artifact and which signers are allowed; a key
whose private half is public, or that needs none, proves nothing.

### Current producers / consumers

- AGS refuses such a key as `signer` at startup, EGS refuses one as `signer`
  at startup, and ES refuses one as any `verification` key at startup, all
  through the one shared package `internal/knownkeys`. No service keeps its
  own copy of the rule.
- `scripts/internal/signingkeygen` generates each host's own AGS and EGS
  keys, and `scripts/72_supported_local_setup.sh` uses it for every
  supported-local install (`configuration.md`, "Signing keys").
  `scripts/remote_alpha_rotate_signing_keys.sh` gives the Remote Alpha box
  new keys of the same form (`remote_supported_host_alpha.md`, "Remote
  Signing Key Rotation").

### Public surface

`Observed current contract`

- A refused key stops the service before it listens, with an error that
  names the configuration field, says which family the key is in (the
  repeated byte of a known key, or a point of small order), and says that the
  host needs its own key. No network response carries the rule.

### Current invariants

`Current invariant`

- A known key is an Ed25519 key whose 32-byte private seed is one byte
  repeated: 256 keys. The family includes the two keys of the repository's
  example configurations and of every supported-local install made before
  setup generated its own: seed `0x11` repeated (AGS, public key
  `d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737`) and seed
  `0x33` repeated (EGS, public key
  `17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce`).
- A public key that needs no private key is refused the same way: one of the
  14 values that `crypto/ed25519` decodes to a point of small order (the
  eight such points, the two whose x is 0 also written with the sign bit set,
  and the four written with y = p or y = p + 1, each with either sign bit).
  Anyone can make a signature
  that verifies under such a key. 32 zero bytes is one of them, so a
  placeholder of zeros is refused like a known key. A test derives the eight
  points from the curve and checks the list against every encoding of them
  under which a signature made without a key verifies.
- AGS and EGS refuse a 64-byte `signer.private_key_hex` whose second half is
  not the public key of its first half. Its signatures verify under no key,
  and they would give the seed away once the same bytes were signed again
  under the right public key.
- AGS and EGS refuse a configuration file that other users can read or
  write, or that is not a regular file, since it holds the private key: the
  check is on the opened file.
- AGS and EGS check the public key derived from `signer.private_key_hex`
  (a 32-byte seed, or a 64-byte private key, whose seed and public half are
  both checked) and `signer.public_key_hex`. ES checks the `public_key_hex`
  of `verification.trust_model`, `verification.provenance`,
  `verification.derivation_attestation` and
  `verification.workload_identity_binding`.
- The check is part of each service's configuration loading, so every tool
  that loads a configuration the way the service does refuses the same keys;
  `scripts/internal/esconfigcheck` is one. A host still on known keys is
  stopped by AGS, EGS and ES refusing to start on binaries that have the
  check, whichever path installed them.
- Outside Go test files, every value given to a signer or verification key
  field (`private_key_hex`, `public_key_hex`) in the repository is a known
  key, so no configuration it ships or a script writes can give a real
  install a key a service accepts. A test in `internal/knownkeys` scans the
  repository for values given to those fields, and another loads each
  example configuration: refused as it is, with exactly the known-key error,
  and accepted with fresh keys. A key held in some other form, such as an
  unlabelled constant, is not something the scan sees.

### Ownership boundary

- `internal/knownkeys` owns only the definition of a known key, the list of
  points of small order, and the check. It owns no key, no key ID, no allow
  list, and no trust decision.
- Each service owns which keys it configures; EGS owns which AGS key IDs it
  allows; ES owns which keys it verifies with.

### Temporary compatibility edges

- None. The rule refuses; it keeps no old key working.

### Reopened seams

`Reopened redesign seam`

- Private signer keys are held inline in the AGS and EGS configuration
  files, protected by the file's owner and mode. The secret store contract
  (section 3C) replaces that: the keys move into a store that signs. AGS and
  EGS do not use it yet. Key rotation as a service operation rather than a
  configuration change is not designed.

## 3C. Secret Store Contract

`Bounded slice rule`

The services reach the secrets that they do not keep themselves through one
interface, `internal/secretstore`: read a secret by its name, and have a
message signed by a key that no service can read. The store is Vault, and only `internal/secretstore/vault` knows that. No service uses the interface
yet. The contract is on its own page,
[secret store](secret_store.md): what belongs in the store, the interface, the
`secret_store` configuration group, how a service behaves when the store fails,
and what Vault has to provide.

## 4. Workload-Zone Vault Runtime-Config Contract

### Purpose

Define the shared reference and blob schema ES uses to resolve workload-zone Vault runtime settings.

The authoritative E0 runtime-config ownership decision lives in
`runtime_config_ownership.md`.

### Current producers / consumers

- Startup config installs the required `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigRef`.
- `ES` consumes that reference directly from its validated startup config.
- `ARS` serves the blob addressed by the reference digest.
- There is no ACS hop in the runtime-config path.

### Public surface

`Observed current contract`

- `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigRef`
- `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigBlob`
- `internal/contracts/runtimeconfig.WorkloadZoneVaultConfig`

### Current invariants

`Current invariant`

- The workload-zone Vault config reference is explicit and typed rather than being an anonymous digest string.
- The workload-zone Vault blob schema is defined by `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigBlob`.
- The current blob schema carries the Vault HTTPS address, JWT auth mount, auth role, JWT audience, and optional non-secret `ca_bundle_pem` trust material for Vault TLS verification.
- Workload-zone Vault config address validation requires a host name, refuses
  a user name, password, query or fragment, and requires a port from 1 to 65535
  when one is given; a path prefix is accepted.
- ES consumes the typed `WorkloadZoneVaultConfig` derived from that blob rather than owning ad hoc local parsing of the blob shape.
- ARS remains the blob storage and read authority after the digest is known.
- Runtime-config semantics are owned by the runtime-config contract surface,
  not by ARS blob mechanics, ES startup placement, CGS, EGS publication
  metadata, IM profiles, support bundles, or CP orchestration.
- Runtime-config does not broker Vault tokens, JWT-SVIDs, secret payloads,
  leases, Codex credential material, or runtime identity handoff.
- Optional `ca_bundle_pem` remains non-secret TLS trust material for standard
  TLS/env-based verification, not token truth or relaxed verification.

### Ownership boundary

- `internal/contracts/runtimeconfig` owns the shared schema surface for the reference and blob meaning.
- ES startup validation currently owns the guarantee that a workload-zone Vault config reference has been installed before ES serves traffic. This is a reference-availability guarantee, not a startup blob-fetch guarantee.
- ES is the current runtime-config consumer and lookup orchestrator during `:prepare` and `:submit`.
- ARS owns blob storage and retrieval by digest only. ARS does not own workload-zone Vault runtime-config semantics.

### Temporary compatibility edges

`Temporary compatibility edge`

- The current reference still identifies the blob by digest. That is an active bounded choice, not a statement that all future runtime-config discovery must remain digest-only.
- ES startup-config placement of `runtime_config.workload_zone_vault_config_ref`
  is compatibility/config residue on a reopened ownership seam unless a later
  Workstream E slice explicitly decides otherwise.
- `workload_vault_auth.default_mode` is current ES config residue and bounded
  current behavior, not a generalized runtime-auth-plan contract.
- `authority_handoff.runtime_config_refs` is non-secret handoff evidence only,
  not runtime-config authority or live credential truth.

### Reopened seams

`Reopened redesign seam`

- The long-term owner of the workload-zone Vault runtime-config surface remains explicitly reopened in `PLANS.md`.
- The current startup-configured replacement surface is active today, but it is not yet the declared end-state config ownership model.
- The digest-only ref shape remains active but not final runtime-config
  architecture.

## 5. AGS Publication Contract

### Purpose

Accept bounded publication input, assemble the canonical aggregate evidence record, and publish the resulting artifact package through ARS.

The authoritative Workstream B classification of AGS publish-time ownership,
ARS storage/discoverability authority, canonical runtime-discoverable
surfaces, secondary publication/support detail, and reopened seams lives in
`artifact_publication_storage.md`.

### Current producers / consumers

- `AGS` consumes the ARS write boundary.
- `ES` later consumes AGS output indirectly through ARS reads.

### Public surface

`Observed current contract`

- `POST /v1/artifacts:publish`

Current request shape:

- `artifact_payload_b64`
- `artifact`
- `publication`
- `admission`

Current response shape:

- `published`
- `artifact_digest`
- `discovery_digest`
- `descriptor_digest`
- `evidence_digest`
- `manifest_digest`
- `payload_digest`

### Current invariants

`Current invariant`

- AGS requires authenticated SPIFFE caller identity and rejects bootstrap-PKI callers under the caller authentication contract in section 3A.
- AGS authorizes publish callers by configured SPIFFE path prefixes from `authorization.allowed_spiffe_path_prefixes`, checked at startup and matched under the allowlist-prefix rule in section 3A.
- The default example configs keep that AGS caller allowlist operator-only:
  - `spiffe://execution.internal/operator/local`
- `.docs/system_overview/configuration.md`, section "Callers the repository's configs allow", lists every repo-owned config, script and runbook that adds a caller to the AGS and ES allowlists, and the callers each adds
- The first repo-owned non-operator AGS caller activation path is Control Plane at:
  - `spiffe://execution.internal/service/control-plane`
- AGS computes `payload_digest` from payload bytes.
- AGS derives `artifact_digest` separately from deterministic package identity inputs: `payload_digest`, `artifact_type`, `intent_digest`, and the publisher, which AGS takes from the verified caller identity of the publish request and never from the request body (claims schema `v2`, section 3). Artifact identity is no longer equal to payload identity by shortcut, and it is no longer derived from admission/runtime claim material.
- AGS refuses a publish request whose `artifact.intent_digest`, `publication.build_log_digest` or `admission.derivation.derivation_spec_digest` is not a labeled SHA-256 digest (`sha256:` and 64 lower-case hex digits, with no white space before or after), with `400 invalid_request` and a message naming the field, before it uploads any blob or contacts ARS.
- AGS now also assembles and signs one aggregate `internal/contracts/evidence` record whose `claims` section is deliberately split between:
  - `claims.package` for publication/discoverability-facing meaning
  - `claims.admission.authorization` for derivation request-binding meaning only
  - `claims.admission.execution` for the smaller shared runtime contract ES currently consumes:
    - runtime env allowlist
    - declared mount targets (`runtime.mount_targets`, omitted when empty)
    - required runtime capabilities
    - `target_platform`
    - `network_access`
- AGS assembles and uploads:
  - payload bytes
  - aggregate artifact evidence
  - manifest
  - runtime-facing artifact discovery record
  - artifact descriptor as secondary publication/support data
- AGS signs aggregate artifact evidence using `internal/contracts/evidence`.
- AGS derives publication caller binding directly from the authenticated caller SPIFFE identity, records the caller path as `claims.package.publication.invoker.service`, and always emits `claims.package.publication.builder_service = "artifact-governance"` in aggregate evidence.
- AGS now rejects non-docker `admission.workload.target_platform` values at publish time because the active shared runtime contract only admits empty or `docker` target platforms.
- AGS publish requests currently carry execution access at `admission.access.network_access`; that runtime-facing input is emitted into `claims.admission.execution.access` rather than into shared authorization claims. It is the publisher's request, signed as the publisher declared it: AGS checks nothing about networks, and a signed `network_access=true` gives no network by itself. ES gives a network only through its own workload grants, which name both the publisher and the ES caller (`.docs/execution_lifecycle/contracts.md`, section 5B).
- AGS publish requests carry the runtime interface at `admission.runtime`: `environment_variables`, `required_capabilities` and the optional `mount_targets`. AGS signs them as given into `claims.admission.execution.runtime` and does not judge them; ES decides what it admits from them. AGS omits `mount_targets` from the evidence and the manifest when the list is empty, so an artifact that declares none has the same evidence bytes as before the field existed.
- Non-runtime workload metadata such as `artifact_class`, `workload_type`, `service_name`, `workload_identity_id`, and `description` no longer live inside the shared execution/runtime evidence claims.
- `policy_decisions` are caller-supplied and are normalized structurally for signing, but AGS does not semantically evaluate them.
- AGS publishes only through ARS:
  - `PUT /v1/blobs/{digest}`
  - `POST /v1/artifacts:register`
  - registration is now discovery-centered rather than tuple-centered, with optional secondary descriptor support
- When ARS refuses the registration because its index already holds the same `artifact_digest` with a different discovery or descriptor record (`409` with `error` `artifact already registered with different digests` and that `artifact_digest`; the one definition is `ars/contract.ArtifactAlreadyRegisteredError`), AGS answers `409` with code `artifact_fact_conflict` and a message naming the artifact digest. Because the digest names the publisher, only the same publisher's earlier publication of the same payload, artifact type and intent can conflict; a variant needs its own intent digest. ARS's other `409` answers to the registration (a referenced blob missing, not matching its digest, or not JSON) are storage failures, and they and every other registration or upload failure answer `503` with code `artifact_registry_unavailable`. AGS uploads the five blobs before it registers, so after a refused registration the blobs it uploaded stay in ARS unregistered: ARS serves no artifact route for them, and blob routes serve them by digest as for any blob.
- The `503` `artifact_registry_unavailable` message names the step that failed (the upload of blob `<digest>`, or the registration of discovery record `<digest>`) and either ARS's HTTP status or that ARS did not answer, and tells the caller to publish again once ARS is healthy or reachable. It never carries ARS's answer body or the transport error, which can name ARS's address and its internals. For the operator, AGS logs one JSON event `artifact_registry_failure` with the inbound request's `trace_id` and `request_id` and the step, and either ARS's status, the `error` and `digest` fields of ARS's JSON answer and the answer's size, or the transport error (`.docs/system_overview/observability.md`, section 3). It never logs the answer itself.
- AGS reads at most 64 KiB of any ARS answer body, and one byte more to tell whether the answer is longer. It does not read the fields of a refusal that is longer, so it neither answers `409` for one nor logs its `error` and `digest`, and ARS's health answer counts as healthy only when it is no longer and holds one JSON document with nothing after it but white space.
- AGS accepts a publish request of at most 45,005,484 bytes (`ags/publish.MaxRequestBytes`): room for a payload of 32 MiB in base64, 256 KiB for its `artifact`, `publication` and `admission`, and 4 KiB for their keys and the white space around them. It refuses a longer request with `413` and code `request_too_large` before it decodes it, having read none of the body when the request declares a longer `Content-Length`, and otherwise at most one byte past the limit. Of a refused body that declares no length, Go's HTTP server may then read and discard up to 524,289 more bytes (2 × 256 KiB + 1); it reads no more than that, and closes the connection if the body is longer.
- AGS refuses a publish request whose `artifact`, `publication` and `admission` are together longer than 262,144 bytes (256 KiB, `ags/publish.MaxMetadataBytes`) as sent, white space inside them included, with `413 request_too_large`, before it decodes any of them, so it builds no list in them (policy decisions, environment variables, capabilities, mount targets) from more than 256 KiB. It decodes the three parts as strictly as the request: it refuses an unknown field, anything after the request's one JSON document, and a request that names one of its four parts twice. What one request makes AGS allocate is then a small multiple of the request limit, whatever the request holds; a test holds it to six times the limit for the largest payload and for a request filled with empty policy decisions or empty environment variable names. AGS does not bound how many requests it serves at once, and their costs add up.
- AGS uploads no payload longer than 33,554,432 bytes (32 MiB, `ars/contract.MaxBlobBytes`), the most ARS stores as one blob (section 6), and no JSON blob it builds from the request's metadata (evidence, manifest, discovery record, descriptor) longer than 262,144 bytes (256 KiB, `ars/contract.MaxJSONBlobBytes`), the most ES reads of an artifact's evidence and discovery record, so it publishes no artifact whose records ES cannot read. A publish with a longer one is refused with `413 request_too_large` before AGS uploads any of its blobs, so it leaves nothing in ARS. A policy decision takes more room in the evidence than in the request: an empty one, `{}`, becomes 24 bytes.

### Ownership boundary

- AGS owns artifact-fact assembly, signing, upload, and registration.
- AGS does not own EGS runtime-trust publication, runtime admission, scheduler behavior, or runtime credential delivery.

### Temporary compatibility edges

`Temporary compatibility edge`

- None on the current AGS publish path.

### Reopened seams

`Reopened redesign seam`

- The AGS publish contract and fact-assembly model are explicitly reopened in `PLANS.md`.
- The current runtime-facing discovery record, secondary descriptor support data, and caller-binding model are live today, but they are not automatically the target end-state.

## 6. ARS Storage And Discoverability Contract

### Purpose

Provide content-addressed blob storage, integrity enforcement, artifact registration, and runtime-facing artifact discoverability.

### Current producers / consumers

- `AGS` is the fixed writer for the current ARS write boundary.
- `ES` consumes ARS for runtime-facing discovery, evidence and payload blob
  reads, and workload-zone vault blob reads.
- Descriptor/manifest support data remain ARS-owned secondary publication
  detail for publication/support reads; they are not required ES admission
  inputs on the current hot path.
- Other read callers may access ARS if their SPIFFE path matches configured allowed prefixes. ARS checks those prefixes at startup and matches them under the allowlist-prefix rule in section 3A.

### Public surface

`Observed current contract`

Write surface:

- `PUT /v1/blobs/{digest}`
- `POST /v1/artifacts:register`

Read surface:

- `HEAD /v1/blobs/{digest}`
- `GET /v1/blobs/{digest}:bytes`
- `GET /v1/blobs/{digest}:json`
- `GET /v1/artifacts/{artifact_digest}/discovery`
- `GET /v1/artifacts/{artifact_digest}/descriptor`
- `GET /v1/artifacts/{artifact_digest}/evidence`
- `GET /v1/artifacts/{artifact_digest}/manifest`

Current registration record is discovery-centered:

- `artifact_digest`
- `discovery_digest`
- `descriptor_digest`
- discovery `artifact` identity
- discovery references for evidence and payload
- optional secondary descriptor support data for publication-only reads such as manifest

### Current invariants

`Current invariant`

- ARS is the only current publication and retrieval boundary for published artifacts.
- ARS authenticates every read and write caller under the caller authentication contract in section 3A, including the bootstrap-issuer refusal on both paths.
- Write access is limited to SPIFFE caller path `service/artifact-governance`.
- `PUT /v1/blobs/{digest}` recomputes the digest from received bytes.
- ARS accepts a request body of at most 33,554,432 bytes (32 MiB, `ars/contract.MaxBlobBytes`), a blob upload or a registration request, and refuses a longer one with `413` before it stores or registers anything (`error` `blob too large` for an upload, `registration request too large` for a registration), having read none of the body when the request declares a longer `Content-Length`, and otherwise at most one byte past the limit. Go's HTTP server may then read and discard more of a refused body that declares no length, up to the bound section 5 gives for AGS. 32 MiB is the largest primary payload ES runs (`.docs/execution_lifecycle/contracts.md`, "Tranche A resource and filesystem custody contract"), so ARS stores no blob that ES could not run as a payload. AGS, ARS and ES each hold a whole blob in memory, so a larger limit needs them to stream blobs first. ARS serves a blob it stored before this limit whatever its size.
- Upload is idempotent for identical content.
- ARS answers an upload with success (`201` or `200`) only once the blob's bytes, and every directory entry from its shard directory up to `storage.root_dir`, are synced to stable storage (`fsync`, which Go runs as `F_FULLFSYNC` on macOS), whether this upload or an earlier one stored the blob. When the blob is already stored, or the file at its path is damaged because its bytes do not match the digest, ARS writes it again from the uploaded bytes as a new file renamed into place, rather than syncing the stored file: after a failed sync Linux may drop what it could not write and report the error only once, so a later sync of the same file can succeed although its bytes never reached the disk. Replacing a damaged blob answers `200` like any stored blob and does so only when the file there is a regular file of ARS's own: a link, a named pipe or another user's file there is refused by the same path check, and an upload whose bytes do not match the requested digest is refused before ARS looks at the stored file. ARS logs one `damaged_blob_replaced` JSON event with the digest it was asked for and the digest of the bytes that were there, only after the new file is in place and the upload's syncs ended, and never when its writes are stopped (`.docs/system_overview/observability.md`, section 3). A read of a damaged blob still answers `500` `stored blob digest mismatch`. It answers a registration with success only once the new index is synced, renamed over the old one, and the index directory is synced, and at startup it writes the index it read again the same way before it serves. A crash or power loss after a success answer therefore takes away neither the blob nor the registration. A failed sync is a `500`. After it ARS answers every upload and registration with `500`, even one it already holds, and its health reports storage and index unhealthy (readiness `stopped`), until it is started again after a reboot of the host: a restart alone leaves the kernel's copy of what the failed sync did not write in place, and a sync of a directory that no later write renames into, such as one above a blob's shard directory, could then succeed without writing it. ARS logs `ARS stopped writing after a sync of its storage failed (<error>); reboot the host, then restart ARS` once, and records the failure with the host's boot ID (`/proc/sys/kernel/random/boot_id`) first in its runtime record, the file `ars-sync-state` in `storage.runtime_dir`, and then in a file `.ars-sync-failed` in `storage.root_dir` and in the index directory. `storage.runtime_dir` is a directory for this ARS alone, meant to be on a file system that only a reboot clears, such as one under `/run` on Linux, so that the record does not depend on the storage whose sync failed. ARS draws a run ID anew at each start that writes its records (16 bytes from `crypto/rand`, as hexadecimal text), writes it with the host's boot ID into the runtime record when it starts and keeps it open, and overwrites the record in place with a failed sync, and with the mark of each sync (below), each with the same run ID, so that writing it needs no new directory entry and no permission on the directory, and on a memory file system such as tmpfs no new block. A new ARS that is killed leaves a runtime record with its run ID, which an earlier version of ARS takes for a failed sync of this boot and keeps its writes stopped until the host reboots; that is safe and stays so. ARS does not start when it cannot open, lock, read or write that record. An ARS whose writes are stopped does not fill the record, so 0 bytes beside such an ARS is normal. ARS holds an exclusive lock (`flock`) on the runtime record from before it reads it until it ends, because a second ARS would overwrite its marks: an ARS does not start on a runtime record that another ARS process holds. The bring-up storage check takes the same lock before it touches the storage and keeps it until it ends, so it refuses beside a running ARS, and no ARS starts beside it. The runtime record must be a regular file, and ARS opens it without following a symbolic link: ARS does not start when it is a link, wherever it points, or anything but a regular file, because a record written through a link to `/dev/null`, or into a device, would hold nothing for a later start while ARS took the failure as recorded. Only ARS's identity may be able to write the runtime directory and the runtime record: ARS does not start when group or others can write either of them, because another account could then clear a failure ARS recorded there, and an ARS restarted in the same boot would write again. On Linux an access ACL that grants write shows in their mode bits, through the ACL's mask; whether a macOS ACL on a directory that Docker Desktop shares does is not tested. Both must also belong to root or to ARS's user, because an account that owns either could change its mode while ARS starts, and the directories above the runtime directory are held to the rule in `configuration.md`, "Paths a service trusts". The bring-up storage check, which runs on the host and sees the real owner, refuses a runtime directory that is a symbolic link or that an account other than ARS's identity or root owns, and a runtime record that an account other than ARS's identity owns. That record may hold a failed or interrupted sync, so it must not be removed: the check gives the `chown` that hands it over to ARS's identity. Which owner ARS sees for these files in its container on Docker Desktop is not tested. ARS can record a failure only once the sync has returned, and it can be killed before that, or while the sync hangs, although the kernel may have reported the failure to that process alone. ARS therefore marks each sync as under way in the runtime record before it starts it, with the boot ID and the file or directory it syncs (`sync_under_way`), and clears the mark once the sync succeeded, before it answers; a failure overwrites the mark of its sync. A sync that ARS cannot mark does not start, and one whose mark it cannot clear is not reported as done: each counts as a failed sync. An ARS that finds a mark of the current boot starts with its writes stopped, as after a failed sync, because the marked sync may have failed: it logs `ARS stopped writing: an earlier ARS process in this boot ended while a sync of its storage was under way (<path>), so ARS cannot tell whether that sync failed; reboot the host, then restart ARS`, and its health reports readiness `interrupted` instead of `stopped`. When a record of a failed sync is there too, ARS reports the failed sync. On SIGTERM, SIGINT or SIGHUP ARS takes no new request and lets those it has go on for `http.shutdown_timeout_seconds`; it then starts no other sync, not even one that already waits, and ends once the sync under way has ended. An orderly stop therefore leaves no mark of a sync, removes the run mark and then empties the runtime record to 4096 spaces, and a write whose sync no longer started gets no answer; with its writes stopped, the run mark and the runtime record stay as they are. An ARS started with SIGHUP ignored, as `nohup` does, keeps ignoring it. `nohup` does not protect an ARS that `scripts/02_start_ars.sh` starts: the Docker client passes the SIGHUP on, and ARS ends in order. An ARS that logs to a pipe nobody reads any more loses those log lines and goes on. Whatever stops ARS must wait longer than that timeout and one sync before it kills ARS; the bring-up scripts call `docker stop -t 60` for ARS and wait up to 60 s for ARS's launcher to end, because ARS makes four syncs when it starts and an orderly stop waits for the one under way, so on a slow disk one sync can take longer than the 10 s `docker stop` waits by default. After `docker rm -f` (with `docker stop` before it in `scripts/02_start_ars.sh` and `scripts/01_bringup.sh`), every start script (`scripts/02_start_ars.sh`, `scripts/03_start_egs.sh`, `scripts/04_start_ags.sh` and `scripts/05_start_es.sh`) and `scripts/01_bringup.sh` wait up to 30 s of elapsed time, including the time Docker calls take, looking several times a second, for the container with that name to be gone, because a container started with `--rm` stays in the way while Docker removes it once its program has ended; when it is still there after that time the start scripts print the container's name and `docker rm -f <name>` in one line and exit 1 before they start anything, while `scripts/01_bringup.sh down` prints the same line, goes on with the other services and exits 1, and prints on standard error that not all bring-up processes stopped. A failed `docker container inspect` is not taken for the container being gone alone: the scripts ask Docker once with `docker container ls -a` filtered to that exact name, and an answer without the container means it is gone, while no answer prints one line on standard error, `Docker did not answer, so it is not known whether the container <name> is gone; check that Docker is reachable and run the command again`: the start scripts go on and the `docker run` that follows fails by itself, while `scripts/01_bringup.sh down` goes on with the other services and exits 1. When there is no `docker` command at all, the scripts go on as before. An ARS killed while no sync is under way leaves no mark of a sync either. A kill during the overwrite can cut the record short; ARS then takes a record that begins with a run ID and a boot ID (or, from an earlier version, with a boot ID) as a mark of that boot, and leaves `(<path>)` out of the line. The mark is in the runtime record only, so it is lost with it, for example when systemd removes the runtime directory of an ARS that was killed. ARS therefore also leaves a run mark while it runs, the file `.ars-running` in `storage.root_dir`, which names the boot ID, the path of its runtime record (`runtime_record`) and the run ID that record carries (`id`). It writes and syncs that file at startup before it writes anything else into its storage, and does not start when it cannot; it removes the file when it ends in order, before it empties the runtime record, unless its writes are stopped. An ARS that finds a run mark of the current boot, but not the runtime record that the mark names, because the record is missing, empty, at another path, or does not carry the run ID the mark names (or carries none), cannot tell whether the earlier ARS was in a sync. A run mark without a run ID, as an earlier version left it, goes by the earlier rule, whatever the record holds. It starts with its writes stopped, reports readiness `interrupted` and logs `ARS stopped writing: an earlier ARS process in this boot did not end in order, and ARS does not have its runtime record <path>, so ARS cannot tell whether a sync of its storage failed; reboot the host, then restart ARS`. Nobody knows then which registration was being written, so this ARS serves every registration in the index. Where the runtime record that the mark names is there, it alone decides, so a kill while no sync is under way stops nothing. An empty run mark counts as none, because only a power loss leaves one. An ARS started while any of these records names the current boot keeps its writes stopped and serves reads, except the registration whose index write was under way when the sync failed or ARS was killed. A registration whose syncs had all ended before the kill is on the disk, and ARS serves it even if it was never answered. An ARS started after a reboot finds an earlier boot's ID in them, or a runtime record the reboot cleared, removes the marker files, puts its own run ID into the runtime record, puts its own run mark in the place of the old one and writes again, with no step from the operator. ARS believes what a marker file or a run mark says only when the file is a regular file, not a symbolic link, that belongs to root or to ARS's user and that group and others cannot write; any other keeps writes stopped until the operator has removed it. A failed or interrupted sync can leave on the disk a registration that ARS answered with `500` or never answered: once ARS renamed a new index into place, the sync of the index directory, or another write's sync before that one succeeded, can still fail, or ARS can be killed in it. Each record and each mark therefore also names the artifact digest of a registration whose index write was under way then (`failed_registration`), and an ARS started with its writes stopped serves the index without that registration and logs `ARS does not serve the registration of <digest>, which it did not answer with success before its writes stopped; publish it again once the host rebooted`. After a reboot ARS serves what the disk holds, that registration included when its index reached the disk: what a failed or interrupted sync did not write is unknown. The publisher, whom AGS answered `503`, publishes again; ARS answers that as registered when the registration that reached the disk has the same digests, and as a conflict (`409`) when it has others. Where ARS cannot read a boot ID in the kernel's form (a host without that file, such as macOS for an ARS that runs there directly), or a record names none, ARS cannot see a reboot: its log line then ends `reboot the host, then remove <files> and restart ARS`, and its writes stay stopped until the operator has removed the files it names, the run mark among them. For each record ARS could not write, it logs `ARS could not record its stopped writes in <file> (<error>); reboot the host before ARS restarts`, and it keeps its writes stopped while it runs. When it could write none of them, its run mark still stops an ARS restarted in the same boot, also when the record at the path it names is there, because a record another process filled does not carry the run ID the mark names. Without the run mark, the restarted ARS writes again, and serves the index it finds, and only a reboot before that restart prevents it. That also takes the runtime record being lost, its directory removed while the sync that fails is running, at the same time as both storage directories refusing their marker: once the record is lost, ARS cannot mark a sync, so none starts. The lock on the runtime record does not keep out an ARS that starts on the same storage with another runtime directory, or with a new one after the first was removed or replaced under a running ARS. Such an ARS finds the run mark of the one that runs and starts with its writes stopped; only two that start at the same moment can miss each other's, and the first to end then removes the other's. The run mark does not cover one case: an ARS with another `storage.root_dir` but the same `storage.index_file` finds no run mark. So give one `storage.root_dir`, one `storage.index_file` and one `storage.runtime_dir` to one ARS, reboot the host before you change one of them alone, and never remove or replace `storage.runtime_dir` while ARS runs. When an ARS ran since the host started, also reboot the host before an ARS starts with another `storage.runtime_dir` or without its runtime record: unless the earlier ARS ended in order and its writes were not stopped, the new one starts with its writes stopped. ARS and the storage check say so where they advise another directory. ARS opens a directory for reading to sync it, so it needs read permission on the index directory and on every directory under `storage.root_dir`; the bring-up storage check lists both. A directory ARS cannot open to sync it after a write, for example because it lost that permission or ARS ran out of file descriptors, counts as a failed sync, since what the write renamed into place may then not survive a crash.
- `HEAD /v1/blobs/{digest}` is an integrity check, not a mere presence check.
- `GET /v1/blobs/{digest}:bytes` and `GET /v1/blobs/{digest}:json` both re-read and re-verify blob integrity on the read path.
- `GET /v1/blobs/{digest}:json` additionally requires the blob bytes to be valid JSON.
- When a blob request (`HEAD /v1/blobs/{digest}`, `PUT /v1/blobs/{digest}`, `GET /v1/blobs/{digest}:bytes` or `GET /v1/blobs/{digest}:json`) is answered `500` because its blob store failed, ARS logs one `blob_store_failure` JSON event with the operation (`read`, `exists` or `upload`), the digest and the store's error, also for a damaged blob (`store.BlobCorruptError`). The answer to the caller stays the same, and the line carries no blob bytes and nothing from the request's headers. An answer that the store explains itself (a blob not found, a digest that is not valid or does not match the uploaded bytes, or a body larger than the limit) gets no new line (`.docs/system_overview/observability.md`, section 3).
- Artifact reads become visible only after successful registration, or, for a registration ARS answered with `500` after a failed sync or did not answer because it ended first, when its index reached the disk and ARS starts again; when that registration's own sync failed or was interrupted, only once ARS starts after a reboot of the host (the sync rule above).
- ARS serves the registered discovery record as the first-class artifact discoverability surface at `/v1/artifacts/{artifact_digest}/discovery`.
- ARS requires `discovery_digest` for artifact registration.
- `descriptor_digest` is optional secondary support data for descriptor and manifest reads.
- Descriptor/manifest/index/support tuples are compatibility/support or
  implementation-only surfaces unless explicitly migrated.
- ARS resolves `/evidence` reads through the registered discovery record and `/manifest` reads through the secondary descriptor support path when present, using the current descriptor `package.supporting[name=manifest]` reference.
- Registration validates every referenced digest by:
  - checking digest syntax
  - validating discovery structure and identity fields
  - reading the referenced blob through the storage layer
  - rejecting missing or corrupted blobs
  - requiring JSON validity for the discovery, evidence, and any secondary descriptor/manifest blobs the registration includes
- Registration is idempotent for the same discovery/descriptor tuple and a conflict for a different tuple under the same `artifact_digest`. ARS answers that conflict `409` with `error` `artifact already registered with different digests` (`ars/contract.ArtifactAlreadyRegisteredError`, the one definition AGS also reads) and the `artifact_digest`; its other registration `409` answers name a referenced blob that is missing, does not match its digest, or is not JSON.
- ARS read paths treat referenced blob corruption as a storage failure, not as valid discoverability.

### Ownership boundary

- ARS owns storage correctness, read integrity, and discoverability.
- ARS does not own signature verification, trust enforcement, or policy evaluation.

### Temporary compatibility edges

`Temporary compatibility edge`

- Descriptor read/support path (`GET /v1/artifacts/{artifact_digest}/descriptor`, optional `descriptor_digest`) is a system-visible compatibility edge retained so publication/support consumers can keep the current secondary descriptor read while the ARS discovery record stays canonical for runtime discoverability. Scope: support-only descriptor registration and reads, not ES hot-path admission or ES public grammar. Removal condition: replace only with a documented support-surface migration, deprecation path, or explicit versioning plan first. See `artifact_publication_storage.md` for the full Workstream B metadata.
- Manifest read/support path (`GET /v1/artifacts/{artifact_digest}/manifest` through descriptor `package.supporting[name=manifest]`) is a system-visible compatibility edge retained so current publication/support consumers can keep manifest reads without treating manifest as canonical runtime discoverability. Scope: secondary manifest support data only, not ES hot-path admission or ES public grammar. Removal condition: replace only with a documented support-surface or descriptor-layout migration, deprecation path, or explicit versioning plan first. See `artifact_publication_storage.md` for the full Workstream B metadata.

### Reopened seams

`Reopened redesign seam`

- The ARS registration and index model are explicitly reopened in `PLANS.md`.
- The current runtime-facing discovery record and secondary descriptor support shape are active, but must not be assumed long-term solely because ES currently consumes them.

## 7. ES Admission And Execution Contract

### Purpose

Compose startup-owned runtime-config references, ARS, and EGS into governed admission and one bounded execution submit path, then project lifecycle state from Nomad.

The authoritative Workstream C classification of ES public execution surfaces,
admission composition, scheduler handoff, runtime-package resolution,
retained-result ownership, runtime-profile handling, and compatibility edges
lives in `.docs/execution_lifecycle/es_execution_admission_model.md`.

### Current producers / consumers

- ES consumes:
  - the configured workload-zone Vault config reference
  - ARS discovery, artifact evidence, and payload/blob reads on the current
    hot path
  - ARS descriptor/manifest support data only as secondary
    publication/support detail, not as required ES admission inputs
  - EGS runtime-trust publication
  - Nomad job and allocation APIs

### Next milestone classification

`Current invariant`

Stable semantic contracts for the ES Admission And Runtime Boundary Realignment package:

- C0 is the docs and docs-contract-test gate for ES admission, prepare,
  submit, lifecycle projection, retained-result ownership, runtime-profile
  compatibility, runtime handoff, outcome evidence, runtime identity/workload
  credential handoff boundaries, and Control Plane compatibility. C0 makes no
  runtime implementation changes, and Workstream C implementation must not
  start until C0 docs and docs-contract tests pass.
- C2 is the tests/docs guardrail slice for submit and lifecycle projection. It
  keeps `POST /v1/executions:submit` as the ES-owned async execution handoff
  through Nomad, keeps the submit receipt bounded and free of Control Plane
  attempt/review/checkpoint/finalization/intervention, approval,
  hold/resume/reject, Temporal, or workflow grammar, keeps
  `lifecycle_projection.source=nomad` with an opaque same-run
  read-coordination `revision`, preserves status/logs/result/cancel and
  `control-plane-normal-shell/v1` compatibility, and does not redesign
  runtime behavior.
- C3 is the focused tests/docs guardrail slice for retained-result and
  `authority_handoff` boundaries. C3 is guardrail work, not runtime redesign.
  C3 pins that retained result bundles remain ES-owned opaque output artifacts
  and that CP may materialize, review, checkpoint, and finalize retained result
  contents semantically, but CP does not own the retained bundle as run-control
  state. Retained result references, paths, manifests, archives, `.out`
  copies, and materialized workspaces are evidence/projection or
  implementation detail, not orchestration authority.
  `GET /v1/executions/{run_id}/result` compatibility shape remains unchanged
  unless an explicit migration/versioning plan exists. `authority_handoff`
  remains bounded non-secret runtime handoff evidence only.
  `authority_handoff` never carries or implies live credentials, Vault tokens,
  Codex credentials, leases, approvals, operator authorization, CP workflow
  state, scheduler truth, or retained-result authority. Runtime identity/Vault
  handoff remains workload-side and non-secret; ES does not become a Vault
  token broker or Codex credential broker. `outcome_evidence` remains bounded
  evidence/projection; current labels remain compatibility surfaces.
  `control-plane-normal-shell/v1` and `execution_substrate.runtime_profile`
  compatibility remain preserved unless an explicit migration/versioning plan
  exists.
- C4 is the focused tests/docs guardrail slice for runtime identity and Vault
  handoff boundaries. C4 is guardrail work, not runtime redesign and not live
  helper execution. Runtime identity acquisition is workload-side or
  helper-mediated at runtime, not CP-owned and not IM-owned. ES may stage
  non-secret runtime identity and Vault configuration metadata, but ES must
  not mint, fetch, broker, parse, store, rotate, or validate Vault tokens. ES
  must not record or expose JWT-SVID bodies, SPIFFE JWTs, X.509 SVID bodies,
  private keys, API keys, proof secrets, root tokens, unseal keys, Vault client
  tokens, or secret payloads through public DTOs, lifecycle responses,
  retained-result metadata, summaries, logs, reports, `.out`, support bundles,
  or proof artifacts. `authority_handoff` may include non-secret
  credential-location and configuration metadata only. `authority_handoff`
  must not carry live credentials, leases, approvals, Vault tokens, Codex
  credentials, JWT-SVIDs, API keys, or scheduler truth. Workload-side Vault
  auth remains workload-side; Vault owns token, secret, and lease authority.
  SPIRE owns identity issuance and SVID material. ES must not expose raw SPIRE
  socket access to workloads as public ES grammar.
  `EXEC_WORKLOAD_IDENTITY_ENDPOINT` remains the workload-facing identity
  endpoint contract rather than raw SPIRE socket access. Runtime identity and
  Vault handoff evidence remains non-authoritative and redacted. CP may
  consume runtime identity/Vault handoff evidence, but CP does not own
  credential acquisition, Vault tokens, SPIRE identity issuance, or ES runtime
  handoff boundaries. IM and Maintenance Agent may report
  diagnostics/readiness/status, but do not own runtime identity or Vault
  authority. `control-plane-normal-shell/v1` and
  `execution_substrate.runtime_profile` compatibility remain preserved unless
  an explicit migration/versioning plan exists. Existing workload-auth Remote
  Alpha helpers remain bounded operator/support surfaces, not ES token
  brokerage or production Vault readiness.
- C5 is the focused tests/docs guardrail slice for current
  status/logs/result/cancel compatibility and non-authority posture. C5 is
  guardrail work, not runtime redesign, live proof, or remote validation.
  Status remains Nomad-backed lifecycle projection and evidence, not CP
  workflow truth or ES lifecycle-store truth. Logs remain a bounded current
  compatibility/evidence surface, not final log architecture, CP run-control
  truth, or scheduler authority. Result remains opaque ES-retained output
  delivery, not CP checkpoint, finalization, or review state. Cancel remains a
  bounded ES/Nomad cancellation handoff, not CP intervention authority,
  operator approval authority, or Temporal workflow truth. Status/cancel JSON
  envelopes and successful logs/result headers must exclude CP run-control
  grammar and live credential/security fields, while logs/result bodies remain
  payload/output surfaces under the existing compatibility contract and are
  not newly sanitized, interpreted, or promoted into authority.
- ES owns governed admission composition, submission handoff, Nomad-backed lifecycle projection, retained opaque result-bundle ownership, and runtime handoff boundary enforcement.
- ES owns the public admission model, prepare model, submit model,
  Nomad-backed lifecycle projection, retained opaque result bundles,
  runtime-profile compatibility, runtime-boundary handoff semantics, and
  bounded runtime identity/workload credential handoff boundaries.
- ES owns final admission policy for ES-bound executions. ES Admission Policy
  Layer v0 is a small local policy-evaluation seam in the shared
  `:prepare`/`:submit` admission path, not a CGS/EGS policy-language
  redesign, OPA/Rego surface, DSL, customer regex configuration, signed
  policy-bundle system, external policy service, or durable policy-decision
  store. The
  [Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)
  accepts three additions, each in its own change: Cedar rules that ES
  evaluates itself, rules that the owner signs and an ES-owned record of each
  admission decision, which may come while ES still decides by v0. None of
  them is implemented.
- ES does not own artifact publication, artifact storage, runtime-trust publication, scheduler state, Control Plane orchestration, checkpoint, review, finalization, Vault token brokerage, or Codex token brokerage.
- Control Plane owns orchestration, Temporal workflow state, review,
  checkpoint, finalization, intervention, and operator-facing control
  semantics. CP consumes accepted ES surfaces but does not define ES core
  contracts.
- IM readiness/profile/support-bundle/provenance artifacts remain
  evidence/projection/diagnostics only; they do not become ES or CP authority.
- Maintenance Agent summaries remain scheduler/notifier/local-evidence outputs
  only and do not define ES route semantics.
- Nomad remains authoritative for submitted execution lifecycle; ES exposes a bounded projection and must not synthesize a parallel lifecycle authority.
- ES status exposes a bounded `lifecycle_projection` read-coordination fact derived from Nomad observation. Its `revision` is an opaque same-run read-coordination token for status reads; callers may compare equality/change for the same run only. It is not parseable or orderable scheduler state, a scheduler ID, a write precondition, or an ES-owned lifecycle record. It is not a Control Plane workflow version or revision, result-reference id, or Nomad allocation id, and not proof of global freshness outside the documented same-run status read model.
- `lifecycle_projection` remains a Nomad-backed projection with `source=nomad`
  and an opaque read-coordination revision; it is not a Nomad scheduler id, ES
  lifecycle store, or write guard.
- ES lifecycle/status/result/log/cancel surfaces may expose additive `outcome_evidence` descriptors for evidence ES directly observed or retained: Nomad-backed status projection depth, accepted Nomad stop requests, Nomad task stdout, and opaque ES-retained result bundles. These descriptors are read-only evidence labels, not lifecycle ownership, scheduler identifiers, policy truth, credential truth, or write preconditions.
- `outcome_evidence` remains bounded evidence/projection; current labels are
  compatibility surfaces, not final scheduler/result/log/cancel vocabulary.
- Status/cancel JSON envelopes and successful logs/result headers must not
  expose Control Plane run-control grammar, Temporal workflow truth, operator
  approval authority, backend scheduler IDs as public authority, or live
  credential/security material. Logs and result bodies remain payload/output
  surfaces; their raw content is not an ES-owned authority source.
- ES submit/status expose a bounded `authority_handoff` read fact for submitted runs when ES can recover the submitted runtime handoff. It contains only non-secret facts ES selected or derived during admission/runtime handoff: runtime profile, workload identity endpoint handoff, workload-vault auth plan metadata, selected workload-zone Vault config digest, and bounded profile credential-location metadata. It is not live credential, lease, token-expiry, approval, scheduler-ID, or lifecycle-store state.
- `authority_handoff` remains bounded non-secret runtime handoff evidence; it
  never becomes a live credential, lease, approval, or scheduler truth.
- ES-retained result bundles are opaque output material. They are not logs wrappers, CP checkpoints, review decisions, finalization records, or ES-owned orchestration state.
- ES-retained result bundles remain opaque output artifacts owned by ES; CP
  may materialize, review, and finalize their contents semantically, but CP
  does not own the retained bundle as run-control state.
- The workload credential handoff is non-secret and workload-side: ES injects identity and credential-location metadata, while the workload uses the discovered endpoint and workload-Vault metadata to acquire material itself.
- Runtime identity and workload credential handoff remain non-secret and
  workload-side; ES must not become a Vault token broker or Codex credential
  broker.
- Caller identity and narrow configured SPIFFE allowlist authorization remain required on the governed execution path.

`Temporary compatibility edge`

Compatibility edges to preserve during the next package unless a coordinated migration/versioning note says otherwise:

- current CP compatibility for AGS publish plus ES prepare, submit, status, logs, result, and cancel
- `GET /v1/executions:contract` as a narrow read-only producer compatibility declaration for the current governed-execution contract and mandatory outcome-evidence surfaces
- `GET /v1/executions:contract` remains a narrow producer compatibility
  declaration, not health, submit readiness, run authority, or a general
  capability registry.
- `POST /v1/executions:prepare` as an active bounded preflight surface
- `POST /v1/executions:prepare` remains bounded preflight and creates no run
  object or scheduler handoff.
- `POST /v1/executions:submit` remains the MVP execution handoff surface:
  async, bounded receipt, and Nomad submission through ES.
- `invocation.annotations["execution_substrate.runtime_profile"]` and the bounded `control-plane-normal-shell/v1` profile
- `control-plane-normal-shell/v1` and `execution_substrate.runtime_profile`
  compatibility remain preserved unless an explicit migration/versioning plan
  exists.
- `/execution/staged`, `/execution/run`, `/execution/run/result`, and current runtime-identity path conventions
- the exact `authority_handoff` field names, evidence-source labels, and current workload-visible env/path vocabulary while the request, runtime-profile, and runtime-identity seams remain reopened
- the additive `outcome_evidence` JSON field and successful logs/result evidence headers while the status/result/log/cancel descriptor vocabulary remains bounded to the current Nomad/retained-result slice
- retained `application/gzip` result bundles keyed by public `run_id`

`Observed current contract`

Implementation details and current slice constraints must not be promoted into stable cross-service semantics merely because they appear in code, helpers, or CP proof harnesses:

- host staging roots, bind-mount source paths, local proof workspaces, guest scratch, and generated helper artifacts
- internal Nomad job IDs such as `exec-<run_id>`
- single-allocation projection, stdout-only log retrieval, one task named `task`, async-only submit, and no-retry/no-reschedule behavior
- proof-only Codex shim behavior and supported-local proof bootstrap details
- shell helpers and examples as client contracts

### Public surface

`Observed current contract`

- `POST /v1/executions:prepare`
- `GET /v1/executions:contract`
- `POST /v1/executions:submit`
- `GET /v1/executions/{run_id}/status`
- `GET /v1/executions/{run_id}/logs`
- `GET /v1/executions/{run_id}/result`
- `POST /v1/executions/{run_id}:cancel`

### Current integration-facing note

`Observed current contract`

- The current programmatic governed-execution surface is the HTTPS API boundary, not the shell helpers:
  - `POST /v1/artifacts:publish` through AGS
  - the ES execution, retained-result, and lifecycle endpoints above
- `scripts/20_publish.sh`, `scripts/30_prepare.sh`, `scripts/40_submit.sh`, `scripts/50_lifecycle.sh`, and `scripts/60_execute_loop.sh` are operator/proof helpers over those APIs; they are not a separate client contract.
- Host staging paths, current bind-mount sources, and the helper-private SPIRE source attachment are ES/operator deployment implementation details, not part of the client-facing execution contract.
- A future infra manager may satisfy those internal attachment needs with named volumes or other managed attachment semantics without changing the current HTTPS API, `run_id` lifecycle lookup contract, or workload-visible endpoint discovery contract.
- The current client-authorization shape is still operator-centric:
  - AGS publish and ES execution/lifecycle authorization now come from configured SPIFFE path-prefix allowlists
  - the default example configs still keep those allowlists operator-only:
    - `spiffe://execution.internal/operator/local`
  - `.docs/system_overview/configuration.md`, section "Callers the repository's configs allow", lists every repo-owned config, script and runbook that adds a caller to the AGS and ES allowlists, and the callers each adds
  - the first repo-owned non-operator governed-execution caller activation path is Control Plane at:
    - `spiffe://execution.internal/service/control-plane`
  - the current prefix-based allowlist model is sufficient for that activation when configured narrowly with `service/control-plane`; a broad `service/` allowlist is not required
  - the current repo-owned activation path for that caller is the direct API example at `.examples/control_plane_static_script/run.sh`, paired with `.examples/config/ags.operator_and_control_plane.json` and `.examples/config/es.operator_and_control_plane.json`
  - the current governed sequencing for that caller is producer contract compatibility check, AGS publish, ES `:prepare`, ES `:submit`, and then status/logs/result/cancel only for submitted runs
  - the current direct API helper remains a lower-level compatibility helper: it still performs publish and submit directly by default, and submit reuses ES admission internally. The helper does not define CP policy ownership and does not imply submit can bypass prepare/admission.
  - when that direct API example waits for terminal status outside explicit cancel mode, it now fails fast if ES reports a terminal nonzero workload exit instead of printing a false success marker
  - the supported-local guest path on the Mac VM, which is no longer an ES host, was the grounded positive verification path for that bounded `logs` step
  - `es/app/control_plane_integration_path_test.go` remains the repo-owned verification layer for that same direct API path, including disallowed-caller failures, while staying bounded to publish, submit, status, and cancel coverage in the host-local harness
  - the focused AGS/ES app integration harness still exists as verification for that path, but it is no longer the only repo-owned activation surface

Current prepare request shape:

- `schema_version`
- `invocation`
- `mode`
- `timeout_seconds`
- `resources`

Current invocation shape:

- `schema_version`
- `artifact_digest`
- `derivation_spec_digest`
- `output_id`
- `argv`
- `env`
- `mounts`
- `annotations`

The invocation strings that ES places in the Nomad job (`output_id`, each
`argv` element, each `env` key and value, and each mount `target_path`) must
not contain `${`, `%{` or a NUL byte, which Nomad would not pass to the
workload as written. Each `argv` element and each mount `target_path` must
also be in Unicode Normalization Form C, hold only code points assigned in
the Unicode version of ES's normalization tables and not begin with a byte
order mark, because Nomad's client would pass it on in another form
(`.docs/execution_lifecycle/contracts.md`). Each `argv` element, and each `env`
key with its equals sign and value, is at most 131,071 bytes, the most Linux
starts a program with.

Current runtime-profile annotation:

- `execution_substrate.runtime_profile`
  - omitted or empty: the current default `static-script` runtime behavior
  - `control-plane-normal-shell/v1`: opt in to the bounded Control Plane normal-shell runtime profile
  - `agent/v1`: opt in to the agent runtime profile

Current lifecycle lookup policy:

- `run_id` must match `run-[0-9a-f]{16}`
- ES owns one explicit internal execution-locator policy for lifecycle lookup
- the current locator resolves `nomad_job_id = exec-<run_id>`

Current successful response shapes:

- `:contract`
  - `schema_version`
  - `service`
  - `governed_execution`
    - `contract`
    - `enabled`
    - optional `disabled_reason`
    - `runtime_profiles`
    - `outcome_evidence`
  - `non_authority`
- `:prepare`
  - `success`
- `:submit`
  - `success`
  - `submitted`
  - `run_id`
  - `status`
  - `authority_handoff`
- `status`
  - `success`
  - `run_id`
  - `status`
  - `lifecycle_projection`
    - `source`
    - `revision`
  - `outcome_evidence`
  - optional `authority_handoff`
  - optional `exit_code`
  - `terminal`
- `cancel`
  - `success`
  - `run_id`
  - `status`
  - `outcome_evidence`

### Current invariants

`Current invariant`

- ES requires authenticated SPIFFE caller identity and rejects bootstrap-PKI callers under the caller authentication contract in section 3A.
- ES authorizes execution and lifecycle callers by configured SPIFFE path prefixes from `authorization.allowed_spiffe_path_prefixes`.
- ES prefix matching is exact-or-subpath: the authenticated caller path must
  equal a configured prefix or start with that prefix followed by `/`.
- ES startup config validation rejects broad or malformed prefixes under the
  allowlist-prefix rule in section 3A, which ARS and AGS share. Accepted
  prefixes are relative SPIFFE path prefixes with at least two non-empty path
  segments, no leading or trailing slash, no `.` or `..` segment, and no
  first segment `workload` in any letter case, and every segment uses only
  `A-Z`, `a-z`, `0-9`, `.`, `-`, and `_`. A single-segment prefix such as
  `service` or `operator` is invalid, and so is a workload prefix such as
  `workload/codex-agent`.
- `GET /v1/executions:contract` uses that same caller authorization and returns only non-secret, non-run-specific producer compatibility metadata.
- The default example configs keep that ES caller allowlist operator-only:
  - `spiffe://execution.internal/operator/local`
- `.docs/system_overview/configuration.md`, section "Callers the repository's configs allow", lists every repo-owned config, script and runbook that adds a caller to the AGS and ES allowlists, and the callers each adds
- The first repo-owned non-operator ES caller activation path is Control Plane at:
  - `spiffe://execution.internal/service/control-plane`
- `:prepare` validates request shape, fetches the artifact discovery record from ARS, follows that record to aggregate evidence and payload references, verifies the evidence record with `internal/contracts/evidence`, enforces the current EGS runtime-trust payload against the evidence signer key, reads the configured workload-zone Vault blob from ARS through `internal/contracts/runtimeconfig`, derives the bounded workload-vault handoff directly from that runtime config plus ES `workload_vault_auth.default_mode` and optional Vault CA trust material, and returns bounded preflight success only.
- `:prepare` evaluates ES Admission Policy Layer v0 before success. When an
  enabled ES admission policy requires payload inspection, `:prepare` may read
  bounded static-script payload text through the explicit ARS payload digest
  already discovered and cross-checked by ES admission.
- ES must consume artifacts through a designed discoverability surface, not by
  inheriting ARS support tuple grammar as ES public grammar.
- `:prepare` and `:submit` make ES the current runtime-config consumer and
  lookup orchestrator only. Runtime-config semantics live in
  `internal/contracts/runtimeconfig`, ARS owns blob read by digest, and no
  ACS lookup hop exists on this path.
- ES startup-config placement of the workload-zone Vault config ref is
  compatibility/config residue on a reopened Workstream E ownership seam, even
  though startup validation must still guarantee the typed ref exists before ES
  serves governed execution traffic.
- `:prepare` does not create run IDs, scheduler metadata, durable execution state, or public composition detail.
- ES verifies and consumes these current ARS artifact surfaces:
  - artifact discovery record at `/v1/artifacts/{artifact_digest}/discovery`
  - aggregate evidence blob referenced by that discovery record
  - payload bytes at `/v1/blobs/{payload_digest}:bytes`
- ES admits only evidence in claims schema `v2` (section 3). Evidence in the retired claims schema `v1` is refused at `:prepare` and `:submit` with HTTP 403 and code `artifact_evidence_invalid`, whose message says that the publisher must publish the artifact again and the request must name the new artifact digest.
- ES currently interprets EGS `runtime_trust.signer_policy.allowed_signers` as artifact publication evidence signer key IDs.
- ES verifies and enforces only the signed EGS runtime-trust payload and does not surface EGS publication metadata in `:prepare` results.
- `:submit` reuses the full `:prepare` path first.
- `:submit` cannot bypass the ES Admission Policy Layer v0 path used by
  `:prepare`; policy denial happens before run ID creation, payload staging,
  and Nomad submission.
- `:submit` is async-only in the current execution slice.
- `:submit` currently supports only:
  - `static-script` artifacts
  - Docker target platform when a target platform is present
  - no required runtime capabilities
- The bounded `control-plane-normal-shell/v1` runtime profile is an explicit prepare/submit-time opt-in using `invocation.annotations["execution_substrate.runtime_profile"]`.
- The `control-plane-normal-shell/v1` profile:
  - still requires a `static-script` artifact and Docker target platform
  - requires `network_access=true`
  - requires explicit ES config under `execution.runtime_profiles.control_plane_normal_shell`
  - uses the configured profile image instead of `execution.base_image`
  - keeps any profile-image tool contents, supported-local image checks, and proof-only shims outside the ES public execution contract; those remain current-slice runtime support and proof scaffolding only
  - for the repo-owned supported-local runtime surface, requires the configured local profile image to remain available across repeated client runs by disabling Nomad Docker image cleanup in the supported single-node Nomad baseline and by refusing submit-ready when that guardrail is absent
  - injects `EXEC_CODEX_CLI_PATH`, `EXEC_CODEX_CREDENTIAL_SOURCE`, `EXEC_CODEX_CREDENTIAL_VAULT_SECRET_PATH`, and `EXEC_CODEX_CREDENTIAL_VAULT_SECRET_FIELD` as non-secret runtime metadata
  - relies on the existing `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, `VAULT_ADDR`, `EXEC_WORKLOAD_VAULT_AUTH_*`, and workload-zone Vault CA trust handoff for workload-side Vault login and credential-material reads
- ES does not read the configured Codex credential secret, return it through an API, or broker Vault or Codex tokens for this profile.
- Successful submit returns the bounded `authority_handoff` read fact assembled from the same selected runtime profile, runtime identity handoff, workload-vault plan, workload-zone Vault config reference, and profile credential-location metadata ES hands to the submitted runtime.
- `authority_handoff.runtime_config_refs` is non-secret handoff evidence only,
  not runtime-config authority or live credential truth.
- Status returns `authority_handoff` when ES can recover those non-secret facts from the submitted runtime spec. This recovery does not create a run store and does not expose Nomad job IDs, allocation IDs, or task-state detail.
- The supported-local proof image may realize the configured Codex CLI path with a deterministic proof-only shim. That proves the ES runtime contract for the CP normal-shell path without claiming real upstream Codex service behavior.
- The producer contract declaration lets clients verify before submission that this ES instance declares `governed-execution-producer/v1`, whether submit is enabled, whether `control-plane-normal-shell/v1` is enabled in config, and that status/cancel JSON plus successful logs/result responses require the current outcome-evidence carriers.
- The current producer declaration disabled-reason vocabulary distinguishes absent submit configuration with `submit_not_configured` from a configured producer whose optional runtime profile is off with `profile_not_enabled` on that profile entry.
- The current producer declaration `non_authority` classifications include `not_run_existence_proof` so clients do not mistake static compatibility metadata for live lifecycle observation.
- The producer contract declaration is not service health, submit readiness, artifact-specific admission proof, run authority, lifecycle truth, credential truth, policy truth, lifecycle write coordination, or scheduler API.
- ES must not absorb CP attempt/review/checkpoint/finalization semantics.
- ES must not become a Vault token broker, Codex credential broker, IM
  readiness authority, CP run-control authority, or maintenance-agent
  authority.
- Generated evidence, `.out`, reports, traces, logs, summaries, support
  bundles, retained bundles, proof artifacts, and maintenance summaries remain
  non-authoritative evidence/projection.
- `:submit` is the primary public execution handoff in the current slice and its successful receipt is centered on `run_id`, not backend-specific scheduler IDs.
- ES currently fetches payload bytes via the explicit payload reference carried in the ARS discovery record and cross-checks that reference against aggregate evidence.
- ES now localizes submit-time payload staging, mount staging, and runtime-ready package assembly behind one internal execution-package layout rather than letting that contract drift across submit, mount, and handoff helpers.
- ES reserves `/execution/run/result` as the current bounded workload-authored terminal result directory for the `static-script` slice, then stores non-empty terminal result contents as an opaque tar.gz bundle under `execution.results_root_dir`.
- ES serves retained opaque result bundles without interpreting checkpoint, review, finalization, or other Control Plane state semantics from their contents. The current result route is not a logs wrapper, checkpoint API, or Control Plane state surface.
- ES result retention is independent of staging retention. Publication success,
  absence, conflict, or failure never authorizes staging mutation. The current
  paired-root and authenticated final/record eligibility rules are owned by
  `.docs/execution_lifecycle/contracts.md`. Pair proof is a prerequisite for
  permitted result operations, not existing-object repair or deletion authority.
  New unpublished result objects may receive initial owner/mode; existing
  directories, finals, and normalization evidence are checked without repair or
  adoption. Uncertain leaves and startup probe fixtures remain retained; no
  whole-root reclamation authority is selected.
- B2 preserves every public route, HTTP status, existing error code, DTO shape,
  field name, precedence rule, and successful response while replacing only
  selected operational-cause text. The exact fixed messages are
  `workload-zone vault configuration is invalid`,
  `derive execution host context failed`,
  `stage workload vault trust material failed`,
  `derive execution platform state owner failed`, and
  `execution submission failed`. Public errors remain
  `{success:false,error:<safe message>,code:<existing code>}`; no cause or
  diagnostic field is added.
- The three governed result-retention failures use only
  `es result retention failed run_id=%s` and the validated public run ID. This
  is a finite call-site contract, not process-wide log noninterference.
- Nomad Submit registration and projected-allocation list JSON are limited to
  256 KiB and exactly one compatible JSON document. Unknown provider fields remain accepted. Known oversized bodies are refused before
  reading, unknown/chunked bodies use a limit-plus-one read, exact equality is
  accepted, and non-success bodies are not consumed as diagnostics.
- Nomad job lookup remains explicitly unbounded but one-document because the
  job summary echoes `Task.Env` and the rest of the job, and no rule bounds
  that echo: caller-environment aggregates are bounded by the 256 KiB
  `:prepare` and `:submit` request body, but the echo also carries ES's own
  job fields and environment entries. Successful authenticated public Logs
  are opaque workload output of at most 64 MiB, the bytes Nomad holds. ES
  refuses a longer log with `409 logs_too_large` and an incomplete one with
  `409 logs_incomplete`, unless the request has `allow_incomplete=true`
  (`.docs/execution_lifecycle/contracts.md`, section 8). ES selects no
  universal control-response size policy.
- `preparedAdmission` is a private fixed-redacted aggregate under ordinary
  formatting and formatted standard-library logging and remains `{}` under
  ordinary JSON. This bounded structural defense does not cover reflection,
  `unsafe`, malicious same-package code, arbitrary serializers, secure erasure,
  or authorize logging the aggregate.
- The complete `control-plane-normal-shell/v1` direct literal submitted-job and
  authority-handoff golden is ES profile-coverage evidence only. It is
  source-distinct from the B1 default golden and is neither current CP request
  bytes nor CP authority over ES semantics.
- B2's finite assurance is source-bounded and reviewable, not a general
  analyzer. Reliable keyed-submit runtime remains unwired, and native Linux
  runtime validation of the combined candidate remains pending.
- Runtime network mode is derived from signed execution access claims of
  admitted runs:
  - `network_access=false -> network_mode=none`
  - `network_access=true -> network_mode=bridge`
  A run that requests the network is admitted only with an owner grant in ES
  configuration that names its publisher and its ES caller and grants an
  egress lane, and is otherwise refused with
  `network_access_not_granted` (`.docs/execution_lifecycle/contracts.md`,
  section 5B). The only lane, `unrestricted`, is this `bridge` mapping. From
  WI-4, a granted run joins its egress lane's network instead of `bridge`.
- Caller runtime mounts are currently limited to governed artifact-backed mounts that are:
  - read-only
  - absolute
  - already cleaned
  - under `/execution/mounts`
  - at a target path of at most 1,024 bytes, in names of at most 255 bytes
  - non-overlapping
  - at a target path the artifact declares in its signed `mount_targets`; an artifact that declares none admits no caller mount
- Caller environment keys are limited to portable names that the artifact declares in its signed `environment_variables` and that ES does not reserve; an empty list admits none (`.docs/execution_lifecycle/contracts.md`, section 5).
- Each runtime mount artifact is revalidated through ARS and runtime-trust enforcement before staging.
- All mounts of a request together hold at most 4,096 files and folders, and a path in a mount archive has at most 64 names of at most 255 bytes (`.docs/execution_lifecycle/contracts.md`, "Tranche A resource and filesystem custody contract").
- Once ES exclusively creates `execution.staging_root_dir/<run_id>/`, every
  post-claim outcome retains that visible root: failed or partial Submit,
  ambiguous or accepted registration, terminal success or failure,
  cancellation, loss, unknown evidence, and every result-publication outcome.
- An ordinary Submit does not adopt or reopen a run root. Only the private
  keyed handoff, which has no production caller, completes the root that a
  stopped attempt at the same run left
  ([Operational Handoff](../execution_lifecycle/reliable_submit_operational_handoff.md)
  section 5). ES does not quarantine, scan, or recursively delete a run
  root. Automatic whole-root reclamation is not implemented; governed staging
  reclamation is an ES-owned reopened seam.
- If Submit never successfully claims a run root, there is no claimed run tree
  for Submit to reclaim; startup root provisioning and capability probes are
  separate effects.
- After successful exclusive claim, the isolated candidate retains
  `execution.staging_root_dir/<run_id>/` on materialization error, Nomad
  registration failure or ambiguity, terminal success/failure/cancel/loss, and
  result-publication failure. Closing held descriptors does not delete it.
- Authenticated result capture is separate from retained staging. Retention
  increases disk use and sensitive-material residence; no TTL, garbage
  collector, operator deletion authority, or reclamation policy is selected.
- Lifecycle is Nomad-backed only:
  - ES does not persist run state
  - ES resolves status, logs, result readiness when no retained bundle exists, and cancel through Nomad
  - ES answers status, logs, result and cancel only for the run's submitter, the caller that submitted it; any other caller gets the `execution_not_found` answer of a run that does not exist. The submitter is recorded in the Nomad job's meta and in the retained-result record, not in an ES run store (`.docs/execution_lifecycle/contracts.md` section 4, run submitter)
  - ES derives the minimal public lifecycle `status` value from Nomad-backed state as `submitted`, `running`, or `terminal`
  - ES includes `lifecycle_projection.source = "nomad"` and an opaque `lifecycle_projection.revision` in status responses so consumers can compare status observations without inferring Nomad IDs or ES-owned run persistence
  - ES includes additive `outcome_evidence` on status and cancel JSON responses and successful logs/result headers to label the bounded observation or retained output source without exposing scheduler IDs, staging paths, or payload contents
  - ES may include `authority_handoff` in status from submitted runtime handoff metadata/environment, but that fact remains read-only runtime handoff evidence and is not lifecycle state
  - logs are stdout-only for task `task`
  - result bundles are retained opaque output artifacts keyed by `run_id`, not lifecycle-state records
  - ES uses one explicit projected-allocation policy, and a run is `terminal` only once its job is `dead` and every one of its allocations has ended: an allocation that Nomad reports `lost`, or whose task it lost sight of, has not, and an exit code `0` counts only when the runtime supervisor recorded it (`.docs/execution_lifecycle/contracts.md` section 12)
  - a run's workload starts at most once, also when Nomad starts the run's container again, and not later than an hour after ES admitted the run (`.docs/execution_lifecycle/contracts.md` section 12A)

### Ownership boundary

- ES owns request validation, cross-service composition, Nomad submission, and Nomad-backed lifecycle projection.
- ES owns retained opaque terminal result bundles for the current bounded slice.
- ES does not own:
  - trust policy
  - artifact publication
  - storage semantics
  - scheduler state
  - durable lifecycle state
  - Control Plane orchestration, checkpoint, review, or terminal decision semantics

### Temporary compatibility edges

`Temporary compatibility edge`

- `POST /v1/executions:prepare` is an active milestone surface, not a declared long-term public execution API.
- `GET /v1/executions:contract` is a current compatibility-gate declaration for CP/IM consumers; it is not a broad capability registry or replacement for readiness checks.
- The current container path conventions under `/execution/...` and the current runtime environment variable names are active today, but should not be treated as permanent by default.
- The current `/execution/run/result` convention and retained tar.gz bundle shape are active for the bounded terminal-result slice, but should not be treated as a general runtime-output platform by default.
- The current `GET /v1/executions/{run_id}/result` route, public `run_id` lookup, and retained `application/gzip` bundle retrieval shape are the active CP-consumed compatibility path for the bounded terminal-result slice.
- The current internal execution-locator policy (`run_id -> exec-<run_id>`) and projected-allocation model are current slice mechanics, not a general scheduler abstraction.
- The current `authority_handoff` JSON field layout, evidence-source labels, and current endpoint/path/env names are compatibility-heavy read vocabulary on reopened request/runtime-identity seams.
- The current `outcome_evidence` JSON field layout, successful logs/result evidence headers, and observation labels are current-slice read vocabulary, not durable scheduler, log, result, or cancellation architecture.
- `control-plane-normal-shell/v1` is a bounded compatibility-heavy runtime contract for one CP-owned normal-shell attempt path. It should not be generalized into an arbitrary image/toolchain marketplace or used to absorb CP orchestration semantics into ES.

### Reopened seams

`Reopened redesign seam`

- The ES public request model is explicitly reopened in `PLANS.md`.
- The current prepare/submit split, payload-resolution path, runtime mount model, and scheduler handoff shape are live today but not treated as settled architecture.
- Whether runtime profiles remain annotation-selected overlays or become part of a later re-derived ES admission model remains reopened.
- The long-term ES admission policy model is explicitly reopened in `PLANS.md` (Workstream D).

## 8. EGS Policy Contract

### Purpose

Publish the signed runtime-trust payload that ES enforces at admission time for
signer/artifact trust only.

### Current producers / consumers

- `EGS` publishes the runtime-trust payload plus separate publication metadata.
- Current allowed callers are:
  - `spiffe://execution.internal/service/execution`
  - `spiffe://execution.internal/operator/local`
- `ES` is the current runtime consumer.

### Public surface

`Observed current contract`

- `GET /v1/trust-model`

Current response shape:

- `runtime_trust`
- `algorithm`
- `key_id`
- `payload_digest`
- `signature`
- `publication`

Current `runtime_trust` payload shape:

- `signer_policy.allowed_signers`
- `signer_policy.revoked_signers`
- `artifact_policy.revoked_artifacts`

Current `publication` metadata shape:

- `version`
- `update_revision`

`Bounded slice rule`

- `GET /v2/trust-model?nonce=<nonce>`

The v2 trust model route is a separately versioned surface beside the
unchanged v1 route. Its `v2` is the version of the trust-model resource. It
is not the EGS v2 of the Workstream D governance design, and it leaves with
the v1 route (below). Its response shape:

- `trust_model`
- `algorithm`
- `key_id`
- `signature`

Its signed `trust_model` shape:

- `format`: exactly `execution-substrate.egs-trust-model/v2`
- `nonce`: the nonce of the request, echoed
- `runtime_trust`: the same signer and artifact lists as the v1 payload
- `sequence`: EGS's `publication.update_revision`, from 1 to 2^53-1

### v2 trust model rules

`Bounded slice rule`

- The nonce is 32 random bytes in unpadded base64url, 43 characters, in its
  one canonical spelling. ES draws a new one for each request. EGS answers 400
  unless the raw query is exactly `nonce=` and the nonce, compared before
  anything decodes it: an escaped character, an empty or second parameter
  and a repeated nonce are refused.
- EGS authorizes the v2 route exactly as it authorizes
  `GET /v1/trust-model`, signs with the same key, and builds the answer
  from the same configuration at each request.
- Its canonical bytes are compact JSON with the keys `format`, `nonce`,
  `runtime_trust` and `sequence` in that order, where `runtime_trust` is
  byte for byte the v1 payload's canonical bytes. EGS signs the statement of
  the kind `trust-model` about them (section 3, "Signed statements").
- The sequenced trust bytes of a v2 trust model are its canonical bytes without
  the `nonce` key. Two answers of the same lists at the same sequence have
  equal sequenced trust bytes, whatever nonce they answer.
- ES refuses a v2 trust model whose format differs, whose nonce is not the
  one it sent, whose sequence is out of range, whose lists the v1 payload
  rules refuse, or whose signature does not verify under
  `verification.trust_model`.
  Decoding is strict: an unknown field is refused.
- ES reads the trust model on the v2 route only, never on the v1 route. It
  asks when it starts, and does not start without a trust model it verifies.
  It asks again for each admission: each Prepare, each Submit and the
  resolution of each keyed handoff delivery decide under the answer to their
  own request, so a change of the lists reaches the next admission without an
  ES restart. Each Submit asks a second time after it has staged the run and
  immediately before it sends the job to Nomad, and judges the artifact and
  every mount again under that answer: a revocation that EGS serves while a
  Submit is under way refuses it with the code the first read would have
  given, and an answer ES refuses there refuses it with 503
  `trust_model_unavailable`; either way ES registers no job with Nomad.
  `GET /health` asks the same way and reports the trust model loaded only
  when an admission would have accepted the answer.
- Trust floor: ES keeps its trust floor in its installation database
  (`.docs/system_overview/configuration.md`, ES, "state"): the highest
  sequence it has seen, with the digest of the lists it saw under it. Every
  trust read of ES is judged against the floor: the read at startup, each
  Prepare, both reads of each Submit, each `GET /health`, and the keyed
  handoff's reads. An answer under a lower sequence is refused. An answer
  under the floor's sequence must carry the floor's lists, and a floor that
  names no lists, as `es state init` and `es state restore` leave it,
  accepts no answer under its own sequence. An answer under a higher
  sequence is stored as the new floor, with its lists, before anything uses
  it; when the write fails, or its outcome is unknown, the answer is refused
  and ES reads the stored floor again before it judges the next answer.
  After an unknown outcome the floor read again may not be on the disk, so
  until a higher sequence is stored ES accepts no answer under that floor's
  own sequence. The floor ES reads at startup is in the same state until
  ES has written it again: each start writes it again before it trusts it,
  and a start whose write fails accepts no answer under the floor's own
  sequence either. ES does not start under trust older than its floor, so neither a running nor
  a restarted ES goes back to older trust. Each admission decides under the
  lists of its own answer; startup and the keyed handoff's view keep the
  lists they accepted.
  When EGS does not answer, or its answer breaks a rule of this section, the
  admission is refused with 503 `trust_model_unavailable` and ES logs the
  reason on one line. ES has no fallback, neither the v1 route nor lists it
  accepted earlier. ES waits for the trust model of each Prepare, each Submit
  and each `GET /health` at most
  `dependencies.execution_governance.timeout_seconds` or four fifths of
  `http.write_timeout_seconds`, whichever is shorter, at each of a Submit's
  two reads. A hung EGS therefore holds each Prepare and Submit for that wait
  (4 s with 5 s for both) before it is refused, and a slow EGS adds its delay
  to each Prepare and twice to each Submit. The write timeout runs from the
  moment ES has read the request headers, so a caller that sends its whole
  request at once receives the 503 of a hung first read, or `GET /health` its
  answer, before the write timeout closes the connection. A caller of Prepare
  whose request body arrives later than the write timeout minus that wait
  after its headers (1 s with 5 s for both), and within the read timeout, gets
  no answer while EGS hangs. A Submit as a whole ends at four fifths of the
  write timeout after its headers
  (`.docs/execution_lifecycle/contracts.md`, section 6), which ends either of
  its reads sooner, so its caller gets the 503 also after a late body and in a
  hung second read; ES has then sent Nomad no job. A Submit whose body arrives
  only after that end asks EGS nothing and answers `500` `submission_failed`.
  The keyed handoff's own trust reads, the confirmation of a delivery and the
  read that creates its admission view, wait for the EGS timeout only; that
  path has no caller yet.
- Limits of this rule: the floor holds only while the installation database
  holds it. A database restored from a copy holds the floor of that copy,
  and a new one starts from the floor it is given, so after a loss or a
  restore the operator runs `es state restore` with the highest
  `publication.update_revision` from a record kept off the host
  (`.docs/system_overview/configuration.md`, ES, "state"). The database is
  the whole of `state.dir`: ES writes each floor into `es-state.sqlite3`,
  and syncs it (on macOS with `F_FULLFSYNC`), before it uses it, a crash can
  leave a write that only the `es-state.sqlite3-journal` beside it undoes,
  and ES refuses a folder that someone other than root or its own user could
  replace, through the folder or any folder above it; for ES in a container,
  `scripts/05_start_es.sh` checks the host's folders before every start. One
  ES at a time writes the database, under a lock that holds only among one
  kernel's processes, so `state.dir` must be on storage that only ES's host
  writes and that no sync tool copies. To tell local storage from shared
  storage, ES checks only the type of file system, of `state.dir` and of
  each database file, and accepts only ext4, xfs, btrfs and tmpfs, and APFS
  on macOS: that refuses the common shared file systems, but not a disk that
  two hosts mount at once or a folder that a sync tool copies between hosts,
  which the operator must not use.
  And a revocation stops no run that ES admitted before it. A Submit whose
  second read the old EGS answered before its restart can still send its
  job to Nomad until the EGS timeout plus `nomad.timeout_seconds` (together at most 60 s) after that
  restart, and Nomad can record the job after ES has stopped waiting, for as
  long as Nomad was slow or did not answer, with no limit of its own. So the
  revocation runbook waits two minutes after EGS's restart before it lists
  the runs to cancel, and lists them again after Nomad was slow, restarted or
  did not answer. ES's private reliable-submit path
  (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`,
  "Admission content, digest, token and view" and "Freshness") also reads the
  v2 route, and keeps the sequence of the trust it admits under as a durable
  floor.
- The sequence orders publications; it is not trust-contract, schema or API
  versioning. The operator raises `publication.update_revision` by one with
  every change of `runtime_trust` (`.docs/system_overview/configuration.md`).
- Removal condition: the v2 route is part of EGS's current trust
  publication, signed with the key ES verifies under
  `verification.trust_model`. It leaves with the v1 route when a versioned
  Workstream D contract replaces that publication.

### Current invariants

`Current invariant`

- EGS authenticates `GET /v1/trust-model` callers under the caller authentication contract in section 3A, then accepts exactly the caller paths `service/execution` and `operator/local`.
- EGS signs the canonical runtime-trust payload, through the statement of the kind `runtime-trust` about it (section 3, "Signed statements"), not artifact facts.
- The signed `runtime_trust` payload is intentionally limited to signer and
  artifact trust policy. It does not carry authorization decisions, runtime
  auth-plan material, or ES runtime handoff facts.
- D1b does not expand this EGS surface. EGS remains signer/artifact
  runtime-trust publication plus separate EGS-owned publication metadata only.
- D1c is design-only and docs/tests-only. It does not implement EGS v2 or
  change the current `GET /v1/trust-model` route, wrapper, signed
  `runtime_trust` payload shape, or signing behavior.
- The current `GET /v1/trust-model` route plus wrapper/payload shape therefore
  remains the live EGS v1 compatibility surface until an explicitly versioned
  replacement exists.
- Current canonical runtime-trust signing covers:
  - `signer_policy`
  - `artifact_policy`
- Runtime-trust list fields are normalized deterministically before digest and signature generation.
- `payload_digest` and `signature` are the authoritative trust signals in the current contract.
- EGS publication metadata remains outside the signed `runtime_trust` payload.
  `publication.version` and `publication.update_revision` are EGS-owned
  metadata, not signed runtime-trust facts. The v2 trust model signs
  `publication.update_revision` as its `sequence`, beside the lists and
  outside them; the v1 response keeps it unsigned.
- `publication.version` and `publication.update_revision` are EGS-owned
  publication metadata. They are not trust-contract, schema, or API
  versioning for the current EGS surface.
- Future EGS semantic expansion requires explicit wrapper/payload/versioning
  before implementation.
- If a future EGS versioned trust wrapper is implemented, it must distinguish:
  - signed runtime-trust payload facts
  - unsigned publication/discovery metadata
  - compatibility routing or API version
  - non-authoritative service metadata
- That future wrapper must not carry:
  - CGS authorization decisions
  - Control Plane review/approval/checkpoint/finalization semantics
  - runtime auth plans
  - Vault token material
  - JWT-SVIDs
  - credential payloads
  - scheduler truth
  - ES lifecycle/admission truth
  - runtime-config refs
  - workload-zone Vault ownership facts
  - runtime identity handoff facts
  - AGS/ARS artifact-publication authority
- ES verifies the EGS signature and then enforces:
  - provenance signer allow-list
  - provenance signer revocation
  - artifact revocation

### Ownership boundary

- EGS owns runtime-trust publication and signing only.
- EGS-owned publication metadata remains outside the signed runtime-trust
  payload.
- EGS does not own artifact signing, artifact retrieval, runtime execution, or lifecycle state.

### Temporary compatibility edges

`Temporary compatibility edge`

- The route remains `GET /v1/trust-model` even though the shared runtime contract is now the narrower `runtime_trust` payload plus separate EGS-owned publication metadata.
- The current route plus wrapper/payload shape are the live EGS v1 compatibility surface.
- Semantic expansion of the EGS trust surface requires explicit wrapper/payload versioning before implementation; do not widen the current v1 surface in place.

### Reopened seams

`Reopened redesign seam`

- The current runtime-trust form and response wrapper are explicitly reopened in `PLANS.md`.
- The current EGS surface is live, but its exact payload and wrapper shape must not be treated as frozen architecture.

## 9. CGS Authorization Contract

### Purpose

Provide a direct authorize-only decision boundary for credential-related
access.

### Current producers / consumers

- Callers invoke CGS directly with their own authenticated SPIFFE identity.
- The caller identity must match `workload.workload_identity_id`.
- ES is not a current CGS consumer in the active ES hot path.

### Public surface

`Observed current contract`

- `POST /v1/credential/authorize`

Current request shape:

- `workload`
- `requested_capabilities`

Current response shape:

- `allowed`
- `request_id`
- `decision_id`
- `decision` on allow
- `audit`
- optional `reason` on deny

### Current invariants

`Current invariant`

- CGS exposes only `POST /v1/credential/authorize` in the current Go contract.
- CGS requires authenticated SPIFFE caller identity and rejects bootstrap-PKI callers under the caller authentication contract in section 3A. A caller identity from any trust domain other than `execution.internal` is refused with `401` before policy evaluation.
- The authenticated caller identity must equal `workload.workload_identity_id`.
- CGS is a direct authorize-only boundary. The current request/response surface
  does not carry runtime auth-plan fields, credential material, Vault token
  material, JWT-SVID material, or ES runtime handoff facts.
- CGS currently depends only on:
  - `workload.type`
  - `workload.workload_identity_id`
- Removed location-convenience fields such as `module_path`, `file_path`, and `service_name` are not part of the active request contract.
- `requested_capabilities` currently allows only `vault:read`.
- `id.conf` is loaded at startup, parsed into explicit subject records, and used to:
  - validate workload principals
  - derive subject IDs from explicit policy records
  - evaluate allow or deny decisions
- The current supported `id.conf` grammar is:
  - `subject "<id>" {`
  - `type: "service" | "script"`
  - `principal: "spiffe://..."`
  - `role: "<role>"`
  - `}`
- A `principal` must be a SPIFFE ID that the caller authentication contract
  in section 3A accepts, written exactly in that form. `id.conf` loading
  refuses any other principal, because no authenticated caller could ever
  match it.
- The repo now carries a minimal checked-in baseline at `cgs/policy/id.conf`.
  - It is grounded in current Go-repo tests/examples only.
  - It must not be mistaken for a complete production policy file or final long-term policy grammar.
- `id.conf`, the current CGS v1 subject grammar, and `policy.id_conf_path`
  remain local to current CGS v1 evaluation only. They are not a shared
  policy language, not ES admission policy truth, not EGS trust truth, not
  Control Plane review/approval/checkpoint/finalization policy truth, and not
  Infrastructure Manager readiness/profile/support-bundle authority truth.
- `policy.id_conf_path` remains a CGS-local configuration pointer for current
  v1 only. It is not a repo-wide policy registry.
- `id.conf` must not move into runtime-config ownership before Workstream E
  and must not fold into runtime-identity handoff before Workstream F.
- Allow and deny both return `200` in the current boundary.
- Allow responses currently return:
  - `role`
  - optional decision constraints
- Current authorize responses include no secret material and no runtime auth-plan payload.
- `audit.policy_version` inside `audit` is CGS audit/evaluation metadata. It
  is not transport, schema, or API versioning for the current authorize
  surface.

### Ownership boundary

- CGS owns the current direct authorize-only decision surface only.
- CGS does not own artifact publication, EGS runtime-trust publication, scheduler state, or the current ES admission path.

### Temporary compatibility edges

`Temporary compatibility edge`

- The current request/response shape is the live CGS v1 compatibility surface.
- `audit.policy_version` is audit/evaluation metadata, not transport/schema/API versioning.
- `id.conf` remains current-CGS-v1 compatibility/config residue even while it is active today.
- `id.conf` is an active local policy input and current authorize-shape
  dependency, but it should not be mistaken for a permanent repo-wide policy
  architecture just because it is currently in use.
- The checked-in `cgs/policy/id.conf` baseline is implementation/config
  residue, not future product policy architecture.
- Semantic expansion of the CGS authorize surface requires explicit versioning before implementation; do not widen the current v1 surface in place.

### D1b design-only future versioned boundary

- D1b is design-only and docs/tests-only. It does not implement CGS v2 or
  change the current `POST /v1/credential/authorize` route, DTO, wire shape,
  or `id.conf` evaluation behavior.
- The current `POST /v1/credential/authorize` request/response shape therefore
  remains the live CGS v1 compatibility surface until an explicitly versioned
  replacement exists.
- If a future CGS v2 authorize contract is implemented, it must be explicitly
  versioned before behavior changes land.
- The allowed design-level shape of a future CGS v2 authorization fact is
  limited to:
  - allow/deny result
  - opaque decision reference
  - expiry or another bounded freshness indicator if justified
  - audit/evaluation metadata that remains non-authoritative outside CGS
- That future versioned fact must not carry:
  - runtime auth plans
  - Vault token material
  - JWT-SVIDs
  - credential payloads
  - scheduler facts
  - ES lifecycle/admission facts
  - runtime-config refs
  - workload-zone Vault ownership facts
  - identity-handoff facts
  - Control Plane review/approval/checkpoint/finalization semantics
- ES remains a non-consumer in D1b. Any later ES consumption of a CGS fact
  remains hypothetical and must be version-gated separately.
- D1b does not expand EGS beyond signer/artifact runtime-trust publication and
  does not settle Workstream E runtime-config ownership or Workstream F
  runtime-identity handoff.

### D1d design-only policy-input seam

- D1d is design-only and docs/tests-only. It does not change current
  `POST /v1/credential/authorize` behavior, does not implement CGS v2, and
  does not change the current `id.conf` grammar, `policy.id_conf_path`, or
  checked-in `cgs/policy/id.conf` baseline.
- `id.conf`, the current CGS v1 subject grammar, and `policy.id_conf_path`
  remain current-CGS-v1 compatibility/config residue local to current CGS v1
  evaluation only.
- They are not a shared policy language, not ES admission policy truth, not
  EGS trust truth, not Control Plane
  review/approval/checkpoint/finalization policy truth, and not
  Infrastructure Manager readiness/profile/support-bundle authority truth.
- `policy.id_conf_path` remains a CGS-local current-v1 configuration pointer,
  not a repo-wide policy registry.
- `id.conf` must not be moved into runtime-config ownership before Workstream
  E or folded into runtime-identity handoff before Workstream F.
- Future policy-input redesign requires explicit Workstream D follow-up and,
  if it changes CGS semantics, a versioned CGS contract.

### Reopened seams

- None. CGS is retired ([Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)), so its authorize DTO and `id.conf` policy-input model are not reopened: they go with CGS.
- CGS remains live today, but its current wire and policy-input shape must not
  be treated as the final core authorization contract or final policy
  architecture.

## 10. Runtime Identity Handoff Contract

### Purpose

Describe the current ES-to-runtime identity boundary used during submission and execution.

The authoritative F0 runtime-identity handoff ownership decision lives in
`runtime_identity_handoff.md`.

The next slice, F1, is decided and recorded in section 11 of
`runtime_identity_handoff.md`: one identity per named workload, at
`spiffe://execution.internal/workload/<name>`, picked by owner grant rules in
ES configuration and checked by the helper against the expected ID string ES
passes it; no identity handoff for a run without an identity grant; one SPIRE
entry per name with a Docker label selector instead of the entry that matches
every root process; and one Vault role and policy per name. It lands with
WI-3. Until then this section describes current behavior.

### Current producers / consumers

- `ES` selects the handoff and provisions the backing runtime-identity
  workspace, environment marker, reserved path layout, mounts, and Nomad job
  construction at submit time for the current slice.
- The platform-owned runtime supervisor/helper implements the endpoint inside
  the task.
- The workload container consumes the discovered endpoint and the resulting non-secret runtime inputs.
- SPIRE owns JWT-SVID issuance.
- Vault owns token, secret, and lease issuance after workload-side login.
- Nomad and Docker carry the task and mounts, but they do not own the handoff semantics.

### Public surface

`Observed current contract`

Current workload-visible handoff:

- canonical `EXEC_WORKLOAD_IDENTITY_ENDPOINT=unix://<ES-owned run-scoped endpoint>`
- non-secret workload-vault environment inputs derived from the resolved workload-vault auth plan
  - `VAULT_ADDR`
  - `EXEC_WORKLOAD_VAULT_AUTH_MODE`
  - `EXEC_WORKLOAD_VAULT_AUTH_MOUNT`
  - `EXEC_WORKLOAD_VAULT_AUTH_ROLE`
  - `EXEC_WORKLOAD_VAULT_JWT_AUDIENCE`
- when the resolved workload-zone Vault config includes CA material, ES stages:
  - `VAULT_CACERT=/execution/run/platform/workload-vault-ca.pem`
  - `SSL_CERT_FILE=/execution/run/platform/workload-ca-bundle.pem`
- for `control-plane-normal-shell/v1` only, non-secret Codex credential-location environment inputs:
  - `EXEC_CODEX_CLI_PATH`
  - `EXEC_CODEX_CREDENTIAL_SOURCE=workload_vault`
  - `EXEC_CODEX_CREDENTIAL_VAULT_SECRET_PATH`
  - `EXEC_CODEX_CREDENTIAL_VAULT_SECRET_FIELD`

Current ES read handoff surface:

- `authority_handoff.authority_path = "workload_identity_endpoint/workload_vault"`
- `authority_handoff.runtime_profile.name`
- `authority_handoff.identity_handoff`
  - `mode = "workload_identity_endpoint"`
  - `endpoint_env`
  - `endpoint_uri`
  - `jwt_svid_target = "workload_vault"`
- `authority_handoff.workload_vault`
  - `auth_mode`
  - `address`
  - `auth_mount`
  - `auth_role`
  - `jwt_audience`
  - optional CA trust file env/path labels when CA trust material was staged
- `authority_handoff.runtime_config_refs.workload_zone_vault_config.digest`
- for `control-plane-normal-shell/v1` only, `authority_handoff.codex_credential_location`
  - `cli_path`
  - `credential_source = "workload_vault"`
  - `vault_secret_path`
  - `vault_secret_field`
- `authority_handoff.evidence` labels whether each fact came from the submitted runtime spec, submitted runtime environment, or submitted runtime metadata.

This surface is intentionally non-secret and read-only. It does not state that a workload successfully contacted the endpoint, obtained a JWT-SVID, logged into Vault, holds a Vault token, read a Codex token, or has a live lease.

F0 classifies `EXEC_WORKLOAD_IDENTITY_ENDPOINT` as the bounded
workload-visible discovery contract only. It is not raw SPIRE socket exposure,
Vault token brokerage, runtime-config authority, or a secret payload.

Current ES-owned implementation details behind that handoff:

- ES currently backs the discovered endpoint with a writable tmpfs workspace under a run-scoped subtree rooted at `/run/es-runtime-identity/`
- ES currently protects the workspace subtree and the endpoint path from caller mount overlap
- the bounded slice-1 implementation target stages platform-owned runtime support assets under `/execution/run/platform/` and keeps workload content under `/execution/run/work`

Current runtime rules:

- ES adds exactly one writable tmpfs-backed workspace to back the discovered runtime-identity endpoint.
- The backing workspace is not caller-controlled.
- Caller mounts must not overlap the ES-owned runtime subtree that backs the discovered endpoint.
- ES also injects non-secret Vault auth metadata through environment variables.
- ES injects non-secret Codex credential-location metadata only when the bounded Control Plane normal-shell profile is selected.
- ES does not apply per-workload selector overrides when shaping that Vault auth metadata in the current slice.
- the slice-1 first implementation slice narrows workload runtime compatibility to platform-controlled non-root workloads:
  - helper runs as `0:0`
  - workload runs as fixed `10000:10000`
  - workload receives no supplemental groups and no privilege-escalation path
- the helper-private SPIRE channel is bounded to `/run/es-runtime-identity/<run_id>/internal/spire-agent.sock`
- the public workload-visible endpoint remains `EXEC_WORKLOAD_IDENTITY_ENDPOINT=unix:///run/es-runtime-identity/<run_id>/endpoint`
- the public endpoint is platform-bounded and must not become a raw SPIRE passthrough

### Current invariants

`Current invariant`

- Runtime identity handoff is currently ES-selected and platform-delivered.
- A run on the agent runtime profile, `agent/v1`, gets no runtime identity
  handoff: no endpoint, no helper, no SPIRE channel and no workload-zone Vault
  settings (`.docs/execution_lifecycle/contracts.md`, section 6). The other
  invariants here are about every other run.
- ES owns handoff selection, env injection, reserved path layout, mounts, and
  Nomad job construction for the current slice.
- ES reserves the runtime-identity workspace and validates that caller mount targets do not overlap it.
- The workspace backing the discovered runtime-identity endpoint is tmpfs-backed, writable, and not persisted into host staging.
- ES does not broker Vault tokens, Vault secrets, JWT-SVID payloads, leases,
  Codex credential material, or credential payloads.
- ES derives the workload-vault auth plan from workload-zone vault runtime fields plus the locally configured default auth mode.
- ES does not treat endpoint creation failure, workload identity failure, or Vault auth failure as ES lifecycle state.
- ES exposes only bounded non-secret authority handoff facts and their evidence sources; it does not expose live credential possession, lease state, token expiry, policy approval state, or backend scheduler identifiers through that surface.
- Capability-sensitive behavior in this area must not rely on OS-based branching or fallback behavior.
- The first platform-owned runtime-identity slice must fail closed unless the workload can be launched as fixed non-root `10000:10000` with no supplemental groups and no privilege-escalation path.
- The raw SPIRE channel must remain helper-private and must not be exposed to workload env, workload mounts, or workload-authored code.
- Runtime-config refs, `authority_handoff.runtime_config_refs`, ARS blob
  storage/read mechanics, digest-only runtime-config refs, and
  `workload_vault_auth.default_mode` are not runtime-identity or credential
  authority.
- CGS authorize output, `id.conf`, `policy.id_conf_path`,
  `audit.policy_version`, CGS v1/v2 design docs, EGS
  `publication.version`, EGS unsigned publication metadata, and AGS
  `policy_decisions` are not runtime-identity or credential authority.
- Retained bundles, `outcome_evidence`, `authority_handoff`, IM profiles,
  support bundles, logs, traces, reports, `.out` artifacts, and CP
  review/approval/checkpoint/finalization state remain evidence/projection,
  not runtime-identity or credential authority.

### Ownership boundary

- ES owns current handoff selection, env injection, workspace reservation,
  boundary enforcement, reserved path layout, mounts, and Nomad job
  construction.
- The workload owns use of the discovered endpoint inside the container and remains only a client of that endpoint.
- The checked-in workload-authored reference bridge is example scaffolding only and does not define final ownership of runtime identity delivery.
- The platform-owned runtime helper owns:
  - raw SPIRE access
  - endpoint serving
  - JWT-SVID retrieval and refresh
  - readiness-before-workload
  - root-to-workload privilege boundary enforcement
  - endpoint-local runtime failure
- SPIRE owns JWT-SVID issuance.
- Vault owns token, secret, and lease issuance after workload-side login.
- ES does not own:
  - Vault token minting or brokerage
  - JWT-SVID payload brokerage
  - Vault token storage
  - Vault secret or lease storage
  - credential payload delivery
  - post-submit identity lifecycle

### Temporary compatibility edges

`Temporary compatibility edge`

- The endpoint URI is ES-chosen and run-scoped rather than a fixed `/execution/runtime-identity/endpoint` contract.
- The `/run/es-runtime-identity/...` backing layout is current ES implementation, not a broader workload contract.
- Helper start as `0:0`, Nomad task `User: "0:0"`, fixed workload
  `10000:10000`, helper-private SPIRE traversal, and current reserved runtime
  paths are bounded or compatibility-heavy first-slice surfaces. They are not
  final generalized runtime architecture, rootless Nomad client proof, or full
  ES/runtime de-root.

### Reopened seams

`Reopened redesign seam`

- The runtime identity handoff surface is explicitly reopened in `PLANS.md`.
- The current reserved paths, env var, and ES/runtime division of responsibility are active now, but must not be preserved automatically.
- The current bounded planning target is to keep the workload-visible discovery contract explicit while moving the implementation behind it into a platform-owned injected runtime companion/bridge rather than a workload-authored shim.
- The accepted bounded runtime shape for slice `1A` and `1B` is now the same-container helper launched by a platform-owned supervisor; reconsider sidecar/task only if that shape cannot keep the raw SPIRE channel helper-private or cannot enforce the non-root workload boundary without compromise.
- F0 records current ownership only. It does not settle the long-term
  runtime-identity owner, helper/root/task-user model, SPIRE selector posture,
  Vault posture, or reserved-path architecture.

## 11. Temporary Compatibility Edges

The following active edges are compatibility-heavy enough to keep in one place:

- `ES` currently uses `/v1/executions:prepare` as an active milestone surface rather than a declared long-term public execution API.
- `internal/contracts/evidence` now separates signed `claims` content from the `seal` envelope, but the package still remains the active shared artifact kernel and therefore still concentrates substantial cross-service meaning.
- `ES` currently uses `/execution/staged`, `/execution/run`, `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, and the current ES-owned runtime-identity backing layout as active runtime conventions.
- `ES` currently supports `control-plane-normal-shell/v1` as one bounded annotation-selected runtime-profile overlay for a CP-owned normal-shell attempt path, not as a general runtime-profile framework.
- `CGS` currently uses `id.conf` as a local policy input format.

## 12. Reopened Redesign Seams

The following cross-service seams are active today and explicitly not fixed architectural endpoints:

- The shared-kernel role of `internal/contracts/evidence`.
- The ARS registration and index model.
- The workload-zone Vault runtime-config ownership surface.
- The AGS publish grammar and fact-assembly model.
- The ES request model, payload-resolution path, and scheduler handoff shape.
- The long-term ES admission policy model.
- The EGS runtime-trust form and response wrapper.
- The ES/runtime identity handoff surface, including reserved path conventions.
- The runtime-profile selection vocabulary and whether it remains annotation based.
- Signing-key custody: AGS and EGS hold their private keys inline in their configuration files, and rotating a key is a configuration change (section 3B).

This section is not a proposal for replacements. It exists to prevent future readers from preserving the current choreography by accident.

## 13. Decision Rules For Future Edits

Future edits to cross-service contracts must follow these rules:

- Structural coupling must be documented before being preserved.
- Compatibility-only edges must be labeled as such.
- A shared kernel must not grow casually.
- No contract becomes "fixed" merely because it is already implemented.
- No contract becomes "fixed" unless it is named explicitly as such in `PLANS.md` and aligned docs.
- If cross-service behavior changes, update `PLANS.md`, the relevant `.docs/` pages, and tests before treating the change as complete.
