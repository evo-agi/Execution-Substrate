# Configuration Matrix

## Purpose

This document lists the current configuration surface for the bounded Go system.

It is an operator reference, not an orchestration design. It describes what each service needs today so the system can be started manually and explicitly.

## Shared Conventions

All current services use JSON config files loaded via `-config /absolute/path/to/file.json`.

All current services require:

- `http.bind_address`
- `http.port`
- `http.read_timeout_seconds`
- `http.write_timeout_seconds`
- `http.shutdown_timeout_seconds`
- `tls.cert_file`
- `tls.key_file`
- `tls.client_ca_file`

A service that asks another service has a group for it under `dependencies`. Its `timeout_seconds` limits each request, and each connection that is being made: once for the connection and once for its TLS handshake. A connection needs limits of its own, because it can go on after the request that wanted it has ended. ES's `nomad.timeout_seconds` limits the request only; a connection to Nomad has fixed limits.

ES and AGS do not follow a redirect from a service they ask. It counts as an answer with an unexpected status, and nothing is sent to the address it names.

In ARS, EGS, AGS and ES, `http.read_timeout_seconds`, `http.write_timeout_seconds` and `http.shutdown_timeout_seconds` must be at most 3600 (one hour); the service refuses a larger value at startup.

All path values are expected to be explicit local filesystem paths.

For the current slice-0 operator path, ARS, EGS, AGS, and ES run as containers. Their config files, referenced TLS files, and any writable host state are mounted into those containers at the same absolute paths named in config. Relative paths are therefore not valid for the primary bring-up path.

All hot-path control-plane listeners now require a verified client certificate at the TLS boundary, including `/health`. Bring-up and readiness checks must present a runtime-issued client certificate rather than relying on handler-only rejection.

This repository does not ship ready-to-run service config examples. Operators must provide explicit JSON config files that satisfy the current validators. The signer and verification keys of the templates under `.examples/config` are keys AGS, EGS and ES refuse; each host generates its own (see "Signing keys").

### Paths a service trusts

ARS, EGS, AGS and ES each refuse to start when someone other than root and
the service's own user could replace a file or folder that the service
trusts. Whoever can write a folder can put something else in the place of
whatever lies below it, whatever the mode of the file itself: another key,
another CA, an older index. So the rule looks at every folder above each path
(`internal/pathtrust`).

The parent-folder rule: every folder above the path, up to `/`,

- is a folder, not a symbolic link;
- belongs to root or to the user the service runs as;
- cannot be written by its group or by others, unless it has the sticky bit,
  as `/tmp` has.

The path itself is absolute, without a trailing or doubled slash, `.` or
`..`, and no symbolic link; it belongs to root or to the service's user, and
its group and others cannot write it. A file is a regular file. The sticky
bit does not excuse a folder that holds state and that its group or others
can write.

| Service | Files | Folders that hold state |
| --- | --- | --- |
| all four | the config file, `tls.cert_file`, `tls.key_file`, `tls.client_ca_file` | |
| ARS | `storage.index_file` | `storage.root_dir`, `storage.runtime_dir`, the folder of `storage.index_file` |
| AGS and EGS | `secret_store.client_cert_file`, `client_key_file` and `root_ca_file` | |
| AGS | `dependencies.artifact_registry.client_cert_file`, `client_key_file` and `root_ca_file` | |
| ES | the same three, and the same three of `dependencies.execution_governance` | `state.dir`, which has stricter rules of its own (ES, "state") |
| ES with submit configured | `nomad.root_ca_file`, `nomad.token_file`, `execution.retained_result_auth.key_file`, `execution.runtime_support_binary`, the file that `SSL_CERT_FILE` names | `execution.staging_root_dir`, `execution.results_root_dir` |

- Certificates and CAs are not secret, but who replaces a CA decides whom the
  service believes. `execution.runtime_support_binary` is a program that ES
  copies into every run.
- `SSL_CERT_FILE` is the one path from its environment that a service trusts.
  When the workload-zone Vault config carries a CA, ES gives each run but those
  on `agent/v1` a TLS bundle of that CA and the system's CAs. It reads the
  system's CAs from the file that `SSL_CERT_FILE` names when ES starts, and
  without that variable from the first of the usual files below `/etc`, which
  belong to the host. ES checks the named file at every start, also when that
  config carries no CA. The launchers do not pass the variable to ES.
- ES reads two of these files again for every run: the one that `SSL_CERT_FILE`
  names and `execution.runtime_support_binary`. It holds each to the rule again
  each time, and answers the submit with `500` when the rule refuses it. Its
  log then names the setting (`es submit refused: <setting> no longer passes
  ES's check of the paths it trusts; restart ES to see what is wrong`), and the
  refusal at the next start names the folder.
- ARS writes its index anew beside the old one, and keeps its record of a
  failed sync there, so the folder of `storage.index_file` holds state.
- Below `storage.root_dir`, ARS holds what an earlier owner of that folder
  could have left to the rule for a path itself: the folders of its blobs when
  it starts, and each blob when a request asks for it, which is answered `500`
  when the rule refuses the blob. It believes a record of a failed sync only
  when the record passes the same rule (`contracts.md` section 6).
- An execution root that is missing is accepted when ES makes it at its start,
  in a folder that only root and ES's user can write: in one with the sticky
  bit someone else could make it first.
- A refusal is one line at startup that names the path, the folder, what is
  wrong with it and what to do. Take the write permission away
  (`chmod go-w <folder>`), give the file or folder to root or to the
  service's user, or name the path without a link in it. Where another user
  could write a file, put a fresh copy in its place instead of changing its
  owner or mode. Where another user could write a folder that holds state,
  also look in it for files that are not yours.
- ARS's runtime record `ars-sync-state` is an exception: never remove or
  replace it, because it may hold a failed or interrupted sync, and which
  registration that was (`contracts.md` section 6). Give it to ARS's user with `chown`. When an
  ARS ran since the host started, reboot the host before ARS starts with a new
  or another `storage.runtime_dir`, and also when another user could write
  that folder or one above it, because the record may be gone. The refusal of
  `storage.runtime_dir` says so too, for a new or another folder.
- On Ubuntu a user's umask is `002`, so a file or folder that a user makes, a
  clone of this repository among them, can be written by that user's group.
  The scripts of this repository make no folder for a service that way; check
  the files and folders you make yourself.
- The mode's group bits show the mask of a POSIX ACL, so a folder that an ACL
  lets someone else write is refused too. ACLs of other systems, such as
  macOS, are not looked at.
- On Linux the rule also follows the mounts on the way to a path, by the table
  that the kernel shows the service (`/proc/self/mountinfo`; the check needs
  Linux 5.8 or later). A bind mount shows a file or folder under a second name,
  so the folders above its source are held to the rule too. When the check
  finds that another mount hides the source, the service does not start: the
  next bind mount takes what has the source's name then, and nothing shows what
  that will be. Unmount the one that hides it, or bind the source under its own
  name. In a systemd unit that hides a folder with `TemporaryFileSystem=` or
  `ProtectHome=tmpfs`, `BindPaths=` therefore has to show a path below that
  folder under the same name. A FUSE file system shows the owners and modes
  that the user who runs it chooses, so that user must be root or the service's
  user. A mount goes or moves with the file or folder that it was mounted on,
  so it must not lie directly in a folder that its group or others can write,
  sticky bit or not. Where it lies over another mount at the same place, that
  one must show a whole file system. So a launcher cannot start a service whose
  file or folder it mounts directly in `/tmp`: that folder has the sticky bit
  in the container's image too. The check goes into every folder on the way,
  and into the path when it is one, so an automount there mounts its file
  system, and the check judges what the service will find.
- A service on the host must be allowed to enter the folders above the source
  of a bind mount that one of its paths goes through: the service's user needs
  search permission on these folders, or the service refuses to start.
- In a container a service sees only what is bound into it, below folders that
  Docker makes, and neither the host's mounts nor a link in the host's path,
  which Docker follows before the service starts. So `scripts/02_start_ars.sh`
  to `scripts/05_start_es.sh` hold the same paths to the same rule on the host
  before every start (`scripts/internal/service_paths_host_check.py`), with the
  user the service will run as. They differ in three things. A file or folder
  may also belong to the user who starts the launcher, except for `state.dir`:
  that user controls the container anyway, and in supported-local ES runs as
  root and reads that user's files. `execution.runtime_support_binary` is not
  looked at, because ES then uses the copy in its image. And a path must also
  hold no control character, no colon and no U+FFFD, which `docker run -v` and
  the service could read as different paths.
- `scripts/01_bringup.sh up` holds a `BRINGUP_DIR` that its caller names to the
  same rule, for root and that caller, before it writes there: it keeps its
  Nomad's config and tokens, the services' process IDs and their logs in that
  folder. The default one, `.tmp/bringup`, lies in the repository beside the
  scripts that use it, so `up` only takes the write permission for `.tmp` from
  its group and others. Then `up` makes the folder, and each folder that it
  makes in it, for its owner only: mode 0700 and no access control list. It
  does so at every start and removes a list that it finds, one for new files
  included, so name a folder that holds nothing else, and run `check`, `down`
  and `scripts/70_diagnostics.sh` as the same user. A link or a folder of
  another user in place of `BRINGUP_DIR` or of `pids`, `logs` or `nomad-acl` in
  it is refused, also when root runs `up`. The files that `up` writes there are
  new ones each time, except for the tokens in `nomad-acl`. It leaves other
  files as they are, so when another user could write the folder until now,
  start with a new one.
- Where a service runs as root, as ES does in supported-local, and the
  launcher does not, the launcher runs that check as root through `sudo -n`
  when sudo asks for no password, because the retained-result key may lie in
  a folder that only root can enter. Without that, the launcher refuses a path
  it cannot see.

What the rule does not cover:

- ES that runs as root does not judge who owns a file, unless the file lies
  directly in a folder with the sticky bit that others can write: in
  supported-local it reads the files of the operator, whom it does not know,
  and the launcher judges them. Whoever owns a file can change it, so where ES
  runs as root without a launcher, give each file to root.
- Some files have stricter rules of their own: the retained-result key and
  the Nomad token must belong to ES's user, AGS and EGS refuse a config
  that other users can read (see "Signing keys"), and other users can neither
  read nor write the key file of a `secret_store` group.
- The rule believes the owner and the mode that the file system reports. On
  macOS it looks at no mounts, and a volume that ignores ownership shows every
  user its files as their own: keep no path of a service on one.
- The rule follows a bind mount only to a source that the table of mounts
  shows. Where only a part of a file system is mounted, nothing shows the
  folders above that part, and nothing shows what a mount hides: let only root
  and the service's user write those folders.
- `execution.spire_workload_api_socket_path` is not on the list: ES does not
  open the socket, and the SPIRE agent may run as another user. Let only root
  and the agent's user write the folders above it.
- `es state init` and `es state mark-restored` hold `state.dir` to the rule,
  and not the config file they read, because an operator may run them as root
  over a config of their own.
- The check is made when the service starts, and later only for the two files
  that ES reads again and for ARS's blobs. On a path it accepted, only root and
  the service's user can put something else there later, as long as what is
  there stays. The sticky bit protects only what exists: once root or the
  service's user removes a file or folder below `/tmp`, as a cleaner of old
  files does, anyone can make it again. So keep no path of a service below
  `/tmp`.

## Workload-Zone Vault Runtime Config

The Workstream E E0 ownership decision is recorded in
`.docs/system_overview/runtime_config_ownership.md`. Runtime-config semantics
live in the runtime-config contract surface; the current typed shared schema is
`internal/contracts/runtimeconfig`.

ARS owns blob storage/read by digest only. ES is the current runtime-config
consumer and lookup orchestrator during prepare and submit. ES startup config
currently carries the required reference as compatibility/config residue on a
reopened ownership seam.

There is no ACS hop in the runtime-config path.

### Required config groups

- none as a standalone service
- the current required installation point is `ES.runtime_config`

### Required fields

- `runtime_config.workload_zone_vault_config_ref.digest`

### Required external dependencies

- the workload-zone Vault config blob must be stored in ARS under the referenced digest

### Minimal valid configuration

- `runtime_config.workload_zone_vault_config_ref.digest` must contain the digest of the named workload-zone Vault config blob
- the current workload-zone Vault blob must satisfy `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigBlob`
- the required typed runtime-config reference must be configured and validated
  before ES serves governed execution traffic; this is a reference-availability
  startup guarantee, not a startup blob-fetch guarantee
- the digest-only ref shape is active as a temporary compatibility edge and
  bounded current surface, not final runtime-config architecture
- optional `ca_bundle_pem` remains non-secret TLS trust material for standard
  TLS/env-based verification, not runtime-config authority or token truth
- runtime-config does not broker Vault tokens, JWT-SVIDs, secret payloads,
  leases, Codex credential material, or runtime identity handoff

Minimal reference example:

```json
{
  "runtime_config": {
    "workload_zone_vault_config_ref": {
      "digest": "sha256:<workload-zone-vault-digest>"
    }
  }
}
```

## Runtime Identity Handoff

The Workstream F F0 ownership decision is recorded in
`.docs/system_overview/runtime_identity_handoff.md`.

Runtime identity handoff is currently ES-selected and platform-delivered. ES
owns handoff selection, env injection, reserved path layout, mounts, and Nomad
job construction for the current slice. `EXEC_WORKLOAD_IDENTITY_ENDPOINT` is
the bounded workload-visible discovery contract; it is not raw SPIRE socket
exposure, Vault token brokerage, runtime-config authority, or a secret payload.

The runtime supervisor/helper owns the in-task endpoint implementation,
helper-private SPIRE traversal, readiness-before-workload, and the
root-to-workload privilege boundary for the current implementation. SPIRE owns
JWT-SVID issuance. Vault owns token, secret, and lease issuance after
workload-side login.

Current helper/root/Nomad task user/SPIRE traversal/reserved-path surfaces are
bounded or compatibility-heavy, not final generalized architecture. F0 does
not claim full ES/runtime de-root, rootless Nomad client, production
readiness, production Vault readiness, or generalized remote deployment
architecture.

Workstream F slice F1, recorded in section 11 of the same document, replaces
the one shared workload identity with one identity per named workload, picked
by owner grants in `admission_policy.workload_grants`. It lands with WI-3;
until then this section describes current behavior.

## ARS

### Required config groups

- `http`
- `tls`
- `security`
- `authorization`
- `storage`

### Required fields

- `security.bootstrap_issuer_common_name`
- `authorization.allowed_spiffe_path_prefixes`
- `storage.root_dir`
- `storage.index_file`
- `storage.runtime_dir`

### Required external dependencies

- local filesystem storage for blobs
- local filesystem index file for artifact registration
- a runtime directory for ARS alone, on a file system that only a reboot clears where the host has one

### Minimal valid configuration

- `storage.root_dir` must point to a writable directory
- `storage.index_file` must point to a writable file path
- `storage.runtime_dir` must point to an existing directory in which ARS's identity can create, read and write its runtime record `ars-sync-state`; ARS does not start otherwise. The record must be a regular file, not a symbolic link, and group and others must not be able to write the directory or the record (`contracts.md` section 6). ARS records a failed sync there first, and marks each sync there while it runs, so that a restart before the host reboots keeps its writes stopped (`contracts.md` section 6). It belongs to one ARS, which locks the record while it runs, so that a second ARS with the same directory does not start, and is meant to be on a file system that only a reboot clears, apart from the storage: on Linux a directory under `/run`. Under systemd, give it with `RuntimeDirectory=` and `RuntimeDirectoryPreserve=yes`, or with a `tmpfiles.d` rule, because otherwise systemd removes the directory when ARS stops, and an ARS started after a kill finds the run mark of the killed one without its runtime record and keeps its writes stopped until the host reboots, also when no sync was under way. The record carries the host's boot ID, so a directory that survives a reboot also works, as in a supported-local proof root, which keeps it at `<proof root>/ars-runtime`
- ARS knows a reboot by `/proc/sys/kernel/random/boot_id`. systemd-nspawn, LXC and
  some other container systems show each container a boot ID of its own, so a
  restart of the container looks like a reboot. ARS does not support such a
  container. Docker shows the host's boot ID.
- `http.shutdown_timeout_seconds` must stay well below the time that whatever stops ARS waits before it kills it: when ARS is stopped, it lets its requests go on for that long and then still waits for the sync under way, and an ARS killed in a sync leaves the next one with its writes stopped until the host reboots (`contracts.md` section 6). `docker stop`, which the bring-up scripts use, waits 10 s; the example config sets 5
- in bring-up, ARS runs as the operator's UID and primary GID; before starting ARS, `scripts/02_start_ars.sh` (and `scripts/01_bringup.sh up`, before any service) refuses unless `storage.root_dir` and `storage.index_file` are absolute and in normal form (ARS opens them exactly as written, while its mounts use the normal form), creates a missing storage root as the operator, refuses unless the index file exists as a regular file, not a symbolic link, refuses unless `storage.runtime_dir` is absolute and in normal form and creates it as the operator with mode `0700` when it is missing, refuses a runtime directory, or a runtime record in it, that group or others can write, as ARS does, or that an account other than ARS's identity owns (root may own the directory), refuses a runtime directory that is a symbolic link (whoever owns the link could point it elsewhere before ARS starts), then, before anything is written into them, holds ARS's paths to the rule in "Paths a service trusts" on the host, and last does what ARS does with its storage in a short-lived container that runs exactly as ARS will: the same image, the same UID:GID with no supplementary groups, the same mounts, and ARS's container name, so Docker refuses the check while an ARS container still exists. In it, the check first opens ARS's runtime record in the runtime directory for reading and writing, creating it empty with mode `0600` when it is missing, as ARS does at startup, refuses one that is a symbolic link or not a regular file, and takes the lock that ARS holds on it while it runs, so that it refuses beside a running ARS, whatever that ARS's container is called, before it touches the storage. It then searches every directory on the way to the storage root and the index directory, creates and removes a file in the index directory and in every storage directory, finds its file again by listing each storage directory and the index directory (ARS opens each of them for reading to sync it after a write), reads the index and every stored file, refuses any symbolic link or special file below the storage root (ARS never creates one), and last writes a new `0600` copy of the index with the same content, syncs it, and renames it over the old index (refusing, removing the copy, and leaving the old index in place if the sync fails), unless the runtime record or a marker holds a failed or interrupted sync or the run mark of an ARS that did not end in order is there, because an ARS whose writes are stopped writes no index and its index stays as it is. The kernel decides each step for that identity. The check starts no process per directory and takes seconds even at ARS's full `sha256/xx/yy` fan-out of 65,794 directories, and `scripts/01_bringup.sh up` starts ARS's readiness wait only once ARS's launcher has passed its own run of the check
- `storage.root_dir`, `storage.index_file` and `storage.runtime_dir` are also held to the rule in "Paths a service trusts". So `storage.root_dir`, and the folder that holds `storage.index_file`, cannot be shared with a group or through an ACL, and neither can be a folder like `/tmp`, although ARS could use them: whoever can write there can change the index, remove blobs or put ARS's record of a failed sync there. Give them to the user ARS runs as, or to root, and take the group's write permission away (`chmod go-w`). `storage.root_dir` cannot be a symbolic link either
- `security.bootstrap_issuer_common_name` must name the legacy/bootstrap issuer that ARS rejects on both read and write paths
- `authorization.allowed_spiffe_path_prefixes` must allow ES and other intended readers
- ARS validates each allowed SPIFFE path prefix at startup with the same rule as AGS and ES (see the ES section below and `contracts.md` section 3A)
- AGS writes use the dedicated `service/artifact-governance` writer identity

## AGS

### Required config groups

- `http`
- `tls`
- `security`
- `authorization`
- `dependencies`
- `signer`
- `secret_store`

### Required fields

- `security.bootstrap_issuer_common_name`
- `authorization.allowed_spiffe_path_prefixes`
- `dependencies.artifact_registry.base_url`
- `dependencies.artifact_registry.server_name`
- `dependencies.artifact_registry.client_cert_file`
- `dependencies.artifact_registry.client_key_file`
- `dependencies.artifact_registry.root_ca_file`
- `dependencies.artifact_registry.timeout_seconds`
- `signer.algorithm`
- `signer.key_id`
- `signer.key_name`
- `signer.public_key_hex`
- every field of `secret_store` ([secret_store.md](secret_store.md#4-configuration))

`dependencies.artifact_registry.timeout_seconds` must be at most 3600 (one hour), the same limit as the `http.*_timeout_seconds` fields (see "Shared Conventions"); AGS refuses a larger value at startup.

### Required external dependencies

- ARS write boundary over HTTPS
- the secret store, with the Ed25519 key that `signer.key_name` names

### Minimal valid configuration

- `signer.algorithm` must be `ed25519`
- `dependencies.artifact_registry.base_url` must be an absolute `https://` URL
- `authorization.allowed_spiffe_path_prefixes` must contain the SPIFFE path prefixes allowed to call `POST /v1/artifacts:publish`
- AGS validates each allowed SPIFFE path prefix at startup with the same rule as ARS and ES (see the ES section below and `contracts.md` section 3A)
- `signer.public_key_hex` must be the public key ES verifies with, and `signer.key_id` the signer key ID EGS allows
- AGS starts only once the store has signed with the key and the signature verifies under `signer.public_key_hex`
- AGS waits for a signature at most `secret_store.timeout_seconds`, or four fifths of what `http.write_timeout_seconds` leaves for the request if that is shorter, so its caller gets an answer also when the store says nothing
- the signer key must be this host's own: AGS refuses at startup a key whose private seed is one byte repeated, the keys of the example configurations (see "Signing keys" below)
- the caller allowlist is deployment-configured rather than hard-coded in AGS; section "Callers the repository's configs allow" below lists the callers each repo-owned config, script and runbook puts in it
- no repo-owned config adds a caller other than the operator; prefer a narrow allowlist such as `["operator/local", "service/release-bot"]` over a broad `service/` prefix
- a named person or agent gets an exact `user/<name>` entry, never a bare `user` prefix; on the Remote Alpha box only `scripts/remote_alpha_user_identity.sh` adds and removes these entries (`.docs/system_overview/remote_supported_host_alpha.md`, section "Remote Alpha User Caller Identities")
- optional `security.namespace_issuers`: a list of `{"path_prefix": "<namespace>", "issuer_certificate_sha256": "<64 lower-case hex>"}` bindings that tie a caller namespace and one client CA to each other, so that CA vouches for no path outside the namespace and no other CA vouches for a path in it (`contracts.md` section 3A); startup refuses a malformed entry, a `workload` namespace, one CA bound twice, and equal or nested namespaces; on the Remote Alpha box the user identity helper writes `user` bound to the user CA with every `allow` and removes it with `revoke --remove-ca`
- the two Submit-enabled `.examples/config/es*.json` templates use a syntactically valid all-zero runtime-config digest only as an inert placeholder; replace it with the actual ARS blob digest, along with the retained-result auth placeholders, before real startup

AGS no longer exposes a legacy-signing compatibility control. The current publish path is evidence-native only.

## EGS

### Required config groups

- `http`
- `tls`
- `security`
- `signer`
- `secret_store`
- `runtime_trust`
- `publication`

### Required fields

- `security.bootstrap_issuer_common_name`
- `signer.algorithm`
- `signer.key_id`
- `signer.key_name`
- `signer.public_key_hex`
- every field of `secret_store` ([secret_store.md](secret_store.md#4-configuration))
- `publication.version`
- `publication.update_revision`

### Required external dependencies

- the secret store, with the Ed25519 key that `signer.key_name` names. EGS
  signs the trust model for every request that carries a nonce, and ES makes
  one for every admission, so while the store is unavailable ES admits nothing

### Minimal valid configuration

- `signer.algorithm` must be `ed25519`
- EGS starts only once the store has signed with the key and the signature verifies under `signer.public_key_hex`
- EGS waits for a signature at most `secret_store.timeout_seconds`, or four fifths of what `http.write_timeout_seconds` leaves for the request if that is shorter, so its caller gets an answer also when the store says nothing
- the signer key must be this host's own: EGS refuses at startup a key whose private seed is one byte repeated, the keys of the example configurations (see "Signing keys" below)
- `publication.update_revision` must be greater than `0` and at most
  2^53-1 (9007199254740991). EGS signs it as the `sequence` of its v2 trust
  model (`.docs/system_overview/contracts.md`, section 8). ES refuses trust
  whose sequence is lower than its trust floor, the highest sequence it has
  seen, which it keeps in its installation database across restarts (ES,
  "state"), and ES's private reliable-submit path also refuses trust whose
  sequence is lower than the one it last admitted under. Raise it by exactly
  one with every change of `runtime_trust`, record it off the host, and
  never lower it: a lower value, or a changed `runtime_trust` under the same
  value, stops every admission of ES, and keeps a restarted ES from starting,
  until EGS publishes a higher one, and a jump cannot be taken back.
- `runtime_trust.signer_policy.allowed_signers` and `revoked_signers` must not contain duplicates or empty values
- `runtime_trust.artifact_policy.revoked_artifacts`, if present, must contain labeled SHA-256 digests
  in the one spelling ES admits: `sha256:` and 64 lower-case hex characters.
  EGS refuses to start on any other spelling, upper-case hex included, and
  its error names the entry. ES refuses a trust model that carries one, even
  from an older EGS that accepted it, because such an entry would never match
  a request's digest and so would revoke nothing. Before upgrading EGS or ES
  on a host, check its `revoked_artifacts` for upper-case hex (the check in
  the revocation runbook flags it). Write any such entry in lower case, or
  delete it if the list already holds its lower-case form: a duplicate is
  refused too. On the Remote Alpha box the ES binary deployment makes this
  check itself: its EGS config check refuses such an entry, and names it,
  before it installs anything
  (`.docs/system_overview/remote_supported_host_alpha.md`, "Remote ES Binary
  Deployment Surface").
- `publication.version` and `publication.update_revision` configure
  EGS-owned publication metadata. They are not trust-contract/schema/API
  versioning for the current EGS v1 surface. The v1 response serves both
  unsigned; only the v2 trust model signs `publication.update_revision`.
- `publication` config remains outside the signed `runtime_trust` payload.
  D1c is design-only and docs/tests-only; it does not introduce EGS v2
  config, alter the signed runtime-trust payload shape, or change the current
  `GET /v1/trust-model` route/wrapper/payload compatibility surface.
- `GET /v1/trust-model` and `GET /v2/trust-model` currently accept only
  `spiffe://execution.internal/service/execution` and the narrow operator
  identity `spiffe://execution.internal/operator/local`; single-segment
  `spiffe://execution.internal/operator` is not an accepted EGS caller.

For a minimal active system, `runtime_trust.signer_policy.allowed_signers` must include the AGS signer key ID used for provenance.

## Signing keys

AGS seals artifact evidence with its signing key and EGS signs the
runtime-trust policy with its own; ES verifies both with the public keys in
its `verification` group. Whoever can sign with the AGS key can publish as any
publisher, and whoever can sign with the EGS key can allow any signer, so
ES's publisher checks, including workload grants that name the signer, hold
only while nobody else can use those keys.

- Each host has its own AGS key and its own EGS key. They are made inside the
  host's secret store and do not leave it: AGS and EGS send what they sign to
  the store and get a signature back ([secret_store.md](secret_store.md)). No
  configuration file holds a private key.
- `signer.key_name` is what the store calls the key, and
  `signer.public_key_hex` is its public half. A signature that does not verify
  under it is not used, so a wrong name or a wrong public key stops the
  service at its start.
- `signer.key_id` is what EGS and ES call the key. It is a name: ES verifies
  with the key itself. `scripts/remote_alpha_rotate_signing_keys.sh` and
  supported-local make it from the role, `ags` or `egs`, a hyphen, and the
  first 16 hex digits of the SHA-256 of the public key, so a new key gets a
  new key ID.
- `scripts/vault_setup.sh` makes the keys and writes the name and the public
  half of each into `/etc/execution-substrate/secret-store/ags.json` and
  `egs.json`, beside the `secret_store` group that the service needs. Its
  `configure --new-signing-key` makes the next key of a service, which changes
  nothing until the service's configuration names it.
- Whoever writes the config of AGS or EGS chooses the key and the store, so it
  is mode 0600 for supported-local, and `root:<service group>` mode 0640 for
  the Remote Alpha services. AGS and EGS refuse at startup a config that other
  users can read or write, that its group can write, or that is not a regular
  file.
- AGS and EGS refuse at startup a signer key, and ES refuses at startup any
  `verification` key, whose private seed is one byte repeated
  (`.docs/system_overview/contracts.md`, section 3B). That family holds the
  two keys of the example configurations under `.examples/config`, seed
  `0x11` repeated for AGS (public key `d04ab232…8737`) and seed `0x33`
  repeated for EGS (public key `17cb79fb…80ce`), which every supported-local
  install used before it generated its own. They also refuse a public key
  that needs no private key at all: the 14 values that `crypto/ed25519`
  decodes to a point of small order, for which anyone can make a signature.
  32 zero bytes is one, so a placeholder of zeros is not a key. AGS, EGS and
  ES binaries with this check do not start on a host still on such keys, so
  the host has to get its own keys before it runs them;
  `scripts/internal/esconfigcheck`, `agsconfigcheck` and `egsconfigcheck`
  refuse the same configs with each service's own `config.Load`, and the
  Remote Alpha ES binary deployment runs all three on the box's configs
  before it installs anything (`remote_supported_host_alpha.md`, "Remote ES
  Binary Deployment Surface"). A
  supported-local proof root made before setup generated keys keeps the old
  keys, so its services no longer start; running setup again makes a new
  proof root with its own keys.
- `scripts/internal/revocationcarryover` (Revoke runbook, step 7) reads
  only `verification.provenance` and `dependencies.execution_governance` of
  an `es.json`, which can belong to another ES than the command's: a signing
  key backup's copy, or the host's before the ES upgrade and after an ES
  rollback. It reads each part with `es/config`'s `DecodePart`, which applies
  `config.Load`'s key rules to the part and to the keys that lead to it
  (every key spelled exactly as ES spells it and given once, and no field
  the part's type does not have) and reads nothing else, then checks it with
  the part's own `Validate`, and builds its provenance key with the same
  `SignerVerifierConfig.Ed25519Key` ES builds its verifiers with. So it
  refuses a part that ES refuses at startup, and reads the parts of an
  `es.json` that this ES's `config.Load` refuses for keys elsewhere. A
  signing key backup's `es.json` that trusts a key anyone can sign with
  (`internal/knownkeys`), such as the AGS key the repository's example
  configurations published, which a host's first key rotation from it
  leaves in its backup, is refused too, since anyone could have sealed
  that backup's records; the command's refusal names the backup and says
  to move it out of the backups folder, not ES's step of giving the host
  its own key (red-team D of PR #122, RT122-1).
- `scripts/remote_alpha_rotate_signing_keys.sh` moves AGS and EGS of the
  Remote Alpha box to their newest keys in the store and points EGS and ES at
  them, with a backup and a rollback (`remote_supported_host_alpha.md`,
  "Remote Signing Key Rotation"). It also moves a host whose private keys are
  still in `ags.json` and `egs.json` to the store, and with `--new-store` a
  host whose store is a new one with other keys.
- Changing a host's keys makes ES refuse evidence sealed with the old AGS key,
  so artifacts published before the change must be published again from
  their sources through AGS, into an ARS index that does not hold their old
  records: ARS registers one record per artifact digest and refuses a
  different one for the same digest (`contracts.md`, section 6), and the
  same artifact sealed with a new key has the same artifact digest. The
  Remote Alpha rotation moves the box's index into its backup and gives ARS
  an empty one; a new supported-local proof root starts with an empty
  index. The blobs stay where they are: they are named by their digests. Old evidence is not
  re-signed with the new key: anyone could have sealed evidence with a known
  key, so re-signing it would vouch for evidence the host cannot tell from a
  forgery.

## Callers the repository's configs allow

AGS and ES each read the callers they allow from
`authorization.allowed_spiffe_path_prefixes` (the AGS section above, the ES
section below). This list is the one place that says which callers each
repo-owned config, script and runbook puts in those two allowlists; the other
docs point here. `callers_allowlist_docs_contract_test.go` ties it to the
example configs and to the scripts' defaults.

- `["operator/local"]`, the operator alone:
  - the default example configs `.examples/config/ags.json` and
    `.examples/config/es.json`, and the bring-up configs an operator copies
    from them;
  - the AGS and ES configs that `scripts/72_supported_local_setup.sh setup`
    writes. The setup also names each caller of ES's config in the rules of the
    owner policy that it signs.
- `user/<name>`, one entry more on the Remote Alpha box: step 6 of the Remote
  Alpha User Identity runbook (`scripts/remote_alpha_user_identity.sh allow`)
  adds it to the box's AGS and ES allowlists, and its step 9
  (`scripts/remote_alpha_user_identity.sh revoke`) removes it. It never adds a
  bare `user` prefix.

No other repo-owned script or runbook adds a caller to either allowlist. The
Remote Alpha ES upgrade does not write the allowlist, and the service upgrade
changes only a single-segment `operator` entry of AGS's or ARS's, which it
turns into `operator/local`.

## ES

### Required config groups

- `http`
- `tls`
- `security`
- `authorization`
- `dependencies`
- optional `admission_policy`
- `verification`
- `workload_vault_auth`
- `state`
- `nomad` for `:submit`
- `execution` for `:submit`

### Required fields

- `security.bootstrap_issuer_common_name`
- `authorization.allowed_spiffe_path_prefixes`
- `dependencies.artifact_registry.*`
- `dependencies.execution_governance.*`
- `runtime_config.workload_zone_vault_config_ref.digest`
- `verification.trust_model.*`
- `verification.provenance.*`
- `verification.derivation_attestation.*`
- `verification.workload_identity_binding.*`
- `workload_vault_auth.default_mode`
- `state.dir`: ES loads a config without it, and does not start without it (see "state" below)
- no field for the owner policy: it is in the installation database, and ES does not start without one (see "The owner policy" below)
- `nomad.base_url`, `nomad.server_name`, `nomad.root_ca_file`, `nomad.server_spki_sha256`, `nomad.datacenter`, `nomad.timeout_seconds`, `nomad.token_file` when submit is enabled (see [Nomad HTTPS](#nomad-https))
- `execution.staging_root_dir`, `execution.results_root_dir`, `execution.base_image`, `execution.runtime_support_binary`, `execution.spire_workload_api_socket_path` and `execution.retained_result_auth.*` when submit is enabled (each is listed for full execution under this section's Minimal valid configuration below); ES refuses to start if any of them is missing
- `execution.runtime_profiles.agent.*` only when the agent runtime profile is enabled

### Required external dependencies

- ARS over HTTPS
- EGS over HTTPS
- Nomad for real execution submit
- Docker under Nomad for container runtime
- local filesystem storage for retained result bundles outside the staging root
- workload-zone Vault config reference installed in ES startup config, with the blob available through ARS
- the current workload-zone Vault blob must satisfy the `internal/contracts/runtimeconfig.WorkloadZoneVaultConfigBlob` schema

### Minimal valid configuration

- all verifier algorithms must be `ed25519`
- verifier key IDs and public keys must match the active EGS and AGS signers
- ES refuses at startup a verifier public key whose private seed is one byte repeated, the keys of the example configurations (see "Signing keys" above)
- all dependency base URLs must be absolute `https://` URLs
- `dependencies.artifact_registry.timeout_seconds` and `dependencies.execution_governance.timeout_seconds` must be at most 3600 (one hour), the same limit as the `http.*_timeout_seconds` fields (see "Shared Conventions"); ES refuses a larger value at startup
- the trust read of each Prepare, each Submit and each `GET /health` waits
  for EGS at most `dependencies.execution_governance.timeout_seconds` or
  four fifths of `http.write_timeout_seconds`, whichever is shorter, so a
  caller that sends its whole request at once gets ES's answer before the
  write timeout closes the connection (`.docs/system_overview/contracts.md`,
  section 8)
- a Submit as a whole also ends at four fifths of `http.write_timeout_seconds`
  after its headers, its wait for Nomad included
  (`.docs/execution_lifecycle/contracts.md`, section 6), so a disk or a Nomad
  that needs longer needs a longer write timeout
- when submit is configured, `dependencies.execution_governance.timeout_seconds`
  plus `nomad.timeout_seconds` must be at most 60: a Submit judges its
  artifacts under a second trust read immediately before it sends the job to
  Nomad, and the revocation runbook's two-minute wait after EGS's restart
  covers ES's wait for that read and for Nomad. Nomad sets no limit of its
  own on recording a job ES stopped waiting for, so the runbook lists the
  runs again after Nomad was slow or did not answer
  (`.docs/system_overview/contracts.md`, section 8)
- `authorization.allowed_spiffe_path_prefixes` must contain the SPIFFE path prefixes allowed to call the ES execution and lifecycle APIs
- ES validates each allowed SPIFFE path prefix as a relative path prefix with
  at least two non-empty segments, no leading or trailing slash, and no `.`,
  `..`, or empty segment. Prefixes such as `service/release-bot` and
  `operator/local` are accepted; `service`, `operator`, `/`, `.`, `..`,
  `service//release-bot`, `service/./release-bot`, and
  `service/../release-bot` are rejected.
- Every segment must use only `A-Z`, `a-z`, `0-9`, `.`, `-`, and `_`, the
  SPIFFE ID path characters, so white space, a full
  `spiffe://execution.internal/...` ID, a query, or percent encoding is also
  rejected: no authenticated caller path could match such a prefix. ARS, AGS,
  and ES share this rule through `internal/callerallowlist`.
- A prefix whose first segment is `workload`, in any letter case, such as
  `workload/codex-agent`, is rejected: workload identities are never callers
  (`contracts.md` section 3A).
- ES authorization keeps exact-or-subpath matching after config validation:
  `service/release-bot` authorizes `service/release-bot` and
  `service/release-bot/provider`, but not `service/release-bot-evil`.
- `workload_vault_auth.default_mode` must be `vault_identity_jwt`
- `workload_vault_auth` no longer carries per-workload selectors in the current slice; ES consumes workload-zone vault runtime fields directly and applies only the configured default auth mode
- `workload_vault_auth.default_mode` is current ES config residue and bounded
  current behavior, not a generalized runtime-auth-plan contract
- `admission_policy.configured_static_script_literal_deny` is retired, and ES
  refuses to start with it: remove it from the config. It compared text in one
  file of a script and protected nothing. What ES may run is decided by the
  owner policy (below)
- `admission_policy.workload_grants` is ES deployment/admin configuration
  for the owner's workload grants (Workstream F slice F1): the list of egress
  lanes and at most 32 exact-match rules, each keyed on publisher principal
  (the AGS caller that published the artifact), caller principal (the ES
  caller, as ES authenticated it over mTLS), evidence signer key ID, artifact
  type and runtime profile. A run whose signed evidence requests the network
  needs a rule that names its publisher and its caller and grants an egress
  lane, and is otherwise refused with `403 network_access_not_granted`. The
  signed request alone gives no network. The
  field rules, the startup refusals and the evaluation are in
  `.docs/execution_lifecycle/contracts.md`, section 5B. No setting turns
  grants off: a configuration without grants admits only runs that request
  no network.
  - A list of allowed hosts and ports limits where a run connects, not what
    it sends: a program that may talk to a site where anyone can store
    something, such as a code host, can send data there. Allow such a host
    only for runs that hold nothing secret. ES has no such list yet (WI-4).
  - A rule's `signer_key_id` must be `verification.provenance.key_id`, the
    only key ES admits artifact evidence from, and its `runtime_profile`
    must be `static-script/default` or `agent/v1`.
  - Until WI-3, ES refuses to start when a rule for `agent/v1` grants an
    egress lane with `reaches_workload_vault=true`. Before WI-4 that is the
    only kind of lane, so a rule for `agent/v1` grants none.
  - A rule's `caller_principal` must be a caller that
    `authorization.allowed_spiffe_path_prefixes` admits, and both principals
    need at least two path segments. Neither may be a workload identity:
    workload identities are never callers (`contracts.md` section 3A).
  - The registered workload identity names (`workload_identities`) and a
    rule's `workload_identity` land with WI-3; until then ES refuses both as
    unknown keys.
  - Today's grants, written by the example configurations,
    `scripts/72_supported_local_setup.sh` and the Remote Alpha ES upgrade
    (`scripts/internal/remote_alpha_upgrade_es.py migrate-config`), give the
    lane `unrestricted` to `static-script` runs on
    `static-script/default`, and none to runs on `agent/v1`, for each
    `<prefix>` in `authorization.allowed_spiffe_path_prefixes`, where
    `spiffe://execution.internal/<prefix>` is both the publisher and the
    caller, signed with the provenance key. A prefix whose first segment is
    `user`, in any letter case, gets no grant: a person's caller gets a
    network only where the owner writes a rule that names it. A tool that
    writes its own ES configuration must write grants for the runs that need
    a network.
  - ES reads `es.json` with exact keys: it refuses a key repeated in one
    object and a key that matches a field only in another letter case,
    anywhere in the file. `scripts/10_health_check.sh` refuses a repeated key
    anywhere too, and a key in another letter case along the path it reads
    (`admission_policy`, `workload_grants`, `rules`, `egress_lane`). So for
    every file ES starts with, it reports the lanes ES reads; for a file ES
    refuses only for a key elsewhere, it still prints its line.
  - While any rule grants the lane `unrestricted`, readiness reports
    `workload_egress_unrestricted=true`: `scripts/10_health_check.sh`
    prints that line in its "workload grants" section. It is a `Temporary
    compatibility edge` that WI-4 removes.
- `verification.derivation_attestation.*` and `verification.workload_identity_binding.*` remain required because the current ES startup path still constructs those verifier shapes
- those two verifier config groups are current configuration/startup-verifier residue, not active shared-kernel authorization meaning and not a settlement of Workstream E runtime-config ownership or Workstream F runtime-identity handoff
- `runtime_config.workload_zone_vault_config_ref.digest` must point at the current workload-zone Vault config blob in ARS
- if `nomad` and `execution` are omitted, ES can still support `:prepare` but not `:submit`.
  A config with a submit setting that is present but blank (only white space)
  is refused, not treated as prepare-only.
- `execution.retained_result_auth.store_id`, `execution.retained_result_auth.key_id`, `execution.retained_result_auth.key_file` and `execution.runtime_identity_tmpfs_size` are submit-only: setting them alone does not configure submit, and ES refuses to start when submit is not configured and any of them is set, naming that field and saying to configure submit or remove it
- the caller allowlist is deployment-configured rather than hard-coded in ES; section "Callers the repository's configs allow" above lists the callers each repo-owned config, script and runbook puts in it
- no repo-owned config adds a caller other than the operator; prefer a narrow allowlist such as `["operator/local", "service/release-bot"]` over a broad `service/` prefix
- a named person or agent gets an exact `user/<name>` entry, never a bare `user` prefix; on the Remote Alpha box only `scripts/remote_alpha_user_identity.sh` adds and removes these entries (`.docs/system_overview/remote_supported_host_alpha.md`, section "Remote Alpha User Caller Identities")
- optional `security.namespace_issuers`: a list of `{"path_prefix": "<namespace>", "issuer_certificate_sha256": "<64 lower-case hex>"}` bindings that tie a caller namespace and one client CA to each other, so that CA vouches for no path outside the namespace and no other CA vouches for a path in it (`contracts.md` section 3A); startup refuses a malformed entry, a `workload` namespace, one CA bound twice, and equal or nested namespaces; on the Remote Alpha box the user identity helper writes `user` bound to the user CA with every `allow` and removes it with `revoke --remove-ca`
- for full end-to-end execution verification, include:
  - `nomad.base_url` (`https://<loopback IP>:<port>`)
  - `nomad.server_name`, `nomad.root_ca_file` and `nomad.server_spki_sha256`
  - `nomad.datacenter`
  - `nomad.token_file`
  - `execution.staging_root_dir`
  - `execution.results_root_dir`
  - `execution.retained_result_auth.store_id`, `key_id`, and `key_file` (submit-only)
  - `execution.base_image`
  - `execution.runtime_support_binary`
  - `execution.spire_workload_api_socket_path`
  - optionally `execution.runtime_identity_tmpfs_size` (submit-only)
- to enable the agent runtime profile, include:
  - `execution.runtime_profiles.agent.enabled=true`
  - `execution.runtime_profiles.agent.image`
  - `execution.runtime_profiles.agent.max_timeout_seconds`
  - `execution.runtime_profiles.agent.max_cpu`
  - `execution.runtime_profiles.agent.max_memory_mb`
  - `execution.runtime_profiles.agent.max_processes`
- `execution.staging_root_dir` is a writable host-local staging root
  - the launcher `scripts/05_start_es.sh` refuses `execution.staging_root_dir`,
    `execution.results_root_dir` and `execution.spire_workload_api_socket_path`
    when they have white space around them or hold a colon, a control character,
    U+FFFD or a lone surrogate, which ES, Python and `docker run -v` could read
    as different paths
  - the current slice-0 operator path requires that host path to be mounted into the ES container at the exact same absolute path with no translation
  - that same-path requirement is a current deployment constraint of the bounded Nomad/Docker slice, not a client-facing governed-execution contract
  - submit-enabled startup creates missing directory components without
    following symlinks, reopens the configured root under descriptor custody,
    probes staging for exclusive run-root creation and actual no-follow refusal,
    and separately probes results for exclusive temporary creation and
    no-replace publication; failure is a startup error with no fallback
  - each new run root is created exclusively, held by parent/root descriptors,
    and never adopted or reopened from a pre-existing path; only the private
    keyed handoff, which has no production caller, completes the root that a
    stopped attempt at the same run left
    (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`,
    section 5)
  - it backs run-scoped payload, run, and mount staging, and the same visible
    root remains retained on every post-claim return
  - failed, partial, ambiguous, accepted, terminal, canceled, lost, unknown,
    and result-publication outcomes all retain `<staging_root>/<run_id>`
  - ES does not quarantine, rename, scan, or recursively delete a run root;
    automatic whole-root reclamation is not implemented
  - it backs run-scoped payload, run, and mount staging while the workload may still depend on those bind mounts
  - in the isolated resolved-plan/custody candidate, every successfully claimed `<staging_root>/<run_id>` is retained, including materialization failure, ambiguous registration and terminal success; no whole-run-root reclamation authority exists yet
  - this interim rule increases disk use and sensitive-material residence; before environment-bound operational/rollout acceptance, accumulated-root/result/probe capacity and residence bounds must be selected and enforced with an explicit reclamation owner and authority or an enforceable bounded operating disposition; development-source acceptance selects none of these
  - for the selected supported-local `service-root-v1` profile only, canonical setup exclusively provisions the two fresh configured roots as UID:GID `0:0`, exact directory mode `0755`; this is a static root-service provision, not permission to widen the private `0750` per-run staging or result directories
  - prepare-only bring-up, ES launch, and full-profile submit-readiness share a read-only proof-binding, owner/mode, service-image/config, and exact same-path read-write mount check for that profile; the ordinary operator needs inspection access rather than write authority to those service-owned roots; generic no-profile readiness still checks caller writability and does not create missing roots
  - the bounded setup helper retains each initialized root's no-follow descriptor through a final visible pair check; it refuses name/identity drift without repair, while `mkdir` and later descriptor acquisition under the operator-owned proof parent do not establish an atomic creation identity against arbitrary concurrent interference
  - setup retains a fixed, path-free safe projection of that static root owner/mode check in proof evidence; the projection explicitly does not claim the future container's identity or behavioral capability
  - `/execution/run` remains a host-backed writable execution workspace and is not guaranteed non-sensitive
  - `/execution/staged` and caller-visible `/execution/mounts/...` remain host-backed copies of governed artifact content
  - ES does not semantically inspect payloads or mount contents for secrecy
  - a future infra manager may replace the current host-path backing with named volumes or other managed attachment semantics if it preserves the ES-local runtime contract inside the task
- `execution.results_root_dir` is a writable ES-owned retained-results root
  - it must be an absolute local filesystem path
  - it must be separate from `execution.staging_root_dir`; lexical separation
    is only an early non-mutating configuration check, not physical proof
  - staging and results are qualified together as one operation-local root
    set before startup provisioning, Submit claim, and every named result-side
    mutation; descriptor-held canonical objects and topology, not configured
    spelling, must prove that neither root aliases or contains the other
  - Linux uses complete `statx` identity including mount ID, no-follow
    canonical `/proc/self/fd` rewalk, and a bounded mount-ID-selected
    `/proc/self/mountinfo` record to compare source coordinates; Darwin uses
    `F_GETPATH`, descriptor identity, `fstatfs`, and bounded `getfsstat`, and
    rejects same-FSID distinct presentations as unprovable
  - Linux keeps complete valid `nsfs` namespace-object records in the bounded
    mount snapshot but classifies their source-grounded `kind:[decimal-inode]`
    roots as opaque, never as pathname coordinates; only canonical pathname
    roots are coordinate-eligible, and a descriptor-selected opaque root fails
    before effects rather than using its mountpoint or configured spelling
  - supported opaque namespace kinds are exactly `mnt`, `net`, `uts`, `ipc`,
    `pid`, `user`, `cgroup`, and `time`; malformed labels, child-view aliases,
    and other non-path root classes fail closed, and this record recognition
    does not support `nsfs` as an execution-root filesystem
  - ambiguous dual-missing roots under one deepest existing lookup object
    fail closed; startup creates at most one missing component per proof and
    requalifies before the next component or other effect
  - an existing retained bundle may still be served when staging or its run
    is absent; a read never provisions a missing results root, and topology
    refusal never falls through to Nomad
  - submit requires `execution.staging_root_dir` and `execution.results_root_dir` to resolve to the same target owner UID:GID; the retired Remote Alpha readiness and service-user helpers no longer inspect or certify that property
  - submit-enabled startup and retained-result operations qualify every path
    component without symlink traversal and keep the configured root plus the
    run-scoped result directory under descriptor-held identity custody
  - ES stores retained terminal result bundles under `<results_root>/<run_id>/result.tar.gz` by syncing a complete temporary object and publishing it with the existing platform no-replace rename primitive
  - when validated ownership-normalization evidence exists for a completed run, ES preserves it under `<results_root>/<run_id>/ownership-normalization.json`; this has no staging-mutation consequence
  - retained-result packaging and repeat reads fail closed on an existing final bundle whose owner, mode, link count, size, digest, identity, or stable path is wrong; an existing final bundle is never owner- or mode-reconciled in place
  - newly constructed unpublished result objects receive their governed modes; existing run directories, final bundles, and normalization evidence are validated without in-place metadata repair
  - retained bundles and retained staging are independent current surfaces
  - retained bundles are opaque to ES callers and are fetched through `GET /v1/executions/{run_id}/result`
  - this is a bounded current-slice terminal output contract, not a general runtime-output platform or Control Plane state store

The physical-separation implementation is candidate behavior until the
required running-deployment observation, repaired-helper mounted alias
fixtures, native linux/amd64 and linux/arm64 validation, and fresh independent
audit complete. Those gates were deferred until after local implementation;
they were not passed or waived.
- `execution.retained_result_auth` is a configured-Submit prerequisite for the isolated R1 candidate
  - ES refuses to start when submit is not configured and any of `store_id`, `key_id` or `key_file` is set; these fields do not make submit configured themselves, so configure submit or remove the field
  - `store_id` and `key_id` are stable non-secret 1–32 byte ASCII identifiers matching `[a-z][a-z0-9_-]{0,31}`
  - `key_file` is a clean absolute path with a non-root parent directory, outside the folders that runs reach ("Folders that runs reach"), to an externally provisioned regular file containing exactly 32 raw HMAC-SHA-256 key bytes; `/key` and `/` are outside the supported placement contract; ES itself has no default, generator, fallback, reuse of an existing service key, or automatic rotation for it. On the Remote Alpha box, the `provision-key` command of the ES upgrade script (`scripts/internal/remote_alpha_upgrade_es.py`) writes such a file from 32 random bytes, or accepts an existing one when it is a regular file with one link, owned by ES's user, with mode `0400` or `0600` and exactly 32 bytes, in a parent directory that is no symbolic link, is owned by ES's user or root and is not writable by group or others; it does not check that the file is outside the staging and results roots, which ES checks when it starts. The box's first ES upgrade made its key that way, and each later upgrade only checks that the key is still there. Elsewhere the operator provisions it
  - exclusion compares the key path with the effective `Clean(TrimSpace(root))` staging/results roots and with the folder of the SPIRE socket's path, trimmed and cleaned in the same way; no-follow key lookup preserves every component of the canonical configured key path, including a space in a parent component
  - supported-local setup requires the two stable non-secret identifiers and the key-file reference through trusted operator inputs `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID`, `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID`, and `SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE`, which name a key on the host that runs ES
  - the key reference must be lexically outside the setup proof workspace; this lexical check does not prove physical alias isolation or safety against a same-UID process
  - the supported-local proof workspace path must be a clean, single-leading-slash absolute non-root spelling; root, equality, and either ancestor/descendant overlap with the key reference fail closed before setup writes anything, while distinct sibling components remain distinct
  - the setup script dispatches a requested action once when run as a file or through a `bash -s -- setup` stdin transport with explicit `EXECUTION_SUBSTRATE_REPO_ROOT`; sourcing it exposes production functions without dispatching setup
  - ES loads and privately owns the key once at configured-Submit service initialization. `BRINGUP_PROFILE=prepare-only` changes bring-up/readiness sequencing, not `Config.SubmitConfigured()`; this canonical setup retains Submit configuration, so key loading and execution-root capability qualification still run before ES listens. Only genuinely Submit-disabled service configuration avoids those startup prerequisites
  - the file and its parent are opened without symlink traversal and checked for owner/access/identity and stable 32-byte content; failure stops configured Submit without repair or key-path/value diagnostics. The check of the folders above it comes first and names the folder to repair ("Paths a service trusts")
  - trusted operator inputs and generated ES configuration may carry only the identifiers and key-file reference; raw key bytes are forbidden from environment variables, argv, logs, generated proof assets, manifests and archives. Neither key bytes nor the key path enters workload environment, execution plan, captured material, Nomad, runtime mount, authority handoff or public diagnostic
  - static key-file checks and separate storage do not prove isolation from an arbitrary same-UID process or physical alias; actual deployment isolation/exposure, key loss and rotation remain environment-bound operational/rollout acceptance gates, not facts established or requirements removed by development-source acceptance; no recovery or rotation behavior is selected here
  - authenticated `result.commit.v3` is private result-byte eligibility evidence plus the binding of the result to its run submitter, which `result` checks against the caller, and to how the workload ended; it is not execution success, lifecycle truth or reliable-submit state; legacy unmarked finals, and finals with only a `result.commit.v1` record, stay unavailable
- The bounded private codec-3 synthetic replay fixture injects a separate
  32-byte PB1 binding key and a separate 32-byte envelope key in tests only.
  They are not retained-result authentication keys and are not read from or
  added to ES configuration, startup, environment, argv or production files.
  Future operator-provisioned key custody and state-path configuration need a
  separately governed decision; this private source does not enable runtime.
- the isolated candidate qualifies staging and results roots as one normalized
  pair from one configuration snapshot: absolute, component-wise no-symlink,
  distinct non-overlapping backing objects with a matching owner model
- configured-submit startup proves required local root and no-replace capabilities
  by behavior; failure stops startup without fallback
- a Submit-disabled service does not create run staging; a prepare-only bring-up profile does not itself disable Submit in the generated ES configuration

- the runtime identity contract no longer requires ES-local identity plumbing configuration
- ES currently backs the injected runtime identity endpoint with a memory-backed tmpfs workspace under a run-scoped subtree rooted at `/run/es-runtime-identity/`
  - this backing workspace is not persisted to host staging
  - `execution.runtime_identity_tmpfs_size` controls that ES-owned backing workspace and defaults to `1048576` bytes (`1 MiB`); it must not exceed `8388608` bytes (`8 MiB`). It is submit-only: ES refuses to start when submit is not configured and it is set, and it does not make submit configured itself, so configure submit or remove the field
- slice `1A` and `1B` additionally require:
  - `execution.runtime_support_binary`: absolute path to the platform-owned runtime supervisor/helper binary staged into the workload task
  - `execution.spire_workload_api_socket_path`: absolute path to the local SPIRE Workload API Unix socket source that ES records and later bind-mounts into the helper-private runtime path
  - the runtime-support source must be a stable, no-follow, single-link regular
    file of at most 32 MiB at startup validation and submit capture
  - normalized workload-zone Vault CA and selected system CA inputs are each
    limited to 256 KiB; the combined workload TLS bundle is limited to 524,289
    bytes. These are explicit compatibility/security bounds and add no config
    fields.
- the agent runtime profile `agent/v1` runs without a workload identity, without workload-zone Vault settings and, until WI-4, without a network; `.docs/execution_lifecycle/contracts.md`, section 6 (agent runtime profile), is its contract. When `execution.runtime_profiles.agent.enabled` is true, ES startup requires:
  - `execution.runtime_profiles.agent.image`: the image, written `<name>@sha256:<64 lowercase hex digits>` without a tag; `docker image inspect --format '{{index .RepoDigests 0}}' <image>` prints this form for an image that was pulled from a registry
  - `execution.runtime_profiles.agent.max_timeout_seconds`: the longest time a run may ask for and the time a run gets that asks for none, 1 to 86,400 seconds
  - `execution.runtime_profiles.agent.max_cpu`: the most CPU a run may ask for, in Nomad's MHz, and what a run gets that asks for none; 100 to 2,147,483,647
  - `execution.runtime_profiles.agent.max_memory_mb`: the same for memory, in MiB; 64 to 2,147,483,647
  - `execution.runtime_profiles.agent.max_processes`: the most processes and threads one run may have at a time, 32 to 32,768; every run gets this limit, and ES's supervisor and Docker's init process take about 20 of it, and more where a run may use many CPUs (`.docs/execution_lifecycle/contracts.md`, section 9)
  - the image must be present in the Docker daemon used by Nomad before `scripts/10_health_check.sh` reports `submit-ready`, and Nomad must keep it (`gc { image = false }`)
  - Nomad must be 2.1.1 or later: Nomad never starts an agent run on an older client, so the run stays `submitted`
- `execution.runtime_profiles.control_plane_normal_shell`, which configured the retired `control-plane-normal-shell/v1` profile, is no longer a key ES knows: ES refuses to start with an `es.json` that still has it. `sudo scripts/remote_alpha_upgrade_es.sh drop-retired-profile` takes it out of a Remote Alpha box's `es.json`, with the workload grants for that profile, and adds nothing.
- for the containerized operator bring-up path:
  - the default generated control-plane image now bundles `/usr/local/bin/es-runtime-support`
  - the long-lived ES process keeps `execution.spire_workload_api_socket_path` as a submit/runtime input, may validate only its config shape at startup, and does not need direct raw-socket traversal or `stat(2)` authority there
  - operator bring-up and submit-readiness must still validate that the configured host SPIRE socket path exists as a local Unix socket before claiming submit-ready; the retired Remote Alpha service-user route makes no apply-ready claim
  - runtime-helper failure to validate or reach that helper-private raw SPIRE path remains explicit and fail closed; the workload must not receive raw SPIRE socket access
  - that host socket path is current ES deployment input, not workload-visible contract; future infra-managed attachment can replace the bind form if it preserves the helper-private raw SPIRE boundary
- for fresh Linux workload-zone VMs, `scripts/70_linux_setup.sh` now installs Docker, Vault, Go, the pinned Nomad release and the weekly update window ([Host Updates](remote_supported_host_alpha.md#host-updates)), writes the current single-node `/etc/nomad.d/nomad.hcl` with bind mounts enabled and Nomad Docker image cleanup disabled, and then tries to qualify the root-managed `nomad.service` baseline
  - that helper does not silently claim success if the host still needs manual root investigation, cannot start `nomad.service`, reports `DevMode=true`, or still leaves `cpu.totalcompute=0`
  - if the helper had to add the current operator user to the `docker` group, the user must log out and back in before treating the VM as qualified for repo scripts
  - a nonzero exit from that helper means the VM is not yet a supported substrate baseline for this slice
  - if that helper reaches a root-managed non-`-dev` Nomad service but the ready node still reports `cpu.totalcompute=0`, qualify the host by behavior rather than by platform label: inspect whether the guest actually exposes CPU-frequency data through `cpufreq` sysfs, `/proc/cpuinfo` `cpu MHz`, or SMBIOS processor `Current Speed`
  - on the Apple Silicon Mac that was the supported local reference host until 2026-12-18 ([host qualification](supported_linux_host_qualification.md) section 5), Lima `qemu` + Ubuntu 24.04 arm64 qualified under the real `nomad.service` path without override, while the investigated Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles exposed no usable natural-compute inputs there; `dmidecode` and `cpufrequtils` only confirmed that gap and did not make those profiles supported
- slice `1A` and `1B` intentionally narrow workload compatibility:
  - the helper runs as `0:0`
  - the workload runs as fixed UID:GID `10000:10000`
  - the workload gets no supplemental groups and no privilege-escalation path
  - root workloads and arbitrary image-user execution are out of scope for this slice
- workloads should rely on `EXEC_WORKLOAD_IDENTITY_ENDPOINT` for endpoint discovery rather than on any fixed socket path
- `EXEC_WORKLOAD_IDENTITY_ENDPOINT` remains bounded workload-visible
  discovery only. It is not raw SPIRE socket exposure, Vault token brokerage,
  runtime-config authority, or a secret payload.
- ES does not broker Vault tokens, Vault secrets, JWT-SVID payloads, leases,
  Codex credential material, or credential payloads.
- runtime-config refs, `authority_handoff.runtime_config_refs`, ARS blob
  storage/read mechanics, digest-only runtime-config refs, and
  `workload_vault_auth.default_mode` remain Workstream E surfaces or config
  residue; they are not runtime-identity or credential authority.
- ES `/health` does not include Nomad readiness in the current slice; Nomad availability is verified separately during bring-up and submit/lifecycle checks
- The primary bring-up/check path distinguishes:
  - service health: ARS, EGS, AGS, and ES public health surfaces
  - prepare-ready: service health plus successful workload-zone Vault runtime-config blob verification through ARS, including structural validation of any supplied Vault CA bundle
  - submit-ready: prepare-ready plus ES submit config present (including a `nomad.token_file` that is a regular 0400/0600 file), Nomad presenting the pinned certificate over TLS 1.3 with at least 14 days of validity left, Docker available, the image of an enabled `agent/v1` profile present and protected from Nomad's image cleanup, Nomad leader present, Nomad enforcing ACLs with no anonymous policy (read with the observer token named by `NOMAD_TOKEN_FILE`), and exactly one ready Nomad client node that exposes positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network

Minimal vault-auth example:

```json
{
  "workload_vault_auth": {
    "default_mode": "vault_identity_jwt"
  }
}
```

### state

`state.dir` names the folder of ES's installation database,
`es-state.sqlite3`. Today it holds the installation (a random 32-byte ID and
an epoch), ES's trust floor (`.docs/system_overview/contracts.md`, section 8,
"Trust floor"), the owner policy with its own floor ("The owner policy" below),
the record of ES's admission decisions
(`.docs/execution_lifecycle/contracts.md`, section 5C) and the run records
(`.docs/execution_lifecycle/run_record.md`); further control state of the
installation is to join this database rather than a second store.

- `state.dir` must be an absolute path without a trailing slash, `.` or `..`,
  in valid UTF-8, with no control character such as a line break or a tab and
  no U+FFFD, and, when submit is configured, neither inside nor around a
  folder that runs reach ("Folders that runs reach"). ES loads a
  config without it and refuses to start without it. `scripts/05_start_es.sh`
  mounts it into ES's container exactly as written, and refuses a colon in it,
  which `docker run -v` reads as a separator.
- The folder must exist, belong to the user ES runs as, and have no group or
  other permission bits (mode `0700`). The database and its `-wal`, `-shm`
  and `-journal` files must be regular files of that user with one link and
  no group or other bits. ES refuses to start on anything else.
- Every folder above it, up to `/`, must be a folder, not a symbolic link, that
  belongs to root or to the user ES runs as, and that group and others cannot
  write unless it has the sticky bit, as `/tmp` has: anyone else who could
  write one could put an older copy of the database in the folder's place. Name
  `state.dir` by a path with no link in it. ES, `es state init` and `es state
  mark-restored` refuse anything else among the folders they can see. ES in a
  container sees only the folders bound into it, so `scripts/05_start_es.sh`
  checks `state.dir` and the host's folders above it by the same rule, for the
  user ES runs as, before every start, and does not start ES otherwise.
- When `state.dir` lies on a volume of its own, start ES only after that
  volume is mounted, and keep no database under its mount point: ES would
  open that one instead, and no check of ES can tell.
- The database is the whole folder, not one file. ES writes each new floor
  and each entry of the record into `es-state.sqlite3` itself and syncs it, on
  macOS with `F_FULLFSYNC` as ARS does, before it uses it; while it writes, `es-state.sqlite3-journal`
  holds what the next open needs to undo a write that a crash cut short. Copy
  or move the folder only while ES is stopped, and after a crash leave
  `es-state.sqlite3-journal` where it is.
- Move nothing either, and copy nothing onto these files, while `es policy
  install`, `es state init`, `es state mark-restored` or `es decisions trim`
  runs. After its write, each reads the whole database at its path again, and
  says that it is done only when the change is there. Those that change a
  database also look right before the write whether the one that they opened is
  still at its path and nothing else wrote to it. Otherwise a command ends with an
  error. When that error says `the write was stored`, the database at the path may
  not have the change, or not any more: find out what changed there, put the
  right database back, and run the command again when the change is not in it. A
  command may miss what is moved or copied there while it reads the database
  again, and cannot see what comes later.
- When ES cannot tell whether a new floor reached the disk, as after a disk
  error at the last sync of a write, it refuses every EGS answer under the
  floor it then reads back until it has stored a higher one: check the disk
  that holds `state.dir`, then restart ES. Each start of ES writes the floor
  it reads again, and trusts it only once that write commits, so a
  restarted ES never trusts a floor that the disk may not hold, even after
  a crash right after such a write. When that write fails, ES logs
  `ES could not write its trust floor, sequence <n>, again at start` and
  refuses the same.
- ES never creates the database itself: a database made again after a loss
  would start at the lowest floor and accept trust ES had already left behind.
  On a new host, run once, before ES first starts: `es state init -config
  <es.json> -highest-egs-revision 0`. On a host where ES ran before without
  this database, give the highest `publication.update_revision` EGS ever
  published there. It becomes ES's trust floor. The new floor names no lists,
  so ES accepts EGS trust only under a higher sequence: set
  `publication.update_revision` above that value and restart EGS before you
  start ES. `-highest-egs-revision` takes a whole number from 0 to
  9007199254740990, one below the highest sequence EGS can sign, so that EGS
  can always publish above the floor. It prints the installation's ID, which
  the owner policy needs.
- One ES at a time: ES holds the database's lock while it runs, and a second
  ES, any `es state` or `es decisions` command and `es policy install` and `es
  policy show` on the same folder are refused.
- That lock holds only among the processes of one kernel, so keep `state.dir`
  on storage that only the host ES runs on writes, and that no sync tool
  copies. To tell local storage from shared storage, ES checks only the type
  of file system: ES, `es state init` and `es state mark-restored` accept ext4,
  xfs, btrfs and tmpfs, and APFS on macOS, and refuse any other, and a
  database file mounted from one. That refuses the common shared file
  systems, NFS, SMB, sshfs, 9p, virtiofs and other FUSE file systems, and
  overlay. No check of ES can see a disk that two hosts or VMs mount at once,
  a disk image kept on a shared folder, or a folder that a sync tool such as
  iCloud Drive, Dropbox, OneDrive or Syncthing copies between hosts: each is
  an allowed file system to ES, two ES could then write their floors over
  each other, and a sync could put an older floor back. Never keep
  `state.dir` there. In a VM, keep `state.dir` on the VM's own disk, never on
  a folder shared with its host. Docker Desktop for macOS, which is not a
  supported host, runs ES's container in a Linux VM: ES refuses a
  `state.dir` that Docker Desktop shares from the Mac through virtiofs or
  gRPC FUSE, which reaches ES as a FUSE file system, but a share that Docker
  Desktop keeps as a copy inside the VM, synced with the Mac, is a sync tool
  that ES cannot see, so never keep `state.dir` on one. On tmpfs, which a
  reboot empties, ES then finds no database and refuses to start.
- Keep a record of the highest `publication.update_revision` off the host,
  with each change of EGS's `runtime_trust`, and of each revision of the owner
  policy: the restore rule below needs both.
- Restore rule: after you have put a copy of the database in place, or rebuilt
  the host with one, or reverted a snapshot of the host or of its VM, stop ES
  and tell it that its database is an old copy: `es state mark-restored -config
  <es.json> -highest-egs-revision <n> -highest-policy-revision <p>
  -policy-digest <d>`. The command copies nothing back. From that record, `<n>`
  is the highest `publication.update_revision`, `<p>` the number of the newest
  revision of the owner policy, and `<d>` its digest: `sha256:` and what
  `sha256sum policy-<p>.json` prints. When there never was an owner policy,
  `<p>` is 0 and `-policy-digest` is left out. It raises the installation's
  epoch by one and sets the trust floor to the higher of the restored floor and
  `<n>`, with no lists, so ES then accepts EGS trust only under a higher
  sequence: set `publication.update_revision` above the floor that `es state
  mark-restored` prints and restart EGS before you start ES. When `es state
  mark-restored` fails, it names the cause on one line: fix it and run it again
  before you start ES, which would otherwise run on the restored floor. The
  record of admission decisions goes on after the copy's newest entry; what ES
  recorded after the copy was made is only in the database you replaced and in
  what you exported. A run that ES admitted after the copy was made has no run
  record then: its Nomad job and its kept result say who submitted it, as long
  as they are there. When the database is lost with no copy, run `es state
  init` with `<n>` instead, and raise EGS the same way. That makes a new
  installation with a new ID, so it needs a new revision 1 of the owner policy.
- `es state mark-restored` sets the owner policy's floor in the same way, with
  the digest, and ES does not start under an older revision: install the
  revisions that the copy does not have, in order, with `es policy install`.
  Take them only from your record. The copy does not know which keys a later
  revision took out, so it still accepts what a stolen one signs. ES refuses a
  revision `<p>` with another digest than `<d>`. A wrong revision before it is
  only seen at the next one, which then does not fit: put the same copy in
  place again and start over. At the end, `es policy show -config <es.json>` says
  whether this ES takes the newest one.
- No tool lowers the floor. When `es state init` or `es state mark-restored`
  was given too high a value, raise EGS's `publication.update_revision` above
  it, or stop ES, remove the files in `state.dir` and run `es state init` with
  the right value, which makes a new installation. Removing them removes the
  owner policy and the record of admission decisions too: export the record
  first, as below. It also removes the run records, and then a run's Nomad job
  and its kept result say who submitted it, as long as they are there. When
  `-highest-policy-revision` was too high or `-policy-digest` was wrong, ES does
  not start: put the same copy in place again and run `es state mark-restored`
  with the right ones.
- `es state init` makes the database under a name of its own,
  `es-state.sqlite3.init-` and 32 hexadecimal digits, and names it
  `es-state.sqlite3` once it is complete, and only while nothing has that name.
  So it never changes or removes a database that is there or comes there
  meanwhile. Stopped part-way, it leaves the whole database or none. Files whose
  names begin with `es-state.sqlite3.init-` are what it did not finish: remove
  them when no `es state init` runs.
- Read the record of admission decisions with ES stopped, as the user ES runs
  as: `es decisions export -config <es.json> > <file>`. It writes the entries
  to standard output as they are stored, the oldest first, one JSON object on
  each line, and then one line to standard error that names the installation,
  its epoch, the first and the last entry, and the hash of the last. With
  `-after <n>` it writes only the entries after number `<n>`, and fails when
  the record ends before `<n>`. It checks the whole record as it reads, and
  fails on one that does not add up. Keep the file where only you can read it:
  it is as private as the record.
- Remove old entries only from a record you have exported, and keep that copy on
  another host. With ES stopped, run
  `es decisions trim -config <es.json> -through <n> -hash <hash>`, which
  removes the entries up to number `<n>`. `<hash>` is the `previous` value of
  the entry after `<n>` in your copy. The command removes nothing when entry
  `<n>` of the record has another hash, so it removes no entry that differs from
  your copy. The newest entry always stays, because the next one names its hash:
  to remove all others, give the number before the newest entry and the
  newest entry's `previous` value. The command needs a little free space on the
  disk: free some first when the disk is full. ES uses the room of the removed
  entries again, but the file does not get smaller, and until then their text can
  still be read in it.
- The record has room for 1,000,000 entries, and ES deletes none. Full, it
  takes about 2 GB on the disk that holds `state.dir`, and about 6 GB when most
  entries are of runs with eight mounts. When their target paths are as long as
  they can be, the entries of one caller alone can take about 3 GB. Each start
  of ES, `es state mark-restored`, both `es decisions` commands, `es policy
  install` and `es policy show` read all of it. For a full record that can take
  a minute or more after a reboot of the host, when the file is not in memory.
  `es decisions export` and `es state mark-restored` read it twice.
  `scripts/01_bringup.sh` and `scripts/10_health_check.sh` wait 30 seconds for
  ES: give them a higher `READY_TIMEOUT_SECONDS` when the record is large. Once
  there is room for fewer than 100,000 more entries, ES says so in its log,
  every 1,000 entries. A full record stops every admission until you trim it.
- At most 100,000 entries of the record are of one caller, which is one SPIFFE ID.
  Once a caller has room for fewer than 10,000 more, ES says so in its log, every
  1,000 entries of that caller, and names it. ES refuses a caller that has no
  room left until a trim has removed entries of it, and goes on with the others.
  A trim gives a caller back the room of the entries of that caller that it
  removes. Find out first why the caller sent that many requests. When it should
  not have, stop it:
  `authorization.allowed_spiffe_path_prefixes` says which callers ES serves.
- ES stores what became of a run that it admitted also when its caller, or the
  whole record, has no room left. So a caller and the record can have more
  entries than these limits: at most one for each run that ES had admitted and
  Nomad had not confirmed when the room ran out.
- When ES answers `503` `decision_record_unavailable`, its log names the cause
  on a line that starts with `es decision: ES could not record a decision`. When
  the record is full, or the caller has no room left in it, trim it. When the log
  says that the disk refused a write, make room on the disk that holds
  `state.dir`, or raise the quota there: ES goes on by itself. When it says that
  the outcome of an earlier write is unknown, or names another error of the disk,
  check that disk, then restart ES. After a refused write, later lines can name
  another error: go by the first one.
- `GET /health` says that ES is not ready, with `"decision_record":
  "unavailable"`, once ES knows that the record takes no entry from any caller,
  and ES then logs the cause on a line that starts with `es health: the record
  of admission decisions takes no entry`. ES learns that the disk is full only
  from an entry that it cannot store, and it can say that it is ready while it
  still refuses every request (`.docs/execution_lifecycle/contracts.md`, section
  5C). So look for the `503` and its line in the log too.
- The run records are one row for each run that ES admits, written with the
  entry of its admit. `es decisions export` does not print them, `es decisions
  trim` leaves them, and no command trims them yet. ES reads them all when it
  starts and keeps them in memory: for each run about 300 bytes and the length of
  its submitter's SPIFFE ID.
- The database has a format, 4 since it holds the owner policy. ES and its
  commands leave a database of an older format as it is until there is a policy
  to store: `es policy install` brings it to format 4 with the first revision,
  and `es state mark-restored` does with a `-highest-policy-revision` above 0.
  Both keep the installation, the floors, the record and the run records. An
  older ES refuses a database of format 4. So before you install the first
  policy on a host where you may go back, stop ES and copy the folder. To go
  back, stop ES, keep the folder of format 4 elsewhere for its record, put the
  copy in its place, and apply the restore rule above with the older ES. On a
  Remote Alpha box, `sudo scripts/remote_alpha_upgrade_es.sh put-back-state`
  does this in an order in which ES can't start on the copy before the rule is
  applied (`.docs/system_overview/remote_supported_host_alpha.md`, "Putting a
  copy of the installation database back"). An ES from before the owner policy
  does not know it: it admits whatever its `es.json` allows, and keeps no floor
  for the policy. So when you upgrade it again, apply the restore rule with the
  new ES as well, before you install a policy: without
  `-highest-policy-revision` and `-policy-digest` from your record, the new ES
  would also start under a revision older than your newest.

### The owner policy

The owner policy says what this ES may run: Cedar rules that the owner signs
(`.docs/execution_lifecycle/contracts.md`, section 5D, has the facts a rule can
use and what each refusal means). ES does not start without one, and it runs
nothing that no rule permits. `es policy` makes, installs and shows it. It holds
no private key: the owner signs with a tool of their own.

**The keys.** The owner has two to eight ECDSA P-384 keys of their own, each
`everyday` or `spare`. One everyday key signs new rules. Two keys together change
the keys. Have at least three, and keep a spare where a thief or a fire that takes
the others does not reach it: with only two, one lost key means that the keys can
never change again. ES needs only the public halves. Do not keep a private key on
ES's host. Whoever has an everyday key can change what ES runs.

A key made with OpenSSL, where its private half is a file:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes256 -out desk.key.pem
openssl pkey -in desk.key.pem -pubout -out desk.pub.pem
```

A key that never leaves a hardware token is safer. ES takes any ECDSA P-384
signature in ASN.1 form over the SHA-384 of the signing input below, however it
was made. ES takes no other kind of key yet. A policy names the algorithm of each
key, so a later ES can take another one beside this.

**The first policy.** `draft` and `signing-input` read only the files they name, so
they also run on a machine without an ES, such as the one with the keys.

1. On ES's host, make the installation database (`es state init`, above) and note
   the installation ID it prints. On a host that already has one,
   `es policy show -config <es.json>` prints the ID.
2. Write the rules. `.examples/config/owner_policy.cedar` is a start. ES refuses a
   rule that names a fact it does not give, or a caller or a package in a form it
   never gives, but it cannot see a wrong value, or a condition that says
   something else than you mean. Try every rule on runs that it must refuse, and
   a rule that limits the time also on a run without a time limit, with Cedar's
   own tools and the schema in section 5D.
3. Make revision 1 and read it, because that file is what you sign:

   ```bash
   es policy draft -installation <id> -rules rules.cedar \
     -owner-key everyday:desk:desk.pub.pem \
     -owner-key everyday:laptop:laptop.pub.pem \
     -owner-key spare:safe:safe.pub.pem > policy-1.json
   ```

   It prints the fingerprint of each key. Compare each with the one that the key's
   own file gives, and write them into your own record:

   ```bash
   openssl pkey -pubin -in desk.pub.pem -outform DER | openssl dgst -sha256
   ```

4. Every key that the first revision names signs it, in the role `new`. A key does
   not sign the policy file itself, but its signing input, five lines with the
   digest of that file:

   ```bash
   es policy signing-input -policy policy-1.json -role new > policy-1.new
   openssl dgst -sha384 -sign desk.key.pem -out policy-1.desk.sig policy-1.new
   ```

5. On ES's host, with ES stopped, as the user ES runs as, install it. Give the
   fingerprint of each key from your record, not from the policy file: nothing
   else tells ES that these are your keys.

   ```bash
   es policy install -config <es.json> -policy policy-1.json \
     -signature new:policy-1.desk.sig \
     -signature new:policy-1.laptop.sig \
     -signature new:policy-1.safe.sig \
     -trust-owner-key sha256:<desk> \
     -trust-owner-key sha256:<laptop> \
     -trust-owner-key sha256:<safe>
   ```

6. Start ES. Its log names the revision, its digest and the keys on a line that
   starts with `es policy: ES decides by revision`. Compare the revision and the
   digest with what `es policy install` printed: that line says what ES decides
   by, and the command only what it stored.

**On a host with an ES from before the owner policy**, install the first policy
before you replace that ES. A new ES without a policy does not start, but it leaves
the database as it was, so until the install an older ES that uses the database can
start again:

1. Remove `admission_policy.configured_static_script_literal_deny` from `es.json`
   if it is there, because the new ES and its commands refuse it. The older ES
   starts without it, and then no longer looks for those texts in scripts.
2. Put the new `es` on the host beside the older one. Stop ES, run
   `es policy show -config <es.json>` with the new one, as the user ES runs as,
   and start the older ES again. The command prints the installation ID.
3. Write the rules, make revision 1 and sign it, as in steps 2 to 4 above.
4. Stop ES, copy the folder that `state.dir` names, and install the policy with the
   new `es`, as in step 5 above. From then on the older ES does not start on this
   database.
5. Replace the older `es` with the new one, and start it. On a Remote Alpha host
   `scripts/remote_alpha_deploy_es_binaries.sh` does both.

Where the new ES is already in place and does not start, leave it stopped and go
through the same steps, or put the older `es` back first.

These steps are not for an ES from before the installation database ("state",
above). It refuses an `es.json` that has `state`, and it moves only together with
AGS and EGS (`.docs/system_overview/remote_supported_host_alpha.md`, "Remote ES
Binary Deployment Surface", step 3).

**New rules.** Draft the next revision from the newest one, sign it with one
everyday key, and install it with ES stopped:

```bash
es policy draft -previous policy-1.json -rules rules.cedar > policy-2.json
es policy signing-input -policy policy-2.json -role everyday > policy-2.everyday
openssl dgst -sha384 -sign desk.key.pem -out policy-2.desk.sig policy-2.everyday
es policy install -config <es.json> -policy policy-2.json -signature everyday:policy-2.desk.sig
```

Then start ES and look for the new revision and its digest in its log, as in step
6 above. Until the log names them, ES does not decide by the new rules.

A revision that takes a permission away does not stop a run that ES has already
admitted. ES cancels a run only for the caller that submitted it. A run of another
caller is stopped in Nomad, as in step 5 of
`.runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md`. To go
back to earlier rules, draft them as a new revision.

**A lost or stolen key.** Draft a revision with the keys you want from now on: give
`-owner-key` for each of them, and no `-rules`. Two different present keys sign it,
each in its own role, and each key that is not in the present revision signs it in
the role `new`:

```bash
es policy draft -previous policy-2.json \
  -owner-key everyday:laptop:laptop.pub.pem \
  -owner-key everyday:desk2:desk2.pub.pem \
  -owner-key spare:safe:safe.pub.pem > policy-3.json
es policy signing-input -policy policy-3.json -role everyday > policy-3.everyday
es policy signing-input -policy policy-3.json -role spare > policy-3.spare
es policy signing-input -policy policy-3.json -role new > policy-3.new
```

When a key was stolen, look at the installed revision as well: `es policy show
-config <es.json>` prints it. Whoever had the key and could reach ES's host may have
installed rules of their own.

**Your record.** Keep the policy file and the signatures of every revision, and the
fingerprints of the keys, off ES's host. The restore rule above needs them. The
record also shows whether ES runs what you signed: compare the digest in ES's log
with `sha256sum policy-<n>.json`.

### Folders that runs reach

With submit configured, three folders of the host are open to runs:
`execution.staging_root_dir` and `execution.results_root_dir`, which hold what
runs read and write, and the folder of
`execution.spire_workload_api_socket_path`, which ES binds into every run but
those on `agent/v1`. ES refuses a config in which `state.dir` or any file of
"Paths a service trusts" lies inside one of the three, or one of the three
inside it: a run could read a key there, or replace it. The refusal names the
field and the folder's field. ES compares the names of the paths, so name the
socket by a path with no link in it.

### Retired Remote Alpha existing-host ES helpers

The Remote Alpha ES writable-state readiness, readiness staging, ES service-user
migration, ownership preparation, rollback-generation, and old-root planning
implementations are retired. Their public wrappers remain compatibility
delegators to fixed exit-2 tombstones that emit only the prescribed two-line
stderr notice and create no artifact. No check-only, apply, discovery,
inspection, staging, backup, JSON, Markdown, or migration simulation remains.

Archived v1 files remain historical evidence only. No live operator route
parses or projects the retired readiness, staging, or ES service-user schemas,
and they do not establish current host state or authorize deployment,
readiness, migration, drain, reclamation, or mutation. No v2 replacement
exists for that retired ES writable-state/service-user migration family. The
unrelated current EGS hardening v2 schema and current Vault service-user family
remain outside this retirement. Future infrastructure recovery requires a
separately selected fresh-host setup contract, but a
complete supported fresh-host ES provisioner is not currently implemented.
Reuse of an old or nonempty host remains blocked without a separately governed
existing-host migration contract. One such contract exists, for one host:
`scripts/remote_alpha_upgrade_es.sh` moves the Remote Alpha box's ES from the
`16cbf739` build that ES PR #54's upgrade installed to one named commit,
issuing Nomad's TLS material, putting Nomad's API and RPC behind TLS 1.3 and
adding the Nomad TLS keys to its `es.json`. On a box it already moved it
only verifies; it refuses any other host shape and names what each part
looks like; see `.docs/system_overview/remote_supported_host_alpha.md`,
section "Remote ES Upgrade And Nomad HTTPS".

## Nomad And Docker

These are not configured through the Go service config files, but they are required for the current bounded execution slice.

### Nomad requirements

The current host-qualification boundary for the supported Linux environment is defined in [supported_linux_host_qualification.md](supported_linux_host_qualification.md).

- reachable over HTTPS (TLS 1.3 only) at `es.nomad.base_url`, presenting the certificate ES pins; see [Nomad HTTPS](#nomad-https) below
- configured for the target datacenter in `es.nomad.datacenter`
- exactly one ready client node: ES supports one Nomad client node, because its jobs mount folders of the host that ES prepared and name no node, so a second ready node could receive a run on a machine where those folders do not exist and the run would fail for a reason that is hard to see. Bring-up and supported-local readiness (`scripts/10_health_check.sh`) and `scripts/70_linux_setup.sh` qualification refuse more than one node with status `ready` before they inspect node details (`nomad: N ready client nodes (<names>); ES supports exactly one: stop the others`), and nodes that are not `ready` do not count
- Docker driver available, and the only driver the client enables: `client.options["driver.allowlist"] = "docker"` (every ES task runs through its runtime helper on the Docker driver)
- an explicit `plugin "docker"` block that refuses privileged containers (`allow_privileged = false`) and allows only the capabilities ES's runtime helper uses to prepare a run and drop to the workload user: `allow_caps = ["chown", "dac_override", "fowner", "kill", "setgid", "setuid", "setpcap"]` (each one is needed: removing any one fails the real Nomad and Docker submit tests)
- bind mounts enabled in that block through `volumes { enabled = true }`
- Nomad Docker image garbage collection disabled in that block through `gc { image = false }`, so Nomad does not remove a local image after a stopped allocation (the supported config no longer writes the older `client.options` keys `docker.cleanup.image` and `docker.volumes.enabled`; readiness checks this setting only while `agent/v1` is enabled, in the plugin block, which Nomad 2.1 reports as an object and Nomad 2.0 as a list holding one object; both are accepted)
- Nomad's configuration directory and its data directory (Raft state and keyring) owned by root (`/etc/nomad.d` 0755 with `nomad.hcl` root:root 0640, data directory 0700), because Nomad runs as root. The setup installs Nomad from HashiCorp's archive and not from HashiCorp's apt package ([Host Updates](remote_supported_host_alpha.md#host-updates)), but a host may have had the package before. That package gives `/etc/nomad.d` and everything in it to the `nomad` account, and the data directory (not what is in it) as well, on every install or upgrade, so the setup takes the folders back first (owner, mode, and no ACL: an account that owns a folder may set one, and a default ACL there would decide the mode of each file root then creates in it, whatever the umask). It then takes back each other file Nomad's unit reads as root, `nomad.env` (its `EnvironmentFile`) and every other `*.hcl` and `*.json` Nomad loads from the folder: each is copied, contents kept, into a new root-owned file with no write for group or others and no ACL, renamed over the old one, and reported, so that the operator can check what it sets (a name that is not plain printable ASCII is shown quoted and escaped, so that it cannot forge a line of the report); a link or other entry there that is not a regular file or a folder stops the setup. And it follows no link it finds at a name it writes there: it writes `nomad.hcl` as a new file (root:root 0640) and renames it into place, so a link at `nomad.hcl` is replaced and a handle kept open on the old file no longer reaches the config; it reads and backs up the old `nomad.hcl` only when it is a regular file, and copies the backup onto its own name, replacing a link there (a folder there stops the setup before it records a restart or writes `nomad.hcl`, and says to remove it and rerun); it replaces a link at the `tls` folder with a folder, and the certificate files replace links at their names. A later install or upgrade of the package gives the folders and files to the `nomad` account again, until the setup runs again. `scripts/remote_alpha_host_updates.sh` works only on a host without the package, where all of this is root's alone, and refuses any other host before it stops or changes anything ([The one layout](remote_supported_host_alpha.md#the-one-layout))
- Nomad's program, its unit and every folder and link that leads to them changeable by root only. The setup neither installs Nomad nor keeps the one that is there while someone else can change `/usr/local/bin/nomad` or a folder above it; `scripts/remote_alpha_host_updates.sh check` names every such place on a host, and its commands that stop a service refuse the host while there is one ([The one layout](remote_supported_host_alpha.md#the-one-layout))
- readiness (`scripts/10_health_check.sh`, bring-up and supported-local setup) refuses a Nomad whose agent does not report the Docker-only allowlist, `allow_privileged = false` and capabilities within the list above (`nomad: drivers=docker docker_privileged=refused docker_caps=...`)
- explicit local data directory for repeatable manual bring-up
- when the current slice-0 single-node topology binds Nomad to `127.0.0.1`, the Nomad config must also set explicit loopback `advertise` addresses for `http`, `rpc`, and `serf`
- the client's host network pinned to loopback: `client { network_interface = "lo" }` (`scripts/70_linux_setup.sh` and `.examples/config/nomad.hcl` write it). ES's jobs (Docker with `network_mode` `none`, or `bridge` when the execution has network access, no Nomad network block, no ports) can be placed only on a node with a host-mode network, which Nomad takes from the interface `network_interface` names, or from the default route's interface when it names none. Loopback exists whether the host is on Wi-Fi or a cable, so the supported setup works on either and assumes neither: pinned to a wired port, the node has no host network while the cable is out and every plan fails with `missing network`; unpinned, Nomad does not start while there is no default route (Wi-Fi not up yet). Readiness refuses a node without a host-mode network (`<node>=no-host-network`), and `sudo scripts/nomad_acl_setup.sh placement`, run after every Nomad start, plans ES's job shapes with ES's token (see [Nomad access control](#nomad-access-control))
- for the supported Linux environment story in this slice, Nomad should already be running as a pre-managed non-dev service on the host/VM before `scripts/01_bringup.sh up`; the local script-managed Nomad startup path remains bounded fallback/troubleshooting scaffolding
- the operator readiness path now inspects `GET /v1/agent/self` and rejects `config.DevMode=true`; `nomad agent -dev` is unsupported for the slice-0 supported-environment claim even if it reports healthy Docker and positive compute
- when Nomad uses the Docker driver on Linux, HashiCorp's Docker driver guidance treats root-managed Nomad as the compatible mode for CPU-core / NUMA-aware behavior; user-managed Nomad startup may still be useful for bounded proof and troubleshooting, but it is not the supported-environment baseline
- access control (ACLs) enabled with `acl { enabled = true }` and bootstrapped, with no anonymous policy; see [Nomad access control](#nomad-access-control) below
- readiness also refuses a Nomad whose agent does not serve HTTP and RPC over TLS 1.3 with server names verified (`tls=1.3` on the posture line)
- gossip encrypted: without a gossip key, Nomad's serf port accepts any process that reaches it as a peer, so a local account could start its own Nomad server and join this one as a member and a raft non-voter. `scripts/70_linux_setup.sh` writes a keyring holding one random 32-byte key to `<data_dir>/server/serf.keyring` (`/opt/nomad/data/server/serf.keyring`, root, 0600) before Nomad starts. Nomad reads that keyring when it starts, so `nomad.hcl` names no key and the keyring is the key's only copy. The keyring's folder (`<data_dir>/server`) must be a folder of root's, not a link, that neither its group nor others can write: whoever can write there could put a file of their own where the key is about to be written and read the key, make root write the key through a link, or replace the keyring once it has been checked. The setup refuses any other folder before it writes anything, for example one that a Nomad which once ran as another account left that account's. Later runs keep a sound keyring (a regular file of root's, 0600, holding a JSON list of base64 32-byte keys, in such a folder). Otherwise they write a new one and restart Nomad: a single server has no peer that needs the old key. Nomad reads its keyring, its TLS material and `nomad.hcl` only when it starts, so before the setup changes any of them it writes a root-only record, `<data_dir>/execution-substrate-restart-pending`, which the restart removes: the record is written only as a new file (whatever is at its name, a link included, is removed first, not followed), and a run cut off before its restart leaves the record, so the next run restarts Nomad although it changes nothing itself. A keyring put in place by hand while Nomad runs is not a change the setup made, so no record covers it: a rerun keeps it, and qualification refuses until Nomad is restarted, saying so. Readiness and the setup's qualification refuse an agent whose `/v1/agent/self` does not report `stats.serf.encrypted` as `"true"` (`gossip=encrypted` on the posture line). Remote Supported-Host Alpha's box does not run this setup: its gossip stays unencrypted until its upgrade adds the keyring
- finished jobs kept for 24 hours: `server { job_gc_threshold = "24h" }` (`scripts/70_linux_setup.sh` and `.examples/config/nomad.hcl` set it; Nomad's default is 4 hours). Nomad collects a job at least that long after it ends, and status and cancel answer from the job until then; logs can go sooner, when the Nomad client collects older allocations. The reliable-submit retention window must be longer ([submit and recovery](../execution_lifecycle/submit_idempotency_correlation_and_recovery.md) section 17), and because the job holds the caller's `env` and `argv`, neither may carry a secret ([contracts](../execution_lifecycle/contracts.md) section 5). The setup sets no `eval_gc_threshold`, so evaluation retention is Nomad's default of 1 hour, and the setup's qualification reads the running agent's `/v1/agent/self` and refuses `config.Server.JobGCThreshold` other than `24h` or `config.Server.EvalGCThreshold` below 1 hour (an unset `EvalGCThreshold` is Nomad's default 1 hour), naming the value it found and `/etc/nomad.d` as the place to look since a later file there or a later value in `nomad.hcl` wins. Bring-up readiness does not check the thresholds. Remote Supported-Host Alpha's box does not run this setup: its `nomad.hcl` keeps Nomad's default until its upgrade adds the line
- if a Linux proof host exposes `cpu.totalcompute=0` because Nomad CPU fingerprinting fails, the bounded slice-0 operator path can provide `NOMAD_CLIENT_CPU_TOTAL_COMPUTE` as a temporary client override for that host; this is deployment troubleshooting, not a new cross-service contract
  - when this override is active, the operator path must surface that host as `submit-ready-mode: bounded-override (...)` rather than implying natural schedulability
  - if the override is absent and the host remains at `cpu.totalcompute=0`, the current bring-up path now fails explicitly instead of claiming submit-ready

### Nomad HTTPS

ES, the operator scripts and the nomad CLI reach Nomad only over TLS 1.3, and
ES sends its token only to the Nomad whose server key it pins.

- **Nomad config**: a `tls` block with `http = true`, `rpc = true`,
  `tls_min_version = "tls13"`, `verify_server_hostname = true` and
  `verify_https_client = false` (clients authenticate with ACL tokens, not
  certificates), naming `ca_file`, `cert_file` and `key_file` in
  `/etc/nomad.d/tls`. `scripts/70_linux_setup.sh` writes it, and
  `.examples/config/nomad.hcl` shows it.
- **First start**: a new Nomad answers only the setup until the setup has
  bootstrapped its ACLs. `scripts/70_linux_setup.sh` starts it with
  `verify_https_client = true` and shows Nomad's own certificate, whose key
  only root can read; then it writes `false` and restarts Nomad. If a run
  stops before that, every other client gets a TLS error (`certificate
  required`) until a rerun finishes. A Nomad that ran without ACLs counts as
  new.
- **Certificate**: `scripts/70_linux_setup.sh` issues it into
  `/etc/nomad.d/tls` (root-owned, 0755): `ca.pem` and `server.pem` 0644,
  `server-key.pem` 0600. Keys are ECDSA P-256. The server certificate names
  `server.global.nomad`, `localhost`, `127.0.0.1` and `::1`, is valid for 825
  days, and is signed by a CA (path length 0) whose key is deleted right
  after signing, so no other certificate can chain to `ca.pem`. Later runs
  keep sound material with at least 30 days left; otherwise they issue a new
  CA, key and certificate, restart Nomad and print the new pin.
- **ES config**: `nomad.base_url` is `https://<loopback IP>:<port>` (an IP
  literal, no user, path, query or fragment); `nomad.server_name` is the DNS
  name in the certificate (`server.global.nomad`); `nomad.root_ca_file` is
  the absolute path of `ca.pem`; `nomad.server_spki_sha256` is the lowercase
  hex SHA-256 of the server certificate's SubjectPublicKeyInfo. At startup ES
  reads the CA file (a regular file of at most 1 MiB holding only PEM
  certificates). On every connection it requires TLS 1.3, verifies the chain
  against that CA alone for `nomad.server_name`, and then requires the pinned
  key: any other certificate, even one the same CA signed, fails the
  handshake before ES sends its token, and submit refuses with `503
  execution_runtime_unavailable` ("execution runtime is unavailable"),
  creating no run. The setup script prints all four
  values; `python3 scripts/internal/nomad_tls_identity.py pin
  https://127.0.0.1:4646 /etc/nomad.d/tls/ca.pem server.global.nomad` prints
  the pin of the running Nomad.
- **Scripts**: `NOMAD_ADDR=https://127.0.0.1:4646` and
  `NOMAD_CACERT=/etc/nomad.d/tls/ca.pem`. The shell helpers and the Python
  tools refuse an address that is not `https://` and a CA file that is
  missing or a symbolic link, require TLS 1.3, and trust only that CA (no
  system CAs), with no proxy and no redirects. The nomad CLI reads the same
  two variables.
- **Readiness**: submit readiness runs `nomad_tls_identity.py check` once
  Nomad is ready. It makes ES's own checks against the running Nomad (TLS
  1.3, CA, name, pin), sends no request, requires `nomad.base_url` to be
  `NOMAD_ADDR`, and refuses a certificate with fewer than 14 days left
  (`nomad tls: tls=1.3 server_name=... key=pinned expires=...
  days_left=...`).
- **After a new certificate**: set `nomad.server_spki_sha256` to the new pin
  and restart ES. `scripts/72_supported_local_setup.sh` observes the pin from
  the running Nomad (after its certificate verified under
  `SUPPORTED_LOCAL_NOMAD_CACERT`) and writes it into `es.json`.

### Nomad access control

Without ACLs any local process that reaches Nomad's API can register a job and
bypass ES admission. ES therefore submits only to a Nomad that enforces them.

- **Nomad config**: `acl { enabled = true }`. `scripts/70_linux_setup.sh`
  writes it into the managed `/etc/nomad.d/nomad.hcl`, restarts Nomad when
  the config changed, and bootstraps the ACL system, all before it checks
  Docker: a run that ends because the operator must log in again for the
  `docker` group has done this part.
- **Management token**: Nomad's bootstrap token. `scripts/70_linux_setup.sh`
  generates its secret, writes it root-only (0600) to
  `/etc/execution-substrate/nomad-acl/management-token` before it starts
  Nomad, and reuses it on later runs. A run that cannot save the secret does
  not start Nomad. The setup bootstraps only once a `/v1/status/leader`
  request succeeds and names a leader. Before that it checks the saved token
  with `/v1/acl/token/self`; if that request gets no answer, it stops, keeps
  the token file for a rerun and sends no bootstrap request. If a bootstrap
  never took effect (no leader yet, a lost response), a rerun of either
  script offers the saved secret again; Nomad accepts it only while its ACLs
  are not bootstrapped. Only that script and `scripts/nomad_acl_setup.sh` (as
  root) read it. It is never given to ES or to an operator check. If Nomad is
  already bootstrapped and the file is lost or holds another token, both
  scripts refuse and leave an existing file as it is; recovery is Nomad's ACL
  bootstrap reset procedure, done by hand. If the file was lost, the setup
  run that refuses has already saved a new secret there, which Nomad does not
  know: the file alone does not show that Nomad takes its token.
- **Port holder guard (second guard)**: while Nomad is down, any local
  account can listen on its port. HTTPS stops such a holder from passing
  for Nomad: it has no certificate from Nomad's CA and cannot read Nomad's
  server key, and ES also pins that key. As a second guard, before the
  setup script and the ACL tool send a token or a bootstrap secret, they
  check in the kernel's TCP tables that the socket belongs to Nomad's user:
  root for `nomad.service`; `NOMAD_USER` for `scripts/nomad_acl_setup.sh`,
  `SUPPORTED_LOCAL_NOMAD_USER` for supported-local setup, and the current
  user for full-profile bring-up, which starts Nomad itself. Otherwise they
  send nothing. The tool checks the socket that accepted its own
  connection, before the TLS handshake. The setup script checks the
  listener just before each request or batch of requests, which leaves a
  short window for a restart in between, and TLS covers that window.
  `provision` also waits up to 30 s for Nomad to name a leader before it
  bootstraps. ES's own requests and the observer token's readiness requests
  rely on TLS (and, for ES, the pin) alone.
- **Bring-up's own Nomad**: full-profile `scripts/01_bringup.sh up` starts
  its Nomad twice. The first start is only for provisioning: one more config
  file, which comes last, switches TLS on for HTTP and RPC, sets
  `verify_https_client = true` and names a CA that bring-up makes for that
  start alone. So Nomad answers only a client with a certificate from that
  CA, and bring-up has the only one, in `nomad-provisioning` under
  `BRINGUP_DIR` (owner only). `NOMAD_CONFIG` must not name
  `rpc_upgrade_mode`, which no later file can switch off, and must not write a
  character by its number, such as `\x5f` for `_`. When another Nomad
  already runs at `NOMAD_ADDR`, bring-up stops and leaves that one as it is.
  When the tokens are in place, bring-up stops the Nomad it started, removes
  the folder and starts Nomad from `NOMAD_CONFIG` as it is. When
  provisioning fails, it stops Nomad and does not start it again.
  `scripts/06_start_nomad.sh` run by hand does neither: it starts Nomad from
  `NOMAD_CONFIG` as it is and provisions nothing.
- **ES token** (`nomad.token_file`): a client token with only policy
  `es-submit-v1` (`submit-job`, `read-job`, `read-logs` in namespace
  `es-submit-v1`). It cannot read nodes or the agent, write policies or
  tokens, or act in any other namespace. ES reads the file once at startup,
  before it provisions any execution root, and refuses to start unless it is
  a regular file (not a symbolic link, one hard link) owned by ES's user,
  mode 0400 or 0600, in a directory owned by ES's user or root that is not
  group- or world-writable, holding one canonical lower-case Nomad token with
  an optional trailing newline. The file must lie outside the folders that
  runs reach (ES, "Folders that runs reach"), and must differ from the
  retained-result key file. No error names the token, and only the check of
  the folders above the file, which names the folder to repair, names the path
  ("Paths a service trusts"). ES sends the token only in the
  `X-Nomad-Token` header, uses no proxy for Nomad and follows no redirect
  from it. A test fails the build if any Go code names a Nomad API path
  outside the request builder that sets the token.
- **Per-submit check**: before every submit ES confirms that its token is a
  client token, that ACLs are enabled and that no anonymous policy exists;
  otherwise it refuses with `503 execution_runtime_unavailable` ("execution
  runtime access control check failed").
- **Observer token**: a read-only client token (policy `es-observer-v1`:
  agent and node read, `list-jobs`, `read-job` and `read-logs` in
  `es-submit-v1`) for readiness and evidence checks. It can list and inspect
  ES's jobs and read their logs, and cannot submit, plan, stop or scale
  them. `check` requires these exact rules, so on a host provisioned before
  `list-jobs` was added, `check` refuses until `provision` runs again and
  rewrites the policy (the tokens are kept). Operator scripts read it from the file named
  by `NOMAD_TOKEN_FILE` and pass it to curl through a configuration on a file
  descriptor, to Python by file, and to the nomad CLI through its
  environment, never on a command line. The observer token cannot submit.
- **Provisioning**: `sudo scripts/nomad_acl_setup.sh` creates the namespace,
  both policies and both token files in
  `/etc/execution-substrate/nomad-acl/` (`es-token` 0400 owned by `ES_USER`,
  default root; `observer-token` 0400 owned by `OBSERVER_USER`, default the
  sudo caller), then runs the lock check. It is idempotent: a working token
  is kept. `check` verifies the lock (an anonymous plan in `es-submit-v1`,
  ES's token in `default` or on `/v1/nodes`, and the observer token planning
  are all refused; ES's token can plan in `es-submit-v1`; the ES and
  observer tokens are client tokens with only their own policy and no roles;
  the ES and observer policies have exactly the tool's rules and no job ACL,
  which would give their capabilities to the workloads of the job it names),
  and `rotate` issues new
  ES and observer tokens and deletes the old ones. Only ES may submit or
  change jobs in `es-submit-v1`, and only the read-only observer may read
  them: the tool asks Nomad itself, by issuing a short-lived (5 minute) probe
  token for each other policy and for each role, and with it reading the
  `es-submit-v1` namespace (Nomad allows that for any job capability there, so
  `scale-job`, `dispatch-job`, `alloc-lifecycle`, `alloc-exec` and
  `read-job` grants all count) and planning a job there; any answer other
  than 403 to either counts as a grant and is refused. So every policy
  syntax (HCL, JSON, escaped names, namespace globs) and every role is
  covered, and a glob grant shadowed by a `deny` on `es-submit-v1` passes.
  Variables capabilities are not job capabilities and are not judged; ES's
  jobs read no Nomad variables. The observer policy is exempt only while its
  rules are exactly the tool's and it has no job ACL.
  It also refuses when any ACL auth method exists (its binding rules could
  issue tokens), when a live management token other than the one in the
  management token file exists (every management token can submit
  anywhere), when a live token other than the ES or observer token holds
  their policy, when an anonymous policy exists, or when ACLs are off.
  Provision writes the two policies before these probes, so a widened copy
  is restored and a job ACL cleared, replaces an ES or observer token that
  has a role, and deletes other tokens with ES's or the observer's policy.
  `scripts/nomad_acl_setup.sh check` runs all of this with the management
  token; that part writes to Nomad (it creates and deletes the probe
  tokens). `nomad_acl.py check` without `--management-token-file` checks
  only what ES's and the observer's tokens can do and their policies' rules.
  Grants outside namespaces stay operator power the check does not judge:
  for example `node` write can drain the node and so stop ES's allocations.
  The tool behind it is `scripts/internal/nomad_acl.py`; it talks only to a
  loopback Nomad HTTPS address over TLS 1.3, trusting only the CA given by
  `--ca-file` (`NOMAD_CACERT` in the wrapper), with no proxy and no
  redirects.
- **Placement check**: `sudo scripts/nomad_acl_setup.sh placement` proves
  what no ACL check sees: that Nomad can place ES's jobs. With the observer
  token it waits (`NOMAD_PLACEMENT_WAIT_SECONDS`, default 60) for a ready,
  eligible client node with a healthy Docker driver and a host-mode
  network. With `NOMAD_STARTED_AT`, the Unix time just before the latest
  Nomad start, a node counts only once the restarted client registered
  again, because for about half a minute after a restart the servers can
  serve the node as it was before. A restarted Nomad also answers a valid
  token with HTTP 403 until it has loaded its tokens, so the check asks again
  until the wait ends. With ES's token it then plans each job
  shape ES submits (Docker, `network_mode` `none` and `bridge`, no network
  block, no ports) in `es-submit-v1` and in the datacenter that
  `nomad.datacenter` names in ES's config (`ES_CONFIG`, default
  `/etc/execution-substrate/es.json`); each plan must place its one
  allocation. A plan registers nothing, and the check never uses the
  management token. Like `check` and `rotate`, it needs the `ES_USER` and
  `OBSERVER_USER` that provisioned the tokens, because it refuses token
  files owned by anyone else. The Remote Alpha upgrade script runs it after
  it restarts Nomad.
- **Rotation needs an ES restart**: ES reads its token only at startup, and a
  container bind mount keeps the old file, so restart ES after `rotate`.
- **Bring-up and proof paths**: `BRINGUP_PROFILE=full scripts/01_bringup.sh
  up` starts its own Nomad with ACLs, provisions it before ES starts (ES needs
  its token at startup), and exports the observer token for its checks.
  `scripts/72_supported_local_setup.sh` refuses before any effect unless the
  host's Nomad presents a certificate from `SUPPORTED_LOCAL_NOMAD_CACERT`
  (default `/etc/nomad.d/tls/ca.pem`) and enforces ACLs, then runs
  `scripts/nomad_acl_setup.sh` through `sudo -n` (ES token owned by root,
  because ES runs as root in the `service-root-v1` profile), writes
  `nomad.token_file` and Nomad's HTTPS identity (server name, CA file and the
  observed pin) into `es.json`, and exports `NOMAD_TOKEN_FILE` and
  `NOMAD_CACERT` in `env.sh`. The directory is
  `SUPPORTED_LOCAL_NOMAD_ACL_DIR`, which must lie outside the proof, staging,
  results and SPIRE socket directories. `SUPPORTED_LOCAL_NOMAD_PORT` (default
  4646) names the loopback port of the host's Nomad.

Known limits of this lock:

- A local process that binds `127.0.0.1:4646` while Nomad is down gets no
  token: without Nomad's server key it cannot complete a handshake ES or the
  scripts accept. Root can read that key, and root is trusted on the host.
- The lock governs Nomad's API, not Docker. Root and members of the `docker`
  group can start containers directly and are outside it.
- ES's submit token still controls job shape within the Docker limits. The
  supported Nomad refuses privileged containers, capabilities beyond the
  seven above, drivers other than Docker and, from Nomad 2.0.4 on, the four
  modes in the last point below. Nomad accepts the job: if it
  refuses a container option, the task fails when it starts, and a job for a
  driver the node does not offer is placed on no node. Checked on Nomad 2.1.1
  and 2.0.0, these options, among others, still run for any holder of ES's
  token (audit INF-02):
  - bind mounts of host paths, `/` included, with the task user `0:0`;
  - `network_mode = "host"` (the container shares the host's network,
    including loopback services such as Nomad's API), and
    `network_mode = "container:<name>"` (the container joins the network of
    another container);
  - `devices` (host device nodes mapped into the container);
  - `security_opt`, for example `seccomp=unconfined`;
  - `cgroupns` (the container's cgroup namespace);
  - `logging` (the container's logging driver and its options);
  - an image from any registry (`image`);
  - on Nomad versions before 2.0.4, `pid_mode = "host"`, `ipc_mode = "host"`
    (the container joins the host IPC namespace), `userns_mode = "host"` and
    `uts_mode = "host"` (the container shares the host's name).
    Nomad 2.0.4 is the first version that refuses these four: it accepts the
    job, and the task fails when it starts.

  No caller can set any of these fields: ES makes the job itself in
  `buildNomadJobSpec` (`es/admission/submit.go`), and the ES API takes no
  Docker task configuration, image, task user or host mount source from a
  request. Nomad's Docker plugin has no setting that refuses the options that
  still run. ES's own admission decides job shape; a stricter design for job
  shape and the task user is tracked separately.

### Docker requirements

- daemon running
- bind mounts enabled for Nomad Docker tasks
- ES execution base image available or pullable

## Practical Minimal Stack

For the current bounded governed execution path, the practical minimum is:

- ARS
- EGS
- AGS
- ES
- Nomad
- Docker

For local operator bring-up against this practical minimum:

- the supported-local setup script below ran on the Mac VM, which is no longer an ES host, and no host is qualified to run it now ([host qualification](supported_linux_host_qualification.md) section 5)
- `scripts/72_supported_local_setup.sh setup` is the guest-side repo-owned proof-environment helper; it writes the current Dockerfile/TLS/config/blob assets, installs the `es-runtime-support` binary path used by ES submit config, boots a proof-scoped real SPIRE server/agent path and real Workload API socket, derives proof-only Vault JWT validation material from the SPIRE bundle, starts and configures the proof-scoped real Vault dev/test target, explicitly ensures the proof JWT auth mount plus the proof-owned KV v2 secret mount needed by the bounded credential-flow proof, writes `managed-secrets.conf`, writes `env.sh`, and replaces the earlier out-of-repo `/tmp` harnesses
- that setup makes the SPIRE server and agent logs, the Vault dev log, `spire-join-token.txt` and `managed-secrets.conf` of the proof root as new files with mode `0600`, whatever the caller's umask, before their first byte, because each can hold a token or another secret; it stops when the name exists already
- use `BRINGUP_PROFILE=prepare-only scripts/01_bringup.sh up`, then `BRINGUP_PROFILE=full scripts/01_bringup.sh check`, as the clean supported-host proof path when Nomad is already running as a pre-managed non-dev service at `NOMAD_ADDR`
- use `BRINGUP_PROFILE=full scripts/01_bringup.sh up` when you intentionally want the repo to manage a local Nomad process as bounded bootstrap/troubleshooting scaffolding
- for `BRINGUP_PROFILE=full`, the current script-managed Nomad startup path remains bounded fallback/troubleshooting even when submit-ready passes; the supported-environment path for this slice is a pre-managed non-dev Nomad client/server already running at `NOMAD_ADDR`
- use `scripts/01_bringup.sh check` or `VERIFY_RUNTIME_CONFIG=1 scripts/10_health_check.sh` to re-run readiness checks
- use `BRINGUP_PROFILE=prepare-only` only when you intentionally want ARS + EGS + AGS + ES preflight without Nomad submit
- the current slice-0 bootstrap path targets one Linux host/VM and fails fast unless Docker host networking can actually reach host loopback from a container
- that bounded path has now been functionally proved on Linux through the real ES -> Nomad -> Docker flow, also on the Mac VM (Lima `qemu` + Ubuntu 24.04 arm64 with pre-managed non-dev Nomad and positive natural `cpu.totalcompute`), the supported local reference host until 2026-12-18
- `scripts/01_bringup.sh up` regenerates `.out/Dockerfile` through `scripts/generate_control_plane_dockerfile.sh`, then rebuilds the shared service image used by the current bring-up path (currently bundling `ars`, `ags`, `egs`, `es`, and `es-runtime-support`) and records the ES same-path staging proof at `${BRINGUP_DIR}/staging-invariant.json`
- `CONTROL_PLANE_DOCKERFILE` remains an explicit operator override, but the default bring-up Dockerfile authority is `scripts/generate_control_plane_dockerfile.sh`; `.out/Dockerfile` is its checked-in generated projection and build input
- `.out/` is the current repo-local generated-artifact area: `.out/Dockerfile` remains the tracked control-plane image projection, and kept integration harness workspaces such as `es-submit-*` are created under `.out/`
- top-level `scripts/*.sh` remain the operator-facing entrypoints and manual fallback commands; `scripts/internal/*.sh` is the sourced-only helper layer behind those entrypoints
- Docker host networking in that path is temporary slice-0 compatibility scaffolding, not the final control-plane network model
- the AGS and ES operator-facing helpers call as the caller identity whose SPIFFE client cert/key `CALLER_CERT` and `CALLER_KEY` name (the operator identity on the repo-owned path, or a user caller's own):
  - `CA_CERT`
  - `CALLER_CERT`
  - `CALLER_KEY`
  - the default example configs (`.examples/config/ags.json` and `es.json`) and the bring-up configs copied from them keep `authorization.allowed_spiffe_path_prefixes=["operator/local"]` for AGS and ES, even though caller authorization is now deployment-configured rather than hard-coded in those services; section "Callers the repository's configs allow" above lists the configs, scripts and runbooks that add callers

The current unified health check verifies:

- ARS, EGS, AGS, and ES all report `ready=true`
- those health checks succeeded with a real client certificate at the TLS boundary
- Nomad has a leader and exactly one ready node with positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network when `BRINGUP_PROFILE=full`
- `docker info` succeeds when `BRINGUP_PROFILE=full`
- Nomad enables only the Docker driver and its Docker plugin refuses privileged containers and allows only ES's runtime-helper capabilities
- ES submit config still includes `execution.runtime_support_binary` and `execution.spire_workload_api_socket_path`, and the configured SPIRE socket path is present as a local Unix socket, when `BRINGUP_PROFILE=full`
- the workload-zone Vault blob referenced by `ES.runtime_config.workload_zone_vault_config_ref.digest` is readable through ARS and structurally valid before first execution
- if that blob supplies `vault_config.ca_bundle_pem`, the readiness check validates that it contains PEM certificate material; submit then stages it for workloads as `VAULT_CACERT` and as part of the runtime `SSL_CERT_FILE` bundle
- the operator path now also surfaces Nomad bring-up mode and the current environment-support classification so a green submit-ready result cannot be misread as the same support claim in pre-managed-supported and managed-local/override fallback modes
- the operator path also rejects Nomad `-dev` mode as unsupported rather than letting it appear as a supported pre-managed environment

Current limitation:

- `submit-ready` is now honest about zero-compute or Docker-unhealthy Nomad nodes, but it still does not prove every workload/resource shape can place successfully; later memory, device, or placement-constraint failures remain possible
- a host that needs `NOMAD_CLIENT_CPU_TOTAL_COMPUTE` remains only a bounded fallback environment for slice-0 proof, not evidence that the substrate is naturally self-honest there
- the script-managed local Nomad path also remains bounded fallback even when it is schedulable; the supported-environment story for this slice is a pre-managed non-dev Nomad service with natural schedulability
- a pre-managed Nomad `-dev` agent is unsupported even if it reports positive `cpu.totalcompute`
- a host profile that still reports `cpu.totalcompute=0` under the root-managed non-`-dev` service and also exposes no usable CPU-frequency data through `cpufreq` sysfs, `/proc/cpuinfo`, or SMBIOS `Current Speed` should currently be treated as unsupported for the slice-0 supported-environment claim rather than as a script/service-mode mistake
- on the Apple Silicon Mac, the investigated Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles were in that unsupported bucket because natural `cpu.totalcompute` stayed `0`

Readiness still does **not** prove useful downstream credential use by itself. The workload-identity boundary now exists, and the bounded workload-vault login plus secret-read proof sits directly on top of the supported-local qualification path as its higher-value proof; that path ran on the Mac VM, which is no longer an ES host.

Slice `1A` and `1B` now prove platform-owned runtime identity delivery for platform-controlled non-root workloads. In this first workload-identity slice, the platform launches the runtime identity helper as `0:0` and launches the workload as fixed UID:GID `10000:10000` with no supplemental groups and no privilege-escalation path. Root workloads, arbitrary image-user execution, and any mode that gives the workload direct access to raw SPIRE channels are out of scope for this slice. This is a bounded runtime compatibility constraint required to preserve platform-owned identity delivery; it is not a reduction of the workload-identity claim.

On the current Remote Supported-Host Alpha helper proof slice, that `0:0` helper start identity also explains the current persistent SPIRE workload registration shape: the helper proof uses `unix:uid:0` plus `unix:gid:0` for `spiffe://execution.internal/workload` so the installed helper can fetch locally through `/run/spire/sockets/agent.sock` without widening the workload-facing contract. That selector set is broad across root-owned processes and must be treated as Alpha-only proof scope, not product posture. Product hardening must narrow or replace that registration before a broader remote runtime identity claim is accepted, while preserving the current helper-private raw SPIRE boundary and the fixed workload UID:GID `10000:10000` non-exposure rule. Workstream F slice F1 is that replacement (`.docs/system_overview/runtime_identity_handoff.md`, section 11): one entry per named workload with the selectors `docker:label:execution-substrate.workload-identity:<name>` and `unix:uid:0`, and no entry that matches every root process. It lands with WI-3.

Useful credential flow is now also proved on top of that slice: one workload uses `EXEC_WORKLOAD_IDENTITY_ENDPOINT` to fetch a bounded real SPIRE-backed JWT-SVID for `workload_vault`, performs `auth/jwt/login` itself against a proof-scoped real Vault dev/test target using the proof Vault CA bundle carried through the workload-zone runtime config, and reads one secret without reintroducing workload-authored identity bridging or platform-owned Vault token brokerage.

For the current Remote Supported-Host Alpha service hardening tranche, scoped
honestly as `AGS sealed + ARS de-root + EGS de-root`:

- AGS is already de-rooted and sealed.
- ARS is already de-rooted.
- EGS is the only service being moved off root in this slice.
- ES remains on root in this tranche.
- ES public contracts, the current SPIRE selector posture, current Control
  Plane/Infrastructure Manager ownership boundaries, and the direct
  no-bridge/no-shared-filesystem remote path facts remain unchanged.

For the landed AGS seal step within that current tranche, the active
repo-derived AGS runtime inputs remain:

- binary path `/usr/local/lib/execution-substrate/bin/ags`
- config path `/etc/execution-substrate/ags.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- AGS bind `https://<box LAN address>:8444`
- AGS server cert `/etc/execution-substrate/tls/ags-server-cert.pem`
- AGS server key `/etc/execution-substrate/tls/ags-server-key.pem`
- AGS client CA bundle `/etc/execution-substrate/tls/combined-service-ca-bundle.pem`
- ARS base URL `https://127.0.0.1:8442`
- AGS client cert `/etc/execution-substrate/tls/ags-client-cert.pem`
- AGS client key `/etc/execution-substrate/tls/ags-client-key.pem`
- ARS root CA `/etc/execution-substrate/tls/runtime-ca.pem`
- signing key in the secret store, named by `signer.key_name` in `/etc/execution-substrate/ags.json`
- files that AGS logs in to the secret store with: `vault-ca.pem`, `ags.pem` and `ags-key.pem` in `/etc/execution-substrate/secret-store`
- no AGS-local state directory
- journald/stdout logging only
- systemd unit path `/etc/systemd/system/ags.service`
- systemd drop-in dir `/etc/systemd/system/ags.service.d`
- systemd drop-in path `/etc/systemd/system/ags.service.d/10-account.conf`
- ARS as the only AGS runtime dependency in this slice
- no EGS dependency on the AGS runtime path
- no ES dependency on the AGS runtime path

The repo-owned host-local hardening command for that landed AGS step is
`scripts/remote_alpha_harden_ags_service.sh`. It must be run as root,
typically through `sudo`, because the live Alpha posture keeps AGS config and
TLS material root-owned before the slice is applied and `ds` must still not
rely on passwordless sudo for this path.

That hardening command must reconfigure only `ags.service` to run as dedicated
`ags:ags`, must not introduce a shared `execution-substrate` account model,
must not change ES public contracts, must not change the SPIRE selector model,
and on any current rerun must preserve the current ARS `ars:ars`, EGS
`egs:egs`, and ES `User=es`, `Group=es`, `UMask=0027` service postures.

The AGS hardening script must not accept `REMOTE_ALPHA_SERVICE_NAME`,
`REMOTE_ALPHA_SERVICE_USER`, `REMOTE_ALPHA_SERVICE_GROUP`,
`REMOTE_ALPHA_BINARY_PATH`, `REMOTE_ALPHA_CONFIG_PATH`,
`REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`, `REMOTE_ALPHA_SERVICE_UNIT_PATH`,
`REMOTE_ALPHA_SERVICE_DROPIN_DIR`, `REMOTE_ALPHA_SERVICE_DROPIN_PATH`,
`--service-name`, `--service-user`, `--service-group`, `--binary-path`,
`--config-path`, `--healthcheck-env-path`, `--service-unit-path`,
`--service-dropin-dir`, or `--service-dropin-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the landed AGS step away
from the repo-owned AGS service posture. Only `--summary-path` and
`REMOTE_ALPHA_SUMMARY_PATH` may vary for output placement.

The AGS-readable ownership model for that slice is:

- config file `/etc/execution-substrate/ags.json` owned as `root:ags` mode
  `0640`
- TLS directory `/etc/execution-substrate/tls` traversable for AGS as
  `root:ags` mode `0710`
- AGS-readable TLS files owned as `root:ags` mode `0640`:
  - `/etc/execution-substrate/tls/ags-server-cert.pem`
  - `/etc/execution-substrate/tls/ags-server-key.pem`
  - `/etc/execution-substrate/tls/combined-service-ca-bundle.pem`
  - `/etc/execution-substrate/tls/ags-client-cert.pem`
  - `/etc/execution-substrate/tls/ags-client-key.pem`
  - `/etc/execution-substrate/tls/runtime-ca.pem`
- a systemd drop-in or equivalent unit configuration setting `User=ags` and
  `Group=ags`

The host-local summary for that slice is
`execution-substrate.remote-alpha.ags-service-hardening-summary.v1` at
`/var/tmp/execution-substrate-remote-alpha/ags-service-hardening-summary.json`.
It is a hardening slice record, not a new happy-path proof. It must record the
AGS service user, AGS ownership model, preserved direct HTTPS/mTLS plus
no-bridge/no-shared-filesystem facts, local AGS health and publish-probe
results, and explicit non-claim fields:

- `not_claimed.es_runtime_hardening`
- `not_claimed.submit_runtime_profile_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.new_remote_happy_path_proof`

For the landed ARS de-root step within that same current tranche, the active
repo-derived ARS runtime inputs remain:

- binary path `/usr/local/lib/execution-substrate/bin/ars`
- config path `/etc/execution-substrate/ars.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- ARS bind `https://127.0.0.1:8442`
- source server cert at the time of the hardening `/etc/execution-substrate/tls/ars-server-cert.pem`
- source server key at the time of the hardening `/etc/execution-substrate/tls/ars-server-key.pem`
- source client CA / runtime root CA at the time of the hardening `/etc/execution-substrate/tls/runtime-ca.pem`
- dedicated ARS-readable TLS dir `/etc/execution-substrate/ars-tls`
- ARS-readable server cert `/etc/execution-substrate/ars-tls/ars-server-cert.pem`
- ARS-readable server key `/etc/execution-substrate/ars-tls/ars-server-key.pem`
- ARS-readable client CA / runtime root CA `/etc/execution-substrate/ars-tls/runtime-ca.pem`
- blob storage root `/var/lib/execution-substrate/ars/blobs`
- index file `/var/lib/execution-substrate/ars/index.json`
- journald/stdout logging only
- no ARS runtime dependency on AGS, EGS, or ES
- AGS remains the current downstream runtime dependency on ARS
- systemd unit path `/etc/systemd/system/ars.service`
- systemd drop-in dir `/etc/systemd/system/ars.service.d`
- systemd drop-in path `/etc/systemd/system/ars.service.d/10-account.conf`

ARS reads the shared paths above only until the host is hardened:
`scripts/remote_alpha_harden_ars_service.sh` reads them when a host's
pre-hardening `ars.json` still names the shared TLS directory, copies them into
`/etc/execution-substrate/ars-tls`, and rewrites `ars.json` to the dedicated
paths. After that step, and on any later run, ARS reads only the dedicated
paths under `/etc/execution-substrate/ars-tls`. AGS keeps reading
`/etc/execution-substrate/tls/runtime-ca.pem` as its ARS root CA, so don't
remove it.

An ARS built from the current tree also needs `storage.runtime_dir` (see the
ARS section above), which this landed step neither sets in `ars.json` nor
gives a directory for, and which the ARS the box runs today refuses as an
unknown field. So the box's ARS upgrade adds both together with the new
binary: `"runtime_dir": "/run/ars"` in `ars.json`'s `storage`, and
`RuntimeDirectory=ars`, `RuntimeDirectoryMode=0700` and
`RuntimeDirectoryPreserve=yes` in the unit's drop-in, so that systemd creates
`/run/ars` for `ars:ars` and keeps it until the host reboots. Until then an ARS
from the current tree does not start on the box. Those three lines go in a
drop-in of their own, such as
`/etc/systemd/system/ars.service.d/20-runtime-directory.conf`, not in
`10-account.conf`, because a later run of this step writes `10-account.conf`
again with only `User`, `Group` and `UMask`. One upgrade step changes the
binary, the `ars.json` field and that drop-in together:
`scripts/remote_alpha_upgrade_service.sh` with `--service ars`
(`.docs/system_overview/remote_supported_host_alpha.md`, section "Remote
Service Upgrade").

The repo-owned host-local hardening command for that landed ARS de-root step is
`scripts/remote_alpha_harden_ars_service.sh`. It must be run as root,
typically through `sudo`, because the live Alpha posture keeps ARS config, the
pre-hardening source TLS material, and ARS writable state root-owned before the
slice is applied and `ds` must still not rely on passwordless sudo for this path. It
rewrites `ars.json` under the user identity helper's lock
(`.docs/system_overview/remote_supported_host_alpha.md`, "Applying, rollback
and evidence").

That hardening command must reconfigure only `ars.service` to run as dedicated
`ars:ars`, must preserve the current ARS loopback-only listener posture, must
preserve the current AGS `ags:ags` posture plus AGS publish path through ARS,
must not widen `/etc/execution-substrate/tls`, must not introduce a shared
`execution-substrate` account model, must not change ES public contracts, must
not change the SPIRE selector model, and on any current rerun must preserve
the current EGS `egs:egs` and ES `User=es`, `Group=es`, `UMask=0027`
service postures.

The ARS hardening script must not accept `REMOTE_ALPHA_SERVICE_NAME`,
`REMOTE_ALPHA_SERVICE_USER`, `REMOTE_ALPHA_SERVICE_GROUP`,
`REMOTE_ALPHA_BINARY_PATH`, `REMOTE_ALPHA_CONFIG_PATH`,
`REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`, `REMOTE_ALPHA_SERVICE_UNIT_PATH`,
`REMOTE_ALPHA_SERVICE_DROPIN_DIR`, `REMOTE_ALPHA_SERVICE_DROPIN_PATH`,
`--service-name`, `--service-user`, `--service-group`, `--binary-path`,
`--config-path`, `--healthcheck-env-path`, `--service-unit-path`,
`--service-dropin-dir`, or `--service-dropin-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the ARS de-root step away
from the repo-owned ARS service posture. Only `--summary-path` and
`REMOTE_ALPHA_SUMMARY_PATH` may vary for output placement.

Because the current shared `/etc/execution-substrate/tls` directory is already
owned as `root:ags` for the landed AGS seal in the same tranche, ARS must not
reuse that shared directory as its readable runtime TLS path. The ARS-readable
ownership model for this step is:

- config file `/etc/execution-substrate/ars.json` owned as `root:ars` mode
  `0640`
- dedicated TLS directory `/etc/execution-substrate/ars-tls` owned as
  `root:ars` mode `0710`
- ARS-readable TLS files owned as `root:ars` mode `0640`:
  - `/etc/execution-substrate/ars-tls/ars-server-cert.pem`
  - `/etc/execution-substrate/ars-tls/ars-server-key.pem`
  - `/etc/execution-substrate/ars-tls/runtime-ca.pem`
- writable state root `/var/lib/execution-substrate/ars` owned as `ars:ars`
  mode `0750`
- writable blob root `/var/lib/execution-substrate/ars/blobs` owned as
  `ars:ars` mode `0750`
- writable index file `/var/lib/execution-substrate/ars/index.json` owned as
  `ars:ars` mode `0600`
- a systemd drop-in or equivalent unit configuration setting `User=ars`,
  `Group=ars`, and `UMask=0027`

The helper writes the config and the three TLS files as
[root writes every service's files](remote_supported_host_alpha.md#how-root-writes-a-services-config-and-tls-files):
each has its owner, group and mode before its first byte.

The host-local summary for that slice is
`execution-substrate.remote-alpha.ars-service-hardening-summary.v1` at
`/var/tmp/execution-substrate-remote-alpha/ars-service-hardening-summary.json`.
It is a hardening slice record, not a new happy-path proof. It must record the
ARS service user, ARS config/TLS/state ownership model, preserved direct
HTTPS/mTLS plus no-bridge/no-shared-filesystem facts, local ARS health plus
local AGS health and publish-probe results, and explicit non-claim fields:

- `not_claimed.es_or_egs_hardening`
- `not_claimed.es_public_contract_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.new_remote_happy_path_proof`

That summary must not persist JWT-SVIDs, Vault tokens, TLS private-key PEM
bodies, API keys, private keys, or secret payloads. Its output is not ES
`/health`, not runtime-profile readiness, not submit readiness, and not a new
happy-path proof.

For the landed EGS de-root step within that same current tranche, the active
repo-derived EGS runtime inputs remain:

- binary path `/usr/local/lib/execution-substrate/bin/egs`
- config path `/etc/execution-substrate/egs.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- EGS bind `https://127.0.0.1:8443`
- source server cert at the time of the hardening `/etc/execution-substrate/tls/egs-server-cert.pem`
- source server key at the time of the hardening `/etc/execution-substrate/tls/egs-server-key.pem`
- source client CA / runtime root CA at the time of the hardening `/etc/execution-substrate/tls/runtime-ca.pem`
- dedicated EGS-readable TLS dir `/etc/execution-substrate/egs-tls`
- EGS-readable server cert `/etc/execution-substrate/egs-tls/egs-server-cert.pem`
- EGS-readable server key `/etc/execution-substrate/egs-tls/egs-server-key.pem`
- EGS-readable client CA / runtime root CA `/etc/execution-substrate/egs-tls/runtime-ca.pem`
- signing key in the secret store, named by `signer.key_name` in `/etc/execution-substrate/egs.json`
- files that EGS logs in to the secret store with: `vault-ca.pem`, `egs.pem` and `egs-key.pem` in `/etc/execution-substrate/secret-store`
- runtime-trust policy location `/etc/execution-substrate/egs.json`
- publication metadata location `/etc/execution-substrate/egs.json`
- no EGS-local writable state paths
- journald/stdout logging only
- no EGS runtime dependency on AGS, ARS, or ES
- ES remains the current downstream runtime dependency on EGS
- systemd unit path `/etc/systemd/system/egs.service`
- systemd drop-in dir `/etc/systemd/system/egs.service.d`
- systemd drop-in path `/etc/systemd/system/egs.service.d/10-account.conf`

EGS reads the shared paths above only until the host is hardened:
`scripts/remote_alpha_harden_egs_service.sh` reads them when a host's
pre-hardening `egs.json` still names the shared TLS directory, copies them into
`/etc/execution-substrate/egs-tls`, and rewrites `egs.json` to the dedicated
paths. After that step, and on any later run, EGS reads its server cert, its
server key and its client CA only from `/etc/execution-substrate/egs-tls`. AGS
keeps reading `/etc/execution-substrate/tls/runtime-ca.pem` as its ARS root CA,
so don't remove it.

The repo-owned host-local hardening command for that EGS de-root step is
`scripts/remote_alpha_harden_egs_service.sh`. It must be run as root,
typically through `sudo`, because the live Alpha posture keeps EGS config, the
pre-hardening source TLS material, and the inline signer material in that
config root-owned before the slice is applied and `ds` must still not rely on
passwordless sudo for this path. It rewrites `egs.json` under the user
identity helper's lock
(`.docs/system_overview/remote_supported_host_alpha.md`, "Applying, rollback
and evidence").

Because the current shared `/etc/execution-substrate/tls` directory remains
narrowed for the landed AGS seal at `root:ags`, this EGS de-root step must not
reuse or widen that shared TLS directory and must not introduce a shared
Unix-account model. Instead, it stages only the EGS server cert, EGS server
key, and runtime root CA into dedicated EGS-readable paths under
`/etc/execution-substrate/egs-tls`.

That hardening command must reconfigure only `egs.service` to run as dedicated
`egs:egs`, must preserve the current EGS loopback-only listener posture, must
preserve the landed AGS `ags:ags` and ARS `ars:ars` service postures, must
preserve local AGS `/health` plus focused AGS publish through ARS, must
preserve local ES `/health` plus `GET /v1/executions:contract`, must not widen
`/etc/execution-substrate/tls`, must not change ES public contracts, must not
change the SPIRE selector model, and on any current rerun must preserve the
current ES `User=es`, `Group=es`, `UMask=0027` posture.

If a pre-existing `egs` user/group already exists on the host, the helper must
prove that the account remains acceptably narrow for this slice before it is
reused. At minimum, that proof must confirm primary group `egs`, no
supplementary groups, and no unexpected extra members in the `egs` group
itself; otherwise the helper must fail instead of silently claiming a
dedicated narrow account/group.

The EGS hardening script must not accept `REMOTE_ALPHA_SERVICE_NAME`,
`REMOTE_ALPHA_SERVICE_USER`, `REMOTE_ALPHA_SERVICE_GROUP`,
`REMOTE_ALPHA_BINARY_PATH`, `REMOTE_ALPHA_CONFIG_PATH`,
`REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`, `REMOTE_ALPHA_SERVICE_UNIT_PATH`,
`REMOTE_ALPHA_SERVICE_DROPIN_DIR`, `REMOTE_ALPHA_SERVICE_DROPIN_PATH`,
`--service-name`, `--service-user`, `--service-group`, `--binary-path`,
`--config-path`, `--healthcheck-env-path`, `--service-unit-path`,
`--service-dropin-dir`, or `--service-dropin-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the EGS de-root step away
from the repo-owned EGS service posture. Only `--summary-path` and
`REMOTE_ALPHA_SUMMARY_PATH` may vary for output placement.

The EGS-readable ownership model for this step is:

- config file `/etc/execution-substrate/egs.json` owned as `root:egs` mode
  `0640`
- dedicated TLS directory `/etc/execution-substrate/egs-tls` owned as
  `root:egs` mode `0710`
- EGS-readable TLS files owned as `root:egs` mode `0640`:
  - `/etc/execution-substrate/egs-tls/egs-server-cert.pem`
  - `/etc/execution-substrate/egs-tls/egs-server-key.pem`
  - `/etc/execution-substrate/egs-tls/runtime-ca.pem`
- no EGS-local writable state paths
- a systemd drop-in or equivalent unit configuration setting `User=egs`,
  `Group=egs`, and `UMask=0027`

The helper writes the config, which holds EGS's signer, and the three TLS
files as
[root writes every service's files](remote_supported_host_alpha.md#how-root-writes-a-services-config-and-tls-files):
each has its owner, group and mode before its first byte.

The host-local summary for that slice is
`execution-substrate.remote-alpha.egs-service-hardening-summary.v2` at
`/var/tmp/execution-substrate-remote-alpha/egs-service-hardening-summary.json`.
It is a hardening slice record, not a new happy-path proof. It must record the
EGS service user, EGS config/TLS ownership model, the fact that signer,
runtime-trust, and publication material remain config-local, that EGS has no
dedicated writable state, preserved direct HTTPS/mTLS plus
no-bridge/no-shared-filesystem facts, local EGS health plus preserved local AGS
health/publish and local ES health/contract results, and explicit non-claim
fields:

- `not_claimed.es_de_root`
- `not_claimed.es_public_contract_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.new_remote_happy_path_proof`

For that EGS summary:

- `validation.service_account_narrowness` must record the actual primary group
  seen for `egs`, the supplementary groups seen for `egs`, and the effective
  `egs` group members derived from the host group/passwd view, including
  `group_members` and `unexpected_group_members`. It must pass before the
  summary describes the account/group as narrow/dedicated.
- `preserved_remote_path.direct_https_mtls` must be an inference record
  derived from current AGS/ES host config and the host-local HTTPS+mTLS probes,
  not a hardcoded pass boolean and not a Mac-side reachability proof.
- `preserved_remote_path.no_bridge` and
  `preserved_remote_path.no_shared_filesystem` must be explicit operator
  assertion records unless a later slice adds proof inputs that can validate
  them directly.
- `security.shared_unix_account_model_introduced` must be derived from the
  service-account narrowness check and must not report `false` unless that
  check proves the account remained narrow for this slice.

That summary must not persist signer private-key bytes, TLS private-key PEM
bodies, JWT-SVIDs, Vault tokens, API keys, private keys, secret payloads, or
raw retained-result bundles. Its output is not ES `/health`, not
runtime-profile readiness, not submit readiness, and not a new happy-path
proof.

Remote Supported-Host Alpha retains unrelated config/TLS helper history as a
bounded support surface. It does not reactivate the retired ES writable-state
or service-user routes.

`Bounded slice rule`: this slice prepares only ES-readable config/TLS
ownership for a later non-root ES step.

Archived v1 evidence recorded the following earlier host state:

- ES config/TLS prep is applied.
- ES stable writable-state roots are prepared.
- the observed long-lived `es.service` ran as `User=es`,
  `Group=es`, `UMask=0027`.
- post-apply `/health`, `GET /v1/executions:contract`, the retained-result
  fetch/materialization flow, and the current lowest-cost existing happy path
  all passed.
- the then-current writable-state check passed.
- this does not claim full ES/runtime de-root.
- the root-start runtime helper, Nomad task `User: "0:0"`, helper-private
  SPIRE traversal, broad selector posture, and Vault/workload-zone handoff
  remain bounded compatibility edges.
- old root-era staging/results roots remain preserved as rollback/debug/evidence
  state in that historical record.

Those archived records are no proof that a given host is ready and give no
permission to change a host. The v1 readiness, service-user, ownership,
rollback, staging, and cleanup-planning producers are retired and cannot
refresh them. An old or nonempty host remains blocked without a separately
governed migration contract.

The config/TLS, binary-deployment, and writable-state subsections below still
describe earlier bounded slices whose own apply summaries intentionally record
`root(default)` at those earlier steps. All such wording is historical artifact
context and must not be read as current service posture or apply authority.

`Temporary compatibility edge`: at that earlier step, the live `es.service`
user/group remained `root(default)` while the ES config file and dedicated ES
TLS directory were prepared under `root:es` readability for a later de-root
slice. That bridge existed only to keep runtime behavior unchanged while future
ES de-root work stayed explicit.

This slice must:

- introduce dedicated ES-readable config ownership and a dedicated ES-readable
  TLS directory
- keep the live `es.service` user/group posture unchanged
- preserve the current AGS, ARS, and EGS service postures
- preserve the current direct HTTPS/mTLS ES `/health` plus
  `GET /v1/executions:contract` path
- preserve current SPIRE selector posture, SPIRE socket traversal, and
  Vault/runtime-helper semantics
- preserve the current Nomad task user model
- leave staging and retained-results ownership untouched
- avoid broader proof reruns

The active repo-derived ES runtime inputs for this prep slice remain:

- binary path `/usr/local/lib/execution-substrate/bin/es`
- config path `/etc/execution-substrate/es.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- systemd unit path `/etc/systemd/system/es.service`
- current source server cert `/etc/execution-substrate/tls/es-server-cert.pem`
- current source server key `/etc/execution-substrate/tls/es-server-key.pem`
- current source client CA `/etc/execution-substrate/tls/runtime-ca.pem`
- current source ARS client cert `/etc/execution-substrate/tls/es-client-cert.pem`
- current source ARS client key `/etc/execution-substrate/tls/es-client-key.pem`
- current source ARS root CA `/etc/execution-substrate/tls/runtime-ca.pem`
- current source EGS client cert `/etc/execution-substrate/tls/es-client-cert.pem`
- current source EGS client key `/etc/execution-substrate/tls/es-client-key.pem`
- current source EGS root CA `/etc/execution-substrate/tls/runtime-ca.pem`
- dedicated ES-readable TLS dir `/etc/execution-substrate/es-tls`
- ES-readable server cert `/etc/execution-substrate/es-tls/es-server-cert.pem`
- ES-readable server key `/etc/execution-substrate/es-tls/es-server-key.pem`
- ES-readable server client CA `/etc/execution-substrate/es-tls/server-client-ca.pem`
- ES-readable ARS client cert `/etc/execution-substrate/es-tls/artifact-registry-client-cert.pem`
- ES-readable ARS client key `/etc/execution-substrate/es-tls/artifact-registry-client-key.pem`
- ES-readable ARS root CA `/etc/execution-substrate/es-tls/artifact-registry-root-ca.pem`
- ES-readable EGS client cert `/etc/execution-substrate/es-tls/execution-governance-client-cert.pem`
- ES-readable EGS client key `/etc/execution-substrate/es-tls/execution-governance-client-key.pem`
- ES-readable EGS root CA `/etc/execution-substrate/es-tls/execution-governance-root-ca.pem`
- the current `execution.staging_root_dir`, `execution.results_root_dir`, and
  `execution.spire_workload_api_socket_path` remain whatever
  `/etc/execution-substrate/es.json` already carries; this slice must not move
  or re-own them

The preferred repo-side operator wrapper for that slice is
`scripts/remote_alpha_stage_es_config_tls_prep.sh`.

That productized wrapper runs from the operator repo, stages only the minimal
helper tree onto the remote host, defaults to non-mutating check-only, records
the required staging provenance, executes only from the root-owned staged
helper path, and requires `--apply` before any live mutation is attempted.

The remote staged helper entrypoint for that slice remains
`scripts/remote_alpha_prepare_es_config_tls.sh`.

The remote host does not need a full Execution Substrate repo checkout for
this slice. The current accepted live-host invocation model is transient
helper staging from the operator repo into a root-owned staging tree under
`/var/tmp/execution-substrate-remote-alpha/helper-staging/`.

At minimum, the operator must stage the repo-owned wrapper
`scripts/remote_alpha_prepare_es_config_tls.sh` and its sourced helper
`scripts/internal/remote_alpha_prepare_es_config_tls.sh`, preserving their
relative layout under that staging tree so the staged wrapper path is
`/var/tmp/execution-substrate-remote-alpha/helper-staging/scripts/remote_alpha_prepare_es_config_tls.sh`.

Execution must run from that root-owned staged tree, not from a user-writable
upload path. Any user-scoped upload directory is transport only and must not
be used as the execution path for the live helper invocation.

The staged wrapper must still be run as root, typically through `sudo`,
because the live Alpha posture keeps ES config and shared TLS material
root-owned before the slice is applied and `ds` must still not rely on
passwordless sudo for this path.

The required operator-staged provenance record for that transient helper tree
must include:

- the local git commit when available
- the sha256 of each staged helper file
- the remote staged path
- the remote owner/mode proving the staged tree is root-owned rather than a
  user-writable upload path

The required operator-staged flow for this slice is:

1. Prefer the repo-side wrapper
   `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host>`
   for the default non-mutating check-only path. That wrapper must stage only
   the minimal helper tree from the local operator repo snapshot; a full
   remote repo checkout is not required.
   Copy only the minimal helper tree from the local operator repo snapshot; a
   full remote repo checkout is not required.
2. Install that helper tree into
   `/var/tmp/execution-substrate-remote-alpha/helper-staging/` as a root-owned
   staged tree, record the required provenance above, and execute the staged
   wrapper from that location.
3. Run the staged wrapper with `--check-only` before any live apply.
4. Review the `--check-only` JSON report. Apply may proceed only when
   `result.ok=true`, `plan.blockers` is empty,
   `plan.service_identity_would_remain_root_default=true`, and
   `validation.config_rewrite_scope.status=pass`; the planned writes must stay
   limited to `/etc/execution-substrate/es.json`,
   `/etc/execution-substrate/es-tls`, the files beneath that dedicated TLS
   directory, and the configured summary path.
5. Run the staged wrapper without `--check-only` only after those gates pass.
   That run rewrites `es.json` under the user identity helper's lock
   (`.docs/system_overview/remote_supported_host_alpha.md`, "Applying,
   rollback and evidence").
6. Preserve the apply summary, backup path, rollback notes, live
   `es.service` identity, and post-apply `/health` plus
   `GET /v1/executions:contract` status as the bounded post-apply evidence
   set.
7. Remove the transient helper staging tree after that bounded evidence is
   collected, while preserving the apply backup and summaries under
   `/var/tmp/execution-substrate-remote-alpha/`.
8. Do not run governed proof as part of this staged operator flow.

This operator-staged flow is ownership prep only. It is not ES de-rooting.

The preferred productized operator commands are:

- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host>`
- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host> --apply`
- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host> --output-dir .out/remote-alpha-m75q`
- `scripts/remote_alpha_stage_es_config_tls_prep.sh --ssh-target <user@host> --output-dir .out/remote-alpha-m75q --apply`

The wrapper's default invocation above must remain check-only. The second form
must run apply only after the wrapper's repo-side gate validation accepts the
check-only JSON report for this slice.

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local evidence
artifacts with the filenames Infrastructure Manager consumes directly:

- `es-config-tls-check-only.json`
- `es-config-tls-helper-staging-record.json`
- `es-config-tls-apply-summary.json` when `--apply` is used
- `es-config-tls-apply-stdout.txt` when `--apply` is used

Those local artifacts are hardening evidence/provenance only. They are not a
new governed proof, they do not authorize a wider ES prep slice, and they do
not change the host-local apply summary contract under
`/var/tmp/execution-substrate-remote-alpha/es-config-tls-prep-summary.json`.
The wrapper saves `es-config-tls-apply-summary.json` only when this run's apply
wrote it, and with `--apply` first removes an earlier run's from the output
folder.

The required first step before any live apply is:

- `sudo /var/tmp/execution-substrate-remote-alpha/helper-staging/scripts/remote_alpha_prepare_es_config_tls.sh --check-only`

`--dry-run` is an accepted alias for that same non-mutating repo-side check.
That check-only path must perform discovery and validation only. It must emit a
machine-readable JSON plan/report to stdout and must not create users or
groups, call `chown` or `chmod`, rewrite `/etc/execution-substrate/es.json`,
create or replace `/etc/execution-substrate/es-tls`, create a backup directory
under `/var/tmp/execution-substrate-remote-alpha/`, or restart
`es.service`. It may inspect current service posture, current config and
dependency paths, existing owner/mode state, and the planned ES config rewrite
scope. The live apply step
`sudo /var/tmp/execution-substrate-remote-alpha/helper-staging/scripts/remote_alpha_prepare_es_config_tls.sh`
may be run only after
that check-only report is reviewed and accepted.

Before any apply-mode mutation primitive runs, the helper must create a
timestamped backup directory under
`/var/tmp/execution-substrate-remote-alpha/`. That backup directory must
contain a copied pre-apply `es.json` plus a `pre-apply-snapshot.json` record
covering the pre-apply source TLS path, size, owner, group, mode, and sha256
for each current ES TLS/dependency input path, whether the `es` prep user and
group existed before apply, the current `es.service` `User`, `Group`,
`ActiveState`, and `SubState`, and rollback notes for restoring the pre-apply
ES config/TLS posture. The helper syncs that directory to disk before it goes
on, and stops when it cannot.

If the target host already has an `es` user/group, the helper must prove that
the pre-existing prep account is still acceptably narrow for this slice before
it is reused. At minimum, that check must confirm primary group `es` and no
supplementary groups; otherwise the helper must fail instead of silently
claiming a dedicated narrow account/group.

For this sealed ES config/TLS prep slice, the host-local helper must not
accept `REMOTE_ALPHA_SERVICE_NAME`, `REMOTE_ALPHA_PREP_USER`,
`REMOTE_ALPHA_PREP_GROUP`, `REMOTE_ALPHA_BINARY_PATH`,
`REMOTE_ALPHA_CONFIG_PATH`, `REMOTE_ALPHA_HEALTHCHECK_ENV_PATH`,
`REMOTE_ALPHA_SERVICE_UNIT_PATH`, `--service-name`, `--prep-user`,
`--prep-group`, `--binary-path`, `--config-path`,
`--healthcheck-env-path`, or `--service-unit-path` as mutable inputs. The
helper must fail fast instead of silently retargeting the slice away from the
repo-owned ES posture. Only `--summary-path` and `REMOTE_ALPHA_SUMMARY_PATH`
may vary for output placement.
The repo-side staging wrapper must refuse the same seven `REMOTE_ALPHA_*`
variables before it stages anything, with the same message and exit status.

The ES-readable ownership model for this prep slice is:

- prep account `es:es`, proved narrow before reuse
- config file `/etc/execution-substrate/es.json` owned as `root:es` mode
  `0640`
- dedicated TLS directory `/etc/execution-substrate/es-tls` owned as
  `root:es` mode `0710`
- ES-readable TLS files owned as `root:es` mode `0640`:
  - `/etc/execution-substrate/es-tls/es-server-cert.pem`
  - `/etc/execution-substrate/es-tls/es-server-key.pem`
  - `/etc/execution-substrate/es-tls/server-client-ca.pem`
  - `/etc/execution-substrate/es-tls/artifact-registry-client-cert.pem`
  - `/etc/execution-substrate/es-tls/artifact-registry-client-key.pem`
  - `/etc/execution-substrate/es-tls/artifact-registry-root-ca.pem`
  - `/etc/execution-substrate/es-tls/execution-governance-client-cert.pem`
  - `/etc/execution-substrate/es-tls/execution-governance-client-key.pem`
  - `/etc/execution-substrate/es-tls/execution-governance-root-ca.pem`
- at that earlier step, live `es.service` continued to run as `root(default)`
  in this slice
- current staging and retained-results ownership remain unchanged in this
  slice

The helper writes the config and the nine TLS files as
[root writes every service's files](remote_supported_host_alpha.md#how-root-writes-a-services-config-and-tls-files):
each has its owner, group and mode before its first byte. Its copies of
`es.json`, the one in the backup directory included, are `root:root` mode
`0600` from the start.

The host-local apply summary for that prep slice is
`execution-substrate.remote-alpha.es-config-tls-prep-summary.v1` at
`/var/tmp/execution-substrate-remote-alpha/es-config-tls-prep-summary.json`.
Apply mode writes that file. Check-only must not create it; instead it must
emit the same schema shape as stdout JSON with `mode.output` set to
`stdout_json` and the configured summary path recorded under
`plan.paths_written`. This is a host-local ownership-prep record, not a new
happy-path proof. It must record the live ES service posture, the dedicated ES
config/TLS ownership model, preserved direct HTTPS/mTLS plus
no-bridge/no-shared-filesystem facts, post-apply ES `/health` and
producer-contract probe results, and explicit non-claim fields:

- `not_claimed.es_de_root`
- `not_claimed.es_public_contract_changes`
- `not_claimed.spire_selector_model_changes`
- `not_claimed.spire_socket_traversal_changes`
- `not_claimed.nomad_task_user_model_changes`
- `not_claimed.vault_runtime_helper_changes`
- `not_claimed.staging_or_results_ownership_changes`
- `not_claimed.new_remote_happy_path_proof`

For that ES prep summary:

- `slice.classification`, `slice.not_a_new_happy_path_proof`, and
  `slice.temporary_compatibility_edge` must keep the ownership-prep slice,
  non-proof posture, and live `root(default)` service-user bridge explicit in
  machine-readable form.
- `service.live_user`, `service.live_group`, `service.binary_path`,
  `service.config_path`, `service.health_url`, and `service.contract_url`
  must describe the live ES service identity plus the repo-derived runtime and
  probe endpoints this slice preserves.
- `dependencies.server_tls.cert_file`, `dependencies.server_tls.key_file`,
  `dependencies.server_tls.client_ca_file`,
  `dependencies.artifact_registry.base_url`,
  `dependencies.artifact_registry.client_cert_file`,
  `dependencies.artifact_registry.client_key_file`,
  `dependencies.artifact_registry.root_ca_file`,
  `dependencies.execution_governance.base_url`,
  `dependencies.execution_governance.client_cert_file`,
  `dependencies.execution_governance.client_key_file`,
  `dependencies.execution_governance.root_ca_file`,
  `dependencies.local_state_paths`, and `dependencies.log_sink` must describe
  the current ES dependency inputs that the helper inspects and preserves.
- `mode.name`, `mode.non_mutating`, and `mode.output` must explicitly label
  whether the record came from non-mutating check-only or live apply mode.
- `plan.paths_read` must enumerate the current ES config/dependency/service
  inputs and the ownership-inspection paths read by this slice.
- `plan.paths_written` must enumerate the config, dedicated ES TLS paths, and
  configured summary path that apply mode would write.
- `plan.ownership_changes` must describe current owner/mode state plus planned
  `root:es` owner/mode targets for the config file and dedicated ES TLS paths.
- `plan.prep_account` must say whether `es:es` already exists or would be
  created in apply mode.
- `plan.service_identity_would_remain_root_default` must state whether the
  current `es.service` posture would remain `root(default)` through this slice.
- `plan.restart_required_in_apply_mode` must remain `true` because the live
  apply path still restarts `es.service` once after rewriting the config/TLS
  ownership slice.
- `plan.warnings` and `plan.blockers` must capture advisory host-posture facts
  plus any reasons the current host is not ready for a bounded live apply.
- `ownership_model.prep_account`, `ownership_model.config_file`,
  `ownership_model.tls_directory`, `ownership_model.tls_files`,
  `ownership_model.live_service_posture`, and
  `ownership_model.writable_state` must describe the bounded ES-readable
  ownership model, the unchanged live `root(default)` service posture, and the
  fact that writable state remains outside this prep slice.
- `backup.status`, `backup.parent_dir`, and `backup.path` must label whether
  apply created the timestamped backup and where it lives.
- `backup.pre_apply_config_copy` and `backup.snapshot_manifest_path` must point
  to the copied pre-apply config and the snapshot manifest inside the backup
  directory.
- `backup.pre_apply_source_tls` must record the pre-apply source TLS path,
  size, owner, group, mode, and sha256 for each source file.
- `backup.pre_apply_prep_account` must record whether the `es` prep user and
  group existed before apply.
- `backup.pre_apply_service` must record the pre-apply `es.service` `User`,
  `Group`, `ActiveState`, and `SubState`.
- `backup.rollback_notes` must record rollback notes for restoring the
  pre-apply ES config/TLS posture without changing `es.service` `User=` or
  `Group=`.
- `validation.prep_account_narrowness` must prove the `es` prep account
  remains narrow for this slice before the summary may describe it as
  dedicated.
- `validation.config_rewrite_scope` must prove that only ES config/TLS path
  fields changed and that `execution.staging_root_dir`,
  `execution.results_root_dir`, and
  `execution.spire_workload_api_socket_path` remained unchanged.
- `validation.es_service_posture` must show the live service still runs as
  `root(default)` after the prep apply.
- `preserved_remote_path.direct_https_mtls` must be an inference record
  derived from current ES host config plus the host-local HTTPS+mTLS probes,
  not a hardcoded pass boolean and not a Mac-side reachability proof.
- `preserved_remote_path.no_bridge` and
  `preserved_remote_path.no_shared_filesystem` must be explicit operator
  assertion records unless a later slice adds proof inputs that can validate
  them directly.
- `security.ds_not_in_docker_group` and
  `security.passwordless_sudo_for_ds` are host-posture observations recorded
  in the summary. They must not, by themselves, turn an otherwise-valid ES
  config/TLS ownership prep apply into a failed slice result.
- `security.shared_unix_account_model_introduced` must be derived from
  `validation.prep_account_narrowness`. It must not report `false` unless that
  check proves the dedicated `es` prep account remained narrow for this slice.
- `result.status`, `result.ok`, and `result.non_mutating` must summarize the
  machine-readable outcome without implying that check-only performed any live
  mutation.

That summary must not persist TLS private-key PEM bodies, client-cert private
keys, JWT-SVIDs, Vault tokens, API keys, private keys, secret payloads, or raw
retained-result bundles. Its output is not ES `/health`, not submit
readiness, not runtime-profile readiness, and not a new happy-path proof.

Remote Supported-Host Alpha may now also extend that current hardening work
with one separate ES binary deployment tool that replaces the ES binary and
its runtime helper on the host with ones built from this repository.

`Bounded slice rule`: this tool replaces only the live ES binary and its
runtime helper on the host with ones built from this repository; it does not
change writable-state or service-user posture.

`Current invariant`: the ES binary deployment must preserve the accepted live
`es.service` identity on the host and must not change `User=`, `Group=`, or
`UMask=` while only the binaries at the accepted live paths are updated to
ones built from this repository for linux/amd64.

`Historical evidence`: the earlier live-host-evidenced apply of this
deployment happened before the later service-user migration, so those earlier
apply summaries honestly record `root(default)` at that time. Current reruns
must instead preserve the accepted `User=es`, `Group=es`, `UMask=0027` posture
and must not treat that accepted service identity as drift.

`Current invariant`: this helper no longer accepts a root-like live
`es.service` identity. If operators ever need to return to a root-era service
posture, that must happen through a separate rollback/service-user surface
rather than through binary deployment.

This deployment must:

- use only the repo-owned linux/amd64 `es` and `es-runtime-support`
  artifacts that the stage step builds unprivileged from commit `HEAD`, in
  the hermetic build of the AGS and ES upgrades
  (`scripts/internal/remote_alpha_deploy_es_binaries_build.py`; section
  "Remote ES Binary Deployment Surface" of
  `.docs/system_overview/remote_supported_host_alpha.md`); root on the box
  builds nothing
- compare those local artifact hashes and sizes to the live host binaries
- treat a live hash mismatch as `deployment_needed`, not as a host failure by
  itself
- preserve the accepted live `es.service` identity on the host through the
  binary deployment
- preserve the current AGS, ARS, and EGS service postures
- preserve the current direct HTTPS/mTLS ES `/health` plus
  `GET /v1/executions:contract` path
- preserve the current staging/results ownership and service-user posture
- avoid broader proof reruns

The active repo-derived inputs for this deployment remain:

- service name `es`
- binary path `/usr/local/lib/execution-substrate/bin/es`
- runtime helper binary path `/usr/local/bin/es-runtime-support`
- config path `/etc/execution-substrate/es.json`
- healthcheck env path `/etc/execution-substrate/healthcheck.env`
- systemd unit path `/etc/systemd/system/es.service`

The preferred repo-side/operator wrapper for that deployment is:

- `scripts/remote_alpha_deploy_es_binaries.sh`

Its sourced implementation is:

- `scripts/internal/remote_alpha_deploy_es_binaries.sh`

The repo-side ES binary deployment wrapper must refuse the same six
`REMOTE_ALPHA_*` variables as the host helper refuses, before anything is
built or sent, with the same message and exit status.

When the wrapper stages through `--ssh-target`, it must upload only the
minimal helper tree and payload files needed by this deployment, and it
must preserve the exact relative paths the root-owned install step later
consumes:

- `<upload-root>/scripts/remote_alpha_deploy_es_binaries.sh`
- `<upload-root>/scripts/internal/remote_alpha_deploy_es_binaries.sh`
- `<upload-root>/payload/es`
- `<upload-root>/payload/es-runtime-support`
- `<upload-root>/payload/build-provenance.json`

If any required staged helper or payload path is missing from the local upload
tree, the wrapper must fail as structured `wrapper_tooling_error` evidence
before remote root-owned install is attempted. It must not surface a raw
`install: cannot stat` failure from the root-owned staging step.

When `--output-dir` points at an Infrastructure Manager profile directory such
as `.out/remote-alpha-m75q`, the wrapper must write predictable local evidence
artifacts with the filenames Infrastructure Manager consumes directly:

- `es-binary-deployment-check-only.json`
- `es-binary-deployment-helper-staging-record.json`
- `es-binary-deployment-apply-summary.json` when `--apply` is used

The summary schema for this host-local deployment record is:

- `execution-substrate.remote-alpha.es-binary-deployment-summary.v1`

The current host-local non-secret apply summary for that deployment is:

- `/var/tmp/execution-substrate-remote-alpha/es-binary-deployment-summary.json`

That is the default of the helper run on the host itself. When the wrapper
stages through `--ssh-target`, root writes the summary instead to
`es-binary-deployment-summary.json` in the run's artifact folder,
`/tmp/execution-substrate-es-binary-deployment-artifacts-<run-id>/`, unless
`--remote-summary-path` names another file. The SSH user makes that folder
`0700`, and root writes the summary as mode `0644` whatever its umask, so
the SSH user can fetch it (section "Remote ES Binary Deployment Surface" of
`.docs/system_overview/remote_supported_host_alpha.md`). The wrapper saves
`es-binary-deployment-apply-summary.json` only when this run's apply wrote
it, and with `--apply` first removes an earlier run's from the output folder.

Check-only must not create that file; instead it must emit stdout JSON in the
same schema family with `mode.name=check_only`, `mode.non_mutating=true`,
`proof.check_only_is_not_proof=true`, `proof.host_mutation_performed=false`,
and a boolean `plan.deployment_needed`. Apply may change only:

- `/usr/local/lib/execution-substrate/bin/es`
- `/usr/local/bin/es-runtime-support`

Apply must install both binaries atomically as `root:root` mode `0755`, create
a pre-mutation backup, restart `es.service` at most once, preserve the
accepted live `es.service` identity on the host, and validate
`/health` plus `GET /v1/executions:contract` afterward. After the restart it
probes `/health` until ES answers it as ready (HTTP 200 with
`"status": "healthy"` and `"ready": true`), with no try starting more than
60 seconds after the first, before it probes the contract; an ES not ready
in time, or one it can no longer probe, is a blocker. So is an `es.service`
whose main process does not run the payload's `es`. When both binaries are
already the payload's, apply installs nothing, makes no backup and restarts
nothing, but makes the same checks. Historical earlier apply evidence may
still show `root(default)` because that deployment ran before the
service-user migration; current apply evidence must preserve `User=es`,
`Group=es`, `UMask=0027` instead of treating it as drift. This is a bounded
binary deployment record only; it is not governed proof, not writable-state
evidence, and not service-user migration evidence.

Check-only and apply summaries for the current helper should expose
`plan.service_identity_matches_current_supported_posture=true` when the live
service remains `User=es`, `Group=es`. Root-like service identity must block
the helper instead of being treated as an accepted posture.

Before any apply-mode mutation primitive runs, the helper must create a
timestamped backup directory under
`/var/tmp/execution-substrate-remote-alpha/`. That backup directory must:

- copy the pre-apply `es` binary and record its sha256
- copy the pre-apply `es-runtime-support` binary and record its sha256
- write `pre-apply-snapshot.json`

Transient remote staging for this wrapper is limited to the user-owned upload
root, the user-owned artifact root, and the root-owned helper staging root
under `/var/tmp/execution-substrate-remote-alpha/helper-staging/<run-id>/`.
Unless `--keep-staging-on-failure` is explicitly requested, deferred cleanup
must remove all three transient roots when they were created for the run.
- record the pre-apply `es.service` `ExecStart`, `User`, `Group`,
  `ActiveState`, and `SubState`
- record the pre-apply `es.json` sha256
- record rollback notes for restoring the old binaries and restarting
  `es.service` once

The former Remote Alpha ES stable writable-state ownership slice is retired.
Its wrapper delegates to a fixed tombstone and performs no inspection, Nomad
classification, rotation, ownership change, staging, backup, or evidence
production. Historical v1 ownership files may remain archived but cannot
authorize current readiness, migration, drain, reclamation, or mutation. No
replacement v2 schema or current existing-host ownership contract exists for
that retired ES family. The unrelated current EGS hardening v2 schema is not
part of this statement.

For the separate Remote Supported-Host Alpha host-local Vault/workload-auth
slice, the active repo-derived workload-auth values remain:

- JWT auth mount: `jwt`
- JWT auth role: `service_execution`
- JWT audience: `vault`
- bound subject: `spiffe://execution.internal/workload`
- bound issuer: `spiffe://execution.internal`

That remote slice may use a single-node Alpha/internal Vault system service
instead of the supported-local proof-scoped Vault dev/test target, but any
root-token, unseal, or other privileged bootstrap material must remain root-only
on the remote host and must not be copied into repo proof workspaces,
support-bundle summaries, Control Plane artifacts, or Infrastructure Manager
`.out`.

The repo-owned host-local check path for that remote slice is
`scripts/remote_alpha_vault_workload_auth_check.sh`. It must be run as root,
typically through `sudo`, and it writes the bounded host-local summary
`execution-substrate.remote-alpha.vault-workload-auth-summary.v1` to
`/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-summary.json`.
That check validates the current workload-zone Vault config file at
`/etc/execution-substrate/vault/workload-zone-vault-config.json` against the
repo-owned workload-zone Vault config shape, records only bounded metadata, and
must not print or persist JWT-SVIDs, Vault client tokens, root tokens, unseal
keys, private keys, or secret payloads. Its output is not ES `/health`, not
submit readiness, and not a producer-contract or retained-result claim.
The current required auth smoke in that host-local check is JWT fetch, Vault
JWT login, Vault token self-lookup over the documented `GET
/auth/token/lookup-self` path, one bounded proof read at
`proof-secrets/data/runtime-identity-vault-login`, one exact proof-runtime
secret read at `proof-secrets/data/codex-runtime-profile` for field `api_key`,
and self-revoke. The exact proof-runtime secret check records only bounded
metadata such as path, field name, field presence, field non-empty status, and
field shape; it must not print or persist the field value. The check records
those requirements explicitly in summary metadata so a passing
`vault_workload_auth_smoke` cannot silently ignore a failed or skipped required
step.

For the separate Remote Supported-Host Alpha host-local Vault service-user
migration slice, the repo-owned public wrapper is
`scripts/remote_alpha_migrate_vault_service_user.sh`, with sourced
implementation `scripts/internal/remote_alpha_migrate_vault_service_user.sh`.
Default behavior is `check_only`, non-mutating, and writes
`execution-substrate.remote-alpha.vault-service-user-migration-summary.v1` to
`/var/tmp/execution-substrate-remote-alpha/vault-service-user-migration-check-only.json`
unless the operator overrides the summary path. The bounded apply path requires
explicit `--apply`, requires a successful check-ready preflight artifact or
equivalent rerun of the same checks, writes
`/var/tmp/execution-substrate-remote-alpha/vault-service-user-migration-apply-summary.json`
by default, creates backup plus rollback evidence before any mutation, applies
only the minimum Vault service-account or drop-in or path-owner changes needed
for Vault, and then runs honest post-apply Vault `/v1/sys/health` or
equivalent local health, ES `/health`, and ES `GET /v1/executions:contract`
checks. The URL of that Vault check, from `--vault-health-url` or from the
Vault config, must be a plain `http` or `https` URL with no user name; any
other is the blocker `vault_health_url`, before anything changes. Lowest-cost
governed execution smoke must run only when the operator
supplies the documented smoke profile plus command; otherwise the apply summary
must record that smoke as `skipped`, not passed. This helper must preserve
workload-side Vault JWT login through `EXEC_WORKLOAD_IDENTITY_ENDPOINT`, must
keep `es_vault_token_brokerage=false`, must fail closed if its summary would
persist Vault tokens, root tokens, unseal keys, JWT-SVIDs, PEM private keys,
API keys, Codex credentials, or raw secret payloads, and must keep explicit
non-claims as labels such as `not_vault_production_ready`,
`not_governed_execution_proof`, `not_full_es_runtime_deroot`,
`not_full_nomad_client_deroot`, and `not_spire_redesign`.

For the separate Milestone 1 runtime/security boundary posture surface, the
repo-owned host-local checker is
`scripts/remote_alpha_runtime_security_boundary_check.sh`, with sourced
implementation
`scripts/internal/remote_alpha_runtime_security_boundary_check.sh`. Default
behavior is `check_only`, non-mutating, and writes
`execution-substrate.remote-alpha.runtime-security-boundary-check.v1` to stdout
or to a caller-selected artifact path such as
`runtime-security-boundary-check.json`. That checker must not SSH by default,
mutate services, change ownership, restart services, archive files, or delete
anything. It must classify the current Nomad server/client posture, the
accepted MVP Nomad-client root dependency, the current Nomad task
`User: "0:0"` edge, the root-start runtime helper/supervisor posture, the
helper-private raw SPIRE traversal boundary, the broad root selector posture,
the workload-visible `EXEC_WORKLOAD_IDENTITY_ENDPOINT` contract, Vault service
account posture, Vault root/unseal/client-token leakage checks, the
workload-zone handoff posture, the no-ES-Vault-token-brokerage rule, and the
non-authority status of support/evidence artifacts. It may also emit
non-secret host/runtime/CVE inventory evidence, including kernel, OS release,
package versions, service users, Docker/Nomad runtime chain observations,
Docker storage-driver observation status, FUSE/fuse-overlayfs/rootless
storage observation status, Podman/crun/idmapped or `mount_setattr` path
observation status, and evidence-only CVE-2026-31431 and CVE-2026-31465
classifications of `fixed`, `vulnerable`, `not_affected`,
`mitigated_not_fixed`, or `unknown`. CVE-2026-31431 may be classified as
`mitigated_not_fixed` only when vendor/package evidence remains vulnerable and
non-mutating local evidence proves `algif_aead` is currently not loaded while
modprobe policy blocks autoload. That is a module-disable mitigation, not a
kernel patch and not proof of production safety; it remains a blocker unless the
checker is run with the explicit
`--accept-cve-31431-mitigation-risk-for-internal-alpha` flag for bounded
internal Remote Alpha proof. Vendor status checks are direct evidence only
when observed from the host; otherwise CVE patch status remains `unknown` and
the artifact must include `not_cve_patch_authority`. Even when vendor status
or module-disable mitigation evidence is directly observed, the artifact
remains evidence only and not patch authority. Missing local tools or
unavailable observations must become honest `blockers` or `not_evaluated`
entries rather than false pass output. The checker must fail closed if its
summary would persist JWT-SVIDs, Vault tokens, root tokens, unseal keys, PEM
private keys, API keys, Codex credentials, raw secret payloads, or overclaim
text such as `full ES/runtime de-root`. Nomad server/client posture reporting
must stay role-aware and honest: one combined `nomad.service` observation is
not separate server/client proof by itself. When the checker uses one combined
service unit as the privilege evidence path for both surfaces, it must record
`independently_evaluated=false`, set
`evaluation_source=combined_nomad_systemd_unit`, and explain that one combined
service unit does not prove separate server/client posture. Stable Nomad
posture fields may include `nomad_roles_detected`, `evaluation_source`,
`independently_evaluated`, `combined_single_node_service`, and
`role_evidence`. CVE/runtime inventory fields remain evidence/projection only:
they are not service health, submit readiness, runtime-profile readiness,
governed execution proof, full ES/runtime de-root, rootless Nomad client proof,
support-bundle authority, or CVE patch authority.

Supported-host qualification was achieved on the Mac VM, the local reference host until 2026-12-18 ([host qualification](supported_linux_host_qualification.md) section 5), through the repo-owned supported-local proof path: `scripts/72_supported_local_setup.sh`, the proof wrapper that has since been removed, and the existing bring-up and execute-loop helpers. No host is qualified for that path now. Supported vs bounded-fallback vs unsupported states must remain explicit in bring-up/readiness output.

For operator diagnostics in the current bounded slice:

- `scripts/01_bringup.sh check` and `scripts/10_health_check.sh` remain the authoritative readiness baseline for service health, prepare-ready, and submit-ready
- later helpers such as `scripts/20_publish.sh`, `scripts/30_prepare.sh`, `scripts/40_submit.sh`, `scripts/50_lifecycle.sh`, and `scripts/60_execute_loop.sh` must not redefine readiness; they should direct operators back to that baseline when they detect readiness or substrate trouble
- `scripts/70_diagnostics.sh` is the bounded diagnostics companion for the same current slice; it collects only the logs/checks already named by the troubleshooting matrix, keyed by category or `run_id`
- `scripts/71_diagnostics_summary.sh` is the tiny rendering companion for those bundles; it reads `bundle.json` from `scripts/70_diagnostics.sh` and prints a compact operator-facing summary without collecting extra data
- the bounded operator failure classes are:
  - caller authorization / credential failure
  - trust / evidence / admission failure
  - runtime-config reference or blob failure
  - service health / readiness failure
  - substrate failure (Docker / Nomad / runtime availability)
  - execution failure after successful submit
  - invalid input
  - admission policy refusal (ES admission policy reason codes such as `network_access_not_granted` and `owner_policy_refused`)
- the compact troubleshooting matrix for those classes now lives in `.runbooks/system/Governed Execution ES System Bring-Up.md`; it maps each surfaced category to the authoritative check, the most relevant service logs, when retained staging is actually useful, and the next operator action
