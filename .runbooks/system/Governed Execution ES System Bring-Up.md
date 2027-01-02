# Governed Execution ES System Bring-Up

## What is it?

This runbook brings up the Execution Substrate stack on one Linux host or VM: ARS, EGS, AGS and ES in containers, with Nomad and Docker under them. It checks that the stack is ready, runs a first workload, and says what to do when a step fails.

Bring up the current bounded governed system through one operator path and verify the live execution slice:

`AGS publish -> ARS -> ES prepare -> ES submit -> Nomad -> Docker -> ES lifecycle`

The owner retired the Mac VM as an ES host on 2026-12-18, and no host is qualified for the supported-local path below now; its steps stay here while its scripts are in the repository ([host qualification](../../.docs/system_overview/supported_linux_host_qualification.md) section 5). The Remote Alpha host has its own runbooks.

The preferred operator path on the Mac VM was:

- repo-owned supported-local proof environment setup inside the guest: `scripts/72_supported_local_setup.sh setup`
- clean supported-host qualification: `BRINGUP_PROFILE=prepare-only scripts/01_bringup.sh up`, then `BRINGUP_PROFILE=full scripts/01_bringup.sh check`
- the higher-value proof workload, the bounded runtime-identity Vault-login path, through `scripts/60_execute_loop.sh`
- bounded local fallback bootstrap when the repo must manage Nomad itself: `BRINGUP_PROFILE=full scripts/01_bringup.sh up`
- teardown of repo-managed services: `scripts/01_bringup.sh down`

The lower-level `scripts/02_start_*.sh` through `scripts/06_start_nomad.sh` helpers remain available as manual fallback, but they are no longer the primary documented bring-up flow.

The readiness vocabulary for that primary path is now:

- `service health`: the public health surfaces for ARS, EGS, AGS, and ES are up and reporting ready
- `prepare-ready`: service health plus successful workload-zone Vault runtime-config blob verification through ARS, including structural validation of any supplied Vault CA bundle
- `submit-ready`: prepare-ready plus ES submit config present, Docker available, the image of an enabled `agent/v1` profile present and protected from Nomad's image cleanup, Nomad leader present, and exactly one ready Nomad client node with positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network
- `submit-ready` also requires Nomad to enable only the Docker driver, with its Docker plugin refusing privileged containers and allowing only ES's runtime-helper capabilities

When an operator-facing script fails, it points at this runbook. Its section [What do the failures mean?](#what-do-the-failures-mean) is the troubleshooting matrix.

## What do I need?

### Required software

- `curl`
- `python3`
- `tar`
- `gzip`
- `nomad`
- `docker`
- `bash`: the client helpers (`scripts/10_health_check.sh` and `scripts/20_publish.sh` to `scripts/71_diagnostics_summary.sh`, except `scripts/70_linux_setup.sh`) also run under the `/bin/bash` that macOS ships, bash 3.2

### Required environment

- one Linux host/VM for the actual slice-0 topology proof
- Linux 5.8 or later as the host kernel (the oldest kernel whose `statx` tells
  a path's mount ID, which the trusted-path check compares with `/proc/self/mountinfo`)
- Docker daemon running
- runtime CA, service certificates, and client certificates already provisioned
- service config files prepared as JSON
- Docker host networking must be able to reach host loopback from a container
  - `scripts/01_bringup.sh up` probes this behavior before starting services
  - this host networking use is temporary slice-0 compatibility scaffolding only, not the final control-plane network model

For a fresh Linux workload-zone VM, use `scripts/70_linux_setup.sh` as the bounded bootstrap helper.

Before treating any Linux host or VM as the repo's clean `supported` environment, apply the host qualification boundary in [supported_linux_host_qualification.md](../../.docs/system_overview/supported_linux_host_qualification.md).

That helper currently:

- installs the base packages used by the operator path, and the pinned Nomad release from HashiCorp's archive; on a host that already has another Nomad it stops: an older one at `/usr/local/bin/nomad` is moved by `sudo scripts/remote_alpha_host_updates.sh upgrade-nomad`, and one at another place means a fresh host
- installs the weekly update window, so that Ubuntu's daily security updates restart nothing ES needs outside it ([Host Updates](../../.docs/system_overview/remote_supported_host_alpha.md#host-updates))
- writes the single-node `/etc/nomad.d/nomad.hcl` used for the one-host workload-zone baseline
- disables Nomad Docker image cleanup in that config so locally built images survive completed allocations
- enables Docker
- tries to enable and start the root-managed non-`-dev` `nomad.service`
- exits nonzero if the VM still cannot qualify the supported substrate baseline

That helper does **not** override host-admin reality:

- it still relies on `sudo` for package and service management
- it does not silently accept leftover user-started Nomad processes as equivalent to a supported pre-managed service
- it does not normalize `NOMAD_CLIENT_CPU_TOTAL_COMPUTE` as part of the supported profile
- if it had to add the current user to the `docker` group, log out and back in before treating the host as ready for repo scripts
- if `nomad.service` still cannot start cleanly or natural `cpu.totalcompute` remains `0`, treat the VM as not yet supported and investigate at the host/service layer before using the main operator path
- if the root-managed non-`-dev` service is up but the node still reports `cpu.totalcompute=0`, inspect host capability by behavior: no readable `cpufreq` sysfs files, no `/proc/cpuinfo` `cpu MHz`, and SMBIOS processor `Current Speed: Unknown` means the guest is not exposing the CPU-frequency data Nomad needs for natural schedulability
- on the Apple Silicon Mac that was the supported local reference host until 2026-12-18, Lima `qemu` + Ubuntu 24.04 arm64 qualified under the real `nomad.service` path without override, while the investigated Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles did not, because natural `cpu.totalcompute` stayed `0`

### Required data assumptions

The current bounded system still assumes:

- ES startup config includes `runtime_config.workload_zone_vault_config_ref.digest`
- ARS already contains the workload-zone Vault JSON blob referenced by that digest
- AGS and EGS sign with this host's own keys, which are in a Vault and made there (step 1); both refuse to start while that Vault is sealed or cannot be reached. AGS, EGS and ES refuse the keys of the example templates
- EGS TrustModel `allowed_signers` includes the AGS signer key ID
- ES verification keys match EGS and AGS signing keys
- ES `workload_vault_auth.default_mode` is `vault_identity_jwt`
- ES `nomad` and `execution` sections are configured for real `:submit`
- Nomad Docker bind mounts are enabled
- single-node loopback Nomad configs set explicit `advertise` addresses for `http`, `rpc`, and `serf`
- Nomad configs pin the client's host network to loopback with `client { network_interface = "lo" }`, so the host works on Wi-Fi or a cable and assumes neither. ES's jobs need a host-mode network on the node: pinned to a wired port, the node has none while the cable is out and every job fails to place (`missing network`); unpinned, Nomad does not start while there is no default route. After every Nomad start, `sudo scripts/nomad_acl_setup.sh placement` checks that ES's job shapes plan with ES's token
- the configured ES base image is available or pullable
- the image of an enabled `agent/v1` profile is present in the Docker daemon used by Nomad before submit-ready is claimed
- Nomad Docker image cleanup is disabled for local runtime-profile image durability when that profile is enabled

## How to use it?

Run all commands from the root of an Execution-Substrate checkout. Use one shell: the scripts read the variables that steps 1 to 3 export. The output to expect is taken from the scripts in this repository; Test Evidence says what has been run.

### 1. Export the config files

Export absolute paths:

```bash
export ARS_CONFIG="/abs/path/ars.json"
export EGS_CONFIG="/abs/path/egs.json"
export AGS_CONFIG="/abs/path/ags.json"
export ES_CONFIG="/abs/path/es.json"
export NOMAD_CONFIG="/abs/path/nomad.hcl"
```

Build these from the current validators and the configuration matrix in [configuration.md](../../.docs/system_overview/configuration.md). Example templates live under [.examples/config](../../.examples/config), but they are templates only: their signing keys are keys the services refuse. Give this host its own AGS and EGS keys, which a Vault makes and keeps. The launchers of step 4 run all services as you, so start the small Vault that the supported-local proof uses. It needs `vault` on your `PATH` and a free port, and listens on `127.0.0.1` only:

```bash
export STORE_DIR="/abs/path/store"
mkdir -m 0700 "$STORE_DIR"
python3 -I scripts/internal/supported_local_secret_store.py "$STORE_DIR" 8206
```

Expect lines that say what was made, and exit status 0. This Vault keeps its keys in memory only. When it stops, for example at a restart of the host, they are gone. Then stop the stack, delete `$STORE_DIR`, do this step again, start ARS with an empty index (`{}`), and publish again what you need. A host that is to keep its keys needs a user of its own for each service, and the Vault of [Governed Execution ES Secret Store Setup](<Governed Execution ES Secret Store Setup.md>), whose files are in `/etc/execution-substrate/secret-store/`.

Then print the `signer` and `secret_store` objects of `ags.json` and `egs.json`, and put them there:

```bash
for service in ags egs; do
  python3 -I - "$service" "$STORE_DIR/secret-store/$service.json" <<'PY'
import hashlib, json, sys

service, path = sys.argv[1:]
with open(path, encoding="utf-8") as file:
    settings = json.load(file)
key = settings["signing_keys"][-1]
digest = hashlib.sha256(bytes.fromhex(key["public_key_hex"])).hexdigest()
signer = {"algorithm": "ed25519", "key_id": f"{service}-{digest[:16]}", "key_name": key["name"], "public_key_hex": key["public_key_hex"]}
print(f"{service}.json:", json.dumps({"signer": signer, "secret_store": settings["secret_store"]}, indent=2))
PY
done
```

Expect one JSON object for each service, with the keys `signer` and `secret_store`. Nothing in it is secret.

Put `algorithm`, `key_id` and `public_key_hex` of AGS into the ES `verification` entries `provenance`, `derivation_attestation` and `workload_identity_binding`, and those of EGS into `verification.trust_model`. Put the AGS `key_id` into the EGS `runtime_trust.signer_policy.allowed_signers`, and the same AGS `key_id` into the `signer_key_id` of every rule in the ES `admission_policy.workload_grants.rules`: ES refuses at startup a rule whose `signer_key_id` is not `verification.provenance.key_id`, and the template's rules name the template key `ags-key-1`. Whoever writes `ags.json` or `egs.json` chooses the key, so make each readable only by the account that runs its service (for example `chmod 0600`): AGS and EGS refuse to start on a config that other users can read or that its group can write. `scripts/72_supported_local_setup.sh` does all of this itself.

ES keeps its trust floor, the highest EGS `publication.update_revision` it has seen, in an installation database in the folder that `state.dir` in `es.json` names, and does not start without it. Make that folder once, outside the staging and results roots, owned by you with mode `0700`, in a folder that every account other than root and you cannot write: ES, and `scripts/05_start_es.sh` on the host before each start of ES's container, refuse a `state.dir` that is a symbolic link or has a folder above it that belongs to another account, that group or others can write without the sticky bit, or that is a symbolic link. Set `state.dir` to it, and make the database there before ES first starts:

```bash
mkdir -m 0700 /abs/path/es-state
go run ./cmd/es state init -config "${ES_CONFIG}" -highest-egs-revision 0
```

Expect `es state init: installation <id>, epoch 1, trust floor sequence 0; ES accepts only EGS trust under a sequence above 0, and starts only once es policy install has installed the owner policy of this installation`. Use `0` only for a new host; on a host where ES ran before without this database, give the highest `publication.update_revision` EGS ever published there, then set EGS's `publication.update_revision` above that value and restart EGS before ES starts: the new floor names no lists, so ES accepts EGS trust only under a higher sequence ([configuration.md](../../.docs/system_overview/configuration.md), ES, "state").

ES runs only what the owner policy permits, and does not start without one. The owner policy is a list of rules that the owner signs with their own keys. [configuration.md](../../.docs/system_overview/configuration.md), ES, "The owner policy", explains it, and says how to keep the keys and how to replace one. The commands below make three keys as files, sign the first policy and install it. Run the ones that use a private key on the machine that keeps the keys, not on ES's host: there, `draft` and `signing-input` need only the files they name. Before `draft`, copy the template to `rules.cedar` and change it to the callers and publishers that this ES is for. `openssl` asks you for a passphrase for each key:

```bash
mkdir -m 0700 /abs/path/owner
cp .examples/config/owner_policy.cedar /abs/path/owner/rules.cedar
cd /abs/path/owner
for key in desk laptop safe; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes256 -out "$key.key.pem"
  openssl pkey -in "$key.key.pem" -pubout -out "$key.pub.pem"
done
/abs/path/es policy draft -installation <id> -rules rules.cedar -owner-key everyday:desk:desk.pub.pem -owner-key everyday:laptop:laptop.pub.pem -owner-key spare:safe:safe.pub.pem > policy-1.json
/abs/path/es policy signing-input -policy policy-1.json -role new > policy-1.new
for key in desk laptop safe; do
  openssl dgst -sha384 -sign "$key.key.pem" -out "policy-1.$key.sig" policy-1.new
done
```

`/abs/path/es` is ES's program: `go build -o /abs/path/es ./cmd/es` in the checkout makes it. `draft` prints the revision, its digest and the fingerprint of each key. Read `policy-1.json`, and write the digest and the fingerprints into your own record. Then copy `policy-1.json` and the three `.sig` files to ES's host, and install the policy there as the account that runs ES, with the fingerprints from your record:

```bash
go run ./cmd/es policy install -config "${ES_CONFIG}" -policy policy-1.json -signature new:policy-1.desk.sig -signature new:policy-1.laptop.sig -signature new:policy-1.safe.sig -trust-owner-key sha256:<desk> -trust-owner-key sha256:<laptop> -trust-owner-key sha256:<safe>
```

Expect `es policy install: installed revision 1 of the owner policy of installation <id>, digest sha256:<digest>, owner keys: <keys>, in <state.dir>; start ES to put it in force, and check that its log names this revision and digest; keep the policy file, its signatures and the number 1 in your record off this host`. After ES starts, `es.log` holds `es policy: ES decides by revision 1 of the owner policy, digest sha256:<digest>`, with the digest from your record.

ES keeps its record of admission decisions in the same database: which `:prepare` and `:submit` requests it admitted and refused, and why. Read it with ES stopped, as the account that runs ES:

```bash
go run ./cmd/es decisions export -config "${ES_CONFIG}" > /abs/path/es-decisions.jsonl
```

Expect one JSON object on each line of the file, and on the terminal `es decisions export: installation <id>, epoch <n>: the record has entries 1 to <last> and each names the one before it; printed <count>; entry <last> has the hash sha256:<hash>`, or `the record has no entry` before the first request. ES deletes no entry; [configuration.md](../../.docs/system_overview/configuration.md), ES, "state", says how to remove old ones. An ES that is upgraded to one with an owner policy does not start before you have installed one, and until then it leaves the database as it was, so an older ES that uses the database can start again. The first `es policy install` changes the format of a database made before it, and the older ES then refuses the database: if you may go back, stop ES and copy the folder before you install. `go run ./cmd/es policy show -config "${ES_CONFIG}"` prints the installation ID for `draft`. The upgraded ES also refuses to start while `es.json` still has `admission_policy.configured_static_script_literal_deny`: remove that. [configuration.md](../../.docs/system_overview/configuration.md), ES, "The owner policy", has the order of the steps on such a host.

The database is the whole folder: copy or move it only while ES is stopped, and after a crash leave `es-state.sqlite3-journal` where it is. If `state.dir` lies on a volume of its own, start ES only after that volume is mounted, and keep no database under its mount point. Keep `state.dir` on a disk that only the host ES runs on writes, with ext4, xfs, btrfs or tmpfs, or APFS on macOS, and in no folder that a sync tool such as iCloud Drive, Dropbox, OneDrive or Syncthing copies: the lock that keeps one ES at a time holds only within one kernel. To tell local storage from shared storage, ES checks only the type of file system. It refuses NFS, SMB, sshfs, 9p, virtiofs and other FUSE file systems, but it cannot see a disk that two hosts or VMs mount at once, or a sync tool. Docker Desktop for macOS, which is not a supported host, runs ES's container in a Linux VM: ES refuses a `state.dir` that Docker Desktop shares from the Mac through virtiofs or gRPC FUSE, but a share that Docker Desktop keeps as a copy inside the VM, synced with the Mac, is a sync tool that ES cannot see: never keep `state.dir` on one.

For the clean supported-host path, use `BRINGUP_PROFILE=prepare-only scripts/01_bringup.sh up` for the control plane and `BRINGUP_PROFILE=full scripts/01_bringup.sh check` against the already-running pre-managed Nomad endpoint.

Before a configured Submit setup, provide stable
`SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_STORE_ID` and
`SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_ID` identifiers and
`SUPPORTED_LOCAL_RETAINED_RESULT_AUTH_KEY_FILE`, a reference to an already
provisioned key on the machine running ES. The file must be in an external
private directory outside staging, results, and the replaceable proof
workspace. The helpers validate metadata and lexical placement but do not read,
generate, copy, repair, or qualify key bytes; ES startup performs its own file
checks. Fresh-store example identifiers are placeholders. Existing retained
data requires the original stable identifiers and key; no automatic lost-key
recovery, rotation, or old-result adoption is provided.

### 2. Export the TLS material for API calls and bring-up verification

Export a CA bundle and a client cert/key that authenticate as:

- `spiffe://execution.internal/operator`

```bash
export CA_CERT="/abs/path/runtime-ca.pem"
export CALLER_CERT="/abs/path/operator-client.pem"
export CALLER_KEY="/abs/path/operator-client-key.pem"
```

The helpers call AGS and ES with the certificate and key that `CALLER_CERT` and `CALLER_KEY` name, the caller identity; on this path that is the operator identity above.

If your ARS read policy does not allow the operator identity, also export a separate ARS read client:

```bash
export ARS_READ_CERT="/abs/path/execution-client.pem"
export ARS_READ_KEY="/abs/path/execution-client-key.pem"
```

`scripts/01_bringup.sh` and `scripts/10_health_check.sh` use a runtime-issued client certificate for all service health checks because `/health` is now behind strict mTLS. They use the ARS read client only for the workload-zone Vault blob read when the operator identity is not sufficient. If `ARS_READ_CERT` and `ARS_READ_KEY` are omitted, those checks fall back to `CALLER_CERT` and `CALLER_KEY`.

The default AGS and ES example configs (`.examples/config/ags.json` and `es.json`) keep `authorization.allowed_spiffe_path_prefixes=["operator/local"]`, so the operator identity above remains the right credential for the documented helper path even though those services now authorize callers from configured SPIFFE path prefixes rather than from hard-coded caller checks.

### 3. Export the service URLs

Adjust these to match your environment:

```bash
export ARS_URL="https://127.0.0.1:8442"
export EGS_URL="https://127.0.0.1:8443"
export AGS_URL="https://127.0.0.1:8444"
export ES_URL="https://127.0.0.1:8445"
export NOMAD_ADDR="https://127.0.0.1:4646"
export NOMAD_CACERT="/etc/nomad.d/tls/ca.pem"
```

Nomad serves HTTPS only (TLS 1.3), with the certificate
`scripts/70_linux_setup.sh` issues; the scripts trust only `NOMAD_CACERT`.
ES's config names the same Nomad in `nomad.base_url`, `nomad.server_name`,
`nomad.root_ca_file` and `nomad.server_spki_sha256` (the setup script prints
these values; see
[Nomad HTTPS](../../.docs/system_overview/configuration.md#nomad-https)).

Optional local hostname overrides for `curl --resolve`:

```bash
export ARS_RESOLVE="server.artifact-registry.internal:8442:127.0.0.1"
export EGS_RESOLVE="server.execution-governance.internal:8443:127.0.0.1"
export AGS_RESOLVE="server.artifact-governance.internal:8444:127.0.0.1"
export ES_RESOLVE="server.execution.internal:8445:127.0.0.1"
```

### 4. Bring up the stack

Use one of the paths below: the supported-host qualification path where Nomad already runs as a pre-managed service, the full execution profile when the repo is to start Nomad itself, or the prepare-only profile.

#### Supported-host qualification path

Use this when Nomad is already running as the packaged pre-managed non-`-dev` service and you want the repo proof path to preserve that fact:

```bash
scripts/72_supported_local_setup.sh setup
source /tmp/execution-substrate-supported-local-proof/env.sh
export BRINGUP_PROFILE="prepare-only"
scripts/01_bringup.sh up
BRINGUP_PROFILE=full scripts/01_bringup.sh check
```

Pass only if the check reports:

- `nomad-startup-mode: pre-managed`
- `submit-ready-mode: natural`
- `supported-environment: supported`
- `nomad: drivers=docker docker_privileged=refused docker_caps=chown,dac_override,fowner,kill,setgid,setpcap,setuid tls=1.3 gossip=encrypted`
- `submit-ready: true`

Lima `qemu` + Ubuntu 24.04 arm64 on an Apple Silicon Mac was the supported local reference profile for this path until 2026-12-18; no host is qualified for it now. The Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles investigated on that Mac did not qualify, because natural `cpu.totalcompute` stayed `0`.

The current guest-side helper is intentionally narrow:

- it prepares the bounded supported-local proof environment used by both qualification and the canonical useful credential-flow proof
- it boots the proof-scoped real SPIRE server/agent path that backs the helper-private Workload API socket used by ES submit config
- it seeds the bounded workload-zone Vault runtime fields used by ES, including the proof-scoped real Vault dev/test target for the current runtime-identity Vault-login workload
- it does not broaden the slice beyond the bounded workload-vault login and one-secret-read proof

#### Full execution profile

Use this when you intentionally want the repo to manage a local Nomad process for the current real execution slice:

```bash
export BRINGUP_PROFILE="full"
scripts/01_bringup.sh up
```

What this does:

- makes `BRINGUP_DIR`, where it keeps its own state, for you only: mode 0700 and no access control list, also when the folder exists. It refuses a folder of another user, also when you are root. A folder that you name there must hold nothing else and be an absolute path that only you and root can write or replace ([configuration.md](../../.docs/system_overview/configuration.md), "Paths a service trusts"); the refusal begins with `Bring-up start refused:`. The default is `.tmp/bringup` in this repository
- verifies Docker readiness (`docker info`)
- regenerates `.out/Dockerfile` through `scripts/generate_control_plane_dockerfile.sh`, then rebuilds the shared service image used by the current bring-up path; that image currently bundles `ars`, `ags`, `egs`, `es`, and `es-runtime-support`; the minimal operator path starts ARS, EGS, AGS, and ES
- proves that Docker host networking can actually reach host loopback from a container before continuing; on a user-namespace-remapped Docker daemon, Docker refuses host networking (`cannot share the host's network namespace when user namespaces are enabled`), so bring-up stops here before starting any service. Rootless Docker is untested and unsupported for bring-up
- records the ES same-path staging proof at `${BRINGUP_DIR}/staging-invariant.json`
- starts ARS, verifies ARS health, and verifies the configured workload-zone Vault blob through ARS; ARS runs in its container as your numeric UID and primary GID, with no supplementary groups. Before any service starts, bring-up checks ARS's storage and refuses unless:
  - `storage.root_dir` and `storage.index_file` are absolute paths written in normal form: no `.` or `..` component, no repeated or trailing slash, no leading or trailing whitespace (the form Python's `os.path.normpath` writes). ARS opens both exactly as written while its mounts use the normal form, so the refusal prints the form to write instead. A missing storage root is created as you
  - the index file already exists as a regular file, not a symbolic link
  - ARS's config, its TLS files, the index and the storage and runtime folders pass the check of who could change or replace them (the note on the launchers' check, below); this comes before the next step, which writes into the storage
  - `storage.runtime_dir` is an absolute path in normal form too; a missing one is created as you with mode `0700`. The check refuses it, or a runtime record `ars-sync-state` in it, when group or others can write it, because ARS does not start then. It also refuses a runtime directory that an account other than you or root owns, and a record that another account owns, because that account could change their mode while ARS starts. Hand such a record over with the `chown` the check gives, and do not remove it, because it may hold a failed or interrupted sync. When an ARS ran since the host started, reboot the host before you give ARS another `storage.runtime_dir`. It refuses a runtime directory that is a symbolic link as well, because whoever owns the link could point it elsewhere before ARS starts; write the directory's own path. ARS records a failed sync there first (see the readiness row in the failure table below)
  - ARS itself could use the storage: the check runs a short-lived container exactly as ARS will run (the same image, your numeric UID and primary group with no supplementary groups, the same mounts, and ARS's container name), and in it first opens ARS's runtime record `ars-sync-state` in the runtime directory for reading and writing, creating it empty with mode `0600` when it is missing, refuses one that is a symbolic link or not a regular file, and takes the lock that ARS holds on it while it runs. It then searches every directory on the way to the storage root and the index directory, creates and removes a file in the index directory and in every storage directory, finds its file again by listing each storage directory and the index directory (ARS opens each of them for reading to sync it after a write), reads the index and every stored file, refuses any symbolic link or special file below the storage root (ARS never creates one), and last writes a new `0600` copy of the index with the same content, syncs it, and renames it over the old index (refusing, removing the copy, and leaving the old index in place if the sync fails), unless ARS's writes are stopped after a failed or interrupted sync or an earlier ARS did not end in order. Access that only one of your supplementary groups grants therefore does not count, and ACLs and the sticky bit count exactly as they will for ARS. After a check that rewrote the index, it is a `0600` file owned by you, as after ARS's first write. Ctrl-C during the check, or during `up` while ARS's launcher runs it, leaves the storage as it was. Only a check container killed outright, for example with `docker rm -f`, can leave up to 256 empty `.ars-storage-check.*` files in storage; the next check reads them as ordinary files, and you may delete them. The check takes seconds even when ARS's storage holds all 65,794 directories its `sha256/xx/yy` layout can create, and ARS's readiness wait (`READY_TIMEOUT_SECONDS`, 30 s by default) starts only once ARS's launcher has passed its own run of the check
  - no ARS container exists: the check uses ARS's container name, so Docker refuses it while one still exists; run `scripts/01_bringup.sh down` first
  - no other ARS runs on the same `storage.runtime_dir`, for example one started with another `BRINGUP_DIR`: the check then says that another ARS, or another storage check, uses the runtime record; stop that ARS first
  - storage that an earlier bring-up wrote as root, or that ARS could use only through another group, fails this check, and the refusal prints the `sudo chown` command that hands it back to you; a storage root or index file that you cannot reach at all, or a directory above the storage that ARS cannot search, is refused with its path
- starts EGS and AGS and waits for their public health surfaces to report `"ready": true`; both run as your numeric UID and primary GID too
- before each start of ARS, EGS, AGS and ES, the launcher checks on the host the config file and every file and folder it names, except `execution.runtime_support_binary` and `execution.spire_workload_api_socket_path`, and does not start the service when someone other than you and root could change or replace one: it or a folder above it is a symbolic link, belongs to another account, or can be written by its group or others; the sticky bit excuses only a folder above it, and not the folder of ARS's index. The refusal is one line that begins with `ARS start refused:` (or `EGS`, `AGS`, `ES`), names the file or folder and says what to do; for one of yours that is `chmod go-w`. On Ubuntu your umask is `002`, so files and folders you made and a clone of this repository are writable by your group: before the first bring-up, run `chmod go-w` on your configs, TLS files and ARS's index, and on each folder on the way to them and to your tokens, keys and storage ([configuration.md](../../.docs/system_overview/configuration.md), "Paths a service trusts")
- ARS, EGS and AGS read their config file and every file it names in a `*_file` setting (TLS certificate, key and client CA, and for AGS its ARS client certificate, key and root CA) as you, so each must belong to you or root and be readable by your UID or your primary group; and because no service runs as root, every configured port must be 1024 or higher (the defaults are 8442 to 8445) unless your host allows unprivileged processes to bind lower ports
- starts Nomad from `NOMAD_CONFIG` as a bounded local fallback/troubleshooting path, twice. In the first start Nomad answers only bring-up, which provisions its access control and so writes the token file ES reads (`nomad.token_file`); then bring-up stops it and starts it for its clients. This comes before ES because ES refuses to start without that token. It then waits for a leader plus exactly one ready node with positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network
  - readiness refuses that Nomad unless it encrypts its gossip (`gossip=encrypted`). Before Nomad starts, put a keyring at `server/serf.keyring` in the `data_dir` that `NOMAD_CONFIG` names: mode `0600`, holding a JSON list with one key from `nomad operator gossip keyring generate`, for example `["<key>"]`. Nomad reads the keyring when it starts
- starts ES and waits for its admission-oriented health surface to report `"ready": true`; without a supported-local roots profile, ES runs in its container as your numeric UID and primary GID (what `id -u` and `id -g` print), with no supplementary groups. ES refuses to start unless:
  - the configured staging and results roots are owned by your UID and your primary group; ES refuses to start with roots that have another group, whether the group was set directly, for example to a shared project group, or inherited from a setgid parent directory; the inherited case is reported as `nested staging directory ownership is unavailable`. Keep the bring-up workspace out of setgid directories whose group is not your primary group
  - the file system under the roots stores the modes ES gives files and directories, gives regular files the same device as directories, and supports the no-replace rename. ES refuses to start otherwise, with a message that names what failed, for example `staged files report another device than the staging root` (an overlay whose layers are on different file systems, without `xino`), `staged 0755 directory mode is unavailable` (a share that fixes modes), or `no-replace rename to a free result name is unavailable` (a file system whose rename accepts no flags, as some FUSE and network file systems do). ES refuses such a file system even if your submissions never use governed mounts, because staging a governed mount needs `0755` directories and `0644` and `0755` files
  - the retained-result key file is owned by you, has mode `0400` or `0600` and sits outside both roots
  - the ES config file and every other file it names in a `*_file` setting (TLS certificate, key and client CA, the ARS and EGS client certificates, keys and root CA) are readable by your UID or your primary group; a file readable only by root, or only through another group you belong to, stops ES when it loads that file
- runs the unified readiness check once more before reporting success as both prepare-ready and submit-ready

Note:

- in the current slice, `submit-ready` now rejects zero-compute or Docker-unhealthy Nomad nodes, but it still does not prove every later placement constraint; a job can still fail on memory, device, or other scheduler limits after bring-up is green
- on hosts where Nomad reports `cpu.totalcompute=0`, the natural bring-up path now fails explicitly with a bounded troubleshooting message instead of claiming submit-ready and leaving the first workload stuck in `submitted`
- a green `submit-ready` result is not the whole support claim by itself; the operator output also reports `nomad-startup-mode`, `supported-environment`, and `submit-ready-mode`
- because this profile starts Nomad itself, it remains bounded fallback even when it becomes submit-ready

Successful output includes:

```text
bring-up complete
```

followed by the profile, the readiness it reached, the state directory and the next commands to run.

The script writes PID files and logs under:

```bash
"${BRINGUP_DIR:-.tmp/bringup}"
```

For the current full-profile script path, `scripts/01_bringup.sh up` still starts Nomad itself from `NOMAD_CONFIG`. Treat that path as bounded fallback/troubleshooting scaffolding, not as the clean supported-environment story for Linux.

Optional bounded slice-0 override for proof hosts where Nomad CPU fingerprinting fails:

```bash
export NOMAD_CLIENT_CPU_TOTAL_COMPUTE="2000"
```

Use this only when Nomad otherwise reports `cpu.totalcompute=0` on the proof node. `scripts/06_start_nomad.sh` converts it into a transient client override for the current bring-up run; it is deployment troubleshooting, not a new platform contract.

When this override is active, the current operator path surfaces that explicitly:

- `scripts/01_bringup.sh up` and `scripts/01_bringup.sh check` report `submit-ready-mode: bounded-override (...)`
- successful execution in that mode is still a bounded slice-0 proof, not evidence that the host is naturally schedulable without the override

#### Prepare-only profile

If you want only bounded preflight `:prepare` and not real submit/lifecycle:

```bash
export BRINGUP_PROFILE="prepare-only"
scripts/01_bringup.sh up
```

This still starts ARS, EGS, AGS, and ES, and it still verifies the workload-zone Vault blob. It intentionally skips Nomad and the submit-readiness checks.

Prepare-only still requires Docker because the hot-path control plane now runs in containers, so it still checks first that Docker answers (`docker info`).

In this profile, successful bring-up proves `prepare-ready` only. `submit-ready` is intentionally skipped because `:submit` and lifecycle are out of scope for `prepare-only`.

### 5. Check readiness

Re-run readiness checks at any time with:

```bash
scripts/01_bringup.sh check
```

Or directly:

```bash
VERIFY_RUNTIME_CONFIG=1 scripts/10_health_check.sh
```

For the full profile, `scripts/01_bringup.sh check` now reports three layers:

- service health
- prepare-ready
- submit-ready

It also reports:

- `nomad-startup-mode`
- `supported-environment`
- `submit-ready-mode`

For the full profile, `submit-ready: true` means:

- ARS, EGS, AGS, and ES each return `200` with `"ready": true`
- those health checks succeeded with a valid client certificate at the TLS boundary
- Nomad `GET /v1/agent/self` does not report `config.DevMode=true`
- Nomad has a leader and exactly one ready node with positive `cpu.totalcompute`, a healthy Docker driver and a host-mode network
- `docker info` succeeds
- ES submit config still includes `nomad.base_url`, `nomad.server_name`, `nomad.root_ca_file`, `nomad.server_spki_sha256`, `nomad.datacenter`, `execution.staging_root_dir`, `execution.results_root_dir`, and `execution.base_image`
- Nomad at `nomad.base_url` (which must be `NOMAD_ADDR`) presents, over TLS 1.3, a certificate from `nomad.root_ca_file` for `nomad.server_name` whose key matches `nomad.server_spki_sha256`, with at least 14 days left
- Nomad enables only the Docker driver and its Docker plugin refuses privileged containers and allows only ES's runtime-helper capabilities
- the workload-zone Vault blob named by `runtime_config.workload_zone_vault_config_ref.digest` is readable through ARS and validates structurally, including any `vault_config.ca_bundle_pem` certificate material
- the current ES same-path staging invariant has already been recorded at `${BRINGUP_DIR}/staging-invariant.json`

Current limitation:

- this readiness result now rejects `cpu.totalcompute=0` and Docker-unhealthy nodes, but it still does not guarantee successful placement for every workload shape; later memory, device, or other constraint failures remain possible
- if the host requires `NOMAD_CLIENT_CPU_TOTAL_COMPUTE` to become schedulable, that remains bounded fallback rather than clean evidence of natural substrate support
- the current script-managed local Nomad path also remains bounded fallback/troubleshooting even when Nomad is schedulable; the supported-environment story for this slice is still a pre-managed non-`-dev` Nomad service on the Linux host/VM plus natural schedulability
- a pre-managed `nomad agent -dev` environment is unsupported for that support claim even if it looks healthy and exposes positive compute
- on the Apple Silicon Mac, the investigated Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles were ruled out for the supported-profile claim because the real root-managed non-`-dev` service reported `cpu.totalcompute=0`

For ES specifically, `/health` still confirms:

- server started
- trust model loaded
- ARS healthy

It still does **not** imply Nomad is reachable, which is why the bring-up path verifies Nomad separately.

For `prepare-only`, success still means:

- ARS, EGS, AGS, and ES each return `200` with `"ready": true`
- the workload-zone Vault blob named by `runtime_config.workload_zone_vault_config_ref.digest` is readable through ARS and validates structurally, including any supplied Vault CA bundle
- `submit-ready` is reported as skipped for that profile

### 6. Run a first execution

After bring-up succeeds, the preferred bounded end-to-end proof is the runtime-identity Vault-login workload, run through `scripts/60_execute_loop.sh`. It proves the one-host Linux substrate and same-path staging contract directly, and the bounded useful credential flow on top of them. The first platform-owned runtime identity boundary remains active through the real ES -> Nomad -> Docker path: same-container supervisor/helper, helper-private SPIRE channel, fixed non-root workload launch, and helper-death/task-fatal behavior are all active in the current slice.

For the underlying credential-flow details, use [.runbooks/execution/Governed Execution ES Submit Runtime Identity Vault Login Workload.md](../execution/Governed%20Execution%20ES%20Submit%20Runtime%20Identity%20Vault%20Login%20Workload.md).

That bounded proof was also exercised on a supported local host on an Apple Silicon Mac through Lima `qemu` + Ubuntu 24.04 arm64 under a pre-managed non-`-dev` Nomad service with natural `cpu.totalcompute`, before the owner retired the Mac VM as an ES host. The Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles investigated on that Mac did not qualify, because the real service path left natural `cpu.totalcompute=0`.

On Linux, keep the supported-environment story narrow and explicit:

- `supported`: pre-managed non-`-dev` Nomad already running on the host/VM, Docker healthy, and exactly one ready node exposes positive `cpu.totalcompute` without override; Lima `qemu` + Ubuntu 24.04 arm64 on the Mac VM was the supported local reference profile until 2026-12-18
- `bounded-fallback`: the current script-managed local Nomad path, or any run that needs `NOMAD_CLIENT_CPU_TOTAL_COMPUTE`
- `unsupported`: Docker unhealthy, Nomad `DevMode=true`, no Nomad leader, no ready Docker-capable node, or `cpu.totalcompute=0` without explicit bounded override; the Ubuntu 24.04 VMware/aarch64 and Lima `vz` Ubuntu 24.04 arm64 local profiles investigated on the Mac were in this bucket

`scripts/60_execute_loop.sh` is the operator's one-command smoke path, which `scripts/01_bringup.sh up` also suggests after a full-profile bring-up.

That helper drives:

- AGS publish
- ES `:prepare`
- ES `:submit`
- ES `status`
- ES `logs`

and writes a structured summary plus captured logs to a per-run work directory.

Because that helper waits for terminal status and then reads logs, it also
exercises retained staging: ES attempts retained-result capture from
`/execution/run/result` while leaving `execution.staging_root_dir/<run_id>` in
place. Result success, absence, conflict, or failure has no staging-mutation
consequence.
Because that helper waits for terminal status and then reads logs, it can
exercise retained-result capture from `/execution/run/result`. The isolated
candidate retains every successfully claimed staging root after terminal
success as well as failure, cancellation, loss, or ambiguous registration.
This interim rule increases disk use and sensitive-material residence; no
reclamation authority is selected.

Keep host qualification and smoke proof distinct:

- if `scripts/60_execute_loop.sh` fails but `BRINGUP_PROFILE=full scripts/01_bringup.sh check` still reports `supported-environment: supported`, treat that first as workload/runtime troubleshooting rather than as proof that the host lost qualification
- only relabel the host itself if the supported-host checks regress
- the supported-local proof path is repo-owned; no out-of-repo `/tmp` harness is required for the qualification or the canonical useful credential-flow proof sequence

If you want the manual publish/prepare/submit breakdown instead, use:

- [.runbooks/execution/Governed Execution ES Submit Static Script Workload.md](../execution/Governed%20Execution%20ES%20Submit%20Static%20Script%20Workload.md)
- [.runbooks/execution/Governed Execution ES Submit Runtime Identity Reference Workload.md](../execution/Governed%20Execution%20ES%20Submit%20Runtime%20Identity%20Reference%20Workload.md)

### 7. Shut down

Stop all managed processes with:

```bash
scripts/01_bringup.sh down
```

Expect `bring-up processes stopped`.

This stops, in order:

- Nomad
- ES
- AGS
- EGS
- ARS

### 8. Start one service at a time (manual fallback)

If you need foreground manual startup for one service at a time, the direct wrappers remain available:

- `scripts/02_start_ars.sh`
- `scripts/03_start_egs.sh`
- `scripts/04_start_ags.sh`
- `scripts/05_start_es.sh`
- `scripts/06_start_nomad.sh`

Those scripts still require the same explicit config env vars, but they no longer define the primary operator path for the current slice.

## What do the failures mean?

This is the troubleshooting matrix that the operator-facing scripts point to.

Use this matrix after an operator-facing helper already surfaced one of the bounded failure categories. Keep `scripts/01_bringup.sh check` and `scripts/10_health_check.sh` as the readiness source of truth. Later helpers should point back here rather than inventing a second readiness story.

Managed bring-up logs live under:

```bash
"${BRINGUP_DIR:-.tmp/bringup}/logs"
```

The current one-path bring-up writes:

- `ars.log`
- `egs.log`
- `ags.log`
- `es.log`
- `nomad.log` for `BRINGUP_PROFILE=full`
- `control-plane-image-build.log`
- `staging-invariant.json`

Docker daemon logs are outside this repo and are only a useful next step for substrate trouble.

If the `next:` line of `scripts/40_submit.sh` or `scripts/60_execute_loop.sh` says that ES may have started the run, follow it before the row of its category: do not submit again yet, because that can start a second run. As the operator, first look in Nomad, in the namespace `es-submit-v1`, for a new `exec-run-...` job. Both scripts say so after a `503 submission_failed`, after a `5xx` with a service code other than one ES sends before it hands the job to Nomad (`execution_runtime_unavailable`, `trust_model_unavailable`, `artifact_evidence_unavailable`, `workload_zone_vault_unavailable`, `payload_unavailable`, `decision_record_unavailable`, or `submission_failed`, sent as `500 submission_failed`), or with no service code, after a `2xx` other than `202`, after a `202` whose answer names no `run_id` of the form `run-` and 16 lower-case hex characters, and when no answer to the submit arrived or the answer did not arrive in full or could not be saved, unless curl's error shows that the request was not sent or that the service refused the certificate. Both also say so when they are stopped, for example with Ctrl-C, after they sent the submit and before they reported what became of it.

The run is the job there that was submitted after the failed submit began, with that submit's artifact digest and with its caller as the run submitter. If you find it, do not submit again: the run ID is the job's name without `exec-`, and only the caller that submitted the run can follow it, with `scripts/50_lifecycle.sh`. If there is no such job, do not submit again at once: ES can still hand the run to Nomad, and Nomad can still record it, after the submit failed. Look again two minutes after the submit failed and, if ES or Nomad was slow, restarted or did not answer at any time since the submit, two minutes after both answer normally again. Submit again only if there is still no such job. If a second run must not happen, look once more an hour later first: a Nomad that answers reads while it commits slowly does not look slow. Look within 4 hours of the submit: after that Nomad can have dropped a run that has finished, so a missing job is no longer a reason to submit again. A host set up by `scripts/70_linux_setup.sh` keeps a finished run for 24 hours. Step 5 of [Governed Execution ES Revoke An Artifact Or Signer](Governed%20Execution%20ES%20Revoke%20An%20Artifact%20Or%20Signer.md#5-cancel-runs-that-must-not-finish) has a command that lists these jobs with their run ID, artifact digest and run submitter, but not when they were submitted: `nomad job status`, run with the same settings as that command, shows each job's submit date.

| Failure class | Usually means | Source of truth | Most relevant logs | Retained staging useful? | Most useful next action |
| --- | --- | --- | --- | --- | --- |
| caller authorization / credential failure | The helper reached AGS or ES, but the caller cert/key was wrong for that operation or TLS auth failed before the request was accepted (curl exit `35` or `58`, or exit `55` or `56` with a TLS alert about the certificate). | The failing helper itself (`scripts/20_publish.sh`, `scripts/30_prepare.sh`, `scripts/40_submit.sh`, or `scripts/50_lifecycle.sh`). This is not a bring-up readiness failure. | `ags.log` for publish; `es.log` for prepare / submit / lifecycle. | No. There is no admitted run to inspect. | Verify that `CALLER_CERT` and `CALLER_KEY` are your caller identity's certificate and key, confirm the caller SPIFFE path is allowed by the current `authorization.allowed_spiffe_path_prefixes` in AGS or ES config, and remember that the repo-owned operator path keeps those allowlists operator-only by default. Then retry. If a service refuses the caller's certificate over TLS 1.3 it can close the connection without a reason, and curl then ends with exit `52`, `55` or `56`: if this keeps happening, check that `CALLER_CERT` is valid and signed by the CA that the service trusts. |
| trust / evidence / admission failure | The published artifact, aggregate evidence, signer policy, or admission inputs were rejected after auth succeeded. | The failing publish / prepare / submit helper. | `ags.log` for publish-side evidence handling, `es.log` for prepare / submit rejection, `egs.log` when signer or artifact trust policy is the likely cause. | No. The failure is before runtime handoff. | Check the published artifact digest, aggregate evidence, and EGS trust inputs before retrying. |
| runtime-config reference or blob failure | ES runtime-config points at a missing, unreadable, or structurally invalid workload-zone Vault blob in ARS, including malformed Vault CA bundle material when supplied. | `scripts/01_bringup.sh check` or `VERIFY_RUNTIME_CONFIG=1 scripts/10_health_check.sh`. | `es.log` and `ars.log`. | No. Fix the referenced blob first. | Re-run `scripts/01_bringup.sh check`, then confirm `ES_CONFIG.runtime_config.workload_zone_vault_config_ref.digest` still points at a readable ARS JSON blob with the expected address/auth shape and valid optional CA bundle. |
| service health / readiness failure | A required service is down, unhealthy, or not ready enough to claim service health or prepare-ready; or ES could not read the artifact's payload or aggregate evidence from the artifact registry, or what it read does not match its digest (`503 payload_unavailable`, `503 artifact_evidence_unavailable`), got no trust model it accepts from EGS at prepare or submit (`503 trust_model_unavailable`), could not record its decision (`503 decision_record_unavailable`), has no logs because the run has not started yet or its logs are gone (`409 logs_unavailable`), or has no result to hand out for a run right now (`409 result_unavailable`). AGS can also answer publish with a body that is not a JSON object, or with an `artifact_digest` that is not usable (not a string of `sha256:` and 64 lower-case hex characters), which `scripts/60_execute_loop.sh` refuses in phase `publish` (`invalid_publish_response`) before contacting ES; and a submit `202` whose `run_id` is not a string of the form `run-` and 16 lower-case hex characters counts as an answer with no readable `run_id` (`invalid_submit_response`). | `scripts/01_bringup.sh check` or `scripts/10_health_check.sh`; for `409 logs_unavailable`, the run's status from `scripts/50_lifecycle.sh`; for `409 result_unavailable`, the response message and `scripts/50_lifecycle.sh`, plus `es.log` when ES could not store the result. | The failing service log under `logs/`; if ES health is failing because an upstream dependency is sick, inspect that upstream log too. For `409 result_unavailable`, `es.log` has a line about the run ID only when ES could not store the result (`es result retention failed run_id=...`). When AGS answered `503 artifact_registry_unavailable`, its message names the step and ARS's status, and the `artifact_registry_failure` line in `ags.log` holds the error and digest of ARS's answer, or the transport error. When ARS's health reports storage and index unhealthy with readiness `stopped`, a sync of its storage failed and ARS refuses every upload and registration: `ars.log` holds the line `ARS stopped writing after a sync of its storage failed`; reboot the host, then restart ARS. Readiness `interrupted` means that an earlier ARS was killed while it synced its storage, or that it did not end in order and its runtime record is gone, so ARS cannot tell whether a sync failed (`ars.log` holds `ARS stopped writing: an earlier ARS process`); it needs the same reboot and restart. A restart without the reboot keeps it so: the runtime record `ars-sync-state` in `storage.runtime_dir`, the file `.ars-sync-failed` in the storage root and in the index directory, and the file `.ars-running` in the storage root keep ARS's writes stopped until ARS starts after the reboot, which removes the `.ars-sync-failed` files, empties the record and writes `.ars-running` again. `.ars-running` is there whenever ARS runs and is no sign of a failure by itself. If `ars.log` also says `ARS could not record its stopped writes in` for all three, reboot before you restart ARS, because a restarted ARS may then write again. A registration ARS was writing when the sync failed or was interrupted was not answered with success, and AGS answered its publisher `503`; until the reboot a restarted ARS does not serve it and says so in `ars.log` (`ARS does not serve the registration of <digest>`), except where the runtime record is gone: that ARS cannot know the registration and serves what the index holds. Publish that artifact again after the reboot. | Not for service readiness. For `409 result_unavailable` after the run ended, the run's retained staging under `execution.staging_root_dir/<run_id>` holds its `/execution/run/result` files for inspection. | Re-run `scripts/01_bringup.sh check`, restore service health or prepare-ready, then retry publish / prepare / submit. A `503 trust_model_unavailable` answer at submit has started nothing: ES sends the job to Nomad only after its last trust read succeeds. It can have staged the run's files by then: see the staging guidance below this table. A `503 decision_record_unavailable` answer has started and staged nothing: `es.log` names the cause on a line that starts with `es decision: ES could not record a decision`. Trim the record when it is full or the caller has no room left in it. When the disk that holds `state.dir` refused a write, make room there, and ES goes on by itself. When the outcome of an earlier write is unknown, or the log names another error of the disk, check that disk and restart ES ([configuration.md](../../.docs/system_overview/configuration.md), ES, "state"). Then send the request again. `GET /health` says that ES is not ready, with `"decision_record": "unavailable"`, once ES knows that the record takes no entry from any caller. For `409 logs_unavailable`, the service is fine. The run has not started yet or its logs are gone: check the run's status; if the run has not ended, ask again later, and if it has ended, the lifecycle helpers report that its logs are gone and how the run ended. For `409 result_unavailable`, ES has no result to hand out for this run right now; the message says why. Asking again for the result is safe and does not start a run. If the message says that the result bundle is not readable or not available, the operator should check ES's results folder (execution.results_root_dir) and look in es.log for a line about this run_id. If curl exit is `52`, `55` or `56`, a service may have refused the caller's certificate over TLS 1.3 by closing the connection without a reason: if this keeps happening, check that `CALLER_CERT` is valid and signed by the CA that the service trusts. |
| substrate failure (Docker / Nomad / runtime availability) | ES submit wiring, Docker availability, required runtime-profile image availability, Nomad image-cleanup guardrail, Nomad leadership, or Nomad client readiness is missing for the full submit path. | `scripts/01_bringup.sh check` or `scripts/10_health_check.sh` in `BRINGUP_PROFILE=full`. | `nomad.log`, `es.log`, and Docker daemon logs if `docker info`, `docker image inspect`, or Nomad Docker client-option checks fail. | Depends on the failure boundary. There is no staging only when failure preceded both run assignment and exclusive run-root creation. A failed or ambiguous Submit after claim may retain partial or complete staging without returning a receipt or run ID. | Re-run `scripts/01_bringup.sh check`, then verify Docker, required runtime-profile images, Nomad Docker image cleanup config, Nomad leader/client readiness, and ES submit config before retrying. If the helper says that ES may have started the run, do not submit again yet: the two paragraphs above this table say what to do first. Treat any retained post-claim root as sensitive diagnostic state, not as proof of Nomad acceptance. |
| execution outcome after successful submit | `:submit` returned a `run_id` and the workload later reached any observable outcome, or ES refused to return its output because it is over a limit (`409 logs_too_large`, `409 result_too_large`), because it cannot show that the log is complete (`409 logs_incomplete`), because the result may be incomplete (`409 result_incomplete`), or because no result can come (`409 result_lost`). | `scripts/50_lifecycle.sh` or `scripts/60_execute_loop.sh`. | Workload logs from `scripts/50_lifecycle.sh` or the per-run `logs.txt` from `scripts/60_execute_loop.sh`, plus `es.log` and `nomad.log` if the runtime handoff itself looks suspicious. | Yes. Successful, failed, canceled, lost, and ambiguous outcomes all retain the same root. | Inspect lifecycle status/logs for the `run_id`, then inspect retained host staging under `execution.staging_root_dir/<run_id>` when needed. For `409 logs_too_large` and `409 result_too_large`, asking again gives the same answer: run it again with less output, as the message says; the files of a result that is too large are still in the retained staging. For `409 logs_incomplete`, asking again gives the same answer too: to see what there is of the log, request `/v1/executions/<run_id>/logs?allow_incomplete=true`; to get all of it, run the work again with less output, or write the output to `/execution/run/result`. For `409 result_incomplete`, the result may be incomplete: ask with `GET /v1/executions/{run_id}/result?allow_incomplete=true` to get what is there. For `409 result_lost`, the run ended without handing its files back: if you still need the result, submit the run again; the files are still in the retained staging. |
| invalid input | The helper caught missing env vars, unreadable files, malformed JSON, or an invalid `run_id`, or curl could not verify the service's certificate (exit `51`, `60` or `77`), or the service returned a bounded input-validation error, or ES refused a run on `agent/v1` that asks for more time, CPU or memory than its owner allows (`403 resource_limit_exceeded`), or AGS refused a publish with `409 artifact_fact_conflict`: the artifact registry already holds this artifact digest with other evidence or manifest, or AGS or ES refused a request as too long with `413 request_too_large`: from AGS, an artifact payload over 32 MiB (the most the artifact registry stores as one blob), a publish request over 45,005,484 bytes, an artifact, publication and admission over 256 KiB together, or an artifact type, output ID, runtime interface and policy decisions long enough to make a blob AGS builds from them (evidence, manifest, discovery record, descriptor) over 256 KiB, the most ES reads of one; from ES, a `:prepare` or `:submit` request over 256 KiB. | The failing helper itself. | Usually none: the helper's output says what was wrong, with its `http status` and `service code` when a service answered. If the request reached a service, `ags.log` or `es.log` shows only a `client_error` line for it, never the status code or the service code. For the conflict, `ags.log` shows `client_error` for `POST /v1/artifacts:publish` and for its call to the registry, `POST /v1/artifacts:register`. | No. Fix the input first. | Validate request JSON, env vars, readable file paths, and `run_id`, then retry. For `resource_limit_exceeded`, ask for at most what its message says. For curl exit `51`, `60` or `77`, check that `CA_CERT` is the CA that signed the service's certificate and that the URL's host name is one the certificate names; if both are right, the service's certificate is wrong, so tell the operator. For exit `60`: If curl names no reason, also check that your own `CALLER_CERT` has not expired. For `artifact_fact_conflict`, retrying unchanged is refused again, because the registry keeps the first registration of an artifact digest, and the digest comes from the payload, the artifact type, the intent digest and the publisher, so only your own earlier publication of the same artifact holds it: publish under a new intent digest, or change the payload or the artifact type. Use the artifact already registered only if its signed claims are the ones you need; if ES refused it, publish under a new intent digest. For `request_too_large`, do what its message says: publish a smaller payload, publish with a shorter artifact type, output ID, runtime interface and policy decisions, or pass large run inputs in the artifact payload or a mount, not in `argv`, `env` or `annotations`. |
| admission policy refusal | ES admission policy refused the run as requested: the run asks for the network and no workload grant matches its publisher, ES caller, signer key ID, artifact type and runtime profile with an egress lane (`network_access_not_granted`; `workload_identity_not_granted` is the same kind of refusal once WI-3 lands); no rule of the owner policy permits the run, its network or one of its mounts (`owner_policy_refused`); a rule of the owner policy failed on the request (`owner_policy_rule_failed`); or the artifact's payload is not a static-script ES can run (`payload_invalid`). | The failing prepare / submit helper. This is not a readiness, trust or input failure. | Usually none: the helper's `service code` names the refusal. `es.log` shows only a `client_error` line for the prepare or submit, never the reason code; for `owner_policy_rule_failed` it also has a line `es policy: refused a run`, with the rule that failed and why, and for `payload_invalid` a line `es admission: refused the payload`, with what is wrong with it. | No. ES refused before any run existed. | Retrying unchanged is refused again. For a network refusal, only the operator can add or change a workload grant (`admission_policy.workload_grants` in ES configuration: a grant names exactly the publisher, the ES caller, the signer key ID, the artifact type and the runtime profile, and grants an egress lane); otherwise publish the artifact again without network access under a new intent digest, and run that one: under the same intent digest that publish is refused with `artifact_fact_conflict`, because the registry keeps the first registration, which is the artifact ES just refused. No grant gives a run on `agent/v1` the network yet, so for such a run only publishing again helps. For `owner_policy_refused`, only the owner can permit the run, with a new revision of the owner policy; the message says whether it is the run, its network or a mount. For `owner_policy_rule_failed`, the owner corrects the rule that `es.log` names. For `payload_invalid`, publish a payload with the shape the message gives. |

`summary.json` of `scripts/60_execute_loop.sh` can also hold `output write failure`,
which means that only the script's own output could not be written; it is no category of a service.

`scripts/60_execute_loop.sh` refuses in phase `publish` (`invalid_publish_response`) an AGS
publish answer that is empty, not JSON, or not a JSON object, saying the answer is not
usable because it is not a JSON object. For an `artifact_digest` present in another form
it says the answer is not usable, names the field, and shows at most 100 characters of the
value with control characters escaped; for one absent, null, or empty it says
`publish response did not include artifact_digest`. It sends nothing to ES. `scripts/40_submit.sh` and
`scripts/60_execute_loop.sh` treat a `202` submit answer whose `run_id` is not a string of
`run-` and 16 lower-case hex characters like a `202` without a readable `run_id`
(`invalid_submit_response`), since ES accepted the submit and a run may have started; they
send no request with that value. The next step for curl exit `52`, `55` or `56` always ends
with "If this keeps happening, check that CALLER_CERT is valid and signed by the CA that the service trusts."

Staging inspection guidance in this slice:

- staging may exist after any post-claim Submit return, including a partial or ambiguous failure that did not return a receipt
- retained post-claim state may contain sensitive payload, trust, runtime-support, or mount material; restrict operator access accordingly
- retained staging is not proof that Nomad accepted the job, and absence of staging is not proof that no provider effect occurred
- successful, failed, canceled, lost, ambiguous, and unknown outcomes all retain `execution.staging_root_dir/<run_id>`
- terminal observation and retained-result capture from `/execution/run/result` never authorize staging deletion
- staging is relevant after a successful run-root claim, even if a later Submit
  response fails or is ambiguous; no run tree exists before claim
- every successfully claimed `execution.staging_root_dir/<run_id>` remains
  retained through materialization error, registration failure or ambiguity,
  and terminal success/failure/cancel/loss
- terminal result capture from `/execution/run/result` is separate from
  staging retention; descriptor close does not delete the run root
- retained terminal result bundles, when present, live under `execution.results_root_dir/<run_id>/result.tar.gz` and are fetched through `GET /v1/executions/{run_id}/result`
- treat a retained result as data from somebody else: a Git repository in it can make a person, script or editor running `git status` or `git diff`, or an editor or build tool started in the folder, run a program the workload chose outside the sandbox. Fetch commits into a clean clone or read files without Git, as [Reading a result safely](../../.docs/execution_lifecycle/contracts.md#reading-a-result-safely) describes
- the no-staging case is limited to failure before both run assignment and exclusive run-root creation; receipt absence alone does not establish that boundary
- the former blanket heuristic, "if publish, prepare, or submit failed before a `run_id` existed, staging is the wrong next step", is obsolete for Submit: it remains safe for publish/prepare, but a Submit without a receipt may still have crossed exclusive claim and retained sensitive staging
- no current automatic whole-run-root reclamation path exists

Companion diagnostics helper for the same matrix:

- `scripts/70_diagnostics.sh --category auth|trust|runtime-config|readiness|substrate|execution|input|policy`
- `scripts/70_diagnostics.sh --run-id run-0123456789abcdef`
- `scripts/71_diagnostics_summary.sh <bundle_dir|bundle.json>`

The collector accepts either the short category aliases above or the surfaced failure labels from the operator-facing scripts. It gathers only the checks, logs, lifecycle output, and staging inspection signals already called out in this matrix. It prints both `bundle_dir=` and `bundle_json=` so the summary helper can render the collected bundle without re-running diagnostics.

The legacy surfaced label `execution failure after successful submit` remains
an accepted alias for the execution category. The category now covers every
observable post-submit outcome; the legacy label does not imply that only
failed executions retain staging.

## Test Evidence

- **Automated, in CI on every pull request:** the Linux workflow `go.yml`, whose required check is "build, vet and test", runs the `es/app` integration tests against real Docker and a real Nomad agent. `TestBringupScriptUpCheckDownFullProfile` runs `scripts/01_bringup.sh up`, `check` and `down` with the full profile. `TestHealthCheckScriptPrepareOnlyReportsSubmitSkipped`, `TestHealthCheckScriptRejectsPreManagedDevNomad` and `TestHealthCheckScriptRejectsNomadNodeWithoutHostNetwork` check the readiness report of step 5. `TestExecuteLoopScriptSuccessAndDeterministicDigests` runs `scripts/60_execute_loop.sh` end to end. The macOS workflow `go-macos.yml`, whose required check is "test on macOS", runs only in the merge queue and on pull requests that are not drafts; on a draft that check passes without running a test. It runs `TestClientScriptsRunUnderTheBashOfMacOS`, which parses every numbered script a caller may run on a Mac, and every file one of them sources, with that runner's `/bin/bash` (bash 3.2), and runs the client helpers with it against a stand-in `curl`; `TestClientHelpersRunAgainstStandInServices` runs the same helper checks with the runner's `bash` on both workflows. `TestBringupRunbookTroubleshootingMatrixListsCurrentFailureCategories` and this repository's docs tests check that the matrix and the rules quoted here are still in this file.
- **Not run:** the steps above, as written, were not run end to end when this runbook was renamed and restructured into this layout on 2026-11-25; no step's commands changed then.

## History

- **2026-04-13:** version `v1` of this runbook, last updated on this date before it came into this repository (from its former header).
- **2026-04-19:** came into this repository as `v1_bringup.md` (PR #1).
- **2026-11-18:** retained staging: every successfully claimed run root is retained, through terminal success (PR #8).
- **2026-11-22:** ES runs in its container as your numeric UID and primary GID, and refuses to start on roots, key files and config files it could not use (PR #18).
- **2026-11-23:** ES refuses roots whose file system staging or retention cannot use (PR #20); ARS, EGS and AGS run as you too, and bring-up checks ARS's storage before any service starts (PR #19); the workload runbooks' links follow their new names (PR #37); Nomad enables only the Docker driver, with privileged containers refused (PR #31); AGS and ES authorize callers from configured SPIFFE path prefixes (PR #38).
- **2026-11-24:** Nomad's client host network is pinned to loopback, and `sudo scripts/nomad_acl_setup.sh placement` checks after every Nomad start that ES's jobs can be placed (PR #57).
- **2026-11-25:** Nomad over HTTPS: `NOMAD_ADDR` is `https://127.0.0.1:4646`, `NOMAD_CACERT` is required, and ES pins Nomad's key (PR #60).
- **2026-11-25:** renamed from `v1_bringup.md` to `Governed Execution ES System Bring-Up.md`, and restructured into the layout of the project's other runbooks (What is it?, What do I need?, How to use it? with numbered steps and the output to expect, What do the failures mean?, Notes, Test Evidence, History). The former "Operator Troubleshooting Matrix" is now "What do the failures mean?"; the proof wrapper, the full-profile Nomad note and the CPU override moved from "Required config files" into step 4. The scripts, tests and docs that name this file now use the new name. No command changed. Three sentences were corrected: a full-profile bring-up does not end with `bring-up complete` but prints a few lines after it; step 6 now names `scripts/60_execute_loop.sh` as the helper whose actions it lists; and step 4's pointer to the CP consumer runbook, which said "linked above", now links it, because that link moved to Notes.
- **2026-12-06:** "What do the failures mean?" gains the category `admission policy refusal`: the helpers file ES's admission policy refusals there (`network_access_not_granted`, `destructive_shell_command_denied`, `configured_static_script_content_denied`), no longer under `operator misuse / invalid input`, and `scripts/70_diagnostics.sh --category policy` collects `es.log`. AGS now answers an artifact registry conflict (the registry already holds the artifact digest with other evidence or manifest) with `409 artifact_fact_conflict` instead of `503 artifact_registry_unavailable`, so the helpers file it under `operator misuse / invalid input` instead of `service health / readiness failure`, and that row says retrying it unchanged is refused again; the registry's other refusals stay `503`. Both rows say that a republish needs a new intent digest, because the registry keeps the first registration of the same payload, type and intent. No step's commands changed (PR #98).
- **2026-12-07:** the artifact digest names the publisher (claims schema v2, box-run finding F1), so the input row says that only your own earlier publication of an artifact can conflict (PR #99).
- **2026-12-11:** the helpers and the bring-up health checks read the caller's certificate and key from `CALLER_CERT` and `CALLER_KEY`, which replace `OPERATOR_CERT` and `OPERATOR_KEY`, so step 2 exports the new names; the input category's label is now `invalid input`, the policy row says that the operator adds or changes a workload grant, and the auth row no longer assumes the operator identity; the helpers parse and run under the `/bin/bash` that macOS ships, bash 3.2, which `scripts/internal/bringup.sh` failed to parse before (PR #119).
- **2026-12-11:** the readiness row says where AGS's `503 artifact_registry_unavailable` details are: AGS no longer puts ARS's answer in that message, only the step and ARS's status, and logs the error and digest of ARS's answer as an `artifact_registry_failure` line in `ags.log`. The row also says what ARS's unhealthy storage and index mean after a failed sync, which now stops every ARS write until ARS starts again after a reboot of the host. Step 4's storage check also lists the index directory, because ARS now opens it to sync the index after every write, and checks ARS's new required `storage.runtime_dir`, where ARS records a failed sync first. No step's commands changed (PR #117).
- **2026-12-12:** the input row says what `413 request_too_large` means: AGS refuses an artifact payload over 32 MiB, the most the artifact registry stores as one blob, a publish request over 45,005,484 bytes or one whose artifact, publication and admission are over 256 KiB together, both before it decodes them, or metadata that would make a blob it builds over 256 KiB, the most ES reads of one, and ES refuses a `:prepare` or `:submit` request over 256 KiB before it decodes it. No step's commands changed (PR #126).
- **2026-12-18:** the readiness row says that after a failed sync ARS does not serve, until the host rebooted, the registration it was writing and answered with `500`, and that its publisher publishes that artifact again after the reboot. No step's commands changed (PR #117).
- **2026-12-19:** Test Evidence says that the macOS workflow runs only in the merge queue and on pull requests that are not drafts, where a draft's "test on macOS" passes without running a test (PR #153).
- **2026-12-19:** the full-profile list of step 4 follows the order in which `scripts/01_bringup.sh up` runs its steps: Docker readiness first, the ES staging proof before ARS starts, and Nomad with its access control before ES, which needs Nomad's token; the prepare-only profile says that it still checks Docker and skips Nomad and the submit-readiness checks; step 1 says that the AGS `key_id` also goes into the `signer_key_id` of each ES workload grant rule, and step 2 that the default example configs, not every repo-owned config, allow only `operator/local`. No step's commands changed (PR #159).
- **2026-12-19:** step 1 makes ES's installation database: `state.dir` in `es.json` and `es state init`, which ES needs before it starts (reliable-submit wiring PR 7a, backlog RS-2). Not run end to end; `scripts/72_supported_local_setup.sh` does the same for its proofs and is tested (`TestSupportedLocalSetupCreatesTheInstallationDatabase`).
- **2026-12-19:** step 1 says where ES's state folder may be and how to copy it (red-team 01 of ES #160): every folder above `state.dir` belongs to root or you, with no write for group or others unless it has the sticky bit and no symbolic link, or ES refuses it; the database is the whole folder, copied only while ES is stopped, with `es-state.sqlite3-journal` left in place after a crash. `scripts/72_supported_local_setup.sh` now keeps its proofs' folder at `/run/execution-substrate/supported-local/<proof-id>/es-state`, outside the proof folder. Not run end to end.
- **2026-12-19:** step 1 says who checks the folders above `state.dir` (red-team 02 of ES #160): `scripts/05_start_es.sh` checks the host's before each start of ES's container, which sees only the folders bound into it; and it asks to start ES only after a volume that holds `state.dir` is mounted. The launcher's check is tested (`TestESLauncherChecksStateDirOnTheHost`); not run end to end.
- **2026-12-19:** step 1 says which file systems `state.dir` may be on (red-team 04 of ES #160): a disk of the host with ext4, xfs, btrfs or tmpfs, or APFS on macOS, never a network folder or one shared with a VM; ES, `es state init` and `es state restore` refuse the rest. Tested with a faked file system type (`TestTheInstallationDatabaseIsRefusedOffALocalFileSystem`) and once by hand on a FUSE folder; not run end to end.
- **2026-12-19:** step 1 says that, to tell local storage from shared storage, ES checks only the type of `state.dir`'s file system (red-team 05 and red-team 06 of ES #160): keep it on a disk that only this host writes, never one that two hosts or VMs mount at once or that a sync tool copies, which ES cannot see; and which shares of Docker Desktop for macOS ES refuses and which it cannot see (check 07 and check 08 of ES #160). Docs only; not run end to end.
- **2026-12-22:** "What do the failures mean?" says what to do when submit may have started the run although no `run_id` came back: not to submit again before looking in Nomad, how to know the run there, and when a missing job counts. `scripts/40_submit.sh` and `scripts/60_execute_loop.sh` now say so in their `next:` line, where they used to advise a retry, and the substrate row points at it. No step's commands changed (PR #176).
- **2026-12-23:** "What do the failures mean?" files a service certificate curl cannot verify under invalid input; an unreadable artifact payload or evidence (`503 artifact_evidence_unavailable`, `503 payload_unavailable`) or trust model (`503 trust_model_unavailable`) under readiness; and says for `409 logs_unavailable` that the run has not started yet or its logs are gone. The helpers' categories and next steps match, and an unconfirmed submit still says what to do before retrying. No step's commands changed (PR #178).
- **2026-12-23:** the notes say what the launchers refuse before each start: a config file, or a file or folder it names, that someone other than you and root could change or replace, for example because it belongs to another account or lies below a folder that your group can write, and that `chmod go-w` repairs a file or folder of yours. Bring-up checks this for ARS before its storage check writes anything. Step 1 says that AGS and EGS also refuse a config their group can write. The launchers' check is tested against the services' own (`TestHostCheckJudgesLikeTheServices`, `TestLaunchersCheckServicePathsOnTheHost`, `TestBringupChecksARSPathsBeforeItStartsAService`). Not run end to end (PR #221).
- **2026-12-23:** the readiness row says what ARS's readiness `interrupted` means, also when ARS was killed and its runtime record is gone, and that a registration ARS was writing when it was killed is withheld until the reboot too. `scripts/02_start_ars.sh` and `scripts/01_bringup.sh` now let an ARS container that still runs end by itself (`docker stop`) before they remove it, because an ARS killed while it syncs its storage leaves the next one with its writes stopped. Step 4's storage check now takes the lock that ARS holds while it runs before it touches the storage, and leaves the index alone while ARS's writes are stopped or when an earlier ARS did not end in order. Step 4 now also says to hand over a runtime record that another account owns, not to remove it, and to reboot the host before ARS gets another runtime directory. Tested against real Docker with a stand-in container (`TestTheScriptsLetARunningARSContainerEndByItself`, `TestServiceLaunchersContainerUser`); not run end to end. No step's commands changed (PR #227).
- **2026-12-23:** the fresh-VM helper installs the Nomad release CI tests from HashiCorp's archive, no longer HashiCorp's apt package, and the weekly update window. Both were rehearsed on a throwaway Ubuntu 24.04 machine. No step's commands changed.
- **2026-12-23:** Control Plane and its runtime profile are retired, so the parts of this runbook that served them left: the proof wrapper `scripts/73_supported_local_proof.sh` for the Mac VM (step 4 and step 6), and the pointers to the Control Plane consumer runbook. No other command changed; not run end to end.
- **2026-12-24:** "What do the failures mean?" says that `scripts/40_submit.sh` and `scripts/60_execute_loop.sh` also warn that ES may have started the run when they are stopped after they sent the submit and before they reported what became of it. In a short window after `curl` ended, the second used to say invalid input there, and the first nothing. Tested with stand-ins for `curl` under bash 5.2 and 3.2.57; not run against a real ES. No step's commands changed (PR #379).
- **2026-12-24:** "What do the failures mean?" says that `summary.json` of `scripts/60_execute_loop.sh` can also hold `output write failure`, which is only the script's own output not being writable and no category of a service. When the client helpers cannot write their own output after ES accepted a submit, they now say that the run goes on and how to follow it. They record an execution failure when the loop stops after submit without seeing how the run ended, report logs that are gone after earlier logs, and treat every 5xx `submission_failed` except `500` as possibly having started the run. Tested with stand-ins for `curl` under bash 5.2 and 3.2.57; not run against a real ES. No step's commands changed (PR #348).
- **2026-12-24:** "What do the failures mean?" names new client refusals: a publish answer that is not a JSON object, or whose `artifact_digest` is missing or is not `sha256:` and 64 lower-case hex characters, and a submit `202` whose body cannot be read or whose `run_id` is not `run-` and 16 lower-case hex characters, which both submit scripts treat like a missing `run_id`. It also says that a refused caller certificate over TLS 1.3 can end curl with `52`, `55` or `56`, and gives the caller-certificate check for those exits. No step's commands changed.
- **2026-12-24:** step 1 has AGS and EGS sign with keys that a Vault makes and keeps, and a new block prints what goes into `ags.json` and `egs.json`. The commands for both are tested (`TestBringUpRunbookGivesAGSAndEGSTheirKeys`). Run by hand once with one user for all: AGS and EGS started with what the block printed, as plain programs. The step has not run end to end, with the containers of step 4.
- **2026-12-23:** the agent runtime profile, `agent/v1`: `submit-ready` also requires its image when it is enabled, and "What do the failures mean?" files `403 resource_limit_exceeded` under invalid input, `409 logs_too_large`, `409 logs_incomplete` and `409 result_too_large` under the execution outcome, and says that no grant gives such a run the network yet. The helpers' categories and next steps match. No step's commands changed; the image check is tested (`TestRuntimeProfileImageReadinessCoversTheAgentProfile`), not run end to end.
- **2026-12-23:** "What do the failures mean?" files `409 result_incomplete` and `409 result_lost` under the execution outcome and says what to do for each. The helpers' categories and next steps match. No step's commands changed.
- **2026-12-23:** step 1 says that ES keeps its record of admission decisions in the installation database, how to read it with `es state decisions`, and to copy the folder before an upgrade that may be undone; the readiness row files `503 decision_record_unavailable`, after which nothing was started, under readiness, as the helpers do. No existing command changed. The new command is tested against a running ES (`TestARunningESRecordsItsAnswersToPrepareAndSubmit`); step 1 was not run end to end (PR #246).
- **2026-12-23:** step 1 makes the owner policy: three keys, the first policy, its signatures and `es policy install`, which ES needs before it starts, and says what an upgraded ES needs; the policy row names the refusals of the owner policy and of a payload with a wrong shape, in place of the two content policies, which are gone. The commands from the keys to `es policy show` were run by hand on 2026-12-23 against a new installation database, without starting ES; step 1 was not run end to end.
- **2026-12-24:** step 1 says that an upgraded ES without an owner policy leaves the installation database as it was, and that the first `es policy install` changes its format, so the copy of the folder is made before the install. No command changed.
- **2026-12-31:** step 1 uses the new names of ES's commands: `es state init` takes `-highest-egs-revision`, `es policy signing-input` prints what the owner's keys sign, and `es decisions export` prints the record of admission decisions. The owner's keys are ECDSA P-384 and sign over the SHA-384, and the policy file names the algorithm of each. The commands from `es state init` to `es decisions export` were run by hand on 2026-12-31 against a new installation database, with ES's program in place of `go run` and the passphrases given by a script, without starting ES; step 1 was not run end to end. Step 1 also says which older ES can start again until the first policy is installed: one that uses the database. No command changed for that.
