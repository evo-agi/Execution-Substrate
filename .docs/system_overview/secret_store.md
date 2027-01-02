# Secret Store Contract

## 1. Purpose and status

Some secrets of the services do not have to lie on the host's disk: a service
can ask for them when it needs them, and a signing key never has to leave the
place that holds it. The secret store is that place. This page says what the
services ask of it, how they are configured to use it, and what an operator
has to set up in it.

All services reach the store through one Go interface,
`internal/secretstore`. Only one package behind it, `internal/secretstore/vault`,
knows that the store is HashiCorp Vault. So another store can take Vault's
place without a change to a service.

**Status.** AGS and EGS sign through the store
([Signing keys](configuration.md#signing-keys)). MAGS, an optional add-on, reads
its vendor keys from it ([MAGS](configuration.md#mags)). ES still reads its
Nomad token and result key from files. They move in a change of their own,
which updates this paragraph. `scripts/vault_setup.sh` sets Vault up for this
contract (section 7).

This contract is about the secrets of the services. It is not about workloads:
a run never reaches this store, and what a workload gets from Vault is
described in [runtime identity handoff](runtime_identity_handoff.md).

## 2. What belongs in the store

`Bounded slice rule`

- The private keys that a service signs with. They are made inside the store,
  and no service can read one out of it. Whoever has full rights in the store
  can (section 6).
- The values a service presents to another system or uses itself, such as a
  token or a symmetric key. The service reads them.

These stay outside, because nothing could be read from the store without them:

- the private keys of TLS certificates, the one for the login to the store
  included. A service has to prove who it is before the store answers it, so
  one secret for each service is always on the disk;
- whatever opens the store itself after a restart, such as Vault's unseal key.
  It is never stored on the host.

## 3. The interface

`Bounded slice rule`

| Call | Answer |
| --- | --- |
| `Read(name)` | the secret with that name in the calling service's own folder, as text |
| `Sign(key, message)` | the Ed25519 signature of the message, made inside the store by the key with that name |

- Names and roles are 1 to 63 characters: lower-case letters, digits and
  single hyphens between them, starting with a letter. Any other name is
  refused before the store is asked, so a name cannot lead out of the
  service's folder.
- A secret is text of 1 byte to 64 KiB. A message to sign is 1 byte to 4 KiB.
- No call returns a private signing key, and no call writes to the store.
  Making keys and storing secrets is the operator's work, not a service's.
- A failed call says which kind of failure it was, when it is one of these
  three. Every failure is one line that says what is wrong and what to do.

| Kind | Meaning |
| --- | --- |
| unavailable | the store cannot be reached, is sealed, did not answer in time or has a fault of its own. The same call can work later |
| refused | the store knows the service and does not allow it this, or does not accept its login |
| not found | the service's folder holds no secret with this name |

- An error never repeats what the store sent, or what sent something in its
  place. It names the operation with its secret, key or role, and gives the HTTP
  status where the words do not already say what the store answered. What the
  store knows about the failure is in the store's own log.
- When the caller gives up before the answer is there, the error says that. It
  is of none of the three kinds, because it says nothing about the store. A time
  limit of the caller that runs out counts as "did not answer in time".

**A service signs a short statement, not a document.** The statement says what
kind of document it is about and holds the document's SHA-256. So the message
stays short however long the document is, and a store whose keys sign only short
messages will do, such as AWS KMS with at most 4,096 bytes. AGS and EGS sign
the statements of the [contracts](contracts.md), section 3, "Signed
statements".

**Signatures are checked.** A service does not call `Sign` itself. It uses the
interface's signer, which is made for one key name and one public key. The
signer returns a signature only when it verifies under that public key. So a
wrong key in the store, or a wrong answer, stops the service instead of
producing a signature that others refuse. The signer also has a check for the
start of a service: it signs a fixed text that is neither JSON, as all
documents of the services are, nor a statement about a document. So that
signature can never pass for one of theirs.

## 4. Configuration

A service that uses the store has one more group in its configuration file,
`secret_store`:

| Key | Meaning |
| --- | --- |
| `type` | the kind of store. Only `vault` |
| `base_url` | the store's `https` address, without a path |
| `server_name` | the name the store's certificate must carry |
| `root_ca_file` | the CA certificates that may vouch for the store, and no others |
| `client_cert_file`, `client_key_file` | the certificate and private key that the service logs in with |
| `role` | the service's role in the store. It also names the service's folder |
| `timeout_seconds` | how long one call may take, login included: 1 to 60 |

```json
{
  "secret_store": {
    "type": "vault",
    "base_url": "https://127.0.0.1:8200",
    "server_name": "127.0.0.1",
    "root_ca_file": "/etc/execution-substrate/secret-store/vault-ca.pem",
    "client_cert_file": "/etc/execution-substrate/secret-store/ags.pem",
    "client_key_file": "/etc/execution-substrate/secret-store/ags-key.pem",
    "role": "ags",
    "timeout_seconds": 5
  }
}
```

All three files must be regular files. The private key file must be closed to
other users: they can neither read nor write it.

## 5. What a service does with it

`Bounded slice rule`

- At start, a service reads every secret it needs and has the signer check its
  key. If one of these fails, the service writes the error and exits. It does
  not listen before they have all succeeded.
- There is no other source. A service never falls back to a file, an
  environment variable or a built-in key. That is why this contract has no
  setting that turns the store off.
- A service keeps what it read in memory and does not read it again. A changed
  secret needs a restart of the service.
- MAGS is the one exception. It reads a vendor key again for each request, so a
  replaced one counts at once, and goes on with the key that it read last only
  while the store is unavailable
  ([model_access_governance.md](model_access_governance.md), section 5, "Vendor
  keys"). An owner replaces a vendor key when it may have leaked, and then a
  restart would cut off every run in progress.
- Each signature asks the store. While the store is unavailable, what needs a
  signature fails, and what does not goes on.
- A caller gets that answer also when the store says nothing. A service waits
  for a signature only as long as it can still answer: four fifths of the time
  that `http.write_timeout_seconds` leaves for the request, also when
  `timeout_seconds` is longer.
- `GET /health` of AGS and EGS has the signer check its key, but not once for
  each request. One check is made at a time, and at most four begin in a
  second. All requests that came since the last one began share the next. So
  health requests cannot fill the store with work, and each answer comes from a
  check that began after its request came.
- The service logs each request to the store like every other outgoing request
  ([observability](observability.md)), with the name of the secret or key and
  without any value.

## 6. Vault

`Bounded slice rule`

How the Vault client uses Vault, and so what the setup of Vault has to provide:

| In Vault | What |
| --- | --- |
| auth method `cert/` | one role for each service, named after `role`. It trusts the CA of that service's login certificate |
| the tokens of each role | batch tokens that live 60 seconds at most, without Vault's policy `default`, and taken only from the host of the service |
| secrets engine `transit/` | the signing keys, type `ed25519`, with export and plaintext backup off |
| secrets engine `secrets/` | KV version 2. The secret `nomad-token` of the role `es` is at `es/nomad-token`, in the field `value` |
| one policy for each role | its name is another one for each login certificate (section 7). It gives `update` on `transit/sign/<key>` for each key the service signs with, and `read` on `secrets/data/<role>/*` if it reads secrets. Nothing else |
| listener | TLS 1.3 |
| in Vault's configuration file | `enable_unauthenticated_access = ["generate-root"]`. Without it Vault 2 makes no root token from the unseal key, and `configure` needs one |

- **Login.** The client logs in with its certificate for every call and uses
  the token it gets for that one call. It keeps no token. So a login costs one
  short exchange on a connection that stays open, and nothing has to be
  renewed.
- **The client takes only batch tokens that live 60 seconds at most, without the
  policy `default`.** Vault stores every other kind until it ends, by default
  for 32 days, so each call would leave a token behind that still works. And
  Vault adds `default` to every token unless the role says not to. With any
  other token the call fails. The client cannot see whether a token is taken
  only from the host of the service, so the setup of Vault has to check that.
- **An ended login certificate is a refused login.** The client looks at the
  dates itself, because Vault answers as if it had a fault of its own.
- **Whoever has the unseal key can get at the signing keys.** Vault makes a root
  token for them, and with one a key's export can be turned on. No service can
  do this: its policy lets it sign and nothing else.
- **The login certificate is made for this purpose only.** It is not the
  certificate a service shows other services. Those get a new CA at each
  renewal, and Vault would have to be told each time, which takes its unseal
  key. The CA of a login certificate signs that one certificate and nothing
  else, so no other certificate can pass for it.
- **A new signing key gets a new name.** Its public key and its name change
  together in the service's configuration. The client signs with the newest
  version of a key, so a key that is rotated in place inside Vault under the
  same name fails the signature check, and the service stops signing.
- **Only the store named in the configuration is asked.** The client uses no
  proxy from the environment and follows no redirect.

Vault is sealed after every restart, of the host or of Vault alone, until an
operator unseals it. Until then no service that uses the store starts, and one
that is running can neither read nor sign. Once Vault is unsealed the next call
works, without a restart of the service.

## 7. The setup of Vault

`Bounded slice rule`

`scripts/vault_setup.sh` gives a host the Vault of section 6, for AGS, EGS and
ES, and for each add-on that the owner names. It runs as root on that host, and only from a copy that no other user can
change, because whoever can change it can take the unseal key. The steps for an
operator are in the runbook
[Secret Store Setup](../../.runbooks/system/Governed%20Execution%20ES%20Secret%20Store%20Setup.md).

| Action | What it does | What it asks for |
| --- | --- | --- |
| `init` | makes a new, empty Vault, then does what `configure` does | a confirmation, and the new unseal key typed back |
| `configure` | makes everything as this page says, and keeps the signing keys, and the certificates that are good. With `--new-signing-key ags`, or `egs`, or both, it also makes the next signing key. With `--addon mags` it does all this for MAGS too | the unseal key |
| `unseal` | opens Vault after a restart | the unseal key |
| `check` | says whether Vault runs as the script set it up, and whether each service can do its work in it. It also tries a list of things that the service must not be able to do, as the service's user, and changes nothing | nothing |
| `put-secret` | stores the secret `<service>/<name>`, which that service reads, or puts a new value in its place | the secret, and the unseal key |
| `delete-secret` | deletes the secret `<service>/<name>` | the unseal key |

| Place on the host | What | Who can read it |
| --- | --- | --- |
| `/etc/execution-substrate/vault-server/` | Vault's configuration, certificate and private key | the private key and the configuration: root and Vault's group |
| `/etc/execution-substrate/secret-store/` | Vault's CA; for each service its login certificate with CA and private key, and its settings | a private key: root and that service's group. The rest: everyone |
| `/var/lib/execution-substrate-vault/data-<time>/` | what a Vault stores, encrypted by Vault | Vault's user |
| `/etc/systemd/system/vault.service.d/50-execution-substrate.conf` | makes `vault.service` of HashiCorp's package start with this configuration | everyone |

- **`check` tries, and `configure` compares.** `check` has no root token. It sees
  what a service can do of the things that it tries, and not every right that
  the service has. Only `configure` compares all roles, policies and engines
  with what the script makes.
- **One unseal key.** `init` shows it once, at the operator's terminal, and
  goes on only when it has been typed back. If the operator stops before that,
  or the terminal is lost, the host gets back the Vault it had. The key is not
  printed to the output, logged, written to a file or put on a command line,
  and it is asked for at a terminal only. Without it, everything in that Vault
  is lost: the services then need new signing keys from a new `init`, and
  the key rotation moves them there with `--new-store`.
- **No root token is kept.** `configure`, `put-secret` and `delete-secret` have
  Vault make one from the unseal key and revoke it at their end. They also
  revoke every other token that Vault has stored, at their start: none of those
  that Vault's log may have shown stays good, also when nothing is stored in
  the end. The last two do it again once they have done their work. When new
  ones have come since its start, `configure` says so and fails. One kind it
  revokes too, says so and goes on: every user of the host can have Vault wrap
  an answer, also without a login, and the token for that opens this one answer
  and nothing else. Whoever
  has such a token can move the answer to a new one again and again, so an answer
  can outlast the script. It holds nothing that they could not have read before.
  But whoever has the login of a service can have a secret of it wrapped, so the
  runbook says what to do when `configure` counts such answers.
  A token that ends by itself meanwhile holds nothing up, and neither does an
  entry of Vault's list that no token belongs to. Many of them do: each takes
  about as long as a request.
- **An add-on is named once.** `--addon <name>`, with `init` or `configure`,
  gives an optional service a role, a policy, a login certificate and settings
  like those of ES: it reads the secrets in its own folder and does nothing
  else. Every later run knows it by any one of its four files and treats the
  add-on like the other services. `configure --remove-addon <name>` takes its
  rights, every secret in its folder and its files away again, and fails when
  Vault still has one of the secrets. It also revokes the tokens for wrapped
  answers, as said above. The script refuses a name whose files or policy would
  be those of Vault, of AGS, EGS or ES, or of another add-on, such as `vault-ca`
  or one that ends like the name of a policy, in `-login-` and 16 hexadecimal
  digits. When somebody else has made a role or a policy with the add-on's name,
  the add-on's takes its place.
- **A secret is typed in at a terminal.** `put-secret` asks for it without
  showing it, and it goes to Vault only. Vault's log gets it as a hash: before
  the script sends the secret, it puts the settings of its own log right, and it
  refuses when Vault writes to another log too. The secret is one line of up to
  2,048 ASCII characters, without a space at either end, and not the unseal key
  of this Vault. Once `put-secret` has ended well, Vault has deleted the value
  from before, and has revoked the tokens for wrapped answers, as said above.
  Vault's files can still hold that value, encrypted, and so can a copy of them:
  whoever has such a file and the unseal key can get it back. The service gets
  the new one the next time it reads: most read only when they start
  (section 5).
- **A new login certificate ends the logins from before.** A login lasts up to
  60 seconds, or longer when the host's clock is set back, and nobody can take
  it back. So a service's policy has another name for each login certificate:
  `<service>-login-`, and then the start of the SHA-256 of the certificate's CA.
  When `configure` has given a service a new certificate, it deletes the policy
  from before. From then on a login from before reads no secret and signs
  nothing. Only a request that Vault is already answering still gets its
  answer.
- **Vault reads a role anew for each login.** It can also keep the roles that it
  has read, and one that is replaced in the same instant could then go on
  counting. `configure` turns that off, and so do `put-secret` and
  `delete-secret`.
- **A secret waits until its service's login is in order.** `put-secret` refuses
  while the service's role in Vault is missing or is not the one for the
  certificate on the host, and while a policy from before is still there. It
  also refuses while the certificate is not good: when one of its files is
  missing or does not belong to the others, when its private key does not belong
  to root, or has another mode or an access control list, or when it ends in
  less than 90 days. It looks at this service only. Somebody with a root token
  can have given another login, or a token of their own, the right to read the
  secret. `put-secret` does not look for that. `configure` compares all roles,
  policies and login methods, and nothing finds a token that Vault does not
  list.
- **What the script does not know is a fault.** When Vault holds a login
  method, an engine, a role, a policy, a signing key or an audit log that the
  script does not make, `configure` names it, leaves it alone and fails. It
  also fails when it cannot read one of Vault's lists to the end.
- **Vault's own policies give nothing.** Vault makes `default` and
  `default-ceiling` itself, and no service has them. `configure` takes all
  rights from them, because a token that somebody left behind can have one, and
  Vault does not list every token.
- **A user and a group for each.** Vault and every service need a user of their
  own, and nobody else may be in the group of one, because a private key is for
  that group. A service may run as root. `init` and `configure` refuse other
  users, and `check` names them. The other actions do not ask for the services'
  users, so a missing one keeps nobody from opening Vault.
- **Vault runs as the script says.** The unit starts Vault with one
  configuration file and no other argument. When Vault was started before its
  program, its unit file, a drop-in, its configuration or its certificate was
  changed, `check` says so and `configure` restarts it. So they do when the
  running Vault has another program, command or user, another limit for core
  dumps or for swap space, or a variable for Vault, for Go or for the program
  loader. Another kind of setting that Vault was started with, from a file that
  is gone since, the script does not see. A restart takes it away. On a host
  without the memory controller of cgroups version 2, the script does not see
  the limit for swap space either.
- **Nothing else changes the unit.** Another drop-in for `vault.service` could
  open Vault to the network or start another program. `check` names it, and the
  other actions refuse before they ask for anything. A drop-in that says only
  which user Vault has is allowed. What the unit file itself says, which comes
  with HashiCorp's package, is taken as it is, without its variables.
- **Only root decides what Vault starts with.** The unit file, a drop-in that is
  allowed, and Vault's program must belong to root. Nobody else may be able to
  change one of them, put another in its place, or turn a link that leads to
  it. The same goes for the folder of Vault's configuration, and for every
  folder in which systemd looks for the unit, for its drop-ins or for what to
  start with it, also when that folder is empty or not there yet. A link that
  starts something with Vault must belong to root too. Otherwise `check` names
  it, and the other actions refuse. What belongs to the whole host, such as
  systemd's own settings or `/usr/bin/python3`, is not looked at.
- **What lies there is what systemd has read.** A unit file, a drop-in or
  another name for the unit can be new, or changed since systemd read its
  files. Then the next start takes it, and systemd does not always say so.
  `check` names it. The other actions have systemd read its files again before
  they look.
- **Vault's data is for its user only.** `check` names other rights on the data
  folder, `unseal` refuses, and `configure` takes them back. Only root may be
  able to put another folder in its place, because that would be another Vault.
  When somebody else can, or when the folder is gone or a link, all three
  refuse.
- **Vault's data is only what Vault made.** Somebody who could write into the
  data folder may have left a link or a file there, which gives Vault other
  data at its next start. `check` names what does not belong to Vault's user,
  every link, what others can write to, and a file that has another name too,
  and `configure` and `unseal` refuse. The script sees only what is there now.
  It does not see that somebody still has a file open from a time when others
  could write to it, or what they wrote. After such a time Vault needs a new
  copy of its data, as the runbook says, or `init` makes a new Vault.
- **Only root changes the script's files.** `check` names one that somebody
  else can change, or that has an access control list, and `configure` gives it
  back its rights. A private key that somebody else could read is replaced.
- **Only the unit's own Vault gets the unseal key.** While `vault.service` does
  not run, or runs with another configuration, another program could answer at
  Vault's address, if it ever got hold of Vault's private key. So before
  it asks for the key, the script looks whether the program that listens there
  is the unit's, started as the script says. If not, it restarts the unit,
  whose start fails while another program has Vault's port. It looks again
  before it sends the key.
- **Only this host.** Vault listens at `127.0.0.1`, and a role takes a login
  only from there.
- **Every request is logged.** Vault writes its audit log to the journal of
  `vault.service`, with tokens, secrets and signatures as keyed hashes. When a
  setting of Vault makes the log show some of them as plain text, `configure`
  takes it back and says so. The unseal key is in no such log.
- **The journal does not keep the audit log for ever.** It drops its oldest
  lines when it is full, and every user of the host can fill it. Who needs
  the log for longer has to copy it to another host.
- **Certificates last 10 years**, and the CA of each lasts a day longer, so the
  certificate is what ends first. `check` fails when one has less than 90 days
  left, and `configure` then makes a new one. The service has to be restarted
  after that, because it reads its certificate only when it starts. The script
  says so when it writes the certificate, and a later run does not say it again.
- **Signing keys are numbered**, `ags-signing-1` being the first of AGS. Vault
  makes them, with export and plaintext backup off. `configure` makes the first
  one when a service has none, and with `--new-signing-key` the next one.
- **A new signing key changes nothing by itself.** The service goes on with the
  key that its configuration names, and its readers trust only that one. The
  earlier keys stay in Vault, and the service may sign with each of them, so a
  configuration that is put back works again.
- **A new signing key is one that the script made.** It makes none while Vault
  holds something that it does not know, such as a key under the next name.
  First it notes the name in the settings, and then it makes the key. When
  something that it does not know has come meanwhile, it fails, and the key
  stays only noted. Otherwise it names the key in the settings, and last it
  lets the service sign with it. The next `configure` finishes a key that is
  named. It deletes one that is only noted, as long as the service's policy is
  exactly the one for the other keys that the settings name. Whoever has a
  token with all rights, or the unseal key, at that moment can still put a key
  of their own in its place and take away what would show it: see "After a
  stolen unseal key".
- **Old settings take no key away.** When Vault lets a service sign with a key
  that its settings do not name, the settings are an old copy or those of
  another Vault, or somebody changed Vault. `configure` says so and stops, also
  when Vault no longer has that key, and the service goes on signing. When
  somebody has also changed the service's policy so that it does not name the
  key, `configure` fails because it does not know the key, and the service may
  sign only with the keys of the old settings then. The key stays, with one
  exception: old settings that note this key as unfinished, and a policy that
  is exactly the one for them, look like a run that was cut off.
- **Settings.** `<service>.json` in the second folder holds the group
  `secret_store` for the service's configuration, and the names and public keys
  of its signing keys. It holds nothing secret, and no service reads it.
  The key rotation of a host does
  ([Remote Signing Key Rotation](remote_supported_host_alpha.md#remote-signing-key-rotation)).
- **The settings are the record of the signing keys.** `configure` stops when
  Vault no longer has a key that they name, or has another one under its name,
  and it does not take over a key that they do not name. When the file is missing
  or damaged, it takes the keys that Vault has, and says that somebody has to
  compare their public keys.
- **After a stolen unseal key only a new Vault helps.** Whoever had the key may
  have a copy of the signing keys. They may also have a batch token that they
  made for themselves: Vault stores no such token, so `configure` cannot list or
  revoke it. `init` makes a new Vault with new signing keys. AGS and EGS still
  name the old ones then, and cannot sign. `apply --new-store` of the key
  rotation
  ([Remote Signing Key Rotation](remote_supported_host_alpha.md#remote-signing-key-rotation))
  moves them to the new keys, and ES no longer accepts what the old ones sign.
  Every secret that ES or an add-on reads, such as the model key of MAGS, has
  to be replaced where it was made.
- **An earlier Vault** on the host is stopped, and neither its data nor its
  configuration is deleted. So its data folder still has the secrets of ES and
  of the add-ons, for whoever has that folder and its unseal key. A service that
  signs through it cannot sign any more, and does not start.
- **Runs lose their Vault.** An ES whose `es.json` has the setting
  `workload_vault_auth` gives its runs a login for the earlier Vault. The new
  one has no login method, role or secret for runs, and no run can reach
  `127.0.0.1` of the host. So a run of such an ES that reads a secret from
  Vault fails. This is also true for an older ES that the rollback of an
  upgrade brings back later: it starts and answers as ready, and only those
  runs fail.
- **Two Vaults, two sets of scripts.** The older scripts for the Vault of
  Remote Alpha (`scripts/remote_alpha_reset_disposable_vault.sh` and
  `scripts/remote_alpha_vault_workload_auth_bootstrap.sh`) are for that Vault
  and must not be used on this one.

## 8. Another store

A store can take Vault's place when it can do two things: give out a text by
name to a caller it has authenticated, and sign a message of 4 KiB with an
Ed25519 key that it does not give out. It then needs:

1. a package beside `internal/secretstore/vault` that implements the interface;
2. a value for `type`, and its case in `internal/secretstore/storeconfig`;
3. a pass of the tests in `internal/secretstore/secretstoretest`, which say
   what this page says in code. They run today against a real Vault, against a
   stand-in for Vault, and against a store in memory. The last two exist only
   for tests, and no program can be configured to use them.

Nothing that only Vault has may reach the interface. In particular, no service
asks for Vault's short-lived Nomad tokens.

## 9. Ownership

- `internal/secretstore` owns the interface, the rules for names and sizes, and
  the checked signer. It owns no secret and decides nothing about who may have
  one.
- `internal/secretstore/vault` owns everything that is particular to Vault. No
  other Go package outside of `internal/secretstore` names Vault's API for the
  services' own secrets.
- Each service owns which secrets it asks for, under which names, and what a
  failure means to its callers.
- The operator's setup owns the keys, roles and policies in the store. For Vault
  that is `scripts/vault_setup.sh`, and no other script may change them.

## 10. Open questions

`Reopened redesign seam`

- Whether certificates for users are signed through a third call of the
  interface, or built by our own code around `Sign`.
- Whether runs ever get secrets from a store of ours. If they do, it is not
  this one.
