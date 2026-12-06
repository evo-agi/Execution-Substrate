# Policy Governance Contract (D2)

## 1. Purpose and status

This document is D2, the Workstream D re-derivation of policy and
authorization ownership. It says who decides what an installation of
Execution Substrate allows, how ES applies that decision, what EGS does, and
how the decision's history is kept off the host.

The project owner decided this design. Nothing in it is built yet. The build
steps of section 17 implement it, in order. Until the step that lands a part
merges, the current pages describe current behavior for that part (for
example `.docs/system_overview/configuration.md` for `es.json` and
`egs.json`, and `.docs/system_overview/contracts.md` for EGS v1), and this
document is the target that step implements. Each step moves the matching
current-behavior text to the new rule in the same change.

The owner decided:

- CGS is retired. Its authorize route has no caller in ES, and it never had a
  revoke in Go. Cutting off a workload's credentials belongs to SPIRE and
  Vault, one name at a time (`.docs/system_overview/runtime_identity_handoff.md`,
  section 11.7).
- The owner signs one standing policy, which does not expire, for each
  installation. ES applies it. ES is the only writer of numbered revocations.
- EGS is kept, with an automatic signer whose key lives in Vault's transit
  engine. EGS signs a record of each publisher it admits. A switch in the
  signed policy decides whether ES also requires EGS's admission. The switch
  is off at migration.
- The owner signs with one or more everyday keys, each held on one device,
  so that no one machine or kind of hardware is required, and keeps one
  recovery key in the owner's password manager (section 4.5).
- The recovery key is the root, as the owner decided on 2026-12-06. Section
  4.5 sets what each key can do, including the 1-hour wait before the
  recovery key replaces the everyday keys.
- A closed-class publisher or caller that gets network is pinned by its key,
  not only by its name (section 5).
- The owner signs on the workstation account used every day, with the
  safeguards of section 4.6, and not on a separate account. The log anchor
  runs under its own system account, which nobody logs into (section 4.6).

## 2. Names

The names below are working names. The owner settles each one before the
first build step that uses it in code or in a script; a repository test
enforces that (section 15).

| Working name | What it names |
| --- | --- |
| standing policy | The owner-signed policy document of section 4 |
| open class, closed class | The two publisher class kinds of section 5 |
| admission list | EGS's signed list of admitted publishers (section 9) |
| `use_egs` | The switch field of the standing policy (section 9.2) |
| `es-owner` | The owner's command-line tool (section 4.6 and section 17) |
| policy log | ES's hash-chained log of policy events (section 10.1) |
| run log | ES's hash-chained log of admitted and refused runs (section 10.1) |
| `es-log-reader` | The host account that exports the two logs (section 10.2) |
| `es-policy-log-export/v1` | The export format (section 10.2) |
| log anchor | The owner-side job that copies the two logs (section 10.3) |
| `es-recover-vault`, `es-resetup` | The recovery scripts (section 13) |
| `rehearsal-due` | The signal that a recovery rehearsal is overdue (section 13) |

## 3. Who vouches for what

| Question | Answered by | Key |
| --- | --- | --- |
| What are the owner's rules for this installation, and does ES rely on EGS? | The standing policy | The owner's keys |
| Which open-class publishers has EGS admitted, bound to which key? | EGS's admission list, which ES filters against the standing policy | EGS's key, held in Vault's transit engine; it cannot widen anything |
| Who published these exact bytes, with which key, claiming what? | AGS evidence | AGS's key |
| Are these the bytes? | The digest, checked by ES | None |
| Where are the bytes? | ARS | None |
| May this run start, with which network and identity? | ES, applying the standing policy (and EGS's list when the switch is on) to the evidence and the caller | None of its own |
| What has happened under the policy? | The policy log and the run log, written by ES and copied off the host every hour while the owner's workstation is awake | None: hash chains, anchored by the owner's copy |
| Who is this workload, and what may it read? | SPIRE and Vault, per named identity | Their own |

## 4. The standing policy

### 4.1 What it holds

- The evidence-signing keys ES trusts. Today that is AGS's one key,
  `verification.provenance` in `es.json`; it moves into the policy. The two
  verifier keys ES loads and never uses, `verification.derivation_attestation`
  and `verification.workload_identity_binding`, are removed.
  `verification.trust_model`, which verifies EGS v1's list, goes when build
  step 7 removes that list.
- The public halves of the owner's everyday keys and recovery key (section
  4.5).
- The publisher classes of section 5, each with its identity rule or member
  list and its limits.
- The workload grants of `.docs/execution_lifecycle/contracts.md`, section
  5B, moved out of `es.json` with their fields and matching unchanged, each
  inside a closed class, and for a grant with network the key hashes of
  section 5.
- The identities that may revoke without the owner, the subjects each may
  revoke, and each one's cap and rate (section 7).
- Revocation lifts, clears and the checkpoint (section 7).
- Whether ES requires the evidence fields of section 12.
- Caps: how many classes, members, grants and revocations ES accepts, and how
  long EGS's list may grow, each at or below ES's own hard limits (section 8).
- The switch for EGS, EGS's public key bytes, and the epoch of EGS's list
  (section 9).

Where each key comes from: the owner's keys from `es-owner` on the device
that holds each one; EGS's key and AGS's key from Vault's transit engine,
never from a file on the host. Build step 11 creates AGS's key there before
any host migrates (section 17).

### 4.2 Signed bytes and format

- The signature covers the exact bytes delivered. Those bytes state the
  format name and version, the installation ID, the revision, and the SHA-256
  of the previous revision's signed bytes, which is 64 zeros for revision 1.
- The installation ID makes a policy for one installation useless on another,
  including a rebuilt host. ES creates it at first install (section 8).
- A revision's hash, wherever one is compared, is the SHA-256 of its signed
  bytes only, so adding or removing a signature cannot change it.
- Decoding is strict: an unknown, repeated or differently spelled key is
  refused.
- Each signature states its role (section 4.5) and the hash of the bytes it
  signs. A signature of a type ES does not know is ignored, and the others are
  counted. A revision needs the signatures section 4.5 requires, from types
  ES knows.
- Everything an owner key signs states in its signed bytes which of these it
  is: a revision, an acknowledgment or a rebaseline of a log anchor alert, or
  a rehearsal record (section 13). Bytes signed as one are refused as any
  other.

### 4.3 Revisions and the floor

- Each revision is exactly the previous revision plus one. ES refuses any
  other number, so no revision can jump to a high number and block later
  ones.
- ES stores the new revision number durably before it first uses the new
  policy, so that a crash between the two cannot let an older revision in
  after a restart. That stored number is the floor.
- When several revisions wait, ES applies them in order, each checked against
  the one before it.

### 4.4 Delivery to ES

- The owner installs a revision on the host over the owner's own SSH access,
  into a root-owned directory. It never passes through another service.
- ES reloads without a restart and applies each valid waiting revision at
  once, in order.

### 4.5 The owner's keys

- The owner has one or more everyday keys, at most eight, and one recovery
  key. Any one everyday key signs an ordinary revision. Each everyday key is
  held on one device: the owner's workstation (section 4.6), another Mac, or a
  computer that is not a Mac. Losing or replacing one device, or one kind of
  hardware, never locks the owner out.
- ES accepts the key types for the everyday role that the test of section 17
  settles before build step 4, at least one of which a device without a
  Secure Enclave can hold. The recovery key is Ed25519, the signature ES
  already verifies on evidence.
- The recovery key is kept in the owner's password manager, apart from every
  everyday key, and is pasted into `es-owner` only to recover, to change it,
  or to cancel a replacement of it. Nothing in ES depends on where it is
  kept, so a printed copy kept offline can be added later, for an owner who
  wants one, without a change to ES.
- The recovery key is the root. Whoever holds it can replace the everyday
  keys after the 1-hour wait below and then sign any policy, and can replace
  the recovery key itself. So a stolen recovery key, together with a way to
  install a file on the host, is a takeover that an everyday key can delay
  but not stop, and getting back in then takes a full re-setup with new keys
  (section 13). The password manager entry is kept as carefully as the
  everyday keys.
- ES learns the owner's public keys at first install (section 8), and
  afterwards only from the revision at its floor, whose signed bytes name
  them all, and from a wait that ended (below). No host file pins them after
  first install, so a restored or rolled-back file cannot bring back an old
  key.
- ES and `es-owner` refuse a revision without a recovery key, without an
  everyday key or with more than eight everyday keys, a revision in which two
  owner keys are equal, and a revision that names, in any role, an all-zero
  key or another key of small order, for which one fixed signature verifies
  every message. The same refusal covers every key the policy names: the
  owner's keys, the evidence-signing keys and EGS's key.

The signatures a revision needs follow from what it changes:

| Change | Signed by | Takes effect |
| --- | --- | --- |
| None of the owner's keys | Any one everyday key the held revision names | At once |
| Adding an everyday key | Any one everyday key the held revision names, and the new key | At once |
| Removing an everyday key, while another stays | Any one everyday key the held revision names | At once |
| Replacing the everyday keys, when a device is lost or stolen | The recovery key and each new everyday key | After the 1-hour wait; any everyday key the held revision names can cancel it |
| Replacing the everyday keys again after a cancel, with the override marker | The recovery key and each new everyday key | After the 1-hour wait, which no everyday key can cancel |
| Cancelling a pending replacement of the everyday keys that has no override marker | Any one everyday key the held revision names | At once |
| A planned change of the recovery key | The old and the new recovery key | At once |
| Replacing a lost recovery key | Any one everyday key the held revision names, and the new recovery key | After the 7-day wait; the current recovery key can cancel it |
| Cancelling a pending replacement of the recovery key | The current recovery key | At once |

- A revision that changes an owner key, or that the recovery key signs, must
  equal the revision ES holds in every byte except the revision number, the
  previous hash, the owner keys it changes and the pending replacement. It
  cannot change a rule, a grant, another key or the checkpoint. A
  replacement of the everyday keys names the whole new set.
- Each signature on such a revision states the role it signs in: everyday,
  new everyday, recovery or new recovery. One key cannot sign the same
  revision in two roles, and a signature in one role does not count for
  another.
- The everyday keys cannot replace the recovery key in any other way, and the
  recovery key cannot replace the everyday keys in any other way.
- **The 1-hour wait.** While a replacement of the everyday keys waits, ES
  accepts no other revision but its cancel, so nobody, a thief holding an
  everyday key included, can use the wait to change the policy. A
  replacement with the override marker is accepted only after an everyday key
  has cancelled a replacement of the everyday keys, and before the next one
  takes effect. A cancel therefore delays a recovery by one wait at most, and
  never stops it.
- **The 7-day wait.** While a replacement of the recovery key waits, the
  current recovery key stays the root, and a second replacement of the
  recovery key is refused. Every other revision carries the pending
  replacement byte for byte, and ES refuses one that changes or drops it,
  except two kinds: the cancel, and an addition or removal of an everyday
  key, which drops it. A replacement of the everyday keys carries it while it
  waits and cancels it when it takes effect. So any change of the everyday
  keys cancels it, and `es-owner` says so before the owner confirms.
- **Counting a wait.** No policy content can shorten a wait. ES counts each
  wait on a counter in its policy state that advances only by time ES has
  measured while running, on its monotonic clock, never from the host's wall
  clock, so a step of the wall clock neither ends nor lengthens a wait. Root
  on the host can still shorten a wait by editing ES's policy state (section
  14).
- **Announcing a wait.** When a wait starts, ES writes a "replacement
  pending" entry to the policy log, naming which keys it replaces, and its
  health line and readiness report the pending replacement and the time left.
  The log anchor raises an alert, and `es-owner` shows it at every run. A
  cancel writes a "replacement cancelled" entry.
- **When a wait ends**, ES writes a "replacement applied" entry to the policy
  log, and from then on accepts the new keys in their roles and no longer
  accepts the keys they replaced. The next revision names the new keys in
  their roles and no longer carries the pending replacement.
- If every everyday key and the recovery key are lost, the only way back is
  a full re-setup with new keys (section 13).

### 4.6 The owner's workstation

The owner signs on the workstation account used every day. The owner turned
down a separate account for signing as too much friction, and decided on
these safeguards instead:

- **A pinned build.** `es-owner` and the log anchor run only from a build made
  from a tag on `main`, installed into a root-owned directory outside every
  checkout, so changing it needs the owner's administrator password. The
  build checks its own SHA-256 against the hash recorded there at install,
  and prints the tag and the hash before each signature. Nothing in a working
  checkout changes what it does.
- **The owner present at every signature.** An everyday key on the
  workstation is held so that only the installed `es-owner` can use it, and
  only after Touch ID or the login password, every time, with no "Always
  Allow". It is either a key made in the Secure Enclave, which no program can
  read, or a key in the data protection keychain whose access control
  requires the owner's presence and whose access group only the signed,
  hardened `es-owner` bundle holds, so that no other program, and no code
  loaded into `es-owner`, can use it. The test of section 17 settles which,
  before build step 4. `es-owner` uses the key for one signature and keeps
  no copy. A remote session cannot pass Touch ID. Acknowledging or
  rebaselining an alert of the log anchor is such a signature too. An
  everyday key on another device follows the same rule there: it signs only
  with the owner present.
- **A preview of exactly what changes.** Before the Touch ID prompt,
  `es-owner` shows on its own terminal screen, in plain words, the decoded
  difference between the bytes it is about to sign and their base: every
  rule, grant, key, revocation, lift and clear added or removed, and the
  revision number. The base is the signed bytes `es-owner` stored whose
  SHA-256 is the new revision's previous hash. It refuses when it holds no
  such bytes, or when the host reports another hash for that revision. It
  shows every string it did not produce with each character outside
  printable ASCII escaped, and refuses a proposal or a checkpoint that holds
  a control character. It signs exactly those bytes. It stores the signed
  bytes before it delivers them, delivers the same bytes again on a re-run,
  and never signs two different documents under one revision number.
- **A log anchor under its own account.** The log anchor runs as a launchd
  daemon under its own macOS system account, which nobody logs into, created
  and removed by one setup script. Its copy, its recorded state, the pinned
  host key, its read-only SSH key and the owner's pinned public keys belong
  to that account. The everyday account can read its status, and cannot
  change any of them without the administrator password. It pins the owner's
  public keys at setup and takes new ones only from a signed revision that
  changes them under section 4.5's rules, whose hash the host reports.
  `es-owner` hands it an acknowledgment or a rebaseline as a signed file,
  which the anchor checks against those keys. A small agent in the owner's
  session reads the anchor's status and shows its alerts, and can change
  nothing. The copy is append-only and hash-chained. At every run the anchor
  checks it against the host's logs and against its own recorded state.
- **Threads stay out.** The installed build, the owner's signing record and
  the log anchor's account are outside every folder a thread session may
  use. No Remote Control session runs `es-owner` or edits those places. A
  thread may prepare a proposal file; the owner runs `es-owner` in a local
  terminal.
- **The key custody is tested.** The test of section 17 settles how an
  everyday key is held on the workstation before build step 4. Build step
  6's red-team checks the Touch ID and keychain behavior again with the
  built `es-owner` before anything relies on it, including whether a remote
  session can type the login password; if it can, `es-owner` takes Touch ID
  only.

The owner's signing record, which `es-owner` keeps, holds for each revision
the installation ID, the revision number, the hash of the signed bytes and
the fingerprints of the keys that signed it.

Each owner action is one `es-owner` command with an entry in the owner
runbook: the first policy, an ordinary revision, adding and removing an
everyday key, replacing the everyday keys with the recovery key and
cancelling that, a change of the recovery key and its cancellation, the
switch, a new EGS epoch, a rehearsal record, the log anchor's setup and
removal, and the yearly unseal-key check. Each is safe to run again, changes
nothing before the owner confirms, and ends with one result line.

The risk that remains: the everyday account holds the SSH key that the
owner installs revisions with (section 4.4), which is root on the host, so
a program running as the owner, or a thread session that breaks these
rules, can do everything section 14 lists for root on the host. It can also
fake the preview, hide the agent's alerts, wait for the owner's next Touch
ID and get a revision signed that the owner did not mean, read the recovery
key while the owner copies it out of the password manager, and add entries
to the owner's signing record, so that a revision signed elsewhere raises
no "revision the owner did not sign" alert. It cannot sign without the
owner present, change the installed build or the log anchor's files without
the administrator password, or change what the log anchor already holds.
What it changes on the host after the anchor's last pull shows at the next
pull, as a broken chain or a shorter log, unless it feeds the anchor a
consistent invented future (section 10.4). A change of the owner's keys
raises the anchor's alert whatever the signing record says. ES's health line
and readiness report a pending replacement of an owner key on the host,
where every box run's report carries them. The recovery key is the way
back, after its 1-hour wait. If such a program read the recovery key, it
holds the root too: an everyday key can delay its replacement of the
everyday keys by one wait but not stop it (section 4.5).

## 5. Publisher classes

A publisher is a caller that publishes through AGS. A signer is a key whose
stamp ES accepts on evidence.

| | Open class | Closed class |
| --- | --- | --- |
| Who is in it | Any publisher whose certificate the class's issuer signed under the class's namespace, such as `user/*` from the installation's user CA. The class follows from the identity; nobody picks it | Only the publishers the policy names |
| What it may get | Narrow limits: listed artifact types and runtime profiles, and which callers may run its artifacts. No network and no named identities | Exact grants of section 5B, including network and named identities |
| The owner's step for a new publisher | None. ES admits it (with the switch on, once EGS has admitted it too) and writes a "first seen" entry to the policy log | A revision that adds the name |

- **Identity.** mTLS under the class's namespace and issuer, never a workload
  identity (`.docs/system_overview/contracts.md`, section 3A). A class names
  its issuer by the hash of the CA's public key, never by a name or a file,
  and ES refuses a policy whose class names an issuer that is not one of the
  installation's own CAs, which ES's TLS configuration lists. At each
  admission ES checks the caller's certificate, and the publisher as AGS's
  evidence records it. A closed class also needs the exact name.
- **Which class applies.** A publisher named in a closed class is judged by
  that class only. ES refuses a policy in which one identity could match two
  open classes, or that names one publisher in two closed classes.
- **Key pinning for network.** A closed-class publisher that a grant gives
  network is named with the hash of its key, from the evidence fields of
  section 12, and a grant with network names the caller's key hash too, which
  ES reads from the caller's certificate. A certificate for that name with
  another key gets nothing from the class or the grant. Renewal keeps the key
  for such names, so it needs no step from the owner; a new key needs one
  revision. The owner decided this, so that a copy of the user CA key is not
  enough to act as a networked publisher or caller.
- **Key custody** is otherwise decided when the identity is issued, and ES
  does not check it again. A closed class without network is as strong as the
  custody of the CA key that issues its names: whoever holds that key can
  issue a certificate for the name. With the switch on, EGS's admission binds
  an open-class publisher to its key hash, and ES checks that the evidence
  names the same key.
- **Evidence.** Each artifact's AGS evidence declares its env keys and mount
  targets, its network need, its artifact type and its runtime profile, all
  within the class or the grant.
- **Networked publishers stay in closed classes** while the only lane is
  `unrestricted`. An open class with network would let anyone who can get an
  identity issued give a run full network without the owner. A narrow egress
  lane may later sit in an open class.
- **Publishers that relay others' content**, such as the operator and the
  Control Plane, sit in closed classes and are judged as the widest thing
  they relay.

## 6. How ES applies the policy

- At each admission, ES takes the publisher's name and key hash from AGS's
  verified evidence and the caller from the verified connection. It checks
  revocations first, then finds the publisher's class (section 5), then checks
  the artifact type, runtime profile, caller, network request, identity name
  and pinned keys against that class and its grants. With the switch on, an
  open-class publisher also needs EGS's admission. This is the grant matching
  of section 5B with classes added, not a new kind of decision.
- **Evidence without the new fields.** Evidence that lacks the issuer and key
  hash of section 12 matches no open class and no grant with a pinned key. It
  can be admitted only through a closed class by name, without network. Once
  the policy requires the fields, ES refuses such evidence.
- **Per-run record.** For each admitted run, ES writes to the run log the
  standing revision's hash, the class and grant that matched, the EGS
  admission it used, and the highest revocation number it checked against.
  No record, no admission: ES admits a run only after its entry is synced, and
  when it cannot append it refuses with the existing unavailable answer.
- **Health line.** ES reports the installation ID, the fingerprints of the
  owner's keys, the standing revision and its hash, the highest revocation
  number, the heads of the policy log and the run log, a pending replacement
  of an owner key with the time left on its wait, which source of rules it
  runs on (section 17), and how many admissions in the last 30 days used
  evidence without the fields of section 12. The log anchor compares them
  with the owner's signing record.
- ES starts without EGS. With the switch on and EGS unreachable, publishers on
  EGS's last good list keep working, and new open-class publishers wait.

## 7. Revocations

- **One writer: ES.** Identities the policy names may revoke through an ES
  route, each only the subjects the policy lists for it. ES writes each
  revocation to the policy log with its number and syncs it before it applies
  or answers it. It applies at once and stays.
- **Subjects** are an artifact digest; a payload digest (so that publishing
  the same bytes again under a new intent digest does not escape it); a
  publisher name; a publisher key hash, which also refuses a caller whose
  certificate has that key; an evidence-signing key; a caller name, which
  also revokes that name as a publisher; and a workload identity
  name, which ES applies over any grant that names it. The owner's keys and
  EGS's key are not subjects, so nobody can lock the owner out or switch EGS
  off this way.
- **Runs already going** keep running. A revocation refuses every later
  admission and every later delivery that can cause an effect. The revocation
  runbook cancels the runs in flight that should stop.
- **Caps and rates.** Each revoker has its own cap and rate, set in the
  policy. At the cap, or above the rate, ES refuses the revocation and never
  drops an old one, and one revoker at its cap or rate does not stop another.
  A revocation counts against its revoker's cap until a revision lifts or
  clears it, also once a checkpoint has made it owner-signed. A revocation
  inside a revision the owner signs is never capped.
- **Text.** ES refuses a revocation whose text holds a control character.
- **Numbers never restart.** ES's next number is one more than the higher of
  the highest number in its own policy log and the highest checkpoint number
  it has accepted, also after a loss of ES's state and after a re-setup.
- **Lifting names revocation numbers, never subjects.** A later revocation of
  the same subject gets a new number and stays. A revision may lift only
  numbers at or below its own checkpoint number, and a lift applies once, when
  the revision is installed.
- **Checkpoints.** Each revision the owner signs records "revocations up to
  number N considered", with the ones numbered at or below N still in force.
  ES refuses an N below the previous revision's. Leaving a revocation out of
  that list is never a lift: ES refuses a revision whose checkpoint omits a
  revocation numbered at or below N that ES holds in force, unless the same
  revision lifts it by number. A revocation numbered above N stays in force,
  and does not make ES refuse the revision.
  `es-owner` builds the checkpoint itself from the owner's log copy and shows
  every revocation the revision would lift. Revocations become owner-signed
  at the next revision and survive the loss of ES's state.
- **Mass abuse.** To recover from mass abuse, a revision can clear the
  revocations one named revoker made within a range of numbers at or below its
  checkpoint number, except those it lists. A clear applies once.
- **A revoked publisher name stays revoked**, even if the identity tooling
  later issues the same name again. When the identity tooling revokes a user,
  it revokes the caller name through this route, so a re-setup restores it
  (section 13).
- **Spelling.** A digest or a key hash is `sha256:` and 64 lower-case hex
  characters, the one spelling ES accepts in a request. Any other spelling is
  refused, never normalized.

## 8. State rules

- **First install.** ES refuses to start when its policy state is missing or
  empty, except through the first-install step, which is loud and logged
  (section 17 says how ES runs on a host before build step 10). The
  step creates the installation ID from the operating system's random source
  as its first act and keeps it only in ES's policy state; it never takes an
  ID from seeding, a file or an argument. It takes the owner's public keys,
  the everyday keys and the recovery key, as its input, typed or pasted by
  the owner from `es-owner`, refuses them as section 4.5 refuses a revision's
  keys, prints their fingerprints and the new installation ID, and writes the
  policy log's first entry with them. It refuses to run when ES's policy
  state or policy directory already holds a revision.
- **Before revision 1.** Until revision 1 is installed, ES admits nothing and
  serves health only. The first revision it accepts is revision 1 for that
  installation ID, signed by an everyday key the step was given and naming
  the same keys.
- **A lost state is a new installation.** After ES's policy state is lost, ES
  runs again only after a new first install, with a new installation ID and a
  new revision 1 the owner signs (section 13). So a lost state always needs
  the owner before ES admits again.
- **Roll-back.** Root on the host can put back an earlier copy of ES's whole
  policy state, which brings back an older revision, floor and logs together
  under the same installation ID. Nothing on the host prevents it. The log
  anchor shows it as a shorter log (section 10.3), and the owner then
  delivers the later signed revisions again.
- **Backups.** ES's policy state, which is the installation ID, the floor, the
  installed revisions, the counters of the waits of section 4.5, the policy
  log and the run log, is in no backup or
  restore tool's file list, and a repository test pins that.
- **Downgrade.** An older ES binary that cannot read the stored policy state
  refuses to start. It never starts empty.
- **Space.** ES keeps space reserved for the policy log. When free space falls
  below the reserve, ES stops admitting runs, which write to the run log, so
  that revocations can still be written.
- **Hard limits.** ES has its own limits on the size of a policy, the number
  of classes, members, grants and revocations, the length of EGS's list and
  the size of a log entry, and refuses a policy whose caps exceed them.
- **Names.** A name in the policy, such as a publisher, caller or workload
  identity name, holds only ASCII letters, digits and the characters `-`,
  `_`, `.`, `/` and `:`. ES refuses a policy with any other character in a
  name when it decodes it.

## 9. EGS v2: signed admissions behind the owner's switch

EGS v2 is a new versioned contract. The EGS v1 route `GET /v1/trust-model`
and its wrapper and payload stay as the EGS v1 compatibility surface until
build step 7 removes them.

### 9.1 What EGS does

- When the identity tooling issues a new identity, or renews one with a new
  key, it asks EGS to admit it. Only the operator and ES may call EGS;
  publishers never do.
- EGS reads the current standing policy from ES, which serves its signed
  bytes, and checks the owner's signatures itself, against the installation
  ID and the owner's public keys that EGS's setup pins. It takes new owner
  keys only from a signed revision that changes them under section 4.5's
  rules. It finds the class from the identity, using the policy's class
  rules. Nobody picks the class.
- EGS checks admission evidence that ES can check again by itself: the
  certificate chain to the class's issuer, a signature by the publisher's own
  key over the request, and that key's hash, which AGS also records (section
  12).
- If every check passes, EGS writes an audit record, adds the publisher's name
  and key hash to its admission list, and signs a new revision with its key in
  Vault. Each revision adds one pair to the list before it. It stores each
  revision durably before it releases it. If any check fails, it writes an
  audit record of the refusal.
- What EGS signs is a short header: the format, the installation ID, the
  epoch, the revision, the previous revision's hash, the SHA-256 and number
  of pairs of the list's body, and the head of EGS's audit log. The body is
  served beside it, and ES refuses a body whose hash or count differs from
  the header's.
- The list holds open-class admissions only, as pairs of publisher name and
  key hash, and only grows within an epoch. Removing an admission is a
  revocation in ES (section 7). The list holds no grants, which stay in the
  standing policy, and no revocations, which ES owns.

### 9.2 The switch

| | Off (the setting at migration) | On |
| --- | --- | --- |
| Who admits an open-class publisher | ES, on a matching identity alone | ES, only if the identity matches and EGS's current list admits that publisher with the same key |
| What ES does with EGS's list | Fetches, checks and logs it, and logs disagreements with its own decisions, so that EGS stays live and tested | Uses it as above, after filtering it against the current standing policy |
| If EGS is down or Vault is sealed | Nothing changes | Publishers already on EGS's last good list keep working; new ones wait |

- The switch is a field of the signed standing policy, so only the owner's
  keys change it. No value in `es.json`, `egs.json` or any other host file
  changes it, and nothing EGS does turns it off (section 9.3).
- Before turning it on, `es-owner` shows which publishers active in the last
  30 days lack an EGS admission, and how many disagreements the log recorded.
  Turning it off has no pre-check: it is also the emergency stop.
- ES and `es-owner` refuse a policy with the switch on and no EGS key, so a
  revision that removes EGS's key also turns the switch off.
- With the switch on, EGS can make admission stricter and leave a signed
  record. It cannot admit anyone the class rules do not already cover,
  because ES requires both.

### 9.3 ES's rules for EGS's list

- **Format:** the rules of section 4.2 and 4.3. The signed header states the
  format, the installation ID, the epoch, the revision (exactly the previous
  plus one), the previous revision's hash, the hash and count of the list's
  body, and the audit head (section 9.1). Decoding is strict, with a size
  limit.
- **Length:** ES refuses a revision whose list is longer than the policy's
  cap, which is at or below ES's hard limit (section 8). It then keeps its
  last good list and writes an "EGS list over its cap" entry to the policy
  log, once for each revision number, which the log anchor raises as an
  alert. With the switch on, new
  open-class publishers wait until the owner raises the cap or starts a new
  epoch.
- **Key:** the standing policy pins EGS's public key bytes, not a Vault key
  name. A list signed by a key the current policy no longer names is dropped,
  even as last good.
- **Filter at each use:** entries outside the current class rules, or whose
  publisher name or key hash is revoked, are ignored. A new standing revision
  applies at once, without waiting for EGS.
- **Conflict:** when ES sees two different lists under one epoch and revision
  number, the switch stays as the owner signed it. ES keeps the entries it
  had accepted before the conflict, admits no new open-class publisher while
  the switch is on, and writes an "EGS conflict" entry with both signed
  headers to the policy log, which the log anchor raises as an alert. The
  export serves both lists' bodies by their hashes, and the log anchor copies
  them (section 10.2). The owner then turns the switch off or starts a new
  epoch. An unreachable EGS is not a conflict.
- **Epoch:** a number in the standing policy that only the owner can raise. A
  new epoch restarts EGS's numbering at 1 with an empty list, so every
  open-class publisher is admitted again from there; with the switch on, they
  wait until EGS has signed, and `es-owner` says so before the owner confirms.
  A new epoch is the one recovery for a lost Vault key, a Vault reset, an EGS
  state restore, a conflict or a stuck counter. Within an epoch, EGS re-seeds
  itself from ES's last good copy when its own state is behind, and always
  before its first signature after a start.
- **Audit head:** every revision carries the hash and count of EGS's audit
  log. ES fetches the records the revision adds, checks their hashes, and
  writes the signed header, the pair the revision adds and the audit head
  into the policy log, so the owner's copy holds every EGS list and anchors
  its records.
- **Rate limits:** on EGS revisions, and with the switch off, on disagreement
  entries, at most one per publisher per day.

### 9.4 Vault key rules

- EGS's key is created inside Vault's transit engine, not exportable and not
  deletable. It is never a key that was ever in a file, including today's
  `egs.json` key.
- AGS's key is created inside Vault's transit engine at build step 11, not
  exportable and not deletable, and every artifact is published again under
  it. It is never a key that was ever in a file, including today's AGS key.
- EGS's key and AGS's key each sit on a transit mount that no workload policy
  can name. Each one's Vault policy allows signing with that key and nothing
  else, through a login role bound to that service's exact identity and
  separate from the other service's role and from the workloads' roles.
- The root token is revoked after setup, and Vault's audit log is on.
- Setup needs the root token, typed by the owner, once at migration and again
  after any Vault reset. A Vault reset is also an epoch change.

### 9.5 What EGS gains

Today EGS can widen nothing. After this change it still cannot widen
anything. With the switch on it can refuse or delay new publishers, and its
key is an online key. With the switch off it decides nothing.

## 10. The policy log, the run log and their off-host copy

### 10.1 Entries

- ES writes two hash-chained logs, one JSON line per entry: `seq` (1, 2, 3
  and so on), `prev` (the SHA-256 of the previous line's exact bytes; 64
  zeros for the first), `kind`, the time and the event's fields.
- The policy log holds the rare events: first install; standing revision
  installed; replacement of an owner key pending, cancelled and applied;
  revocation; revocations lifted; revocations cleared; publisher first seen;
  EGS revision accepted, with its signed header, the pair it adds and the
  head of EGS's audit log; EGS list over its cap; EGS conflict; EGS
  disagreement (switch off); and run log segment closed, with the segment's
  last `seq` and hash.
- The run log holds one entry per admitted run (section 6) and per refused
  run (reason code only, rate-limited), in segments of up to 100,000 entries.
  Closing a segment writes its head into the policy log, so the policy log
  anchors the run log.
- An entry is at most 16 KiB, and ES refuses to write a larger one. Entries
  hold only fields ES produces; text a caller supplies is at most 256
  characters, holds no control character, and is stored as an escaped JSON
  string.
- Changing any old entry changes every later hash.
- The policy log is never trimmed. A closed run log segment stays on the host
  for a set time, 400 days unless the policy sets more.

### 10.2 Export

- A read-only host account, `es-log-reader`, may run one program and nothing
  else: sshd's `ForceCommand`, with no shell, terminal or forwarding. Its
  authorized-keys list is root-owned, so the account cannot change its own
  restrictions. It can read the two logs and nothing else.
- The program answers three requests for each log: `head`, `after N M` (the M
  entries after entry N, with M at most 1,000) and `entry N`. It also answers
  `list H`, the body of an EGS list whose SHA-256 is H, for each list an "EGS
  conflict" entry names.
- Each answer starts with a header line: the format `es-policy-log-export/v1`,
  the log, the installation ID, the head's number and hash, the standing
  revision and its hash, and the fingerprints of the owner's keys. Entries
  follow exactly as stored. A page of 1,000 entries at the largest size fits
  within the anchor's limit for one answer.

### 10.3 The owner-side anchor

The log anchor runs on the owner's workstation every hour and when the
workstation starts, as the daemon of section 4.6, from the installed build:

1. For each log, it asks the host for the entries after the last one it
   holds, in pages of up to 1,000. Each page continues from the last entry it
   accepted, until a page reaches the head that page's header reports, or the
   run has taken 50,000 entries; the next run continues from there.
2. It checks that each page's first entry's `prev` is the hash of its own
   last entry, that each later entry follows the one before, that no page
   goes beyond the head its header reports, that a page reaching that head
   ends at the head's hash, and that the heads the headers of one run report
   never go down.
3. It appends each page that passed to its own copy and syncs it to disk,
   and copies the body of each EGS list that an "EGS conflict" entry names.
   The host's answer is only ever parsed as data.
4. Each pull asks again for the last entry of the previous pull and compares
   it byte for byte, and each day it re-reads a different 1 percent of the
   policy log, so every entry is re-read within 100 days. These reads catch a
   rewrite only when the export answers from the rewritten bytes; a host that
   feeds the old chain feeds these reads from it too.
5. It checks its own copy against its recorded state, checks that each run
   log segment head in the policy log matches its copy of the run log, and
   compares the host's standing revision with the owner's signing record.

It alerts the owner when:

- the chain breaks, an old entry was rewritten, or the host's log got
  shorter;
- the installation changed, the owner's keys on the host changed, or a
  replacement of an owner key is pending;
- the host shows a revision the owner did not sign, or has not installed a
  signed revision after a day;
- the policy log holds an EGS conflict, or an EGS list over its cap;
- an answer is malformed, or the host's SSH key differs from the pinned one;
- the copy is behind the host's head for more than a day, the copy disagrees
  with the anchor's own state, or the signing record is missing once one
  existed;
- no pull has succeeded for 24 hours.

An alert never stops the anchor from appending entries that verify. A bad
answer is kept apart as evidence, and the alert stays open until the owner
acknowledges it with a signed file that the anchor checks (section 4.6).

The anchor opens every connection. The host holds no key or account for the
workstation, and the anchor's key can only read. The SSH key of the owner's
everyday account, which is root on the host (section 4.6), is not the
anchor's key, and the anchor does not use it.

### 10.4 What it proves

Anything already copied off the host cannot later be changed on the host
without the anchor noticing, and a program running as the owner cannot
change the anchor's copy without the administrator password (section 4.6).
The window is up to an hour while the
workstation is awake and reaches the host, and longer while it sleeps or is
away. It does not prove that an entry was true when it was written: root on
the host can write a false entry before the next pull, or feed a consistent
invented future. Against mistakes made with root access, which is the
realistic risk, it is a real check.

## 11. Reliable submit

- Today reliable submit's private path stops admitting whenever the trust
  content changes, until a restart
  (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`,
  "Freshness"). With the switch on, EGS's list changes at each admission, and
  a standing revision applies without a restart (section 4.4).
- So the reliable-submit admission digest covers only what a claim depends
  on, judged again under each new revision: the class and the grant that
  match it, with their pinned key hashes; the switch; the EGS admission it
  uses; the evidence-signing key that verifies its evidence; whether the
  policy requires the evidence fields; and the revocations that match its
  subjects. It does not cover the standing revision's hash, so a revision
  that changes none of these does not stop the claim. A revision that moves
  the claim's publisher into another class, for example by naming an
  open-class publisher in a closed class, or that requires evidence fields
  the claim's evidence lacks, changes the result and stops the claim.
- A change to anything a claim's digest covers stops that claim and only that
  claim: ES refuses its further first-effect steps with the existing
  unavailable answer. Build step 8 replaces today's process-wide superseded
  latch with this rule.
- The 30-second confirmation with EGS is dropped. EGS's list can only add
  admissions inside the class rules, and revocations are ES's own, so a
  stale list cannot widen anything.
- `CP-ROLLBACK`: for the owner's rules, the signed revision and ES's floor;
  for revocations, ES's numbered log plus the owner's signed checkpoints,
  which is the equivalent this contract proposes for the owner to accept.
  `CP-POLICY-CUSTODY`: the owner signs the policy on the workstation; ES
  stores and applies it. The commissioning gate keeps both prerequisites
  listed until the integration step records them answered.

## 12. The evidence decision

AGS writes the publisher's name into the evidence, not its key, and the
artifact digest does not include the publisher. That lets a narrow publisher
publish known bytes first and squat them, and makes "revoke this stolen key,
keep the name" impossible. Decided:

- AGS records the caller certificate's key hash and issuer in the evidence.
  The issuer is the SHA-256 of the public key of the CA that verified the
  certificate's chain, which is how a class names its issuer (section 5).
- ARS indexes by digest and publisher.
- Until the policy requires the fields, ES accepts evidence with or without
  them, and evidence without them matches no open class and no grant with a
  pinned key (section 6).
- Once ES's health line has counted no admission with evidence lacking the
  fields for 30 days, the owner signs a revision that requires them. An exit
  criterion of Workstream D in `PLANS.md` requires that revision.

Changing evidence means publishing every artifact again. The per-host
signing key work, whose re-publication this step was once timed against,
has landed. Build step 11 publishes every artifact again under AGS's new key
and comes after step 3, so the evidence fields need no re-publication of
their own.

## 13. Recovery

ES must be recoverable from a lost Vault unseal key and from a full re-setup.

- **Seeding.** One step generates every secret a fresh install needs, on the
  host, from the operating system's random source. Each value goes into a
  root-only file or straight into Vault, and the step prints none of them. A
  re-run fills in only what is missing. A test fails if a generated value
  equals a value in the repository. The installation ID is not seeded: ES
  creates it at first install (section 8).
- **A lost unseal key** (`es-recover-vault`, extending the disposable-Vault
  reset helper): show the plan; reset and initialize Vault; pause while the
  owner stores the new key; unseal and re-seed; create EGS's new key, and
  after build step 11 AGS's new key; re-create each named workload's Vault
  role and policy from its declared settings, except those of cut-off or
  revoked names; list the vendor secrets to re-enter, by name only; run the
  checks; print the `es-owner` commands for the owner to run: a new EGS epoch,
  and after step 11 the pin of AGS's new key, with the list of artifacts to
  publish again.
- **A Vault or SPIRE restore** from a backup or the daily snapshot applies
  every workload cut-off and every revoked workload identity name again,
  with workload traffic to Vault blocked until it has, before readiness can
  report `submit-ready` (`.docs/system_overview/runtime_identity_handoff.md`,
  section 11.7).
- **A full re-setup** (`es-resetup`, from a freshly installed host): look for
  the old host's policy log first, when the old disk still exists; seed every
  secret; install the services and initialize Vault; run ES's first-install
  step, which makes a new installation ID; hand the owner the command that
  signs revision 1 under that ID; register workloads with SPIRE and Vault
  only once revision 1 is installed, leaving out every workload identity
  name it revokes; then hand the owner the anchor reinstall and the
  list of artifacts to publish again.
- **What revision 1 carries over.** The rules of the last revision the owner
  signed, which the owner's workstation holds, with the new AGS and EGS keys
  pinned in place of the old ones, and the hashes of the new host's CA keys
  in place of the old ones in every class. Revocations and revoked caller and workload
  identity names, which narrow, may also come from the owner's log copy; lifts
  and clears, which widen, come only from revisions the owner signed.
  `es-owner` shows the age of the log copy and refuses a copy whose last pull
  is older than 7 days unless the owner confirms what may be lost. Revocation
  numbers continue above the highest carried over (section 7).
- **The window.** A revocation made after the anchor's last pull, and lost
  with ES's state before the next one, does not come back.
- **Prevention.** The unseal key stays in the owner's password manager only.
  `es-owner` reminds the owner once a year to confirm the entry still opens
  Vault. A daily Vault storage snapshot stays on the host, under a
  snapshot-only Vault policy.
- **Rehearsal.** In CI, a fresh-install job and a lost-unseal-key job run on
  every change to setup, seeding or recovery code, and weekly. After build
  step 11 the lost-unseal-key job checks that AGS signs under a new key the
  owner pinned, and the fresh-install job checks that revision 1 pins the new
  keys. Every 90 days both scripts run end to end on a throwaway machine.
  The owner records the run's dated report with `es-owner`, which signs a
  rehearsal record holding the report's date and SHA-256 and hands it to the
  log anchor, which checks the signature against the owner's keys.
  `es-owner` and the log anchor raise `rehearsal-due` once the newest signed
  rehearsal record is older than 90 days.

## 14. What a compromised component can do

| Who is compromised | Can | Cannot |
| --- | --- | --- |
| An open-class publisher | Run artifacts within its class | Get network, named identities or more callers; pick a wider class |
| Whoever holds the user CA key | Issue a certificate for any name the CA may sign and act as that publisher or caller, including a closed-class name without network | Act as a networked closed-class publisher or caller, whose key the policy pins; add a name to a closed class |
| EGS, or its Vault login | Sign false audit records; with the switch on, refuse or delay new open-class publishers, and stop new open-class admissions by showing two lists under one number | Admit anyone the class rules do not cover; grant network or identities; undo a revocation; roll back its list; turn the switch off; export its key with its own login |
| AGS, or its key | Stamp evidence naming any publisher and key hash, and so use any class or grant that names them | Change the policy; admit beyond it; revoke |
| ES | Run any job its Nomad token allows, as today; write false log entries from then on | Forge evidence or the owner's signature; change entries already copied off the host unseen |
| An identity allowed to revoke | Revoke within its subjects, cap and rate | Revoke the owner's keys or EGS's key; widen anything; lift a revocation; use up another revoker's cap |
| The identity tooling's operator | Issue names in open classes and ask EGS to admit them | Put a name in a closed class; give network |
| A Vault administrator | Sign as EGS through the transit engine, and after build step 11 as AGS | More than a taken-over EGS and a taken-over AGS can together, because ES filters EGS's list and pins both keys' bytes |
| Root on the host | Anything on the host, including a new first install with keys of its own, putting back an earlier copy of ES's whole policy state, and shortening a wait by editing ES's policy state | Change the log anchor's copy, or rewrite copied history, without the anchor noticing; sign as the owner |
| An everyday key | Sign any standing policy; add and remove everyday keys; cancel a replacement of the everyday keys that has no override marker; start a replacement of the recovery key, which waits 7 days | Replace the recovery key sooner; stop the recovery key from cancelling that replacement, or from replacing the everyday keys after its 1-hour wait and a second one at most; sign anything but that cancel while a replacement of the everyday keys waits |
| The recovery key | Replace the everyday keys after the 1-hour wait, and a second one when an everyday key cancels, and then sign any policy; replace itself at once; once a revision is installed on the host: it is the root | Replace the everyday keys sooner, or change the owner's keys without a policy log entry that the log anchor raises as an alert |
| A program running as the owner on the workstation, or a thread session that breaks section 4.6's rules | Everything root on the host can, with the everyday account's SSH key; fake the preview or hide the agent's alerts, and get a revision signed at the owner's next Touch ID; read the recovery key while the owner copies it out of the password manager; add entries to the owner's signing record (section 4.6) | Sign without the owner present; change the installed build or the log anchor's files without the administrator password; change what the log anchor already holds |

## 15. Machine triggers

- **Class kinds stay local.** A repository test (build step 4) pins the class
  kinds (identity rule and closed) and one installation ID per policy, and ES
  refuses at load a class whose issuer is not one of the installation's own
  CAs (section 5). Adding a class kind in which EGS's admission alone is
  enough, an outside issuer or multi-host scope fails that test, and its
  message points here: that change needs a design and a red-team first. It
  becomes worth its risk only when a second ES host must trust the same
  admissions, publishers come from an outside issuer, or an admission
  criterion cannot be evaluated by ES.
- **Owner load.** `es-owner` says so when the owner has signed more than six
  revisions in 90 days, because the manual part may have grown too heavy.
- **Names.** A repository test fails while section 2 marks a name as a
  working name and that name appears, in any letter case, with or without
  separators, and with its last word in the singular or the plural, in the
  content or the path of a file outside `.docs/`, Markdown files and tests.
  It counts a name only where it starts and ends at word boundaries, so a
  name joined to more letters inside one word, such as `useegsflag`, is not
  counted. The uses that predate this contract are listed in the test by
  path and count.
- **One source of rules.** Once the host migration of build step 10 exists,
  a repository test fails while ES can still read rules from `es.json`
  (section 17).
- **Merge order.** This contract cites the cut-off subsection of
  `.docs/system_overview/runtime_identity_handoff.md`, section 11.7, and its
  test fails while that subsection is missing.
- **Evidence fields.** Workstream D cannot close before a signed revision
  requires the evidence fields (section 12).

## 16. Acceptance tests

Each test must fail on a version without the rule it covers.

| Rule | Test |
| --- | --- |
| Classes | A publisher outside its class's identity rule, or not named in a closed class, is refused. An admission cannot choose its class. A publisher named in a closed class is judged by that class only. A policy in which one identity matches two open classes, or that names one publisher in two closed classes, is refused. A class whose issuer is not one of the installation's own CAs is refused |
| Key pinning | A certificate for a networked closed-class name with a key the policy does not pin gets no grant, as publisher and as caller. Evidence without a key hash gets no grant with a pinned key |
| Evidence fields | Evidence without the issuer and key hash matches no open class. Once the policy requires the fields, such evidence is refused |
| Revisions apply at once | A new standing revision applies at once, without a restart; a grant outside it is not honoured. Two waiting revisions are applied in order |
| Revision numbers | A revision that is not the previous plus one is refused |
| First install | ES with missing or empty policy state refuses to start without the first-install step. The step refuses when a revision is already held and takes no installation ID as input, and two first installs never produce the same ID. Before revision 1, ES admits nothing. The first accepted revision is revision 1, with 64 zeros as the previous hash, signed by the key the step was given |
| State | No backup or restore tool's file list includes ES's policy state. A restored `es.json` does not change which owner keys ES accepts |
| One source of rules | ES never reads rules from its policy state and from `es.json` in one run, and its health line names the source it runs on. Once the host migration of build step 10 exists, a build that can still read rules from `es.json` fails a repository test |
| Owner keys | An ordinary revision signed by any key but an everyday key the held revision names is refused. Adding an everyday key without the new key's signature is refused, and so is removing the last one. A revision the recovery key signs that changes anything but the owner keys, the checkpoint included, is refused. A revision whose second signature was swapped for another key's is refused. A revision without a recovery key or an everyday key, with more than eight everyday keys, with two equal owner keys, or naming an all-zero or small-order key in any role is refused, and first install refuses the same keys |
| Replacing the everyday keys | A replacement signed by the recovery key and each new everyday key takes effect only after 1 hour, never at once, and a replacement without a new key's signature is refused. While it waits, a revision signed by an everyday key is refused unless it is the cancel, and an everyday key cancels a replacement that has no override marker. A replacement with the marker is refused unless an everyday key cancelled one since the last took effect, and no everyday key cancels it |
| Replacing the recovery key | A replacement signed by an everyday key and the new recovery key takes effect only after 7 days, never at once, and the current recovery key cancels it within them. A replacement without the new key's signature is refused. During the wait, an ordinary revision that changes or drops it is refused, a second replacement of the recovery key is refused, and a change of the everyday keys cancels it |
| Waits | A forward step of the host's wall clock neither ends nor shortens a wait, and a backward step does not lengthen it. A pending replacement is in the policy log, the health line and readiness, with the time left. When a wait ends, ES writes an "applied" entry, accepts the new keys in their roles and refuses the keys they replaced |
| Signatures | A revision's hash does not change when a signature is added or removed. A signature in one role does not count for another. Bytes an owner key signed as a revision, an acknowledgment, a rebaseline or a rehearsal record are refused as any of the others |
| Revocations | A subject revoked again after a lift stays revoked. A revocation naming an owner key or EGS's key is refused. The same payload under a new intent digest is refused when its payload digest is revoked. A revoked publisher name issued again stays revoked. A revoked publisher key hash is refused with the switch on and off, and as a caller's key too. A revoked caller name is refused as a publisher too. A revoked workload identity name gets no identity although a grant names it |
| Revocation route | Only identities the policy names may revoke, and only their subjects; a revoker cannot lift. At its cap a revocation is refused and none is dropped; one revoker at its cap does not stop another, nor a revocation inside a signed revision. Above its rate a revoker's revocation is refused, and one revoker's rate does not limit another's. A revocation still counts against its revoker's cap after a checkpoint, until a revision lifts or clears it. Text with a control character is refused. A revocation is in the policy log before ES applies or answers it |
| Checkpoints and numbers | A revision whose checkpoint omits a revocation numbered at or below its N and in force, without lifting it by number, is refused. A revocation numbered above N does not make ES refuse the revision. A checkpoint whose N is below the previous revision's is refused. A lift or clear naming a number above its revision's checkpoint is refused, and a lift or clear applies only once. After a carry-over at number N, the next revocation is N+1. A carry-over ignores lifts in the log copy |
| Logs | When the run log cannot be appended, ES admits nothing, and a revocation is still written to the policy log. An entry above 16 KiB is refused when written. The export's answers match the format byte for byte; a changed old entry changes every later hash; more than 1,000 new entries reach the owner's copy in pages, in order, ending at the head's hash |
| Anchor | With an alert open, a later pull whose entries verify still appends. A copy behind the head for more than a day, a copy shorter than the anchor's own state, a missing signing record, a pending replacement of an owner key and an earlier copy of ES's policy state put back on the host each raise an alert. A process running as the owner's everyday account cannot change the anchor's copy, its recorded state or an open alert. An acknowledgment not signed by an owner key closes no alert, and a rehearsal report without a signed rehearsal record does not clear `rehearsal-due` |
| Reliable submit | A new revision that changes none of a claim's covered entries does not stop it; one that changes a covered entry stops only that claim. A revision that names the claim's open-class publisher in a closed class, or that requires evidence fields the claim's evidence lacks, stops the claim. The claim-scoped rule holds when a revocation lands |
| Decoding | A policy with an unknown, repeated or differently spelled key is refused; a policy for another installation ID is refused; a policy with a name outside the characters of section 8 is refused |
| Crash and downgrade | A crash between accepting and storing a revision does not let an older one in after restart. An older binary refuses newer stored state |
| Health and start | The health line and each run's record carry the fields of section 6. ES starts and admits closed-class runs with EGS down |
| EGS callers and evidence | Only the operator and ES may call EGS. EGS refuses an admission whose certificate does not chain to the class's issuer, whose request is not signed by the publisher's key, or whose key hash does not match that key |
| EGS classes | With the switch on, an EGS admission for a publisher outside the class's identity rule is ignored, a publisher matching the rule without an EGS admission is refused, and an EGS admission for the same name with a different key does not admit it. With the switch off, EGS's list changes no decision |
| EGS key | A list signed by a key the current policy no longer names is not used, even as last good. A policy with the switch on and no EGS key is refused |
| EGS list | A list body whose hash or count differs from its signed header is refused. A list longer than the policy's cap is refused, ES keeps its last good list, and the policy log says so. A policy whose cap on the list exceeds ES's hard limit is refused |
| EGS conflict | After two different EGS lists under one number, with the switch on, a publisher not on the earlier list is refused, the health line still reports the switch on, and the policy log holds an "EGS conflict" entry, also when each list is larger than one log entry. The log anchor copies both lists' bodies |
| EGS epoch | A new epoch restarts EGS's numbering with an empty list; a revision under an old epoch is refused |
| EGS audit | ES refuses an EGS revision whose added audit records are missing or do not match their hashes |
| Switch | Only a signed standing revision changes the switch; no value in a host configuration file does |
| Vault keys | A workload's Vault token and EGS's token cannot sign with AGS's key. AGS's token cannot sign with EGS's key or read a workload secret. Neither key can be exported or deleted |
| Recovery | A rehearsed lost unseal key after build step 11 ends with AGS signing under a new key the owner pinned. A re-setup's revision 1 pins the new keys and the new CA key hashes, and the re-setup registers no workload identity name that revision 1 revokes. After a Vault restore, a cut-off name's role and policy are deleted again before any workload reaches Vault and before readiness reports `submit-ready` |
| Revocation after migration | From build step 10 on, a workload cut-off or a user revoke fails, saying so, when the log anchor's copy does not hold its revocation's number after it |
| Workstation | `es-owner` refuses to sign without the owner present, refuses to run from a build whose hash differs from the one recorded at install, shows the decoded difference before it signs, and delivers the same bytes on a re-run. A program that is not the installed build, running as the owner, gets neither an everyday key nor a signature without the owner present, also by starting the installed build with code of its own loaded |
| Preview | `es-owner` refuses a proposal or a checkpoint that holds a control character and shows every other string it did not produce with each character outside printable ASCII escaped. It computes the difference against the signed bytes it stored, and refuses when it holds none or the host reports another hash for that revision |

## 17. Delivery

The security work these steps waited for, on caller identities, network
grants, declared env keys and mounts, and per-host signing keys, has landed
(ES PRs #70 and #73 to #76), so the steps wait only for each other.

Before build step 4, a test on the owner's workstation settles how an
everyday key is held there and which key types ES accepts for the everyday
role (section 4.5): whether the workstation has Touch ID and a Secure
Enclave, whether a command-line `es-owner` can sign with a Secure Enclave
key, and whether a data protection keychain item can be limited to the
signed `es-owner` bundle and to the owner's presence. The set it settles
includes at least one type that a device without a Secure Enclave can hold.
Step 4 builds the verifier for that set, and its pull request links the
test's report.

| Step | What it lands | Gate |
| --- | --- | --- |
| 1 | Retire CGS: delete it, drop it from images and bring-up, rewrite the docs that name it, and add a README check that names only the services the layout guard lists. A line under the README diagram says the diagram predates this design; the check requires that line while `PLANS.md` says `Workstream D status: open.` and refuses it once the status is closed | Audit and the merge gate |
| 2 | This contract, `PLANS.md` Workstream D and its exit criteria. Docs only | Audit, a design red-team and the merge gate |
| 3 | Evidence fields (section 12) | Audit, red-team and the merge gate |
| 4 | ES applies the standing policy: decoder, verifier, floor, the owner-key rules with the waits, first install, classes with key pinning, the revocation route with its numbers, caps, rates, lifts, clears and checkpoints, the two logs, state rules, reload, health line, per-run record, start without EGS, and one source of rules | Audit, red-team and the merge gate |
| 5 | Log export and its account setup | Audit, red-team and the merge gate |
| 6 | `es-owner` with the safeguards of section 4.6, the log anchor under its own account with its tests and its setup script, and the owner runbook | Audit, red-team and the merge gate |
| 7 | EGS v2 with its Vault setup; EGS v1's route and key, and ES's `verification.trust_model`, removed | Audit, red-team and the merge gate |
| 8 | ES uses EGS's list: verification, filter, switch, conflict rule, epochs, audit head, and the claim-scoped reliable-submit rule | Audit, red-team and the merge gate |
| 9 | Automatic certificate renewal for EGS, ES, AGS and ARS, with an expiry health line | Audit and the merge gate |
| 10 | Host migration: today's lists and grants into the first standing policy (switch off), with each networked grant's key hashes and AGS's new key from Vault pinned, and every proposed entry compared with what the repository's own setup would write, each difference shown as added on this host; every artifact published again under AGS's new key; the identity tooling renewing pinned names with the same key; EGS's Vault key, EGS v2 and the new ES; the export account and the owner's log anchor; certificate renewal | Audit, red-team on the migration, a host run with the owner, and the merge gate |
| 11 | AGS's new signing key, created in Vault's transit engine, after step 7 and before step 10 | Audit, red-team and the merge gate |
| 12 | Recovery (section 13), after steps 4, 6, 7 and 11 and before step 10 | Audit, red-team and the merge gate |
| 13 | The project `README.md` and its diagram rewritten for this design, and Workstream D closed in `PLANS.md` in the same change, once its exit criteria hold | Audit and the merge gate |

Turning the switch on is not a step: it is an owner action, taken when the
owner is satisfied with EGS's disagreement record.

**Hosts before step 10.** Steps 4 to 9, 11 and 12 add the new path, and no
host uses it before step 10 migrates that host. Until then ES keeps today's
reader of `es.json` rules and runs on it, never reads rules from both its
policy state and `es.json` in one run, and names the source it runs on in
its health line. The first-install step is part of no host procedure before
step 10. Step 10 removes the reader of `es.json` rules in the same change
that adds the migration, and section 8's refusal to start without policy
state holds from that change on; a repository test fails while both exist
(section 15).

At step 10, two procedures move to ES's revocation route: the user revoke
of `scripts/remote_alpha_user_identity.sh revoke`, which edits `es.json`
today, and WI-3's cut-off of one named workload
(`.docs/system_overview/runtime_identity_handoff.md`, section 11.7), whose
step 1 edits ES's configuration and which WI-3 builds. When the identity
tooling revokes a user, it revokes the caller name instead of removing the
grant rules that name the user. Step 1 of the workload cut-off
becomes a revocation of the workload identity name, and the name's list
entry and grant rules leave the policy at the owner's next revision. The
record of cut-off names becomes those revocations, so checkpoints carry them
and a re-setup restores them, and the owner's signed revisions take the
place of the owner's copy of the record. Both procedures end by asking the
log anchor for a pull, and fail, saying so, when its copy does not then hold
the new revocation's number. Readiness compares SPIRE and Vault with the
policy's names minus the revoked ones. Step 10 updates both procedures'
text.

## 18. What this contract does not change

- ES still brokers no SPIRE or Vault credentials, and SPIRE and Vault still
  issue them.
- Workload grants keep their fields and exact matching, with the key hashes
  of section 5 added to grants with network; their home moves at step 10.
- The ES public execution request and response DTOs keep their shapes. New
  refusals use the existing redacted error envelope.
- Caller authentication keeps its contract
  (`.docs/system_overview/contracts.md`, section 3A).
