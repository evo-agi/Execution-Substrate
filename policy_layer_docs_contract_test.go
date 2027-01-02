package executionsubstrate_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"execution-substrate/es/ownerpolicy"
)

// The owner policy decides what ES may run: rules in Cedar that the owner
// signs (.docs/execution_lifecycle/contracts.md, section 5D). It replaced ES
// Admission Policy Layer v0. The tests below pin its contract, the operator's
// procedures, the conditions of the Workstream D decision record, and what the
// other documents say about it and must no longer say.

// policyLayerRecordLink and policyLayerRecordLinkFromStandingRules are the
// links to that record from the docs' other folders and from a file beside it.
const (
	policyLayerRecordLink                  = "[Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record)"
	policyLayerRecordLinkFromStandingRules = "[Workstream D decision record](workstream_decisions.md#workstream-d-decision-record)"
)

// ownerPolicyFactsSchemaBlock is the code block that prints the schema of the
// facts, as compactText leaves it.
var ownerPolicyFactsSchemaBlock = compactText("```cedarschema\n" + ownerpolicy.FactsSchema + "```")

// policyLayerRecordBullets are the policy layer's bullets in the Workstream D
// decision record, whole and in order.
var policyLayerRecordBullets = []string{
	"- ES policy layer (implemented): ES has an admission policy that the owner sets, the owner policy. " +
		"It is rules in the Cedar policy language that the owner signs (`.docs/execution_lifecycle/contracts.md`, section 5D), and an ES-owned record of each admission decision (section 5C). " +
		"It replaced ES Admission Policy Layer v0. The conditions below hold for every later change to it. " +
		"The workload grants are unsigned ES deployment/admin configuration still. " +
		"They pick a run's lane and identity, and no grant admits a run that the owner's rules do not permit.",
	"- Cedar rules: ES evaluates them itself, in its own process, with the Go library `cedar-go`. " +
		"A rule can only permit, and ES refuses a request that no rule permits. " +
		"An error in any rule refuses the whole request, because Cedar alone would skip that rule and decide from the others. " +
		"ES's fixed safety checks stay in Go, and no rule can change one, turn one off or overrule its refusal. Section 5D of the contracts lists those checks. " +
		"ES asks one question for each effect a run would have, so that silence never grants a network or a mount. " +
		"ES reads Cedar text and no other form of a rule. That text is also the only thing the owner signs. " +
		"A table of the rules, for the owner to read before signing, is computed from it and is never a source of rules.",
	"- Owner-signed rules: ES uses rules only after it has verified the owner's signature on them. " +
		"No request, caller, publisher or other service can supply, select or change a rule. " +
		"The owner signs one document that holds the rules, the owner's public keys, the installation it is for and the number of the revision, each revision naming the one before it. " +
		"The owner keeps at least two keys. " +
		"One signs new rules; a change of the keys needs two, so that one lost or stolen key can be replaced and cannot take over. " +
		"Each key names its signature algorithm. " +
		"The first is ECDSA with P-384 and SHA-384, and a post-quantum one, such as ML-DSA, comes as a new value and not as a new format. " +
		"A policy does not expire. ES never goes back to an older revision. " +
		"Today it takes a new one when it starts, from its installation database, where only `es policy install` on ES's host puts one. " +
		"A way to take one while ES runs is open.",
	"- Decision record: " +
		"ES records its admission decisions on a `:prepare` or a `:submit`, refusals as well as admits, in its installation database (`.docs/execution_lifecycle/contracts.md`, section 5C). " +
		"The record is evidence and gives no permission: " +
		"ES admits or refuses no request, and answers no resent one, by what an entry says, so a recorded admit permits nothing and no delivery of a keyed submit is judged by it. " +
		"ES only counts the entries, to know whether there is room for one more. " +
		"The record says what ES decided and nothing about what the run did afterwards, so it is not a broad ES lifecycle store. " +
		"That store stays prohibited, and Nomad stays the lifecycle authority. ES puts no secret and no payload text into it. " +
		"It names the revision of the owner policy and the rules that permitted, and not what they say. " +
		"ES admits nothing that it cannot record: it answers 503 `decision_record_unavailable` instead, because an admission without a trace is what the record is there to rule out. " +
		"ES deletes no entry; the owner reads and trims the record on the host, with ES stopped. " +
		"A route that serves the record, who else may read it, and a signature of ES over it are open.",
	"- Cedar rules and reliable submit: the reliable-submit admission content holds the exact bytes of the owner policy's document and takes no other evaluator (`.docs/execution_lifecycle/reliable_submit_operational_handoff.md`, section 3, \"Admission content, digest, token and view\"), so that what is hashed is what is enforced. " +
		"Another revision is other content, and the owner advances the domain to it.",
	"- Still excluded from ES: an external policy-decision or evaluator service, evaluator injection, OPA/Rego, any language other than Cedar for the rules ES evaluates, user-defined reason codes and user-defined API messages. " +
		"The workload grants keep exact matching.",
}

// ownerPolicyContract is section 5D of the execution contracts, whole and in
// order: each heading, paragraph, bullet, table row and code block.
var ownerPolicyContract = []string{
	"## 5D. Owner policy contract",
	"### Purpose",
	"The owner policy is the owner's word on what this ES may run. " +
		"It is a list of rules in the Cedar policy language that the owner signs, and ES runs nothing that no rule permits. " +
		"The [Workstream D decision record](../standing_rules/workstream_decisions.md#workstream-d-decision-record) sets its conditions. " +
		"How to write, sign and install one is in `.docs/system_overview/configuration.md`, \"The owner policy\".",
	"- A new installation permits nothing. ES does not start without an owner policy.",
	"- The rules decide about the facts below and nothing else. " +
		"They do not see the arguments, the environment values or the annotations of a request, nor what is in a package, so they cannot recognize a harmful script. " +
		"The owner decides whose packages run, for whom and with what, and trusts the publisher for what is in them.",
	"- The rules only ever permit. What must never happen, whoever permits it, is a fixed check in ES's code (below).",
	"### What ES asks",
	"ES asks one question for each effect a run would have, and each needs its own yes:",
	"| Effect | Asked for | On |",
	"| --- | --- | --- |",
	"| `run` | Every run. | `:prepare` and `:submit` |",
	"| `use_network` | A run that gets a network: its evidence asks for one with `network_access=true` and a workload grant gives it a lane (section 5B). | `:prepare` and `:submit` |",
	"| `mount` | Each mount of the run. | `:submit` only, because `:prepare` does not read mount artifacts |",
	"A question that no rule answers is a no, so a rule for `run` alone never gives a network or a mount, and an effect that a later ES asks about is refused until the owner permits it. " +
		"A `:prepare` that succeeds says nothing about the mounts.",
	"A yes to `run` includes the shared workload identity that every run but one on `agent/v1` gets today (section 5B). " +
		"A named identity gets a question of its own here, in the change that lets ES hand one out.",
	"This is the whole Cedar schema of what ES tells the rules. " +
		"The facts are ES's own: the caller is the one it authenticated on the connection, the package is as its verified evidence describes it, and the limits are those the job gets.",
	ownerPolicyFactsSchemaBlock,
	"Cedar's own tools can read this schema, so rules can be checked and tried without an ES.",
	"### What a rule looks like",
	"```cedar @id(\"team-builds\") permit ( principal == ES::Caller::\"spiffe://execution.internal/user/alice\", action == ES::Action::\"run\", resource ) when { resource.publisher == ES::Caller::\"spiffe://execution.internal/service/ci\" && context has timeout_seconds && context.timeout_seconds <= 3600 && context.memory_mb <= 2048 }; ```",
	"ES takes only rules that meet all of these, when a policy is drafted, before its signing input is written, when it is installed and when ES starts:",
	"- Each rule is a `permit`. " +
		"A `forbid` is refused: with permits only, what a rule gives can be read from that rule alone, and no rule can be lost and take a ban with it.",
	"- Each rule has its own `@id`, of at most 64 lowercase letters, digits, dots, dashes and underscores, starting with a letter or a digit. " +
		"Refusals in ES's log and the decision record name rules by it.",
	"- Each rule names its actions, with `==` or a list. A rule for every action would also permit an effect that a later ES asks about.",
	"- Each rule fits the schema above under Cedar's strict validation.",
	"- Each name in a rule is one that ES gives: each fact of `context` is there for every action the rule names, each fact of a package is in the schema, each type is that of what it is asked about, and each action is one the rule names. " +
		"Cedar alone answers a question about any other name with a no and says nothing. " +
		"So `unless { context has memory && context.memory > 2048 }` would permit a run of any size, because the fact is `memory_mb`. ES refuses that rule.",
	"- A fact that only some of a rule's actions have needs a rule of its own for those. " +
		"Only a mount has `context.package`, so in one rule for `run` and `mount`, `unless { context has package && context.package.publisher == ES::Caller::\"...\" }` would let that publisher's packages run. " +
		"ES refuses that rule.",
	"- A rule asks for the facts of `resource` and of `context.package` only. " +
		"A package that it writes out by its digest can be compared with those two, as in `resource == ES::Package::\"sha256:...\"`. " +
		"ES gives no facts about it, and Cedar answers `has` with a no there too.",
	"- A package that a rule writes out is `sha256:` and 64 lowercase hexadecimal digits. " +
		"A caller or a publisher is a whole SPIFFE ID that an allowlist of ES or AGS can let in (section 4), as in `ES::Caller::\"spiffe://execution.internal/user/alice\"`. " +
		"Cedar compares ids byte for byte, and ES never gives one in another form. " +
		"So `unless { resource == ES::Package::\"sha256:AB...\" }`, with the digest in capitals, would permit the package it names. ES refuses that rule.",
	"- `in` stands before a list, in a condition such as `principal in [ES::Caller::\"...\", ES::Caller::\"...\"]`, and asks whether the list has it. " +
		"ES gives no groups, so after `in` one caller would stand for itself alone and not for the callers below its path. " +
		"ES refuses a rule that has one caller, package or action there.",
	"- A caller is compared only with callers, a package with packages, an action with actions and a value with values. " +
		"`context` is used one fact at a time. " +
		"Tags, record values, empty sets, `isEmpty()` and functions such as `ip()` and `decimal()` are refused: no fact here needs them.",
	"- The publisher of a package is a caller too, so a rule can compare it with the one who asks. " +
		"`resource.publisher == principal` permits each caller its own packages, and `resource.publisher != principal` only those of others. " +
		"ES compares SPIFFE IDs, so one person with two of them is two callers.",
	"- The rules are plain ASCII text, so that what the owner reads is what Cedar reads. " +
		"A character outside it is written as a Cedar escape, such as `\\u{e9}`. " +
		"ES refuses such a code for a plain character, because it hides what the rule says: `\\u{61}lice` is `alice`. " +
		"A comment starts with `//` on each of its lines. Cedar has no `/* */`.",
	"- There are at most 256 rules, and at most 128 KiB of text. A policy without a rule is valid and permits nothing.",
	"ES refuses a name or an id in a form that it never gives, but it cannot see a wrong value, such as a misspelled publisher, the digest of another package or a limit that is too high, nor that a condition says something else than the owner meant. " +
		"Such a mistake can refuse a run that was meant to be permitted, and it can permit one that was meant to be refused, after `when` as well as after `unless`. " +
		"A rule that says what it keeps out, with `unless`, `!` or `!=`, permits whatever a wrong value fails to keep out: with a misspelled publisher, `when { resource.publisher != ES::Caller::\"...\" }` permits the one it was meant to refuse. " +
		"So say what a rule permits, wherever that can be said, and try every rule on runs that it must refuse.",
	"A run without a time limit has no `timeout_seconds`, and a rule that limits the time has to refuse it as well. After `when`, `team-builds` above does. " +
		"After `unless`, \"at most an hour\" is:",
	"```cedar @id(\"at-most-an-hour\") permit ( principal == ES::Caller::\"spiffe://execution.internal/user/alice\", action == ES::Action::\"run\", resource ) unless { !(context has timeout_seconds && context.timeout_seconds <= 3600) }; ```",
	"With `unless { context has timeout_seconds && context.timeout_seconds > 3600 }`, the rule would permit a run without a time limit.",
	"### How ES decides",
	"- ES evaluates the rules in its own process with the Go library `cedar-go`. It asks no other service and reads no file or clock for a decision.",
	"- One rule that permits is enough for its question. More rules never take anything away.",
	"- A rule that fails while it is evaluated refuses the whole request, whatever the other rules permit. " +
		"Cedar alone would skip that rule and decide by the others. The validation above already refuses most rules that could fail. " +
		"An integer overflow is one it cannot see.",
	"- A request without an authenticated ES caller is never permitted.",
	"- ES asks after the workload grants (section 5B) and before it reads any payload, and about a mount after it has verified that mount's evidence and before it reads that mount's payload. " +
		"So a run that the rules do not permit costs no payload read.",
	"- The limits the rules judged are the ones the job gets. " +
		"ES works them out before it asks: for a limit that the request leaves out, the rules see what the run gets in its place.",
	"### Fixed checks",
	"These stay in ES's Go code. No rule changes one, turns one off or overrules its refusal, and no rule is asked about them:",
	"- the caller allowlist and the authentication of the caller (section 4);",
	"- the form and the bounds of a request (section 5): its fields, argument and environment rules, limits and size;",
	"- the EGS trust model: a signer it does not allow, a revoked signer, a revoked artifact, and trust older than ES's trust floor;",
	"- the signature of the artifact's evidence, by the one signing key that ES is configured with, and every digest (section 5A);",
	"- what the evidence declares: the environment keys, mount targets, capabilities and platform that the publisher signed;",
	"- the runtime profiles ES knows and has enabled, the owner's maxima on `agent/v1` (section 6), and the workload grants (section 5B);",
	"- the shape of a `static-script` payload (section 5);",
	"- the reserved paths, and that every mount is read-only (section 6);",
	"- the isolation of the job, which no request and no rule can loosen;",
	"- a Nomad that enforces access control (section 6).",
	"A request passes only when these checks and the owner policy both let it. " +
		"The workload grants stay in `es.json`, unsigned: they pick the lane and the identity of a run, and the owner policy must permit the run and its network as well, so a grant alone gives nothing.",
	"### The policy document",
	"A policy is one JSON document, with these fields in this order:",
	"| Field | What it holds |",
	"| --- | --- |",
	"| `schema` | `name`, `execution-substrate.owner-policy`, and `version`, `v1`. ES compares both for equality. |",
	"| `installation` | The ID of the one installation the policy is for, as 64 hexadecimal digits. |",
	"| `revision` | 1 for the first policy, and one more for each next one. |",
	"| `previous` | The digest of the revision before, as `sha256:` and 64 hexadecimal digits; 64 zeros in revision 1. |",
	"| `owner_keys` | The public keys whose signatures ES accepts for the next revision: 2 to 8, each with a `name`, spelled like the `@id` of a rule, a `role`, an `algorithm` and `public_key`. " +
		"The last is the key as its PEM file has it between the two marker lines, without line breaks: the base64 of its SubjectPublicKeyInfo in DER. |",
	"| `rules` | The text of the Cedar rules. |",
	"- The document has exactly one spelling, the one `es policy draft` writes, and ES refuses any other. " +
		"The digest of a revision is the SHA-256 of those exact bytes, and the owner signs that digest.",
	"- A policy holds no secret, but it names callers and publishers, so it is as private as `es.json`.",
	"- A policy does not expire. It is in force until the owner installs the next one.",
	"### Owner keys and signatures",
	"- `algorithm` says how a key signs. ES takes one: `ecdsa-p384-sha384`, ECDSA with a P-384 key over the SHA-384 of what is signed. " +
		"ES reads it from the key in the policy and never from a signature, so nobody can choose another one. " +
		"A later ES can take another one beside it, such as ML-DSA, as a new value here, and the owner then moves to it with a change of the keys.",
	"- A key signs the signing input of a document: five lines that name what is signed, the algorithm, the role and the digest of the document. " +
		"A signature made for anything else, with another algorithm or in another role, counts for nothing here.",
	"- The fingerprint of a key is `sha256:` and the SHA-256 of its `public_key` in DER, so it stands for the kind of key as well.",
	"- A key has the role `everyday` or `spare`. One everyday key signs a revision that leaves the keys as they are. " +
		"A spare key signs no such revision, so using a spare is always a change of the keys.",
	"- A revision that adds, removes, renames or re-roles a key needs two different keys of the revision in force, and the signature of each key it adds, in the role `new`, which shows that the key works before anything depends on it. " +
		"Such a revision cannot change the rules as well.",
	"- One lost or stolen key therefore cannot change the keys. " +
		"The owner takes it out with two of the others, which takes at least three keys: with two, the loss of one means that the keys can never change again, and ES's commands say so.",
	"- Someone who has one everyday key can change the rules. " +
		"The owner sees it in the revision number and the digest that ES logs, and stops it with a change of the keys.",
	"- Revision 1 is signed by every key it names, and by nobody else, since nothing vouches for them yet. " +
		"The person who installs it gives the fingerprint of each key, from the owner's own record, as `-trust-owner-key`.",
	"- ES holds no private key and signs nothing here.",
	"### How a revision reaches ES",
	"- Only `es policy install`, run on ES's host by the user ES runs as, brings a revision in, and today only while ES is stopped. " +
		"No route takes one, and no request, caller, publisher or other service supplies, selects or changes a rule.",
	"- `es policy install` says that it installed a revision only after it has read the database at its path again and found the revision there. " +
		"Otherwise it ends with an error. Where that error says `the write was stored`, the database at the path may not have the revision, and `es policy show` says which one ES starts under.",
	"- ES keeps every revision with its signatures in its installation database (`.docs/system_overview/configuration.md`, ES, \"state\"). " +
		"Each time ES starts it verifies them all again from revision 1 and takes the newest.",
	"- The database also has a floor: the highest revision this installation has had, with its digest. " +
		"ES does not start under an older one, so putting an old policy back needs a new revision that the owner signs.",
	"- ES does not start under rules that it does not take. An installed revision can have some after a change of ES, or after a restore, which needs every revision back. " +
		"`es policy show` checks the newest revision, its floor and its rules as a start of ES does, and says whether this ES takes it, and if not, why. " +
		"A start also writes the floor again, and ES does not start when it cannot.",
	"- After a restore of the database, the owner's own record gives the floor: the number and the digest of the newest revision (`es state mark-restored -highest-policy-revision -policy-digest`). " +
		"The number alone would not do. In an older copy, a key that a later revision took out still counts, and could sign another revision with that number. " +
		"ES takes the revision at the floor only with the floor's digest.",
	"- Today a running ES keeps the revision it started with, so a new one is in force from the next start. " +
		"That is how this ES works, and not a promise: a later ES may take a new revision while it runs, by the same checks. " +
		"Go by the revision in ES's log and in each decision.",
	"- ES writes the revision, its digest and the owner keys to its log when it starts, and each decision records the revision it was made under (section 5C).",
	"### Reliable submit",
	"The private reliable-submit path decides by the same policy. " +
		"The exact bytes of the document in force are part of its admission content, so its digest names which rules decided (`reliable_submit_operational_handoff.md`, section 3). " +
		"Any other document is other content, also when it would permit the same. " +
		"ES asks again, by the policy it runs with at that time, before each delivery that can cause an effect. " +
		"It does not ask for a delivery that only reads a stored receipt.",
	"### Refusals",
	"| Case | HTTP | Code | Message |",
	"| --- | --- | --- | --- |",
	"| No rule permits the run | `403` | `owner_policy_refused` | `the owner policy does not permit this run: ask the owner of this ES for a rule that permits it` |",
	"| No rule permits its network | `403` | `owner_policy_refused` | `the owner policy does not permit this run to use the network: ask the owner of this ES for a rule that permits it` |",
	"| No rule permits one of its mounts | `403` | `owner_policy_refused` | `the owner policy does not permit this run to mount one of its artifacts: ask the owner of this ES for a rule that permits it` |",
	"| A rule failed | `403` | `owner_policy_rule_failed` | `a rule of the owner policy failed on this request, so ES admitted nothing: ask the owner of this ES to correct the rule` |",
	"The codes and messages are fixed. The caller never learns what the rules say or which rule failed. The rule that failed, and why, is in ES's log.",
	"### Limits",
	"- The signatures protect the rules from everyone who does not hold the owner's keys, except where ES itself is changed. " +
		"The user ES runs as, and root, can replace the ES program, or the whole database with one of another owner or with an older copy of its own. " +
		"The digest of the policy in ES's log and in the decision record, compared with the owner's own record, shows that.",
	"- The rules are as good as the facts. `publisher` is what AGS signed about who published.",
	"- `cpu_mhz` is the `cpu` of the request's `resources`, in MHz as Nomad counts it, or what the runtime profile gives a run whose request leaves it out.",
	"- A time limit is what the request asks for, and a run that reaches it still has up to 20 seconds to finish (section 9). A run on `agent/v1` always has a time limit (section 6, agent runtime profile). " +
		"On `static-script/default` the rules decide whether ES admits a run without one (\"What a rule looks like\" above).",
	"### Guardrails",
	"- There is no other rule language, no evaluator outside ES's process, no rule in a request or in `es.json`, and no reason code or message that the owner or a caller defines.",
	"- Nothing in ES reads the text of a rule except to check and evaluate it.",
	"- A change that lets ES cause a new effect, or give a run more, such as an identity, a device or more disk, adds a question for it here. " +
		"It never comes as a new fact, or a new value of one: a rule that was signed before says nothing about it. " +
		"To a new question that is a no, but a fact that a rule does not look at holds no run back.",
	"- A new fact describes a run and gives it nothing. " +
		"A fact, a type or an action never gets another name, type, unit or meaning once an owner can have signed a rule with it.",
	"- An ES that takes a new version of the policy document, or another algorithm of the owner's keys, still takes the earlier ones, because it verifies every revision from the first at each start.",
	"- A change of the facts changes the schema above and the tests that compare it with the code.",
}

// ownerPolicyProcedures is the operator's section on the owner policy, whole
// and in order.
var ownerPolicyProcedures = []string{
	"### The owner policy",
	"The owner policy says what this ES may run: " +
		"Cedar rules that the owner signs (`.docs/execution_lifecycle/contracts.md`, section 5D, has the facts a rule can use and what each refusal means). " +
		"ES does not start without one, and it runs nothing that no rule permits. `es policy` makes, installs and shows it. " +
		"It holds no private key: the owner signs with a tool of their own.",
	"**The keys.** The owner has two to eight ECDSA P-384 keys of their own, each `everyday` or `spare`. One everyday key signs new rules. " +
		"Two keys together change the keys. " +
		"Have at least three, and keep a spare where a thief or a fire that takes the others does not reach it: with only two, one lost key means that the keys can never change again. " +
		"ES needs only the public halves. Do not keep a private key on ES's host. Whoever has an everyday key can change what ES runs.",
	"A key made with OpenSSL, where its private half is a file:",
	"```bash openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes256 -out desk.key.pem openssl pkey -in desk.key.pem -pubout -out desk.pub.pem ```",
	"A key that never leaves a hardware token is safer. " +
		"ES takes any ECDSA P-384 signature in ASN.1 form over the SHA-384 of the signing input below, however it was made. ES takes no other kind of key yet. " +
		"A policy names the algorithm of each key, so a later ES can take another one beside this.",
	"**The first policy.** `draft` and `signing-input` read only the files they name, so they also run on a machine without an ES, such as the one with the keys.",
	"1. On ES's host, make the installation database (`es state init`, above) and note the installation ID it prints. " +
		"On a host that already has one, `es policy show -config <es.json>` prints the ID.",
	"2. Write the rules. `.examples/config/owner_policy.cedar` is a start. " +
		"ES refuses a rule that names a fact it does not give, or a caller or a package in a form it never gives, but it cannot see a wrong value, or a condition that says something else than you mean. " +
		"Try every rule on runs that it must refuse, and a rule that limits the time also on a run without a time limit, with Cedar's own tools and the schema in section 5D.",
	"3. Make revision 1 and read it, because that file is what you sign:",
	"```bash es policy draft -installation <id> -rules rules.cedar \\ -owner-key everyday:desk:desk.pub.pem \\ -owner-key everyday:laptop:laptop.pub.pem \\ -owner-key spare:safe:safe.pub.pem > policy-1.json ```",
	"It prints the fingerprint of each key. Compare each with the one that the key's own file gives, and write them into your own record:",
	"```bash openssl pkey -pubin -in desk.pub.pem -outform DER | openssl dgst -sha256 ```",
	"4. Every key that the first revision names signs it, in the role `new`. " +
		"A key does not sign the policy file itself, but its signing input, five lines with the digest of that file:",
	"```bash es policy signing-input -policy policy-1.json -role new > policy-1.new openssl dgst -sha384 -sign desk.key.pem -out policy-1.desk.sig policy-1.new ```",
	"5. On ES's host, with ES stopped, as the user ES runs as, install it. " +
		"Give the fingerprint of each key from your record, not from the policy file: nothing else tells ES that these are your keys.",
	"```bash es policy install -config <es.json> -policy policy-1.json \\ -signature new:policy-1.desk.sig \\ -signature new:policy-1.laptop.sig \\ -signature new:policy-1.safe.sig \\ -trust-owner-key sha256:<desk> \\ -trust-owner-key sha256:<laptop> \\ -trust-owner-key sha256:<safe> ```",
	"6. Start ES. Its log names the revision, its digest and the keys on a line that starts with `es policy: ES decides by revision`. " +
		"Compare the revision and the digest with what `es policy install` printed: that line says what ES decides by, and the command only what it stored.",
	"**On a host with an ES from before the owner policy**, install the first policy before you replace that ES. " +
		"A new ES without a policy does not start, but it leaves the database as it was, so until the install an older ES that uses the database can start again:",
	"1. Remove `admission_policy.configured_static_script_literal_deny` from `es.json` if it is there, because the new ES and its commands refuse it. " +
		"The older ES starts without it, and then no longer looks for those texts in scripts.",
	"2. Put the new `es` on the host beside the older one. " +
		"Stop ES, run `es policy show -config <es.json>` with the new one, as the user ES runs as, and start the older ES again. " +
		"The command prints the installation ID.",
	"3. Write the rules, make revision 1 and sign it, as in steps 2 to 4 above.",
	"4. Stop ES, copy the folder that `state.dir` names, and install the policy with the new `es`, as in step 5 above. " +
		"From then on the older ES does not start on this database.",
	"5. Replace the older `es` with the new one, and start it. On a Remote Alpha host `scripts/remote_alpha_deploy_es_binaries.sh` does both.",
	"Where the new ES is already in place and does not start, leave it stopped and go through the same steps, or put the older `es` back first.",
	"These steps are not for an ES from before the installation database (\"state\", above). " +
		"It refuses an `es.json` that has `state`, and it moves only together with AGS and EGS (`.docs/system_overview/remote_supported_host_alpha.md`, \"Remote ES Binary Deployment Surface\", step 3).",
	"**New rules.** Draft the next revision from the newest one, sign it with one everyday key, and install it with ES stopped:",
	"```bash es policy draft -previous policy-1.json -rules rules.cedar > policy-2.json es policy signing-input -policy policy-2.json -role everyday > policy-2.everyday openssl dgst -sha384 -sign desk.key.pem -out policy-2.desk.sig policy-2.everyday es policy install -config <es.json> -policy policy-2.json -signature everyday:policy-2.desk.sig ```",
	"Then start ES and look for the new revision and its digest in its log, as in step 6 above. Until the log names them, ES does not decide by the new rules.",
	"A revision that takes a permission away does not stop a run that ES has already admitted. ES cancels a run only for the caller that submitted it. " +
		"A run of another caller is stopped in Nomad, as in step 5 of `.runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md`. " +
		"To go back to earlier rules, draft them as a new revision.",
	"**A lost or stolen key.** Draft a revision with the keys you want from now on: give `-owner-key` for each of them, and no `-rules`. " +
		"Two different present keys sign it, each in its own role, and each key that is not in the present revision signs it in the role `new`:",
	"```bash es policy draft -previous policy-2.json \\ -owner-key everyday:laptop:laptop.pub.pem \\ -owner-key everyday:desk2:desk2.pub.pem \\ -owner-key spare:safe:safe.pub.pem > policy-3.json es policy signing-input -policy policy-3.json -role everyday > policy-3.everyday es policy signing-input -policy policy-3.json -role spare > policy-3.spare es policy signing-input -policy policy-3.json -role new > policy-3.new ```",
	"When a key was stolen, look at the installed revision as well: `es policy show -config <es.json>` prints it. " +
		"Whoever had the key and could reach ES's host may have installed rules of their own.",
	"**Your record.** Keep the policy file and the signatures of every revision, and the fingerprints of the keys, off ES's host. " +
		"The restore rule above needs them. " +
		"The record also shows whether ES runs what you signed: compare the digest in ES's log with `sha256sum policy-<n>.json`.",
}

// requireDocSection fails unless section is exactly pinned, in order.
func requireDocSection(t *testing.T, label, section string, pinned []string) {
	t.Helper()
	rest := section
	for _, want := range pinned {
		after, found := strings.CutPrefix(rest, want)
		if !found {
			t.Fatalf("%s reads\n%.300s\nwhere the pinned text says\n%s", label, rest, want)
		}
		rest = strings.TrimPrefix(after, " ")
	}
	if rest != "" {
		t.Fatalf("%s goes on with text that is not pinned:\n%.300s", label, rest)
	}
}

func TestTheOwnerPolicyContractIsPinned(t *testing.T) {
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	requireDocSection(t, "section 5D", compactDocSection(t, contracts, "\n## 5D. ", "\n## 6. "), ownerPolicyContract)
	// Its line breaks count too: a comment in Cedar ends with its line.
	if !strings.Contains(contracts, "\n```cedarschema\n"+ownerpolicy.FactsSchema+"```\n") {
		t.Error("section 5D does not print ownerpolicy.FactsSchema as it is: copy it there")
	}
}

func TestTheOwnersProceduresForTheOwnerPolicyArePinned(t *testing.T) {
	requireDocSection(t, "\"The owner policy\"", compactDocSection(t, mustRead(t, ".docs/system_overview/configuration.md"), "\n### The owner policy\n", "\n### Folders that runs reach\n"), ownerPolicyProcedures)
}

// shownRules are the blocks of rules that section 5D shows.
func shownRules(t *testing.T) []string {
	t.Helper()
	var shown []string
	for _, block := range regexp.MustCompile("(?s)\n```cedar\n(.*?)```\n").FindAllStringSubmatch(mustRead(t, ".docs/execution_lifecycle/contracts.md"), -1) {
		shown = append(shown, block[1])
	}
	if len(shown) != 2 {
		t.Fatalf("the contracts show %d blocks of rules, want 2", len(shown))
	}
	return shown
}

// The rules the docs show are rules that ES takes.
func TestTheRulesInTheDocsAndTheExampleAreValid(t *testing.T) {
	shown := shownRules(t)
	for label, text := range map[string]string{"section 5D": shown[0], "section 5D, on the time": shown[1], ".examples/config/owner_policy.cedar": mustRead(t, ".examples/config/owner_policy.cedar")} {
		rules, err := ownerpolicy.LoadRules(text)
		if err != nil {
			t.Errorf("%s: %v", label, err)
		} else if rules.Count() == 0 {
			t.Errorf("%s has no rule", label)
		}
	}
}

// Section 5D says of each "unless" it quotes whether ES takes it, and which
// rules leave out a run without a time limit.
func TestTheRulesInTheDocsDecideAsTheDocsSay(t *testing.T) {
	const alice = "spiffe://execution.internal/user/alice"
	section := compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "\n## 5D. ", "\n## 6. ")
	quoted := func(condition string) string {
		if !strings.Contains(section, "`"+condition+"`") {
			t.Fatalf("section 5D does not quote %s", condition)
		}
		return `@id("quoted") permit (principal, action == ES::Action::"run", resource) ` + condition + `;`
	}
	for condition, want := range map[string]string{
		`unless { context has memory && context.memory > 2048 }`: `context has no "memory"`,
		`unless { resource == ES::Package::"sha256:AB..." }`:     `no package has that id`,
	} {
		if _, err := ownerpolicy.LoadRules(quoted(condition)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", condition, err, want)
		}
	}
	forEach := strings.Replace(quoted(`unless { context has package && context.package.publisher == ES::Caller::"..." }`), "...", alice, 1)
	for actions, want := range map[string]string{
		`action in [ES::Action::"run", ES::Action::"mount"]`: `context.package is there only for mount: write a rule of its own for mount`,
		`action == ES::Action::"mount"`:                      "",
	} {
		rule := strings.Replace(forEach, `action == ES::Action::"run"`, actions, 1)
		if _, err := ownerpolicy.LoadRules(rule); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", rule, err, want)
		}
	}
	if !strings.Contains(section, "`\\u{61}lice` is `alice`") {
		t.Error("section 5D does not show a code for a plain character")
	}
	if _, err := ownerpolicy.LoadRules(`@id("a") permit (principal, action == ES::Action::"run", resource) when { context.runtime_profile == "\u{61}lice" };`); err == nil || !strings.Contains(err.Error(), "writes a character as a code that ES does not take") {
		t.Errorf("a code for a plain character: %v", err)
	}

	shown := shownRules(t)
	for name, test := range map[string]struct {
		rules     string
		unlimited bool
	}{
		"the first rule":                  {shown[0], false},
		"the rule with unless":            {shown[1], false},
		"the rule that forgets the limit": {quoted(`unless { context has timeout_seconds && context.timeout_seconds > 3600 }`), true},
	} {
		rules, err := ownerpolicy.LoadRules(test.rules)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for seconds, want := range map[int]bool{0: test.unlimited, 1: true, 3600: true, 3601: false, 86400: false} {
			run := ownerpolicy.Run{
				Caller:         alice,
				Package:        ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("a", 64), ArtifactType: "static-script", Publisher: "spiffe://execution.internal/service/ci"},
				RuntimeProfile: "static-script/default", CPU: 100, MemoryMB: 2048, TimeoutSeconds: seconds,
			}
			if _, err := rules.PermitRun(run); (err == nil) != want {
				t.Errorf("%s, for %d seconds: %v, want permitted %t", name, seconds, err, want)
			}
		}
	}
}

// Section 5D says that ES cannot see a wrong value, and that one can permit a
// run that was meant to be refused, after "when" as well as after "unless".
// The owner has to try the rules, because nothing else shows such a mistake.
func TestAWrongValueCanPermitAsTheDocsSay(t *testing.T) {
	const ci = "spiffe://execution.internal/service/ci"
	run := ownerpolicy.Run{
		Caller:         "spiffe://execution.internal/user/alice",
		Package:        ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("a", 64), ArtifactType: "static-script", Publisher: ci},
		RuntimeProfile: "static-script/default", CPU: 100, MemoryMB: 2048, TimeoutSeconds: 7200,
	}
	const (
		misspelled = "spiffe://execution.internal/service/cl"
		quoted     = `when { resource.publisher != ES::Caller::"..." }`
	)
	if !strings.Contains(compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "\n## 5D. ", "\n## 6. "), "`"+quoted+"`") {
		t.Errorf("section 5D does not quote %s", quoted)
	}
	other := `ES::Package::"sha256:` + strings.Repeat("b", 64) + `"`
	for name, rule := range map[string]struct{ meant, mistaken string }{
		"a misspelled publisher":               {strings.Replace(quoted, "...", ci, 1), strings.Replace(quoted, "...", misspelled, 1)},
		"a misspelled publisher, after unless": {`unless { resource.publisher == ES::Caller::"` + ci + `" }`, `unless { resource.publisher == ES::Caller::"` + misspelled + `" }`},
		"the digest of another package":        {`when { resource == ` + other + ` }`, `when { resource == ES::Package::"` + run.Package.Digest + `" }`},
		"a limit that is too high": {
			`when { context has timeout_seconds && context.timeout_seconds <= 3600 }`,
			`when { context has timeout_seconds && context.timeout_seconds <= 36000 }`,
		},
	} {
		for condition, want := range map[string]bool{rule.meant: false, rule.mistaken: true} {
			rules, err := ownerpolicy.LoadRules(`@id("a") permit (principal, action == ES::Action::"run", resource) ` + condition + `;`)
			if err != nil {
				t.Errorf("%s, %s: %v", name, condition, err)
			} else if _, err := rules.PermitRun(run); (err == nil) != want {
				t.Errorf("%s, %s: %v, want permitted %t", name, condition, err, want)
			}
		}
	}
}

// Section 5D says that a rule can compare the publisher of a package with the
// caller, and what each way permits.
func TestARuleComparesThePublisherWithTheCallerAsTheDocsSay(t *testing.T) {
	const alice, bob = "spiffe://execution.internal/user/alice", "spiffe://execution.internal/user/bob"
	section := compactDocSection(t, mustRead(t, ".docs/execution_lifecycle/contracts.md"), "\n## 5D. ", "\n## 6. ")
	for condition, own := range map[string]bool{"resource.publisher == principal": true, "resource.publisher != principal": false} {
		if !strings.Contains(section, "`"+condition+"`") {
			t.Errorf("section 5D does not quote %s", condition)
		}
		rules, err := ownerpolicy.LoadRules(`@id("a") permit (principal, action == ES::Action::"run", resource) when { ` + condition + ` };`)
		if err != nil {
			t.Fatalf("%s: %v", condition, err)
		}
		for _, caller := range []string{alice, bob} {
			for _, publisher := range []string{alice, bob} {
				run := ownerpolicy.Run{
					Caller:         caller,
					Package:        ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("a", 64), ArtifactType: "static-script", Publisher: publisher},
					RuntimeProfile: "static-script/default", CPU: 100, MemoryMB: 128,
				}
				if _, err := rules.PermitRun(run); (err == nil) != ((caller == publisher) == own) {
					t.Errorf("%s, a package of %s for %s: %v", condition, publisher, caller, err)
				}
			}
		}
	}
}

// The example's rules permit what their comments say, and nothing beside it.
func TestTheExampleRulesPermitWhatTheySay(t *testing.T) {
	rules, err := ownerpolicy.LoadRules(mustRead(t, ".examples/config/owner_policy.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	const operator = "spiffe://execution.internal/operator/local"
	own := ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("a", 64), ArtifactType: "static-script", Publisher: operator}
	data := own
	data.Digest = "sha256:" + strings.Repeat("b", 64)
	run := ownerpolicy.Run{Caller: operator, Package: own, RuntimeProfile: "static-script/default", CPU: 100, MemoryMB: 128, TimeoutSeconds: 3600}
	changed := func(change func(*ownerpolicy.Run)) ownerpolicy.Run {
		other := run
		change(&other)
		return other
	}
	foreign := data
	foreign.Digest = "sha256:" + strings.Repeat("c", 64)
	foreign.Publisher = "spiffe://execution.internal/service/other"
	for _, test := range []struct {
		name string
		run  ownerpolicy.Run
		want bool
	}{
		{"the operator's run of an hour", run, true},
		{"a longer run", changed(func(r *ownerpolicy.Run) { r.TimeoutSeconds = 3601 }), false},
		{"a run without a time limit", changed(func(r *ownerpolicy.Run) { r.TimeoutSeconds = 0 }), false},
		{"another caller", changed(func(r *ownerpolicy.Run) { r.Caller = foreign.Publisher }), false},
		{"another publisher's package", changed(func(r *ownerpolicy.Run) { r.Package = foreign }), false},
	} {
		if _, err := rules.PermitRun(test.run); (err == nil) != test.want {
			t.Errorf("%s: %v, want permitted %t", test.name, err, test.want)
		}
	}
	for name, err := range map[string]error{
		"the network":               second(rules.PermitNetwork(run, "unrestricted")),
		"a mount of the operator's": second(rules.PermitMount(run, data, "/execution/mounts/data")),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"another lane":                             second(rules.PermitNetwork(run, "other")),
		"another caller's network":                 second(rules.PermitNetwork(changed(func(r *ownerpolicy.Run) { r.Caller = foreign.Publisher }), "unrestricted")),
		"the network of another's package":         second(rules.PermitNetwork(changed(func(r *ownerpolicy.Run) { r.Package = foreign }), "unrestricted")),
		"a mount of another publisher":             second(rules.PermitMount(run, foreign, "/execution/mounts/data")),
		"another caller's mount":                   second(rules.PermitMount(changed(func(r *ownerpolicy.Run) { r.Caller = foreign.Publisher }), data, "/execution/mounts/data")),
		"a mount into another publisher's package": second(rules.PermitMount(changed(func(r *ownerpolicy.Run) { r.Package = foreign }), data, "/execution/mounts/data")),
	} {
		if err == nil {
			t.Errorf("the example permits %s", name)
		}
	}
}

// The example says in a comment how to name another publisher.
func TestTheExampleNamesAnotherPublisherInAFormThatESTakes(t *testing.T) {
	const ci = "spiffe://execution.internal/service/ci"
	condition := `resource.publisher == ES::Caller::"` + ci + `"`
	if !strings.Contains(mustRead(t, ".examples/config/owner_policy.cedar"), "\n// "+condition+"\n") {
		t.Fatalf("the example has no comment line %s", condition)
	}
	rules, err := ownerpolicy.LoadRules(`@id("a") permit (principal, action == ES::Action::"run", resource) when { ` + condition + ` };`)
	if err != nil {
		t.Fatal(err)
	}
	for publisher, want := range map[string]bool{ci: true, "spiffe://execution.internal/service/other": false} {
		run := ownerpolicy.Run{Caller: "spiffe://execution.internal/user/alice", RuntimeProfile: "static-script/default", CPU: 100, MemoryMB: 128,
			Package: ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("a", 64), ArtifactType: "static-script", Publisher: publisher}}
		if _, err := rules.PermitRun(run); (err == nil) != want {
			t.Errorf("a package of %s: %v, want permitted %t", publisher, err, want)
		}
	}
}

func second(_ []string, err error) error { return err }

// TestPolicyLayerDirectionIsRecordedInPlansAndTheDecisionRecord pins the
// conditions in the two places that own them: Workstream D in PLANS.md and the
// Workstream D decision record.
func TestPolicyLayerDirectionIsRecordedInPlansAndTheDecisionRecord(t *testing.T) {
	workstreamD := compactDocSection(t, mustRead(t, "PLANS.md"), "### Workstream D - Policy And Authorization Reset", "### Workstream E - Lookup And Config Indirection Reset")
	assertContainsAll(t, "PLANS Workstream D", workstreamD,
		"- Give ES an admission policy the owner sets: rules in Cedar that the owner signs and ES evaluates itself, and an ES-owned record of its admission decisions. "+
			"Both are implemented (`.docs/execution_lifecycle/contracts.md`, sections 5D and 5C); the conditions, and what stays excluded, are in the Workstream D decision record.",
		"- `es/ownerpolicy/`, `es/controlstate/` and `es/admission/`, for ES's own admission policy",
		"- ES admits a run only under rules the owner signed, and keeps a record of each admission decision.",
	)

	assertContainsAll(t, "Workstream D decision record", workstreamRecord(t, "D"),
		strings.Join(policyLayerRecordBullets, " ")+" - Workstream D checkpoint:",
		"The ES policy layer above belongs to the policy-input seam: what it says is settled, and what its points call open stays open.",
	)

	assertContainsAll(t, "Workstream C decision record", workstreamRecord(t, "C"),
		"- C6 is ES's admission policy, a Workstream C admission extension, not the Workstream D policy-language redesign. "+
			"ES remains the final admission-policy gate for ES-bound executions. "+
			"A client may preflight or render ES policy decisions, but no client is the final ES admission gate. "+
			"IM remains readiness, provenance, and diagnostics only. "+
			"C6 began as ES Admission Policy Layer v0: a policy seam with two built-in content policies that compared text in one file of a script. "+
			"They protected nothing, because other text with the same effect passed, and the owner policy of the Workstream D decision record has replaced them. "+
			"Outside that decision record's conditions C6 must not add OPA/Rego or another rule language, customer regex configuration, customer policy bundles, "+
			"an external policy-decision service, CP prompt/workspace parsing, workspace archive decoding, binary payload inspection, retained bundle scanning, support-bundle scanning, or raw payload disclosure. "+
			"No check of ES searches the text of a script for bad commands. Denials remain redacted.",
	)
}

// TestTheDocsAroundTheOwnerPolicySayWhatItIs pins what the documents outside
// section 5D say about the owner policy.
func TestTheDocsAroundTheOwnerPolicySayWhatItIs(t *testing.T) {
	contracts := mustRead(t, ".docs/execution_lifecycle/contracts.md")
	assertContainsAll(t, "lifecycle contracts C6", compactText(contracts),
		"What ES may run is decided by the owner policy: rules in Cedar that the owner signs and that ES evaluates itself in the shared `:prepare`/`:submit` admission path (section 5D), "+
			"under the conditions of the "+policyLayerRecordLink+". "+
			"It replaced the two content policies of ES Admission Policy Layer v0, which compared text in one file of a script and protected nothing. "+
			"ES records each admission decision (section 5C). Policy denials use the existing redacted ES error envelope with safe reason code and message only.",
		"The owner policy decides who may run which package, with which limits, network and mounts. It does not look at what a package does. Its claim is not universal malware detection,",
		"Grants match exactly. They are fixed checks of ES, which no rule of the owner policy can change or turn off (section 5D).",
	)
	assertContainsAll(t, "Prepare contract", compactDocSection(t, contracts, "\n## 5. Prepare contract\n", "\n## 5A. "),
		"- `:prepare` asks the owner policy of section 5D whether the run may run and, for a run that gets a network, whether it may use it. "+
			"What no rule permits is refused with `403 owner_policy_refused` before any payload read. `:submit` asks again in the same place, and also about each mount.",
		"- `:prepare` then reads the payload of a `static-script` once, through the explicit ARS payload digest carried by the discovery/evidence relationship already cross-checked by admission, and checks its shape (below).",
		"- The payload shape is a fixed check of ES, whatever the owner policy permits. ES reads the archive's structure and that the script is text, and nothing of what the script says. ",
		"- A payload with another shape is refused with `403 payload_invalid` and the fixed message `the artifact's payload is not a static-script ES can run: publish a tar.gz of at most 256 KiB and 64 entries, with one text file named entrypoint of at most 64 KiB`. ES's log names what was wrong.",
	)
	for section, name := range map[string]string{"\n## 5. Prepare contract\n": "\n## 5A. ", "\n## 6. Submit contract\n": "\n## 7. "} {
		assertContainsAll(t, "error table of"+section, compactDocSection(t, contracts, section, name),
			"| No rule of the owner policy permits the run, its network or one of its mounts (section 5D) | `403` | `owner_policy_refused` | "+
				"| A rule of the owner policy failed on the request (section 5D) | `403` | `owner_policy_rule_failed` | "+
				"| The payload is not a `static-script` ES can run | `403` | `payload_invalid` |",
		)
	}
	assertContainsAll(t, "Submit contract", compactDocSection(t, contracts, "\n## 6. Submit contract\n", "\n## 7. "),
		"- Submit asks the owner policy the same questions as `:prepare`, in the same path, and asks it once more for each mount (section 5D). It cannot bypass a policy that `:prepare` would deny.",
	)
	assertContainsAll(t, "failure matrix", compactDocSection(t, contracts, "\n## 13. ", "\n## 14. "),
		"| No rule of the owner policy permits the run, its network or one of its mounts | `:prepare`, `:submit` | `403` | JSON | `owner_policy_refused` | "+
			"| A rule of the owner policy failed on the request | `:prepare`, `:submit` | `403` | JSON | `owner_policy_rule_failed` | "+
			"| The payload is not a `static-script` ES can run | `:prepare`, `:submit` | `403` | JSON | `payload_invalid` |",
	)

	model := compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md"))
	assertContainsAll(t, "ES admission model", model,
		"- C6 is ES's admission policy, a Workstream C admission extension, not the Workstream D policy-language redesign. ES owns final admission policy for ES-bound executions. "+
			"A client may preflight or render ES policy decisions, but no client is the final ES admission gate. IM remains readiness, provenance, and diagnostics only.",
		"- What ES may run is decided by the owner policy (`.docs/execution_lifecycle/contracts.md`, section 5D): rules in the Cedar language that the owner signs, that ES verifies each time it starts and that ES evaluates itself in the shared `:prepare`/`:submit` admission path. "+
			"ES asks one question for each effect a run would have: that it runs, that it uses the network, and each artifact it mounts. "+
			"What no rule permits is refused with `owner_policy_refused`, and a rule that fails refuses the whole request with `owner_policy_rule_failed`. "+
			"The rules decide by the authenticated caller, the verified evidence of the package, the runtime profile, the limits, the egress lane and the mount's target path, and by nothing in the package itself.",
		"- ES's fixed checks stay in Go, and no rule changes one or turns one off. Section 5D lists them.",
		"- The policy claim is only that ES runs what the owner's rules permit. It is not universal malware detection,",
		"- The owner policy replaced ES Admission Policy Layer v0. That layer had two policies that compared text in one file of a script. Both are gone, because other text with the same effect passed them, so they protected nothing. "+
			"ES refuses to start with their old setting, `admission_policy.configured_static_script_literal_deny`.",
		"- `:prepare` and `:submit` read the payload of a `static-script` once, after the owner policy has permitted the run, and check its shape.",
		"The check reads the archive's structure and that the script is text. It is not CP prompt parsing, CP workspace parsing, a package-grammar redesign, arbitrary binary inspection, or recursive workspace archive decoding, and it says nothing about what the script does.",
		"| ES owner policy | `bounded slice rule` | ES evaluates the owner's signed Cedar rules in its own process during the shared `:prepare`/`:submit` admission path ([contracts](contracts.md), section 5D). "+
			"The public API keeps the current redacted error envelope and never says what a rule says. "+
			"ES adds no evaluator injection, CP-supplied or request-supplied rules, rules in `es.json`, or external policy service. |",
		"decides the workload grants, asks the owner policy, reads a `static-script` payload through the explicit ARS payload digest already cross-checked by admission to check its shape, and returns bounded preflight success only. "+
			"The owner policy is not asked about mounts here, only on submit. It still creates no run object, staging root, scheduler handoff, or proto-execution state.",
		"Submit cannot bypass the admission policy path used by prepare, and asks the owner policy about each mount as well. Policy denial occurs before payload staging or Nomad submission.",
		"| Long-term ES admission policy model | `reopened seam` | The three additions that the "+policyLayerRecordLink+" accepts are implemented: Cedar rules that ES evaluates itself and that the owner signs ([contracts](contracts.md), section 5D), "+
			"and an ES-owned record of each admission decision (section 5C). "+
			"What that decision record leaves open stays open, and so do customer policy distribution, EGS policy redesign and the audit model. An external policy service stays excluded. |",
		"- Do not let the owner policy become another rule language, regex, glob or shell-expression configuration, evaluator injection, customer policy bundles, request-supplied rules, CP-defined ES policy, an external policy decision service, "+
			"user-defined reason codes, or user-defined API messages. "+
			"Do not let ES use a rule whose signature it has not verified, take a `forbid` for a safety check that belongs in Go, or go on after a rule failed.",
		"- What an entry of the record of ES's admission decisions says has no part in them ([contracts](contracts.md), section 5C). Do not let ES decide anything by what an entry says, and do not add to the record what a run did.",
		"- Do not let ES cause a new effect without a question to the owner policy for it.",
		"Do not count a script as checked because ES admitted it.",
		"- Do not bring back a check that searches a script's text for bad commands: other text with the same effect passes it.",
	)

	assertContainsAll(t, "implementation", compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md")),
		"| `es/admission/owner_policy.go` | Opening the owner policy at start, and asking its rules about a run, its network and each of its mounts (`contracts.md`, section 5D). "+
			"The document, the signatures and the evaluation are in `es/ownerpolicy`, and its storage and floor in `es/controlstate` | "+
			"Rule text or rule ids in a public answer, rules from a request or from `es.json`, an evaluator outside ES's process | "+
			"ES decides what may run by what the owner signed, and by nothing a caller or another service can supply |",
		"| `es/admission/static_script_payload.go` | The one read of a `static-script` payload and the check of its shape | Judging what the script does, CP prompt/workspace parsing | The bytes that were checked are the bytes that run |",
		"9. Ask the owner policy, in the same shared admission helper used by `Prepare` and `Submit`, whether the run may run and, for a run that gets a network, whether it may use it through the lane of step 8 (contracts section 5D). "+
			"A run it does not permit fetches no payload. "+
			"Then read the payload of a `static-script` through the explicit payload digest already discovered through ARS and cross-checked against aggregate evidence, from bytes that hash to that digest, and check its shape.",
		"- the payload of a `static-script` from ARS, to check its shape - the owner policy as `NewService` read and verified it when ES started, not the database again",
	)

	assertContainsAll(t, "system contracts", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"- ES owns final admission policy for ES-bound executions. What ES may run is decided by the owner policy, rules in Cedar that the owner signs and that ES evaluates itself in the shared `:prepare`/`:submit` admission path (`.docs/execution_lifecycle/contracts.md`, section 5D), "+
			"under the conditions of the "+policyLayerRecordLink+". ES keeps a record of each admission decision (section 5C there). "+
			"This is not a policy-language redesign, OPA/Rego surface, customer regex configuration, customer policy-bundle system or external policy service, and ES decides nothing by what a recorded decision says.",
		"- `:prepare` asks the owner policy before success, and then reads the payload of a `static-script` through the explicit ARS payload digest already discovered and cross-checked by ES admission, to check its shape.",
		"- `:submit` asks the owner policy the same questions as `:prepare`, and one more for each mount; policy denial happens before run ID creation, payload staging, and Nomad submission.",
		"- The long-term ES admission policy model is explicitly reopened in `PLANS.md` (Workstream D). ## 8. EGS Policy Contract",
		"- The ES request model, payload-resolution path, and scheduler handoff shape. - The long-term ES admission policy model. - The EGS runtime-trust form",
	)

	assertContainsAll(t, "system boundaries", compactText(mustRead(t, ".docs/system_overview/boundaries.md")),
		"- The owner policy is ES-owned final admission policy for ES-bound executions: Cedar rules that the owner signs and ES evaluates itself (`.docs/execution_lifecycle/contracts.md`, section 5D), under the conditions of the "+policyLayerRecordLink+". "+
			"It is local to ES admission and does not make a client the final ES gate, make IM policy/run/runtime authority, or import OPA/Rego, customer regex config, customer policy bundles or an external policy service into ES. "+
			"The owner's private keys stay with the owner: no service holds one, and only the owner's signature brings a rule into ES. "+
			"The record of each admission decision (section 5C there) is evidence, and ES decides nothing by what it says.",
		"- The long-term ES request model and package-resolution shape - The long-term ES admission policy model - The current division",
		"- ES admission surface and runtime package boundary, including prepare/submit partitioning, the admission policy model and package-resolution assumptions",
	)

	assertContainsAll(t, "artifact storage", compactText(mustRead(t, ".docs/system_overview/artifact_publication_storage.md")),
		"- `:prepare` reads the bounded payload of a `static-script`, after the owner policy has permitted the run, to check its shape (`.docs/execution_lifecycle/contracts.md`, section 5). "+
			"That read follows the designed ARS discovery output and explicit evidence/payload relationship; it does not treat `artifact_digest` as a payload locator and does not promote descriptor, manifest, index, or support tuples into ES public grammar.",
		"`:prepare` also reads a `static-script` payload through that explicit payload reference, to check its shape. ES must not use `artifact_digest` as a payload locator by hidden equality.",
	)

	mvp := mustRead(t, ".docs/mvp.md")
	assertContainsAll(t, "MVP non-claims", compactDocSection(t, mvp, "The current MVP does not claim:", "## Surface classes"),
		"- the owner policy, or anything else ES checks before a run, as universal malware detection, complete command sandboxing, proof that all destructive behavior is impossible,",
		"- that a run the owner policy permits is harmless: the rules see who asks, whose package it is, its limits, network and mounts, and not what is in the package",
		"- the owner policy as a policy service for others, evaluator injection hook, OPA/Rego, regex engine, customer policy bundles, external evaluator service, CP-defined ES policy input, request-supplied rules, user-defined reason codes, or user-defined API messages",
		"- the record of ES's admission decisions as proof to anyone but the owner: the user ES runs as, and root, can write a new one, "+
			"which only a hash kept elsewhere can show ([contracts](execution_lifecycle/contracts.md), section 5C)",
	)
	assertContainsAll(t, "MVP owner policy row", compactText(mvp),
		"| ES owner policy | `stable contract` | ES remains the final admission-policy gate for ES-bound executions, and runs only what a rule of the owner policy permits: Cedar rules that the owner signs with their own keys, and that ES verifies when it starts and evaluates itself. "+
			"A rule can only permit, a rule that fails refuses the request, and ES's fixed checks stay in Go, where no rule reaches them. Denials are redacted. "+
			"A client may preflight or render ES decisions, but no client becomes the final ES gate; IM remains readiness/provenance/diagnostics only. "+
			"This is not OPA/Rego, regex policy config, a customer policy bundle path, an external evaluator service, CP-defined ES policy input, or a request-supplied rule path. |",
	)

	configuration := compactText(mustRead(t, ".docs/system_overview/configuration.md"))
	assertContainsAll(t, "configuration", configuration,
		"- no field for the owner policy: it is in the installation database, and ES does not start without one (see \"The owner policy\" below)",
		"- `admission_policy.configured_static_script_literal_deny` is retired, and ES refuses to start with it: remove it from the config. It compared text in one file of a script and protected nothing. What ES may run is decided by the owner policy (below)",
	)
	assertContainsAll(t, "example configs", compactText(mustRead(t, ".examples/config/README.md")),
		"`owner_policy.cedar` is a start for the rules of the owner policy, which says what an ES may run. It is a template too: no config names it, and it does nothing until the owner has changed it, signed it and installed it with `es policy` (`.docs/system_overview/configuration.md`, \"The owner policy\"). "+
			"A client may receive and render ES admission outcomes, but it does not define, configure, or supply rules.",
	)
	assertContainsAll(t, "observability", compactText(mustRead(t, ".docs/system_overview/observability.md")),
		"ES logs two more plain lines outside this event model, about the owner policy (`.docs/execution_lifecycle/contracts.md`, section 5D): when it starts, `es policy: ES decides by revision <n> of the owner policy, digest <digest>, <count> rules, owner keys: <keys>`, "+
			"and when a rule failed on a request, `es policy: refused a run: <the id of each rule that failed, and why>`. "+
			"The first is what the owner compares with their own record. Neither holds the text of a rule.",
	)
}

// ownerPolicyMentions is what the documents say in passing about the owner
// policy and the payload check, by document.
var ownerPolicyMentions = map[string][]string{
	"README.md": {
		"ES then asks the owner's own rules, which the owner has signed, whether this caller may run this package with these limits, network access and mounts. What no rule permits is refused. " +
			"`prepare` runs these checks on the requested package without starting anything; `submit` runs them and then hands the run off.",
	},
	".docs/execution_lifecycle/contracts.md": {
		"C6 is ES's admission policy.",
		"It is not CP prompt parsing, CP workspace parsing, CP package grammar, decoded workspace archive inspection, binary payload inspection, retained bundle scanning, support-bundle scanning, raw log scanning, model-output scanning, or generated-artifact scanning, and a script that passes has not been found safe.",
		"- For a `static-script` payload, ES requires one effective regular top-level `entrypoint` after trimming pathname whitespace and cleaning slash-separated tar paths.",
		"An ambiguous or malformed archive fails with `payload_invalid` before Submit run assignment, materialization, or provider registration. " +
			"The check has the 256 KiB compressed payload, 64 KiB entrypoint text and 64 tar-entry limits, and limits the whole decoded tar stream, including headers, skipped bodies and trailing bytes, to 16 MiB.",
		"the old GNU sparse type and any effective header carrying a `GNU.sparse.*` PAX record reject before body reading or runtime destination creation, including recognized 0.",
		"The 16 MiB decoded-stream budget of the check counts physical gzip-emitted tar bytes, not logical sparse holes, so ES does not read those holes.",
		"- Policy denial responses must not expose the text or the ids of the owner's rules, raw payload text, prompts, workspaces, model outputs, logs, retained bundles, support bundles, credentials, environment values, DB contents, local process records, cert/key/TLS/SPIFFE/Vault/WebAuthn/passkey/API-key material, or generated artifact contents.",
		"| The payload is unavailable or does not match its signed digest (section 5A) | `503` | `payload_unavailable` |",
		"Strict JSON decoding, Vault configuration resolution, the payload shape check, mount archive parsing, and primary payload staging all consume that buffer.",
		"unique, at most 64 bytes, starting and ending with an ASCII letter or digit, and containing only ASCII letters, digits, dot, underscore and hyphen;",
		"Otherwise the grants admit the run with its effective identity and lane, and ES asks the owner policy (section 5D).",
		"| `static-script` payload | 256 KiB | response bytes before the archive's shape is checked |",
		"256 KiB for the request body, each dependency JSON body and `static-script` payload; 32 MiB for primary Submit payload; 8 MiB per governed mount and 32 MiB aggregate compressed transport; 8 MiB per mount and 32 MiB aggregate extracted regular-file bodies; 16 MiB per mount and 64 MiB aggregate for the complete decompressed tar stream, including headers and trailing bytes; 32 MiB for a stable no-follow runtime-support file; 256 KiB each for normalized Vault and system CA input; 524,289 bytes for the combined bundle.",
	},
	".docs/execution_lifecycle/es_execution_admission_model.md": {
		"- The `static-script` payload check requires exactly one effective regular top-level `entrypoint` after trimming pathname whitespace and cleaning slash-separated tar paths.",
		"Rejection follows Go tar `Next` metadata parsing but precedes logical body reading and runtime file creation. " +
			"The 16 MiB budget of the payload check counts gzip-emitted tar bytes, not tar.",
		"There ES evaluates only the rules that it reads from the document the view holds, with the same code as ordinary admission, and neither path takes another evaluator.",
		"The nil-default `asked` test hook sees a copy of the run just before ES asks the rules of the owner policy about it; it cannot change inputs or a decision and has no non-test configuration caller.",
		"observation of the run that the rules are asked about,",
		"- Do not let the owner policy claim universal malware detection, complete command sandboxing, endpoint security, independent audit, public/demo readiness, runtime identity/Vault proof, IM support-bundle proof, or Control Plane prompt/workspace semantics.",
		"- Do not include raw payload text in API responses, logs, docs, test names, test failure helpers, reports, traces, retained bundles, support bundles, or generated artifacts.",
	},
	".docs/execution_lifecycle/implementation.md": {
		"- `Prepare` reads bounded payload bytes only through the explicit ARS payload digest carried by the already validated discovery/evidence relationship; it does not treat `artifact_digest` as a payload locator.",
		"The implementation must not log or return raw payload text, CP prompt/workspace material, model output, logs, retained bundles, support bundles, credentials, environment values, DB contents, process records, or cert/key/TLS/SPIFFE/Vault/WebAuthn/passkey/API-key material.",
		"Continue the shared path, including the owner policy, and retain the exact workload-zone Vault config reference that selected the successfully fetched config and auth plan.",
		"The payload of a `static-script` is limited to 256 KiB, the primary Submit payload to 32 MiB, and mount transport is 8 MiB per mount/32 MiB aggregate.",
	},
	".docs/execution_lifecycle/reliable_submit_operational_handoff.md": {
		"* is the normalized trust model, the sequence of the v2 trust model that carried it, the provenance verifier (algorithm, key ID, public key) and the owner policy (`.docs/execution_lifecycle/contracts.md`, section 5D) a process would use to admit, and the release of the ES build it runs.",
		"- **Admission digest** is SHA-256 over the label `ESOHADM4` followed by length-framed fields: the sequenced trust bytes (the v2 trust model's canonical bytes without its nonce, `.docs/system_overview/contracts.md` section 8), the verifier algorithm, key ID and public key, the document of the owner policy, and last the release.",
		"run bounded local evidence verification, the trust check, the payload's shape check and the owner policy's rules, then sample the view, latches, deadline and identity again before positive return.",
		"A retry after a changed owner policy, artifact revocation or signer revocation is refused at its first remaining cut, after a committed run assignment or intent, without advancing or disclosing the claim.",
		"An eligible retained cut observes the run that the owner policy is asked about: the caller of the delivery, the artifact and its publisher from the authenticated evidence, and the profile and limits of the bound plan.",
		"The existing per-instance `operationalAdmissionProofHooks` may carry one nil-default `asked` callback for inert test observation. " +
			"It receives a copy of the run that the owner policy is about to be asked about.",
		"Of two more, `evaluated` observes the answer and `stricter` can only turn a yes into a no.",
		"The exact call/read and configuration sites are maintained by typed inventories; ordinary admission and the private writer ask the owner policy with the same code.",
		"It is not the owner policy, which the installation database holds (`.docs/execution_lifecycle/contracts.md`, section 5D) and which the owner changes by signing a revision.",
	},
	".docs/standing_rules/execution_admission_and_custody.md": {
		"* `:prepare` and `:submit` request bodies, dependency JSON and `static-script` payloads are each limited to 256 KiB; primary Submit payload to 32 MiB, the most ARS stores as one blob; per-mount compressed transport and extracted regular-file bodies to 8 MiB, with 32 MiB aggregate limits for each; complete decompressed tar streams to 16 MiB per mount and 64 MiB aggregate, including headers and trailing bytes; all mounts together to 4,096 files and folders, and each path in a mount archive to 64 names of at most 255 bytes; runtime support to one stable no-follow regular file of at most 32 MiB; normalized Vault and selected system CA inputs to 256 KiB each, with a combined bundle limit of 524,289 bytes.",
	},
	".docs/standing_rules/workstream_decisions.md": {
		"ES admission composition remains limited to caller auth/allowlist plus ARS discovery/evidence/payload refs, narrow `internal/contracts/evidence` execution claims, EGS runtime-trust output, the configured workload-zone Vault runtime-config reference/blob, and the owner policy.",
	},
	".docs/system_overview/configuration.md": {
		"The setup also names each caller of ES's config in the rules of the owner policy that it signs.",
	},
	".docs/system_overview/go_toolchain_baseline.md": {
		"`github.com/cedar-policy/cedar-go v1.9.5` evaluates the rules of the owner policy (`.docs/execution_lifecycle/contracts.md`, section 5D), and brings `github.com/go-json-experiment/json` with it. " +
			"Only `es/ownerpolicy` imports it. " +
			"ES decides by its answers, so an update of it is a change of ES's admission: the continuous integration runs its own tests, with Cedar's shared conformance corpus, against the version `go.mod` names.",
	},
	".runbooks/system/Governed Execution ES Remote Alpha User Identity.md": {
		"**What the caller may run.** ES runs nothing that no rule of the owner policy permits, and `allow` changes no rule. " +
			"The owner signs a revision with a rule that permits `spiffe://execution.internal/user/<name>` to run what it needs, and a rule for the network and for mounts if its runs use them, and installs it ([configuration.md](../../.docs/system_overview/configuration.md), ES, \"The owner policy\"). " +
			"Until ES has started with that revision, it refuses each run of this caller with `403 owner_policy_refused`. `revoke` changes no rule either. " +
			"A rule for a revoked name permits nothing, because nobody can call ES by that name again; drop it with your next revision.",
		"- **Network for user callers.** ES gives a run network access only through an owner rule in `admission_policy.workload_grants` that names both its publisher and the ES caller that submits it, so a `user/<name>` caller has no network access until the box owner adds a rule naming it (\"Network access\" in step 6), and a rule of the owner policy must permit the run and its network as well (\"What the caller may run\" in step 6).",
		"- **2026-12-23:** step 6 says that the owner policy must permit what a `user/<name>` caller runs, and that neither `allow` nor `revoke` changes it. " +
			"No command of the runbook changed, and none was run for this.",
	},
	".runbooks/system/Governed Execution ES System Bring-Up.md": {
		"ES runs only what the owner policy permits, and does not start without one. " +
			"The owner policy is a list of rules that the owner signs with their own keys. [configuration.md](../../.docs/system_overview/configuration.md), ES, \"The owner policy\", explains it, and says how to keep the keys and how to replace one. " +
			"The commands below make three keys as files, sign the first policy and install it. " +
			"Run the ones that use a private key on the machine that keeps the keys, not on ES's host: there, `draft` and `signing-input` need only the files they name. " +
			"Before `draft`, copy the template to `rules.cedar` and change it to the callers and publishers that this ES is for. " +
			"`openssl` asks you for a passphrase for each key: " +
			"```bash mkdir -m 0700 /abs/path/owner cp .examples/config/owner_policy.cedar /abs/path/owner/rules.cedar cd /abs/path/owner for key in desk laptop safe; do openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes256 -out \"$key.key.pem\" openssl pkey -in \"$key.key.pem\" -pubout -out \"$key.pub.pem\" done /abs/path/es policy draft -installation <id> -rules rules.cedar -owner-key everyday:desk:desk.pub.pem -owner-key everyday:laptop:laptop.pub.pem -owner-key spare:safe:safe.pub.pem > policy-1.json /abs/path/es policy signing-input -policy policy-1.json -role new > policy-1.new for key in desk laptop safe; do openssl dgst -sha384 -sign \"$key.key.pem\" -out \"policy-1.$key.sig\" policy-1.new done ``` `/abs/path/es` is ES's program: " +
			"`go build -o /abs/path/es ./cmd/es` in the checkout makes it. `draft` prints the revision, its digest and the fingerprint of each key. " +
			"Read `policy-1.json`, and write the digest and the fingerprints into your own record. " +
			"Then copy `policy-1.json` and the three `.sig` files to ES's host, and install the policy there as the account that runs ES, with the fingerprints from your record: " +
			"```bash go run ./cmd/es policy install -config \"${ES_CONFIG}\" -policy policy-1.json -signature new:policy-1.desk.sig -signature new:policy-1.laptop.sig -signature new:policy-1.safe.sig -trust-owner-key sha256:<desk> -trust-owner-key sha256:<laptop> -trust-owner-key sha256:<safe> ``` Expect `es policy install: installed revision 1 of the owner policy of installation <id>, digest sha256:<digest>, owner keys: <keys>, in <state.dir>; start ES to put it in force, and check that its log names this revision and digest; keep the policy file, its signatures and the number 1 in your record off this host`. " +
			"After ES starts, `es.log` holds `es policy: ES decides by revision 1 of the owner policy, digest sha256:<digest>`, with the digest from your record.",
		"An ES that is upgraded to one with an owner policy does not start before you have installed one, " +
			"and until then it leaves the database as it was, so an older ES that uses the database can start again. " +
			"The first `es policy install` changes the format of a database made before it, and the older ES then refuses the database: " +
			"if you may go back, stop ES and copy the folder before you install. " +
			"`go run ./cmd/es policy show -config \"${ES_CONFIG}\"` prints the installation ID for `draft`. " +
			"The upgraded ES also refuses to start while `es.json` still has `admission_policy.configured_static_script_literal_deny`: remove that. " +
			"[configuration.md](../../.docs/system_overview/configuration.md), ES, \"The owner policy\", has the order of the steps on such a host.",
		"- **2026-12-31:** step 1 uses the new names of ES's commands: `es state init` takes `-highest-egs-revision`, `es policy signing-input` prints what the owner's keys sign, and `es decisions export` prints the record of admission decisions. The owner's keys are ECDSA P-384 and sign over the SHA-384, and the policy file names the algorithm of each. " +
			"The commands from `es state init` to `es decisions export` were run by hand on 2026-12-31 against a new installation database, with ES's program in place of `go run` and the passphrases given by a script, without starting ES; step 1 was not run end to end. " +
			"Step 1 also says which older ES can start again until the first policy is installed: one that uses the database. No command changed for that.",
		"- **2026-12-24:** step 1 says that an upgraded ES without an owner policy leaves the installation database as it was, " +
			"and that the first `es policy install` changes its format, so the copy of the folder is made before the install. No command changed.",
		"- **2026-12-23:** step 1 makes the owner policy: three keys, the first policy, its signatures and `es policy install`, which ES needs before it starts, and says what an upgraded ES needs; the policy row names the refusals of the owner policy and of a payload with a wrong shape, in place of the two content policies, which are gone. " +
			"The commands from the keys to `es policy show` were run by hand on 2026-12-23 against a new installation database, without starting ES; step 1 was not run end to end.",
	},
}

// TestWhatTheDocsMentionAboutTheOwnerPolicyIsPinned pins the sentences,
// table rows and runbook steps around the ones above.
func TestWhatTheDocsMentionAboutTheOwnerPolicyIsPinned(t *testing.T) {
	for path, mentions := range ownerPolicyMentions {
		assertContainsAll(t, path, compactText(mustRead(t, path)), mentions...)
	}
}

// TestThePolicyNonClaimsAreDocumented pins what no document may claim for ES's
// admission policy.
func TestThePolicyNonClaimsAreDocumented(t *testing.T) {
	model := compactText(mustRead(t, ".docs/execution_lifecycle/es_execution_admission_model.md"))
	contracts := compactText(mustRead(t, ".docs/execution_lifecycle/contracts.md"))
	mvp := compactDocSection(t, mustRead(t, ".docs/mvp.md"), "The current MVP does not claim:", "## Surface classes")
	for label, text := range map[string]string{"ES admission model": model, "lifecycle contracts": contracts, "MVP": mvp} {
		assertContainsAll(t, label+" non-claims", text,
			"universal malware detection, complete command sandboxing, proof that all destructive behavior is impossible, production endpoint security proof, runtime identity or Vault proof, IM support-bundle proof, public/demo readiness proof, "+
				"independent audit proof, cancel/failure/intervention proof, CP-owned final ES policy, IM-owned policy authority, or semantic understanding of all Control Plane prompts, workspaces, scripts, retained bundles, logs, model outputs, or generated artifacts",
		)
	}
}

// TestNoDocumentStillNamesWhatIsGone refuses the names of what ES Admission
// Policy Layer v0 had, and the first names of ES's commands, outside the
// history of a runbook: a reader must not configure or expect a check, or type a
// command, that is gone.
func TestNoDocumentStillNamesWhatIsGone(t *testing.T) {
	retired := regexp.MustCompile(`selected-destructive-shell-command|configured-static-script-literal-deny|destructive_shell_command_denied|configured_static_script_content_denied|admission_policy_input_unavailable|static_script_payload_text|configured_literal_policy_demo|AdmissionPolicyEvaluator|admissionPolicySet|RequiredInputClasses|contextObserved|` +
		`es state (restore|decisions|trim-decisions)|es policy statement|es policy draft -after|-(trust|policy)-floor\b`)
	if got := retired.FindAllString("`es state restore -policy-floor 1`, `es policy draft -after x`", -1); len(got) != 3 {
		t.Fatalf("control: found %q", got)
	}
	dated := regexp.MustCompile(`(?m)^- \*\*\d{4}-\d{2}-\d{2}:\*\*.*$`)
	// One tool also works for an ES from before the owner policy, which has the
	// first names.
	const wayBack, olderCommand = "scripts/internal/remote_alpha_upgrade_es.py", `return ["state", "restore", "-config", config, "-trust-floor", egs]`
	if got := strings.Count(mustRead(t, wayBack), olderCommand); got != 1 {
		t.Fatalf("%s has the command of an older ES %d times, want once", wayBack, got)
	}
	checked := 0
	for _, root := range []string{"PLANS.md", "README.md", "AGENTS.md", ".docs", ".runbooks", ".examples", "scripts"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") {
				return err
			}
			checked++
			if found := retired.FindString(compactText(strings.ReplaceAll(dated.ReplaceAllString(mustRead(t, path), ""), olderCommand, ""))); found != "" {
				t.Errorf("%s still names %s, which ES no longer has", path, found)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 50 {
		t.Fatalf("read %d files", checked)
	}
}

// TestAdmissionDecisionRecordIsNoLifecycleStoreAndNoClaim pins the two rules
// the record of admission decisions must not weaken: the ban on a
// broad ES lifecycle store, and reliable submit's rule that a stored claim,
// and nothing else ES keeps, answers a resent delivery.
func TestAdmissionDecisionRecordIsNoLifecycleStoreAndNoClaim(t *testing.T) {
	assertContainsAll(t, "admission and custody standing rules", compactText(mustRead(t, standingAdmissionRulesPath)),
		"and the prohibition on a broad ES lifecycle store. "+
			"The record of ES's admission decisions that the "+policyLayerRecordLinkFromStandingRules+" accepts is not such a store: "+
			"it says what ES decided, not what a run did (`.docs/execution_lifecycle/contracts.md`, section 5C).",
	)
	assertContainsAll(t, "submit and recovery section 18", compactText(mustRead(t, ".docs/execution_lifecycle/submit_idempotency_correlation_and_recovery.md")),
		"A refusal that stores nothing speaks for that delivery only.",
		"waits for every answer before it uses a new key. "+
			"\"Stored\" here means stored as a claim. "+
			"The record of admission decisions ([contracts](contracts.md), section 5C) holds no claim, and ES judges no delivery by it. "+
			"The change that wires the keyed path stores an entry there for each delivery that ES admits or refuses, not for one that a stored claim answers.",
	)
	assertContainsAll(t, "persistence ADR", compactText(mustRead(t, ".docs/execution_lifecycle/reliable_submit_persistence_and_concurrency.md")),
		"no Allow bit, permit or per-claim verdict is stored",
		"neither a read-only observation nor a historical Allow bit confers a sender",
	)
}
