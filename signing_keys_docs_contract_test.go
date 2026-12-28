package executionsubstrate_test

import "testing"

// TestSigningKeysInTheStoreAreDocumented holds what the pages promise, refuse
// and limit about the signing keys of AGS and EGS, whose private halves only
// the secret store has.
func TestSigningKeysInTheStoreAreDocumented(t *testing.T) {
	t.Parallel()
	const configuration, contracts = ".docs/system_overview/configuration.md", ".docs/system_overview/contracts.md"
	for _, section := range []struct {
		page, from, to string
		sentences      []string
	}{
		{configuration, "### Paths a service trusts", "## Workload-Zone Vault Runtime Config", []string{
			"AGS and EGS refuse a config that other users can read (see \"Signing keys\"), and other users can neither read nor write the key file of a `secret_store` group.",
		}},
		{configuration, "## AGS", "## EGS", []string{
			"- the secret store, with the Ed25519 key that `signer.key_name` names",
			"- `signer.public_key_hex` must be the public key ES verifies with, and `signer.key_id` the signer key ID EGS allows",
			"- AGS starts only once the store has signed with the key and the signature verifies under `signer.public_key_hex`",
		}},
		{configuration, "## EGS", "## Signing keys", []string{
			"- the secret store, with the Ed25519 key that `signer.key_name` names. EGS signs the trust model for every request that carries a nonce, and ES makes one for every admission, so while the store is unavailable ES admits nothing",
			"- EGS starts only once the store has signed with the key and the signature verifies under `signer.public_key_hex`",
		}},
		{configuration, "## Signing keys", "## Callers the repository's configs allow", []string{
			"Whoever can sign with the AGS key can publish as any publisher, and whoever can sign with the EGS key can allow any signer, so ES's publisher checks, including workload grants that name the signer, hold only while nobody else can use those keys.",
			"- Each host has its own AGS key and its own EGS key. They are made inside the host's secret store and do not leave it: AGS and EGS send what they sign to the store and get a signature back ([secret_store.md](secret_store.md)). No configuration file holds a private key.",
			"A signature that does not verify under it is not used, so a wrong name or a wrong public key stops the service at its start.",
			"- `scripts/vault_setup.sh` makes the keys and writes the name and the public half of each into `/etc/execution-substrate/secret-store/ags.json` and `egs.json`, beside the `secret_store` group that the service needs.",
			"It is a name: ES verifies with the key itself.",
			"make it from the role, `ags` or `egs`, a hyphen, and the first 16 hex digits of the SHA-256 of the public key, so a new key gets a new key ID.",
			"Its `configure --new-signing-key` makes the next key of a service, which changes nothing until the service's configuration names it.",
			"- Whoever writes the config of AGS or EGS chooses the key and the store, so it is mode 0600 for supported-local, and `root:<service group>` mode 0640 for the Remote Alpha services. AGS and EGS refuse at startup a config that other users can read or write, that its group can write, or that is not a regular file.",
			"moves AGS and EGS of the Remote Alpha box to their newest keys in the store and points EGS and ES at them, with a backup and a rollback",
			"It also moves a host whose private keys are still in `ags.json` and `egs.json` to the store, and with `--new-store` a host whose store is a new one with other keys.",
		}},
		{contracts, "## 3B. Known Signing Key Contract", "## 3C. Secret Store Contract", []string{
			"- `scripts/vault_setup.sh` makes each host's own AGS and EGS keys inside the host's secret store, and `scripts/72_supported_local_setup.sh` does the same for every supported-local install (`configuration.md`, \"Signing keys\").",
			"or that is not a regular file, since whoever writes it chooses the key: the check is on the opened file.",
			"- AGS and EGS check `signer.public_key_hex`, and use no signature that does not verify under it (`secret_store.md`, section 3), so neither can sign with a known key.",
			"and there is no value for a private one (`private_key_hex`), so no configuration it ships or a script writes can give a real",
		}},
		{contracts, "- Signing-key rotation:", "", []string{
			"AGS and EGS name one key of the secret store each in their configuration files, so moving to another key is a configuration change and a restart (section 3B).",
		}},
		{".docs/system_overview/remote_supported_host_alpha.md", "## Remote Signing Key Rotation", "After the rotation ES refuses evidence sealed with the old AGS key.", []string{
			"The rotation changes only `ags.json`, `egs.json`, `es.json` and ARS's index file; it does not change a binary, a unit file, TLS material, `ars.json`, a key in the store, or a blob ARS stores.",
			"where both then wait, unused, for the rotation: ```bash sudo scripts/vault_setup.sh configure --new-signing-key ags --new-signing-key egs ```",
			"AGS and EGS that sign this way refuse the old configs, and older ones refuse the new configs. ES takes the configs as before, but a new ES accepts nothing that AGS and EGS sign the old way (`.docs/system_overview/contracts.md`, section 3), and an older ES nothing that they sign the new way. So the new binaries of the three services have to be in place, without a restart, before `apply`, which restarts all of them.",
			"When that `apply` rolls back, it ends `rolled_back_unhealthy`, because the new binaries refuse the configs that it puts back: put the old binaries back and restart the services.",
			"The same helps when one of the three was restarted on its new binary before `apply`: AGS and EGS do not start with the old configs, nor ES with a trust model signed the old way, and `check` refuses a host where one of them does not run. Then put the new binaries in place again, without a restart.",
			"- the store does not sign with both keys that AGS and EGS would get, when the user and the group that each service's unit names log in and ask for it as the service does at its start: for example because the store is sealed, because the files for the login do not have the rights that `configure` gives them or a certificate there ends soon, because the login gives another token than it should, or because the login and the signature together take longer than the 5 seconds that the service waits. Or nobody can tell, because the question itself fails. `scripts/vault_setup.sh check --newest-signing-keys` tries this, so `apply` finds it before it stops a service. It does not see what a unit takes away from its service, such as the network: then the service does not come back, and `apply` rolls back;",
			"- that file changed while the store tried the keys, so the store may have signed with other keys than the rotation would write;",
			"- AGS or EGS would get a key that an earlier rotation replaced. The `es.json` in the backup of each rotation shows it: it names the keys that AGS and EGS had until then. That is so after a way back to an earlier store, and `check` names the command that makes another key;",
			"- the `es.json` in a backup is missing, or is not the copy that the `manifest.json` there describes, so that nobody can tell which keys that rotation replaced;",
			"- the last record in a backup does not say how its rotation or rollback ended;",
			"While the store is sealed, AGS and EGS that sign through it start with neither the new nor the old configs. So after `rolled_back_unhealthy` the store is asked once more, about its newest keys and not about those of the configs that are back. If it does not sign, or could not be asked, the message says so and why.",
			"- AGS's or EGS's `signer` is not exactly an Ed25519 key with its four fields, or AGS and EGS share a key;",
			"where `configure` writes the way to the store and the service's signing keys, is not such a file of root's that nobody else can write, or names a key that is not finished;",
			"- AGS or EGS signs with a key that is not in that file, and `--new-store` is not given;",
			"- AGS or EGS signs with a key that is in that file, and the file has another name for it or another `secret_store` than the service's config, or it is the last key there: there is no newer key to move to, and `check` names the command that makes one.",
			"After a lost or stolen unseal key, `scripts/vault_setup.sh init` makes a new store with new keys. AGS and EGS then name keys that it does not have. They cannot sign, and once they are restarted, they do not start, and neither does ES. For such a host `check` and `apply` have the option `--new-store`: they then take a key in use that is not among the keys of the store, and services that do not run or do not answer as ready. All else is as without it. ES no longer accepts what the earlier keys sign, also when somebody has a copy of them. A rollback puts back configs that work only with the earlier store, and `check` says so. When neither service signs with a key of another store, `--new-store` is refused.",
			"With `--new-store` this is asked only of the units that run;",
			"- without `--new-store`, the four units are not active,",
			"- EGS revokes the key ID that AGS would get;",
			"1. takes, for AGS and for EGS, the last key of that file. The key ID is the role, a hyphen, and the first 16 hex digits of the SHA-256 of the public key. The rotation never sees a private key;",
			"The folder is built under a `.incomplete-` name and gets its final name only once every copy is on disk and each config still holds what `check` read;",
			"ES fetches EGS's trust policy and verifies it with `verification.trust_model` before it listens (`es/app/app.go`, `Start`), so ES answering shows that ES and the new EGS key agree.",
			"- `sudo scripts/remote_alpha_rotate_signing_keys.sh check [--new-store]` reads only, and has the store sign a fixed text with each new key.",
			"- `sudo scripts/remote_alpha_rotate_signing_keys.sh apply [--new-store]` runs the same checks, then the steps below.",
			"Mounts that show the same file, as `ProtectSystem=` or `ReadOnlyPaths=` make, pass.",
			"A `systemctl reset-failed` before each lets systemd start a unit that failed too often before.",
			"AGS and EGS listen only once the store has signed with the key that their config names;",
			"The old keys stay in the store, so a rollback can sign with them. After `--new-store` they are only in the earlier store.",
		}},
		{".docs/system_overview/remote_supported_host_alpha.md", "Other copies of the configs are out of date too.", "stand-in listeners for ARS and EGS", []string{
			"none of them is a valid rollback target after the rotation.",
			"A backup of the rotation that moved the host to the store, and every older one, holds private keys: its `ags.json` and `egs.json` have them. Once the rotated host has run its smoke test, delete those two files, and treat any copy of `/etc/execution-substrate` from that time as secret.",
			"Once they are deleted, the folder can no longer be rolled back. `check` and `apply` go on: of a finished rotation they need only the records (`summary.json`, `rollback-started.json`, `rollback.json`), and `es.json` with `manifest.json`, which hold no private key and show which keys the rotation replaced.",
			"Keep the rest of the folder, of every rotation. Without it `check` cannot refuse a key that the rotation replaced.",
			"Roll back only while the box runs binaries that accept the old configs, so after the move to the store, put the old binaries back first: otherwise the rollback ends `rolled_back_unhealthy` with the services down.",
		}},
		{".docs/system_overview/observability.md", "- the caller propagates `traceparent`", "Services must not invent parallel propagation formats", []string{
			"- `GET /health` requests of AGS, EGS, or ES that share one check share its outbound calls too: these carry the `trace_id` of the request that waited longest for the check",
		}},
		{".docs/system_overview/observability.md", "AGS and EGS log one more event when they get no signature", "", []string{
			"it carries the `error`, one line that says which operation failed and what to do, and nothing that the store sent (`.docs/system_overview/secret_store.md`, section 3). Their callers read only that there is no signature, and whether another try can work.",
		}},
		{".docs/system_overview/secret_store.md", "**Status.**", "## 2. What belongs in the store", []string{
			"ES still reads its Nomad token and result key from files. They move in a change of their own, which updates this paragraph.",
		}},
		{".examples/config/README.md", "`scripts/vault_setup.sh`", "", []string{
			"which makes them in the host's Vault",
			"refuse a config file that other users can read or write, so a copy for a real host must be mode 0600, or 0640 for a group the service runs in.",
		}},
		{".runbooks/system/Governed Execution ES System Bring-Up.md", "The current bounded system still assumes:", "## Test Evidence", []string{
			"both refuse to start while that Vault is sealed or cannot be reached. AGS, EGS and ES refuse the keys of the example templates",
			"Give this host its own AGS and EGS keys, which a Vault makes and keeps. The launchers of step 4 run all services as you, so start the small Vault that the supported-local proof uses. It needs `vault` on your `PATH` and a free port, and listens on `127.0.0.1` only:",
			"This Vault keeps its keys in memory only. When it stops, for example at a restart of the host, they are gone. Then stop the stack, delete `$STORE_DIR`, do this step again, start ARS with an empty index (`{}`), and publish again what you need. A host that is to keep its keys needs a user of its own for each service, and the Vault of [Governed Execution ES Secret Store Setup]",
			"Nothing in it is secret.",
			"Whoever writes `ags.json` or `egs.json` chooses the key, so make each readable only by the account that runs its service (for example `chmod 0600`): AGS and EGS refuse to start on a config that other users can read or that its group can write.",
		}},
		{".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md", "Revoking a signer revokes every artifact", "", []string{
			"None prints a Nomad token or the value of any other field of the config files. Do not change `egs.json` in an editor: whoever writes it chooses the lists and the key that EGS signs with, and the commands below change one entry and nothing else.",
			"Do not change `ags.json` in an editor: whoever writes it chooses the key that AGS signs with, and the blocks below change the allowlist and nothing else. They print only the allowlist.",
			"A change to step 8 is a change to code that decides which key AGS signs with and who may publish, and is reviewed as one;",
		}},
	} {
		assertContainsAll(t, section.page+", "+section.from, compactDocSection(t, mustRead(t, section.page), section.from, section.to), section.sentences...)
	}
}
