package executionsubstrate_test

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/sharedcheck"
)

const secretStoreDoc = ".docs/system_overview/secret_store.md"

const secretStorePackage = "internal/secretstore"

// secretStoreImportProblems checks who imports the packages of the secret
// store: Vault's package only the one that opens stores, and the test support
// only tests. files maps each Go file to the packages of this module that it
// imports. It also returns the files outside those packages that use the
// store in a program.
func secretStoreImportProblems(files map[string][]string) (problems, users []string) {
	for file, imports := range files {
		test := strings.HasSuffix(file, "_test.go")
		inside := strings.HasPrefix(file, secretStorePackage+"/")
		for _, imported := range imports {
			switch imported {
			case secretStorePackage + "/vault":
				if !strings.HasPrefix(file, secretStorePackage+"/storeconfig/") && !(test && strings.HasPrefix(file, secretStorePackage+"/vault/")) {
					problems = append(problems, fmt.Sprintf("%s imports %s: only %s/storeconfig names a product", file, imported, secretStorePackage))
				}
			case secretStorePackage + "/secretstoretest":
				if !test {
					problems = append(problems, fmt.Sprintf("%s imports %s: a program must not hold a store for tests", file, imported))
				}
			}
			if !test && !inside && (imported == secretStorePackage || strings.HasPrefix(imported, secretStorePackage+"/")) {
				users = append(users, file)
			}
		}
	}
	slices.Sort(problems)
	slices.Sort(users)
	return problems, slices.Compact(users)
}

func moduleImports(t *testing.T) map[string][]string {
	t.Helper()
	module := repositoryModulePath(t)
	files := repositoryGoImports(t)
	for file, imports := range files {
		var own []string
		for _, imported := range imports {
			if relative, found := strings.CutPrefix(imported, module+"/"); found {
				own = append(own, relative)
			}
		}
		files[file] = own
	}
	return files
}

func TestSecretStorePackagesAreImportedWhereTheContractAllows(t *testing.T) {
	problems, _ := secretStoreImportProblems(moduleImports(t))
	for _, problem := range problems {
		t.Error(problem)
	}
}

func TestSecretStoreImportProblemsFindsEachProblem(t *testing.T) {
	const vault, support, config = secretStorePackage + "/vault", secretStorePackage + "/secretstoretest", secretStorePackage + "/storeconfig"
	problems, users := secretStoreImportProblems(map[string][]string{
		"internal/secretstore/storeconfig/storeconfig.go": {vault, secretStorePackage},
		"internal/secretstore/vault/vault_test.go":        {vault, support},
		"internal/secretstore/other/other.go":             {vault},
		"internal/secretstore/secretstoretest/a_test.go":  {vault},
		"ags/app/app.go":      {config, secretStorePackage},
		"ags/app/app_test.go": {support, config},
		"egs/app/app.go":      {support},
		"es/app/app.go":       {vault},
		"ars/app/app_test.go": {vault},
		"other/app/app.go":    {"internal/secretstores"},
	})
	if want := []string{
		"ars/app/app_test.go imports internal/secretstore/vault: only internal/secretstore/storeconfig names a product",
		"egs/app/app.go imports internal/secretstore/secretstoretest: a program must not hold a store for tests",
		"es/app/app.go imports internal/secretstore/vault: only internal/secretstore/storeconfig names a product",
		"internal/secretstore/other/other.go imports internal/secretstore/vault: only internal/secretstore/storeconfig names a product",
		"internal/secretstore/secretstoretest/a_test.go imports internal/secretstore/vault: only internal/secretstore/storeconfig names a product",
	}; !slices.Equal(problems, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}
	if want := []string{"ags/app/app.go", "egs/app/app.go", "es/app/app.go"}; !slices.Equal(users, want) {
		t.Errorf("users = %q, want %q", users, want)
	}
}

// The documents say which services use the store. The next one that does has
// to change them.
func TestSecretStoreDocsSayWhichServicesUseIt(t *testing.T) {
	_, users := secretStoreImportProblems(moduleImports(t))
	var services []string
	for _, user := range users {
		services = append(services, strings.Split(user, "/")[0])
	}
	if services = slices.Compact(services); !slices.Equal(services, []string{"addons", "ags", "egs"}) {
		t.Errorf("%q use the secret store: say so in %s, section 1, .docs/system_overview/contracts.md, sections 3B and 3C, and PLANS.md, and then change this test", services, secretStoreDoc)
	}
	for path, sentence := range map[string]string{
		secretStoreDoc:                           "AGS and EGS sign through the store ([Signing keys](configuration.md#signing-keys)). MAGS, an optional add-on, reads its vendor keys from it ([MAGS](configuration.md#mags)). ES still reads its Nomad token and result key from files.",
		".docs/system_overview/contracts.md":     "AGS and EGS sign through the interface, and MAGS, an optional add-on, reads its vendor keys through it; ES does not use it yet.",
		".docs/system_overview/observability.md": "AGS and EGS log one more event when they get no signature from the secret store: `signing_failure`.",
		"PLANS.md":                               "(contract: `.docs/system_overview/secret_store.md`), which `scripts/vault_setup.sh` sets up; AGS and EGS sign through it, MAGS reads its vendor keys from it, and ES's secrets are to move there too.",
	} {
		assertContainsAll(t, path, compactText(mustRead(t, path)), sentence)
	}
}

// secretStoreRules are the sentences and table rows of the contract that the
// code, the setup of a store or a service has to follow, in their order.
var secretStoreRules = []string{
	"This contract is about the secrets of the services. It is not about workloads: a run never reaches this store",
	"- The private keys that a service signs with. They are made inside the store, and no service can read one out of it. Whoever has full rights in the store can (section 6).",
	"- The values a service presents to another system or uses itself, such as a token or a symmetric key. The service reads them.",
	"- the private keys of TLS certificates, the one for the login to the store included.",
	"- whatever opens the store itself after a restart, such as Vault's unseal key. It is never stored on the host.",
	"| `Read(name)` | the secret with that name in the calling service's own folder, as text |",
	"| `Sign(key, message)` | the Ed25519 signature of the message, made inside the store by the key with that name |",
	"- Names and roles are 1 to 63 characters: lower-case letters, digits and single hyphens between them, starting with a letter. Any other name is refused before the store is asked, so a name cannot lead out of the service's folder.",
	"- No call returns a private signing key, and no call writes to the store. Making keys and storing secrets is the operator's work, not a service's.",
	"- A failed call says which kind of failure it was, when it is one of these three. Every failure is one line that says what is wrong and what to do.",
	"| unavailable | the store cannot be reached, is sealed, did not answer in time or has a fault of its own. The same call can work later |",
	"| refused | the store knows the service and does not allow it this, or does not accept its login |",
	"| not found | the service's folder holds no secret with this name |",
	"- An error never repeats what the store sent, or what sent something in its place. It names the operation with its secret, key or role, and gives the HTTP status where the words do not already say what the store answered.",
	"- When the caller gives up before the answer is there, the error says that. It is of none of the three kinds, because it says nothing about the store. A time limit of the caller that runs out counts as \"did not answer in time\".",
	"**A service signs a short statement, not a document.** The statement says what kind of document it is about and holds the document's SHA-256.",
	"AGS and EGS sign the statements of the [contracts](contracts.md), section 3, \"Signed statements\".",
	"A service does not call `Sign` itself. It uses the interface's signer, which is made for one key name and one public key. The signer returns a signature only when it verifies under that public key.",
	"it signs a fixed text that is neither JSON, as all documents of the services are, nor a statement about a document. So that signature can never pass for one of theirs.",
	"| `type` | the kind of store. Only `vault` |",
	"| `base_url` | the store's `https` address, without a path |",
	"| `server_name` | the name the store's certificate must carry |",
	"| `root_ca_file` | the CA certificates that may vouch for the store, and no others |",
	"| `client_cert_file`, `client_key_file` | the certificate and private key that the service logs in with |",
	"| `role` | the service's role in the store. It also names the service's folder |",
	"| `timeout_seconds` | how long one call may take, login included: 1 to 60 |",
	"All three files must be regular files. The private key file must be closed to other users: they can neither read nor write it.",
	"- At start, a service reads every secret it needs and has the signer check its key. If one of these fails, the service writes the error and exits. It does not listen before they have all succeeded.",
	"- There is no other source. A service never falls back to a file, an environment variable or a built-in key. That is why this contract has no setting that turns the store off.",
	"- A service keeps what it read in memory and does not read it again. A changed secret needs a restart of the service.",
	"- MAGS is the one exception. It reads a vendor key again for each request, so a replaced one counts at once, and goes on with the key that it read last only while the store is unavailable ([model_access_governance.md](model_access_governance.md), section 5, \"Vendor keys\"). An owner replaces a vendor key when it may have leaked, and then a restart would cut off every run in progress.",
	"- Each signature asks the store. While the store is unavailable, what needs a signature fails, and what does not goes on.",
	"- A caller gets that answer also when the store says nothing. A service waits for a signature only as long as it can still answer: four fifths of the time that `http.write_timeout_seconds` leaves for the request, also when `timeout_seconds` is longer.",
	"- `GET /health` of AGS and EGS has the signer check its key, but not once for each request. One check is made at a time, and at most four begin in a second. All requests that came since the last one began share the next. So health requests cannot fill the store with work, and each answer comes from a check that began after its request came.",
	"- The service logs each request to the store like every other outgoing request ([observability](observability.md)), with the name of the secret or key and without any value.",
	"| auth method `cert/` | one role for each service, named after `role`. It trusts the CA of that service's login certificate |",
	"| the tokens of each role | batch tokens that live 60 seconds at most, without Vault's policy `default`, and taken only from the host of the service |",
	"| secrets engine `transit/` | the signing keys, type `ed25519`, with export and plaintext backup off |",
	"| secrets engine `secrets/` | KV version 2. The secret `nomad-token` of the role `es` is at `es/nomad-token`, in the field `value` |",
	"| one policy for each role | its name is another one for each login certificate (section 7). It gives `update` on `transit/sign/<key>` for each key the service signs with, and `read` on `secrets/data/<role>/*` if it reads secrets. Nothing else |",
	"| listener | TLS 1.3 |",
	"The client logs in with its certificate for every call and uses the token it gets for that one call. It keeps no token.",
	"- **The client takes only batch tokens that live 60 seconds at most, without the policy `default`.** Vault stores every other kind until it ends, by default for 32 days, so each call would leave a token behind that still works. And Vault adds `default` to every token unless the role says not to. With any other token the call fails. The client cannot see whether a token is taken only from the host of the service, so the setup of Vault has to check that.",
	"- **An ended login certificate is a refused login.** The client looks at the dates itself,",
	"- **Whoever has the unseal key can get at the signing keys.** Vault makes a root token for them, and with one a key's export can be turned on. No service can do this: its policy lets it sign and nothing else.",
	"- **The login certificate is made for this purpose only.** It is not the certificate a service shows other services.",
	"The CA of a login certificate signs that one certificate and nothing else, so no other certificate can pass for it.",
	"- **A new signing key gets a new name.** Its public key and its name change together in the service's configuration.",
	"a key that is rotated in place inside Vault under the same name fails the signature check, and the service stops signing.",
	"- **Only the store named in the configuration is asked.** The client uses no proxy from the environment and follows no redirect.",
	"Vault is sealed after every restart, of the host or of Vault alone, until an operator unseals it. Until then no service that uses the store starts, and one that is running can neither read nor sign. Once Vault is unsealed the next call works, without a restart of the service.",
	"It runs as root on that host, and only from a copy that no other user can change, because whoever can change it can take the unseal key.",
	"| `init` | makes a new, empty Vault, then does what `configure` does | a confirmation, and the new unseal key typed back |",
	"| `configure` | makes everything as this page says, and keeps the signing keys, and the certificates that are good. With `--new-signing-key ags`, or `egs`, or both, it also makes the next signing key. With `--addon mags` it does all this for MAGS too | the unseal key |",
	"| `unseal` | opens Vault after a restart | the unseal key |",
	"| `check` | says whether Vault runs as the script set it up, and whether each service can do its work in it. It also tries a list of things that the service must not be able to do, as the service's user, and changes nothing | nothing |",
	"| `put-secret` | stores the secret `<service>/<name>`, which that service reads, or puts a new value in its place | the secret, and the unseal key |",
	"| `delete-secret` | deletes the secret `<service>/<name>` | the unseal key |",
	"| the private key and the configuration: root and Vault's group |",
	"| a private key: root and that service's group. The rest: everyone |",
	"- **`check` tries, and `configure` compares.** `check` has no root token. It sees what a service can do of the things that it tries, and not every right that the service has. Only `configure` compares all roles, policies and engines with what the script makes.",
	"- **One unseal key.** `init` shows it once, at the operator's terminal, and goes on only when it has been typed back. If the operator stops before that, or the terminal is lost, the host gets back the Vault it had. The key is not printed to the output, logged, written to a file or put on a command line, and it is asked for at a terminal only.",
	"Without it, everything in that Vault is lost: the services then need new signing keys from a new `init`, and the key rotation moves them there with `--new-store`.",
	"- **No root token is kept.** `configure`, `put-secret` and `delete-secret` have Vault make one from the unseal key and revoke it at their end. They also revoke every other token that Vault has stored, at their start: none of those that Vault's log may have shown stays good, also when nothing is stored in the end. The last two do it again once they have done their work. When new ones have come since its start, `configure` says so and fails. One kind it revokes too, says so and goes on: every user of the host can have Vault wrap an answer, also without a login, and the token for that opens this one answer and nothing else. Whoever has such a token can move the answer to a new one again and again, so an answer can outlast the script. It holds nothing that they could not have read before. But whoever has the login of a service can have a secret of it wrapped, so the runbook says what to do when `configure` counts such answers. A token that ends by itself meanwhile holds nothing up, and neither does an entry of Vault's list that no token belongs to. Many of them do: each takes about as long as a request.",
	"- **An add-on is named once.** `--addon <name>`, with `init` or `configure`, gives an optional service a role, a policy, a login certificate and settings like those of ES: it reads the secrets in its own folder and does nothing else. Every later run knows it by any one of its four files and treats the add-on like the other services. `configure --remove-addon <name>` takes its rights, every secret in its folder and its files away again, and fails when Vault still has one of the secrets. It also revokes the tokens for wrapped answers, as said above. The script refuses a name whose files or policy would be those of Vault, of AGS, EGS or ES, or of another add-on, such as `vault-ca` or one that ends like the name of a policy, in `-login-` and 16 hexadecimal digits. When somebody else has made a role or a policy with the add-on's name, the add-on's takes its place.",
	"- **A secret is typed in at a terminal.** `put-secret` asks for it without showing it, and it goes to Vault only. Vault's log gets it as a hash: before the script sends the secret, it puts the settings of its own log right, and it refuses when Vault writes to another log too. The secret is one line of up to 2,048 ASCII characters, without a space at either end, and not the unseal key of this Vault. Once `put-secret` has ended well, Vault has deleted the value from before, and has revoked the tokens for wrapped answers, as said above. Vault's files can still hold that value, encrypted, and so can a copy of them: whoever has such a file and the unseal key can get it back. The service gets the new one the next time it reads: most read only when they start (section 5).",
	"- **A new login certificate ends the logins from before.** A login lasts up to 60 seconds, or longer when the host's clock is set back, and nobody can take it back. So a service's policy has another name for each login certificate: `<service>-login-`, and then the start of the SHA-256 of the certificate's CA. When `configure` has given a service a new certificate, it deletes the policy from before. From then on a login from before reads no secret and signs nothing. Only a request that Vault is already answering still gets its answer.",
	"- **Vault reads a role anew for each login.** It can also keep the roles that it has read, and one that is replaced in the same instant could then go on counting. `configure` turns that off, and so do `put-secret` and `delete-secret`.",
	"- **A secret waits until its service's login is in order.** `put-secret` refuses while the service's role in Vault is missing or is not the one for the certificate on the host, and while a policy from before is still there. It also refuses while the certificate is not good: when one of its files is missing or does not belong to the others, when its private key does not belong to root, or has another mode or an access control list, or when it ends in less than 90 days. It looks at this service only. Somebody with a root token can have given another login, or a token of their own, the right to read the secret. `put-secret` does not look for that. `configure` compares all roles, policies and login methods, and nothing finds a token that Vault does not list.",
	"- **What the script does not know is a fault.** When Vault holds a login method, an engine, a role, a policy, a signing key or an audit log that the script does not make, `configure` names it, leaves it alone and fails. It also fails when it cannot read one of Vault's lists to the end.",
	"- **Vault's own policies give nothing.** Vault makes `default` and `default-ceiling` itself, and no service has them. `configure` takes all rights from them, because a token that somebody left behind can have one, and Vault does not list every token.",
	"- **A user and a group for each.** Vault and every service need a user of their own, and nobody else may be in the group of one, because a private key is for that group. A service may run as root. `init` and `configure` refuse other users, and `check` names them. The other actions do not ask for the services' users, so a missing one keeps nobody from opening Vault.",
	"- **Vault runs as the script says.** The unit starts Vault with one configuration file and no other argument. When Vault was started before its program, its unit file, a drop-in, its configuration or its certificate was changed, `check` says so and `configure` restarts it. So they do when the running Vault has another program, command or user, another limit for core dumps or for swap space, or a variable for Vault, for Go or for the program loader. Another kind of setting that Vault was started with, from a file that is gone since, the script does not see. A restart takes it away. On a host without the memory controller of cgroups version 2, the script does not see the limit for swap space either.",
	"- **Nothing else changes the unit.** Another drop-in for `vault.service` could open Vault to the network or start another program. `check` names it, and the other actions refuse before they ask for anything. A drop-in that says only which user Vault has is allowed. What the unit file itself says, which comes with HashiCorp's package, is taken as it is, without its variables.",
	"- **Only root decides what Vault starts with.** The unit file, a drop-in that is allowed, and Vault's program must belong to root. Nobody else may be able to change one of them, put another in its place, or turn a link that leads to it. The same goes for the folder of Vault's configuration, and for every folder in which systemd looks for the unit, for its drop-ins or for what to start with it, also when that folder is empty or not there yet. A link that starts something with Vault must belong to root too. Otherwise `check` names it, and the other actions refuse. What belongs to the whole host, such as systemd's own settings or `/usr/bin/python3`, is not looked at.",
	"- **What lies there is what systemd has read.** A unit file, a drop-in or another name for the unit can be new, or changed since systemd read its files. Then the next start takes it, and systemd does not always say so. `check` names it. The other actions have systemd read its files again before they look.",
	"- **Vault's data is for its user only.** `check` names other rights on the data folder, `unseal` refuses, and `configure` takes them back. Only root may be able to put another folder in its place, because that would be another Vault. When somebody else can, or when the folder is gone or a link, all three refuse.",
	"- **Vault's data is only what Vault made.** Somebody who could write into the data folder may have left a link or a file there, which gives Vault other data at its next start. `check` names what does not belong to Vault's user, every link, what others can write to, and a file that has another name too, and `configure` and `unseal` refuse. The script sees only what is there now. It does not see that somebody still has a file open from a time when others could write to it, or what they wrote. After such a time Vault needs a new copy of its data, as the runbook says, or `init` makes a new Vault.",
	"- **Only root changes the script's files.** `check` names one that somebody else can change, or that has an access control list, and `configure` gives it back its rights. A private key that somebody else could read is replaced.",
	"- **Only the unit's own Vault gets the unseal key.**",
	"the script looks whether the program that listens there is the unit's, started as the script says.",
	"- **Only this host.** Vault listens at `127.0.0.1`, and a role takes a login only from there.",
	"- **Every request is logged.** Vault writes its audit log to the journal of `vault.service`, with tokens, secrets and signatures as keyed hashes. When a setting of Vault makes the log show some of them as plain text, `configure` takes it back and says so. The unseal key is in no such log.",
	"- **The journal does not keep the audit log for ever.** It drops its oldest lines when it is full, and every user of the host can fill it.",
	"The service has to be restarted after that, because it reads its certificate only when it starts. The script says so when it writes the certificate, and a later run does not say it again.",
	"- **Signing keys are numbered**, `ags-signing-1` being the first of AGS. Vault makes them, with export and plaintext backup off. `configure` makes the first one when a service has none, and with `--new-signing-key` the next one.",
	"- **A new signing key changes nothing by itself.** The service goes on with the key that its configuration names, and its readers trust only that one. The earlier keys stay in Vault, and the service may sign with each of them, so a configuration that is put back works again.",
	"- **A new signing key is one that the script made.** It makes none while Vault holds something that it does not know, such as a key under the next name. First it notes the name in the settings, and then it makes the key. When something that it does not know has come meanwhile, it fails, and the key stays only noted. Otherwise it names the key in the settings, and last it lets the service sign with it. The next `configure` finishes a key that is named. It deletes one that is only noted, as long as the service's policy is exactly the one for the other keys that the settings name. Whoever has a token with all rights, or the unseal key, at that moment can still put a key of their own in its place and take away what would show it: see \"After a stolen unseal key\".",
	"- **Old settings take no key away.** When Vault lets a service sign with a key that its settings do not name, the settings are an old copy or those of another Vault, or somebody changed Vault. `configure` says so and stops, also when Vault no longer has that key, and the service goes on signing. When somebody has also changed the service's policy so that it does not name the key, `configure` fails because it does not know the key, and the service may sign only with the keys of the old settings then. The key stays, with one exception: old settings that note this key as unfinished, and a policy that is exactly the one for them, look like a run that was cut off.",
	"- **Settings.** `<service>.json` in the second folder holds the group `secret_store` for the service's configuration, and the names and public keys of its signing keys. It holds nothing secret, and no service reads it.",
	"- **The settings are the record of the signing keys.** `configure` stops when Vault no longer has a key that they name, or has another one under its name, and it does not take over a key that they do not name. When the file is missing or damaged, it takes the keys that Vault has, and says that somebody has to compare their public keys.",
	"- **After a stolen unseal key only a new Vault helps.** Whoever had the key may have a copy of the signing keys. They may also have a batch token that they made for themselves: Vault stores no such token, so `configure` cannot list or revoke it. `init` makes a new Vault with new signing keys. AGS and EGS still name the old ones then, and cannot sign. `apply --new-store` of the key rotation ([Remote Signing Key Rotation](remote_supported_host_alpha.md#remote-signing-key-rotation)) moves them to the new keys, and ES no longer accepts what the old ones sign. Every secret that ES or an add-on reads, such as the model key of MAGS, has to be replaced where it was made.",
	"- **An earlier Vault** on the host is stopped, and neither its data nor its configuration is deleted. So its data folder still has the secrets of ES and of the add-ons, for whoever has that folder and its unseal key. A service that signs through it cannot sign any more, and does not start.",
	"- **Runs lose their Vault.** An ES whose `es.json` has the setting `workload_vault_auth` gives its runs a login for the earlier Vault. The new one has no login method, role or secret for runs, and no run can reach `127.0.0.1` of the host. So a run of such an ES that reads a secret from Vault fails. This is also true for an older ES that the rollback of an upgrade brings back later: it starts and answers as ready, and only those runs fail.",
	"- **Two Vaults, two sets of scripts.** The older scripts for the Vault of Remote Alpha",
	"are for that Vault and must not be used on this one.",
	"A store can take Vault's place when it can do two things: give out a text by name to a caller it has authenticated, and sign a message of 4 KiB with an Ed25519 key that it does not give out.",
	"1. a package beside `internal/secretstore/vault` that implements the interface;",
	"2. a value for `type`, and its case in `internal/secretstore/storeconfig`;",
	"3. a pass of the tests in `internal/secretstore/secretstoretest`, which say what this page says in code.",
	"The last two exist only for tests, and no program can be configured to use them.",
	"Nothing that only Vault has may reach the interface. In particular, no service asks for Vault's short-lived Nomad tokens.",
	"- `internal/secretstore` owns the interface, the rules for names and sizes, and the checked signer. It owns no secret and decides nothing about who may have one.",
	"- `internal/secretstore/vault` owns everything that is particular to Vault. No other Go package outside of `internal/secretstore` names Vault's API for the services' own secrets.",
	"- Each service owns which secrets it asks for, under which names, and what a failure means to its callers.",
	"- The operator's setup owns the keys, roles and policies in the store. For Vault that is `scripts/vault_setup.sh`, and no other script may change them.",
	"- Whether certificates for users are signed through a third call of the interface, or built by our own code around `Sign`.",
	"- Whether runs ever get secrets from a store of ours. If they do, it is not this one.",
}

func TestSecretStoreDocsMatchTheCode(t *testing.T) {
	doc := mustRead(t, secretStoreDoc)
	text := compactText(doc)
	assertContainsAll(t, secretStoreDoc, text, secretStoreRules...)
	for heading, class := range map[string]string{
		"## 2. What belongs in the store":   "`Bounded slice rule`",
		"## 3. The interface":               "`Bounded slice rule`",
		"## 5. What a service does with it": "`Bounded slice rule`",
		"## 6. Vault":                       "`Bounded slice rule`",
		"## 7. The setup of Vault":          "`Bounded slice rule`",
		"## 10. Open questions":             "`Reopened redesign seam`",
	} {
		assertContainsAll(t, secretStoreDoc, doc, heading+"\n\n"+class+"\n")
	}
	assertContainsAll(t, ".docs/system_overview/contracts.md", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"## 3C. Secret Store Contract `Bounded slice rule` The services reach the secrets that they do not keep themselves through one interface, `internal/secretstore`: read a secret by its name, and have a message signed by a key that no service can read. The store is Vault, and only `internal/secretstore/vault` knows that.",
		"The contract is on its own page, [secret store](secret_store.md)",
		"- The signing keys of AGS and EGS are in the secret store (section 3C), which signs with them. A configuration file names a key and has its public half.",
		"- AGS has the evidence signed before it uploads anything, so a publish without a signature leaves nothing in ARS. When the secret store (section 3C) is not available or does not answer in time, AGS answers `503` with code `secret_store_unavailable`, and the same request can work once the store is available. When the store refuses, or its signature does not verify under the public key in AGS's configuration, AGS answers `500` with code `publish_failed`, and another try works only after the operator has put that right. Neither message says anything else about the store. For the operator, AGS logs one JSON event `signing_failure` with the reason",
		"- On both routes EGS answers without a trust model when it gets no signature: `503` when the secret store (section 3C) is not available or does not answer in time, and `500` when the store refuses or its signature does not verify under the public key in EGS's configuration. The JSON body has one field, `error`, which says whether another try can work and nothing else about the store. EGS logs the reason as one JSON event `signing_failure`",
		"ES takes neither for a trust model.",
	)
	for _, page := range []string{secretStoreDoc, ".docs/system_overview/contracts.md", ".docs/system_overview/configuration.md",
		".runbooks/system/Governed Execution ES Secret Store Setup.md"} {
		assertContainsNone(t, page, compactText(mustRead(t, page)),
			"Private signer keys are held inline", "AGS and EGS do not use it yet", "No service uses this Vault yet",
			"AGS and EGS still sign with the keys in their configuration files")
	}
	for _, service := range []string{"AGS", "EGS"} {
		assertContainsAll(t, ".docs/system_overview/configuration.md", compactText(mustRead(t, ".docs/system_overview/configuration.md")),
			"- "+service+" waits for a signature at most `secret_store.timeout_seconds`, or four fifths of what `http.write_timeout_seconds` leaves for the request if that is shorter, so its caller gets an answer also when the store says nothing")
	}
	assertContainsAll(t, secretStoreDoc, text,
		"A secret is text of 1 byte to 64 KiB. A message to sign is 1 byte to 4 KiB.",
	)
	if secretstore.MaxSecretBytes != 64<<10 || secretstore.MaxMessageBytes != 4<<10 {
		t.Errorf("%s says that a secret is at most 64 KiB and a message 4 KiB; the code says %d and %d bytes", secretStoreDoc, secretstore.MaxSecretBytes, secretstore.MaxMessageBytes)
	}
	if time.Second/sharedcheck.Interval != 4 {
		t.Errorf("%s says that at most four checks of the signing key begin in a second; the code has one begin every %v", secretStoreDoc, sharedcheck.Interval)
	}

	// The example is a configuration that the code takes, and the table
	// before it names the keys that the code has, and no others.
	example := regexp.MustCompile("(?s)```json\n(.*?)```").FindStringSubmatch(doc)
	if example == nil {
		t.Fatalf("%s holds no JSON example", secretStoreDoc)
	}
	var config struct {
		SecretStore storeconfig.Config `json:"secret_store"`
	}
	decoder := json.NewDecoder(strings.NewReader(example[1]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		t.Fatalf("the example of %s: %v", secretStoreDoc, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		t.Errorf("the example of %s goes on after its JSON document", secretStoreDoc)
	}
	if err := config.SecretStore.Validate(); err != nil {
		t.Errorf("the example of %s: %v", secretStoreDoc, err)
	}
	encoded, err := json.Marshal(config.SecretStore)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	if err := json.Unmarshal(encoded, &keys); err != nil {
		t.Fatal(err)
	}
	var inCode []string
	for key := range keys {
		inCode = append(inCode, key)
	}
	section, _, found := strings.Cut(doc[strings.Index(doc, "## 4. Configuration"):], "```json")
	if !found {
		t.Fatalf("%s has no section 4 before its example", secretStoreDoc)
	}
	var inTable []string
	for _, line := range strings.Split(section, "\n") {
		cell, _, found := strings.Cut(strings.TrimPrefix(line, "| "), " |")
		if !found || !strings.HasPrefix(line, "| `") {
			continue
		}
		for _, name := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(cell, -1) {
			inTable = append(inTable, name[1])
		}
	}
	slices.Sort(inCode)
	slices.Sort(inTable)
	if !slices.Equal(inCode, inTable) {
		t.Errorf("the table of %s names the keys %q, and the code has %q", secretStoreDoc, inTable, inCode)
	}
}

const (
	vaultSetupScript  = "scripts/internal/vault_setup.py"
	vaultSetupRunbook = ".runbooks/system/Governed Execution ES Secret Store Setup.md"
	rotationWrapper   = "scripts/remote_alpha_rotate_signing_keys.sh"
)

// The contract and the runbook name the actions, places and limits that the
// script has.
func TestSecretStoreDocsMatchTheSetupOfVault(t *testing.T) {
	script, doc := mustRead(t, vaultSetupScript), mustRead(t, secretStoreDoc)
	section, _, found := strings.Cut(doc[strings.Index(doc, "## 7. The setup of Vault"):], "\n## 8.")
	if !found {
		t.Fatalf("%s has no section after section 7", secretStoreDoc)
	}
	first := func(pattern, text string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if match == nil {
			t.Fatalf("nothing in the text matches %s", pattern)
		}
		return match[1]
	}
	cells := func(header string) []string {
		t.Helper()
		_, table, found := strings.Cut(section, header)
		if !found {
			t.Fatalf("section 7 of %s has no table that starts with %q", secretStoreDoc, header)
		}
		table, _, _ = strings.Cut(table, "\n\n")
		var names []string
		for _, match := range regexp.MustCompile("(?m)^\\| `([^`]+)`").FindAllStringSubmatch(table, -1) {
			names = append(names, match[1])
		}
		return names
	}
	field := func(name string) string {
		t.Helper()
		return strings.Trim(first(`(?m)^    `+name+`: (?:str|int) = (.+)$`, script), `"`)
	}

	var actions []string
	for _, name := range strings.Split(first(`choices=\(([^)]*)\)`, script), ", ") {
		actions = append(actions, strings.Trim(name, `"`))
	}
	if got := cells("| Action |"); !slices.Equal(got, actions) {
		t.Errorf("section 7 names the actions %q, and the script has %q", got, actions)
	}
	places := []string{field("server_dir") + "/", field("services_dir") + "/", field("data_parent") + "/data-<time>/", field("dropin")}
	if got := cells("| Place on the host |"); !slices.Equal(got, places) {
		t.Errorf("section 7 names the places %q, and the script has %q", got, places)
	}
	if field("certificate_days") != "3650" {
		t.Errorf("certificates last %s days, not 10 years as the documents say", field("certificate_days"))
	}
	assertContainsAll(t, secretStoreDoc, compactText(section),
		"- **Certificates last 10 years**, and the CA of each lasts a day longer, so the certificate is what ends first. `check` fails when one has less than "+field("renew_days")+" days left, and `configure` then makes a new one.")

	runbook := mustRead(t, vaultSetupRunbook)
	assertContainsAll(t, vaultSetupRunbook, runbook,
		"**Run steps 4, 5, 7, 8, 12 and 14 yourself, in your own terminal window.** Do not have an agent run them",
		"sudo '$TOOL_DIR/vault_setup.sh' configure --new-signing-key ags --new-signing-key egs$ACCOUNTS\"",
		"`check` fails from "+field("renew_days")+" days before the end of one.",
		"sudo rm "+field("dropin")+" &&",
		"`"+field("data_parent")+"/data-<time>`",
		"`"+field("server_dir")+"/vault.hcl.before-data-<time>`",
		"`sudo fuser -v "+field("lock")+"`",
		"https://127.0.0.1:"+field("port"),
		"`ACCOUNTS` has to name its user each time, unless that user is called like the add-on. Steps 5 and 7 need no `ACCOUNTS`.",
		"A key that somebody else may have read has to be disabled where it was made, because a copy of it still works there.",
		"If the run was cut off or failed, run the same command again. Step 8 would give the add-on its rights back instead. When the command then says that this host has no such add-on, the removal was done: run step 8.",
		"Replace every secret that ES or an add-on read from the old Vault, such as the model key of MAGS, where it was made, too",
		"Type `"+first(`(?m)^CONFIRMATION = "([^"]+)"$`, script)+"`.",
	)
	// Every step that handles the unseal key is one for the operator alone.
	_, steps, _ := strings.Cut(runbook, "\n## How to use it?\n")
	steps, _, _ = strings.Cut(steps, "\n## ")
	var alone []string
	for _, step := range strings.Split(steps, "\n### ")[1:] {
		if regexp.MustCompile(`vault_setup\.sh' (?:init|configure|unseal|put-secret|delete-secret)`).MatchString(step) {
			number, _, _ := strings.Cut(step, ".")
			alone = append(alone, number)
		}
	}
	if want := []string{"4", "5", "7", "8", "12", "14"}; !slices.Equal(alone, want) {
		t.Errorf("the steps of %s that handle the unseal key are %q, and it names %q as the operator's own", vaultSetupRunbook, alone, want)
	}
	// What the runbook says the script prints is what the script prints.
	for _, line := range []string{
		"it is sealed: run unseal", ": run configure", "can do its work in Vault, and nothing else that was tried", ": run unseal", "Vault holds something that this script did not make: ",
		"the audit log is written, without tokens", "What the journal holds from before can have tokens and secrets as plain text",
		"going back did not work, look at ", " is missing or damaged, so nothing shows that Vault still has the same keys. ", " in Vault is not the one that ", "Vault does not have the key ",
		" in Vault is not one that this script made: ", "another program on this host disturbed Vault while it made a root token. ", " have the same user ",
		" has other members, who can read what is meant for ", " says: this systemd has other values for ",
		"no new signing key was made", " does not name ", ", with which ", "so it is an old copy or that of another Vault, or somebody changed Vault. ", ". It came while the key ", " too, so Vault may do something else than this script set up. ", " can get settings from ", ", which others can change: ",
		" must be a folder that belongs to root and that only root can change", " must be the folder with Vault's data, and no link. Put it back. ", "what ended the run: ",
		" is new or was changed since systemd read its files, and the next start takes it. ", " starts something together with ", ", and does not belong to root. ",
		" was not made by Vault, so somebody else could write there. ", " can be changed by others, so somebody may still have it open. ",
		" has another name too, and others may change it there. ", " cannot be read or is too long: ", " new token", "was started with the variable ",
		" as this script starts it, ", "systemd does not say which files it has read for ",
		"Vault does not accept this unseal key", "Vault does not answer at ", "run this from a copy that only root can change. ",
		"this needs a terminal: ", "another run of this script is under way: ", "can use Vault, as the user ", "if it runs", "Result: everything is as it should be",
		"Vault is open. The action check says whether the services can use it", " days",
		"Vault is not open: run this script's action unseal", "there is no secret ", " values of the secret ", " deleted: no login from before has its rights any more", "this secret is the unseal key of this Vault, so it was not stored: ",
		"Vault also writes to the audit log ", "Vault does not have the login of ", " that this host has, or not that one alone, ", " is missing", "Vault still has ", " that it did not revoke: ", ": name the user of the add-on ",
		"Vault still holds secrets of the add-on ", "answers of Vault that were wrapped during this run: ", ", one of them from ", " that Vault did not revoke", " is not valid under ", " is not the key of ", " ends in less than ",
	} {
		if !strings.Contains(script, line) || !strings.Contains(runbook, line) {
			t.Errorf("%q: in the script: %v, in the runbook: %v", line, strings.Contains(script, line), strings.Contains(runbook, line))
		}
	}

	assertContainsAll(t, vaultSetupRunbook, runbook,
		"| `vault.service comes from <file>, which others can change: …` | the line names the file or folder.",
		"| `vault.service starts <program>, which others can change: …` | the line names the file or folder.",
		"| `vault.service can get settings from <folder>, which others can change: …` | the end of the line names the folder that is open.",
		"do step 6: it also names a file that systemd has not read yet. Remove every `vault.service` or `.conf` file there that nobody needs. Then do step 8 |",
		"| `<file> is new or was changed since systemd read its files, and the next start takes it. …` | read the file, because `systemctl cat vault` may not show it yet.",
		"| `<link> starts something together with vault.service, and does not belong to root. …` |",
		"| `<file> was not made by Vault, so somebody else could write there. …` | do not restart Vault yet.",
		"| `<path> can be changed by others, so somebody may still have it open. …`<br>`<file> has another name too, and others may change it there. …` | it is not enough to close the file.",
		"When the line says `1 new token` or more, somebody else has all rights in Vault and made them while the script revoked the old ones: do step 11 |",
		"It cannot say what is in there, so do step 11 |",
		// Every user of the host can make that one list long, so it is no sign of more.
		"| `Vault's answer to GET auth/token/accessors cannot be read or is too long: …` | Vault has millions of tokens. Every user of the host can have it make tokens that open one answer each and give no rights:",
		// An answer that was moved can be a secret that a stolen login took.
		"| `answers of Vault that were wrapped during this run: <n>, one of them from <path>. Revoked: <n>` | nothing of ours has an answer wrapped, so find out who does that and why. The line names the path that says most. `secrets/data/mags/…` means that somebody used the login of MAGS, and `transit/sign/ags-signing-1` that of AGS: do step 10 for this service. `auth/cert/login` does not say whose login it was: do step 10 for each. `sys/wrapping/…` and `cubbyhole/…` can mean that somebody moved an answer to another token, and do not say where it came from. It can be a secret that a stolen login took. `sudo journalctl -u vault -o cat \\| grep -o '\"creation_path\":\"[^\"]*\"' \\| sort \\| uniq -c` lists the paths of all wrapped answers, as long as the journal still has them. If a path of a service is there, or if you cannot tell, do step 10: for this service, or for each. `sys/decode-token` and a path that begins with `sys/internal/`, `sys/replication/`, `sys/storage/raft/bootstrap/` or `identity/oidc/` are what every user of the host can ask for, also without a login, and hold nothing secret. For any other path somebody has a token with more rights than a service has: if that was not you, do step 11. Whoever has a login can also read without this, and then no line says so. Answers that are wrapped later, or again, stay in Vault until they end. Step 8 revokes those that it finds |",
		"| `<folder> must be a folder that belongs to root and that only root can change` |",
		"| `<folder> must be the folder with Vault's data, and no link. Put it back. …` |")
	// What to do about an add-on and its secrets, and what a token is still worth.
	assertContainsAll(t, vaultSetupRunbook, runbook,
		"In step 14 you type a secret in too.",
		"An add-on that reads its secrets when it starts, such as MAGS, did not start either.",
		"If you could not read what it said, because the connection or the power was gone, restart all three, and every add-on of step 14.",
		"A host that an earlier version of this script set up, from before step 14 was there, needs this step once.",
		"Until then `check` fails with `its login gives the policies ags, not only ags-login-…`, and that is no sign that somebody changed Vault.",
		"Store them again as step 14 says.",
		"So replace the secrets of this service where they were made, and store the new ones as step 14 says.",
		"Also disable those that you replaced or deleted in the old Vault earlier, if they still work: its files can still hold them, and the unseal key opens those.",
		"From now on every step treats the add-on like the other services, and `--addon` is not needed again.",
		"Paste the secret when it asks: what comes earlier is thrown away, and what you paste before the script has started can show in the window.",
		"To take the key away, run it with `delete-secret` in place of `put-secret`: once Vault has told MAGS that the key is gone, MAGS refuses its runs.",
		"Then this deletes its role, its secrets and its files for Vault, also after a wrong name in the first command:",
		"Do not wait for the tokens to end: whoever asks for one says how long it lasts, and that can be years.",
		"- **There is no root token to keep.** `configure`, `put-secret` and `delete-secret` have Vault make one from the unseal key and revoke it before they end.",
		"| `Vault's answer to GET … cannot be read or is too long: …`, with another path | somebody with all rights in Vault has put more into it than the script reads. It cannot say what is in there, so do step 11 |",
		"| `… What the journal holds from before can have tokens and secrets as plain text` | someone changed Vault so that its log shows them, and the script has taken that back. The script had revoked the tokens before it wrote this line, also when it stored nothing then, and a service's own token ends after a minute. Replace the secrets that ES and the add-ons have read since, and those that were stored since, where they were made. The unseal key is not in the log |",
		"| `there is no secret <service>/<name>` | look at the name. Nothing was deleted. If a run of `delete-secret` was cut off before, it had deleted the secret, and this run has ended what was left of it |",
		"| `Vault also writes to the audit log <name>, which this script did not make …` | somebody with all rights in Vault made this log, and it can hold tokens and secrets as plain text. `sudo journalctl -u vault -o cat \\| grep sys/audit/` shows when, as long as the journal still has it. If you made it yourself, take it away with `vault audit disable <name>` and a root token of your own (`vault operator generate-root`), delete its file, and replace the secrets that were stored or read since. If you did not, do step 11 |",
		"| `Vault does not have the login of <service> that this host has, or not that one alone, …` | a run of `configure` was cut off, or somebody changed Vault. Do step 8, then run the command again |",
		"| `/etc/execution-substrate/secret-store/<service>.pem is missing: …`, or `… is not valid under <file>: …`, `… ends in less than 90 days: …`, `… is not the key of <file>: …`, `… has the mode …` or `… has an access control list, …` | a run of `configure` was cut off, the certificate has to be renewed, or others could read its private key. Nothing was stored. Do step 8, restart the service when step 8 says so, and then run the command again. If others could read the private key, they may have read the secrets of this service too: replace those, as step 10 says |",
		"| `Vault still has <n> old tokens that it did not revoke: …` | step 8. If it stays, `journalctl -u vault` on the host says why. When a line before says that the secret is stored or deleted, it is, but Vault may still have wrapped answers with the value from before. Step 8 revokes them. Without such a line, nothing was stored or deleted |",
		"| `Vault still keeps <n> values of the secret <service>/<name>: …` | run step 14's command again. If it stays, somebody changes the settings of this secret in Vault: look in the audit log (Notes) |",
		"| `the user <name> does not exist on this host: name the user of the add-on <name> with --account …` | the add-on runs as a user of another name: step 14 says how `ACCOUNTS` names it. If the add-on's user is gone for good, take the add-on away, as at the end of step 14. If you know no such add-on, somebody put a file with this name, such as `<name>.pem`, into `/etc/execution-substrate/secret-store/`, where only the files of this script belong: move it to another folder |",
		"| `Vault still holds secrets of the add-on <name>: …` | somebody else stores them again, or gave them names that the script cannot delete. The add-on has no rights any more. Look in the audit log (Notes) for who stored them, then run the command at the end of step 14 again |",
		"| `[fail] Vault holds something that this script did not make: <n> wrapped answers that Vault did not revoke` | step 8. If it stays, `journalctl -u vault` on the host says why |")
	for _, line := range []string{`FOR_EVERYBODY = ("identity/oidc/", "sys/decode-token", "sys/internal/", "sys/replication/", "sys/storage/raft/bootstrap/")`, `MOVES_ANSWERS = ("cubbyhole/", "sys/wrapping/")`, `("comes from", path)`, `("starts", unit.binary)`, `f"{L.unit} {how} {path}, which others can change: {exc}"`} {
		if !strings.Contains(script, line) {
			t.Errorf("the script no longer has %s, which the runbook goes by", line)
		}
	}

	// The runbook's note about the probe of the host firewall has to go when
	// the probe no longer looks for Vault.
	firewall := mustRead(t, "scripts/internal/remote_alpha_host_firewall.py")
	assertContainsAll(t, "scripts/internal/remote_alpha_host_firewall.py", firewall,
		`{"label": "vault", "kind": "tcp", "host": vault, "port": settings["vault_port"], "expect": "connected"},`, `print(f"host to Vault source: unknown (no connection to `)
	assertContainsAll(t, vaultSetupRunbook, runbook, "so it prints `FAIL vault` and `FAIL host to Vault source: unknown` once the new Vault runs.")

	assertContainsAll(t, ".docs/system_overview/remote_supported_host_alpha.md", compactText(mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md")),
		"The reset helper and the workload-auth bootstrap must not be used on it.",
		"a run of that ES that reads a secret from Vault fails, while the ES answers as ready. The runbook [Secret Store Setup](../../.runbooks/system/Governed%20Execution%20ES%20Secret%20Store%20Setup.md), \"Rolling ES back\", says how to find out before a rollback and what the ways out are.")
	assertContainsAll(t, vaultSetupRunbook, compactText(runbook),
		"It does what step 8 does, and then makes one more key for each service that you name. `/etc/execution-substrate/secret-store/ags.json` and `egs.json` name the new keys last, with their public keys. Nothing else is different yet: AGS and EGS sign with the keys that their configurations name. Step 13 is the second half. Repeat it only if you want yet another key. A new key locks nobody out: whoever can log in as AGS or EGS, or has the unseal key, can sign with the new key too. Do step 10 or 11 for that. After a run that failed, was stopped or was cut off, look at `ags.json` and `egs.json` first, because the new key may be there already. Step 8 puts right what such a run left behind.",
		"If it is a signing key, the settings file of its service can also be an old copy: see the line `<file> does not name <key>, …`.",
		"| the next lines name what Vault holds that this script did not make. Find out who made it. When it is gone, do step 12 again |",
		"| find out who made it, as in the lines above. Then do step 8, which deletes the key, and step 12 again |",
		"| the service goes on signing. Put the newest file of this Vault back, for example from a backup, and do step 8. If you do not have it, remove the file with `sudo rm <file>` and do step 8: it writes the file again with every key that Vault has for the service. A key that Vault no longer has is lost, and a service that signs with it needs the next one: step 12, and step 13 with `--new-store`. Compare their public keys with those that the readers of its signatures trust, as the script says. If nobody put an old file there, somebody changed Vault: look in the audit log (Notes) |")
	// What a new, an earlier or a sealed Vault means for services that sign
	// through it, and the way out.
	assertContainsAll(t, vaultSetupRunbook, compactText(runbook),
		"- **AGS and EGS sign through this Vault, once step 13 has moved them to its keys.** While it is sealed or stopped, they cannot sign: AGS publishes nothing, ES admits no run, and AGS, EGS and ES do not start.",
		"If AGS and EGS sign through it, they cannot sign from step 4 until step 13 has moved them to the new Vault.",
		"If AGS and EGS signed through the Vault from before, their configurations name keys that the new one does not have. Do not restart them, because they would not start. Do steps 5 and 6, and then step 13 with `--new-store`.",
		"AGS and EGS that sign through this Vault did not start while it was sealed, and ES does not start without EGS. Start them now. `reset-failed` makes systemd forget the starts that failed: after several of them within seconds it refuses the next one.",
		"sudo systemctl reset-failed egs ags es; sudo systemctl restart egs ags && sleep 5 && sudo systemctl restart es && sleep 5 && systemctl is-active egs ags es",
		"When only Vault was restarted, as in step 5, leave this out: a service that runs signs again as soon as Vault is open.",
		"When step 13 with `--new-store` is still to be done, do that instead: it restarts them.",
		"If AGS and EGS already sign through the new Vault, only a Vault that this script made can take its place, and they need step 13 afterwards.",
		"### 9. Go back to the Vault from before Never go back to a Vault that you left because of step 11: whoever has its unseal key can still sign there.",
		"| `apply failed: …; result rolled_back_unhealthy; …` (step 13) | the old configurations are back, but a service does not answer. If AGS and EGS had their keys in their configuration files until now, put the old programs back, because the new programs refuse the old configurations. Step 6 says whether Vault is sealed. If it is, run the first command of step 7. Then start the services with the second command of step 7, and run step 13 again, with the new programs in place |",
		"| `cannot tell which keys the rotation with the backup <folder> took from AGS and EGS: …` (step 13) | its `es.json` or `manifest.json` is damaged or gone, or somebody changed it. Put both back from a copy of the folder. If there is none, compare the last key in `/etc/execution-substrate/secret-store/ags.json` and `egs.json` with those that you know to be given up, and only then move the folder away, as the line says |",
		"| `<service>.json would get <key> again, the key that the rotation with the backup <folder> replaced: …` (step 13) | this Vault is an earlier one that has no newer key for the service, or `/etc/execution-substrate/secret-store/<service>.json` is an old copy. Do step 12: it makes a newer key, or says that the file is old and what to do then. After that do step 13 again |",
		"If AGS and EGS had moved to the keys of the Vault that you leave, do step 12 and then step 13 with `--new-store`. EGS has the earlier AGS key on its list of revoked ones, so it takes a new key.",
		"So make a new Vault: step 4. It makes new signing keys. Then do steps 5 and 6, and step 13 with `--new-store`. From then on ES accepts nothing that the old keys sign, and what AGS signed before has to be published again.",
		"This writes the newest keys of `ags.json` and `egs.json` into the configurations of AGS, EGS and ES, revokes the AGS key that was in use, empties ARS's index and restarts the four services. What AGS signed before has to be published again.",
		"ROTATE='<path of that checkout on the host>/"+rotationWrapper+"'",
		"\"sudo '$ROTATE' check $NEW_STORE\"", "'$ROTATE' apply $NEW_STORE\"", "The rotation goes on when the connection is lost.",
		"**When to use `--new-store`.** After a new Vault (step 4), or after going back to an earlier one (step 9), AGS and EGS name keys that the Vault does not have.",
		"Then `check` says that a service `signs with <key>, which is not among the keys in <file>`. If you made or changed the Vault yourself, set `NEW_STORE='--new-store'` and run both commands again. The services may be down by then.",
		"If you did not, somebody else changed the file or Vault: look in the audit log (Notes) first.",
		"It also says what else a host needs whose AGS and EGS still have their keys in their configuration files.",
		"It runs from an Execution-Substrate checkout of the merged commit on the host, which only root can change:",
		"The entries under `changes` say what will happen. The script does not ask Vault for a signature, so run step 6 too: it says whether Vault is sealed. If AGS already signs through this Vault, and it is sealed when you run them, both commands of this step refuse with `ARS, EGS, AGS and ES must all run, …`. When AGS and EGS still have their keys in their configuration files, and with `--new-store`, a sealed Vault shows in this step only once the services are down. An agent can run both commands of this step, because no key is shown or asked for.",
		"Then wait a minute and run the last command again: it shows what the rotation said. Expect `\"result\": \"rotated\"`. With any other result it has put the configurations back, or says what it could not put back.",
		"| `<service>.json signs with <key>, which is not among the keys in <file>. …` (step 13) | step 13, \"When to use `--new-store`\" |",
		"After step 13 this way is closed, because they could not sign any more.",
		"The services then need new signing keys from a new `init` (step 4), and step 13 with `--new-store` moves them there. Do both before that restart, at a time that suits you: until then the services work.",
	)
	rotation := mustRead(t, "scripts/internal/remote_alpha_rotate_signing_keys.py")
	assertContainsAll(t, "scripts/internal/remote_alpha_rotate_signing_keys.py", rotation, `add_argument("--new-store"`, "with --new-store\"", ", which is not among the keys in {path}. ",
		`"apply failed: {failure}; result {report['result']}{tail}"`, " again, the key that the rotation with the backup ", "cannot tell which keys the rotation with the backup ",
		`"ARS, EGS, AGS and ES must all run, `)
	assertContainsAll(t, vaultSetupScript, script, "`"+rotationWrapper+" apply --new-store`")
	// The commands between these two are run by the script's own tests.
	assertContainsAll(t, vaultSetupRunbook, compactText(runbook),
		"### If others could write to Vault's files Whoever could write to one of these files may have it open still, and nothing shows that. So Vault gets new files with the same content, and the old ones stay beside them. The line that `check` printed names the data folder, `data-<time>`. Put this time in here, five times. Keep the `chmod 700`: without it others can open the new files too, while they are made.",
		"Then do step 8, which starts Vault and asks for the unseal key. If Vault does not accept the key, or if the script says that a signing key is another one or is missing, somebody has put other data there: do step 11. If everything is as it should be, the data is that of your Vault. It can still be an older state of it, so store the secrets that ES and the add-ons read again. Then delete the old files, with `sudo rm -r /var/lib/execution-substrate-vault/open-<time>`.",
		"If the first line stays, systemd gives the variable to every service: look for it in `systemctl show-environment` and in `/etc/systemd/system.conf`, and take it out there |")

	// A rollback of ES cannot say that its runs have lost their Vault, so the
	// two places where an operator decides about it do.
	assertContainsAll(t, vaultSetupRunbook, compactText(runbook),
		"- **Runs that read secrets from that Vault fail from then on.** Find out in step 3 whether the host has such runs. An older ES can bring them back later: read \"Rolling ES back\" below before you roll an ES upgrade back.",
		"So after step 4 every run that reads a secret from Vault fails, and all others work as before. If you need runs that read secrets, stop here.",
		"## Rolling ES back The rollback of an ES upgrade (`scripts/remote_alpha_upgrade_es.sh rollback`) can bring back an older ES that gives its runs a login for Vault. That ES starts and answers as ready, and neither the rollback nor a health check says that its runs can no longer read a secret from Vault.",
		"- As long as AGS and EGS do not sign through the new Vault, bring the Vault from before back too: step 9, then open it with its own unseal key.",
		"ssh \"$BOX_SSH\" \"sudo rm "+field("services_dir")+"/<service>.pem\"",
	)
	assertContainsAll(t, ".docs/system_overview/boundaries.md", mustRead(t, ".docs/system_overview/boundaries.md"),
		"The Vault that keeps the services' own secrets is not part of this proof: its setup is `scripts/vault_setup.sh` ([secret store](secret_store.md), section 7)")
}
