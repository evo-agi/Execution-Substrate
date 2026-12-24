package executionsubstrate_test

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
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
		"cgs/app/app.go":      {"internal/secretstores"},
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

// The documents say that no service uses the store. The first one that does
// has to change them.
func TestSecretStoreDocsSayWhetherAServiceUsesIt(t *testing.T) {
	_, users := secretStoreImportProblems(moduleImports(t))
	if len(users) != 0 {
		t.Errorf("%q use the secret store: say so in %s, section 1, .docs/system_overview/contracts.md, sections 3B and 3C, and PLANS.md, and then change this test", users, secretStoreDoc)
	}
	for path, sentence := range map[string]string{
		secretStoreDoc:                       "No service uses them yet: AGS and EGS still read their signing keys from their configuration files ([Signing keys](configuration.md#signing-keys)), and ES its Nomad token and result key from files.",
		".docs/system_overview/contracts.md": "No service uses the interface yet.",
		"PLANS.md":                           "(contract: `.docs/system_overview/secret_store.md`); no service uses it yet.",
	} {
		assertContainsAll(t, path, compactText(mustRead(t, path)), sentence)
	}
}

// secretStoreRules are the sentences and table rows of the contract that the
// code, the setup of a store or a service has to follow, in their order.
var secretStoreRules = []string{
	"The configuration keys on this page are proposed. The owner has not agreed to their names yet",
	"This contract is about the secrets of the services. It is not about workloads: a run never reaches this store",
	"- The private keys that a service signs with. They are made inside the store, and no service can read one out of it. Whoever has full rights in the store can (section 6).",
	"- The values a service presents to another system or uses itself, such as a token or a symmetric key. The service reads them.",
	"- the private keys of TLS certificates, the one for the login to the store included.",
	"- whatever opens the store itself after a restart, such as Vault's unseal key. It is never on the host.",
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
	"The statements of AGS and EGS are defined in the change that moves their keys into the store. Until then both sign whole documents with the keys in their configuration files.",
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
	"- Each signature asks the store. While the store is unavailable, what needs a signature fails, and what does not goes on.",
	"- The service logs each request to the store like every other outgoing request ([observability](observability.md)), with the name of the secret or key and without any value.",
	"| auth method `cert/` | one role for each service, named after `role`. It trusts the CA of that service's login certificate |",
	"| the tokens of each role | batch tokens that live 60 seconds at most, without Vault's policy `default`, and taken only from the host of the service |",
	"| secrets engine `transit/` | the signing keys, type `ed25519`, with export and plaintext backup off |",
	"| secrets engine `secrets/` | KV version 2. The secret `nomad-token` of the role `es` is at `es/nomad-token`, in the field `value` |",
	"| one policy for each role | `update` on `transit/sign/<key>` for each key the service signs with, and `read` on `secrets/data/<role>/*` if it reads secrets. Nothing else |",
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
	"A store can take Vault's place when it can do two things: give out a text by name to a caller it has authenticated, and sign a message of 4 KiB with an Ed25519 key that it does not give out.",
	"1. a package beside `internal/secretstore/vault` that implements the interface;",
	"2. a value for `type`, and its case in `internal/secretstore/storeconfig`;",
	"3. a pass of the tests in `internal/secretstore/secretstoretest`, which say what this page says in code.",
	"The last two exist only for tests, and no program can be configured to use them.",
	"Nothing that only Vault has may reach the interface. In particular, no service asks for Vault's short-lived Nomad tokens.",
	"- `internal/secretstore` owns the interface, the rules for names and sizes, and the checked signer. It owns no secret and decides nothing about who may have one.",
	"- `internal/secretstore/vault` owns everything that is particular to Vault. No other Go package outside of `internal/secretstore` names Vault's API for the services' own secrets.",
	"- Each service owns which secrets it asks for, under which names, and what a failure means to its callers.",
	"- The operator's setup owns the keys, roles and policies in the store.",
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
		"## 9. Open questions":              "`Reopened redesign seam`",
	} {
		assertContainsAll(t, secretStoreDoc, doc, heading+"\n\n"+class+"\n")
	}
	assertContainsAll(t, ".docs/system_overview/contracts.md", compactText(mustRead(t, ".docs/system_overview/contracts.md")),
		"## 3C. Secret Store Contract `Bounded slice rule` The services reach the secrets that they do not keep themselves through one interface, `internal/secretstore`: read a secret by its name, and have a message signed by a key that no service can read. The store is Vault, and only `internal/secretstore/vault` knows that.",
		"The contract is on its own page, [secret store](secret_store.md)",
		"The secret store contract (section 3C) replaces that: the keys move into a store that signs. AGS and EGS do not use it yet.",
	)
	assertContainsAll(t, secretStoreDoc, text,
		fmt.Sprintf("A secret is text of 1 byte to %d KiB. A message to sign is 1 byte to %d KiB.", secretstore.MaxSecretBytes>>10, secretstore.MaxMessageBytes>>10),
	)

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
