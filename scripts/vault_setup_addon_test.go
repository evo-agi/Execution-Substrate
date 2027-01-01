package scripts_test

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"execution-substrate/internal/secretstore"
)

// The Vault keeps the secrets of an add-on that the owner names once, and the
// operator stores and deletes them without a root token of their own.
func TestVaultSetupKeepsTheSecretsOfAnAddOn(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	before := h.inside(t)

	h.addons = []string{"mags"}
	pastesKey := [2]string{"Unseal key (not shown while you type or paste): ", h.key + "\n"}
	h.run(t, "configure --addon mags", pastesKey).requireGood(t)
	mags := h.store(t, "mags")
	reads := func(want string) {
		t.Helper()
		value, err := mags.Read(t.Context(), "agent-runs")
		if want == "" && !errors.Is(err, secretstore.ErrNotFound) || want != "" && (err != nil || value != want) {
			t.Errorf("the add-on reads %q, %v; want %q", value, err, want)
		}
	}
	reads("")

	t.Run("its rights, word by word", func(t *testing.T) {
		root := h.root(t)
		if policy := root.call(t, http.MethodGet, "sys/policies/acl/mags", nil)["data"].(map[string]any)["policy"]; policy != `path "secrets/data/mags/*" { capabilities = ["read"] }`+"\n" {
			t.Errorf("the policy is %q", policy)
		}
		role := func(name string) map[string]any {
			data := root.call(t, http.MethodGet, "auth/cert/certs/"+name, nil)["data"].(map[string]any)
			if data["certificate"] != string(h.read(t, "etc/secret-store/"+name+"-ca.pem")) {
				t.Errorf("the role %s takes another CA than that of its login certificate", name)
			}
			return data
		}
		// What the first test holds for ES's role holds for this one.
		es, got := role("es"), role("mags")
		for field, value := range es {
			want := strings.ReplaceAll(fmt.Sprint(value), "secret-store-login/es", "secret-store-login/mags")
			switch field {
			case "certificate":
				continue
			case "token_policies", "policies":
				want = "[mags]"
			case "display_name":
				want = strings.ReplaceAll(want, "es", "mags")
			}
			if fmt.Sprint(got[field]) != want {
				t.Errorf("the role has %s %v, want %s", field, got[field], want)
			}
		}
		// The other services have what they had.
		root.call(t, http.MethodDelete, "sys/policies/acl/mags", nil)
		if h.inside(t) != before {
			t.Error("the add-on changed what the others have")
		}
	})
	// Later runs know the add-on without its name, and give it back its policy.
	// They also say when it has to read Vault's CA again, like every service.
	h.run(t, "check").requireFailure(t, "mags can do its work in Vault, and nothing else that was tried: ")
	if err := os.Remove(h.path("etc/vault/server.pem")); err != nil {
		t.Fatal(err)
	}
	repaired := h.run(t, "configure", pastesKey)
	repaired.requireGood(t)
	if !strings.Contains(repaired.output, "restart mags if it runs: ") {
		t.Errorf("Vault has another certificate, and nobody restarts the add-on:\n%s", repaired.output)
	}
	mags = h.store(t, "mags")
	reads("")

	const first, second = "sk-ant-api03-FIRST-value", "sk-ant-api03-second value"
	asksForSecret := "Secret mags/agent-runs (not shown while you type or paste): "
	t.Run("a secret is stored, replaced and deleted", func(t *testing.T) {
		stored := h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, pastesKey)
		if stored.code != 0 || stored.output != "the secret mags/agent-runs is stored, 24 characters\n" {
			t.Errorf("exit status %d:\n%s", stored.code, stored.output)
		}
		reads(first)
		// The terminal asks again for what cannot be a secret.
		replaced := h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, "\n"}, [2]string{asksForSecret, "kéy\n"}, [2]string{asksForSecret, strings.Repeat("x", 2049) + "\n"},
			[2]string{asksForSecret, second + "\n"}, pastesKey)
		if replaced.code != 0 || replaced.output != "the secret mags/agent-runs is stored, 25 characters. The value from before is gone\n" {
			t.Errorf("exit status %d:\n%s", replaced.code, replaced.output)
		}
		reads(second)
		if status, _ := h.root(t).request(t, http.MethodGet, "secrets/data/mags/agent-runs?version=1", nil); status != http.StatusNotFound {
			t.Errorf("Vault answers %d for the value from before", status)
		}
		for _, run := range []vaultSetupRun{stored, replaced} {
			for _, secret := range []string{first, second, h.key} {
				if strings.Contains(run.output+run.terminal, secret) {
					t.Errorf("a secret was shown:\n%s\n%s", run.output, run.terminal)
				}
			}
		}
		for path, data := range filesBelow(t, h.folder) {
			if strings.Contains(data, first) || strings.Contains(data, second) {
				t.Errorf("%s holds the secret", path)
			}
		}
		// Only the add-on reads it.
		for _, other := range []string{"ags", "egs", "es"} {
			settings := h.settings(t, other)
			settings.SecretStore.Role = "mags"
			store, err := settings.SecretStore.Open("mags")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Read(t.Context(), "agent-runs"); !errors.Is(err, secretstore.ErrRefused) {
				t.Errorf("%s logs in as the add-on: %v", other, err)
			}
		}
		h.run(t, "check").requireGood(t)

		deleted := h.run(t, "delete-secret mags/agent-runs", pastesKey)
		if deleted.code != 0 || deleted.output != "the secret mags/agent-runs is deleted\n" {
			t.Errorf("exit status %d:\n%s", deleted.code, deleted.output)
		}
		reads("")
		h.run(t, "delete-secret mags/agent-runs", pastesKey).requireFailure(t, "there is no secret mags/agent-runs")
		// No run leaves its root token behind: what is left are the test's own.
		own := h.root(t)
		was := len(own.names(t, "auth/token/accessors"))
		h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, pastesKey)
		h.run(t, "delete-secret mags/agent-runs", pastesKey)
		if left := len(own.names(t, "auth/token/accessors")); left != was {
			t.Errorf("Vault holds %d tokens after two runs, and %d before", left, was)
		}
	})

	t.Run("no secret goes to a Vault that is not open", func(t *testing.T) {
		wrong := [2]string{pastesKey[0], strings.Repeat("A", 43) + "=\n"}
		h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, wrong, wrong, wrong).requireFailure(t, "Vault does not accept this unseal key")
		reads("")
		h.systemctl(t, "stop")
		h.run(t, "put-secret mags/agent-runs").requireFailure(t, "Vault is not open: run this script's action unseal")
		h.systemctl(t, "start")
		h.run(t, "put-secret mags/agent-runs").requireFailure(t, "Vault is not open: run this script's action unseal")
		h.run(t, "unseal", pastesKey).requireOpen(t)
		h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, pastesKey)
		reads(first)
	})

	// Its settings are gone when a new Vault was begun and did not get ready.
	if err := os.Remove(h.path("etc/secret-store/mags.json")); err != nil {
		t.Fatal(err)
	}
	h.run(t, "check").requireFailure(t, "etc/secret-store/mags.json is missing or damaged: run configure")
	anew := h.run(t, "init", vaultInitAnswers...)
	anew.requireGood(t)
	if !strings.Contains(anew.terminal, "a new, empty Vault for AGS, EGS, ES, mags on this host") {
		t.Errorf("init does not name the add-on:\n%s", anew.terminal)
	}
	mags = h.store(t, "mags")
	reads("")

	t.Run("it is removed with all that it had", func(t *testing.T) {
		pastesKey[1] = h.key + "\n"
		h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, pastesKey)
		reads(first)
		accounts := h.addons
		h.addons = nil
		// A loss of power in the middle leaves its certificate, so the next run
		// still knows the add-on.
		prefix := h.prefix
		h.prefix = []string{"/usr/bin/env", "CUT_OFF=after remove_file 3"}
		if cut := h.run(t, "configure --remove-addon mags", pastesKey); cut.code == 0 {
			t.Fatalf("the run was not cut off:\n%s", cut.output)
		}
		h.prefix = prefix
		h.addons = accounts
		h.run(t, "check").requireFailure(t, "etc/secret-store/mags.json is missing or damaged: run configure")
		h.addons = nil
		removed := h.run(t, "configure --remove-addon mags", pastesKey)
		removed.requireGood(t)
		if !strings.Contains(removed.output, "the add-on mags is gone, with its secrets\n") {
			t.Errorf("the output does not say what is gone:\n%s", removed.output)
		}
		for path := range filesBelow(t, h.path("etc/secret-store")) {
			if strings.Contains(path, "mags") {
				t.Errorf("%s is still there", path)
			}
		}
		if status, answer := h.root(t).request(t, http.MethodGet, "secrets/metadata/mags/agent-runs", nil); status != http.StatusNotFound {
			t.Errorf("its secret is still there: %d, %v", status, answer)
		}
		h.run(t, "configure", pastesKey).requireGood(t)
	})
}

func TestVaultSetupRefusesNamesForAddOnsAndSecrets(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	h := newHostWithoutVault(t, "/bin/false")
	for _, arguments := range [][]string{
		{"configure", "--addon", ""}, {"configure", "--addon", "Mags"}, {"configure", "--addon", "1mags"}, {"configure", "--addon", "mags-"}, {"configure", "--addon", "a--b"},
		{"configure", "--addon", "../es"}, {"configure", "--addon", strings.Repeat("m", 64)}, {"configure", "--addon", "mags\n"},
		// Their files or their policy would be those of somebody else.
		{"configure", "--addon", "ags"}, {"configure", "--addon", "es"}, {"configure", "--addon", "vault"}, {"configure", "--addon", "root"}, {"configure", "--addon", "default"},
		{"configure", "--addon", "default-ceiling"}, {"configure", "--addon", "vault-ca"}, {"configure", "--addon", "ags-key"},
		// Nobody reads secrets there.
		{"put-secret", "ags/token"}, {"put-secret", "mags/agent-runs"}, {"put-secret", "es"}, {"put-secret", "es/"}, {"put-secret", "es/Token"}, {"put-secret", "es/a/b"},
		{"put-secret", "es/../ags/token"}, {"delete-secret", "es/token?version=1"}, {"delete-secret", "/token"},
	} {
		command := h.command(t, h.layout, nil, arguments...)
		out, _ := command.CombinedOutput()
		if last := arguments[len(arguments)-1]; command.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "lower-case letters") {
			t.Errorf("%q: %v\n%s", last, command.ProcessState, out)
		}
	}
	// Only an add-on that this host has can go, and not one that the same run names.
	for _, arguments := range [][]string{{"--remove-addon", "mags"}, {"--addon", "mags", "--remove-addon", "mags"}} {
		command := h.command(t, h.layout, nil, append([]string{"configure"}, arguments...)...)
		out, _ := command.CombinedOutput()
		if command.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "--remove-addon mags: this host has the add-ons (none)") {
			t.Errorf("%q: %v\n%s", arguments, command.ProcessState, out)
		}
	}
	// These are fine: what is missing then is the terminal.
	for _, name := range []string{"m", "mags-2", strings.Repeat("m", 63), "keys", "vault-door"} {
		arguments := []string{"configure", "--addon", name}
		for _, service := range []string{"ags", "egs", "es", name} {
			arguments = append(arguments, "--account", service+"="+h.accounts["ags"])
		}
		if out, _ := h.command(t, h.layout, nil, arguments...).CombinedOutput(); !strings.Contains(string(out), "this needs a terminal") {
			t.Errorf("%s: %s", name, out)
		}
	}
}
