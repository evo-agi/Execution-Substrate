package scripts_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
		own := h.policyName(t, "mags")
		if policy := root.call(t, http.MethodGet, "sys/policies/acl/"+own, nil)["data"].(map[string]any)["policy"]; policy != `path "secrets/data/mags/*" { capabilities = ["read"] }`+"\n" {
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
				want = "[" + own + "]"
			case "display_name":
				want = strings.ReplaceAll(want, "es", "mags")
			}
			if fmt.Sprint(got[field]) != want {
				t.Errorf("the role has %s %v, want %s", field, got[field], want)
			}
		}
		// The other services have what they had.
		root.call(t, http.MethodDelete, "sys/policies/acl/"+own, nil)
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
		if stored.code != 0 || !strings.HasSuffix(stored.output, "the secret mags/agent-runs is stored, 24 characters\n") {
			t.Errorf("exit status %d:\n%s", stored.code, stored.output)
		}
		reads(first)
		// The terminal asks again for what cannot be a secret.
		replaced := h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, "\n"}, [2]string{asksForSecret, "kéy\n"}, [2]string{asksForSecret, strings.Repeat("x", 2049) + "\n"},
			[2]string{asksForSecret, " " + first + "\n"}, [2]string{asksForSecret, first + " \n"}, [2]string{asksForSecret, first + "\n" + first + "\n"}, [2]string{asksForSecret, first + "\nan unfinished line"},
			[2]string{asksForSecret, second + "\n"}, pastesKey)
		if replaced.code != 0 || !strings.Contains(replaced.output, "the secret mags/agent-runs is stored, 25 characters\n") || !strings.HasSuffix(replaced.output, "\nthe value from before is deleted\n") {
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
		if deleted.code != 0 || !strings.Contains(deleted.output, "the secret mags/agent-runs is deleted\n") {
			t.Errorf("exit status %d:\n%s", deleted.code, deleted.output)
		}
		reads("")
		h.run(t, "delete-secret mags/agent-runs", pastesKey).requireFailure(t, "there is no secret mags/agent-runs")
		// No run leaves its root token behind, or that of anybody else.
		for _, run := range []func() vaultSetupRun{
			func() vaultSetupRun {
				return h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, pastesKey)
			},
			func() vaultSetupRun { return h.run(t, "delete-secret mags/agent-runs", pastesKey) },
		} {
			older := h.root(t)
			if got := run(); got.code != 0 || !strings.Contains(got.output, "old tokens revoked: ") {
				t.Errorf("exit status %d:\n%s", got.code, got.output)
			}
			if status, _ := older.request(t, http.MethodGet, "auth/token/lookup-self", nil); status != http.StatusForbidden {
				t.Errorf("a token from before the run still works: %d", status)
			}
			if tokens := h.root(t).names(t, "auth/token/accessors"); len(tokens) != 1 {
				t.Errorf("Vault holds %d tokens, want only the test's own", len(tokens))
			}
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
	for _, line := range []string{"a new, empty Vault for AGS, EGS, ES, mags on this host", "- Secrets that you stored with put-secret have to be stored again."} {
		if !strings.Contains(anew.terminal, line) {
			t.Errorf("init does not say %q:\n%s", line, anew.terminal)
		}
	}
	mags = h.store(t, "mags")
	reads("")

	t.Run("it is removed with all that it had", func(t *testing.T) {
		pastesKey[1] = h.key + "\n"
		h.run(t, "put-secret mags/agent-runs", [2]string{asksForSecret, first + "\n"}, pastesKey)
		reads(first)
		accounts := h.addons
		h.addons = nil
		// After a loss of power in the middle one file is enough for the next run
		// to know the add-on.
		prefix := h.prefix
		h.prefix = []string{"/usr/bin/env", "CUT_OFF=after remove_file 3"}
		if cut := h.run(t, "configure --remove-addon mags", pastesKey); cut.code == 0 {
			t.Fatalf("the run was not cut off:\n%s", cut.output)
		}
		h.prefix = prefix
		h.addons = accounts
		h.run(t, "check").requireFailure(t, "etc/secret-store/mags.json is missing or damaged: run configure, with --remove-addon mags if it was to go")
		h.addons = nil
		// The policy of its logins from before goes too, and not that of an
		// add-on whose name begins in the same way.
		root := h.root(t)
		for _, policy := range []string{"mags-login-0123456789abcdef", "mags-2"} {
			root.call(t, http.MethodPost, "sys/policies/acl/"+policy, map[string]any{"policy": `path "none" { capabilities = ["read"] }`})
		}
		removed := h.run(t, "configure --remove-addon mags", pastesKey)
		removed.requireFailure(t, "Vault holds something that this script did not make: policy mags-2")
		if strings.Contains(removed.output, "mags-login-0123456789abcdef") {
			t.Errorf("the policy from before is still there:\n%s", removed.output)
		}
		h.root(t).call(t, http.MethodDelete, "sys/policies/acl/mags-2", nil)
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

// addOnHost is a host with the add-on mags, and the answer with its unseal key.
func addOnHost(t *testing.T) (*vaultHost, [2]string) {
	t.Helper()
	h := newVaultHost(t)
	h.init(t)
	pastesKey := [2]string{"Unseal key (not shown while you type or paste): ", h.key + "\n"}
	h.addons = []string{"mags"}
	h.run(t, "configure --addon mags", pastesKey).requireGood(t)
	return h, pastesKey
}

// vaultLogin is the add-on's own login, for what the services' client never does.
type vaultLogin struct {
	*vaultRoot
}

func (h *vaultHost) login(t *testing.T, service string) vaultLogin {
	t.Helper()
	return h.loginWith(t, service, h.path("etc/secret-store"))
}

// loginWith takes the certificate and key of the service from another folder.
func (h *vaultHost) loginWith(t *testing.T, service, folder string) vaultLogin {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(folder, service+".pem"), filepath.Join(folder, service+"-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	l := vaultLogin{h.client(t)}
	l.client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{pair}
	if l.enter(t.Context(), service); l.token == "" {
		t.Fatalf("%s cannot log in", service)
	}
	return l
}

// enter logs in, or leaves no token.
func (l vaultLogin) enter(ctx context.Context, service string) {
	l.token = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, l.address+"/v1/auth/cert/login", strings.NewReader(fmt.Sprintf(`{"name": %q}`, service)))
	if err != nil {
		return
	}
	response, err := l.client.Do(request)
	if err != nil {
		return
	}
	defer response.Body.Close()
	var answer struct {
		Auth struct {
			Token string `json:"client_token"`
		}
	}
	if json.NewDecoder(response.Body).Decode(&answer) == nil {
		l.token = answer.Auth.Token
	}
}

// use opens a wrapped answer.
func (l vaultLogin) use(ctx context.Context, token string) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, l.address+"/v1/sys/wrapping/unwrap", nil)
	if err != nil {
		return
	}
	request.Header.Set("X-Vault-Token", token)
	if response, err := l.client.Do(request); err == nil {
		_ = response.Body.Close()
	}
}

// read asks for path and returns what Vault says, or nothing.
func (l vaultLogin) read(ctx context.Context, path string) string {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, l.address+"/v1/"+path, nil)
	if err != nil {
		return ""
	}
	request.Header.Set("X-Vault-Token", l.token)
	response, err := l.client.Do(request)
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return string(body)
}

// wrap has Vault keep its answer under a token of its own, and returns that.
func (l vaultLogin) wrap(ctx context.Context, path, ends string) (string, error) {
	return l.wrapAs(ctx, http.MethodGet, path, "", ends)
}

// move has the answer that this token opens kept under another one.
func (l vaultLogin) move(ctx context.Context, ends string) (string, error) {
	return l.wrapAs(ctx, http.MethodPost, "sys/wrapping/unwrap", "", ends)
}

func (l vaultLogin) wrapAs(ctx context.Context, method, path, body, ends string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, method, l.address+"/v1/"+path, strings.NewReader(body))
	if err != nil {
		return "", err
	}
	if l.token != "" {
		request.Header.Set("X-Vault-Token", l.token)
	}
	request.Header.Set("X-Vault-Wrap-TTL", ends)
	response, err := l.client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var answer struct {
		WrapInfo struct{ Token string } `json:"wrap_info"`
	}
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil || answer.WrapInfo.Token == "" {
		return "", fmt.Errorf("HTTP %d: %v", response.StatusCode, err)
	}
	return answer.WrapInfo.Token, nil
}

const asksForModelKey = "Secret mags/agent-runs (not shown while you type or paste): "

// Somebody may have read the login key of an add-on. The runbook has the
// operator remove its certificate and run configure, as for every service.
func TestVaultSetupTakesAStolenLoginKeyOfAnAddOnBack(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	if run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "sk-ant-api03-MODEL\n"}, pastesKey); run.code != 0 {
		t.Fatal(run.output)
	}
	stolen := h.settings(t, "mags")
	for _, name := range []string{"mags.pem", "mags-key.pem"} {
		if err := os.WriteFile(h.path("run", name), h.read(t, "etc/secret-store/"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stolen.SecretStore.ClientCertFile, stolen.SecretStore.ClientKeyFile = h.path("run/mags.pem"), h.path("run/mags-key.pem")
	thief := func() error {
		store, err := stolen.SecretStore.Open("mags")
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Read(t.Context(), "agent-runs")
		return err
	}
	if err := thief(); err != nil {
		t.Fatalf("the copy does not work before: %v", err)
	}
	if err := os.Remove(h.path("etc/secret-store/mags.pem")); err != nil {
		t.Fatal(err)
	}
	h.run(t, "check").requireFailure(t, "mags's login certificate: "+h.path("etc/secret-store/mags.pem")+" is missing: run configure")
	certificate := h.path("etc/secret-store/mags.pem")
	const repair = ": run this script's action configure"
	h.run(t, "put-secret mags/agent-runs").requireFailure(t, certificate+" is missing"+repair)
	// Once the host has the new certificate, Vault still takes the old one
	// until its role is written. The roles are those of AGS, EGS, ES and MAGS.
	prefix := h.prefix
	cutOff := func(at string) {
		t.Helper()
		h.prefix = []string{"/usr/bin/env", "CUT_OFF=" + at}
		if cut := h.run(t, "configure", pastesKey); cut.code == 0 {
			t.Fatalf("the run was not cut off:\n%s", cut.output)
		}
		h.prefix = prefix
	}
	// A run that is cut off can leave files that do not belong together. Then
	// they do not say what Vault takes, and put-secret does not even ask.
	old := h.read(t, "run/mags.pem")
	cutOff("after write_file mags-key.pem")
	h.run(t, "put-secret mags/agent-runs").requireFailure(t, certificate+" is missing"+repair)
	h.write(t, "etc/secret-store/mags.pem", old)
	h.run(t, "put-secret mags/agent-runs").requireFailure(t, h.path("etc/secret-store/mags-key.pem")+" is not the key of "+certificate+repair)
	cutOff("after write_file mags.pem")
	h.run(t, "put-secret mags/agent-runs").requireFailure(t, certificate+" is not valid under "+h.path("etc/secret-store/mags-ca.pem")+repair)
	cutOff("before ensure_role 4")
	replaces := [][2]string{{asksForModelKey, "sk-ant-api03-REPLACED\n"}, pastesKey}
	const another = "Vault does not have the login of mags that this host has, or not that one alone, and another one could read the secret, " +
		"so it was not stored: run this script's action configure, then this again"
	h.run(t, "put-secret mags/agent-runs", replaces...).requireFailure(t, another)
	if err := thief(); err != nil {
		t.Fatalf("the copy does not work while the role is the old one: %v", err)
	}

	// The thief logs in once more, just before the role is written, and asks
	// with that login from then on. It is good for 60 seconds, but not for this.
	// Here they also have a login of AGS, which gets a new certificate too.
	reads, signs, since := h.loginWith(t, "mags", h.path("run")), h.login(t, "ags"), time.Now()
	uses := func(want int, when string) {
		t.Helper()
		got, _ := reads.request(t, http.MethodGet, "secrets/data/mags/agent-runs", nil)
		signed, _ := signs.request(t, http.MethodPost, "transit/sign/ags-signing-1", map[string]any{"input": "YQ=="})
		if took := time.Since(since); took > 55*time.Second {
			t.Fatalf("%s: after %v the logins can have ended by themselves, so this shows nothing", when, took)
		}
		if got != want || signed != want {
			t.Errorf("%s, a login from before the new certificate gets HTTP %d for the secret and %d for a signature, want %d", when, got, signed, want)
		}
	}
	uses(http.StatusOK, "before configure")
	h.remove(t, "etc/secret-store/ags.pem")
	run := h.run(t, "configure", pastesKey)
	uses(http.StatusForbidden, "right after configure")
	if run.requireGood(t); strings.Count(run.output, " deleted: no login from before has its rights any more\n") != 2 {
		t.Errorf("the operator does not hear of it:\n%s", run.output)
	}
	if err := thief(); !errors.Is(err, secretstore.ErrRefused) {
		t.Errorf("the stolen key still opens Vault: %v", err)
	}
	if value, err := h.store(t, "mags").Read(t.Context(), "agent-runs"); err != nil || value != "sk-ant-api03-MODEL" {
		t.Errorf("the add-on reads %q, %v", value, err)
	}

	// What gives a login from before its rights again keeps every secret out.
	h.root(t).call(t, http.MethodPut, "sys/policies/acl/mags-login-0123456789abcdef", map[string]any{"policy": `path "secrets/data/mags/*" { capabilities = ["read"] }`})
	h.run(t, "put-secret mags/agent-runs", replaces...).requireFailure(t, another)
	h.run(t, "configure", pastesKey).requireGood(t)
	h.root(t).call(t, http.MethodDelete, "auth/cert/certs/mags", nil)
	h.run(t, "put-secret mags/agent-runs", replaces...).requireFailure(t, another)
	h.run(t, "configure", pastesKey).requireGood(t)
	if run := h.run(t, "put-secret mags/agent-runs", replaces...); run.code != 0 {
		t.Errorf("exit status %d:\n%s", run.code, run.output)
	}
	if value, err := h.store(t, "mags").Read(t.Context(), "agent-runs"); err != nil || value != "sk-ant-api03-REPLACED" {
		t.Errorf("the add-on reads %q, %v", value, err)
	}
}

// put-secret asks for no secret that somebody else could read, or that the
// service could soon not read any more.
func TestVaultSetupAsksForNoSecretWithoutAGoodLogin(t *testing.T) {
	t.Parallel()
	h, _ := addOnHost(t)
	certificate, key := h.path("etc/secret-store/mags.pem"), h.path("etc/secret-store/mags-key.pem")
	// A certificate lasts 3650 days here.
	h.runWith(t, map[string]any{"renew_days": 3651}, "put-secret mags/agent-runs").
		requireFailure(t, certificate+" ends in less than 3651 days: run this script's action configure")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	h.run(t, "put-secret mags/agent-runs").requireFailure(t, key+" has the mode 644, not 640: run this script's action configure")
}

// Some paste the secret as soon as the script runs, or more than it asks for.
// That does not show, goes to no other program, and what is stored is the
// answer to the question.
func TestVaultSetupHidesASecretThatIsPastedEarly(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	prefix := h.prefix
	h.prefix = []string{"/usr/bin/env", "PAUSE=vault_as_set_up"}
	h.oneWindow = true
	run := h.run(t, "put-secret mags/agent-runs", [2]string{"paused", "sk-ant-api03-TOO-EARLY\n"}, [2]string{asksForModelKey, "sk-ant-api03-MODEL\n"}, pastesKey)
	if run.code != 0 || strings.Contains(run.terminal, "sk-ant-") {
		t.Errorf("exit status %d:\n%s", run.code, run.terminal)
	}
	// The rest of a paste can come after the last answer. The shell must not get it.
	h.prefix = []string{"/usr/bin/env", "PAUSE=Vault.make_root_token"}
	run = h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "sk-ant-api03-MODEL\n"}, pastesKey, [2]string{"paused", "sk-ant-api03-TOO-LATE\n"})
	if run.code != 0 || strings.Contains(run.terminal, "sk-ant-") {
		t.Errorf("exit status %d:\n%s", run.code, run.terminal)
	}
	h.oneWindow = false
	h.prefix = prefix
	if value, err := h.store(t, "mags").Read(t.Context(), "agent-runs"); err != nil || value != "sk-ant-api03-MODEL" {
		t.Errorf("the add-on reads %q, %v", value, err)
	}
}

// Each file of an add-on is enough to know it by: a run that is cut off can end
// after any of them.
func TestVaultSetupKnowsAnAddOnByEachOfItsFiles(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	pastesKey := [2]string{"Unseal key (not shown while you type or paste): ", h.key + "\n"}
	h.addons = []string{"mags"}
	prefix := h.prefix
	// The first file that is written for it is its private key.
	h.prefix = []string{"/usr/bin/env", "CUT_OFF=after write_file mags-key.pem"}
	if cut := h.run(t, "configure --addon mags", pastesKey); cut.code == 0 {
		t.Fatalf("the run was not cut off:\n%s", cut.output)
	}
	h.prefix = prefix
	here := 0
	for path := range filesBelow(t, h.path("etc/secret-store")) {
		if strings.Contains(path, "mags") {
			here++
		}
	}
	if here != 1 {
		t.Fatalf("%d files of the add-on are there, want its private key only", here)
	}
	h.run(t, "configure", pastesKey).requireGood(t)
	h.addons = nil
	h.run(t, "configure --remove-addon mags", pastesKey).requireGood(t)
	for _, name := range []string{"mags.pem", "mags-ca.pem", "mags-key.pem", "mags.json"} {
		h.write(t, "etc/secret-store/"+name, []byte("left"))
		out, _ := h.command(t, h.layout, nil, append([]string{"check"}, h.accountOptions()...)...).CombinedOutput()
		if !strings.Contains(string(out), "the user mags does not exist on this host: name the user of the add-on mags with --account mags=USER, "+
			"or take the add-on away with configure --remove-addon mags") {
			t.Errorf("with only %s: %s", name, out)
		}
		h.run(t, "configure --remove-addon mags", pastesKey).requireGood(t)
		if _, err := os.Stat(h.path("etc/secret-store", name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", name, err)
		}
	}
}

// The command that opens Vault after a restart of the host names no users, so
// no missing one may keep Vault shut.
func TestVaultSetupOpensVaultWithoutTheUserOfAnAddOn(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	h.systemctl(t, "stop")
	h.systemctl(t, "start")
	h.addons = nil
	h.run(t, "unseal", pastesKey).requireOpen(t)
	// Nor does a secret need it.
	if run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "sk-ant-api03-MODEL\n"}, pastesKey); run.code != 0 {
		t.Errorf("exit status %d:\n%s", run.code, run.output)
	}
	if run := h.run(t, "delete-secret mags/agent-runs", pastesKey); run.code != 0 {
		t.Errorf("exit status %d:\n%s", run.code, run.output)
	}
}

// One command can name two add-ons, and a name can have 63 characters.
func TestVaultSetupTakesTwoAddOnsAtOnce(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	name := strings.Repeat("m", 63)
	// As root, each needs a user of its own, and a service may run as root.
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	h.accounts[name] = current.Username
	h.addons = []string{name, "mags"}
	pastesKey := [2]string{"paste): ", h.key + "\n"}
	h.run(t, "configure --addon "+name+" --addon mags", pastesKey).requireGood(t)
	for _, addon := range h.addons {
		h.login(t, addon)
	}
	// The same run cannot keep one and take it away.
	out, _ := h.command(t, h.layout, nil, "configure", "--addon", "mags", "--remove-addon", "mags").CombinedOutput()
	if !strings.Contains(string(out), "--remove-addon mags: this host has the add-ons mags, "+name) {
		t.Errorf("%s", out)
	}
	// A new Vault does not take one away either.
	removal := h.command(t, h.layout, nil, "init", "--remove-addon", "mags")
	if out, _ := removal.CombinedOutput(); removal.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "--remove-addon with configure") {
		t.Errorf("%v: %s", removal.ProcessState, out)
	}
	h.addons = nil
	h.run(t, "configure --remove-addon "+name+" --remove-addon mags", pastesKey).requireGood(t)
	for path := range filesBelow(t, h.path("etc/secret-store")) {
		if strings.Contains(path, "mmm") || strings.Contains(path, "mags") {
			t.Errorf("%s is still there", path)
		}
	}
	if roles := h.root(t).names(t, "auth/cert/certs"); !slices.Equal(roles, []string{"ags", "egs", "es"}) {
		t.Errorf("Vault has the roles %q", roles)
	}
}

// Somebody with a root token can have stored secrets under names that put-secret
// refuses. The removal takes them too, or says what it left.
func TestVaultSetupRemovesEverySecretOfAnAddOn(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	root := h.root(t)
	for _, name := range []string{"agent-runs", "team/agent-runs", "team/inner/old", "team", "a%3Fb", "old%20key", "50%25"} {
		root.call(t, http.MethodPost, "secrets/data/mags/"+name, map[string]any{"data": map[string]any{"value": "sk-ant-api03-MODEL"}})
	}
	root.call(t, http.MethodPost, "secrets/data/mags-2/agent-runs", map[string]any{"data": map[string]any{"value": "another add-on's"}})
	h.addons = nil
	h.run(t, "configure --remove-addon mags", pastesKey).requireGood(t)
	root = h.root(t)
	if left := root.names(t, "secrets/metadata"); !slices.Equal(left, []string{"mags-2/"}) {
		t.Errorf("Vault still has the folders %q, want only that of the other add-on", left)
	}

	// A secret that is there after all.
	h.addons = []string{"mags"}
	h.run(t, "configure --addon mags", pastesKey).requireGood(t)
	h.addons = nil
	prefix := h.prefix
	// Somebody stores it again each time that the tool looks.
	h.prefix = []string{"/usr/bin/env", `STRANGER=["secrets_below", "POST", "secrets/data/mags/agent-runs", {"data": {"value": "x"}}]`}
	h.run(t, "configure --remove-addon mags", pastesKey).requireFailure(t, "Vault still holds secrets of the add-on mags: mags/agent-runs. Delete them with a root token, then run this again")
	h.prefix = prefix
	h.run(t, "configure --remove-addon mags", pastesKey).requireGood(t)
}

// A secret is replaced because somebody may have the one before, so that one
// must be gone, and the new one must be in no log.
func TestVaultSetupReplacesASecretForGood(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	put := func(value string) vaultSetupRun {
		t.Helper()
		run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, value + "\n"}, pastesKey)
		if run.code != 0 {
			t.Fatal(run.output)
		}
		return run
	}
	// The longest one that it takes.
	longest := strings.Repeat("LEAKED. ", 255) + "LEAKED.."
	put(longest)
	if value, err := h.store(t, "mags").Read(t.Context(), "agent-runs"); err != nil || value != longest {
		t.Errorf("the add-on reads %d characters, want %d: %v", len(value), len(longest), err)
	}
	gone := func(when string) {
		t.Helper()
		root := h.root(t)
		for version := 1; version <= 9; version++ {
			status, answer := root.request(t, http.MethodGet, fmt.Sprintf("secrets/data/mags/agent-runs?version=%d", version), nil)
			if status == http.StatusOK && !strings.Contains(fmt.Sprint(answer["data"]), "REPLACED") {
				t.Errorf("%s, version %d is still there: %v", when, version, answer["data"])
			}
		}
	}
	root := h.root(t)
	settings := map[string]any{"max_versions": 5, "cas_required": true, "delete_version_after": "24h"}
	root.call(t, http.MethodPost, "secrets/config", settings)
	repaired := h.run(t, "configure", pastesKey)
	repaired.requireGood(t)
	if !strings.Contains(repaired.output, "secrets engine secrets set to keep one value of each secret") {
		t.Errorf("configure does not say that it put the settings back:\n%s", repaired.output)
	}
	root = h.root(t)
	root.call(t, http.MethodPost, "secrets/config", map[string]any{"max_versions": 5})
	root.call(t, http.MethodPost, "secrets/metadata/mags/agent-runs", map[string]any{"max_versions": 7})
	for _, value := range []string{"by-hand-1", "by-hand-2", "by-hand-3", "LEAKED"} {
		root.call(t, http.MethodPost, "secrets/data/mags/agent-runs", map[string]any{"data": map[string]any{"value": value}})
	}
	root.call(t, http.MethodPost, "secrets/config", settings)
	// The secret has settings of its own too: with these Vault would refuse the
	// new value, or forget it after a second.
	root.call(t, http.MethodPost, "secrets/metadata/mags/agent-runs", map[string]any{"max_versions": 7, "cas_required": true, "delete_version_after": "1s"})

	// The add-on has its answer wrapped: Vault keeps a copy of the value under
	// a token of its own, which opens it once.
	wrapped := func() func() string {
		t.Helper()
		token, err := h.login(t, "mags").wrap(t.Context(), "secrets/data/mags/agent-runs", "1h")
		if err != nil {
			t.Fatal(err)
		}
		return func() string { return h.unwrap(t, token) }
	}
	if answer := wrapped()(); !strings.Contains(answer, "LEAKED") {
		t.Fatalf("a wrapped copy does not hold the value: %s", answer)
	}
	before := wrapped()
	// Somebody had Vault write everything into its log as it is.
	root.call(t, http.MethodDelete, "sys/audit/stdout", nil)
	root.call(t, http.MethodPut, "sys/audit/stdout", map[string]any{"type": "file", "options": map[string]any{"file_path": "stdout", "log_raw": "true"}})

	// Another log would get the secret too.
	folder := h.path("open-to-all")
	if err := errors.Join(os.Mkdir(folder, 0o700), os.Chmod(folder, 0o777)); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(folder, "other-log")
	root.call(t, http.MethodPut, "sys/audit/other", map[string]any{"type": "file", "options": map[string]any{"file_path": other, "log_raw": "true"}})
	refused := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "REPLACED\n"}, pastesKey)
	refused.requireFailure(t, "Vault also writes to the audit log other, which this script did not make and which could show the secret, so it was not stored: see the runbook")
	if strings.Contains(refused.output, "is stored") || strings.Contains(string(h.read(t, "open-to-all/other-log")), "REPLACED") {
		t.Errorf("the secret was sent:\n%s", refused.output)
	}
	// What the log has shown is worth nothing by then, although the run stored nothing.
	if !strings.Contains(refused.output, "audit log stdout had other settings. What the journal holds from before can have tokens and secrets as plain text\n") ||
		!bytes.Contains(h.read(t, "systemd/journal"), []byte(root.token)) {
		t.Fatalf("the journal does not hold a token that could still be good:\n%s", refused.output)
	}
	if status, _ := root.request(t, http.MethodGet, "auth/token/lookup-self", nil); status != http.StatusForbidden {
		t.Errorf("a token with all rights that the journal shows still works after the refusal: HTTP %d", status)
	}
	if answer := before(); !strings.Contains(answer, "wrapping token is not valid or does not exist") {
		t.Errorf("a wrapped copy that the journal can show still opens after the refusal: %s", answer)
	}
	h.root(t).call(t, http.MethodDelete, "sys/audit/other", nil)
	h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, h.key + "\n"}, pastesKey).
		requireFailure(t, "this secret is the unseal key of this Vault, so it was not stored: run this again with the secret")

	after := wrapped()
	run := put("REPLACED")
	if !strings.HasSuffix(run.output, "\nthe value from before is deleted\n") {
		t.Errorf("the output:\n%s", run.output)
	}
	gone("after put-secret")
	if own := h.root(t).call(t, http.MethodGet, "secrets/metadata/mags/agent-runs", nil)["data"].(map[string]any); own["delete_version_after"] != "0s" {
		t.Errorf("Vault forgets the secret after %v", own["delete_version_after"])
	}
	if answer := after(); !strings.Contains(answer, "wrapping token is not valid or does not exist") {
		t.Errorf("the wrapped copy of the value from before is still there: %s", answer)
	}
	if strings.Contains(string(h.read(t, "systemd/journal")), "REPLACED") {
		t.Error("the journal holds the new secret")
	}
	if value, err := h.store(t, "mags").Read(t.Context(), "agent-runs"); err != nil || value != "REPLACED" {
		t.Errorf("the add-on reads %q, %v", value, err)
	}
}

// unwrap opens an answer that Vault keeps under a token of its own.
func (h *vaultHost) unwrap(t *testing.T, token string) string {
	t.Helper()
	vault := h.client(t)
	vault.token = token
	_, answer := vault.request(t, http.MethodPost, "sys/wrapping/unwrap", nil)
	return fmt.Sprint(answer)
}

// A run of delete-secret that is cut off in the middle leaves its root token and
// the wrapped copies of the secret. The next one ends both, also though the
// secret is gone.
func TestVaultSetupEndsWhatADeletionLeft(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	h.root(t).call(t, http.MethodPost, "secrets/data/mags/agent-runs", map[string]any{"data": map[string]any{"value": "sk-ant-api03-MODEL"}})
	// The add-on has the secret wrapped all the time, twice each time: one copy
	// shows that it opens, the other is for later.
	ctx, stop := context.WithCancel(t.Context())
	ended, copies, addOn := make(chan struct{}), [][2]string{}, h.login(t, "mags")
	go func() {
		defer close(ended)
		for ctx.Err() == nil {
			var (
				pair [2]string
				errs [2]error
			)
			for i := range pair {
				pair[i], errs[i] = addOn.wrap(ctx, "secrets/data/mags/agent-runs", "1h")
			}
			if errs == [2]error{} {
				copies = append(copies, pair)
			} else {
				addOn.enter(ctx, "mags") // its login has ended
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	defer func() {
		stop()
		<-ended
	}()
	prefix := h.prefix
	h.prefix = []string{"/usr/bin/env", "PAUSE=ensure_engines", "CUT_OFF=before revoke_other_tokens 2"}
	if cut := h.run(t, "delete-secret mags/agent-runs", pastesKey); cut.code == 0 || !strings.Contains(cut.output, "the secret mags/agent-runs is deleted\n") {
		t.Fatalf("the run was not cut off after the deletion:\n%s", cut.output)
	}
	h.prefix = prefix
	stop()
	<-ended
	left := []string{}
	for _, pair := range copies {
		if strings.Contains(h.unwrap(t, pair[0]), "sk-ant-api03-MODEL") {
			left = append(left, pair[1])
		}
	}
	if len(left) == 0 {
		t.Fatalf("no copy of %d is there before the second run", len(copies))
	}
	h.run(t, "delete-secret mags/agent-runs", pastesKey).requireFailure(t, "there is no secret mags/agent-runs")
	for _, token := range left {
		if answer := h.unwrap(t, token); !strings.Contains(answer, "wrapping token is not valid or does not exist") {
			t.Errorf("a wrapped copy of the deleted secret is still there: %s", answer)
		}
	}
	if tokens := h.root(t).names(t, "auth/token/accessors"); len(tokens) != 1 {
		t.Errorf("Vault holds %d tokens, want only the test's own", len(tokens))
	}
}

// When Vault does not revoke the old tokens, put-secret fails, and says first
// that the secret is stored.
func TestVaultSetupSaysThatASecretIsStoredBeforeItFails(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	// Vault revokes one token, the test's own, and then no other. Somebody makes one meanwhile.
	h.root(t).call(t, http.MethodPost, "sys/quotas/rate-limit/slow", map[string]any{"path": "auth/token/revoke-accessor", "rate": 1, "interval": "1h"})
	prefix := h.prefix
	h.prefix = []string{"/usr/bin/env", `STRANGER=["ensure_engines", "POST", "auth/token/create-orphan", {}]`}
	run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "sk-ant-api03-MODEL\n"}, pastesKey)
	h.prefix = prefix
	run.requireFailure(t, "Vault still has 1 old token that it did not revoke: run this script's action configure")
	if !strings.Contains(run.output, "the secret mags/agent-runs is stored, 18 characters\n") {
		t.Errorf("the operator does not hear that the secret is stored:\n%s", run.output)
	}
	// The next run stops at that token before it does anything.
	for _, action := range []string{"put-secret", "delete-secret"} {
		asks := [][2]string{{asksForModelKey, "sk-ant-api03-OTHER\n"}, pastesKey}
		if action == "delete-secret" {
			asks = asks[1:]
		}
		run := h.run(t, action+" mags/agent-runs", asks...)
		run.requireFailure(t, "Vault still has 1 old token that it did not revoke: run this script's action configure")
		if strings.Contains(run.output, "the secret") {
			t.Errorf("%s went on with that token there:\n%s", action, run.output)
		}
	}
	if value, err := h.store(t, "mags").Read(t.Context(), "agent-runs"); err != nil || value != "sk-ant-api03-MODEL" {
		t.Errorf("the add-on reads %q, %v", value, err)
	}
}

// Every user of the host can have Vault wrap an answer, and open it or let it
// end while the script works. None of that holds anything up, hides a stranger's
// token or leaves a copy of a secret that has gone.
func TestVaultSetupGoesOnWhileOthersHaveAnswersWrapped(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	const secret = "secrets/data/mags/agent-runs"
	h.root(t).call(t, http.MethodPost, secret, map[string]any{"data": map[string]any{"value": "sk-ant-api03-MODEL"}})
	ctx, stop := context.WithCancel(t.Context())
	var wrapping sync.WaitGroup
	defer func() {
		stop()
		wrapping.Wait()
	}()
	// Those that end in the middle: by themselves, and because they are used.
	brief := h.login(t, "mags")
	wrapping.Go(func() {
		for ctx.Err() == nil {
			if _, err := brief.wrap(ctx, secret, "1s"); err != nil {
				brief.enter(ctx, "mags") // its login has ended
				time.Sleep(20 * time.Millisecond)
			}
		}
	})
	anyone := vaultLogin{h.client(t)}
	for range 4 {
		wrapping.Go(func() {
			for ctx.Err() == nil {
				if token, err := anyone.wrap(ctx, "sys/internal/ui/mounts", "1h"); err == nil {
					anyone.use(ctx, token)
				}
			}
		})
	}
	// Those that stay hold the secret.
	var (
		lock   sync.Mutex
		copies []string
	)
	service := h.login(t, "mags")
	wrapping.Go(func() {
		for ctx.Err() == nil {
			if token, err := service.wrap(ctx, secret, "1h"); err == nil {
				lock.Lock()
				copies = append(copies, token)
				lock.Unlock()
			} else {
				service.enter(ctx, "mags")
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	gone := func(when, value string) {
		t.Helper()
		lock.Lock()
		tokens := slices.Clone(copies)
		lock.Unlock()
		if len(tokens) == 0 {
			t.Fatalf("%s: nothing was wrapped, so this shows nothing", when)
		}
		for _, token := range tokens[max(0, len(tokens)-200):] {
			if answer := h.unwrap(t, token); strings.Contains(answer, value) {
				t.Errorf("%s, an answer with the secret can still be opened", when)
				return
			}
		}
	}

	run := h.run(t, "configure --new-signing-key ags", pastesKey)
	run.requireGood(t)
	if !strings.Contains(run.output, "\nanswers of Vault that were wrapped during this run: ") || !strings.Contains(run.output, ", one of them from secrets/data/mags/agent-runs. Revoked: ") {
		t.Errorf("the operator does not hear of it:\n%s", run.output)
	}
	if keys := len(h.settings(t, "ags").SigningKeys); keys != 2 {
		t.Errorf("AGS has %d signing keys, want the new one too", keys)
	}
	prefix := h.prefix
	h.prefix = []string{"/usr/bin/env", `STRANGER=["empty_vaults_policies", "POST", "auth/token/create-orphan", {}]`}
	h.run(t, "configure", pastesKey).requireFailure(t, "[fail] Vault holds something that this script did not make: 1 new token")
	h.prefix = prefix

	if run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "sk-ant-api03-REPLACED\n"}, pastesKey); run.code != 0 {
		t.Errorf("exit status %d:\n%s", run.code, run.output)
	}
	gone("after put-secret", "sk-ant-api03-MODEL")
	h.addons = nil
	h.run(t, "configure --remove-addon mags", pastesKey).requireGood(t)
	gone("after --remove-addon", "sk-ant-api03-")
}

// Somebody with a stolen login can have Vault wrap a secret, and then move the
// answer to another token, which needs no login. The operator has to hear of it,
// also when others have answers wrapped that hold nothing secret. The audit log
// has the path that the answer came from.
func TestVaultSetupNamesAnAnswerThatSomebodyMoved(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	const secret = "secrets/data/mags/agent-runs"
	h.root(t).call(t, http.MethodPost, secret, map[string]any{"data": map[string]any{"value": "sk-ant-api03-MODEL"}})
	ctx, stop := context.WithCancel(t.Context())
	var wrapping sync.WaitGroup
	defer func() {
		stop()
		wrapping.Wait()
	}()
	thief, anyone := h.login(t, "mags"), vaultLogin{h.client(t)}
	wrapping.Go(func() {
		for ctx.Err() == nil {
			_, _ = anyone.wrap(ctx, "sys/internal/ui/mounts", "1h")
			if token, err := thief.wrap(ctx, secret, "1h"); err == nil {
				holder := vaultLogin{&vaultRoot{address: thief.address, client: thief.client, token: token}}
				_, _ = holder.move(ctx, "1h")
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	run := h.run(t, "configure", pastesKey)
	run.requireGood(t)
	if !strings.Contains(run.output, ", one of them from sys/wrapping/unwrap. Revoked: ") {
		t.Errorf("the operator does not hear of it:\n%s", run.output)
	}
	if !bytes.Contains(h.read(t, "systemd/journal"), []byte(`"creation_path":"`+secret+`"`)) {
		t.Error("the audit log does not say where the answer came from")
	}
}

// Every user of the host can have some answers of Vault wrapped. The script has
// to know all of them, or it takes one for the work of somebody with a token.
// Vault says itself which paths need no login, so a new one of another version
// of Vault fails here.
func TestVaultSetupKnowsWhatVaultAnswersToEverybody(t *testing.T) {
	t.Parallel()
	h, _ := addOnHost(t)
	// Vault wraps no answer of these paths, or only for a service's login key.
	never := map[string]bool{"auth/cert/login": true, "sys/health": true, "sys/init": true, "sys/leader": true,
		"sys/mfa/validate": true, "sys/seal-status": true, "sys/unseal": true}
	bodies := map[string]string{
		"auth/cert/login":                      `{"name": "mags"}`,
		"sys/decode-token":                     `{"encoded_token": "AAAA", "otp": "abc"}`,
		"sys/mfa/validate":                     `{"mfa_request_id": "x", "mfa_payload": {"x": ["1"]}}`,
		"sys/storage/raft/bootstrap/answer":    `{"server_id": "x", "answer": "AAAA", "cluster_addr": "https://127.0.0.1:1"}`,
		"sys/storage/raft/bootstrap/challenge": `{"server_id": "x"}`,
	}
	stranger, parameter := vaultLogin{h.client(t)}, regexp.MustCompile(`\{[^}]*\}`)
	var paths, wrapped []string
	for path, about := range h.root(t).call(t, http.MethodGet, "sys/internal/specs/openapi", nil)["paths"].(map[string]any) {
		about := about.(map[string]any)
		if about["x-vault-unauthenticated"] != true {
			continue
		}
		path = parameter.ReplaceAllString(strings.TrimPrefix(path, "/"), "default")
		paths = append(paths, path)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if about[strings.ToLower(method)] == nil {
				continue
			}
			if _, err := stranger.wrapAs(t.Context(), method, path, bodies[path], "1h"); err == nil {
				wrapped = append(wrapped, path)
			}
		}
	}
	for _, path := range []string{"identity/oidc/.well-known/keys", "sys/decode-token", "sys/internal/ui/mounts", "sys/storage/raft/bootstrap/challenge"} {
		if !slices.Contains(wrapped, path) {
			t.Errorf("Vault did not wrap its answer from %s, so this shows less than it seems to: %q", path, wrapped)
		}
	}
	list, err := json.Marshal(paths)
	if err != nil {
		t.Fatal(err)
	}
	shown := strings.Fields(vaultSetupSays(t, `
for path in `+string(list)+`:
    other = "secrets/data/mags/agent-runs"
    if {tool.says_most([path, other]), tool.says_most([other, path])} != {other}:
        print(path)
`))
	slices.Sort(shown)
	if want := slices.Sorted(maps.Keys(never)); !slices.Equal(shown, want) {
		t.Errorf("the script takes an answer from these paths for the work of somebody with a login or a token: %q, want %q", shown, want)
	}
	for _, path := range wrapped {
		if never[path] {
			t.Errorf("a stranger had Vault wrap its answer from %s", path)
		}
	}
	// An answer that was moved can come from anywhere, so it is named before these.
	if got := vaultSetupSays(t, `print(tool.says_most(["sys/internal/ui/mounts", "sys/wrapping/unwrap", "sys/decode-token"]))`); got != "sys/wrapping/unwrap\n" {
		t.Errorf("the line names %q", got)
	}
}

// An entry of Vault's list of tokens can have no token behind it. Vault 2.2
// leaves one when a wrapped answer gets too large. Nobody can open anything
// with it, and Vault does not revoke it. It holds nothing up, and is no
// stranger's token.
func TestVaultSetupGoesOnWithAnEntryWithoutAToken(t *testing.T) {
	t.Parallel()
	h, pastesKey := addOnHost(t)
	nobody := vaultLogin{h.client(t)}
	token, err := nobody.wrap(t.Context(), "sys/internal/ui/mounts", "1h")
	if err != nil {
		t.Fatal(err)
	}
	// Each answer holds the one before, with more characters around it.
	for nobody.token = token; err == nil; {
		token, err = nobody.wrap(t.Context(), "cubbyhole/response", "1h")
		if err == nil {
			nobody.token = token
		}
	}
	root := h.root(t)
	empty := 0
	for _, accessor := range root.names(t, "auth/token/accessors") {
		if status, _ := root.request(t, http.MethodPost, "auth/token/lookup-accessor", map[string]any{"accessor": accessor}); status == http.StatusForbidden {
			empty++
		}
	}
	if empty != 1 {
		t.Fatalf("Vault lists %d entries without a token, want one: %v", empty, err)
	}
	if run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, "sk-ant-api03-MODEL\n"}, pastesKey); run.code != 0 {
		t.Errorf("exit status %d:\n%s", run.code, run.output)
	}
	h.run(t, "configure", pastesKey).requireGood(t)
	if left := h.root(t).names(t, "auth/token/accessors"); len(left) != 2 {
		t.Errorf("Vault lists %d tokens, want the test's own and the entry without one: then this shows something", len(left))
	}
}

// vaultSetupSays runs a few lines of Python in which tool is the script.
func vaultSetupSays(t *testing.T, lines string) string {
	t.Helper()
	needsLinuxHost(t)
	command := exec.Command("/usr/bin/python3", "-I", "-B", "-c", `
import collections, importlib.util, os, sys
spec = importlib.util.spec_from_file_location("vault_setup", sys.argv[1])
sys.modules["vault_setup"] = tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
`+lines, filepath.Join(executionSubstrateRepoRoot, "scripts/internal/vault_setup.py"))
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	return string(output)
}

// Vault can refuse a question about a token that it still has. Then the script
// asks again, a few times, and never about one that has gone or that is new.
// What Vault says about its list then counts only while the script's own token
// is good: without it, Vault refuses every question in the same way.
func TestVaultSetupAsksAgainAboutATokenThatVaultStillHas(t *testing.T) {
	t.Parallel()
	const want = `[{'token': 'good'}, {'token': 'slow'}] 1 [('empty', 1), ('gone', 1), ('good', 1), ('refused', 5), ('slow', 3)]
(1, [], 0)
(2, ['secrets/data/mags/agent-runs'], 0)
(0, ['sys/internal/ui/mounts'], 1)
answers of Vault that were wrapped during this run: 1, one of them from sys/internal/ui/mounts. Revoked: 0
['1 wrapped answer that Vault did not revoke']
answers of Vault that were wrapped during this run: 4, one of them from transit/sign/ags-signing-1. Revoked: 3
['1 wrapped answer that Vault did not revoke']
answers of Vault that were wrapped during this run: 3, one of them from cubbyhole/response. Revoked: 2
['1 wrapped answer that Vault did not revoke']
the own token is gone
`
	if got := vaultSetupSays(t, `
tool.time.sleep = lambda _: None
class Vault:
    own = True
    def __init__(self, *names, **answers):
        self.list, self.answers, self.asked = ["own", *names], answers, collections.Counter()
    def request(self, method, path, body):
        token = body["accessor"]
        if path == "auth/token/lookup-accessor":
            if token == "empty" or not self.own:
                return 403, {}
            return (200, self.answers[token]) if token in self.answers else (400, {})
        self.asked[token] += 1
        good = {"good": 1, "wrapped": 1, "slow": 3}.get(token, 99)
        return (200, {"token": token}) if self.asked[token] >= good else (400, {})
    def call(self, method, path):
        if not self.own:
            raise tool.Failure("the own token is gone")
        return {"data": {"accessor": "own"}}
    def names(self, path):
        return self.list
vault = Vault("new", "refused", "slow", "empty")
print(*tool.ask_about_tokens(vault, "revoke-accessor", ["gone", "slow", "good", "refused", "empty"]), sorted(vault.asked.items()))
print(tool.new_tokens(Vault("refused", "empty")))
wrapped = {"data": {"accessor": "wrapped", "policies": ["response-wrapping"], "path": "secrets/data/mags/agent-runs"}}
print(tool.new_tokens(Vault("refused", "empty", "wrapped", "stranger", wrapped=wrapped, stranger={"data": {"policies": ["root"]}})))
wrapped = {"data": {"accessor": "stuck", "policies": ["response-wrapping"], "path": "sys/internal/ui/mounts"}}
print(tool.new_tokens(Vault("stuck", stuck=wrapped)))
class WithNothingElse(Vault):
    def call(self, method, path):
        return {"data": {"accessor": "own"}} if path.startswith("auth/token/") else {"data": {}}
    def names(self, path):
        return self.list if path.startswith("auth/token/") else []
L = tool.Layout(services_dir=os.getcwd())
print(tool.strangers(L, WithNothingElse("stuck", stuck=wrapped), set()))
paths = {"good": "identity/oidc/.well-known/keys", "wrapped": "cubbyhole/response", "slow": "transit/sign/ags-signing-1"}
paths = {name: {"data": {"accessor": name, "policies": ["response-wrapping"], "path": path}} for name, path in paths.items()}
print(tool.strangers(L, WithNothingElse("stuck", *paths, stuck=wrapped, **paths), set()))
del paths["slow"]
print(tool.strangers(L, WithNothingElse("stuck", *paths, stuck=wrapped, **paths), set()))
vault = Vault("old")
vault.own = False
try:
    print(tool.ask_about_tokens(vault, "revoke-accessor", ["old"]))
except tool.Failure as exc:
    print(exc)
`); got != want {
		t.Errorf("it says:\n%s\nwant:\n%s", got, want)
	}
}

// Ctrl-C and a lost terminal at the question for a secret store nothing.
func TestVaultSetupStoresNothingWhenItIsStoppedAtTheSecret(t *testing.T) {
	t.Parallel()
	h, _ := addOnHost(t)
	for name, answer := range map[string]string{"Ctrl-C": "sk-\x03", "a lost terminal": "HANG UP"} {
		if run := h.run(t, "put-secret mags/agent-runs", [2]string{asksForModelKey, answer}); run.code != 1 || strings.Contains(run.output, "is stored") {
			t.Errorf("%s: exit status %d\n%s", name, run.code, run.output)
		}
	}
	if status, _ := h.root(t).request(t, http.MethodGet, "secrets/metadata/mags/agent-runs", nil); status != http.StatusNotFound {
		t.Errorf("something is stored: %d", status)
	}
}

func TestVaultSetupRefusesNamesForAddOnsAndSecrets(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	h := newHostWithoutVault(t, "/bin/false")
	for _, arguments := range [][]string{
		{"configure", "--addon", ""}, {"configure", "--addon", "Mags"}, {"configure", "--addon", "1mags"}, {"configure", "--addon", "mags-"}, {"configure", "--addon", "a--b"},
		{"configure", "--addon", "../es"}, {"configure", "--addon", strings.Repeat("m", 64)}, {"configure", "--addon", "mags\n"},
		{"configure", "--addon", "mags", "--addon", "Mags"},
		// Their files or their policy would be those of somebody else.
		{"configure", "--addon", "ags"}, {"configure", "--addon", "es"}, {"configure", "--addon", "vault"}, {"configure", "--addon", "root"}, {"configure", "--addon", "default"},
		{"configure", "--addon", "default-ceiling"}, {"configure", "--addon", "vault-ca"}, {"configure", "--addon", "ags-key"},
		{"configure", "--addon", "ags-login-21edaa53137dd01b"},
		// Vault keeps these policies for itself, and check tries this service.
		{"configure", "--addon", "response-wrapping"}, {"configure", "--addon", "control-group"}, {"configure", "--addon", "no-such-service"},
		// Nobody reads secrets there.
		{"put-secret", "ags/token"}, {"put-secret", "mags/agent-runs"}, {"put-secret", "es"}, {"put-secret", "es/"}, {"put-secret", "es/Token"}, {"put-secret", "es/a/b"},
		{"put-secret", "es/../ags/token"}, {"delete-secret", "es/token?version=1"}, {"delete-secret", "/token"}, {"put-secret", "es/no-such-secret"},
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
	for _, name := range []string{"m", "mags-2", strings.Repeat("m", 63), "keys", "vault-door", "mags-login", "ags-login-21edaa53137dd01"} {
		arguments := []string{"configure", "--addon", name}
		for _, service := range []string{"ags", "egs", "es", name} {
			arguments = append(arguments, "--account", service+"="+h.accounts["ags"])
		}
		if out, _ := h.command(t, h.layout, nil, arguments...).CombinedOutput(); !strings.Contains(string(out), "this needs a terminal") {
			t.Errorf("%s: %s", name, out)
		}
	}
}
