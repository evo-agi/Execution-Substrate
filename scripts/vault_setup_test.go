package scripts_test

// Tests for scripts/vault_setup.sh and scripts/internal/vault_setup.py.
//
// They run the tool against a real Vault, at a terminal of its own, with
// stand-ins for systemctl and journalctl (testdata/vault_setup). So
// they do not prove how systemd itself behaves. Run as root, they give Vault
// and each service an account of its own, so that the rights on the files
// count. Without root, as in CI, one account stands for all of them.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/testports"
)

// vaultHost is a host as the tool sees it, in a folder of its own.
type vaultHost struct {
	folder   string
	layout   map[string]any
	accounts map[string]string
	key      string // the unseal key that init showed last
	// prefix goes before the command that runs the tool.
	prefix []string
}

// vaultSetupRun is what one run of the tool did.
type vaultSetupRun struct {
	code int
	// output is what the tool printed, terminal what it wrote to the terminal.
	output, terminal string
}

var vaultInitAnswers = [][2]string{{"to go on: ", "new vault\n"}, {"when it is saved. ", "\n"}, {"paste it here (not shown): ", "$KEY\n"}}

// needsLinuxHost skips the test where the stand-in for systemctl cannot see
// processes. The tool is only for the Linux hosts that run the services.
func needsLinuxHost(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("needs /proc, as on the Linux hosts that the tool is for")
	}
}

func newVaultHost(t *testing.T) *vaultHost {
	t.Helper()
	needsLinuxHost(t)
	binary, err := exec.LookPath("vault")
	if err != nil {
		t.Skip("needs the vault binary on PATH (CI installs it)")
	}
	h := newHostWithoutVault(t, binary)
	t.Cleanup(func() { h.systemctl(t, "stop") })
	return h
}

func newHostWithoutVault(t *testing.T, binary string) *vaultHost {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	h := &vaultHost{folder: t.TempDir(), accounts: map[string]string{"vault": current.Username, "ags": current.Username, "egs": current.Username, "es": current.Username}}
	if os.Geteuid() == 0 {
		h.accounts = map[string]string{"vault": "nobody", "ags": "daemon", "egs": "bin", "es": "sys"}
		// The other accounts have to reach the folder.
		for above := h.folder; above != filepath.Dir(os.TempDir()) && above != "/"; above = filepath.Dir(above) {
			if info, err := os.Stat(above); err != nil || info.Mode().Perm()&0o011 != 0o011 {
				if err := os.Chmod(above, 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, folder := range []string{"systemd", "run", "tool/internal"} {
		if err := os.MkdirAll(filepath.Join(h.folder, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for to, from := range map[string]string{
		"systemd/systemctl.py":  "testdata/vault_setup/systemctl.py",
		"systemd/journalctl.py": "testdata/vault_setup/journalctl.py",
		// The tool runs only from a copy that no other account can change.
		"tool/vault_setup.sh":          "scripts/vault_setup.sh",
		"tool/internal/vault_setup.py": "scripts/internal/vault_setup.py",
	} {
		data, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, from))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.path(to), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(h.path("systemd", "journal"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.layout = map[string]any{
		"dropin":         h.path("etc/systemd/vault.service.d/50-execution-substrate.conf"),
		"server_dir":     h.path("etc/vault"),
		"services_dir":   h.path("etc/secret-store"),
		"data_parent":    h.path("var/vault"),
		"scratch_parent": h.path("run"),
		"lock":           h.path("run/lock"),
		"port":           testports.Reserve(t, testports.Scripts),
		"cluster_port":   testports.Reserve(t, testports.Scripts),
		"systemctl":      h.path("systemd/systemctl.py"),
		"journalctl":     h.path("systemd/journalctl.py"),
		"uid":            os.Geteuid(),
	}
	command := binary + " server -config=/etc/vault.d/vault.hcl"
	h.writeUnit(t, map[string]any{
		"installed": true, "enabled": false, "pid": 0, "user": h.accounts["vault"], "dropin": h.layout["dropin"],
		"package_exec": command, "exec": command, "override_exec": "",
	})
	return h
}

func (h *vaultHost) path(parts ...string) string {
	return filepath.Join(append([]string{h.folder}, parts...)...)
}

func (h *vaultHost) unit(t *testing.T) map[string]any {
	t.Helper()
	unit := map[string]any{}
	if err := json.Unmarshal(h.read(t, "systemd/unit.json"), &unit); err != nil {
		t.Fatal(err)
	}
	return unit
}

func (h *vaultHost) writeUnit(t *testing.T, unit map[string]any) {
	t.Helper()
	data, err := json.Marshal(unit)
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, "systemd/unit.json", data)
}

func (h *vaultHost) systemctl(t *testing.T, action string) {
	t.Helper()
	command := exec.Command(h.path("systemd/systemctl.py"), action, "vault.service")
	command.Dir = h.folder
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("systemctl %s: %v\n%s", action, err, out)
	}
}

func (h *vaultHost) read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(h.path(name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (h *vaultHost) write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(h.path(name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// replace changes a file that the tool made and keeps its owner and mode.
func (h *vaultHost) replace(t *testing.T, name, old, new string) {
	t.Helper()
	data := string(h.read(t, name))
	if strings.Count(data, old) != 1 {
		t.Fatalf("%s holds %q %d times, not once", name, old, strings.Count(data, old))
	}
	h.write(t, name, []byte(strings.Replace(data, old, new, 1)))
}

func (h *vaultHost) command(t *testing.T, layout map[string]any, answers any, arguments ...string) *exec.Cmd {
	t.Helper()
	layoutJSON, err := json.Marshal(layout)
	if err != nil {
		t.Fatal(err)
	}
	answersJSON, err := json.Marshal(answers)
	if err != nil {
		t.Fatal(err)
	}
	line := append(slices.Clone(h.prefix), "/usr/bin/python3", "-I", filepath.Join(executionSubstrateRepoRoot, "testdata/vault_setup/terminal.py"),
		h.path("tool/internal/vault_setup.py"), string(layoutJSON), string(answersJSON), h.path("run/output"))
	line = append(line, arguments...)
	command := exec.Command(line[0], line[1:]...)
	command.Dir = h.folder
	// A session of its own has no terminal.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if os.Geteuid() == 0 {
		// With sudo, root has its own group as an additional one too.
		command.SysProcAttr.Credential = &syscall.Credential{Groups: []uint32{0}}
	}
	return command
}

func (h *vaultHost) accountOptions() []string {
	return []string{"--account", "ags=" + h.accounts["ags"], "--account", "egs=" + h.accounts["egs"], "--account", "es=" + h.accounts["es"]}
}

// run runs one action at a terminal and answers its questions.
func (h *vaultHost) run(t *testing.T, action string, answers ...[2]string) vaultSetupRun {
	t.Helper()
	return h.runWith(t, nil, action, answers...)
}

func (h *vaultHost) runWith(t *testing.T, changes map[string]any, action string, answers ...[2]string) vaultSetupRun {
	t.Helper()
	layout := maps.Clone(h.layout)
	maps.Copy(layout, changes)
	if answers == nil {
		answers = [][2]string{}
	}
	command := h.command(t, layout, answers, append([]string{action}, h.accountOptions()...)...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", action, err, stderr.Bytes())
	}
	var result struct {
		Code                   int
		Key, Terminal, Problem string
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}
	run := vaultSetupRun{code: result.Code, output: string(h.read(t, "run/output")), terminal: result.Terminal}
	if result.Problem != "" {
		t.Fatalf("%s: %s\nterminal:\n%s\noutput:\n%s", action, result.Problem, result.Terminal, run.output)
	}
	if result.Key != "" {
		h.key = result.Key
	}
	return run
}

// init sets a new Vault up and requires that everything went well.
func (h *vaultHost) init(t *testing.T) vaultSetupRun {
	t.Helper()
	run := h.run(t, "init", vaultInitAnswers...)
	run.requireGood(t)
	return run
}

func (h *vaultHost) configure(t *testing.T) vaultSetupRun {
	t.Helper()
	return h.run(t, "configure", [2]string{"paste): ", h.key + "\n"})
}

func (r vaultSetupRun) requireGood(t *testing.T) {
	t.Helper()
	if r.code != 0 || strings.Contains(r.output, "[fail]") || !strings.HasSuffix(r.output, "Result: everything is as it should be\n") {
		t.Fatalf("exit status %d:\n%s\nterminal:\n%s", r.code, r.output, r.terminal)
	}
}

// requireOpen requires that the action unseal went well.
func (r vaultSetupRun) requireOpen(t *testing.T) {
	t.Helper()
	if r.code != 0 || !strings.HasSuffix(r.output, "Vault is open. The action check says whether the services can use it\n") {
		t.Fatalf("exit status %d:\n%s\nterminal:\n%s", r.code, r.output, r.terminal)
	}
}

// requireFailure requires that the run failed, and that wanted is one of the
// lines that say why, or a part of one.
func (r vaultSetupRun) requireFailure(t *testing.T, wanted ...string) {
	t.Helper()
	if r.code != 1 {
		t.Errorf("exit status %d, not 1:\n%s", r.code, r.output)
	}
	var reasons []string
	for _, line := range strings.Split(r.output, "\n") {
		if strings.HasPrefix(line, "[fail] ") || strings.HasPrefix(line, "vault setup: ") {
			reasons = append(reasons, line)
		}
	}
	for _, text := range wanted {
		if !slices.ContainsFunc(reasons, func(line string) bool { return strings.Contains(line, text) }) {
			t.Errorf("no reason says %q:\n%s", text, r.output)
		}
	}
}

// vaultRoot is a client with a root token of the test's own.
type vaultRoot struct {
	address string
	client  *http.Client
	token   string
}

// root makes a root token from the unseal key, as the tool does.
func (h *vaultHost) root(t *testing.T) *vaultRoot {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.read(t, "etc/secret-store/vault-ca.pem"))
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	r := &vaultRoot{address: fmt.Sprintf("https://127.0.0.1:%d", h.layout["port"]), client: &http.Client{Timeout: 30 * time.Second, Transport: transport}}
	attempt := r.call(t, http.MethodPut, "sys/generate-root/attempt", map[string]any{})
	answer := r.call(t, http.MethodPut, "sys/generate-root/update", map[string]any{"key": h.key, "nonce": attempt["nonce"]})
	mixed, err := base64.RawStdEncoding.DecodeString(answer["encoded_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []byte(attempt["otp"].(string)) {
		mixed[i] ^= c
	}
	r.token = string(mixed)
	return r
}

func (r *vaultRoot) request(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(method, r.address+"/v1/"+path, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Vault-Token", r.token)
	response, err := r.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	answer := map[string]any{}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &answer); err != nil {
			t.Fatalf("%s %s: %v in %s", method, path, err, data)
		}
	}
	return response.StatusCode, answer
}

func (r *vaultRoot) call(t *testing.T, method, path string, body any) map[string]any {
	t.Helper()
	status, answer := r.request(t, method, path, body)
	if status/100 != 2 {
		t.Fatalf("%s %s: HTTP %d, %v", method, path, status, answer["errors"])
	}
	return answer
}

// rights are the roles and policies of the services as Vault has them, without
// the CA of each role, which has to be the one in the service's file.
func (h *vaultHost) rights(t *testing.T) string {
	t.Helper()
	r := h.root(t)
	var found []any
	for _, service := range []string{"ags", "egs", "es"} {
		role := r.call(t, http.MethodGet, "auth/cert/certs/"+service, nil)["data"].(map[string]any)
		if role["certificate"] != string(h.read(t, "etc/secret-store/"+service+"-ca.pem")) {
			t.Errorf("the role %s takes another CA than that of its login certificate", service)
		}
		delete(role, "certificate")
		found = append(found, role, r.call(t, http.MethodGet, "sys/policies/acl/"+service, nil)["data"])
	}
	text, err := json.MarshalIndent(found, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func (r *vaultRoot) names(t *testing.T, path string) []string {
	t.Helper()
	status, answer := r.request(t, http.MethodGet, path+"?list=true", nil)
	if status == http.StatusNotFound {
		return nil
	}
	var names []string
	for _, name := range answer["data"].(map[string]any)["keys"].([]any) {
		names = append(names, name.(string))
	}
	return names
}

// vaultServiceSettings is the file that the tool writes for one service.
type vaultServiceSettings struct {
	SecretStore storeconfig.Config `json:"secret_store"`
	SigningKeys []struct {
		Name         string `json:"name"`
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"signing_keys"`
}

func (h *vaultHost) settings(t *testing.T, service string) vaultServiceSettings {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(h.read(t, "etc/secret-store/"+service+".json")))
	decoder.DisallowUnknownFields()
	var settings vaultServiceSettings
	if err := decoder.Decode(&settings); err != nil {
		t.Fatal(err)
	}
	return settings
}

func (h *vaultHost) store(t *testing.T, service string) secretstore.Store {
	t.Helper()
	store, err := h.settings(t, service).SecretStore.Open(service)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// filesBelow returns what the files below folder hold, with their owner,
// group and mode.
func filesBelow(t *testing.T, folder string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		owner := info.Sys().(*syscall.Stat_t)
		files[path] = fmt.Sprintf("%d:%d %v\n%s", owner.Uid, owner.Gid, info.Mode(), data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestVaultSetupFromEmpty(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	first := h.init(t)

	// The root token that Vault gives out with a new unseal key is not a token
	// from before: init itself has revoked it.
	if strings.Contains(first.output, "old tokens revoked") {
		t.Errorf("init left the first root token to configure:\n%s", first.output)
	}

	t.Run("the unseal key goes only to the terminal", func(t *testing.T) {
		if len(h.key) != 44 {
			t.Fatalf("the unseal key has %d characters", len(h.key))
		}
		const enter, leave = "\x1b[?1049h", "\x1b[?1049l"
		before, rest, found := strings.Cut(first.terminal, enter)
		shown, after, left := strings.Cut(rest, leave)
		if !found || !left || !strings.Contains(shown, h.key) {
			t.Fatalf("the key was not shown on the terminal's second screen:\n%q", first.terminal)
		}
		if strings.Contains(before+after, h.key) {
			t.Error("the key is on the first screen, whose history the terminal keeps")
		}
		if !strings.HasSuffix(shown, "\x1b[2J\x1b[H") {
			t.Error("the second screen was not wiped")
		}
		if strings.Contains(first.output, h.key) || strings.Contains(first.output, "hvs.") {
			t.Errorf("the output holds a secret:\n%s", first.output)
		}
		raw, err := base64.StdEncoding.DecodeString(h.key)
		if err != nil {
			t.Fatal(err)
		}
		for path, data := range filesBelow(t, h.folder) {
			for _, form := range []string{h.key, hex.EncodeToString(raw), string(raw)} {
				if strings.Contains(data, form) {
					t.Errorf("%s holds the unseal key", path)
				}
			}
		}
	})

	t.Run("services use it as their settings say", func(t *testing.T) {
		message := []byte(`{"a":"document"}`)
		for _, service := range []string{"ags", "egs"} {
			settings := h.settings(t, service)
			if len(settings.SigningKeys) != 1 || settings.SigningKeys[0].Name != service+"-signing-1" {
				t.Fatalf("%s has the signing keys %v", service, settings.SigningKeys)
			}
			publicKey, err := hex.DecodeString(settings.SigningKeys[0].PublicKeyHex)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := secretstore.NewSigner(h.store(t, service), settings.SigningKeys[0].Name, publicKey)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := signer.Sign(t.Context(), message)
			if err != nil || !ed25519.Verify(publicKey, message, signature) {
				t.Errorf("%s cannot sign: %v", service, err)
			}
			if _, err := h.store(t, service).Read(t.Context(), "nomad-token"); !errors.Is(err, secretstore.ErrRefused) {
				t.Errorf("%s reads secrets, which it has no use for: %v", service, err)
			}
		}
		if _, err := h.store(t, "ags").Sign(t.Context(), "egs-signing-1", message); !errors.Is(err, secretstore.ErrRefused) {
			t.Errorf("ags signs with the key of egs: %v", err)
		}
		if keys := h.settings(t, "es").SigningKeys; len(keys) != 0 {
			t.Errorf("es has the signing keys %v", keys)
		}
		es := h.store(t, "es")
		if _, err := es.Read(t.Context(), "nomad-token"); !errors.Is(err, secretstore.ErrNotFound) {
			t.Errorf("a secret that is not there: %v", err)
		}
		h.root(t).call(t, http.MethodPost, "secrets/data/es/nomad-token", map[string]any{"data": map[string]string{"value": "a token"}})
		if secret, err := es.Read(t.Context(), "nomad-token"); err != nil || secret != "a token" {
			t.Errorf("es reads %q, %v", secret, err)
		}
	})

	t.Run("each service's rights, word by word", func(t *testing.T) {
		root := h.root(t)
		for service, policy := range map[string]string{
			"ags": `path "transit/sign/ags-signing-1" { capabilities = ["update"] }` + "\n",
			"egs": `path "transit/sign/egs-signing-1" { capabilities = ["update"] }` + "\n",
			"es":  `path "secrets/data/es/*" { capabilities = ["read"] }` + "\n",
		} {
			if got := root.call(t, http.MethodGet, "sys/policies/acl/"+service, nil)["data"].(map[string]any)["policy"]; got != policy {
				t.Errorf("the policy %s is %q", service, got)
			}
			role := root.call(t, http.MethodGet, "auth/cert/certs/"+service, nil)["data"].(map[string]any)
			ca := h.certificate(t, "etc/secret-store/"+service+"-ca.pem")
			if block, rest := pem.Decode([]byte(role["certificate"].(string))); block == nil || !bytes.Equal(block.Bytes, ca.Raw) || len(bytes.TrimSpace(rest)) != 0 {
				t.Errorf("the role %s does not take its own CA alone: %v", service, role["certificate"])
			}
			san := h.certificate(t, "etc/secret-store/"+service+".pem").URIs
			if len(san) != 1 {
				t.Fatalf("the login certificate of %s names %v", service, san)
			}
			for field, want := range map[string]string{
				"allowed_uri_sans":        "[" + san[0].String() + "]",
				"token_policies":          "[" + service + "]",
				"token_bound_cidrs":       "[127.0.0.1]",
				"token_type":              "batch",
				"token_ttl":               "60",
				"token_max_ttl":           "60",
				"token_no_default_policy": "true",
			} {
				if got := fmt.Sprint(role[field]); got != want {
					t.Errorf("the role %s has %s %s, not %s", service, field, got, want)
				}
			}
		}
	})

	t.Run("systemd starts it with its own configuration", func(t *testing.T) {
		// The stand-in for systemctl reads only the last ExecStart. systemd
		// needs each line: an empty one takes back what the package's unit
		// says. Its condition and its environment file are in /etc/vault.d,
		// which belongs to Vault's user, and two ExecStart are an error.
		config := h.path("etc/vault/vault.hcl")
		command, _, _ := strings.Cut(h.unit(t)["package_exec"].(string), " ")
		want := "# Written by scripts/vault_setup.sh.\n[Unit]\nConditionFileNotEmpty=\nConditionFileNotEmpty=" + config +
			"\n\n[Service]\nEnvironmentFile=\nExecStart=\nExecStart=" + command + " server -config=" + config + "\nMemorySwapMax=0\n"
		if got := string(h.read(t, "etc/systemd/vault.service.d/50-execution-substrate.conf")); got != want {
			t.Errorf("the drop-in is\n%s\nand not\n%s", got, want)
		}
	})

	t.Run("one unseal key, and Vault only on this host", func(t *testing.T) {
		old := &tls.Dialer{Config: &tls.Config{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
		if connection, err := old.DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", h.layout["port"])); err == nil {
			connection.Close()
			t.Error("Vault takes a connection with TLS 1.2")
		}
		status := h.root(t).call(t, http.MethodGet, "sys/seal-status", nil)
		if status["t"] != 1.0 || status["n"] != 1.0 || status["storage_type"] != "raft" {
			t.Errorf("seal status %v", status)
		}
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			network, ok := address.(*net.IPNet)
			if !ok || network.IP.IsLoopback() || network.IP.To4() == nil {
				continue
			}
			for _, port := range []any{h.layout["port"], h.layout["cluster_port"]} {
				connection, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", network.IP, port), time.Second)
				if err == nil {
					connection.Close()
					t.Errorf("Vault listens on %s", connection.RemoteAddr())
				}
			}
		}
	})

	t.Run("rights on the files", func(t *testing.T) {
		group := func(name string) int {
			account, err := user.Lookup(name)
			if err != nil {
				t.Fatal(err)
			}
			var gid int
			if _, err := fmt.Sscan(account.Gid, &gid); err != nil {
				t.Fatal(err)
			}
			return gid
		}
		private := map[string]int{
			"etc/vault/vault.hcl":           group(h.accounts["vault"]),
			"etc/vault/server-key.pem":      group(h.accounts["vault"]),
			"etc/secret-store/ags-key.pem":  group(h.accounts["ags"]),
			"etc/secret-store/egs-key.pem":  group(h.accounts["egs"]),
			"etc/secret-store/es-key.pem":   group(h.accounts["es"]),
			"etc/secret-store/vault-ca.pem": -1,
		}
		for path := range filesBelow(t, h.path("etc")) {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			name, _ := filepath.Rel(h.folder, path)
			owner := info.Sys().(*syscall.Stat_t)
			want := fs.FileMode(0o644)
			if gid, ok := private[name]; ok && gid >= 0 {
				want = 0o640
				if int(owner.Gid) != gid {
					t.Errorf("%s belongs to group %d, not %d", name, owner.Gid, gid)
				}
			}
			if info.Mode() != want || int(owner.Uid) != os.Geteuid() {
				t.Errorf("%s is %v of user %d, not %v", name, info.Mode(), owner.Uid, want)
			}
			delete(private, name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if want == 0o644 && bytes.Contains(data, []byte("PRIVATE KEY")) {
				t.Errorf("everybody can read the private key in %s", name)
			}
		}
		if len(private) != 0 {
			t.Errorf("missing files: %v", private)
		}
		data, err := os.Stat(h.dataFolder(t))
		if err != nil || data.Mode() != fs.ModeDir|0o700 {
			t.Errorf("Vault's data folder: %v, %v", data, err)
		}
		if left := filesBelow(t, h.path("run")); len(left) != 2 {
			t.Errorf("besides the lock and the output, the tool left %v", slices.Collect(maps.Keys(left)))
		}
	})

	t.Run("configure again changes nothing", func(t *testing.T) {
		if tokens := h.root(t).names(t, "auth/token/accessors"); len(tokens) < 1 {
			t.Fatal("Vault lists no token, not even the test's own")
		}
		// Somebody began to make a root token and went away.
		h.root(t).call(t, http.MethodPut, "sys/generate-root/attempt", map[string]any{})
		before, audit := filesBelow(t, h.path("etc")), bytes.Count(h.read(t, "systemd/journal"), []byte(`"type":"response"`))
		// Those of the test are the only tokens to revoke.
		process := h.unit(t)["pid"]
		run := h.configure(t)
		run.requireGood(t)
		if h.unit(t)["pid"] != process {
			t.Error("configure restarted Vault")
		}
		for _, line := range strings.Split(strings.TrimSpace(run.output), "\n") {
			if !strings.HasPrefix(line, "[ok] ") && !strings.HasPrefix(line, "Result: ") && !strings.HasPrefix(line, "old tokens revoked: ") {
				t.Errorf("configure did something: %s", line)
			}
		}
		if !maps.Equal(before, filesBelow(t, h.path("etc"))) {
			t.Error("configure changed a file")
		}
		if bytes.Count(h.read(t, "systemd/journal"), []byte(`"type":"response"`)) <= audit {
			t.Error("the audit log has nothing about this run")
		}
		if h.key == "" || strings.Contains(run.terminal, h.key) {
			t.Error("the unseal key was visible while it was typed")
		}
		if tokens := h.root(t).names(t, "auth/token/accessors"); len(tokens) != 1 {
			t.Errorf("%d tokens are valid, and only the test's own should be", len(tokens))
		}
	})

	t.Run("a restart seals it", func(t *testing.T) {
		h.systemctl(t, "stop")
		h.run(t, "check").requireFailure(t, "Vault is open: Vault does not answer")
		h.systemctl(t, "start")
		waitForSealedVault(t, h)
		sealed := h.run(t, "check")
		sealed.requireFailure(t, "Vault is open: it is sealed: run unseal")
		if strings.Contains(sealed.output, "ags") {
			t.Errorf("check tried the services at a sealed Vault:\n%s", sealed.output)
		}
		if _, err := h.store(t, "ags").Sign(t.Context(), "ags-signing-1", []byte("{}")); !errors.Is(err, secretstore.ErrUnavailable) {
			t.Errorf("sign while Vault is sealed: %v", err)
		}
		wrong := base64.StdEncoding.EncodeToString(make([]byte, 32))
		run := h.run(t, "unseal", [2]string{"paste): ", "not a key\n"}, [2]string{"paste): ", wrong + "\n"}, [2]string{"paste): ", h.key + "\n"})
		run.requireOpen(t)
		if !strings.Contains(run.output, "Vault does not accept this unseal key\n") || !strings.Contains(run.terminal, "does not look like an unseal key") {
			t.Errorf("nothing was said about the wrong keys:\n%s\n%s", run.output, run.terminal)
		}
		h.run(t, "check").requireGood(t)
		// Unsealed already: nothing is asked.
		h.run(t, "unseal").requireOpen(t)
		// Not running: unseal starts it.
		h.systemctl(t, "stop")
		h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
	})

	t.Run("three wrong keys end the run", func(t *testing.T) {
		wrong := [2]string{"paste): ", base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"}
		h.run(t, "configure", wrong, wrong, wrong).requireFailure(t, "Vault does not accept this unseal key")
		h.run(t, "check").requireGood(t)
	})

	t.Run("init again makes another Vault and keeps the data of this one", func(t *testing.T) {
		oldFolder, oldKey, oldConfig, oldSettings := h.dataFolder(t), h.key, h.read(t, "etc/vault/vault.hcl"), h.settings(t, "ags")
		h.init(t)
		if h.key == oldKey || h.dataFolder(t) == oldFolder || h.settings(t, "ags").SigningKeys[0] == oldSettings.SigningKeys[0] {
			t.Error("the new Vault has something of the old one")
		}
		saved := h.read(t, "etc/vault/vault.hcl.before-"+filepath.Base(h.dataFolder(t)))
		if !bytes.Equal(saved, oldConfig) {
			t.Error("the old configuration was not kept")
		}
		if _, err := os.Stat(filepath.Join(oldFolder, "vault.db")); err != nil {
			t.Errorf("the old data: %v", err)
		}
	})
}

// dataFolder is where the configured Vault keeps its data.
func (h *vaultHost) dataFolder(t *testing.T) string {
	t.Helper()
	found := regexp.MustCompile(`(?m)^  path    = "(.+)"$`).FindSubmatch(h.read(t, "etc/vault/vault.hcl"))
	if found == nil {
		t.Fatal("vault.hcl names no data folder")
	}
	return string(found[1])
}

func waitForSealedVault(t *testing.T, h *vaultHost) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for ctx.Err() == nil {
		if connection, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", h.layout["port"])); err == nil {
			connection.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("Vault does not listen again")
}

// Until somebody has shown that the new unseal key is kept, init can still
// put everything back.
func TestVaultSetupInitGoesBack(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	state := func() map[string]string {
		files := filesBelow(t, h.path("etc"))
		maps.Copy(files, filesBelow(t, h.path("var")))
		return files
	}
	if err := os.MkdirAll(h.path("var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.path("etc"), 0o755); err != nil {
		t.Fatal(err)
	}

	h.run(t, "init", [2]string{"to go on: ", "yes\n"}).requireFailure(t, "nothing was changed")
	if files := state(); len(files) != 0 {
		t.Fatalf("init without a yes made %v", slices.Collect(maps.Keys(files)))
	}

	const stop, quit = "\x03", "\x1c" // Ctrl-C and Ctrl-\
	// The second one comes while the first one's cleanup is under way.
	first := h.run(t, "init", vaultInitAnswers[0], [2]string{"when it is saved. ", quit}, [2]string{"\x1b[?1049l", stop})
	first.requireFailure(t, "stopped by SIGQUIT")
	if strings.Contains(first.output, "runs again") {
		t.Errorf("no Vault ran before, and init started one:\n%s", first.output)
	}
	if h.unit(t)["exec"] != h.unit(t)["package_exec"] {
		t.Errorf("the unit still starts %v", h.unit(t)["exec"])
	}
	for path := range state() {
		if strings.HasPrefix(path, h.path("var")) || strings.Contains(path, "vault.hcl") || strings.HasSuffix(path, ".conf") {
			t.Errorf("a stopped init left %s", path)
		}
	}
	h.systemctl(t, "stop") // a second stop shows that nothing hangs

	h.init(t)
	const dropin = "etc/systemd/vault.service.d/50-execution-substrate.conf"
	changed := append([]byte("# changed by hand\n"), h.read(t, dropin)...)
	h.write(t, dropin, changed)
	key, config, unit := h.key, h.read(t, "etc/vault/vault.hcl"), h.unit(t)["exec"]
	before := slices.Collect(maps.Keys(filesBelow(t, h.path("etc"))))
	run := h.run(t, "init", vaultInitAnswers[0], vaultInitAnswers[1], [2]string{"paste it here (not shown): ", "something else\n"},
		vaultInitAnswers[1], [2]string{"paste it here (not shown): ", stop})
	run.requireFailure(t, "stopped by SIGINT")
	if h.key == key {
		t.Fatal("init showed the old key")
	}
	if !strings.Contains(run.output, "the Vault from before runs again. It is sealed") || strings.Count(run.terminal, h.key) != 2 {
		t.Errorf("output:\n%s\nterminal:\n%s", run.output, run.terminal)
	}
	h.key = key
	after := slices.Collect(maps.Keys(filesBelow(t, h.path("etc"))))
	slices.Sort(before)
	slices.Sort(after)
	if !bytes.Equal(config, h.read(t, "etc/vault/vault.hcl")) || !bytes.Equal(changed, h.read(t, dropin)) || h.unit(t)["exec"] != unit || !slices.Equal(before, after) {
		t.Errorf("not everything is as it was: %v, %v", h.unit(t)["exec"], after)
	}
	if folders, err := os.ReadDir(h.path("var/vault")); err != nil || len(folders) != 1 {
		t.Errorf("data folders: %v, %v", folders, err)
	}
	waitForSealedVault(t, h)
	h.run(t, "configure", [2]string{"paste): ", h.key + "\n"}).requireGood(t)
}

// check says what is wrong, and configure puts it right.
func TestVaultSetupFindsAndRepairs(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	policy := func(service, text string) func(*testing.T, *vaultRoot) {
		return func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodPut, "sys/policies/acl/"+service, map[string]any{"policy": text})
		}
	}
	role := func(service string, change func(role map[string]any)) func(*testing.T, *vaultRoot) {
		return func(t *testing.T, r *vaultRoot) {
			found := r.call(t, http.MethodGet, "auth/cert/certs/"+service, nil)["data"].(map[string]any)
			change(found)
			r.call(t, http.MethodPost, "auth/cert/certs/"+service, found)
		}
	}
	file := func(change func(t *testing.T)) func(*testing.T, *vaultRoot) {
		return func(t *testing.T, _ *vaultRoot) { change(t) }
	}
	for _, test := range []struct {
		name   string
		breaks func(t *testing.T, r *vaultRoot)
		// wanted is what check says. It is empty for what only somebody with
		// a root token can see: there check passes, and configure repairs it.
		wanted string
	}{
		{"ags signs with every key", policy("ags", `path "transit/sign/*" { capabilities = ["update"] }`),
			"ags can do in Vault what it should, and no more: sign with egs-signing-1: HTTP 200, not 403"},
		{"es reads every service's secrets", policy("es", `path "secrets/data/*" { capabilities = ["read"] }`),
			"es can do in Vault what it should, and no more: read a secret of ags: HTTP 404, not 403; read a secret of egs: HTTP 404, not 403"},
		{"es lists the audit logs", policy("es", `path "secrets/data/es/*" { capabilities = ["read"] }`+"\n"+`path "sys/audit" { capabilities = ["read", "sudo"] }`),
			"es can do in Vault what it should, and no more: list the audit logs: HTTP 200, not 403"},
		{"egs may do nothing", policy("egs", `path "nothing" { capabilities = ["read"] }`),
			"sign with egs-signing-1: HTTP 403, not 200; the signature of egs-signing-1 does not fit the public key in"},
		{"the role of ags takes the certificate of es", role("ags", func(role map[string]any) {
			role["certificate"] = string(h.read(t, "etc/secret-store/es-ca.pem"))
			role["allowed_uri_sans"] = []string{"spiffe://execution.internal/secret-store-login/*"}
		}), "es can do in Vault what it should, and no more: log in as ags: HTTP 200, not 400 or 403"},
		{"the role of es gives the default policy too", role("es", func(role map[string]any) { role["token_no_default_policy"] = false }),
			"es can do in Vault what it should, and no more: its login gives the policies default, es, not only es; look at its own token: HTTP 200, not 403"},
		{"the role of es gives a policy that nobody made", role("es", func(role map[string]any) { role["token_policies"] = []string{"es", "operator"} }),
			"es can do in Vault what it should, and no more: its login gives the policies es, operator, not only es"},
		{"the role of es gives no policy", role("es", func(role map[string]any) { role["token_policies"] = []string{} }),
			"es can do in Vault what it should, and no more: its login gives the policies (none), not only es; read a secret of es: HTTP 403, not 404"},
		{"the role of es has lost its certificate", role("es", func(role map[string]any) {
			role["certificate"] = string(h.read(t, "etc/secret-store/ags-ca.pem"))
		}), "es can use Vault, as the user " + h.accounts["es"] + ": Vault refused the login with HTTP 400: run this script's action configure"},
		{"the tokens of es live for a day", role("es", func(role map[string]any) { role["token_ttl"], role["token_max_ttl"] = 86400, 86400 }),
			"es can do in Vault what it should, and no more: its login gives a batch token for 86400 seconds, not a batch token for 60"},
		{"Vault stores the tokens of es", role("es", func(role map[string]any) { role["token_type"] = "service" }),
			"es can do in Vault what it should, and no more: its login gives a service token for 60 seconds, not a batch token for 60"},
		{"es may log in from everywhere", role("es", func(role map[string]any) { role["token_bound_cidrs"] = nil }), ""},
		{"es has to have a common name", role("es", func(role map[string]any) { role["allowed_common_names"] = []string{"secret store login es"} }), ""},
		{"no audit log", func(t *testing.T, r *vaultRoot) { r.call(t, http.MethodDelete, "sys/audit/stdout", nil) },
			"the audit log is written: the journal of vault.service has no line for a login of this check: run configure"},
		{"the key of another certificate", file(func(t *testing.T) {
			h.write(t, "etc/secret-store/ags-key.pem", h.read(t, "etc/secret-store/es-key.pem"))
		}),
			"ags's login certificate: " + h.path("etc/secret-store/ags-key.pem") + " is not the key of " + h.path("etc/secret-store/ags.pem")},
		{"the certificate of another service", file(func(t *testing.T) {
			for _, part := range []string{"-key.pem", ".pem", "-ca.pem"} {
				h.write(t, "etc/secret-store/ags"+part, h.read(t, "etc/secret-store/es"+part))
			}
		}), "ags.pem does not name URI:spiffe://execution.internal/secret-store-login/ags"},
		{"a login certificate from another CA", file(func(t *testing.T) {
			h.write(t, "etc/secret-store/egs-ca.pem", h.read(t, "etc/secret-store/es-ca.pem"))
		}), "egs's login certificate: " + h.path("etc/secret-store/egs.pem") + " is not valid under " + h.path("etc/secret-store/egs-ca.pem")},
		{"no login certificate", file(func(t *testing.T) {
			if err := os.Remove(h.path("etc/secret-store/es.pem")); err != nil {
				t.Fatal(err)
			}
		}), "es's login certificate: " + h.path("etc/secret-store/es.pem") + " is missing"},
		{"another public key in the settings", file(func(t *testing.T) {
			key := h.settings(t, "ags").SigningKeys[0].PublicKeyHex
			h.replace(t, "etc/secret-store/ags.json", key, h.settings(t, "egs").SigningKeys[0].PublicKeyHex)
		}), "the signature of ags-signing-1 does not fit the public key in " + h.path("etc/secret-store/ags.json")},
		{"a private key that everybody can read", file(func(t *testing.T) {
			if err := os.Chmod(h.path("etc/secret-store/ags-key.pem"), 0o644); err != nil {
				t.Fatal(err)
			}
		}), "ags's login certificate: " + h.path("etc/secret-store/ags-key.pem") + " has the mode 644, not 640"},
		{"Vault's private key for root alone", file(func(t *testing.T) {
			if err := os.Chmod(h.path("etc/vault/server-key.pem"), 0o600); err != nil {
				t.Fatal(err)
			}
		}), "Vault's certificate: " + h.path("etc/vault/server-key.pem") + " has the mode 600, not 640"},
		{"no settings", file(func(t *testing.T) {
			if err := os.Remove(h.path("etc/secret-store/egs.json")); err != nil {
				t.Fatal(err)
			}
		}), "egs: " + h.path("etc/secret-store/egs.json") + " is missing: run configure"},
		{"another configuration", file(func(t *testing.T) { h.replace(t, "etc/vault/vault.hcl", "ui = false", "ui = true") }),
			"Vault's configuration is as this script writes it: it was changed: run configure"},
		{"started with another configuration", file(func(t *testing.T) {
			h.replace(t, "etc/vault/vault.hcl", `enable_unauthenticated_access = ["generate-root"]`, "")
			h.systemctl(t, "stop")
			h.systemctl(t, "start")
			waitForSealedVault(t, h)
			h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
		}), "Vault's configuration is as this script writes it: it was changed: run configure"},
		{"another drop-in", file(func(t *testing.T) {
			h.replace(t, "etc/systemd/vault.service.d/50-execution-substrate.conf", "MemorySwapMax=0", "MemorySwapMax=infinity")
		}), "Vault's service starts with the configuration of this script: it does not: run configure"},
		{"systemd has not read the drop-in", file(func(t *testing.T) {
			unit := h.unit(t)
			unit["exec"] = unit["package_exec"]
			h.writeUnit(t, unit)
		}), "Vault's service starts with the configuration of this script: it does not: run configure"},
		{"not started with the host", file(func(t *testing.T) {
			unit := h.unit(t)
			unit["enabled"] = false
			h.writeUnit(t, unit)
		}), "Vault's service starts with the configuration of this script: it does not: run configure"},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := h.rights(t)
			test.breaks(t, h.root(t))
			broken := h.run(t, "check")
			if test.wanted == "" {
				broken.requireGood(t)
			} else {
				broken.requireFailure(t, test.wanted)
			}
			if test.name == "started with another configuration" {
				h.configure(t).requireFailure(t, "vault setup: Vault makes no root token, because it was started with another configuration. Stop it with systemctl stop vault.service, then run")
				h.systemctl(t, "stop")
			}
			repair := h.configure(t)
			repair.requireGood(t)
			if test.wanted == "" && !strings.Contains(repair.output, "role es written\n") {
				t.Errorf("configure did not repair it:\n%s", repair.output)
			}
			if after := h.rights(t); after != before {
				t.Errorf("the rights are\n%s\nand were\n%s", after, before)
			}
		})
	}
	if os.Geteuid() == 0 {
		t.Run("a folder that only root can open", func(t *testing.T) {
			if err := os.Chmod(h.path("etc"), 0o700); err != nil {
				t.Fatal(err)
			}
			h.run(t, "check").requireFailure(t, "ags can use Vault, as the user "+h.accounts["ags"]+": ")
		})
	}
}

// What somebody else put into Vault stays there, and configure names it.
func TestVaultSetupNamesWhatIsNotItsOwn(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	root := h.root(t)
	root.call(t, http.MethodPost, "sys/auth/userpass", map[string]any{"type": "userpass"})
	root.call(t, http.MethodPost, "sys/mounts/more", map[string]any{"type": "kv"})
	root.call(t, http.MethodPut, "sys/audit/second", map[string]any{"type": "file", "options": map[string]string{"file_path": "discard"}})
	root.call(t, http.MethodPut, "sys/policies/acl/everyth%C3%AFng", map[string]any{"policy": `path "*" { capabilities = ["read"] }`})
	root.call(t, http.MethodPost, "auth/cert/certs/somebody", map[string]any{"certificate": string(h.read(t, "etc/secret-store/es-ca.pem"))})
	root.call(t, http.MethodPost, "transit/keys/es-signing-1", map[string]any{"type": "ed25519"})
	second := h.root(t)

	run := h.configure(t)
	run.requireFailure(t, "login method userpass", "secrets engine more", "audit log second", "policy everyth?ng", "role somebody", "signing key es-signing-1")
	if count := strings.Count(run.output, "\n[fail] ") + strings.Count(run.output, "\n[ok] "); count != 6+11 {
		t.Errorf("%d results, not 6 names and 11 passed checks:\n%s", count, run.output)
	}
	if !strings.Contains(run.output, "old tokens revoked: 2\n") {
		t.Errorf("the two root tokens of the test are not mentioned:\n%s", run.output)
	}
	for _, client := range []*vaultRoot{root, second} {
		if status, _ := client.request(t, http.MethodGet, "auth/token/lookup-self", nil); status != http.StatusForbidden {
			t.Errorf("a root token from before still works: HTTP %d", status)
		}
	}
	root = h.root(t)
	for _, path := range []string{"sys/auth/userpass", "sys/mounts/more", "sys/audit/second", "sys/policies/acl/everyth%C3%AFng", "auth/cert/certs/somebody"} {
		root.call(t, http.MethodDelete, path, nil)
	}
	root.call(t, http.MethodPost, "transit/keys/es-signing-1/config", map[string]any{"deletion_allowed": true})
	root.call(t, http.MethodDelete, "transit/keys/es-signing-1", nil)
	h.configure(t).requireGood(t)

	// Somebody else could swap the files in such a folder.
	for _, folder := range []string{"etc/vault", "etc/secret-store"} {
		if err := os.Chmod(h.path(folder), 0o777); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireFailure(t, "vault setup: "+h.path(folder)+" must be a folder that belongs to root and that only root can change")
		if err := os.Chmod(h.path(folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// What has the right name and is of another kind stops the run.
	for path, kind := range map[string]string{"sys/audit/stdout": "audit log stdout", "sys/mounts/transit": "secrets engine transit", "sys/mounts/secrets": "secrets engine secrets"} {
		root = h.root(t)
		var wrong, right map[string]any
		switch path {
		case "sys/audit/stdout":
			wrong = map[string]any{"type": "file", "options": map[string]string{"file_path": "discard"}}
			right = map[string]any{"type": "file", "options": map[string]string{"file_path": "stdout"}}
		case "sys/mounts/transit":
			wrong, right = map[string]any{"type": "kv"}, map[string]any{"type": "transit"}
		default:
			wrong, right = map[string]any{"type": "kv"}, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}
		}
		root.call(t, http.MethodDelete, path, nil)
		root.call(t, http.MethodPost, path, wrong)
		h.configure(t).requireFailure(t, "vault setup: Vault has a "+kind+" of another kind: this script cannot go on while it is there")
		root = h.root(t)
		root.call(t, http.MethodDelete, path, nil)
		root.call(t, http.MethodPost, path, right)
	}
	h.configure(t).requireGood(t)

	// An answer that Vault refuses is the end of the run, and no "there is
	// none". One request in an hour is allowed, and this is it.
	root = h.root(t)
	root.call(t, http.MethodPost, "sys/quotas/rate-limit/slow", map[string]any{"path": "transit/", "rate": 1, "interval": "1h"})
	root.names(t, "transit/keys")
	h.configure(t).requireFailure(t, "vault setup: Vault refused GET transit/keys?list=true with HTTP 429: ")
	h.root(t).call(t, http.MethodDelete, "sys/quotas/rate-limit/slow", nil)

	// A root token that stays valid is the first thing to know about a run.
	root, second = h.root(t), h.root(t)
	root.call(t, http.MethodPost, "sys/quotas/rate-limit/slow", map[string]any{"path": "auth/token/revoke-self", "rate": 1, "interval": "1h"})
	second.call(t, http.MethodPost, "auth/token/revoke-self", nil)
	h.configure(t).requireFailure(t, "vault setup: the root token of this run could not be revoked: run this script's action configure")
	h.root(t).call(t, http.MethodDelete, "sys/quotas/rate-limit/slow", nil)
	if run := h.configure(t); !strings.Contains(run.output, "old tokens revoked: 2\n") {
		t.Errorf("the token of the run before and that of the test are not mentioned:\n%s", run.output)
	}

	// A second key of a service's own is one more key to sign with.
	h.root(t).call(t, http.MethodPost, "transit/keys/ags-signing-2", map[string]any{"type": "ed25519"})
	h.configure(t).requireGood(t)
	keys := h.settings(t, "ags").SigningKeys
	if len(keys) != 2 || keys[0].Name != "ags-signing-1" || keys[1].Name != "ags-signing-2" {
		t.Errorf("ags has the signing keys %v", keys)
	}

	// A key that can leave Vault, or that was rotated in place, is not one to
	// sign with. The run fails and still revokes its root token.
	for name, spoil := range map[string]func(){
		"egs-signing-2": func() {
			h.root(t).call(t, http.MethodPost, "transit/keys/egs-signing-2", map[string]any{"type": "ed25519", "exportable": true})
		},
		"ags-signing-1": func() { h.root(t).call(t, http.MethodPost, "transit/keys/ags-signing-1/rotate", nil) },
	} {
		spoil()
		h.configure(t).requireFailure(t, "vault setup: the key "+name+" in Vault is not one that this script made")
		if name == "ags-signing-1" {
			h.run(t, "check").requireFailure(t, "ags can do in Vault what it should, and no more: the signature of ags-signing-1 does not fit the public key in "+h.path("etc/secret-store/ags.json"))
		}
		if tokens := h.root(t).names(t, "auth/token/accessors"); len(tokens) != 1 {
			t.Errorf("%d tokens are valid after a failed run, and only the test's own should be", len(tokens))
		}
		root = h.root(t)
		root.call(t, http.MethodPost, "transit/keys/"+name+"/config", map[string]any{"deletion_allowed": true})
		root.call(t, http.MethodDelete, "transit/keys/"+name, nil)
	}
}

func TestVaultSetupRenewsCertificates(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	names := []string{"etc/vault/server.pem", "etc/secret-store/ags.pem", "etc/secret-store/egs.pem", "etc/secret-store/es.pem"}
	before := map[string][]byte{}
	for _, name := range names {
		before[name] = h.read(t, name)
		caName, usage := strings.Replace(name, ".pem", "-ca.pem", 1), x509.ExtKeyUsageClientAuth
		if name == "etc/vault/server.pem" {
			caName, usage = "etc/secret-store/vault-ca.pem", x509.ExtKeyUsageServerAuth
		}
		certificate, ca := h.certificate(t, name), h.certificate(t, caName)
		if certificate.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(certificate.ExtKeyUsage, []x509.ExtKeyUsage{usage}) {
			t.Errorf("%s is for %v, %v", name, certificate.KeyUsage, certificate.ExtKeyUsage)
		}
		if !ca.IsCA || !ca.MaxPathLenZero || ca.KeyUsage != x509.KeyUsageCertSign || !ca.NotAfter.After(certificate.NotAfter) || certificate.CheckSignatureFrom(ca) != nil {
			t.Errorf("the CA of %s: is one %v, path length zero %v, for %v, until %v", name, ca.IsCA, ca.MaxPathLenZero, ca.KeyUsage, ca.NotAfter)
		}
		if days := time.Until(certificate.NotAfter).Hours() / 24; days < 3649 || days > 3650 || certificate.IsCA {
			t.Errorf("%s lasts %v days, CA %v", name, days, certificate.IsCA)
		}
	}
	// To a tool that wants more days left than a new certificate has, all of
	// them are about to end.
	late := map[string]any{"renew_days": 3651}
	h.runWith(t, late, "check").requireFailure(t, "Vault's certificate: "+h.path("etc/vault/server.pem")+" ends in less than 3651 days",
		"ags's login certificate: ", "egs's login certificate: ", "es's login certificate: "+h.path("etc/secret-store/es.pem")+" ends in less than 3651 days")
	key := h.settings(t, "ags").SigningKeys[0]
	run := h.runWith(t, late, "configure", [2]string{"paste): ", h.key + "\n"})
	if !strings.Contains(run.output, "restart egs if it runs") {
		t.Errorf("nothing says that the services have to be restarted:\n%s", run.output)
	}
	h.run(t, "check").requireGood(t)
	for _, name := range names {
		if bytes.Equal(before[name], h.read(t, name)) {
			t.Errorf("%s is still the old one", name)
		}
	}
	if h.settings(t, "ags").SigningKeys[0] != key {
		t.Error("new certificates changed the signing key")
	}
	// configure starts a Vault that does not run.
	h.systemctl(t, "stop")
	h.configure(t).requireGood(t)
}

func TestVaultSetupRefusals(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	setUnit := func(name string, value any) func(*testing.T, *vaultHost) {
		return func(t *testing.T, h *vaultHost) {
			unit := h.unit(t)
			unit[name] = value
			h.writeUnit(t, unit)
		}
	}
	yes := vaultInitAnswers[:1]
	for _, test := range []struct {
		name    string
		prepare func(*testing.T, *vaultHost)
		action  string
		answers [][2]string
		wanted  string
	}{
		{"no Vault package", setUnit("installed", false), "init", nil, "vault.service is not installed: install HashiCorp's package vault"},
		{"Vault as root", setUnit("user", "root"), "init", nil, "vault.service runs as root"},
		{"Vault without a user", setUnit("user", ""), "init", nil, "vault.service runs as root"},
		{"Vault as nobody we know", setUnit("user", "no-such-user"), "init", nil, "the user no-such-user does not exist on this host"},
		{"another file decides what starts", setUnit("override_exec", "/bin/true server -config=/etc/other.hcl"), "init", yes,
			"vault.service does not start with "},
		{"a program that ends at once", setUnit("package_exec", "/bin/false server -config=/etc/vault.d/vault.hcl"), "init", yes, "Vault does not answer after 1 seconds"},
		{"nothing to configure", nil, "configure", nil, "this host has no Vault made by this script: run its action init"},
		{"nothing to unseal", nil, "unseal", nil, "this host has no Vault made by this script: run its action init"},
		{"nothing to check", nil, "check", nil, "this host has no Vault made by this script: run its action init"},
		{"a folder that others can change", func(t *testing.T, h *vaultHost) {
			if err := os.MkdirAll(h.path("etc/vault"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(h.path("etc"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "init", yes, "etc must be a folder that belongs to root and that only root can change"},
		{"a link instead of a folder", func(t *testing.T, h *vaultHost) {
			if err := os.MkdirAll(h.path("etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), h.path("etc/vault")); err != nil {
				t.Fatal(err)
			}
		}, "init", yes, "etc/vault must be a folder that belongs to root and that only root can change"},
		{"no room for the configuration", func(_ *testing.T, h *vaultHost) {
			// No file may be longer than 1024 bytes: enough for a
			// certificate, and too little for the configuration, which names
			// four files in this folder.
			h.prefix = []string{"/bin/sh", "-c", `ulimit -f 2; exec "$@"`, "sh"}
		}, "init", yes, "vault setup: the system: File too large"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHostWithoutVault(t, "/bin/false")
			if test.prepare != nil {
				test.prepare(t, h)
			}
			// systemd reads the unit before the tool asks for it.
			h.systemctl(t, "daemon-reload")
			h.runWith(t, map[string]any{"wait_seconds": 1}, test.action, test.answers...).requireFailure(t, test.wanted)
			for path := range filesBelow(t, h.folder) {
				if strings.Contains(path, "vault.hcl") || strings.HasSuffix(path, ".conf") || strings.HasPrefix(path, h.path("var")) {
					t.Errorf("a refused run left %s", path)
				}
			}
		})
	}

	t.Run("code that others can change", func(t *testing.T) {
		h := newHostWithoutVault(t, "/bin/false")
		for path, kind := range map[string]string{"tool": "folder", "tool/internal": "folder", "tool/vault_setup.sh": "file", "tool/internal/vault_setup.py": "file"} {
			for _, open := range []os.FileMode{0o775, 0o757} {
				if err := os.Chmod(h.path(path), open); err != nil {
					t.Fatal(err)
				}
				h.run(t, "check").requireFailure(t, "run this from a copy that only root can change. "+h.path(path)+" must be a "+kind+" that belongs to root")
			}
			if err := os.Chmod(h.path(path), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		h.run(t, "check").requireFailure(t, "this host has no Vault made by this script")
	})

	t.Run("without a terminal", func(t *testing.T) {
		h := newHostWithoutVault(t, "/bin/false")
		for _, action := range []string{"init", "configure", "unseal"} {
			out, err := h.command(t, h.layout, nil, append([]string{action}, h.accountOptions()...)...).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "this needs a terminal") {
				t.Errorf("%s: %v\n%s", action, err, out)
			}
		}
	})

	t.Run("another program at Vault's address", func(t *testing.T) {
		h := newHostWithoutVault(t, "/bin/false")
		// This Vault never starts, but the CA that vouches for it stays.
		h.runWith(t, map[string]any{"wait_seconds": 1}, "init", yes...).requireFailure(t, "Vault does not answer after 1 seconds")
		h.write(t, "etc/vault/vault.hcl", []byte("  path    = \"/nowhere\"\n"))
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", h.layout["port"]))
		if err != nil {
			t.Fatal(err)
		}
		var requests atomic.Int32
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			fmt.Fprintln(w, `{"sealed": true}`)
		}))
		server.Listener.Close()
		server.Listener = listener
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.StartTLS()
		defer server.Close()
		h.run(t, "check").requireFailure(t, "Vault is open: Vault does not answer at https://127.0.0.1:")
		if requests.Load() != 0 {
			t.Error("the tool sent a request to a program that is not its Vault")
		}
	})

	t.Run("a control character in a message", func(t *testing.T) {
		h := newHostWithoutVault(t, "/bin/false")
		h.runWith(t, map[string]any{"systemctl": h.path("no\x1b[2J\nsystemctl")}, "check").requireFailure(t, "vault setup: "+h.path("no?[2J?systemctl")+" show could not run")
	})

	t.Run("two at once", func(t *testing.T) {
		h := newHostWithoutVault(t, "/bin/false")
		lock, err := os.OpenFile(h.path("run/lock"), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH); err != nil {
			t.Fatal(err)
		}
		h.run(t, "configure").requireFailure(t, "another run of this script is under way")
		h.run(t, "check").requireFailure(t, "this host has no Vault made by this script")
	})

	t.Run("arguments", func(t *testing.T) {
		h := newHostWithoutVault(t, "/bin/false")
		for _, arguments := range [][]string{{}, {"reset"}, {"check", "--account", "mags=mags"}, {"check", "--account", "ags"}, {"check", "--account", "ags="}} {
			command := h.command(t, h.layout, nil, arguments...)
			out, _ := command.CombinedOutput()
			if command.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "usage: vault_setup.sh") {
				t.Errorf("%q: %v\n%s", arguments, command.ProcessState, out)
			}
		}
		layout := maps.Clone(h.layout)
		layout["uid"] = os.Geteuid() + 1
		out, err := h.command(t, layout, nil, "check").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "run this as root, with sudo") {
			t.Errorf("another user: %v\n%s", err, out)
		}
	})

	t.Run("help", func(t *testing.T) {
		command := exec.Command("bash", filepath.Join(executionSubstrateRepoRoot, "scripts/vault_setup.sh"), "--help")
		command.Dir = executionSubstrateRepoRoot
		out, err := command.CombinedOutput()
		if err != nil || !strings.HasPrefix(string(out), "usage: vault_setup.sh") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

// Before it starts Vault, the tool looks whether Vault's account gets at the
// files, and says so when it does not. Only root can be another account.
func TestVaultSetupSeesThatVaultCannotReadItsFilesAsRoot(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root, to act as another account")
	}
	h := newHostWithoutVault(t, "/bin/false")
	if err := os.MkdirAll(h.path("etc/vault"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Neither root's own rights nor those of its group may help.
	for _, mode := range []os.FileMode{0o700, 0o750} {
		if err := os.Chmod(h.path("etc/vault"), mode); err != nil {
			t.Fatal(err)
		}
		h.run(t, "init", vaultInitAnswers[0]).requireFailure(t,
			"the user nobody cannot read "+h.path("etc/vault/vault.hcl")+" (Permission denied): look at the folders above it")
	}
}

// Vault runs as an account of its own and writes to its data folder.
func TestVaultSetupGivesVaultItsDataFolderAsRoot(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root, to give a folder to another account")
	}
	// This stand-in for Vault says whose the folder is, and ends.
	binary := filepath.Join(t.TempDir(), "vault")
	h := newHostWithoutVault(t, binary)
	script := fmt.Sprintf("#!/bin/sh\nstat -c 'data folder: %%U %%G %%a' %s/data-*\n", h.path("var/vault"))
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	h.runWith(t, map[string]any{"wait_seconds": 5}, "init", vaultInitAnswers[0]).requireFailure(t, "Vault does not answer after 5 seconds")
	account, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	if want := "data folder: nobody " + group.Name + " 700\n"; !strings.Contains(string(h.read(t, "systemd/journal")), want) {
		t.Errorf("Vault did not say %q:\n%s", want, h.read(t, "systemd/journal"))
	}
}

func TestVaultSetupChecksOwnersAsRoot(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root, to give files to other accounts")
	}
	const other = 1 // the account daemon and its group
	h := newHostWithoutVault(t, "/bin/false")
	give := func(path string, uid, gid int) {
		t.Helper()
		if err := os.Chown(h.path(path), uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	const safe = "this host has no Vault made by this script"
	for path, kind := range map[string]string{"tool": "folder", "tool/internal": "folder", "tool/vault_setup.sh": "file", "tool/internal/vault_setup.py": "file"} {
		give(path, other, 0)
		h.run(t, "check").requireFailure(t, h.path(path)+" must be a "+kind+" that belongs to root")
		give(path, 0, other)
		h.run(t, "check").requireFailure(t, safe)
	}
	// In a folder with the sticky bit, others can add files and not replace
	// root's: good enough above the tool's own folder, not for that one.
	for path, wanted := range map[string]string{"tool": safe, "tool/internal": h.path("tool/internal") + " must be a folder"} {
		if err := os.Chmod(h.path(path), 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireFailure(t, wanted)
		if err := os.Chmod(h.path(path), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// This Vault never starts, but its certificate stays.
	h.runWith(t, map[string]any{"wait_seconds": 1}, "init", vaultInitAnswers[0]).requireFailure(t, "Vault does not answer after 1 seconds")
	h.write(t, "etc/vault/vault.hcl", []byte("  path    = \"/nowhere\"\n"))
	group := h.fileGroup(t, "etc/vault/server-key.pem")
	if run := h.run(t, "check"); !strings.Contains(run.output, "[ok] Vault's certificate\n") {
		t.Fatalf("the certificate is not good to begin with:\n%s", run.output)
	}
	for _, owner := range [][2]int{{other, group}, {0, other}} {
		give("etc/vault/server-key.pem", owner[0], owner[1])
		h.run(t, "check").requireFailure(t, fmt.Sprintf("Vault's certificate: %s belongs to %d:%d, not to 0:%d", h.path("etc/vault/server-key.pem"), owner[0], owner[1], group))
	}
}

func (h *vaultHost) certificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(h.read(t, name))
	if block == nil {
		t.Fatalf("%s holds no PEM block", name)
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func (h *vaultHost) fileGroup(t *testing.T, name string) int {
	t.Helper()
	info, err := os.Stat(h.path(name))
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Gid)
}
