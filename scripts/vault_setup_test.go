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
	"crypto/aes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/pathtrust"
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
	// tool is the tool's own folder.
	tool string
	// oneWindow makes the tool print to its terminal, as in an operator's
	// window. Then terminal in vaultSetupRun has everything, and output nothing.
	oneWindow bool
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
	unit := h.unit(t)
	unit["notify"] = true
	h.writeUnit(t, unit)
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
		own := accountsWithAGroupOfTheirOwn(t)
		h.accounts = map[string]string{"vault": own[0], "ags": own[1], "egs": own[2], "es": own[3]}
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
	h.tool = h.path("tool")
	h.write(t, "systemd/journal", nil)
	h.write(t, unitFile, nil)
	h.layout = map[string]any{
		"dropin":         h.path(dropin),
		"server_dir":     h.path("etc/vault"),
		"services_dir":   h.path("etc/secret-store"),
		"data_parent":    h.path("var/vault"),
		"scratch_parent": h.path("run"),
		"lock":           h.path("run/lock"),
		"port":           testports.Reserve(t, testports.Scripts),
		"cluster_port":   testports.Reserve(t, testports.Scripts),
		"systemctl":      h.path("systemd/systemctl.py"),
		"journalctl":     h.path("systemd/journalctl.py"),
		"cgroups":        h.path("systemd/cgroups"),
		"uid":            os.Geteuid(),
	}
	command := binary + " server -config=/etc/vault.d/vault.hcl"
	h.writeUnit(t, map[string]any{
		"installed": true, "enabled": false, "pid": 0, "user": h.accounts["vault"],
		"searched":     []string{h.path(filepath.Dir(dropinFolder)), h.path("run/systemd"), h.path(filepath.Dir(unitFile))},
		"package_exec": command, "started": "", "booted": "", "variables": map[string]string{}, "unknown_settings": []string{}, "silent": []string{}, "notify": false,
	})
	h.systemctl(t, "daemon-reload")
	return h
}

// accountsWithAGroupOfTheirOwn names four accounts of the system whose group
// has no other member. Which ones have, depends on the system: on Ubuntu's
// cloud images, for one, the group daemon is also that of pollinate.
func accountsWithAGroupOfTheirOwn(t *testing.T) []string {
	t.Helper()
	members := map[string]int{}
	table := func(file string) (lines [][]string) {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(data)) {
			lines = append(lines, strings.Split(strings.TrimSpace(line), ":"))
		}
		return lines
	}
	groupOf := map[string]string{}
	for _, account := range table("/etc/passwd") {
		if len(account) > 3 {
			groupOf[account[0]] = account[3]
			members[account[3]]++
		}
	}
	for _, group := range table("/etc/group") {
		if len(group) > 3 && group[3] != "" {
			members[group[2]]++
		}
	}
	var own []string
	for _, name := range []string{"news", "bin", "sys", "uucp", "irc", "list", "man", "lp", "mail", "proxy", "backup"} {
		if group, found := groupOf[name]; found && members[group] == 1 {
			own = append(own, name)
		}
	}
	if len(own) < 4 {
		t.Fatalf("this test needs four accounts whose group has no other member, and found %v", own)
	}
	return own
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

// openToOthers lets others change path. For the tool, everybody but the test's
// own user is another.
func openToOthers(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o775); err != nil {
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
	output := h.path("run/output")
	if h.oneWindow {
		output = ""
	}
	line := append(slices.Clone(h.prefix), "/usr/bin/python3", "-I", filepath.Join(executionSubstrateRepoRoot, "testdata/vault_setup/terminal.py"),
		filepath.Join(h.tool, "internal/vault_setup.py"), string(layoutJSON), string(answersJSON), output)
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

// run runs one action, with its options if it has any, at a terminal and
// answers its questions.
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
	command := h.command(t, layout, answers, append(strings.Fields(action), h.accountOptions()...)...)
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
	run := vaultSetupRun{code: result.Code, terminal: result.Terminal}
	if !h.oneWindow {
		run.output = string(h.read(t, "run/output"))
	}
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

// client asks Vault without a token.
func (h *vaultHost) client(t *testing.T) *vaultRoot {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.read(t, "etc/secret-store/vault-ca.pem"))
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	return &vaultRoot{address: fmt.Sprintf("https://127.0.0.1:%d", h.layout["port"]), client: &http.Client{Timeout: 30 * time.Second, Transport: transport}}
}

// root makes a root token from the unseal key, as the tool does.
func (h *vaultHost) root(t *testing.T) *vaultRoot {
	t.Helper()
	r := h.client(t)
	r.call(t, http.MethodDelete, "sys/generate-root/attempt", nil)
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

// inside is what Vault holds: roles, policies, signing keys, engines, audit
// logs and the names of secrets.
func (h *vaultHost) inside(t *testing.T) string {
	t.Helper()
	r := h.root(t)
	found := map[string]any{"secrets": r.names(t, "secrets/metadata")}
	for _, path := range []string{"sys/audit", "sys/auth", "sys/mounts", "auth/cert/certs/ags", "auth/cert/certs/egs", "auth/cert/certs/es"} {
		found[path] = r.call(t, http.MethodGet, path, nil)["data"]
	}
	for _, folder := range []string{"sys/policies/acl", "transit/keys"} {
		for _, name := range r.names(t, folder) {
			found[folder+"/"+name] = r.call(t, http.MethodGet, folder+"/"+name, nil)["data"]
		}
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

// serviceStarts does with a service's settings and its newest key what AGS and
// EGS do when they start (ags/app, egs/app).
func (h *vaultHost) serviceStarts(t *testing.T, service string) error {
	t.Helper()
	settings := h.settings(t, service)
	if err := pathtrust.Service(strings.ToUpper(service)).Check(settings.SecretStore.TrustedPaths()...); err != nil {
		return err
	}
	store, err := settings.SecretStore.Open(service)
	if err != nil {
		return err
	}
	newest := settings.SigningKeys[len(settings.SigningKeys)-1]
	public, err := hex.DecodeString(newest.PublicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := secretstore.NewSigner(store, newest.Name, public)
	if err != nil {
		return err
	}
	return signer.Check(t.Context())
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
	// scripts/remote_alpha_migrate_vault_service_user.sh may have been here.
	if err := os.MkdirAll(h.path(dropinFolder), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(t, dropinFolder+"/10-account.conf", fmt.Appendf(nil, "[Service]\nUser=%[1]s\nGroup=%[1]s\nUMask=0027\n", h.accounts["vault"]))
	if err := os.Chmod(h.path(dropinFolder, "10-account.conf"), 0o644); err != nil {
		t.Fatal(err)
	}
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
		// A new Vault lets a token with one of these look at itself.
		for _, policy := range []string{"default", "default-ceiling"} {
			answer := root.call(t, http.MethodPost, "auth/token/create-orphan", map[string]any{"type": "batch", "policies": []string{policy}, "no_default_policy": true})
			token := &vaultRoot{address: root.address, client: root.client, token: answer["auth"].(map[string]any)["client_token"].(string)}
			if status, _ := token.request(t, http.MethodGet, "auth/token/lookup-self", nil); status != http.StatusForbidden {
				t.Errorf("a token with Vault's policy %s looks at itself: HTTP %d", policy, status)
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
			"\n\n[Service]\nEnvironment=\nEnvironmentFile=\nExecStart=\nExecStart=" + command + " server -config=" + config + "\nLimitCORE=0\nMemorySwapMax=0\n"
		text := string(h.read(t, dropin))
		if got, log, _ := strings.Cut(text, "# journald "); got != want || !strings.HasSuffix(log, "\nLogRateLimitIntervalSec=1s\nLogRateLimitBurst=1000000\n") {
			t.Errorf("the drop-in is\n%s\nand does not start with\n%s", text, want)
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
		h.run(t, "check").requireFailure(t, "Vault runs as this script set it up: vault.service does not run: run unseal", "Vault is open: Vault does not answer")
		h.systemctl(t, "start")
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
		again := h.init(t)
		for _, service := range []string{"ags", "egs", "es"} {
			// AGS and EGS name keys that this Vault does not have, so a restart
			// alone would stop them.
			line := "restart " + service + " if it runs: it reads its settings, its login certificate and Vault's CA only when it starts"
			if service != "es" {
				line += ". When it signs with a key of an earlier Vault, run `scripts/remote_alpha_rotate_signing_keys.sh apply --new-store` instead"
			}
			if !strings.Contains(again.output, line+"\n") {
				t.Errorf("nothing says how %s gets to the new Vault:\n%s", service, again.output)
			}
		}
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

		// The way back, as in step 9 of the runbook.
		h.write(t, "etc/vault/vault.hcl", saved)
		for _, service := range []string{"ags", "egs", "es"} {
			if err := os.Remove(h.path("etc/secret-store/" + service + ".json")); err != nil {
				t.Fatal(err)
			}
		}
		h.systemctl(t, "stop")
		h.systemctl(t, "start")
		h.key = oldKey
		back := h.configure(t)
		back.requireGood(t)
		if h.dataFolder(t) != oldFolder || h.settings(t, "ags").SigningKeys[0] != oldSettings.SigningKeys[0] || !strings.Contains(back.output, "ags.json is missing or damaged, so nothing shows that Vault still has the same keys. Compare") {
			t.Errorf("this is not the Vault from before:\n%s", back.output)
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
	if strings.Contains(first.output, "runs again") || strings.Contains(first.output, "going back did not work") {
		t.Errorf("no Vault ran before, and init started one, or tried to:\n%s", first.output)
	}
	if h.unit(t)["exec"] != h.unit(t)["package_exec"] || h.unit(t)["enabled"] != false {
		t.Errorf("the unit still starts %v, or with the host", h.unit(t)["exec"])
	}
	for path := range state() {
		if strings.HasPrefix(path, h.path("var")) || strings.Contains(path, "vault.hcl") || strings.HasSuffix(path, ".conf") {
			t.Errorf("a stopped init left %s", path)
		}
	}
	h.systemctl(t, "stop") // a second stop shows that nothing hangs

	// A lost connection takes the terminal away, and what the tool prints has
	// nowhere to go. Signals can come at any time too, also while it goes back.
	files := state()
	const show, typeBack = "when it is saved. ", "paste it here (not shown): "
	// Ctrl-Z, signal 20, is one that the tool ignores. The kernel would not
	// stop it here in any case, because no shell waits for it.
	signals := "! [ $((0x$(sed -n 's/^SigIgn:[[:space:]]*//p' /proc/$TOOL/status) >> 19 & 1)) = 1 ] && kill -HUP $TOOL && kill -TERM $TOOL && kill -INT $TOOL"
	h.oneWindow = true
	for name, answers := range map[string][][2]string{
		"terminal lost while the key is shown":    {vaultInitAnswers[0], {show, "HANG UP"}},
		"terminal lost while the key is asked":    {vaultInitAnswers[0], vaultInitAnswers[1], {typeBack, "HANG UP"}},
		"signals while the key is shown":          {vaultInitAnswers[0], {show, signals}},
		"signals while it goes back":              {vaultInitAnswers[0], {show, stop}, {"going back to how it was before", signals}},
		"terminal lost while it goes back":        {vaultInitAnswers[0], {show, stop}, {"going back to how it was before", "HANG UP"}},
		"the end of the input, which is Ctrl-D":   {vaultInitAnswers[0], {show, "\x04"}},
		"another key, and then the terminal lost": {vaultInitAnswers[0], vaultInitAnswers[1], {typeBack, "no key\n"}, {show, "HANG UP"}},
	} {
		if run := h.run(t, "init", answers...); run.code != 1 {
			t.Errorf("%s: exit status %d\n%s", name, run.code, run.terminal)
		}
		if unit := h.unit(t); !maps.Equal(files, state()) || unit["exec"] != unit["package_exec"] || unit["enabled"] != false {
			t.Errorf("%s: something of the new Vault stayed: %v, %v", name, unit, slices.Collect(maps.Keys(state())))
		}
		if folders, err := os.ReadDir(h.path("var/vault")); err != nil || len(folders) != 0 {
			t.Errorf("%s: data folders: %v, %v", name, folders, err)
		}
		if connection, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", h.layout["port"])); err == nil {
			connection.Close()
			t.Errorf("%s: the new Vault still runs", name)
		}
	}
	h.oneWindow = false

	h.init(t)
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
	if !bytes.Equal(config, h.read(t, "etc/vault/vault.hcl")) || !bytes.Equal(changed, h.read(t, dropin)) || h.unit(t)["exec"] != unit || h.unit(t)["enabled"] != true || !slices.Equal(before, after) {
		t.Errorf("not everything is as it was: %v, %v", h.unit(t), after)
	}
	if folders, err := os.ReadDir(h.path("var/vault")); err != nil || len(folders) != 1 {
		t.Errorf("data folders: %v, %v", folders, err)
	}
	h.configure(t).requireGood(t)

	// What can be seen before Vault is stopped does not stop it. This file is
	// not there yet when init starts.
	process := h.unit(t)["pid"]
	run = h.run(t, "init", [2]string{vaultInitAnswers[0][0], "! printf '[Service]\\nLimitCORE=infinity\\n' > " + h.path(otherDropin)}, [2]string{"", vaultInitAnswers[0][1]})
	run.requireFailure(t, "vault setup: "+h.path(otherDropin)+" changes vault.service too")
	if !strings.Contains(run.output, "the Vault from before was not stopped. check now asks for configure") || h.unit(t)["pid"] != process {
		t.Errorf("init stopped the running Vault:\n%s", run.output)
	}
	h.run(t, "check").requireFailure(t, "Vault runs as this script set it up: "+h.path(otherDropin)+" changes vault.service too")
	h.remove(t, otherDropin)
	h.systemctl(t, "daemon-reload")
	h.run(t, "check").requireFailure(t, "Vault runs as this script set it up: it was started before "+h.path("etc/vault/vault.hcl")+" was changed: run configure")
	h.configure(t).requireGood(t)

	// Where going back fails, the first error is still said, and what is left.
	broken := h.path("systemd/broken")
	run = h.run(t, "init", vaultInitAnswers[0], [2]string{show, "! touch " + broken}, [2]string{"", stop})
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	run.requireFailure(t, "vault setup: stopped by SIGINT", "[fail] going back did not work, look at vault.service: systemctl.py daemon-reload failed: the stand-in for systemctl is broken")
	saved, err := filepath.Glob(h.path("etc/vault/vault.hcl.before-data-*"))
	if err != nil || len(saved) != 1 || !strings.Contains(run.output, "the configuration of the Vault from before is in "+saved[0]+"\n") {
		t.Errorf("%v, %v:\n%s", saved, err, run.output)
	}
}

// remove removes a file of the host.
func (h *vaultHost) remove(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(h.path(name)); err != nil {
		t.Fatal(err)
	}
}

const (
	dropinFolder = "etc/systemd/vault.service.d"
	dropin       = dropinFolder + "/50-execution-substrate.conf"
	otherDropin  = dropinFolder + "/90-more.conf"
	unitFile     = "systemd/vault.service"
)

// vaultDamage is something that check should find and configure repair.
type vaultDamage struct {
	name   string
	breaks func(t *testing.T, r *vaultRoot)
	// wanted is what check says. It is empty for what only somebody with a
	// root token can see: there check passes, and configure repairs it.
	wanted string
	// repair is what configure says about it.
	repair string
}

func setPolicy(service, text string) func(*testing.T, *vaultRoot) {
	return func(t *testing.T, r *vaultRoot) {
		r.call(t, http.MethodPut, "sys/policies/acl/"+service, map[string]any{"policy": text})
	}
}

func (h *vaultHost) findAndRepair(t *testing.T, damage vaultDamage) {
	t.Run(damage.name, func(t *testing.T) {
		rights, settings := h.rights(t), string(h.read(t, "etc/secret-store/ags.json"))
		damage.breaks(t, h.root(t))
		inside := h.inside(t)
		broken := h.run(t, "check")
		if damage.wanted == "" {
			broken.requireGood(t)
		} else {
			broken.requireFailure(t, damage.wanted)
		}
		if after := h.inside(t); after != inside {
			t.Errorf("check changed something in Vault:\n%s\nand before\n%s", after, inside)
		}
		repaired := h.configure(t)
		repaired.requireGood(t)
		if !strings.Contains(repaired.output, damage.repair) {
			t.Errorf("configure did not say %q:\n%s", damage.repair, repaired.output)
		}
		if after := string(h.read(t, "etc/secret-store/ags.json")); after != settings {
			t.Errorf("the settings of ags are\n%s\nand were\n%s", after, settings)
		}
		if after := h.rights(t); after != rights {
			t.Errorf("the rights are\n%s\nand were\n%s", after, rights)
		}
	})
}

// startAgain starts Vault with the unit's files as they are now, and opens it
// without this script, which gives no unseal key to a Vault that it did not
// start itself.
func (h *vaultHost) startAgain(t *testing.T) {
	t.Helper()
	for _, action := range []string{"daemon-reload", "stop", "start"} {
		h.systemctl(t, action)
	}
	r := h.client(t)
	r.call(t, http.MethodPut, "sys/unseal", map[string]any{"key": h.key})
	for range 100 {
		if status, _ := r.request(t, http.MethodGet, "sys/health", nil); status == http.StatusOK {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("Vault did not open")
}

// startWithout starts Vault with a line in a drop-in that is gone afterwards.
// systemd knows that, and Vault still runs with it.
func (h *vaultHost) startWithout(t *testing.T, line string) {
	t.Helper()
	const folder = "run/systemd/vault.service.d"
	if err := os.MkdirAll(h.path(folder), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(t, folder+"/90-tune.conf", []byte("[Service]\n"+line+"\n"))
	h.startAgain(t)
	if err := os.RemoveAll(h.path("run/systemd")); err != nil {
		t.Fatal(err)
	}
	h.systemctl(t, "daemon-reload")
}

// check says what is wrong, and configure puts it right.
func TestVaultSetupFindsAndRepairs(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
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
	damages := []vaultDamage{
		{"ags signs with every key", setPolicy("ags", `path "transit/sign/*" { capabilities = ["update"] }`),
			"ags can do its work in Vault, and nothing else that was tried: sign with egs-signing-1: HTTP 200, not 403", "policy ags written"},
		{"es reads every service's secrets", setPolicy("es", `path "secrets/data/*" { capabilities = ["read"] }`),
			"es can do its work in Vault, and nothing else that was tried: read a secret of ags: HTTP 404, not 403; read a secret of egs: HTTP 404, not 403; read a secret of nobody: HTTP 404, not 403", "policy es written"},
		{"es lists the audit logs", setPolicy("es", `path "secrets/data/es/*" { capabilities = ["read"] }`+"\n"+`path "sys/audit" { capabilities = ["read", "sudo"] }`),
			"es can do its work in Vault, and nothing else that was tried: list the audit logs: HTTP 200, not 403", "policy es written"},
		{"egs may do nothing", setPolicy("egs", `path "nothing" { capabilities = ["read"] }`),
			"egs can do its work in Vault, and nothing else that was tried: sign with egs-signing-1: Vault refused the signature with HTTP 403: run this script's action configure", "policy egs written"},
		{"the role of ags takes the certificate of es", role("ags", func(role map[string]any) {
			role["certificate"] = string(h.read(t, "etc/secret-store/es-ca.pem"))
			role["allowed_uri_sans"] = []string{"spiffe://execution.internal/secret-store-login/*"}
		}), "es can do its work in Vault, and nothing else that was tried: log in as ags: HTTP 200, not 400 or 403", "role ags written"},
		{"the role of es gives the default policy too", role("es", func(role map[string]any) { role["token_no_default_policy"] = false }),
			"es can do its work in Vault, and nothing else that was tried: its login gives the policies default, es, not only es", "role es written"},
		// check cannot see what a policy says that no service has.
		{"Vault's own policy default gives every right", setPolicy("default", `path "*" { capabilities = ["read", "update", "sudo"] }`), "", "policy default written"},
		{"Vault's own policy default-ceiling gives every right", setPolicy("default-ceiling", `path "*" { capabilities = ["read", "update", "sudo"] }`), "", "policy default-ceiling written"},
		{"the role of es gives a policy that nobody made", role("es", func(role map[string]any) { role["token_policies"] = []string{"es", "operator"} }),
			"es can do its work in Vault, and nothing else that was tried: its login gives the policies es, operator, not only es", "role es written"},
		{"the role of es gives no policy", role("es", func(role map[string]any) { role["token_policies"] = []string{} }),
			"es can do its work in Vault, and nothing else that was tried: its login gives the policies (none), not only es; read a secret of es: HTTP 403, not 404", "role es written"},
		{"the role of es has lost its certificate", role("es", func(role map[string]any) {
			role["certificate"] = string(h.read(t, "etc/secret-store/ags-ca.pem"))
		}), "es can use Vault, as the user " + h.accounts["es"] + ": Vault refused the login with HTTP 400: run this script's action configure", "role es written"},
		{"the tokens of es live for a day", role("es", func(role map[string]any) { role["token_ttl"], role["token_max_ttl"] = 86400, 86400 }),
			"es can do its work in Vault, and nothing else that was tried: its login gives a batch token for 86400 seconds, not a batch token for 60", "role es written"},
		{"Vault stores the tokens of es", role("es", func(role map[string]any) { role["token_type"] = "service" }),
			"es can do its work in Vault, and nothing else that was tried: its login gives a service token for 60 seconds, not a batch token for 60", "role es written"},
		{"es may log in from everywhere", role("es", func(role map[string]any) { role["token_bound_cidrs"] = nil }), "", "role es written"},
		{"es has to have a common name", role("es", func(role map[string]any) { role["allowed_common_names"] = []string{"secret store login es"} }), "", "role es written"},
		{"no audit log", func(t *testing.T, r *vaultRoot) { r.call(t, http.MethodDelete, "sys/audit/stdout", nil) },
			"the audit log is written, without tokens: the journal of vault.service has no line for a login of this check: run configure", "audit log stdout added"},
		{"the key of another certificate", file(func(t *testing.T) {
			h.write(t, "etc/secret-store/ags-key.pem", h.read(t, "etc/secret-store/es-key.pem"))
		}),
			"ags's login certificate: " + h.path("etc/secret-store/ags-key.pem") + " is not the key of " + h.path("etc/secret-store/ags.pem"), "restart ags if it runs"},
		{"the certificate of another service", file(func(t *testing.T) {
			for _, part := range []string{"-key.pem", ".pem", "-ca.pem"} {
				h.write(t, "etc/secret-store/ags"+part, h.read(t, "etc/secret-store/es"+part))
			}
		}), "ags.pem does not name URI:spiffe://execution.internal/secret-store-login/ags", "role ags written"},
		{"a login certificate from another CA", file(func(t *testing.T) {
			h.write(t, "etc/secret-store/egs-ca.pem", h.read(t, "etc/secret-store/es-ca.pem"))
		}), "egs's login certificate: " + h.path("etc/secret-store/egs.pem") + " is not valid under " + h.path("etc/secret-store/egs-ca.pem") + ": run configure", "restart egs if it runs"},
		{"a login certificate with something behind it", file(func(t *testing.T) {
			h.write(t, "etc/secret-store/egs.pem", append(h.read(t, "etc/secret-store/egs.pem"), "more\n"...))
		}), "egs's login certificate: " + h.path("etc/secret-store/egs.pem") + " is not exactly one certificate: run configure", "restart egs if it runs"},
		{"Vault's CA with a key behind it", file(func(t *testing.T) {
			h.write(t, "etc/secret-store/vault-ca.pem", append(h.read(t, "etc/secret-store/vault-ca.pem"), h.read(t, "etc/secret-store/es-key.pem")...))
		}), "Vault's certificate: " + h.path("etc/secret-store/vault-ca.pem") + " is not exactly one certificate: run configure", "restart es if it runs"},
		{"no login certificate", file(func(t *testing.T) {
			if err := os.Remove(h.path("etc/secret-store/es.pem")); err != nil {
				t.Fatal(err)
			}
		}), "es's login certificate: " + h.path("etc/secret-store/es.pem") + " is missing", "restart es if it runs"},
		{"a private key that everybody can read", file(func(t *testing.T) {
			if err := os.Chmod(h.path("etc/secret-store/ags-key.pem"), 0o644); err != nil {
				t.Fatal(err)
			}
		}), "ags's login certificate: " + h.path("etc/secret-store/ags-key.pem") + " has the mode 644, not 640: run configure", "new certificate for secret store login ags"},
		{"Vault's private key for everybody", file(func(t *testing.T) {
			if err := os.Chmod(h.path("etc/vault/server-key.pem"), 0o644); err != nil {
				t.Fatal(err)
			}
			// Somebody with this key could be asking for the unseal key.
			h.run(t, "unseal").requireFailure(t, h.path("etc/vault/server-key.pem")+" has the mode 644, not 640: run this script's action configure")
		}), "Vault's certificate: " + h.path("etc/vault/server-key.pem") + " has the mode 644, not 640: run configure", "restart es if it runs"},
		{"no settings", file(func(t *testing.T) {
			if err := os.Remove(h.path("etc/secret-store/egs.json")); err != nil {
				t.Fatal(err)
			}
		}), "egs's settings: " + h.path("etc/secret-store/egs.json") + " is missing or damaged: run configure",
			h.path("etc/secret-store/egs.json") + " is missing or damaged, so nothing shows that Vault still has the same keys. Compare the public keys"},
		{"another configuration", file(func(t *testing.T) { h.replace(t, "etc/vault/vault.hcl", "ui = false", "ui = true") }),
			"Vault's configuration is as this script writes it: it was changed: run configure", ""},
		{"another drop-in", file(func(t *testing.T) {
			h.replace(t, dropin, "MemorySwapMax=0", "MemorySwapMax=infinity")
		}), "Vault runs as this script set it up: vault.service has other settings: run configure", ""},
		{"one more line in the drop-in, and a start with it", file(func(t *testing.T) {
			h.replace(t, dropin, "LimitCORE=0\n", "LimitCORE=0\nEnvironment=GODEBUG=http2server=0\n")
			h.startAgain(t)
		}), "Vault runs as this script set it up: vault.service has other settings: run configure", ""},
		{"core dumps allowed by a drop-in that is gone since the start", file(func(t *testing.T) {
			h.startWithout(t, "LimitCORE=infinity")
		}), "Vault runs as this script set it up: it was started with another limit for core dumps: run configure", ""},
		{"systemd has not read the drop-in", file(func(t *testing.T) {
			unit := h.unit(t)
			unit["exec"] = unit["package_exec"]
			h.writeUnit(t, unit)
		}), "Vault runs as this script set it up: vault.service has other settings: run configure", ""},
		{"not started with the host", file(func(t *testing.T) {
			unit := h.unit(t)
			unit["enabled"] = false
			h.writeUnit(t, unit)
		}), "Vault runs as this script set it up: vault.service has other settings: run configure", ""},
		{"started with a configuration that is gone", file(func(t *testing.T) {
			config := h.read(t, "etc/vault/vault.hcl")
			h.replace(t, "etc/vault/vault.hcl", `tls_min_version = "tls13"`, `tls_min_version = "tls12"`)
			h.systemctl(t, "stop")
			h.systemctl(t, "start")
			h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
			h.write(t, "etc/vault/vault.hcl", config)
		}), "Vault runs as this script set it up: it was started before " + h.path("etc/vault/vault.hcl") + " was changed: run configure", ""},
		{"a file put back with its old time", file(func(t *testing.T) {
			h.write(t, "etc/vault/vault.hcl", h.read(t, "etc/vault/vault.hcl"))
			if err := os.Chtimes(h.path("etc/vault/vault.hcl"), time.Unix(0, 0), time.Unix(0, 0)); err != nil {
				t.Fatal(err)
			}
		}), "Vault runs as this script set it up: it was started before " + h.path("etc/vault/vault.hcl") + " was changed: run configure", ""},
		{"a drop-in that is gone since the start", file(func(t *testing.T) {
			h.write(t, otherDropin, nil)
			h.remove(t, otherDropin)
		}), "Vault runs as this script set it up: it was started before " + h.path(dropinFolder) + " was changed: run configure", ""},
		{"rights for everybody in Vault's data folder", file(func(t *testing.T) {
			if err := os.Chmod(h.dataFolder(t), 0o777); err != nil {
				t.Fatal(err)
			}
		}), "Vault's data is for its user only: " + h.dataFolder(t) + " has the mode 777, not 700: run configure", ""},
		{"an audit log that shows everything", func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodDelete, "sys/audit/stdout", nil)
			r.call(t, http.MethodPut, "sys/audit/stdout", map[string]any{"type": "file", "options": map[string]string{"file_path": "stdout", "log_raw": "true"}})
		}, "the audit log is written, without tokens: it shows tokens as plain text: run configure",
			"audit log stdout had other settings. What the journal holds from before can have tokens and secrets as plain text"},
		{"an audit log that goes nowhere", func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodDelete, "sys/audit/stdout", nil)
			r.call(t, http.MethodPut, "sys/audit/stdout", map[string]any{"type": "file", "options": map[string]string{"file_path": "discard"}})
		}, "the audit log is written, without tokens: the journal of vault.service has no line", "audit log stdout had other settings. "},
		{"an audit log that shows the secrets", func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodPost, "sys/mounts/secrets/tune", map[string]any{"audit_non_hmac_response_keys": []string{"data"}})
		}, "", "sys/mounts/secrets/ no longer shows fields in the audit log. What the journal holds from before can have"},
		{"an audit log that shows what is signed", func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodPost, "sys/auth/cert/tune", map[string]any{"audit_non_hmac_request_keys": []string{"name"}})
		}, "", "sys/auth/cert/ no longer shows fields in the audit log. "},
		{"a signing key that Vault changes by itself", func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodPost, "transit/keys/ags-signing-1/config", map[string]any{"auto_rotate_period": "24h"})
		}, "", "key ags-signing-1: Vault no longer changes it by itself, and nobody can delete it"},
		{"a signing key that can be deleted", func(t *testing.T, r *vaultRoot) {
			r.call(t, http.MethodPost, "transit/keys/egs-signing-1/config", map[string]any{"deletion_allowed": true})
		}, "", "key egs-signing-1: Vault no longer changes it by itself, and nobody can delete it"},
		{"a drop-in that systemd has not read again", file(func(t *testing.T) { h.write(t, dropin, h.read(t, dropin)) }),
			"Vault runs as this script set it up: vault.service has other settings: run configure", ""},
		{"written again since the start: " + filepath.Base(dropin), file(func(t *testing.T) {
			h.write(t, dropin, h.read(t, dropin))
			h.systemctl(t, "daemon-reload")
		}), "Vault runs as this script set it up: it was started before " + h.path(dropin) + " was changed: run configure", ""},
	}
	for _, name := range []string{"etc/vault/vault.hcl", "etc/vault/server.pem", "etc/vault/server-key.pem"} {
		// What is in it now can be right, while Vault still uses something else.
		damages = append(damages, vaultDamage{"written again since the start: " + filepath.Base(name), file(func(t *testing.T) { h.write(t, name, h.read(t, name)) }),
			"Vault runs as this script set it up: it was started before " + h.path(name) + " was changed: run configure", ""})
	}
	for _, damage := range damages {
		h.findAndRepair(t, damage)
	}

	t.Run("nobody is asked for the key while others have Vault's own", func(t *testing.T) {
		if err := os.Chmod(h.path("etc/vault/server-key.pem"), 0o644); err != nil {
			t.Fatal(err)
		}
		old := h.path("etc/vault/server-key.pem.old")
		h.write(t, "etc/vault/server-key.pem.old", h.read(t, "etc/vault/server-key.pem"))
		defer os.Remove(old)
		run := h.run(t, "configure", [2]string{"paste): ", "! ! cmp -s " + old + " " + h.path("etc/vault/server-key.pem")}, [2]string{"", h.key + "\n"})
		run.requireGood(t)
	})
	t.Run("started with another configuration", func(t *testing.T) {
		h.replace(t, "etc/vault/vault.hcl", `enable_unauthenticated_access = ["generate-root"]`, "")
		h.systemctl(t, "stop")
		h.systemctl(t, "start")
		h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
		h.run(t, "check").requireFailure(t, "Vault's configuration is as this script writes it: it was changed: run configure")
		h.configure(t).requireFailure(t, "vault setup: Vault makes no root token, because it was started with another configuration. Stop it with systemctl stop vault.service, then run")
		h.systemctl(t, "stop")
		h.configure(t).requireGood(t)
	})
	if os.Geteuid() == 0 {
		t.Run("a user in a group that is not theirs", func(t *testing.T) {
			h.prefix = []string{"/usr/bin/env", "GROUP_MEMBER=" + h.accounts["egs"] + ":games"}
			defer func() { h.prefix = nil }()
			run := h.run(t, "check")
			run.requireFailure(t, "egs's login certificate: the group of the user "+h.accounts["egs"]+" has other members, who can read what is meant for egs: games")
			if strings.Count(run.output, "\n[fail] ") != 1 {
				t.Errorf("more than that failed:\n%s", run.output)
			}
		})
		t.Run("a folder that only root can open", func(t *testing.T) {
			if err := os.Chmod(h.path("etc"), 0o700); err != nil {
				t.Fatal(err)
			}
			h.run(t, "check").requireFailure(t, "ags can use Vault, as the user "+h.accounts["ags"]+": ")
		})
	}
}

// check finds rights and settings that are wider or other than they should be,
// and changes nothing while it tries them.
func TestVaultSetupFindsOtherRightsAndSettings(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	var damages []vaultDamage
	// Each of these is one more thing that es may do. check finds it by doing
	// it, in a way that changes nothing.
	for more, found := range map[string]string{
		`path "transit/keys/+/config" { capabilities = ["update"] }`:                                  "change the settings of ags-signing-1: HTTP 200, not 403; change the settings of egs-signing-1: HTTP 200, not 403",
		`path "transit/export/*" { capabilities = ["read"] }`:                                         "export ags-signing-1: HTTP 400, not 403; export egs-signing-1: HTTP 400, not 403",
		`path "transit/backup/*" { capabilities = ["read"] }`:                                         "back ags-signing-1 up: HTTP 500, not 403; back egs-signing-1 up: HTTP 500, not 403",
		`path "sys/policies/acl/*" { capabilities = ["create", "update"] }`:                           "write the policy ags: HTTP 400, not 403; write the policy egs: HTTP 400, not 403; write the policy es: HTTP 400, not 403",
		`path "auth/cert/certs/*" { capabilities = ["create", "update"] }`:                            "write the role ags: HTTP 400, not 403; write the role egs: HTTP 400, not 403; write the role es: HTTP 400, not 403",
		`path "secrets/data/es/*" { capabilities = ["create", "update"] }`:                            "write a secret of es: HTTP 400, not 403",
		`path "secrets/data/no-such-service/*" { capabilities = ["read"] }`:                           "read a secret of nobody: HTTP 404, not 403",
		`path "secrets/metadata/*" { capabilities = ["list"] }`:                                       "list the secrets: HTTP 404, not 403",
		`path "auth/token/lookup-self" { capabilities = ["read"] }`:                                   "look at its own token: HTTP 200, not 403",
		`path "*" { capabilities = ["create", "read", "update", "delete", "list", "patch", "sudo"] }`: "sign with ags-signing-1: HTTP 200, not 403; change",
	} {
		name, _, _ := strings.Cut(strings.TrimPrefix(more, "path "), " {")
		damages = append(damages, vaultDamage{"es may use " + name, setPolicy("es", `path "secrets/data/es/*" { capabilities = ["read"] }`+"\n"+more),
			"es can do its work in Vault, and nothing else that was tried: " + found, "policy es written"})
	}
	// check reads the settings, and configure writes them again.
	settings := string(h.read(t, "etc/secret-store/ags.json"))
	for name, text := range map[string]string{
		"nothing": "", "a part": settings[:len(settings)/2], "no object": "[]", "no keys": "{}", "keys that are none": `{"signing_keys": [{}]}`,
		"an empty list of keys":     regexp.MustCompile(`(?s)"signing_keys": \[.*\]`).ReplaceAllString(settings, `"signing_keys": []`),
		"a key of another service":  strings.Replace(settings, "ags-signing-1", "egs-signing-1", 1),
		"a public key that is none": strings.Replace(settings, h.settings(t, "ags").SigningKeys[0].PublicKeyHex, "zz", 1),
		"another timeout":           strings.Replace(settings, `"timeout_seconds": 5`, `"timeout_seconds": 50`, 1),
	} {
		damages = append(damages, vaultDamage{"settings with " + name, func(t *testing.T, _ *vaultRoot) { h.write(t, "etc/secret-store/ags.json", []byte(text)) },
			"ags's settings: " + h.path("etc/secret-store/ags.json") + " is missing or damaged: run configure", ""})
	}
	for name, line := range map[string]string{
		"etc/vault/vault.hcl": "Vault's configuration is as this script writes it", dropin: "Vault's configuration is as this script writes it",
		"etc/vault/server.pem": "Vault's certificate", "etc/secret-store/vault-ca.pem": "Vault's certificate",
		"etc/secret-store/egs.pem": "egs's login certificate", "etc/secret-store/egs-ca.pem": "egs's login certificate", "etc/secret-store/egs.json": "egs's settings",
	} {
		damages = append(damages, vaultDamage{"everybody may change " + filepath.Base(name), func(t *testing.T, _ *vaultRoot) {
			if err := os.Chmod(h.path(name), 0o666); err != nil {
				t.Fatal(err)
			}
		}, line + ": " + h.path(name) + " has the mode 666, not 64", ""})
	}
	// An access control list can let somebody read a file whose mode shows no
	// such thing. A folder can give one to every new file.
	somebody := [][3]uint32{{aclUserObj, 6, aclNoID}, {aclUser, 4, 4242}, {aclGroupObj, 4, aclNoID}, {aclMask, 4, aclNoID}, {aclOther, 0, aclNoID}}
	damages = append(damages,
		vaultDamage{"somebody else may read a private key", func(t *testing.T, _ *vaultRoot) {
			setPosixACL(t, h.path("etc/secret-store/ags-key.pem"), "system.posix_acl_access", somebody...)
		}, "ags's login certificate: " + h.path("etc/secret-store/ags-key.pem") + " has an access control list, which gives more users rights to it: run configure", "new certificate for secret store login ags"},
		vaultDamage{"a folder that gives access lists", func(t *testing.T, _ *vaultRoot) {
			setPosixACL(t, h.path("etc/secret-store"), "system.posix_acl_default", somebody...)
			if err := os.Remove(h.path("etc/secret-store/es-key.pem")); err != nil {
				t.Fatal(err)
			}
		}, "es's login certificate: " + h.path("etc/secret-store/es-key.pem") + " is missing: run configure", "new certificate for secret store login es"},
		vaultDamage{"everybody may use Vault's data folder", func(t *testing.T, _ *vaultRoot) {
			if err := os.Chmod(h.dataFolder(t), 0o777); err != nil {
				t.Fatal(err)
			}
			// Somebody could have put the data of a Vault of their own there.
			h.run(t, "unseal").requireFailure(t, "vault setup: "+h.dataFolder(t)+" has the mode 777, not 700: run this script's action configure")
		}, "Vault's data is for its user only: " + h.dataFolder(t) + " has the mode 777, not 700: run configure", ""},
		vaultDamage{"somebody else may read Vault's data folder", func(t *testing.T, _ *vaultRoot) {
			// The group's rights in the mode are then the most that the list gives.
			setPosixACL(t, h.dataFolder(t), "system.posix_acl_access",
				[3]uint32{aclUserObj, 7, aclNoID}, [3]uint32{aclUser, 5, 4242}, [3]uint32{aclGroupObj, 0, aclNoID}, [3]uint32{aclMask, 5, aclNoID}, [3]uint32{aclOther, 0, aclNoID})
		}, "Vault's data is for its user only: " + h.dataFolder(t) + " has the mode 750, not 700: run configure", ""})
	for _, damage := range damages {
		h.findAndRepair(t, damage)
	}
	t.Run("no CA of Vault", func(t *testing.T) {
		if err := os.Remove(h.path("etc/secret-store/vault-ca.pem")); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireFailure(t, "Vault's certificate: "+h.path("etc/secret-store/vault-ca.pem")+" is missing: run configure")
		run := h.configure(t)
		run.requireGood(t)
		if !strings.Contains(run.output, "restart ags if it runs") {
			t.Errorf("configure did not say that AGS has to read the new CA:\n%s", run.output)
		}
	})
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
	if count := strings.Count(run.output, "\n[fail] ") + strings.Count(run.output, "\n[ok] "); count != 6+12 {
		t.Errorf("%d results, not 6 names and 12 passed checks:\n%s", count, run.output)
	}
	if !strings.Contains(run.output, "old tokens revoked: 2\n") {
		t.Errorf("the two root tokens of the test are not mentioned:\n%s", run.output)
	}
	for _, client := range []*vaultRoot{root, second} {
		if status, _ := client.request(t, http.MethodGet, "auth/token/lookup-self", nil); status != http.StatusForbidden {
			t.Errorf("a root token from before still works: HTTP %d", status)
		}
	}
	// es signs nothing, so it never gets a key, whatever the key's name is.
	h.remove(t, "etc/secret-store/es.json")
	h.configure(t).requireFailure(t, "signing key es-signing-1")
	if keys := h.settings(t, "es").SigningKeys; len(keys) != 0 {
		t.Errorf("es has the signing keys %v", keys)
	}
	root = h.root(t)
	for _, path := range []string{"sys/auth/userpass", "sys/mounts/more", "sys/audit/second", "sys/policies/acl/everyth%C3%AFng", "auth/cert/certs/somebody"} {
		root.call(t, http.MethodDelete, path, nil)
	}
	root.call(t, http.MethodPost, "transit/keys/es-signing-1/config", map[string]any{"deletion_allowed": true})
	root.call(t, http.MethodDelete, "transit/keys/es-signing-1", nil)
	h.configure(t).requireGood(t)

	// Somebody else could swap the files in such a folder, or Vault's data. No
	// action goes on, and nobody is asked for anything.
	data := h.dataFolder(t)
	for _, folder := range []string{h.path("etc/vault"), h.path("etc/secret-store"), filepath.Dir(data)} {
		openToOthers(t, folder)
		for _, action := range []string{"check", "configure", "unseal"} {
			h.run(t, action).requireFailure(t, "vault setup: "+folder+" must be a folder that belongs to root and that only root can change")
		}
		if err := os.Chmod(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A folder that is gone is nothing that others can change: configure makes it.
	services := h.path("etc/secret-store")
	if err := os.Rename(services, services+"-away"); err != nil {
		t.Fatal(err)
	}
	h.run(t, "check").requireFailure(t, "Vault's certificate: "+services+"/vault-ca.pem is missing: run configure")
	if err := os.Rename(services+"-away", services); err != nil {
		t.Fatal(err)
	}
	// Vault's data that is somewhere else, or gone.
	if err := os.Rename(data, data+"-away"); err != nil {
		t.Fatal(err)
	}
	for _, there := range []string{"nothing", "a link"} {
		if there == "a link" {
			if err := os.Symlink(data+"-away", data); err != nil {
				t.Fatal(err)
			}
		}
		for _, action := range []string{"check", "configure", "unseal"} {
			h.run(t, action).requireFailure(t, "vault setup: "+data+" must be the folder with Vault's data, and no link. Put it back.")
		}
	}
	if err := os.Remove(data); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(data+"-away", data); err != nil {
		t.Fatal(err)
	}
	h.run(t, "check").requireGood(t)
	// Somebody who could write into Vault's data has left a link there.
	link := filepath.Join(data, "raft", "more")
	notVaults := link + " was not made by Vault, so somebody else could write there. Look where Vault's own file is"
	for _, target := range []string{filepath.Join(data, "raft", "raft.db"), filepath.Join(data, "raft")} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		run = h.run(t, "check")
		run.requireFailure(t, "[fail] Vault's data is for its user only: "+notVaults)
		if strings.Contains(run.output, notVaults+": run configure") {
			t.Errorf("check advises configure, which refuses this too:\n%s", run.output)
		}
		for _, action := range []string{"configure", "unseal"} {
			h.run(t, action).requireFailure(t, "vault setup: "+notVaults)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireGood(t)
	}
	// Who could write into a file of Vault's can have it open still, or have
	// made another name for it. So nobody closes it and calls it good.
	raft := filepath.Join(data, "raft")
	for _, damage := range []struct {
		path string
		mode os.FileMode // what it is opened to, or 0 for another name
	}{{raft, 0o770}, {raft, 0o702}, {filepath.Join(raft, "raft.db"), 0o620}, {filepath.Join(data, "vault.db"), 0o602}, {filepath.Join(raft, "raft.db"), 0}} {
		before, err := os.Stat(damage.path)
		if err != nil {
			t.Fatal(err)
		}
		wanted, name := damage.path+" can be changed by others, so somebody may still have it open. ", h.path("run/name")
		if damage.mode == 0 {
			wanted = damage.path + " has another name too, and others may change it there. "
			err = os.Link(damage.path, name)
		} else {
			err = os.Chmod(damage.path, damage.mode)
		}
		if err != nil {
			t.Fatal(err)
		}
		wanted += "Give Vault a new copy of its data, as the runbook says"
		run = h.run(t, "check")
		run.requireFailure(t, "[fail] Vault's data is for its user only: "+wanted)
		if strings.Contains(run.output, wanted+": run configure") {
			t.Errorf("check advises configure, which refuses this too:\n%s", run.output)
		}
		for _, action := range []string{"configure", "unseal"} {
			h.run(t, action).requireFailure(t, "vault setup: "+wanted)
		}
		if damage.mode == 0 {
			err = os.Remove(name)
		} else {
			err = os.Chmod(damage.path, before.Mode())
		}
		if err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireGood(t)
	}
	// Who can only read a file has never changed it, and the folder above keeps
	// everybody else away from it.
	if err := os.Chmod(filepath.Join(raft, "raft.db"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.run(t, "check").requireGood(t)
	// Somebody has a file open and another name for it. After the commands of
	// the runbook, neither leads to Vault's data any more.
	database := filepath.Join(raft, "raft.db")
	held, err := os.OpenFile(database, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := os.Link(database, h.path("run/name")); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{raft, data} {
		if err := os.Chmod(folder, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	h.giveNewCopy(t)
	h.configure(t).requireGood(t)
	old, err := held.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if now, err := os.Stat(database); err != nil || os.SameFile(old, now) {
		t.Errorf("Vault still has the file that somebody else has open (%v)", err)
	}
	if kept, err := os.Stat(strings.Replace(database, "/data-", "/open-", 1)); err != nil || !os.SameFile(old, kept) {
		t.Errorf("the old file is not where the runbook says (%v)", err)
	}

	// Vault removes a file of its own while check looks at them.
	passing := filepath.Join(data, "raft", "passing")
	if err := os.WriteFile(passing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.prefix = []string{"/usr/bin/env", "VANISHING=" + passing}
	h.run(t, "check").requireGood(t)
	h.prefix = nil
	if _, err := os.Lstat(passing); !os.IsNotExist(err) {
		t.Fatalf("the file did not go away while check looked: %v", err)
	}
	// It comes while configure waits, as long as others can write there.
	h.run(t, "configure", [2]string{"paste): ", "! ln -s raft.db " + link}, [2]string{"", h.key + "\n"}).requireFailure(t, "vault setup: "+notVaults)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	h.configure(t).requireGood(t)

	// What has the right name and is of another kind stops the run.
	root = h.root(t)
	root.call(t, http.MethodDelete, "sys/mounts/secrets", nil)
	root.call(t, http.MethodPost, "sys/mounts/secrets", map[string]any{"type": "kv"})
	h.configure(t).requireFailure(t, "vault setup: Vault has a secrets engine secrets of another kind: this script cannot go on while it is there")
	h.root(t).call(t, http.MethodDelete, "sys/mounts/secrets", nil)
	h.configure(t).requireGood(t)

	// An answer that Vault refuses is the end of the run, and no "there is
	// none". One request in an hour is allowed, and this is it.
	root = h.root(t)
	root.call(t, http.MethodPost, "sys/quotas/rate-limit/slow", map[string]any{"path": "transit/", "rate": 1, "interval": "1h"})
	root.names(t, "transit/keys")
	const agsSettings, egsSettings = "etc/secret-store/ags.json", "etc/secret-store/egs.json"
	settings := h.read(t, agsSettings)
	h.remove(t, agsSettings)
	h.configure(t).requireFailure(t, "vault setup: Vault refused GET transit/keys?list=true with HTTP 429: ")
	h.root(t).call(t, http.MethodDelete, "sys/quotas/rate-limit/slow", nil)
	h.configure(t).requireGood(t)
	if !bytes.Equal(settings, h.read(t, agsSettings)) {
		t.Errorf("the settings of ags are now %s and were %s", h.read(t, agsSettings), settings)
	}

	// A list that is long is read to its end, and one that is too long is no
	// "there is none" either.
	root = h.root(t)
	for range 200 {
		root.call(t, http.MethodPost, "auth/token/create", map[string]any{})
	}
	h.runWith(t, map[string]any{"longest_answer": 4000}, "configure", [2]string{"paste): ", h.key + "\n"}).
		requireFailure(t, "vault setup: Vault's answer to GET auth/token/accessors cannot be read or is too long: see the runbook")
	long := func(i int) string { return fmt.Sprintf("long-%03d-%s", i, strings.Repeat("x", 3500)) }
	for i := range 320 {
		root.call(t, http.MethodPut, "sys/policies/acl/"+long(i), map[string]any{"policy": "# It gives nothing."})
	}
	run = h.configure(t)
	run.requireFailure(t, "[fail] Vault holds something that this script did not make: policy "+long(0), "policy "+long(319))
	if !strings.Contains(run.output, "old tokens revoked: 201\n") {
		t.Errorf("the 201 tokens of the test are not mentioned:\n%.2000s", run.output)
	}
	root = h.root(t)
	for i := range 320 {
		root.call(t, http.MethodDelete, "sys/policies/acl/"+long(i), nil)
	}
	h.configure(t).requireGood(t)

	// Somebody who has a root token makes a new one while the script revokes.
	h.prefix = []string{"/usr/bin/env", `STRANGER=["empty_vaults_policies", "POST", "auth/token/create-orphan", {}]`}
	h.configure(t).requireFailure(t, "[fail] Vault holds something that this script did not make: 1 new token")
	h.prefix = nil
	run = h.configure(t)
	run.requireGood(t)
	if !strings.Contains(run.output, "old tokens revoked: 1\n") {
		t.Errorf("the new token is not revoked now:\n%s", run.output)
	}

	// When Vault itself is gone, the root token can't be revoked. The reason
	// for that comes before the advice.
	h.write(t, "etc/vault/vault.hcl", h.read(t, "etc/vault/vault.hcl"))
	h.write(t, "systemd/nostart", nil)
	run = h.configure(t)
	run.requireFailure(t, "vault setup: the root token of this run could not be revoked: run this script's action configure")
	if !strings.Contains(run.output, "\nwhat ended the run: systemctl.py start failed: the unit does not start\n") {
		t.Errorf("the first error is not said:\n%s", run.output)
	}
	h.remove(t, "systemd/nostart")
	h.configure(t).requireGood(t)

	// A root token that stays valid is the first thing to know about a run.
	root, second = h.root(t), h.root(t)
	root.call(t, http.MethodPost, "sys/quotas/rate-limit/slow", map[string]any{"path": "auth/token/revoke-self", "rate": 1, "interval": "1h"})
	second.call(t, http.MethodPost, "auth/token/revoke-self", nil)
	run = h.configure(t)
	run.requireFailure(t, "vault setup: the root token of this run could not be revoked: run this script's action configure")
	if strings.Contains(run.output, "what ended the run") {
		t.Errorf("nothing ended this run before its token was to be revoked:\n%s", run.output)
	}
	h.root(t).call(t, http.MethodDelete, "sys/quotas/rate-limit/slow", nil)
	if run := h.configure(t); !strings.Contains(run.output, "old tokens revoked: 2\n") {
		t.Errorf("the token of the run before and that of the test are not mentioned:\n%s", run.output)
	}

	// The settings say which keys a service has. Another key with a fitting
	// name is a stranger, until they are gone.
	h.root(t).call(t, http.MethodPost, "transit/keys/ags-signing-2", map[string]any{"type": "ed25519"})
	h.configure(t).requireFailure(t, "[fail] Vault holds something that this script did not make: signing key ags-signing-2")
	if !bytes.Equal(settings, h.read(t, agsSettings)) {
		t.Errorf("ags would sign with a key that somebody else made: %s", h.read(t, agsSettings))
	}
	h.remove(t, agsSettings)
	for range 2 {
		h.configure(t).requireGood(t)
		keys := h.settings(t, "ags").SigningKeys
		if len(keys) != 2 || keys[0].Name != "ags-signing-1" || keys[1].Name != "ags-signing-2" {
			t.Errorf("ags has the signing keys %v", keys)
		}
	}
}

// Only a new Vault gives a service other signing keys. Whatever else is under
// the name of one was put there by somebody.
func TestVaultSetupKeepsToItsSigningKeys(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	const key, settingsFile = "transit/keys/ags-signing-1", "etc/secret-store/ags.json"
	settings := h.read(t, settingsFile)
	remove := func(t *testing.T) {
		root := h.root(t)
		root.call(t, http.MethodPost, key+"/config", map[string]any{"deletion_allowed": true})
		root.call(t, http.MethodDelete, key, nil)
	}
	replaced := "the key ags-signing-1 in Vault is not the one that " + h.path(settingsFile) + " names. Somebody changed one of them: see the runbook before you go on"
	missing := "Vault does not have the key ags-signing-1, which " + h.path(settingsFile) + " names. Somebody changed one of them: see the runbook before you go on"
	const notOurs = "the key ags-signing-1 in Vault is not one that this script made: it must be an Ed25519 key with one version that cannot be exported"
	const otherSignature = "ags can do its work in Vault, and nothing else that was tried: sign with ags-signing-1: the signature does not fit the public key in "
	for _, test := range []struct {
		name          string
		change        func(t *testing.T)
		wanted, check string
	}{
		{"another public key in the settings", func(t *testing.T) {
			h.replace(t, settingsFile, h.settings(t, "ags").SigningKeys[0].PublicKeyHex, h.settings(t, "egs").SigningKeys[0].PublicKeyHex)
		}, replaced, otherSignature},
		{"rotated in place", func(t *testing.T) {
			h.write(t, settingsFile, settings)
			h.root(t).call(t, http.MethodPost, key+"/rotate", nil)
		}, notOurs, otherSignature},
		{"gone", remove, missing, "sign with ags-signing-1: Vault refused the signature with HTTP 4"},
		{"another key under the same name", func(t *testing.T) {
			h.root(t).call(t, http.MethodPost, key, map[string]any{"type": "ed25519"})
		}, replaced, otherSignature},
		{"a key that can leave Vault", func(t *testing.T) {
			remove(t)
			h.root(t).call(t, http.MethodPost, key, map[string]any{"type": "ed25519", "exportable": true})
		}, notOurs, otherSignature},
		{"a key with a backup as plain text", func(t *testing.T) {
			remove(t)
			h.root(t).call(t, http.MethodPost, key, map[string]any{"type": "ed25519", "allow_plaintext_backup": true})
		}, notOurs, otherSignature},
		{"a key of another kind", func(t *testing.T) {
			remove(t)
			h.root(t).call(t, http.MethodPost, key, map[string]any{"type": "ecdsa-p256"})
		}, notOurs, otherSignature},
		{"a key that somebody else has a copy of", func(t *testing.T) {
			remove(t)
			root := h.root(t)
			wrapping := root.call(t, http.MethodGet, "transit/wrapping_key", nil)["data"].(map[string]any)["public_key"].(string)
			root.call(t, http.MethodPost, key+"/import", map[string]any{"type": "ed25519", "ciphertext": newKeyForImport(t, wrapping)})
		}, notOurs, otherSignature},
		{"no engine for keys", func(t *testing.T) {
			h.root(t).call(t, http.MethodDelete, "sys/mounts/transit", nil)
		}, missing, ""},
		{"another engine in its place", func(t *testing.T) {
			root := h.root(t)
			root.call(t, http.MethodDelete, "sys/mounts/transit", nil)
			root.call(t, http.MethodPost, "sys/mounts/transit", map[string]any{"type": "kv"})
		}, "Vault has a secrets engine transit of another kind: this script cannot go on while it is there", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.change(t)
			before := h.read(t, settingsFile)
			h.run(t, "check").requireFailure(t, test.check)
			// This run fails, and it still takes from es what es should not have.
			h.root(t).call(t, http.MethodPut, "sys/policies/acl/es", map[string]any{"policy": `path "*" { capabilities = ["read"] }`})
			h.configure(t).requireFailure(t, "vault setup: "+test.wanted)
			if !bytes.Equal(before, h.read(t, settingsFile)) {
				t.Errorf("configure wrote other settings: %s", h.read(t, settingsFile))
			}
			root := h.root(t)
			if tokens := root.names(t, "auth/token/accessors"); len(tokens) != 1 {
				t.Errorf("%d tokens are valid after a failed run, and only the test's own should be", len(tokens))
			}
			policy := root.call(t, http.MethodGet, "sys/policies/acl/es", nil)["data"].(map[string]any)["policy"]
			if !strings.Contains(test.wanted, "engine") && policy != `path "secrets/data/es/*" { capabilities = ["read"] }`+"\n" {
				t.Errorf("es still has the policy %s", policy)
			}
		})
	}
}

// newKeyForImport makes a signing key outside Vault, in the form in which
// Vault takes one in: an AES key under Vault's public key, and after it the
// signing key under the AES key (RFC 5649).
func newKeyForImport(t *testing.T, publicKeyPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		t.Fatalf("Vault's wrapping key is no PEM: %q", publicKeyPEM)
	}
	wrapping, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	aesKey := make([]byte, 32)
	rand.Read(aesKey)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, wrapping.(*rsa.PublicKey), aesKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatal(err)
	}
	first := binary.BigEndian.AppendUint32([]byte{0xa6, 0x59, 0x59, 0xa6}, uint32(len(text)))
	text = append(text, make([]byte, -len(text)&7)...)
	for step := range 6 * len(text) / 8 {
		place := step * 8 % len(text)
		both := append(first, text[place:place+8]...)
		cipher.Encrypt(both, both)
		first = binary.BigEndian.AppendUint64(nil, binary.BigEndian.Uint64(both)^uint64(step+1))
		copy(text[place:], both[8:])
	}
	return base64.StdEncoding.EncodeToString(slices.Concat(wrapped, first, text))
}

// A new signing key is one more key: the service goes on with the one before
// until its configuration names the new one.
func TestVaultSetupMakesTheNextSigningKey(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	const settingsFile = "etc/secret-store/ags.json"
	next := func(t *testing.T, services ...string) string {
		t.Helper()
		run := h.run(t, "configure --new-signing-key "+strings.Join(services, " --new-signing-key "), [2]string{"paste): ", h.key + "\n"})
		run.requireGood(t)
		if strings.Contains(run.output, "restart") {
			t.Errorf("nothing that a running service has read is different:\n%s", run.output)
		}
		return run.output
	}
	// requireKeys requires that the service can sign with each key that its
	// settings name, and that these are number 1 to count.
	requireKeys := func(t *testing.T, service string, count int) []string {
		t.Helper()
		var public []string
		for i, key := range h.settings(t, service).SigningKeys {
			if key.Name != fmt.Sprintf("%s-signing-%d", service, i+1) || slices.Contains(public, key.PublicKeyHex) {
				t.Errorf("key %d of %s is %+v, after %v", i+1, service, key, public)
			}
			publicKey, err := hex.DecodeString(key.PublicKeyHex)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := secretstore.NewSigner(h.store(t, service), key.Name, publicKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.Check(t.Context()); err != nil {
				t.Errorf("%s cannot sign with %s: %v", service, key.Name, err)
			}
			public = append(public, key.PublicKeyHex)
		}
		if len(public) != count {
			t.Fatalf("%s has %d signing keys, not %d", service, len(public), count)
		}
		return public
	}

	first, ags, egs := requireKeys(t, "ags", 1), h.read(t, settingsFile), h.read(t, "etc/secret-store/egs.json")
	output := next(t, "ags")
	for _, line := range []string{"new signing key ags-signing-2\n", "policy ags written\n", "ags still signs with the key that its configuration names\n"} {
		if strings.Count(output, line) != 1 {
			t.Errorf("the output does not have the line %q once:\n%s", line, output)
		}
	}
	second := requireKeys(t, "ags", 2)
	if second[0] != first[0] {
		t.Error("the first key of ags has changed")
	}
	if !bytes.Equal(egs, h.read(t, "etc/secret-store/egs.json")) {
		t.Error("egs has other settings, and nobody asked for a key for it")
	}
	before := h.inside(t)
	h.configure(t).requireGood(t)
	if after := h.inside(t); after != before {
		t.Errorf("configure without the option changed Vault\nfrom %s\nto %s", before, after)
	}

	withNewKey := func(t *testing.T, service string) vaultSetupRun {
		t.Helper()
		return h.run(t, "configure --new-signing-key "+service, [2]string{"paste): ", h.key + "\n"})
	}
	// cutOff ends such a run at a function of the script, as a loss of power
	// does.
	cutOff := func(t *testing.T, at, service string) {
		t.Helper()
		h.prefix = []string{"/usr/bin/env", "CUT_OFF=" + at}
		run := withNewKey(t, service)
		h.prefix = nil
		if run.code != -9 {
			t.Fatalf("the run was not cut off: exit status %d\n%s", run.code, run.output)
		}
	}
	// requireAsBefore requires that configure brings back what there was
	// before the run that was cut off.
	requireAsBefore := func(t *testing.T, deleted bool) {
		t.Helper()
		run := h.configure(t)
		run.requireGood(t)
		if strings.Contains(run.output, "signing key ags-signing-3 deleted: the run that made it did not finish\n") != deleted || strings.Contains(run.output, "missing or damaged") {
			t.Errorf("configure does not say what it did with the key, or says something else:\n%s", run.output)
		}
		if after := h.inside(t); after != before {
			t.Errorf("Vault is not as it was before that run\nbut %s\nand was %s", after, before)
		}
		if again := requireKeys(t, "ags", 2); !slices.Equal(again, second) {
			t.Errorf("ags has the keys %v, and had %v", again, second)
		}
	}
	plant := func(t *testing.T) {
		t.Helper()
		h.root(t).call(t, http.MethodPost, "transit/keys/ags-signing-3", map[string]any{"type": "ed25519"})
	}
	withoutNote := h.read(t, settingsFile)
	var withNote []byte
	for when, made := range map[string]bool{"before": false, "after": true} {
		t.Run("a run that is cut off "+when+" it made the key", func(t *testing.T) {
			cutOff(t, when+" make_signing_key", "ags")
			if keys := h.root(t).names(t, "transit/keys"); slices.Contains(keys, "ags-signing-3") != made {
				t.Fatalf("the run was not cut off there: %v", keys)
			}
			withNote = h.read(t, settingsFile)
			if info, err := os.Stat(h.path(settingsFile)); err != nil || info.Mode().Perm() != 0o644 {
				t.Errorf("the service cannot read its settings after that run: %v %v", info, err)
			}
			h.run(t, "check").requireFailure(t, "ags's settings: "+h.path(settingsFile)+" is missing or damaged: run configure")
			requireAsBefore(t, made)
		})
	}
	t.Run("a key that somebody else made under the name of the cut-off run", func(t *testing.T) {
		cutOff(t, "before make_signing_key", "ags")
		plant(t)
		requireAsBefore(t, true)
	})
	t.Run("a file that has only the note", func(t *testing.T) {
		h.write(t, settingsFile, []byte(`{"unfinished_signing_key": "ags-signing-3"}`))
		h.configure(t).requireGood(t)
		if after := h.inside(t); after != before || !bytes.Equal(withoutNote, h.read(t, settingsFile)) {
			t.Errorf("not everything is as it was before: Vault has\n%s\nand had\n%s", after, before)
		}
	})
	t.Run("notes that no run has written", func(t *testing.T) {
		for _, note := range []string{`null`, `5`, `[]`, `{}`, `""`, `"egs-signing-1"`, `"ags-signing-1"`, `"ags-signing-1/../egs-signing-1"`} {
			h.write(t, settingsFile, bytes.Replace(withNote, []byte(`"ags-signing-3"`), []byte(note), 1))
			requireAsBefore(t, false)
		}
	})

	// signWith is a policy that lets a service sign with these keys.
	signWith := func(names ...string) string {
		var text strings.Builder
		for _, name := range names {
			fmt.Fprintf(&text, "path \"transit/sign/%s\" {\n  capabilities = [\"update\"]\n}\n", name)
		}
		return text.String()
	}
	t.Run("a policy that names other keys than those of ags, or none", func(t *testing.T) {
		// What Vault says about a key that is gone may be the last trace of it.
		setPolicy("ags", signWith("ags-signing-1", "ags-signing-2", "ags-signing-9", "egs-signing-1"))(t, h.root(t))
		for _, action := range []string{"configure", "configure --new-signing-key ags"} {
			h.run(t, action, [2]string{"paste): ", h.key + "\n"}).requireFailure(t, "vault setup: "+h.path(settingsFile)+" does not name ags-signing-9, with which ags may sign in Vault, ")
		}
		h.remove(t, settingsFile)
		h.configure(t).requireGood(t)
		if after := h.inside(t); after != before || !bytes.Equal(withoutNote, h.read(t, settingsFile)) {
			t.Errorf("the way out does not lead back: Vault has\n%s\nand had\n%s", after, before)
		}
		setPolicy("ags", signWith("ags-signing-1", "ags-signing-2", "egs-signing-1"))(t, h.root(t))
		requireAsBefore(t, false)
		h.root(t).call(t, http.MethodDelete, "sys/policies/acl/ags", nil)
		requireAsBefore(t, false)
	})

	t.Run("not while Vault holds something unknown", func(t *testing.T) {
		root := h.root(t)
		for name, change := range map[string]struct{ path, kind string }{
			"signing key ags-signing-3": {"transit/keys/ags-signing-3", "ed25519"},
			"login method userpass":     {"sys/auth/userpass", "userpass"},
		} {
			root.call(t, http.MethodPost, change.path, map[string]any{"type": change.kind})
			found := h.inside(t)
			withNewKey(t, "ags").requireFailure(t, "[fail] no new signing key was made", "[fail] Vault holds something that this script did not make: "+name)
			if after := h.inside(t); after != found || !bytes.Equal(withoutNote, h.read(t, settingsFile)) {
				t.Errorf("the refused run changed something: Vault has\n%s\nand had\n%s", after, found)
			}
			root = h.root(t)
			if change.kind == "ed25519" {
				root.call(t, http.MethodPost, change.path+"/config", map[string]any{"deletion_allowed": true})
			}
			root.call(t, http.MethodDelete, change.path, nil)
		}
	})

	t.Run("a run that is cut off before ags may use the key", func(t *testing.T) {
		// It writes the policies of Vault's own two, of the three services, and
		// then that of ags again.
		cutOff(t, "before ensure_policy 6", "ags")
		if keys := h.settings(t, "ags").SigningKeys; len(keys) != 3 {
			t.Fatalf("the run was not cut off there: %v", keys)
		}
		given := h.read(t, settingsFile)
		h.run(t, "check").requireFailure(t, "ags can do its work in Vault, and nothing else that was tried: sign with ags-signing-3: Vault refused the signature with HTTP 403")
		h.configure(t).requireGood(t)
		requireKeys(t, "ags", 3)
		if !bytes.Equal(given, h.read(t, settingsFile)) {
			t.Error("ags has another new key than the one that its settings gave out")
		}
	})

	// From here on, ags signs with its third key.
	t.Run("an old copy of the settings", func(t *testing.T) {
		newest, third := h.read(t, settingsFile), requireKeys(t, "ags", 3)
		found := h.inside(t)
		otherVault := bytes.ReplaceAll(withNote, []byte(second[0]), []byte(strings.Repeat("ab", 32)))
		for name, old := range map[string][]byte{"with the note of a cut-off run": withNote, "without a note": withoutNote, "of another Vault": otherVault} {
			t.Run(name, func(t *testing.T) {
				h.write(t, settingsFile, old)
				for _, action := range []string{"configure", "configure --new-signing-key ags"} {
					// The run takes away what another service has too much, before it ends.
					setPolicy("es", `path "secrets/data/*" { capabilities = ["read"] }`)(t, h.root(t))
					h.run(t, action, [2]string{"paste): ", h.key + "\n"}).requireFailure(t, "vault setup: "+h.path(settingsFile)+" does not name ags-signing-3, with which ags may sign in Vault, "+
						"so it is an old copy or that of another Vault, or somebody changed Vault. Put the newer file back, or see the runbook")
				}
				if after := h.inside(t); after != found || !bytes.Equal(old, h.read(t, settingsFile)) {
					t.Errorf("Vault or the settings are not as they were: Vault has\n%s\nand had\n%s", after, found)
				}
			})
		}
		// Somebody has also changed what ags may do. Nothing shows that the key
		// is in use, and nothing that it is not, so it stays.
		all := "path \"transit/*\" {\n  capabilities = [\"update\"]\n}\n"
		change := func(policy string) {
			if policy == "" {
				h.root(t).call(t, http.MethodDelete, "sys/policies/acl/ags", nil)
			} else {
				setPolicy("ags", policy)(t, h.root(t))
			}
		}
		for _, policy := range []string{signWith("*"), signWith("ags-signing-1"), signWith("ags-signing-1", "ags-signing-2") + all, all, "# nothing", ""} {
			h.write(t, settingsFile, withNote)
			change(policy)
			h.configure(t).requireFailure(t, "[fail] Vault holds something that this script did not make: signing key ags-signing-3")
		}
		// Settings that name no key, and a policy that fits that.
		for _, text := range []string{`{"unfinished_signing_key": "ags-signing-3"}`, `{"signing_keys": [], "unfinished_signing_key": "ags-signing-3"}`} {
			for _, policy := range []string{all, "# nothing", ""} {
				h.write(t, settingsFile, []byte(text))
				change(policy)
				h.configure(t).requireGood(t)
				if again := requireKeys(t, "ags", 3); !slices.Equal(again, third) {
					t.Errorf("ags has the keys %v, and had %v", again, third)
				}
			}
		}
		// The way out, when nobody has the newest file.
		h.remove(t, settingsFile)
		run := h.configure(t)
		run.requireGood(t)
		if !strings.Contains(run.output, "Compare the public keys in the new file") {
			t.Errorf("configure does not say that somebody has to look:\n%s", run.output)
		}
		if again := requireKeys(t, "ags", 3); !slices.Equal(again, third) || !bytes.Equal(newest, h.read(t, settingsFile)) {
			t.Errorf("ags has the keys %v, and had %v", again, third)
		}
	})

	t.Run("not while another key is wrong", func(t *testing.T) {
		good := h.read(t, settingsFile)
		h.replace(t, settingsFile, h.settings(t, "ags").SigningKeys[0].PublicKeyHex, h.settings(t, "egs").SigningKeys[0].PublicKeyHex)
		h.run(t, "configure --new-signing-key egs", [2]string{"paste): ", h.key + "\n"}).requireFailure(t, "the key ags-signing-1 in Vault is not the one that ")
		if keys := h.root(t).names(t, "transit/keys"); len(keys) != 4 {
			t.Errorf("Vault has the keys %v", keys)
		}
		h.write(t, settingsFile, good)
	})

	t.Run("for both services", func(t *testing.T) {
		next(t, "egs", "ags")
		requireKeys(t, "ags", 4)
		requireKeys(t, "egs", 2)
		newest := h.read(t, settingsFile)
		h.write(t, settingsFile, withoutNote)
		h.configure(t).requireFailure(t, "vault setup: "+h.path(settingsFile)+" does not name ags-signing-3, ags-signing-4, with which ags may sign in Vault")
		h.write(t, settingsFile, newest)
	})

	t.Run("old settings of one service, and a cut-off run for the other", func(t *testing.T) {
		const egsFile = "etc/secret-store/egs.json"
		found := h.inside(t)
		newest := map[string][]byte{"ags": h.read(t, settingsFile), "egs": h.read(t, egsFile)}
		for service, other := range map[string]string{"ags": "egs", "egs": "ags"} {
			cutOff(t, "after make_signing_key", service)
			file := "etc/secret-store/" + other + ".json"
			// The first settings of each service, which name one key.
			h.write(t, file, map[string][]byte{"ags": ags, "egs": egs}[other])
			run := h.configure(t)
			run.requireFailure(t, "vault setup: "+h.path(file)+" does not name "+other+"-signing-2, ")
			if !strings.Contains(run.output, " deleted: the run that made it did not finish\n") {
				t.Errorf("the key of the cut-off run is still there:\n%s", run.output)
			}
			h.write(t, file, newest[other])
			h.configure(t).requireGood(t)
			if after := h.inside(t); after != found {
				t.Errorf("Vault has\n%s\nand had\n%s", after, found)
			}
		}
	})

	t.Run("after the first key was taken away", func(t *testing.T) {
		const egsFile = "etc/secret-store/egs.json"
		var settings map[string]any
		if err := json.Unmarshal(h.read(t, egsFile), &settings); err != nil {
			t.Fatal(err)
		}
		settings["signing_keys"] = settings["signing_keys"].([]any)[1:]
		text, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		h.write(t, egsFile, text)
		root := h.root(t)
		root.call(t, http.MethodPost, "transit/keys/egs-signing-1/config", map[string]any{"deletion_allowed": true})
		root.call(t, http.MethodDelete, "transit/keys/egs-signing-1", nil)
		setPolicy("egs", signWith("egs-signing-2"))(t, root)
		h.configure(t).requireGood(t)
		next(t, "egs")
		var names []string
		for _, key := range h.settings(t, "egs").SigningKeys {
			names = append(names, key.Name)
		}
		if !slices.Equal(names, []string{"egs-signing-2", "egs-signing-3"}) {
			t.Errorf("egs has the keys %v", names)
		}
	})

	// The new key can be somebody else's then, so it never becomes one of ags.
	for request, what := range map[string]string{
		`"PUT", "sys/policies/acl/stranger", {"policy": "# It gives nothing."}`: "policy stranger",
		`"POST", "auth/token/create-orphan", {}`:                                "1 new token",
	} {
		t.Run("with a "+what+" that comes while the key is made", func(t *testing.T) {
			before, found := h.read(t, settingsFile), h.inside(t)
			h.prefix = []string{"/usr/bin/env", `STRANGER=["make_signing_key", ` + request + `]`}
			run := withNewKey(t, "ags")
			h.prefix = nil
			run.requireFailure(t, "vault setup: Vault holds something that this script did not make: "+what+". It came while the key ags-signing-5 was made, "+
				"so the key can be somebody else's. The next configure deletes it")
			const note = ",\n  \"unfinished_signing_key\": \"ags-signing-5\""
			if noted := string(h.read(t, settingsFile)); strings.Replace(noted, note, "", 1) != string(before) || !strings.Contains(noted, note) {
				t.Errorf("the settings have more than the note about the key:\n%s", noted)
			}
			if strings.HasPrefix(what, "policy ") {
				h.configure(t).requireFailure(t, "[fail] Vault holds something that this script did not make: "+what)
				h.root(t).call(t, http.MethodDelete, "sys/policies/acl/stranger", nil)
			}
			h.configure(t).requireGood(t)
			if after := h.inside(t); after != found || !bytes.Equal(before, h.read(t, settingsFile)) {
				t.Errorf("not everything is as it was before: Vault has\n%s\nand had\n%s", after, found)
			}
		})
	}
}

// TestVaultSetupTriesTheNewestSigningKeys: check --newest-signing-keys says
// whether AGS and EGS could sign with the last key of their settings, which
// the services do not use yet. It says nothing about ES, which can have no
// user of its own, and it changes nothing.
func TestVaultSetupTriesTheNewestSigningKeys(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	h.run(t, "configure --new-signing-key ags", [2]string{"paste): ", h.key + "\n"}).requireGood(t)
	ags, egs := h.accounts["ags"], h.accounts["egs"]
	try := func(t *testing.T) vaultSetupRun {
		t.Helper()
		files := filesBelow(t, h.path("etc"))
		run := h.run(t, "check --newest-signing-keys")
		if !maps.Equal(filesBelow(t, h.path("etc")), files) {
			t.Error("the check changed a file")
		}
		return run
	}
	requireLines := func(t *testing.T, run vaultSetupRun, code int, lines ...string) {
		t.Helper()
		result := "Result: AGS and EGS can sign with their newest keys"
		if code != 0 {
			result = "Result: something needs attention, see the lines with [fail]"
		}
		if want := strings.Join(append(lines, result), "\n") + "\n"; run.code != code || run.output != want {
			t.Errorf("exit status %d:\n%s\nwant exit status %d:\n%s", run.code, run.output, code, want)
		}
	}
	const open = "[ok] Vault is open"
	agsGood, egsGood := "[ok] ags can sign with ags-signing-2, as the user "+ags, "[ok] egs can sign with egs-signing-1, as the user "+egs

	es := h.accounts["es"]
	h.accounts["es"] = "no-such-user"
	inside := h.inside(t)
	requireLines(t, try(t), 0, open, agsGood, egsGood)
	if after := h.inside(t); after != inside {
		t.Errorf("the check changed something in Vault:\n%s\nand before\n%s", after, inside)
	}
	h.accounts["es"] = es

	// A unit can name its user and its group by number.
	t.Run("accounts by number", func(t *testing.T) {
		account, err := user.Lookup(ags)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { h.accounts["ags"] = ags }()
		group, err := user.LookupGroupId(account.Gid)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{account.Uid, account.Uid + ":" + account.Gid, ags + ":" + group.Name} {
			h.accounts["ags"] = name
			requireLines(t, try(t), 0, open, agsGood, egsGood)
		}
		for name, missing := range map[string]string{"4000000000": "user 4000000000", "no-such-user": "user no-such-user",
			ags + ":4000000000": "group 4000000000", ags + ":no-such-group": "group no-such-group", ags + ":" + group.Name + ":more": "group " + group.Name + ":more"} {
			h.accounts["ags"] = name
			if run := try(t); run.code != 1 || run.output != "vault setup: the "+missing+" does not exist on this host\n" {
				t.Errorf("exit status %d:\n%s", run.code, run.output)
			}
		}
	})
	t.Run("no right to use the new key", func(t *testing.T) {
		root := h.root(t)
		text := root.call(t, http.MethodGet, "sys/policies/acl/ags", nil)["data"].(map[string]any)["policy"].(string)
		setPolicy("ags", strings.ReplaceAll(text, "ags-signing-2", "ags-signing-3"))(t, root)
		requireLines(t, try(t), 1, open, "[fail] ags can sign with ags-signing-2, as the user "+ags+
			": Vault refused the signature with HTTP 403: run this script's action configure", egsGood)
		setPolicy("ags", text)(t, root)
	})
	t.Run("another public key in the settings", func(t *testing.T) {
		settings := h.read(t, "etc/secret-store/egs.json")
		h.replace(t, "etc/secret-store/egs.json", h.settings(t, "egs").SigningKeys[0].PublicKeyHex, h.settings(t, "ags").SigningKeys[0].PublicKeyHex)
		requireLines(t, try(t), 1, open, agsGood, "[fail] egs can sign with egs-signing-1, as the user "+egs+
			": the signature does not fit the public key in "+h.path("etc/secret-store/egs.json"))
		h.write(t, "etc/secret-store/egs.json", settings)
	})
	t.Run("damaged settings", func(t *testing.T) {
		settings := h.read(t, "etc/secret-store/ags.json")
		h.replace(t, "etc/secret-store/ags.json", `"role": "ags"`, `"role": "egs"`)
		requireLines(t, try(t), 1, open, "[fail] ags's settings: "+h.path("etc/secret-store/ags.json")+" is missing or damaged: run configure", egsGood)
		h.write(t, "etc/secret-store/ags.json", settings)
	})
	if os.Geteuid() == 0 {
		// Only as root is the service another user than the check.
		t.Run("a folder that only root can open", func(t *testing.T) {
			if err := os.Chmod(h.path("etc"), 0o700); err != nil {
				t.Fatal(err)
			}
			const cannot = ": the certificate files for Vault cannot be used: Permission denied"
			requireLines(t, try(t), 1, open, strings.Replace(agsGood, "[ok]", "[fail]", 1)+cannot, strings.Replace(egsGood, "[ok]", "[fail]", 1)+cannot)
			if err := os.Chmod(h.path("etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			requireLines(t, try(t), 0, open, agsGood, egsGood)
		})
		// The unit gives the service another group than the user has, so the
		// service cannot read a key that is for the user's own group.
		t.Run("another group", func(t *testing.T) {
			defer func() { h.accounts["ags"] = ags }()
			h.accounts["ags"] = ags + ":" + h.accounts["es"]
			key := h.path("etc/secret-store/ags-key.pem")
			own, other := h.fileGroup(t, "etc/secret-store/ags-key.pem"), h.fileGroup(t, "etc/secret-store/es-key.pem")
			requireLines(t, try(t), 1, open, fmt.Sprintf("[fail] ags can sign with ags-signing-2, as the user %s: %s belongs to 0:%d, not to 0:%d: run configure", ags, key, own, other), egsGood)
			// The try itself has that group, and not the user's own.
			if err := os.Chown(key, 0, other); err != nil {
				t.Fatal(err)
			}
			requireLines(t, try(t), 0, open, agsGood, egsGood)
			if err := os.Chown(key, 0, own); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("a login that Vault does not take", func(t *testing.T) {
		root := h.root(t)
		role := root.call(t, http.MethodGet, "auth/cert/certs/egs", nil)["data"].(map[string]any)
		root.call(t, http.MethodDelete, "auth/cert/certs/egs", nil)
		if run := try(t); run.code != 1 || !strings.Contains(run.output, "[fail] egs can sign with egs-signing-1, as the user "+egs+": Vault refused the login with HTTP 4") ||
			!strings.Contains(run.output, agsGood) {
			t.Errorf("exit status %d:\n%s", run.code, run.output)
		}
		root.call(t, http.MethodPost, "auth/cert/certs/egs", role)
	})
	t.Run("a sealed Vault", func(t *testing.T) {
		h.systemctl(t, "stop")
		h.systemctl(t, "start")
		requireLines(t, try(t), 1, "[fail] Vault is open: it is sealed: run unseal")
		h.systemctl(t, "stop")
		if run := try(t); run.code != 1 || !strings.HasPrefix(run.output, "[fail] Vault is open: Vault does not answer at ") {
			t.Errorf("exit status %d:\n%s", run.code, run.output)
		}
	})
	if run := h.run(t, "configure --newest-signing-keys"); run.code != 2 || !strings.Contains(run.output+run.terminal, "--newest-signing-keys goes with check only") {
		t.Errorf("configure with the option: exit status %d:\n%s", run.code, run.output)
	}
}

// TestVaultSetupTriesWhatAServiceAsksForWhenItStarts holds the two sides
// together: of each thing that the services' own code refuses at their start,
// check and check --newest-signing-keys say that the service cannot sign.
func TestVaultSetupTriesWhatAServiceAsksForWhenItStarts(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	folder := h.path("etc/secret-store")
	requireStart := func(t *testing.T) {
		t.Helper()
		for _, service := range []string{"ags", "egs"} {
			if err := h.serviceStarts(t, service); err != nil {
				t.Fatalf("%s does not start: %v", service, err)
			}
		}
		if run := h.run(t, "check --newest-signing-keys"); run.code != 0 {
			t.Fatalf("exit status %d:\n%s", run.code, run.output)
		}
	}
	requireStart(t)

	mode := func(name string, mode os.FileMode) func(*testing.T) func() {
		return func(t *testing.T) func() {
			path := filepath.Join(folder, name)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := os.Chmod(path, info.Mode().Perm()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	more := func(name, text string) func(*testing.T) func() {
		return func(t *testing.T) func() {
			file := "etc/secret-store/" + name
			before := h.read(t, file)
			h.write(t, file, append(slices.Clone(before), text...))
			return func() { h.write(t, file, before) }
		}
	}
	role := func(change map[string]any) func(*testing.T) func() {
		return func(t *testing.T) func() {
			const certificateRole = "auth/cert/certs/ags"
			root := h.root(t)
			before := root.call(t, http.MethodGet, certificateRole, nil)["data"].(map[string]any)
			changed := maps.Clone(before)
			maps.Copy(changed, change)
			root.call(t, http.MethodPost, certificateRole, changed)
			return func() {
				root.call(t, http.MethodDelete, certificateRole, nil)
				root.call(t, http.MethodPost, certificateRole, before)
			}
		}
	}
	link := func(t *testing.T) func() {
		path := filepath.Join(folder, "ags.pem")
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("ags.pem.moved", path); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.Rename(path+".moved", path); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, test := range []struct {
		name  string
		alter func(t *testing.T) (undo func())
		// refusal is what the service says, and wanted what both checks say.
		refusal, wanted string
	}{
		{"others may read the login key", mode("ags-key.pem", 0o644), "has mode 0644; take away what other users may do", "ags-key.pem has the mode 644, not 640: run configure"},
		{"the group may write the login key", mode("ags-key.pem", 0o660), "has mode 0660: remove its group and other write permission", "ags-key.pem has the mode 660, not 640: run configure"},
		{"others may write the login certificate", mode("ags.pem", 0o666), "has mode 0666: remove its group and other write permission", "ags.pem has the mode 666, not 644: run configure"},
		{"others may write Vault's CA", mode("vault-ca.pem", 0o666), "has mode 0666: remove its group and other write permission", "vault-ca.pem has the mode 666, not 644: run configure"},
		{"others may write the folder", mode("", 0o777), "has mode 0777: its group and others must not write it", folder + " must be a folder that belongs to root and that only root can change"},
		{"the login certificate is a link", link, "is a link: name what it points to", "ags.pem has the mode 777, not 644: run configure"},
		{"Vault's CA with a key behind it", more("vault-ca.pem", string(h.read(t, "etc/secret-store/ags-key.pem"))), `holds a PEM block of type "PRIVATE KEY"`, "vault-ca.pem is not exactly one certificate: run configure"},
		{"Vault's CA with a damaged one behind it", more("vault-ca.pem", "-----BEGIN CERTIFICATE-----\nA\n"), "holds a damaged PEM block", "the certificate files for Vault cannot be used"},
		{"tokens that Vault stores", role(map[string]any{"token_type": "service"}), "does not give out batch tokens", "its login gives a service token for 60 seconds, not a batch token for 60"},
		{"tokens for an hour", role(map[string]any{"token_ttl": 3600, "token_max_ttl": 3600}), "does not give out batch tokens that live 1 to 60 seconds", "its login gives a batch token for 3600 seconds, not a batch token for 60"},
		{"tokens with Vault's own policy", role(map[string]any{"token_no_default_policy": false}), `gives out tokens with Vault's policy "default"`, "its login gives the policies ags, default, not only ags"},
	} {
		t.Run(test.name, func(t *testing.T) {
			undo := test.alter(t)
			if err := h.serviceStarts(t, "ags"); err == nil || !strings.Contains(err.Error(), test.refusal) {
				t.Errorf("the service says %v, not %q", err, test.refusal)
			}
			for _, action := range []string{"check", "check --newest-signing-keys"} {
				h.run(t, action).requireFailure(t, test.wanted)
			}
			undo()
			requireStart(t)
		})
	}
}

// TestVaultSetupTriesASlowVault: a service gives Vault a few seconds for its
// login and the signature together, so a Vault that needs longer keeps it from
// starting. A stand-in with Vault's certificate answers here as slowly, and as
// wrongly, as each case wants.
func TestVaultSetupTriesASlowVault(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	h.systemctl(t, "stop")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"ags", "egs"} {
		h.replace(t, "etc/secret-store/"+service+".json", h.settings(t, service).SigningKeys[0].PublicKeyHex, hex.EncodeToString(public))
	}

	const never = time.Hour
	// behavior is what the stand-in does for one service.
	type behavior struct {
		login, sign time.Duration
		auth        map[string]any
		signature   func(good string) any
	}
	var (
		health    time.Duration
		behaviors map[string]behavior
	)
	wait := func(r *http.Request, long time.Duration) {
		select {
		case <-time.After(long):
		case <-r.Context().Done():
		}
	}
	answer := func(w http.ResponseWriter, body any) {
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Log(err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/health", func(w http.ResponseWriter, r *http.Request) {
		wait(r, health)
		answer(w, map[string]any{"sealed": false})
	})
	mux.HandleFunc("POST /v1/auth/cert/login", func(w http.ResponseWriter, r *http.Request) {
		var login struct{ Name string }
		if err := json.NewDecoder(r.Body).Decode(&login); err != nil {
			t.Error(err)
		}
		it := behaviors[login.Name]
		wait(r, it.login)
		auth := map[string]any{"client_token": login.Name, "token_type": "batch", "lease_duration": 60, "policies": []string{login.Name}}
		maps.Copy(auth, it.auth)
		answer(w, map[string]any{"auth": auth})
	})
	mux.HandleFunc("POST /v1/transit/sign/{key}", func(w http.ResponseWriter, r *http.Request) {
		var request struct{ Input []byte }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		token := r.Header.Get("X-Vault-Token")
		if token == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		it := behaviors[token]
		wait(r, it.sign)
		var signature any = "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(private, request.Input))
		if it.signature != nil {
			signature = it.signature(signature.(string))
		}
		answer(w, map[string]any{"data": map[string]any{"signature": signature}})
	})
	server := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", h.layout["port"]), Handler: mux, ErrorLog: log.New(io.Discard, "", 0)}
	ended := make(chan error, 1)
	go func() {
		ended <- server.ListenAndServeTLS(h.path("etc/vault/server.pem"), h.path("etc/vault/server-key.pem"))
	}()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-ended; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})

	try := func(t *testing.T, want map[string]string) {
		t.Helper()
		// The first request can come before the stand-in listens.
		for range 100 {
			if connection, err := net.Dial("tcp", server.Addr); err == nil {
				connection.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		run := h.run(t, "check --newest-signing-keys")
		for _, service := range []string{"ags", "egs"} {
			line := service + " can sign with " + service + "-signing-1, as the user " + h.accounts[service]
			refusal := h.serviceStarts(t, service)
			switch pattern := want[service]; {
			case pattern == "":
				if refusal != nil || !strings.Contains(run.output, "[ok] "+line+"\n") {
					t.Errorf("%s is refused with %v, and the check says:\n%s", service, refusal, run.output)
				}
			case refusal == nil:
				t.Errorf("%s starts with this Vault", service)
			case !regexp.MustCompile(`(?m)^\[fail\] ` + regexp.QuoteMeta(line) + ": " + pattern + "$").MatchString(run.output):
				t.Errorf("no line says that %s cannot sign, because %s:\n%s", service, pattern, run.output)
			}
		}
		if good := want["ags"] == "" && want["egs"] == ""; good != (run.code == 0) {
			t.Errorf("exit status %d:\n%s", run.code, run.output)
		}
	}
	const unfit = "the signature does not fit the public key in .*"
	for _, test := range []struct {
		name      string
		behaviors map[string]behavior
		want      map[string]string
	}{
		{"as Vault answers", nil, nil},
		{"each answer in time, and both together too late", map[string]behavior{"ags": {login: 3 * time.Second, sign: 3 * time.Second}, "egs": {login: time.Second, sign: time.Second}},
			map[string]string{"ags": `Vault took 6\.\d seconds for the login and the signature, and the service waits 5\. See: journalctl -u vault\.service`}},
		{"no answer", map[string]behavior{"ags": {login: never}, "egs": {sign: never}},
			map[string]string{"ags": "Vault does not answer at .*", "egs": "Vault does not answer at .*"}},
		{"no signature", map[string]behavior{"ags": {signature: func(string) any { return "vault:v1:AAA" }}, "egs": {signature: func(string) any { return 5 }}},
			map[string]string{"ags": unfit, "egs": unfit}},
		{"other signatures", map[string]behavior{
			"ags": {signature: func(good string) any { return good + "\n" }},
			"egs": {signature: func(string) any {
				return "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			}},
		}, map[string]string{"ags": unfit, "egs": unfit}},
		{"logins without a token", map[string]behavior{"ags": {auth: map[string]any{"client_token": nil}}, "egs": {auth: map[string]any{"token_type": nil}}},
			map[string]string{"ags": "Vault refused the signature with HTTP 403: run this script's action configure", "egs": "its login gives a None token for 60 seconds, not a batch token for 60: run this script's action configure"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			behaviors = test.behaviors
			try(t, test.want)
		})
	}
	t.Run("no answer at all", func(t *testing.T) {
		health = never
		started := time.Now()
		run := h.run(t, "check --newest-signing-keys")
		if run.code != 1 || !strings.HasPrefix(run.output, "[fail] Vault is open: Vault does not answer at ") {
			t.Errorf("exit status %d:\n%s", run.code, run.output)
		}
		if took := time.Since(started); took > 20*time.Second {
			t.Errorf("the check took %s", took)
		}
	})
}

// Everybody on the host can disturb Vault while it makes a root token. That
// must not look like a wrong unseal key. A signal must not leave a root token.
func TestVaultSetupMakesItsRootTokenUndisturbed(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		nobody := h.root(t)
		nobody.token = ""
		// No request is given up half way: Vault could still carry it out
		// after the flood.
		var stop atomic.Bool
		var flood sync.WaitGroup
		for range 4 {
			flood.Go(func() {
				for !stop.Load() {
					request, _ := http.NewRequest(method, nobody.address+"/v1/sys/generate-root/attempt", strings.NewReader("{}"))
					if response, err := nobody.client.Do(request); err == nil {
						io.Copy(io.Discard, response.Body)
						response.Body.Close()
					}
				}
			})
		}
		var run vaultSetupRun
		for range 20 {
			if run = h.configure(t); run.code != 0 {
				break
			}
		}
		stop.Store(true)
		flood.Wait()
		run.requireFailure(t, "vault setup: another program on this host disturbed Vault while it made a root token. This says nothing about the unseal key: run this again")
	}
	h.configure(t).requireGood(t)

	h.root(t)
	h.oneWindow = true
	run := h.run(t, "configure", [2]string{"paste): ", h.key + "\n"}, [2]string{"old tokens revoked: 1", "! kill -TERM $TOOL"})
	h.oneWindow = false
	if run.code != 1 || !strings.Contains(run.terminal, "vault setup: stopped by SIGTERM") {
		t.Errorf("exit status %d:\n%s", run.code, run.terminal)
	}
	if tokens := h.root(t).names(t, "auth/token/accessors"); len(tokens) != 1 {
		t.Errorf("%d tokens are valid after a stopped run, and only the test's own should be", len(tokens))
	}
}

// A signal ends a run soon, also where the tool waits for something else than
// an answer.
func TestVaultSetupStopsWhileItWaits(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	const interrupt = "! kill -INT $TOOL"
	stopped := func(h *vaultHost, action, before, signal, unwanted string, answers ...[2]string) {
		t.Helper()
		h.oneWindow = true
		run := h.run(t, action, append(answers, [2]string{before, signal})...)
		if run.code != 1 || !strings.Contains(run.terminal, "vault setup: stopped by SIGINT") || strings.Contains(run.terminal, unwanted) {
			t.Errorf("%s: exit status %d:\n%s", action, run.code, run.terminal)
		}
		h.oneWindow = false
	}
	stopped(h, "check", "[ok] Vault is open", interrupt, "es can do its work")
	stopped(h, "check --newest-signing-keys", "[ok] Vault is open", interrupt, "egs can sign")
	h.root(t).call(t, http.MethodDelete, "sys/audit/stdout", nil)
	stopped(h, "check", "[ok] es can do its work", interrupt, "the audit log is written")

	// This Vault never answers. Ctrl-C goes to all programs in the window, and
	// must not end those that the tool runs.
	h = newHostWithoutVault(t, "/bin/false")
	stopped(h, "init", "new certificate for vault: ", "\x03", "Vault does not answer", vaultInitAnswers[0])
	h.oneWindow = true
	run := h.run(t, "init", [2]string{"to go on: ", "! touch systemd/hold"}, [2]string{"", "new vault\n"},
		[2]string{"", "! until [ -e systemd/held ]; do sleep 0.05; done"}, [2]string{"", "\x03"}, [2]string{"^C", "! rm systemd/hold"})
	if run.code != 1 || !strings.Contains(run.terminal, "vault setup: stopped by SIGINT") {
		t.Errorf("Ctrl-C while systemctl runs: exit status %d:\n%s", run.code, run.terminal)
	}

	// A program is in the tool's session for a moment, and Ctrl-C reaches it
	// there. Too short to hit it in a test: so look that the signals wait.
	h.oneWindow = false
	h.write(t, "systemd/waiting", nil)
	h.run(t, "init", [2]string{"to go on: ", "no\n"}).requireFailure(t, "vault setup: nothing was changed")
	for line := range strings.Lines(string(h.read(t, "systemd/waiting"))) {
		if line != "SIGHUP SIGINT SIGQUIT SIGTERM\n" {
			t.Errorf("a program was started where these signals wait: %s", line)
		}
	}
	if len(h.read(t, "systemd/waiting")) == 0 {
		t.Error("the stand-in for systemctl did not run")
	}
}

func TestVaultSetupGivesTheKeyToNoOtherProgram(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	// Somebody who once could read Vault's private key answers in its place,
	// as soon as Vault's port is free.
	stolen, err := tls.LoadX509KeyPair(h.path("etc/vault/server.pem"), h.path("etc/vault/server-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var got atomic.Int32
	impostor := func(sealed bool) (leave func()) {
		server := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if body, _ := io.ReadAll(r.Body); bytes.Contains(body, []byte(h.key)) {
				got.Add(1)
			}
			fmt.Fprintf(w, `{"sealed": %t, "nonce": "", "otp": ""}`, sealed)
		})}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 600 {
				listener, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", h.layout["port"]), &tls.Config{Certificates: []tls.Certificate{stolen}})
				if err == nil {
					os.WriteFile(h.path("taken"), nil, 0o600)
					server.Serve(listener)
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		return func() { server.Close(); <-done }
	}

	// It comes while the operator types the key.
	for _, action := range []string{"unseal", "configure"} {
		h.systemctl(t, "stop")
		h.systemctl(t, "start")
		leave := impostor(action == "unseal")
		h.run(t, action, [2]string{"paste): ", "! systemd/systemctl.py stop vault.service; until [ -e taken ]; do sleep 0.05; done; rm taken"}, [2]string{"", h.key + "\n"}).
			requireFailure(t, fmt.Sprintf("vault setup: vault.service no longer runs at https://127.0.0.1:%d as this script starts it, so somebody else could get the unseal key. It was not sent: run this again", h.layout["port"]))
		leave()
	}

	// It is there before, and the unit does not run.
	leave := impostor(true)
	defer func() { leave() }()
	noStart := "vault setup: systemctl.py start failed: the program ended before it was ready"
	h.run(t, "unseal").requireFailure(t, noStart)
	h.run(t, "configure").requireFailure(t, noStart)
	h.run(t, "check").requireFailure(t, "Vault runs as this script set it up: vault.service does not run: run unseal")

	// It is there, and the unit's own Vault read another address from a file that
	// is right again.
	config := h.read(t, "etc/vault/vault.hcl")
	h.replace(t, "etc/vault/vault.hcl", fmt.Sprintf("  address         = \"127.0.0.1:%d\"\n", h.layout["port"]), fmt.Sprintf("  address         = \"127.0.0.1:%d\"\n", testports.Reserve(t, testports.Scripts)))
	h.systemctl(t, "start")
	h.write(t, "etc/vault/vault.hcl", config)
	h.run(t, "unseal").requireFailure(t, noStart)

	// It is there, and the unit runs a Vault with another address, as after
	// step 9 of the runbook.
	h.write(t, "earlier.hcl", fmt.Appendf(nil, "disable_mlock = true\nstorage \"inmem\" {}\nlistener \"tcp\" {\n  address = \"127.0.0.1:%d\"\n  tls_disable = true\n}\n", testports.Reserve(t, testports.Scripts)))
	if err := os.Chmod(h.path("earlier.hcl"), 0o644); err != nil {
		t.Fatal(err)
	}
	unit := h.unit(t)
	unit["package_exec"] = strings.Replace(unit["package_exec"].(string), "/etc/vault.d/vault.hcl", h.path("earlier.hcl"), 1)
	h.writeUnit(t, unit)
	if err := os.Remove(h.layout["dropin"].(string)); err != nil {
		t.Fatal(err)
	}
	h.systemctl(t, "daemon-reload")
	h.systemctl(t, "start")
	h.run(t, "unseal").requireFailure(t, "vault setup: vault.service starts a Vault with another configuration: run this script's action configure")
	h.run(t, "configure").requireFailure(t, noStart)

	leave()
	h.configure(t).requireGood(t)
	if got.Load() != 0 {
		t.Errorf("the other program got the unseal key %d times", got.Load())
	}
}

// giveNewCopy runs the runbook's commands for data that others could change.
// Nobody else may get to the new files while cp makes them, and cp gives the
// new folder the rights of the old one before it ends.
func (h *vaultHost) giveNewCopy(t *testing.T) {
	t.Helper()
	const copied = "cp -a --no-preserve=links data-<time> copy && "
	rights := h.path("run/rights")
	runbook := repoPath(".runbooks/system/Governed Execution ES Secret Store Setup.md")
	text, err := os.ReadFile(runbook)
	if err != nil {
		t.Fatal(err)
	}
	_, block, _ := strings.Cut(string(text), "\n### If others could write to Vault's files\n")
	_, block, _ = strings.Cut(block, "\n```bash\nssh \"$BOX_SSH\" \"sudo sh -c '")
	commands, _, found := strings.Cut(block, "'\"\n```\n")
	if !found {
		t.Fatalf("%s no longer has the commands", runbook)
	}
	for _, there := range [][2]string{
		{copied, "stat -c %a data-<time> >" + rights + " && " + copied + "stat -c %a copy >>" + rights + " && "},
		{"/var/lib/execution-substrate-vault", h.path("var/vault")},
		{"systemctl stop vault", h.path("systemd/systemctl.py") + " stop vault.service"},
		{"data-<time>", filepath.Base(h.dataFolder(t))},
		{"open-<time>", strings.Replace(filepath.Base(h.dataFolder(t)), "data-", "open-", 1)},
	} {
		if !strings.Contains(commands, there[0]) {
			t.Fatalf("the commands do not say %s: %s", there[0], commands)
		}
		commands = strings.ReplaceAll(commands, there[0], there[1])
	}
	command := exec.Command("/bin/sh", "-c", commands)
	command.Dir = h.folder
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", commands, err, out)
	}
	if seen, err := os.ReadFile(rights); err != nil || string(seen) != "700\n700\n" {
		t.Errorf("the rights on the old folder when cp starts, and on the new one when it ends, are %q, not 700 (%v)", seen, err)
	}
}

// A Vault that ends closes its address first, and still has the connections it
// took there. Another program can already listen at the address then. And a
// process that has ended is not one that was started as it should be.
func TestVaultSetupKnowsAVaultThatNoLongerListens(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	command := exec.Command("/usr/bin/python3", "-I", "-c", `
import importlib.util, os, socket, subprocess, sys, types
spec = importlib.util.spec_from_file_location("vault_setup", sys.argv[1])
sys.modules["vault_setup"] = tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
with socket.create_server(("127.0.0.1", 0)) as listener:
    place = tool.Layout(port=listener.getsockname()[1])
    client = socket.create_connection(listener.getsockname())
    taken = listener.accept()[0]
    print(tool.listens(place, os.getpid()), tool.listens(place, os.getppid()))
print(tool.listens(place, os.getpid()))
ended = subprocess.Popen(["/bin/true"])
ended.wait()
print(tool.start_difference(place, types.SimpleNamespace(pid=ended.pid, binary="/bin/true")))
`, filepath.Join(executionSubstrateRepoRoot, "scripts/internal/vault_setup.py"))
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err != nil || string(output) != "True False\nFalse\nhas ended\n" {
		t.Errorf("%v: %s", err, output)
	}
}

// An answer that ended early never says that there is nothing. Requests that
// change something can end without an answer, and an error needs no text.
func TestVaultSetupReadsNoHalfAnswer(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	command := exec.Command("/usr/bin/python3", "-I", "-c", `
import importlib.util, io, sys, types
spec = importlib.util.spec_from_file_location("vault_setup", sys.argv[1])
sys.modules["vault_setup"] = tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
tool.ssl = types.SimpleNamespace(create_default_context=lambda **_: None, SSLError=OSError)
for method, status, text in [("GET", 200, b""), ("GET", 200, b'{"data": {"keys": ["a'), ("GET", 200, b"[]"), ("PUT", 200, b"{"), ("PUT", 204, b""),
                             ("GET", 200, b'{"a": 1}'), ("GET", 404, b""), ("GET", 503, b"<html>")]:
    answer = types.SimpleNamespace(status=status, read=io.BytesIO(text).read)
    connection = types.SimpleNamespace(request=lambda *_: None, getresponse=lambda: answer, close=lambda: None)
    tool.http.client.HTTPSConnection = lambda *_, **__: connection
    try:
        print(*tool.Vault(tool.Layout()).request(method, "sys/x?list=true"))
    except tool.Failure as exc:
        print(exc)
`, filepath.Join(executionSubstrateRepoRoot, "scripts/internal/vault_setup.py"))
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	const half = " sys/x cannot be read or is too long: see the runbook\n"
	want := strings.Repeat("Vault's answer to GET"+half, 3) + "Vault's answer to PUT" + half + "204 {}\n200 {'a': 1}\n404 {}\n503 {}\n"
	if err != nil || string(output) != want {
		t.Errorf("%v: %s\nwant %s", err, output, want)
	}
}

// Only this tool's drop-in may change what the unit starts, and Vault must have
// been started that way.
func TestVaultSetupNamesWhatElseStartsVault(t *testing.T) {
	t.Parallel()
	h := newVaultHost(t)
	h.init(t)
	const running = "Vault runs as this script set it up: "
	command := h.unit(t)["exec"].(string)
	process := h.unit(t)["pid"]
	everyAction := func(t *testing.T, wanted string) {
		t.Helper()
		h.run(t, "check").requireFailure(t, "[fail] "+running+wanted)
		before := h.unit(t)
		for _, action := range []string{"init", "configure", "unseal"} {
			// Nobody is asked for anything.
			h.run(t, action).requireFailure(t, "vault setup: "+wanted)
		}
		if after := h.unit(t); after["pid"] != before["pid"] || after["exec"] != before["exec"] {
			t.Errorf("a refused run changed the unit from %v to %v", before, after)
		}
	}

	unread := func(path string) string {
		return path + " is new or was changed since systemd read its files, and the next start takes it. Look what it is for. Remove it if it does not belong there, and run systemctl daemon-reload"
	}

	// A second configuration file could open Vault to the network.
	h.write(t, "more.hcl", fmt.Appendf(nil, "listener \"tcp\" {\n  address = \"127.0.0.1:%d\"\n  tls_disable = true\n}\n", testports.Reserve(t, testports.Scripts)))
	for name, text := range map[string]string{
		"a second configuration file": "[Service]\nExecStart=\nExecStart=" + command + " -config=" + h.path("more.hcl") + "\n",
		"another argument":            "[Service]\nExecStart=\nExecStart=" + command + " -log-level=trace\n",
		"a variable":                  "[Service]\nEnvironment=VAULT_LOG_LEVEL=trace\n",
		"a program that runs before":  "[Service]\nExecStartPre=/bin/true\n",
		"the same as this tool's":     string(h.read(t, dropin)),
	} {
		t.Run(name, func(t *testing.T) {
			h.write(t, otherDropin, []byte(text))
			h.run(t, "check").requireFailure(t, running+unread(h.path(otherDropin)))
			h.systemctl(t, "daemon-reload")
			everyAction(t, h.path(otherDropin)+" changes vault.service too, so Vault may do something else than this script set up. Look what it is for, remove it, and run systemctl daemon-reload")
			h.remove(t, otherDropin)
			h.run(t, "check").requireFailure(t, running+h.path(otherDropin)+" changes vault.service too") // systemd still goes by it
			h.systemctl(t, "daemon-reload")
		})
	}
	if h.unit(t)["pid"] != process {
		t.Error("Vault was restarted")
	}
	h.configure(t).requireGood(t)

	t.Run("a file that comes while configure waits", func(t *testing.T) {
		process := h.unit(t)["pid"]
		run := h.run(t, "configure", [2]string{"paste): ", "! printf '[Service]\\nLimitCORE=infinity\\n' > " + h.path(otherDropin)}, [2]string{"", h.key + "\n"})
		run.requireFailure(t, "vault setup: "+h.path(otherDropin)+" changes vault.service too")
		if h.unit(t)["pid"] != process {
			t.Error("configure stopped a Vault that it could not start as it should")
		}
		h.remove(t, otherDropin)
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
	})

	t.Run("a systemd that knows less since the start", func(t *testing.T) {
		know := func(unknown ...string) {
			unit := h.unit(t)
			unit["unknown_settings"] = append([]string{}, unknown...)
			h.writeUnit(t, unit)
			h.systemctl(t, "daemon-reload")
		}
		know("LimitCORE")
		h.run(t, "check").requireFailure(t, running+"vault.service has other settings: run configure")
		process := h.unit(t)["pid"]
		h.configure(t).requireFailure(t, "vault setup: vault.service does not start as "+h.path(dropin)+" says: this systemd has other values for LimitCORE")
		if h.unit(t)["pid"] != process {
			t.Error("configure stopped a Vault that it could not start as it should")
		}
		know()
		h.run(t, "check").requireGood(t)
	})

	t.Run("a program that others can change", func(t *testing.T) {
		own := h.read(t, dropin)
		program, _, _ := strings.Cut(command, " ")
		link, target := h.path("tool/vault"), h.path("tool/vault-1")
		mode := func(mode os.FileMode) {
			t.Helper()
			if err := os.Chmod(target, mode); err != nil {
				t.Fatal(err)
			}
		}
		h.write(t, "tool/vault-1", []byte("#!/bin/bash\nexec "+program+" \"$@\"\n"))
		mode(0o775)
		if err := os.Symlink("vault-1", link); err != nil {
			t.Fatal(err)
		}
		h.replace(t, dropin, "\nExecStart="+program+" ", "\nExecStart="+link+" ")
		h.systemctl(t, "daemon-reload")
		everyAction(t, "vault.service starts "+link+", which others can change: "+target+" must be a file that belongs to root and that only root can change")

		// As after an update of the program.
		mode(0o755)
		h.systemctl(t, "stop")
		h.systemctl(t, "start")
		h.run(t, "check").requireFailure(t, running+"it was started with another command: run configure")
		mode(0o755)
		h.run(t, "check").requireFailure(t, running+"it was started before "+target+" was changed: run configure")

		h.write(t, dropin, own)
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
	})

	t.Run("a link that others can turn", func(t *testing.T) {
		own := h.read(t, dropin)
		program, _, _ := strings.Cut(command, " ")
		link := h.path("open/vault")
		if err := os.Mkdir(h.path("open"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(program, link); err != nil {
			t.Fatal(err)
		}
		openToOthers(t, h.path("open"))
		h.replace(t, dropin, "\nExecStart="+program+" ", "\nExecStart="+link+" ")
		h.systemctl(t, "daemon-reload")
		everyAction(t, "vault.service starts "+link+", which others can change: "+h.path("open")+" must be a folder that belongs to root and that only root can change")
		h.write(t, dropin, own)
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
	})

	// Whoever can make a file in a folder where systemd looks for the unit
	// decides what runs at its next start. No such file is there yet.
	settingsFrom := func(looked, open string) string {
		return "vault.service can get settings from " + looked + ", which others can change: " + open + " must be a folder that belongs to root and that only root can change"
	}
	t.Run("a folder where systemd looks that others can change", func(t *testing.T) {
		if err := os.Symlink("vault.service", h.path("systemd/the-store.service")); err != nil {
			t.Fatal(err)
		}
		h.systemctl(t, "daemon-reload")
		h.run(t, "check").requireGood(t)
		for name, place := range map[string]struct{ looked, open string }{
			"with the script's own drop-in":         {dropinFolder, dropinFolder},
			"above it":                              {"etc/systemd", "etc/systemd"},
			"another place for drop-ins":            {"run/systemd/vault.service.d", "run/systemd/vault.service.d"},
			"drop-ins of every service":             {"run/systemd/service.d", "run/systemd/service.d"},
			"drop-ins of another name":              {"systemd/the-store.service.d", "systemd/the-store.service.d"},
			"drop-ins of names that start alike":    {"systemd/the-.service.d", "systemd/the-.service.d"},
			"what starts with it":                   {"run/systemd/vault.service.wants", "run/systemd/vault.service.wants"},
			"what has to start with it":             {"run/systemd/vault.service.requires", "run/systemd/vault.service.requires"},
			"what has to run as long as it does":    {"run/systemd/vault.service.upholds", "run/systemd/vault.service.upholds"},
			"one that is not there, in an open one": {"run/systemd", "run"},
		} {
			t.Run(name, func(t *testing.T) {
				if err := os.MkdirAll(h.path(place.open), 0o755); err != nil {
					t.Fatal(err)
				}
				openToOthers(t, h.path(place.open))
				everyAction(t, settingsFrom(h.path(place.looked), h.path(place.open)))
				if err := os.Chmod(h.path(place.open), 0o755); err != nil {
					t.Fatal(err)
				}
				h.configure(t).requireGood(t) // Vault starts again when its own folder was changed
				if err := os.RemoveAll(h.path("run/systemd")); err != nil {
					t.Fatal(err)
				}
			})
		}
		h.remove(t, "systemd/the-store.service")
		h.systemctl(t, "daemon-reload")
	})

	t.Run("a link to a folder where systemd looks", func(t *testing.T) {
		looked, open := h.path("run/systemd/vault.service.d"), h.path("elsewhere")
		for _, folder := range []string{filepath.Dir(looked), open} {
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("../../elsewhere/more", looked); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireGood(t)
		openToOthers(t, open) // and could make the folder more
		everyAction(t, settingsFrom(looked, open))
		if err := os.Mkdir(filepath.Join(open, "more"), 0o755); err != nil {
			t.Fatal(err)
		}
		everyAction(t, settingsFrom(looked, open))
		if err := os.Chmod(open, 0o755); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireGood(t)
		openToOthers(t, filepath.Dir(looked)) // and could turn the link
		everyAction(t, settingsFrom(filepath.Dir(looked), filepath.Dir(looked)))
		if err := os.Chmod(filepath.Dir(looked), 0o755); err != nil {
			t.Fatal(err)
		}

		// The folder at the end is only root's, but others can turn a link on
		// the way.
		if err := os.Symlink("../kept", filepath.Join(open, "back")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(h.path("kept"), 0o755); err != nil {
			t.Fatal(err)
		}
		turn := func(target string) {
			t.Helper()
			if err := os.Remove(looked); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, looked); err != nil {
				t.Fatal(err)
			}
		}
		turn("../../elsewhere/back")
		h.run(t, "check").requireGood(t)
		// systemd names a file behind the link by its real path.
		h.write(t, "kept/more.conf", []byte("[Service]\nUMask=0027\n"))
		h.run(t, "check").requireFailure(t, running+unread(h.path("kept/more.conf")))
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
		h.remove(t, "kept/more.conf")
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
		openToOthers(t, open)
		everyAction(t, settingsFrom(looked, open))
		if err := os.Chmod(open, 0o755); err != nil {
			t.Fatal(err)
		}

		turn("vault.service.d")
		h.run(t, "check").requireFailure(t, "vault setup: "+looked+": Too many levels of symbolic links")
		if err := os.RemoveAll(filepath.Dir(looked)); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireGood(t)
	})

	t.Run("a systemd that does not say what it has read", func(t *testing.T) {
		silent := func(names ...string) {
			t.Helper()
			unit := h.unit(t)
			unit["silent"], unit["booted"] = append([]string{}, names...), unit["loaded"]
			h.writeUnit(t, unit)
		}
		for _, names := range [][]string{{"UnitPath"}, {"Names"}, {"UnitsLoadTimestamp", "UnitsLoadStartTimestamp"}} {
			silent(names...)
			for _, action := range []string{"check", "init", "configure", "unseal"} {
				h.run(t, action).requireFailure(t, "vault setup: systemd does not say which files it has read for vault.service")
			}
		}
		// Until it reads them again, only the second time is there.
		silent("UnitsLoadTimestamp")
		h.run(t, "check").requireGood(t)
		silent()
	})

	// The next start takes these files, and systemctl does not say that systemd
	// has not read them.
	t.Run("what systemd has not read", func(t *testing.T) {
		link := func(target string) func(t *testing.T, name string) {
			return func(t *testing.T, name string) {
				t.Helper()
				if err := os.Symlink(target, h.path(name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		file := func(t *testing.T, name string) {
			t.Helper()
			h.write(t, name, []byte("[Service]\nUMask=0027\n"))
		}
		started := func(name string) string {
			return "it was started before " + h.path(name) + " was changed: run configure"
		}
		for name, test := range map[string]struct {
			place string
			put   func(t *testing.T, name string)
			then  string // what check says when systemd has read it
		}{
			"a drop-in in a new folder":       {"run/systemd/vault.service.d/more.conf", file, started("run/systemd/vault.service.d/more.conf")},
			"a drop-in for every service":     {"run/systemd/service.d/more.conf", file, started("run/systemd/service.d/more.conf")},
			"a unit file that comes first":    {"etc/systemd/vault.service", file, started("etc/systemd/vault.service")},
			"a unit that is switched off":     {"etc/systemd/vault.service", link("/dev/null"), ""},
			"a unit file in a later folder":   {"run/systemd/vault.service", file, started("run/systemd/vault.service")},
			"another name":                    {"etc/systemd/the-store.service", link("vault.service"), ""},
			"another name with its full path": {"etc/systemd/the-store.service", link(h.path(unitFile)), ""},
		} {
			t.Run(name, func(t *testing.T) {
				if err := os.MkdirAll(filepath.Dir(h.path(test.place)), 0o755); err != nil {
					t.Fatal(err)
				}
				test.put(t, test.place)
				h.run(t, "check").requireFailure(t, "[fail] "+running+unread(h.path(test.place)))
				h.systemctl(t, "daemon-reload")
				if test.then != "" {
					h.run(t, "check").requireFailure(t, "[fail] "+running+test.then)
				}
				if err := os.RemoveAll(h.path(test.place)); err != nil {
					t.Fatal(err)
				}
				if err := os.RemoveAll(h.path("run/systemd")); err != nil {
					t.Fatal(err)
				}
				h.systemctl(t, "daemon-reload")
				h.run(t, "check").requireGood(t)
			})
		}

		// The other actions have systemd read its files before they look, so they
		// refuse what is not even in use yet, and ask for nothing.
		for _, action := range []string{"init", "configure", "unseal"} {
			t.Run("before "+action, func(t *testing.T) {
				const name = "run/systemd/vault.service.d/more.conf"
				if err := os.MkdirAll(filepath.Dir(h.path(name)), 0o755); err != nil {
					t.Fatal(err)
				}
				h.write(t, name, []byte("[Service]\nEnvironment=VAULT_LOG_LEVEL=trace\n"))
				h.run(t, action).requireFailure(t, "vault setup: "+h.path(name)+" changes vault.service too")
				if err := os.RemoveAll(h.path("run/systemd")); err != nil {
					t.Fatal(err)
				}
				h.systemctl(t, "daemon-reload")
				h.run(t, "check").requireGood(t)
			})
		}

		h.write(t, otherDropin, []byte("[Service]\nUMask=0027\n"))
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
		for _, name := range []string{otherDropin, unitFile} {
			t.Run("a change with the old time in "+filepath.Base(name), func(t *testing.T) {
				before, err := os.Stat(h.path(name))
				if err != nil {
					t.Fatal(err)
				}
				h.write(t, name, h.read(t, name))
				if err := os.Chtimes(h.path(name), before.ModTime(), before.ModTime()); err != nil {
					t.Fatal(err)
				}
				h.run(t, "check").requireFailure(t, "[fail] "+running+unread(h.path(name)))
				h.systemctl(t, "daemon-reload")
				h.run(t, "check").requireFailure(t, "[fail] "+running+started(name))
				h.configure(t).requireGood(t)
			})
		}

		// A link has a time of its own, and so has the file that it leads to.
		t.Run("a drop-in that is a link", func(t *testing.T) {
			linked, elsewhere := filepath.Join(filepath.Dir(otherDropin), "90-linked.conf"), "etc/linked.conf"
			file(t, elsewhere)
			link(h.path(elsewhere))(t, linked)
			h.systemctl(t, "daemon-reload")
			h.configure(t).requireGood(t)
			for _, change := range []func(){
				func() { file(t, elsewhere) },
				func() { h.remove(t, linked); link(h.path(elsewhere))(t, linked) },
			} {
				change()
				h.run(t, "check").requireFailure(t, "[fail] "+running+unread(h.path(linked)))
				h.configure(t).requireGood(t)
			}
			h.remove(t, linked)
			h.remove(t, elsewhere)
			h.systemctl(t, "daemon-reload")
			h.configure(t).requireGood(t)
		})

		t.Run("files that change nothing for Vault", func(t *testing.T) {
			// Another name for Vault, and a file for every unit whose name starts with my-own-.
			link("vault.service")(t, "systemd/my-own-vault.service")
			if err := os.Mkdir(h.path("systemd/my-own-.service.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			file(t, "systemd/my-own-.service.d/50-shared.conf")
			h.systemctl(t, "daemon-reload")
			h.configure(t).requireGood(t)
			for _, name := range []string{
				// A file with the same name comes first.
				"run/systemd/vault.service.d/" + filepath.Base(dropin), "run/systemd/vault.service.d/" + filepath.Base(otherDropin),
				"run/systemd/service.d/" + filepath.Base(otherDropin), "systemd/my-.service.d/50-shared.conf",
				"run/systemd/vault.service.d/read.me", "run/systemd/vault.service.wants/es.service", "run/systemd/es.service", "systemd/es.service.d/more.conf", unitFile + ".old",
			} {
				if err := os.MkdirAll(filepath.Dir(h.path(name)), 0o755); err != nil {
					t.Fatal(err)
				}
				file(t, name)
			}
			link("es.service")(t, "run/systemd/ags.service")
			link("vault.service")(t, "run/systemd/vault.socket")
			h.run(t, "check").requireGood(t)
			for _, name := range []string{
				"run/systemd", "systemd/es.service.d", unitFile + ".old", otherDropin,
				"systemd/my-own-vault.service", "systemd/my-own-.service.d", "systemd/my-.service.d",
			} {
				if err := os.RemoveAll(h.path(name)); err != nil {
					t.Fatal(err)
				}
			}
			h.systemctl(t, "daemon-reload")
			h.configure(t).requireGood(t)
		})
	})

	t.Run("files of the unit that others can change", func(t *testing.T) {
		h.write(t, otherDropin, []byte("[Service]\nUMask=0027\n"))
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
		for _, file := range []string{otherDropin, unitFile} {
			openToOthers(t, h.path(file))
			everyAction(t, "vault.service comes from "+h.path(file)+", which others can change: "+h.path(file)+" must be a file that belongs to root and that only root can change")
			if err := os.Chmod(h.path(file), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		h.configure(t).requireGood(t) // Vault was started before these changes
		// configure puts the script's own right.
		openToOthers(t, h.path(dropin))
		h.run(t, "check").requireFailure(t, "[fail] Vault's configuration is as this script writes it: ")
		h.configure(t).requireGood(t)
		h.remove(t, otherDropin)
		h.systemctl(t, "daemon-reload")
		h.configure(t).requireGood(t)
	})

	// startAs starts the unit with a command that no file says any more.
	startAs := func(t *testing.T, command string) {
		t.Helper()
		h.systemctl(t, "stop")
		unit := h.unit(t)
		unit["exec"] = command
		h.writeUnit(t, unit)
		h.systemctl(t, "start")
		h.systemctl(t, "daemon-reload")
	}
	t.Run("one more argument that no file says any more", func(t *testing.T) {
		own := h.read(t, dropin)
		h.write(t, dropin, bytes.Replace(own, []byte(command), []byte(command+" -log-level=trace"), 1))
		// systemd has not read it when unseal starts.
		h.run(t, "unseal").requireFailure(t, "vault setup: vault.service starts a Vault with another configuration: run this script's action configure")
		h.write(t, dropin, own)
		h.run(t, "check").requireFailure(t, running+"vault.service has other settings: run configure")
		h.configure(t).requireGood(t)
	})
	t.Run("a systemd that would start it with one more argument", func(t *testing.T) {
		unit := h.unit(t)
		unit["exec"] = command + " -log-level=trace"
		h.writeUnit(t, unit)
		h.run(t, "check").requireFailure(t, running+"vault.service has other settings: run configure")
		h.systemctl(t, "daemon-reload")
		h.run(t, "check").requireGood(t)
	})
	t.Run("a Vault that was started with another command", func(t *testing.T) {
		startAs(t, command+" -log-level=trace")
		h.run(t, "check").requireFailure(t, running+"it was started with another command: run configure")
		// It does not get the unseal key.
		process := h.unit(t)["pid"]
		h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
		if h.unit(t)["pid"] == process {
			t.Error("unseal opened a Vault that was started with another command")
		}
		h.run(t, "check").requireGood(t)
	})
	t.Run("another program with Vault's command", func(t *testing.T) {
		unit := h.unit(t)
		unit["notify"] = false
		h.writeUnit(t, unit)
		// yes writes its arguments for ever. Here it waits for a reader.
		if err := syscall.Mkfifo(h.path("nobody-reads"), 0o600); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chmod(h.path("nobody-reads"), 0o666); err != nil {
				t.Fatal(err)
			}
		}
		h.write(t, "other", fmt.Appendf(nil, "export POSIXLY_CORRECT=1\nexec 1<>%s\nexec -a %s /usr/bin/yes %s\n", h.path("nobody-reads"), strings.Fields(command)[0], strings.Join(strings.Fields(command)[1:], " ")))
		if err := os.Chmod(h.path("other"), 0o644); err != nil {
			t.Fatal(err)
		}
		startAs(t, "/bin/bash "+h.path("other"))
		h.waitForCommand(t, command)
		h.run(t, "check").requireFailure(t, running+"it was started with another program: run configure")
		h.configure(t).requireGood(t)
		unit = h.unit(t)
		unit["notify"] = true
		h.writeUnit(t, unit)
	})
	// These get no unseal key either: it could end up on the disk, or with
	// whoever chose the setting.
	for line, wanted := range map[string]string{
		"LimitCORE=infinity":                "with another limit for core dumps",
		"LimitCORE=1":                       "with another limit for core dumps",
		"LimitCORE=0:infinity":              "with another limit for core dumps",
		"MemorySwapMax=infinity":            "with another limit for swap space",
		"Environment=VAULT_LOG_LEVEL=trace": "with the variable VAULT_LOG_LEVEL",
		"Environment=GODEBUG=http2server=0": "with the variable GODEBUG",
		"Environment=LD_PRELOAD=/none.so":   "with the variable LD_PRELOAD",
	} {
		t.Run("started with "+line+" that no file says any more", func(t *testing.T) {
			h.startWithout(t, line)
			h.run(t, "check").requireFailure(t, running+"it was started "+wanted+": run configure")
			process := h.unit(t)["pid"]
			h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
			if h.unit(t)["pid"] == process {
				t.Error("unseal did not start Vault again")
			}
			h.run(t, "check").requireGood(t)
		})
	}
	t.Run("a kernel that has no limit for swap space", func(t *testing.T) {
		if err := os.RemoveAll(h.path("systemd/cgroups")); err != nil {
			t.Fatal(err)
		}
		h.run(t, "check").requireGood(t)
	})
	t.Run("started as another user", func(t *testing.T) {
		unit := h.unit(t)
		unit["user"] = "daemon"
		h.writeUnit(t, unit)
		h.run(t, "check").requireFailure(t, running+"it was started as another user: run configure")
		unit["user"] = h.accounts["vault"]
		h.writeUnit(t, unit)
		h.run(t, "check").requireGood(t)
	})
}

// waitForCommand waits until the unit's process has this command.
func (h *vaultHost) waitForCommand(t *testing.T, command string) {
	t.Helper()
	path := fmt.Sprintf("/proc/%.0f/cmdline", h.unit(t)["pid"])
	for range 100 {
		if data, err := os.ReadFile(path); err == nil && string(data) == strings.ReplaceAll(command, " ", "\x00")+"\x00" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no process has the command %s", command)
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
	restarts := func(run vaultSetupRun, want ...string) {
		t.Helper()
		var found []string
		for _, line := range regexp.MustCompile(`(?m)^restart (\w+) if it runs: `).FindAllStringSubmatch(run.output, -1) {
			found = append(found, line[1])
		}
		if !slices.Equal(found, want) {
			t.Errorf("configure says to restart %v, not %v:\n%s", found, want, run.output)
		}
	}
	restarts(run, "ags", "egs", "es")
	h.run(t, "check").requireGood(t)
	for _, name := range names {
		if bytes.Equal(before[name], h.read(t, name)) {
			t.Errorf("%s is still the old one", name)
		}
	}
	if h.settings(t, "ags").SigningKeys[0] != key {
		t.Error("new certificates changed the signing key")
	}
	// Every service trusts the CA of Vault's certificate, and one has each of
	// the others.
	for name, want := range map[string][]string{"etc/vault/server.pem": {"ags", "egs", "es"}, "etc/secret-store/egs.pem": {"egs"}} {
		if err := os.Remove(h.path(name)); err != nil {
			t.Fatal(err)
		}
		run := h.configure(t)
		run.requireGood(t)
		restarts(run, want...)
	}
	// A run that ends early has made the new certificates too, and the next one
	// can't know that a service still has the old ones.
	if err := os.Chmod(h.path("etc/vault/server-key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	run = h.run(t, "configure", [2]string{"paste): ", "\x03"})
	run.requireFailure(t, "vault setup: stopped by SIGINT")
	restarts(run, "ags", "egs", "es")
	run = h.configure(t)
	run.requireGood(t)
	restarts(run)

	// configure starts a Vault that does not run.
	h.systemctl(t, "stop")
	run = h.configure(t)
	run.requireGood(t)
	restarts(run)

	// unseal starts a Vault again that has another certificate than the files,
	// as a run leaves it that ended in the middle.
	files := map[string][]byte{"etc/vault/server.pem": nil, "etc/vault/server-key.pem": nil, "etc/secret-store/vault-ca.pem": nil}
	for name := range files {
		files[name] = h.read(t, name)
	}
	if err := os.Remove(h.path("etc/vault/server.pem")); err != nil {
		t.Fatal(err)
	}
	h.configure(t).requireGood(t)
	for name, data := range files {
		h.write(t, name, data)
	}
	h.run(t, "unseal", [2]string{"paste): ", h.key + "\n"}).requireOpen(t)
	h.run(t, "check").requireGood(t)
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
	more := func(text string) func(*testing.T, *vaultHost) {
		return func(t *testing.T, h *vaultHost) {
			if err := os.MkdirAll(h.path(dropinFolder), 0o755); err != nil {
				t.Fatal(err)
			}
			h.write(t, otherDropin, []byte(text))
		}
	}
	// starts makes the unit start a link, in a folder that is open to others
	// when it is called open.
	starts := func(link, target string) func(*testing.T, *vaultHost) {
		return func(t *testing.T, h *vaultHost) {
			folder := filepath.Dir(h.path(link))
			if err := os.MkdirAll(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, h.path(link)); err != nil {
				t.Fatal(err)
			}
			if filepath.Base(folder) == "open" {
				openToOthers(t, folder)
			}
			setUnit("package_exec", h.path(link)+" server")(t, h)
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
		{"another file decides what starts", more("[Service]\nExecStart=\nExecStart=/bin/true server -config=/etc/other.hcl\n"), "init", nil, "/vault.service.d/90-more.conf changes vault.service too"},
		{"another file gives Vault a variable", more("[Service]\nUser=nobody\nEnvironment=VAULT_LOG_LEVEL=trace\n"), "init", nil, "/vault.service.d/90-more.conf changes vault.service too"},
		{"another file whose user goes on in the next line", more("[Service]\nUser=nobody\\\nGroup=nobody\n"), "init", nil, "/vault.service.d/90-more.conf changes vault.service too"},
		{"a systemd that knows less", setUnit("unknown_settings", []string{"LimitCORE", "MemorySwapMax", "LogRateLimitIntervalSec", "LogRateLimitBurst"}), "init", yes,
			"/50-execution-substrate.conf says: this systemd has other values for LimitCORE, MemorySwapMax, LogRateLimitIntervalUSec, LogRateLimitBurst"},
		{"a program that is not there", setUnit("package_exec", "/no/such/vault server"), "init", nil, "vault setup: /no/such/vault: No such file or directory"},
		{"a program behind links that lead nowhere", starts("tool/vault", "vault"), "init", nil, "tool/vault: Too many levels of symbolic links"},
		{"a program behind links that only root can turn", starts("tool/vault", "/bin/false"), "init", yes, "Vault does not answer after 1 seconds"},
		{"a program behind a link that others can turn", starts("open/vault", "/bin/false"), "init", nil, "/open must be a folder that belongs to root and that only root can change"},
		{"a program behind a link to such a link", func(t *testing.T, h *vaultHost) {
			starts("open/vault", "/bin/false")(t, h)
			starts("tool/vault", "../open/vault")(t, h)
		}, "init", nil, "/tool/vault, which others can change: "},
		{"a way to the program through a folder that others can change", func(t *testing.T, h *vaultHost) {
			if err := os.MkdirAll(h.path("open/inner"), 0o755); err != nil {
				t.Fatal(err)
			}
			setUnit("package_exec", h.path("open")+"/inner/../../../../../../../../../../bin/false server")(t, h)
			openToOthers(t, h.path("open"))
		}, "init", nil, "/open must be a folder that belongs to root and that only root can change"},
		{"a unit file that others can change", func(t *testing.T, h *vaultHost) {
			openToOthers(t, h.path(unitFile))
		}, "init", nil, "/vault.service must be a file that belongs to root and that only root can change"},
		{"an account file that others can change", func(t *testing.T, h *vaultHost) {
			more("[Service]\nUMask=0027\n")(t, h)
			openToOthers(t, h.path(otherDropin))
		}, "init", nil, "/90-more.conf must be a file that belongs to root and that only root can change"},
		{"a program that others can change", func(t *testing.T, h *vaultHost) {
			h.write(t, "program", nil)
			openToOthers(t, h.path("program"))
			setUnit("package_exec", h.path("program")+" server")(t, h)
		}, "init", nil, "/program must be a file that belongs to root and that only root can change"},
		// 001 is the test's own folder, so the refusal names the file itself and
		// not the way there.
		{"a program that others can change, behind a link to its folder", func(t *testing.T, h *vaultHost) {
			if err := errors.Join(os.Mkdir(h.path("links"), 0o755), os.Mkdir(h.path("real"), 0o755)); err != nil {
				t.Fatal(err)
			}
			h.write(t, "real/program", nil)
			openToOthers(t, h.path("real/program"))
			if err := os.Symlink("../real", h.path("links/folder")); err != nil {
				t.Fatal(err)
			}
			setUnit("package_exec", h.path("links/folder/program")+" server")(t, h)
		}, "init", nil, "/001/real/program must be a file that belongs to root and that only root can change"},
		{"a program that ends at once", setUnit("package_exec", "/bin/false server -config=/etc/vault.d/vault.hcl"), "init", yes, "Vault does not answer after 1 seconds"},
		{"nothing to configure", nil, "configure", nil, "this host has no Vault made by this script: run its action init"},
		{"nothing to unseal", nil, "unseal", nil, "this host has no Vault made by this script: run its action init"},
		{"nothing to check", nil, "check", nil, "this host has no Vault made by this script: run its action init"},
		{"a folder that others can change", func(t *testing.T, h *vaultHost) {
			if err := os.MkdirAll(h.path("etc/vault"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(h.path("etc/vault"), 0o777); err != nil {
				t.Fatal(err)
			}
		}, "init", yes, "etc/vault must be a folder that belongs to root and that only root can change"},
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
				if strings.Contains(path, "vault.hcl") || strings.HasSuffix(path, ".conf") && path != h.path(otherDropin) || strings.HasPrefix(path, h.path("var")) {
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

		// The next run could find another tool behind the link.
		if err := os.Mkdir(h.path("open"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(h.path("tool"), h.path("open/link")); err != nil {
			t.Fatal(err)
		}
		h.tool = h.path("open/link")
		h.run(t, "check").requireFailure(t, "this host has no Vault made by this script")
		openToOthers(t, h.path("open"))
		h.run(t, "check").requireFailure(t, "run this from a copy that only root can change. "+h.path("open")+" must be a folder that belongs to root")

		// The wrapper leaves the link in the path.
		h.write(t, "tool/internal/vault_setup.py", []byte("print(__file__)\n"))
		command := exec.Command("bash", h.path("open/link/vault_setup.sh"))
		command.Dir = h.folder
		out, err := command.CombinedOutput()
		if err != nil || string(out) != h.path("open/link/internal/vault_setup.py")+"\n" {
			t.Errorf("the wrapper started %s, %v", out, err)
		}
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
		data := h.path("var/vault/data-1")
		if err := os.Mkdir(data, 0o700); err != nil {
			t.Fatal(err)
		}
		h.write(t, "etc/vault/vault.hcl", []byte("  path    = \""+data+"\"\n"))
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
		for _, arguments := range [][]string{{}, {"reset"}, {"check", "--account", "mags=mags"}, {"check", "--account", "ags"}, {"check", "--account", "ags="},
			{"check", "--account", "ags=:ags"}, {"check", "--account", "ags=ags:"},
			{"check", "--new-signing-key", "ags"}, {"init", "--new-signing-key", "ags"}, {"unseal", "--new-signing-key", "ags"}, {"configure", "--new-signing-key", "es"}, {"configure", "--new-signing-key"}} {
			command := h.command(t, h.layout, nil, arguments...)
			out, _ := command.CombinedOutput()
			if command.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "usage: vault_setup.sh") {
				t.Errorf("%q: %v\n%s", arguments, command.ProcessState, out)
			}
			if at := slices.Index(arguments, "--account"); at >= 0 && !strings.Contains(string(out),
				"--account "+arguments[at+1]+": write it as SERVICE=USER or SERVICE=USER:GROUP, with one of the services ags, egs, es\n") {
				t.Errorf("%q: %s", arguments, out)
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
			"the user "+h.accounts["vault"]+" cannot read "+h.path("etc/vault/vault.hcl")+" (Permission denied): look at the folders above it")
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
	account, err := user.Lookup(h.accounts["vault"])
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	if want := "data folder: " + account.Username + " " + group.Name + " 700\n"; !strings.Contains(string(h.read(t, "systemd/journal")), want) {
		t.Errorf("Vault did not say %q:\n%s", want, h.read(t, "systemd/journal"))
	}
}

// A file for one service is for its user and for that user's group.
func TestVaultSetupRefusesSharedAccountsAsRoot(t *testing.T) {
	t.Parallel()
	needsLinuxHost(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root, whose services have users of their own")
	}
	h := newHostWithoutVault(t, "/bin/false")
	no := [2]string{"to go on: ", "no\n"}
	accounts := maps.Clone(h.accounts)
	for _, test := range []struct {
		name, service, account, member, wanted string
	}{
		{"as it should be", "", "", "", ""},
		// The service unit of ES names no user yet.
		{"es as root", "es", "root", "", ""},
		{"two services as one user", "egs", accounts["ags"], "", "ags and egs have the same user " + accounts["ags"] + ": each needs a user of its own"},
		{"a service as Vault's user", "ags", accounts["vault"], "", "vault and ags have the same user " + accounts["vault"]},
		{"a group that is the first one of others", "ags", "nobody", "", "the group of the user nobody has other members, who can read what is meant for ags: "},
		{"a group with another member", "", "", accounts["egs"] + ":games", "the group of the user " + accounts["egs"] + " has other members, who can read what is meant for egs: games"},
		{"Vault's group with another member", "", "", accounts["vault"] + ":games", "the group of the user " + accounts["vault"] + " has other members, who can read what is meant for vault: games"},
		{"a group with root and the user itself", "", "", accounts["egs"] + ":root", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			h.accounts = maps.Clone(accounts)
			if test.service != "" {
				h.accounts[test.service] = test.account
			}
			h.prefix = []string{"/usr/bin/env", "GROUP_MEMBER=" + test.member}
			if test.wanted == "" {
				h.run(t, "init", no).requireFailure(t, "vault setup: nothing was changed")
				return
			}
			h.run(t, "init").requireFailure(t, "vault setup: "+test.wanted)
		})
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
	// root's: good enough above the tool's own folders, not for these.
	for path, wanted := range map[string]string{".": safe, "tool": h.path("tool") + " must be a folder", "tool/internal": h.path("tool/internal") + " must be a folder"} {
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
	account, err := user.Lookup(h.accounts["vault"])
	if err != nil {
		t.Fatal(err)
	}
	data := h.path("var/vault/data-1")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	h.write(t, "etc/vault/vault.hcl", []byte("  path    = \""+data+"\"\n"))
	h.run(t, "check").requireFailure(t, "[fail] Vault's data is for its user only: "+data+" belongs to 0:0, not to "+account.Uid+":"+account.Gid+": run configure")
	vaultUID, err := strconv.Atoi(account.Uid)
	if err != nil {
		t.Fatal(err)
	}
	vaultGID, err := strconv.Atoi(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	give("var/vault/data-1", vaultUID, vaultGID)
	if err := os.Mkdir(filepath.Join(data, "raft"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.write(t, "var/vault/data-1/raft/raft.db", nil)
	give("var/vault/data-1/raft", vaultUID, vaultGID)
	give("var/vault/data-1/raft/raft.db", other, vaultGID)
	h.run(t, "check").requireFailure(t, "[fail] Vault's data is for its user only: "+data+"/raft/raft.db was not made by Vault")
	give("var/vault/data-1/raft/raft.db", vaultUID, 0)
	if run := h.run(t, "check"); !strings.Contains(run.output, "[ok] Vault's data is for its user only\n") {
		t.Fatalf("Vault's own files are not good:\n%s", run.output)
	}
	// What somebody else made to start together with Vault.
	together := h.path("run/systemd/vault.service.wants/more.service")
	if err := os.MkdirAll(filepath.Dir(together), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../systemd/more.service", together); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(together, other, 0); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"check", "init", "configure", "unseal"} {
		h.run(t, action).requireFailure(t, together+" starts something together with vault.service, and does not belong to root. Look what it is for, and remove it")
	}
	if err := os.Lchown(together, 0, other); err != nil {
		t.Fatal(err)
	}
	if run := h.run(t, "check"); strings.Contains(run.output, together) {
		t.Errorf("check names a link of root's:\n%s", run.output)
	}
	group := h.fileGroup(t, "etc/vault/server-key.pem")
	if run := h.run(t, "check"); !strings.Contains(run.output, "[ok] Vault's certificate\n") {
		t.Fatalf("the certificate is not good to begin with:\n%s", run.output)
	}
	for _, owner := range [][2]int{{other, group}, {0, other}} {
		give("etc/vault/server-key.pem", owner[0], owner[1])
		h.run(t, "check").requireFailure(t, fmt.Sprintf("Vault's certificate: %s belongs to %d:%d, not to 0:%d", h.path("etc/vault/server-key.pem"), owner[0], owner[1], group))
	}
	give("etc/vault/server-key.pem", 0, group)
	shared := "the group of the user " + h.accounts["vault"] + " has other members, who can read what is meant for vault: games"
	h.prefix = []string{"/usr/bin/env", "GROUP_MEMBER=" + h.accounts["vault"] + ":games"}
	h.run(t, "check").requireFailure(t, "Vault's certificate: "+shared)
	// Neither asks for the unseal key.
	h.run(t, "unseal").requireFailure(t, "vault setup: "+shared)
	h.run(t, "configure").requireFailure(t, "vault setup: "+shared)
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
