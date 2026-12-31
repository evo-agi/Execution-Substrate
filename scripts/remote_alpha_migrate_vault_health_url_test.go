package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	vaultHealthURLRule   = "is not a plain http or https URL (host, optional port and path, no user name)"
	vaultHealthURLAction = "; give one with --vault-health-url, such as https://127.0.0.1:8200/v1/sys/health"
)

// vaultHealthURLRun is one migration fixture with its stand-in commands and
// the logs that show what a run changed and what it gave to curl.
type vaultHealthURLRun struct {
	fixture         vaultServiceUserMigrationFixture
	env             []string
	mutationLogPath string
	curlArgsLogPath string
	preflightPath   string
	summaryPath     string
	// moreFlags ends the command line of apply.
	moreFlags string
}

func newVaultHealthURLRun(t *testing.T, configName string, writeConfig func(fixture vaultServiceUserMigrationFixture)) vaultHealthURLRun {
	t.Helper()
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	fixture := setupVaultServiceUserMigrationFixture(t, tmpDir)
	fixture.VaultConfigPath = filepath.Join(filepath.Dir(fixture.VaultConfigPath), configName)
	writeConfig(fixture)
	run := vaultHealthURLRun{
		fixture:         fixture,
		mutationLogPath: filepath.Join(tmpDir, "mutations.log"),
		curlArgsLogPath: filepath.Join(tmpDir, "curl-args.log"),
		preflightPath:   filepath.Join(tmpDir, "preflight.json"),
		summaryPath:     filepath.Join(tmpDir, "summary.json"),
	}
	setupFakeVaultServiceUserMigrationCommands(t, fakeBin, fakeVaultServiceUserAccount{
		Present:   true,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		GroupName: "vault",
	}, fixture, run.mutationLogPath)
	run.env = envWithPath(fakeBin,
		"REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+run.mutationLogPath,
		"REMOTE_ALPHA_TEST_CURL_ARGS_LOG_PATH="+run.curlArgsLogPath,
	)
	return run
}

func (run vaultHealthURLRun) checkOnly(t *testing.T, explicitURL string) map[string]any {
	t.Helper()
	os.Remove(run.summaryPath)
	output, _ := runSourcedVaultServiceUserMigrationHelper(t, run.env, fmt.Sprintf(
		"remote_alpha_migrate_vault_service_user_main --check-only --summary-path %q --es-config-path %q --healthcheck-env-path %q%s",
		run.summaryPath, run.fixture.ESConfigPath, run.fixture.HealthEnvPath, vaultHealthURLFlag(explicitURL)))
	if _, err := os.Stat(run.summaryPath); err != nil {
		t.Fatalf("check-only wrote no summary: %v\noutput=%s", err, output)
	}
	return readJSONFile(t, run.summaryPath)
}

func (run vaultHealthURLRun) apply(t *testing.T, explicitURL string) (map[string]any, error) {
	t.Helper()
	os.Remove(run.summaryPath)
	output, err := runSourcedVaultServiceUserMigrationHelper(t, run.env, fmt.Sprintf(
		"remote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q%s",
		run.summaryPath, run.preflightPath, run.fixture.BackupRootDir, run.fixture.ESConfigPath, run.fixture.HealthEnvPath, vaultHealthURLFlag(explicitURL)+run.moreFlags))
	if _, statErr := os.Stat(run.summaryPath); statErr != nil {
		t.Fatalf("apply wrote no summary: %v\noutput=%s", statErr, output)
	}
	return readJSONFile(t, run.summaryPath), err
}

func vaultHealthURLFlag(explicitURL string) string {
	if explicitURL == "" {
		return ""
	}
	return " --vault-health-url '" + explicitURL + "'"
}

// curlCalls returns the arguments of every curl call, in order.
func (run vaultHealthURLRun) curlCalls(t *testing.T) [][]string {
	t.Helper()
	raw, err := os.ReadFile(run.curlArgsLogPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	for call := range strings.SplitSeq(strings.TrimSuffix(string(raw), "end of call\n"), "end of call\n") {
		calls = append(calls, strings.Split(strings.TrimSuffix(call, "\n"), "\n"))
	}
	return calls
}

// requireNothingChanged fails when the run called a command that changes the
// host, ran curl, made a backup or wrote the drop-in, or when its summary
// says that it changed or ran something.
func (run vaultHealthURLRun) requireNothingChanged(t *testing.T, summary map[string]any) {
	t.Helper()
	proof := nestedMap(t, summary, "proof")
	for name, claim := range map[string]any{
		"apply_performed": summary["apply_performed"], "governed_smoke_performed": summary["governed_smoke_performed"],
		"host_mutation_performed": proof["host_mutation_performed"], "governed_execution_smoke_run": proof["governed_execution_smoke_run"],
	} {
		if claim != false {
			t.Fatalf("the summary of the refused apply says %s=%v", name, claim)
		}
	}
	if raw, err := os.ReadFile(run.mutationLogPath); !os.IsNotExist(err) {
		t.Fatalf("the refused apply ran commands that change the host: %q (%v)", raw, err)
	}
	if calls := run.curlCalls(t); calls != nil {
		t.Fatalf("the refused apply ran curl: %q", calls)
	}
	if entries, err := os.ReadDir(run.fixture.BackupRootDir); err != nil || len(entries) != 0 {
		t.Fatalf("the refused apply made a backup: %v (%v)", entries, err)
	}
	if _, err := os.Stat(run.fixture.ServiceDropInPath); !os.IsNotExist(err) {
		t.Fatalf("the refused apply wrote the drop-in (%v)", err)
	}
}

// writeVaultAddressConfig writes a JSON Vault config whose only difference
// from the fixture's is its address: api_addr, or the listener when api_addr
// is empty.
func writeVaultAddressConfig(t *testing.T, apiAddr, listenerAddress string, tlsDisable bool) func(vaultServiceUserMigrationFixture) {
	return func(fixture vaultServiceUserMigrationFixture) {
		listener := map[string]any{"type": "tcp", "address": listenerAddress}
		if tlsDisable {
			listener["tls_disable"] = true
		}
		config := map[string]any{
			"storage":  []map[string]any{{"type": "raft", "path": fixture.StorageDir}},
			"listener": []map[string]any{listener},
		}
		if apiAddr != "" {
			config["api_addr"] = apiAddr
		}
		writeJSONFile(t, fixture.VaultConfigPath, config)
	}
}

func vaultHealthURLBlockers(t *testing.T, summary map[string]any) []string {
	t.Helper()
	var found []string
	for _, item := range summary["blockers"].([]any) {
		blocker := jsonMap(t, item)
		if blocker["name"] == "vault_health_url" {
			found = append(found, blocker["summary"].(string))
		}
	}
	return found
}

// TestRemoteAlphaVaultServiceUserMigrationRefusesAVaultAddressThatIsNotAPlainURL:
// the address of the Vault health check comes from the Vault config or from a
// flag. Anything but a plain http or https URL stops check-only and apply,
// with and without an earlier passing preflight, before the first change.
func TestRemoteAlphaVaultServiceUserMigrationRefusesAVaultAddressThatIsNotAPlainURL(t *testing.T) {
	t.Parallel()

	const listener = "127.0.0.1:8200"
	cases := []struct {
		name     string
		apiAddr  string
		listener string
		explicit string
		source   string
	}{
		{name: "leading dash", apiAddr: "--version", listener: listener, source: "api_addr"},
		{name: "no scheme", apiAddr: "127.0.0.1:8200", listener: listener, source: "api_addr"},
		{name: "other scheme", apiAddr: "ftp://127.0.0.1:8200", listener: listener, source: "api_addr"},
		{name: "text before the scheme", apiAddr: "x https://127.0.0.1:8200", listener: listener, source: "api_addr"},
		{name: "scheme alone", apiAddr: "https:", listener: listener, source: "api_addr"},
		{name: "no host", apiAddr: "https:///", listener: listener, source: "api_addr"},
		{name: "host with a leading dash", apiAddr: "https://-host:8200", listener: listener, source: "api_addr"},
		{name: "user name", apiAddr: "https://alice@127.0.0.1:8200", listener: listener, source: "api_addr"},
		{name: "user name in the path", apiAddr: "https://127.0.0.1:8200/a@b", listener: listener, source: "api_addr"},
		{name: "port that is not a number", apiAddr: "https://127.0.0.1:port", listener: listener, source: "api_addr"},
		{name: "port of six digits", apiAddr: "https://127.0.0.1:820000", listener: listener, source: "api_addr"},
		{name: "space", apiAddr: "https://127.0.0.1:8200/a b", listener: listener, source: "api_addr"},
		{name: "line break", apiAddr: "https://127.0.0.1:8200/a\nb", listener: listener, source: "api_addr"},
		{name: "fragment", apiAddr: "https://127.0.0.1:8200/#a", listener: listener, source: "api_addr"},
		{name: "curl range", apiAddr: "https://127.0.0.{1,2}:8200", listener: listener, source: "api_addr"},
		{name: "unclosed bracket", apiAddr: "https://[::1:8200", listener: listener, source: "api_addr"},
		{name: "address template", apiAddr: `https://{{ GetInterfaceIP "eth0" }}:8200`, listener: listener, source: "api_addr"},
		{name: "listener without a host", listener: ":8200", source: "listener address"},
		{name: "listener with a leading dash", listener: "-x://127.0.0.1", source: "listener address"},
		{name: "flag with a leading dash", apiAddr: "https://127.0.0.1:8200", listener: listener, explicit: "--version", source: "flag"},
		{name: "flag with another scheme", apiAddr: "https://127.0.0.1:8200", listener: listener, explicit: "file:///v1/sys/health", source: "flag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := newVaultHealthURLRun(t, "vault.json", writeVaultAddressConfig(t, tc.apiAddr, tc.listener, false))
			source := "the " + tc.source + " in " + run.fixture.VaultConfigPath
			if tc.source == "flag" {
				source = "--vault-health-url"
			}
			refusal := "the Vault health URL from " + source + " " + vaultHealthURLRule + vaultHealthURLAction

			checked := run.checkOnly(t, tc.explicit)
			if got := vaultHealthURLBlockers(t, checked); !slices.Equal(got, []string{refusal}) {
				t.Fatalf("check-only vault_health_url blockers = %q, want %q", got, refusal)
			}
			if nestedMap(t, checked, "plan")["apply_ready"] != false {
				t.Fatalf("check-only is ready for apply: %+v", checked["plan"])
			}

			summary, err := run.apply(t, tc.explicit)
			if err == nil {
				t.Fatalf("apply passed: %+v", summary)
			}
			if result := nestedMap(t, summary, "result"); result["status"] != "preflight_blocked" || result["ok"] != false ||
				result["summary"] != "preflight checks were rerun and are not ready for apply; do what the blockers in "+run.preflightPath+" say, then run check-only again" {
				t.Fatalf("apply without a preflight: result %+v", result)
			}
			run.requireNothingChanged(t, summary)

			// A preflight that passed, from before the address changed.
			preflight := readJSONFile(t, run.preflightPath)
			nestedMap(t, preflight, "plan")["apply_ready"] = true
			writeJSONFile(t, run.preflightPath, preflight)
			summary, err = run.apply(t, tc.explicit)
			if err == nil {
				t.Fatalf("apply after a passing preflight passed: %+v", summary)
			}
			if result := nestedMap(t, summary, "result"); result["status"] != "preflight_blocked" || result["ok"] != false ||
				result["summary"] != refusal+"; nothing was changed" {
				t.Fatalf("apply after a passing preflight: result %+v, want %q", result, refusal)
			}
			run.requireNothingChanged(t, summary)
		})
	}
}

// TestRemoteAlphaVaultServiceUserMigrationStopsWhenTheVaultConfigIsGone: a
// passing preflight whose Vault config can no longer be read leaves no
// address to check after the restart, so apply stops before the first change.
func TestRemoteAlphaVaultServiceUserMigrationStopsWhenTheVaultConfigIsGone(t *testing.T) {
	t.Parallel()

	run := newVaultHealthURLRun(t, "vault.json", writeVaultAddressConfig(t, "https://127.0.0.1:8200", "127.0.0.1:8200", false))
	preflight := run.checkOnly(t, "")
	if nestedMap(t, preflight, "plan")["apply_ready"] != true {
		t.Fatalf("the preflight is not ready: %+v", preflight["blockers"])
	}
	writeJSONFile(t, run.preflightPath, preflight)
	if err := os.Remove(run.fixture.VaultConfigPath); err != nil {
		t.Fatal(err)
	}
	summary, err := run.apply(t, "")
	want := "Vault config " + run.fixture.VaultConfigPath + " does not exist; nothing was changed"
	if result := nestedMap(t, summary, "result"); err == nil || result["status"] != "preflight_blocked" || result["summary"] != want {
		t.Fatalf("result %+v (err %v), want %q", result, err, want)
	}
	run.requireNothingChanged(t, summary)
}

// TestRemoteAlphaVaultServiceUserMigrationURLRuleCharacters gives the helper's
// own rule every ASCII character and one beyond, at each place of a URL, and
// compares the ones it takes with the list here.
func TestRemoteAlphaVaultServiceUserMigrationURLRuleCharacters(t *testing.T) {
	t.Parallel()

	source := mustRead(t, "scripts/internal/remote_alpha_migrate_vault_service_user.sh")
	_, rest, found := strings.Cut(source, "\nPLAIN_HTTP_URL = re.compile(\n")
	pattern, _, closed := strings.Cut(rest, "\n)\n")
	if !found || !closed {
		t.Fatal("the helper has no PLAIN_HTTP_URL")
	}
	const (
		digits  = "0123456789"
		letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	)
	places := []struct{ name, before, after, want string }{
		{"scheme", "http", "://a", "s"},
		{"first of the host", "https://", "b", digits + letters},
		// A "/" ends the host, and so does a ":" before a port, here "1".
		{"in the host", "https://a", "1", digits + letters + "-._:/"},
		{"in the brackets", "https://[:", "1]", digits + "ABCDEFabcdef:."},
		{"after the brackets", "https://[::1]", "", "/"},
		{"in the port", "https://a:1", "1", digits + "/"},
		{"in the path", "https://a/b", "c", digits + letters + "-._~!$&'()*+,;=:%/?"},
	}
	characters := []rune{'é'}
	for c := rune(0); c < 128; c++ {
		characters = append(characters, c)
	}
	var urls, names []string
	var want []bool
	for _, place := range places {
		for _, c := range characters {
			urls = append(urls, place.before+string(c)+place.after)
			names = append(names, fmt.Sprintf("%q %s", c, place.name))
			want = append(want, strings.ContainsRune(place.want, c))
		}
	}
	for _, url := range []string{"http://a", "https://a", "https://a:1", "https://a:12345"} {
		urls, names, want = append(urls, url), append(names, url), append(want, true)
	}
	for _, url := range []string{"https://a:123456", "https://a:", "https://", "https://[]", "a", "httpss://a"} {
		urls, names, want = append(urls, url), append(names, url), append(want, false)
	}

	input, err := json.Marshal(urls)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-c", "import json, re, sys\nrule = re.compile(\n"+pattern+
		"\n)\nprint(json.dumps([rule.fullmatch(url) is not None for url in json.load(sys.stdin)]))")
	cmd.Dir = t.TempDir()
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var got []bool
	if err := json.Unmarshal(output, &got); err != nil || len(got) != len(urls) {
		t.Fatalf("the rule answered %d of %d URLs (%v)", len(got), len(urls), err)
	}
	for i := range urls {
		if got[i] != want[i] {
			t.Errorf("%s: the rule takes %q: %v, want %v", names[i], urls[i], got[i], want[i])
		}
	}
}

// TestRemoteAlphaVaultServiceUserMigrationTakesPlainVaultAddresses: the
// address forms Vault configs use pass the rule in check-only.
func TestRemoteAlphaVaultServiceUserMigrationTakesPlainVaultAddresses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		apiAddr    string
		listener   string
		tlsDisable bool
		explicit   string
	}{
		{name: "host name", apiAddr: "https://Vault.example.internal:8200"},
		{name: "host name with a dash and an underscore", apiAddr: "https://vault-1_a.example"},
		{name: "http", apiAddr: "http://127.0.0.1:8200"},
		{name: "ipv6", apiAddr: "https://[::1]:8200"},
		{name: "ipv6 with an ipv4 part", apiAddr: "https://[::ffff:127.0.0.1]:8200"},
		{name: "every path character", apiAddr: "https://127.0.0.1:18200/Az09._~!$&'()*+,;=:%2F-/?a=b"},
		{name: "trailing slash", apiAddr: "https://127.0.0.1:8200/"},
		{name: "path prefix", apiAddr: "https://127.0.0.1:8200/vault"},
		{name: "listener", listener: "0.0.0.0:8200"},
		{name: "ipv6 listener without tls", listener: "[::]:8200", tlsDisable: true},
		{name: "no address"},
		{name: "flag with a query", apiAddr: "--version", explicit: "https://127.0.0.1:8200/v1/sys/health?standbyok=true&perfstandbyok=true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := newVaultHealthURLRun(t, "vault.json", writeVaultAddressConfig(t, tc.apiAddr, tc.listener, tc.tlsDisable))
			summary := run.checkOnly(t, tc.explicit)
			if got := vaultHealthURLBlockers(t, summary); got != nil || nestedMap(t, summary, "plan")["apply_ready"] != true {
				t.Fatalf("check-only blockers = %+v", summary["blockers"])
			}
		})
	}
}

// TestRemoteAlphaVaultServiceUserMigrationGivesCurlOnlyNamedArguments: every
// value reaches curl behind the option it belongs to, and curl may speak only
// http and https, within a time limit.
func TestRemoteAlphaVaultServiceUserMigrationGivesCurlOnlyNamedArguments(t *testing.T) {
	t.Parallel()

	run := newVaultHealthURLRun(t, "vault.json", writeVaultAddressConfig(t, "https://127.0.0.1:8200/", "127.0.0.1:8200", false))
	summary, err := run.apply(t, "")
	if err != nil {
		t.Fatalf("apply failed: %v\n%+v", err, summary)
	}
	call := func(url string) []string {
		return []string{
			"--fail-with-body", "--silent", "--show-error", "--write-out", "", "%{http_code}",
			"--proto", "=http,https", "--connect-timeout", "5", "--max-time", "20",
			"--cacert", filepath.Join(run.fixture.TLSDir, "vault-client-ca.pem"),
			"--cert", filepath.Join(run.fixture.TLSDir, "vault-server-cert.pem"),
			"--key", filepath.Join(run.fixture.TLSDir, "vault-server-key.pem"),
			"--url", url,
		}
	}
	want := [][]string{
		call("https://127.0.0.1:8200/v1/sys/health"),
		call("https://127.0.0.1:8445/health"),
		call("https://127.0.0.1:8445/v1/executions:contract"),
	}
	if got := run.curlCalls(t); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Fatalf("curl calls\n got %q\nwant %q", got, want)
	}
}

// TestRemoteAlphaVaultServiceUserMigrationGivesCurlTheVaultCA: Vault's health
// check trusts the CA of the flag, or else the first client CA that a listener
// names, or else the healthcheck environment's; the ES checks always trust the
// last. A listener's own certificate and key are never given as a CA.
func TestRemoteAlphaVaultServiceUserMigrationGivesCurlTheVaultCA(t *testing.T) {
	t.Parallel()

	const flagURL = "https://127.0.0.1:8200/v1/sys/health"
	certAndKey := map[string]string{"tls_cert_file": "vault-server-cert.pem", "tls_key_file": "vault-server-key.pem"}
	withCA := map[string]string{"tls_client_ca_file": "listener-ca.pem"}
	withOldCA := map[string]string{"tls_ca_cert_file": "listener-ca.pem"}
	maps.Copy(withCA, certAndKey)
	maps.Copy(withOldCA, certAndKey)
	for _, tc := range []struct {
		name, urlFlag, caFlag string
		listeners             []map[string]string
		want                  string
	}{
		{name: "listener", listeners: []map[string]string{withCA}, want: "listener-ca.pem"},
		{name: "listener with the older name of the CA", listeners: []map[string]string{withOldCA}, want: "listener-ca.pem"},
		{name: "listener without TLS files", listeners: []map[string]string{{}}, want: "vault-client-ca.pem"},
		{name: "listener with only a certificate and a key", listeners: []map[string]string{certAndKey}, want: "vault-client-ca.pem"},
		{name: "CA before a listener with only a certificate and a key", listeners: []map[string]string{withCA, certAndKey}, want: "listener-ca.pem"},
		{name: "CA after a listener with only a certificate and a key", listeners: []map[string]string{certAndKey, withCA}, want: "listener-ca.pem"},
		{name: "two CAs", listeners: []map[string]string{withCA, {"tls_client_ca_file": "second-ca.pem"}}, want: "listener-ca.pem"},
		{name: "CA flag over the listener", caFlag: "flag-ca.pem", listeners: []map[string]string{withCA}, want: "flag-ca.pem"},
		{name: "both flags", urlFlag: flagURL, caFlag: "flag-ca.pem", listeners: []map[string]string{withCA}, want: "flag-ca.pem"},
		{name: "URL flag alone", urlFlag: flagURL, listeners: []map[string]string{withCA}, want: "vault-client-ca.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := newVaultHealthURLRun(t, "vault.json", func(fixture vaultServiceUserMigrationFixture) {
				for _, ca := range []string{"listener-ca.pem", "second-ca.pem"} {
					if err := os.WriteFile(filepath.Join(fixture.TLSDir, ca), []byte(ca+"\n"), 0o640); err != nil {
						t.Fatal(err)
					}
				}
				var listeners []map[string]any
				for i, files := range tc.listeners {
					listener := map[string]any{"type": "tcp", "address": fmt.Sprintf("127.0.0.1:%d", 8200+10*i)}
					for key, file := range files {
						listener[key] = filepath.Join(fixture.TLSDir, file)
					}
					listeners = append(listeners, listener)
				}
				writeJSONFile(t, fixture.VaultConfigPath, map[string]any{
					"api_addr": "https://127.0.0.1:8200",
					"storage":  []map[string]any{{"type": "raft", "path": fixture.StorageDir}},
					"listener": listeners,
				})
			})
			if tc.caFlag != "" {
				run.moreFlags = fmt.Sprintf(" --vault-health-cacert-path %q", filepath.Join(run.fixture.TLSDir, tc.caFlag))
			}
			if summary, err := run.apply(t, tc.urlFlag); err != nil {
				t.Fatalf("apply failed: %v\n%+v", err, summary)
			}
			var got []string
			for _, call := range run.curlCalls(t) {
				if i := slices.Index(call, "--cacert"); i >= 0 {
					got = append(got, filepath.Base(call[i+1]))
				}
			}
			if want := []string{tc.want, "vault-client-ca.pem", "vault-client-ca.pem"}; !slices.Equal(got, want) {
				t.Fatalf("curl trusts %q for the three checks, want %q", got, want)
			}
		})
	}
}

// TestRemoteAlphaVaultServiceUserMigrationDoesNotRunCurlForAnUnusableESAddress:
// the rule sits in the one function that runs curl, so an ES address that is
// not a plain URL fails its check without a curl call.
func TestRemoteAlphaVaultServiceUserMigrationDoesNotRunCurlForAnUnusableESAddress(t *testing.T) {
	t.Parallel()

	run := newVaultHealthURLRun(t, "vault.json", writeVaultAddressConfig(t, "https://127.0.0.1:8200", "127.0.0.1:8200", false))
	writeJSONFile(t, run.fixture.ESConfigPath, map[string]any{
		"http": map[string]any{"bind_address": "alice@127.0.0.1", "port": 8445},
	})
	summary, err := run.apply(t, "")
	if err == nil {
		t.Fatalf("apply passed: %+v", summary)
	}
	checks := nestedMap(t, summary, "post_apply_checks")
	for _, name := range []string{"es_health", "es_contract"} {
		if check := jsonMap(t, checks[name]); check["status"] != "fail" || check["summary"] != "the URL "+vaultHealthURLRule+", so curl was not run" {
			t.Fatalf("%s = %+v", name, check)
		}
	}
	if calls := run.curlCalls(t); len(calls) != 1 || calls[0][len(calls[0])-1] != "https://127.0.0.1:8200/v1/sys/health" {
		t.Fatalf("curl calls %q, want only the Vault health check", calls)
	}
}

// TestRemoteAlphaVaultServiceUserMigrationReadsHCLCommentsAndQuotedAddresses:
// the usual vault.hcl holds its https:// address in quotes. The comments of
// HCL ("#", "//" and "/* */") are skipped; the same characters inside quotes
// are part of the value.
func TestRemoteAlphaVaultServiceUserMigrationReadsHCLCommentsAndQuotedAddresses(t *testing.T) {
	t.Parallel()

	// The listener names another port than api_addr, so an api_addr that got
	// lost shows up as a check of the wrong address.
	run := newVaultHealthURLRun(t, "vault.hcl", func(fixture vaultServiceUserMigrationFixture) {
		config := strings.NewReplacer(
			"STORAGE", fixture.StorageDir, "LOG", filepath.Join(fixture.LogDir, "vault#1.log"), "TLS", fixture.TLSDir,
		).Replace(`# Vault config, "quoted once
// api_addr = "https://127.0.0.1:1"
/* api_addr = "https://127.0.0.1:2"
api_addr = "https://127.0.0.1:3" */
cluster_name = "/* one \" /* two"
rack = <<EOT
the one 19" wide
EOT
api_addr = "https://127.0.0.1:8200" # api_addr = "https://127.0.0.1:4"
ui = true /* the next setting
starts on this line */ log_file = "LOG" // audit = "x"

storage/* kind */"raft" {
  path = "STORAGE" // on the local disk
}

listener "tcp" {
  address = "127.0.0.1:8300"
  tls_cert_file = "TLS/vault-server-cert.pem" # server
  # tls_key_file = "TLS/old-key.pem"
  tls_key_file = "TLS/vault-server-key.pem"
  tls_client_ca_file = "TLS/vault-client-ca.pem"
}
`)
		if err := os.WriteFile(fixture.VaultConfigPath, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	})

	checked := run.checkOnly(t, "")
	if checked["overall_classification"] != "pass" {
		t.Fatalf("check-only blockers = %+v", checked["blockers"])
	}
	validation := nestedMap(t, checked, "validation")
	if got := nestedMap(t, validation, "storage_access")["path"]; got != run.fixture.StorageDir {
		t.Fatalf("storage path = %v", got)
	}
	if got, want := nestedMap(t, validation, "log_access")["path"], filepath.Join(run.fixture.LogDir, "vault#1.log"); got != want {
		t.Fatalf("log path = %v, want %s", got, want)
	}
	var tlsPaths []string
	for _, item := range nestedMap(t, validation, "tls_read_paths")["items"].([]any) {
		tlsPaths = append(tlsPaths, jsonMap(t, item)["path"].(string))
	}
	wantTLS := []string{
		filepath.Join(run.fixture.TLSDir, "vault-server-cert.pem"),
		filepath.Join(run.fixture.TLSDir, "vault-server-key.pem"),
		filepath.Join(run.fixture.TLSDir, "vault-client-ca.pem"),
	}
	if !slices.Equal(tlsPaths, wantTLS) {
		t.Fatalf("listener TLS paths = %q, want %q", tlsPaths, wantTLS)
	}

	summary, err := run.apply(t, "")
	if err != nil {
		t.Fatalf("apply failed: %v\n%+v", err, summary["post_apply_checks"])
	}
	health := jsonMap(t, nestedMap(t, summary, "post_apply_checks")["vault_health"])
	if health["status"] != "pass" || health["url"] != "https://127.0.0.1:8200/v1/sys/health" {
		t.Fatalf("vault_health = %+v", health)
	}
}
