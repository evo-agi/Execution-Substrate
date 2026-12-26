package app_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func rulesMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func rulesExpectRefusal(t *testing.T, label, output string, err error, want string) {
	t.Helper()
	t.Logf("%s: err=%v output=%q", label, err, output)
	if err == nil {
		t.Fatalf("%s was accepted: output=%s", label, output)
	}
	if !strings.Contains(output, want) {
		t.Fatalf("%s was refused for another reason; want %q: output=%s", label, want, output)
	}
}

func rulesExpectSuccess(t *testing.T, label, output string, err error, want string) {
	t.Helper()
	if err != nil || (want != "" && !strings.Contains(output, want)) {
		t.Fatalf("%s failed (err=%v want=%q): output=%s", label, err, want, output)
	}
}
func rulesWriteTLSConfig(t *testing.T, nomad map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "es.json")
	data, err := json.Marshal(map[string]any{"nomad": nomad})
	rulesMust(t, err)
	rulesMust(t, os.WriteFile(path, data, 0o600))
	return path
}

func rulesRunTLSIdentityInDir(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	tool := filepath.Join(executionPlatformRepoRoot(t), "scripts", "internal", "nomad_tls_identity.py")
	command := exec.Command("python3", append([]string{"-I", "-B", tool}, args...)...)
	command.Dir = dir
	command.Env = []string{"PATH=" + os.Getenv("PATH")}
	output, err := command.CombinedOutput()
	return string(output), err
}

func TestNomadTLSIdentityGivesAHandshakeEnoughTime(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if output, err := nomadTLSSetupFunctions(`nomad_tls_issue "$1"`, nil, dir); err != nil {
		t.Fatalf("issue material: %v: %s", err, output)
	}
	material, err := loadNomadTLSMaterial(dir)
	rulesMust(t, err)
	certificate, err := tls.LoadX509KeyPair(material.certFile, material.keyFile)
	rulesMust(t, err)
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			time.Sleep(2 * time.Second)
			return nil, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	tokenFile := filepath.Join(t.TempDir(), "unused-token")
	config := rulesWriteTLSConfig(t, material.esNomadConfigJSON(server.URL, tokenFile))
	output, err := runNomadTLSIdentity(t, "check", config, server.URL)
	rulesExpectSuccess(t, "slow handshake", output, err, "nomad tls: tls=1.3")
}

func TestNomadTLSIdentityChecksTheRemainingValidityBoundary(t *testing.T) {
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	tokenFile := filepath.Join(t.TempDir(), "unused-token")
	for _, test := range []struct {
		name, validDays string
		refused         bool
	}{
		{"14 issued days is below the renewal window", "14", true},
		{"15 issued days leaves the 14 day minimum", "15", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "tls")
			if output, err := nomadTLSSetupFunctions(`NOMAD_TLS_VALID_DAYS=$2; nomad_tls_issue "$1"`, nil, dir, test.validDays); err != nil {
				t.Fatalf("issue material: %v: %s", err, output)
			}
			material, err := loadNomadTLSMaterial(dir)
			rulesMust(t, err)
			server, err := material.startTLSServer(handler)
			rulesMust(t, err)
			t.Cleanup(server.Close)
			config := rulesWriteTLSConfig(t, material.esNomadConfigJSON(server.URL, tokenFile))
			output, err := runNomadTLSIdentity(t, "check", config, server.URL)
			if test.refused {
				rulesExpectRefusal(t, test.name, output, err, "rerun scripts/70_linux_setup.sh to issue a new one")
			} else {
				rulesExpectSuccess(t, test.name, output, err, "nomad tls: tls=1.3")
			}
		})
	}
}

func TestNomadTLSIdentityRefusesMalformedConfigAndAddress(t *testing.T) {
	var requests int
	server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests++
	}))
	tokenFile := filepath.Join(t.TempDir(), "unused-token")
	port := strings.TrimPrefix(server.URL, "https://127.0.0.1:")
	good := func() map[string]any {
		return material.esNomadConfigJSON(server.URL, tokenFile)
	}
	for _, test := range []struct {
		name, baseURL string
		change        func(map[string]any)
		want          string
	}{
		{
			"a server name that is not a string",
			"",
			func(c map[string]any) {
				c["server_name"] = 7
			},
			"must be the DNS name in Nomad's server certificate",
		},
		{"a base URL with a user name", "https://user@127.0.0.1:" + port, nil, "nomad.base_url must be https://<loopback IP>:<port>"},
		{"a base URL with a path", server.URL + "/other", nil, "nomad.base_url must be https://<loopback IP>:<port>"},
		{"a base URL with a query", server.URL + "?x=1", nil, "nomad.base_url must be https://<loopback IP>:<port>"},
		{"a base URL with a fragment", server.URL + "#frag", nil, "nomad.base_url must be https://<loopback IP>:<port>"},
		{"a base URL without a port", "https://127.0.0.1", nil, "nomad.base_url must be https://<loopback IP>:<port>"},
		{
			"missing base URL",
			"",
			func(c map[string]any) {
				delete(c, "base_url")
			},
			"nomad.base_url is missing",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, addr := good(), server.URL
			if test.baseURL != "" {
				config["base_url"], addr = test.baseURL, test.baseURL
			}
			if test.change != nil {
				test.change(config)
			}
			output, err := runNomadTLSIdentity(t, "check", rulesWriteTLSConfig(t, config), addr)
			rulesExpectRefusal(t, test.name, output, err, test.want)
		})
	}
	t.Run("relative CA path is refused", func(t *testing.T) {
		caData, err := os.ReadFile(material.caFile)
		rulesMust(t, err)
		caDir := t.TempDir()
		rulesMust(t, os.WriteFile(filepath.Join(caDir, "ca.pem"), caData, 0o644))
		config := good()
		config["root_ca_file"] = "ca.pem"
		output, err := rulesRunTLSIdentityInDir(t, caDir, "check", rulesWriteTLSConfig(t, config), server.URL)
		rulesExpectRefusal(t, "relative CA", output, err, "must be an absolute path")
	})
	config := good()
	config["base_url"] = server.URL + "/"
	output, err := runNomadTLSIdentity(t, "check", rulesWriteTLSConfig(t, config), server.URL+"/")
	rulesExpectSuccess(t, "trailing slash", output, err, "nomad tls: tls=1.3")
	t.Run("config cannot be read", func(t *testing.T) {
		output, err := runNomadTLSIdentity(t, "check", filepath.Join(t.TempDir(), "missing.json"), server.URL)
		rulesExpectRefusal(t, "missing config", output, err, "ES config could not be read")
	})
	t.Run("config top level is not an object", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "es.json")
		rulesMust(t, os.WriteFile(path, []byte("[]\n"), 0o600))
		output, err := runNomadTLSIdentity(t, "check", path, server.URL)
		rulesExpectRefusal(t, "top-level config", output, err, "no nomad block")
	})
	t.Run("nomad block is not an object", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "es.json")
		rulesMust(t, os.WriteFile(path, []byte(`{"nomad": []}`+"\n"), 0o600))
		output, err := runNomadTLSIdentity(t, "check", path, server.URL)
		rulesExpectRefusal(t, "nonobject nomad block", output, err, "no nomad block")
	})
	for _, test := range []struct {
		name string
		args []string
	}{
		{
			"extra arguments are a usage error",
			[]string{"check", rulesWriteTLSConfig(t, good()), server.URL, "extra"},
		},
		{"no arguments is a usage error", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, err := runNomadTLSIdentity(t, test.args...)
			rulesExpectRefusal(t, test.name, output, err, "usage: nomad_tls_identity.py check")
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 2 {
				t.Fatalf("%s exited with %v, want status 2: %s", test.name, err, output)
			}
		})
	}
	if requests != 0 {
		t.Fatalf("the malformed configurations sent %d HTTP request(s)", requests)
	}
}

type rulesACLCheckFixture struct {
	server, esTokenFile, observerTokenFile, managementFile string
	caFile, addr                                           string
	fake                                                   *fakeNomadForACLCheck
}

func rulesWriteACLTokenFiles(t *testing.T, dir string) (string, string, string) {
	t.Helper()
	esTokenFile, err := writeNomadTokenFileAt(dir, "es-token", testESNomadToken)
	rulesMust(t, err)
	observerTokenFile, err := writeNomadTokenFileAt(dir, "observer-token", testObserverNomadToken)
	rulesMust(t, err)
	managementFile := filepath.Join(filepath.Dir(esTokenFile), "management-token")
	rulesMust(t, os.WriteFile(managementFile, []byte(fakeACLManagementToken+"\n"), 0o600))
	return esTokenFile, observerTokenFile, managementFile
}

func newRulesACLCheckFixture(t *testing.T) *rulesACLCheckFixture {
	t.Helper()
	esTokenFile, observerTokenFile, managementFile := rulesWriteACLTokenFiles(t, t.TempDir())
	fake := &fakeNomadForACLCheck{}
	server, material := startNomadTLSStandIn(t, fake)
	return &rulesACLCheckFixture{server: server.URL, addr: server.URL, caFile: material.caFile,
		esTokenFile: esTokenFile, observerTokenFile: observerTokenFile, managementFile: managementFile, fake: fake}
}

func (f *rulesACLCheckFixture) run(t *testing.T, observer, management bool, extra ...string) (string, error) {
	t.Helper()
	args := []string{"check", "--addr", f.addr, "--ca-file", f.caFile, "--es-token-file", f.esTokenFile}
	if observer {
		args = append(args, "--observer-token-file", f.observerTokenFile)
	}
	if management {
		args = append(args, "--management-token-file", f.managementFile)
	}
	return runNomadACLTool(t, append(args, extra...)...)
}

func (f *rulesACLCheckFixture) runWithDeviation(
	t *testing.T,
	deviate func(http.ResponseWriter, *http.Request, string) bool,
	observer bool,
	management bool,
) (string, error) {
	f.fake.setDeviation(deviate)
	defer f.fake.setDeviation(nil)
	return f.run(t, observer, management)
}

func rulesAnswer(path, token string, status int, body any) func(http.ResponseWriter, *http.Request, string) bool {
	return func(w http.ResponseWriter, r *http.Request, got string) bool {
		if r.URL.Path != path || got != token {
			return false
		}
		w.WriteHeader(status)
		if body != nil {
			_ = json.NewEncoder(w).Encode(body)
		}
		return true
	}
}

func rulesRawAnswer(path, token string, status int, body string) func(http.ResponseWriter, *http.Request, string) bool {
	return func(w http.ResponseWriter, r *http.Request, got string) bool {
		if r.URL.Path != path || got != token {
			return false
		}
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
		return true
	}
}

func rulesPlanAnswer(token, namespace string, status int) func(http.ResponseWriter, *http.Request, string) bool {
	return func(w http.ResponseWriter, r *http.Request, got string) bool {
		if r.URL.Path != "/v1/job/es-acl-probe/plan" || r.Method != http.MethodPost || got != token || r.URL.Query().Get("namespace") != namespace {
			return false
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"Index":1}`))
		return true
	}
}

func rulesACLTokens(extra ...map[string]any) []map[string]any {
	return append([]map[string]any{
		{"AccessorID": "management", "Type": "management"},
		{"AccessorID": "es", "Type": "client", "Policies": []string{"es-submit-v1"}},
		{"AccessorID": "observer", "Type": "client", "Policies": []string{"es-observer-v1"}},
		{"AccessorID": "expired-management", "Type": "management", "ExpirationTime": "2020-01-01T00:00:00.123456789Z"},
		{"AccessorID": "expired-es", "Type": "client", "Policies": []string{"es-submit-v1"}, "ExpirationTime": "2020-01-01T00:00:00Z"},
	}, extra...)
}

func TestNomadACLToolCheckRefusesMalformedAnswers(t *testing.T) {
	f := newRulesACLCheckFixture(t)
	offsetExpiry := time.Now().UTC().Add(-time.Hour).In(time.FixedZone("plus", 5*3600)).Format("2006-01-02T15:04:05-07:00")
	for _, test := range []struct {
		name       string
		deviate    func(http.ResponseWriter, *http.Request, string) bool
		observer   bool
		management bool
		want       string
	}{
		{"a non-error status other than 200 on the policy list",
			rulesRawAnswer("/v1/acl/policies", fakeACLManagementToken, http.StatusNoContent, ""), true, true, "returned HTTP 204"},
		{"a policy list that is not JSON",
			rulesRawAnswer("/v1/acl/policies", fakeACLManagementToken, http.StatusOK, "not json"), true, true, "returned a body that is not JSON"},
		{
			"a response one byte over the size limit",
			rulesRawAnswer(
				"/v1/acl/policies",
				fakeACLManagementToken,
				http.StatusOK,
				"[]"+strings.Repeat(" ", (1<<20)-1),
			),
			true,
			true,
			"is too large",
		},
		{"a token list that is not a list",
			rulesAnswer("/v1/acl/tokens", fakeACLManagementToken, http.StatusOK, map[string]any{}), true, true, "did not return a list"},
		{"an anonymous-policy check answered with HTTP 403",
			rulesAnswer("/v1/acl/policy/anonymous", "", http.StatusForbidden, map[string]string{"error": "denied"}), true, true, "anonymous returned HTTP 403"},
		{
			"an error reading the observer policy with a management token",
			rulesAnswer(
				"/v1/acl/policy/es-observer-v1",
				fakeACLManagementToken,
				http.StatusInternalServerError,
				map[string]string{"error": "boom"},
			),
			false,
			true,
			"returned HTTP 500",
		},
		{"a non-JSON observer policy with a management token",
			rulesRawAnswer("/v1/acl/policy/es-observer-v1", fakeACLManagementToken, http.StatusOK, "not json"), false, true, "returned a body that is not JSON"},
		{"an observer policy missing while the observer token is checked",
			rulesRawAnswer("/v1/acl/policy/es-observer-v1", fakeACLManagementToken, http.StatusNotFound, ""), true, true, "es-observer-v1 policy's rules differ"},
		{"an auth-methods answer that is not a list",
			rulesAnswer("/v1/acl/auth-methods", fakeACLManagementToken, http.StatusOK, map[string]any{"methods": []any{}}), true, true, "did not return a list"},
		{
			"a policy list entry without a name",
			rulesAnswer(
				"/v1/acl/policies",
				fakeACLManagementToken,
				http.StatusOK,
				[]map[string]any{{"Name": nil}},
			),
			true,
			true,
			"policies returned an entry without a name",
		},
		{
			"a role list entry without an ID or name",
			rulesAnswer(
				"/v1/acl/roles",
				fakeACLManagementToken,
				http.StatusOK,
				[]map[string]any{{"ID": nil, "Name": "broken"}},
			),
			true,
			true,
			"roles returned an entry without an ID and a name",
		},
		{"an expired management token written with a +05:00 offset",
			rulesAnswer("/v1/acl/tokens", fakeACLManagementToken, http.StatusOK, rulesACLTokens(map[string]any{
				"AccessorID": "offset-management", "Type": "management", "ExpirationTime": offsetExpiry,
			})), true, true, "__ok__"},
		{"an expiration time with an impossible calendar date",
			rulesAnswer("/v1/acl/tokens", fakeACLManagementToken, http.StatusOK, rulesACLTokens(map[string]any{
				"AccessorID": "bad-date", "Type": "management", "ExpirationTime": "2020-13-01T00:00:00Z",
			})), true, true, "other management tokens (accessors bad-date)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, err := f.runWithDeviation(t, test.deviate, test.observer, test.management)
			if test.want == "__ok__" {
				rulesExpectSuccess(t, test.name, output, err, "no other grant holds capabilities there")
				return
			}
			rulesExpectRefusal(t, test.name, output, err, test.want)
		})
	}
	t.Run("observer policy may be absent without an observer token", func(t *testing.T) {
		deviate := rulesRawAnswer("/v1/acl/policy/es-observer-v1", fakeACLManagementToken, http.StatusNotFound, "")
		output, err := f.runWithDeviation(t, deviate, false, true)
		rulesExpectSuccess(t, "observer policy absent", output, err, "nomad acl: ok")
	})
}

func TestNomadACLToolCheckRequiresExactPlanAndNodeStatuses(t *testing.T) {
	f := newRulesACLCheckFixture(t)
	for _, test := range []struct {
		name    string
		deviate func(http.ResponseWriter, *http.Request, string) bool
		want    string
	}{
		{
			"a plan without a token answered with HTTP 500",
			rulesPlanAnswer("", "es-submit-v1", http.StatusInternalServerError),
			"a plan without a token in es-submit-v1 returned HTTP 500, want 403",
		},
		{
			"a plan with the ES token answered with HTTP 500",
			rulesPlanAnswer(testESNomadToken, "es-submit-v1", http.StatusInternalServerError),
			"a plan with the ES token in es-submit-v1 returned HTTP 500, want 200",
		},
		{
			"a plan with the ES token in default answered with HTTP 500",
			rulesPlanAnswer(testESNomadToken, "default", http.StatusInternalServerError),
			"a plan with the ES token in namespace default returned HTTP 500, want 403",
		},
		{
			"a node read with the ES token answered with HTTP 500",
			rulesAnswer("/v1/nodes", testESNomadToken, http.StatusInternalServerError, nil),
			"the ES token could read nodes (HTTP 500)",
		},
		{
			"a plan with the observer token answered with HTTP 500",
			rulesPlanAnswer(testObserverNomadToken, "es-submit-v1", http.StatusInternalServerError),
			"the observer token could plan jobs in es-submit-v1 (HTTP 500)",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			output, err := f.runWithDeviation(t, test.deviate, true, true)
			rulesExpectRefusal(t, test.name, output, err, test.want)
		})
	}
}

func TestNomadACLToolCheckDeletesAMalformedProbeToken(t *testing.T) {
	esTokenFile, observerTokenFile, managementFile := rulesWriteACLTokenFiles(t, t.TempDir())
	malformed := &fakeNomadForACLCheck{}
	created := map[string]bool{}
	deleted := 0
	server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/acl/token" &&
			r.Header.Get("X-Nomad-Token") == fakeACLManagementToken {
			created["probe"] = true
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/acl/token/") {
			accessor := strings.TrimPrefix(r.URL.Path, "/v1/acl/token/")
			if created[accessor] {
				deleted++
				delete(created, accessor)
			}
		}
		malformed.ServeHTTP(w, r)
	}))
	malformed.setDeviation(func(w http.ResponseWriter, r *http.Request, token string) bool {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/acl/token" || token != fakeACLManagementToken {
			return false
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"AccessorID": "probe"})
		return true
	})
	defer malformed.setDeviation(nil)
	output, err := runNomadACLTool(t, "check", "--addr", server.URL, "--ca-file", material.caFile,
		"--es-token-file", esTokenFile, "--observer-token-file", observerTokenFile, "--management-token-file", managementFile)
	rulesExpectRefusal(t, "probe token without a secret", output, err, "nomad did not return a usable probe token")
	if deleted == 0 {
		t.Fatal("the malformed probe token was not deleted")
	}
}

func TestNomadACLToolCheckProbeTokensAreShortLivedAndRemoved(t *testing.T) {
	esTokenFile, observerTokenFile, managementFile := rulesWriteACLTokenFiles(t, t.TempDir())
	fake := &fakeNomadForACLCheck{}
	var mu sync.Mutex
	liveProbes := map[string]bool{}
	var ttls []string
	created := 0
	deleted := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/acl/token" &&
			r.Header.Get("X-Nomad-Token") == fakeACLManagementToken {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var document struct {
				ExpirationTTL string `json:"ExpirationTTL"`
			}
			_ = json.Unmarshal(body, &document)
			mu.Lock()
			ttls = append(ttls, document.ExpirationTTL)
			liveProbes["probe"] = true
			created++
			mu.Unlock()
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/acl/token/") {
			accessor := strings.TrimPrefix(r.URL.Path, "/v1/acl/token/")
			mu.Lock()
			if liveProbes[accessor] {
				deleted++
				delete(liveProbes, accessor)
			}
			mu.Unlock()
		}
		fake.ServeHTTP(w, r)
	})
	server, material := startNomadTLSStandIn(t, handler)
	output, err := runNomadACLTool(t, "check", "--addr", server.URL, "--ca-file", material.caFile,
		"--es-token-file", esTokenFile, "--observer-token-file", observerTokenFile,
		"--management-token-file", managementFile)
	rulesExpectSuccess(t, "probe token TTL", output, err, "no other grant holds capabilities there")
	mu.Lock()
	createdCopy := created
	deletedCopy := deleted
	ttlCopy := append([]string(nil), ttls...)
	mu.Unlock()
	if createdCopy == 0 || deletedCopy != createdCopy {
		t.Fatalf("probe tokens: created=%d deleted existing=%d", createdCopy, deletedCopy)
	}
	for _, ttl := range ttlCopy {
		duration, parseErr := time.ParseDuration(ttl)
		if ttl == "" || parseErr != nil || duration <= 0 || duration > 5*time.Minute {
			t.Fatalf("a probe token TTL is %q, want a short positive TTL up to 5m: %v", ttl, parseErr)
		}
	}
}

func TestNomadACLToolRefusesUnsafeNomadAddresses(t *testing.T) {
	f := newRulesACLCheckFixture(t)
	port := strings.TrimPrefix(f.server, "https://127.0.0.1:")
	for _, addr := range []string{
		"https://127.0.0.1",
		"https://user@127.0.0.1:" + port,
		f.server + "/other",
		f.server + "?x=1",
		f.server + "#frag",
	} {
		t.Run(addr, func(t *testing.T) {
			f.addr = addr
			output, err := f.run(t, true, true)
			rulesExpectRefusal(t, addr, output, err, "nomad address must be https://127.0.0.1:<port> or https://[::1]:<port>")
		})
	}
	f.addr = f.server + "/"
	output, err := f.run(t, true, true)
	rulesExpectSuccess(t, "trailing slash", output, err, "nomad acl: ok")
	f.addr = f.server
	output, err = runNomadACLTool(t, "check", "--addr", f.addr, "--ca-file", f.caFile, "--es-token-file", f.esTokenFile, "--nomad-uid=-1")
	rulesExpectRefusal(t, "negative uid", output, err, "must be a non-negative integer")
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 2 {
		t.Fatalf("negative uid exited with %v, want status 2: %s", err, output)
	}
}

func TestNomadACLToolCheckTokenFileRules(t *testing.T) {
	f := newRulesACLCheckFixture(t)
	dir := filepath.Dir(f.esTokenFile)
	owner := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	writeToken := func(t *testing.T, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "es-token")
		rulesMust(t, os.WriteFile(path, []byte(content), 0o600))
		rulesMust(t, os.Chmod(path, mode))
		return path
	}
	linkedParent := func(t *testing.T) string {
		realDir := filepath.Join(t.TempDir(), "real")
		rulesMust(t, os.Mkdir(realDir, 0o700))
		rulesMust(t, os.WriteFile(filepath.Join(realDir, "es-token"), []byte(testESNomadToken+"\n"), 0o400))
		link := filepath.Join(t.TempDir(), "link")
		rulesMust(t, os.Symlink(realDir, link))
		return filepath.Join(link, "es-token")
	}
	openParent := func(t *testing.T, mode os.FileMode) string {
		parent := filepath.Join(t.TempDir(), "open")
		rulesMust(t, os.Mkdir(parent, 0o700))
		rulesMust(t, os.Chmod(parent, mode))
		path := filepath.Join(parent, "es-token")
		rulesMust(t, os.WriteFile(path, []byte(testESNomadToken+"\n"), 0o400))
		return path
	}
	linkedToken := func(t *testing.T) string {
		target := writeToken(t, testESNomadToken+"\n", 0o400)
		link := filepath.Join(t.TempDir(), "es-token")
		rulesMust(t, os.Symlink(target, link))
		return link
	}
	hardLinked := func(t *testing.T) string {
		path := writeToken(t, testESNomadToken+"\n", 0o400)
		rulesMust(t, os.Link(path, filepath.Join(filepath.Dir(path), "other-name")))
		return path
	}
	namedPipe := func(t *testing.T) string {
		path := filepath.Join(t.TempDir(), "es-token")
		rulesMust(t, syscall.Mkfifo(path, 0o600))
		rulesMust(t, os.Chmod(path, 0o600))
		go func() {
			writer, openErr := os.OpenFile(path, os.O_WRONLY, 0)
			if openErr == nil {
				_ = writer.Close()
			}
		}()
		return path
	}
	type row struct {
		name    string
		options func(t *testing.T) []string
		want    string
	}
	rows := []row{
		{"path starting with //", func(*testing.T) []string {
			return []string{"--es-token-file", "//" + strings.TrimPrefix(f.esTokenFile, "/")}
		}, "clean absolute path"},
		{
			"path with a dot segment",
			func(*testing.T) []string {
				return []string{"--es-token-file", dir + "/./es-token"}
			},
			"clean absolute path",
		},
		{"path directly in root", func(*testing.T) []string {
			return []string{"--es-token-file", "/es-acl-rules-token"}
		}, "must be a clean absolute path with a non-root parent directory"},
		{"path with a newline", func(t *testing.T) []string {
			path := filepath.Join(t.TempDir(), "es\ntoken")
			rulesMust(t, os.WriteFile(path, []byte(testESNomadToken+"\n"), 0o600))
			return []string{"--es-token-file", path}
		}, "must be a clean absolute path with a non-root parent directory"},
		{
			"parent directory is a symbolic link",
			func(t *testing.T) []string {
				return []string{"--es-token-file", linkedParent(t)}
			},
			"parent directory",
		},
		{
			"parent directory group-writable (mode 0770)",
			func(t *testing.T) []string {
				return []string{"--es-token-file", openParent(t, 0o770)}
			},
			"must not be writable by group or others",
		},
		{
			"parent directory writable by others (mode 0703)",
			func(t *testing.T) []string {
				return []string{"--es-token-file", openParent(t, 0o703)}
			},
			"must not be writable by group or others",
		},
		{
			"token file is a symbolic link to a good token file",
			func(t *testing.T) []string {
				return []string{"--es-token-file", linkedToken(t)}
			},
			"unavailable or is a symbolic link",
		},
		{
			"token file does not exist",
			func(t *testing.T) []string {
				return []string{"--es-token-file", filepath.Join(t.TempDir(), "missing-es-token")}
			},
			"does not exist",
		},
		{
			"root-owned parent directory is allowed for a missing token",
			func(t *testing.T) []string {
				path := filepath.Join("/usr", ".es-acl-rules-missing-token-"+strconv.Itoa(os.Getpid()))
				return []string{"--es-token-file", path}
			},
			"does not exist",
		},
		{
			"token file is a directory",
			func(t *testing.T) []string {
				path := filepath.Join(t.TempDir(), "es-token")
				rulesMust(t, os.Mkdir(path, 0o700))
				return []string{"--es-token-file", path}
			},
			"must be a regular file with one link",
		},
		{
			"token file is a named pipe and not a regular file",
			func(t *testing.T) []string {
				return []string{"--es-token-file", namedPipe(t)}
			},
			"must be a regular file with one link",
		},
		{"token owner has trailing text", func(*testing.T) []string {
			return []string{"--es-token-file", f.esTokenFile, "--es-token-owner", owner + ":extra"}
		}, "token owner must be <uid>:<gid>"},
		{
			"token file has a hard link",
			func(t *testing.T) []string {
				return []string{"--es-token-file", hardLinked(t)}
			},
			"must be a regular file with one link",
		},
		{"token file owned by another uid", func(*testing.T) []string {
			return []string{"--es-token-file", f.esTokenFile, "--es-token-owner", strconv.Itoa(os.Geteuid()+1) + ":" + strconv.Itoa(os.Getegid())}
		}, "owned by uid"},
		{"token file readable by the group", func(t *testing.T) []string {
			return []string{"--es-token-file", writeToken(t, testESNomadToken+"\n", 0o640)}
		}, "mode 0400 or 0600"},
		{"token file with an extra blank line", func(t *testing.T) []string {
			return []string{"--es-token-file", writeToken(t, testESNomadToken+"\n\n", 0o600)}
		}, "must hold exactly one Nomad token secret ID"},
		{"token file with leading text", func(t *testing.T) []string {
			return []string{"--es-token-file", writeToken(t, "x"+testESNomadToken+"\n", 0o600)}
		}, "must hold exactly one Nomad token secret ID"},
	}
	for _, test := range rows {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string{"check", "--addr", f.server, "--ca-file", f.caFile}, test.options(t)...)
			output, err := runNomadACLTool(t, args...)
			rulesExpectRefusal(t, test.name, output, err, test.want)
		})
	}
}

func TestNomadACLToolCheckRefusesATokenFolderOwnedByAnotherUser(t *testing.T) {
	if !continueTestAsRoot(t, "to own a token folder by another user") {
		return
	}
	f := newRulesACLCheckFixture(t)
	parent := filepath.Join(t.TempDir(), "other-owned")
	rulesMust(t, os.Mkdir(parent, 0o700))
	tokenFile := filepath.Join(parent, "es-token")
	rulesMust(t, os.WriteFile(tokenFile, []byte(testESNomadToken+"\n"), 0o400))
	rulesMust(t, os.Chown(parent, 12345, 12345))
	rulesMust(t, os.Chmod(parent, 0o700))
	output, err := runNomadACLTool(t, "check", "--addr", f.server, "--ca-file", f.caFile,
		"--es-token-file", tokenFile)
	rulesExpectRefusal(t, "folder owned by another user", output, err,
		"must belong to root or the current user")
}

func rulesWriteESConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "es.json")
	rulesMust(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}
func TestNomadACLToolPlacementRules(t *testing.T) {
	dir := t.TempDir()
	esTokenFile, err := writeNomadTokenFileAt(dir, "es-token", testESNomadToken)
	rulesMust(t, err)
	observerTokenFile, err := writeNomadTokenFileAt(dir, "observer-token", testObserverNomadToken)
	rulesMust(t, err)
	esConfig := rulesWriteESConfig(t, `{"nomad": {"base_url": "https://127.0.0.1:4646", "datacenter": "dc-test"}}`)
	material, err := issueNomadTLSMaterial(t.TempDir())
	rulesMust(t, err)
	run := func(t *testing.T, fake *fakeNomadForPlacement, config string, extra ...string) (string, error) {
		t.Helper()
		server, err := material.startTLSServer(fake)
		rulesMust(t, err)
		defer server.Close()
		args := append([]string{"placement", "--addr", server.URL, "--ca-file", material.caFile,
			"--es-token-file", esTokenFile, "--observer-token-file", observerTokenFile, "--es-config", config}, extra...)
		return runNomadACLTool(t, args...)
	}
	now := time.Now().Unix()
	healthy := func(int) map[string]any {
		return placementNodeDetail(now, true, "bridge", "host")
	}
	downStub := placementNodeStub("eligible")
	downStub["Status"] = "down"
	startedAt := now - 5
	place := func(count int) map[string]any {
		return map[string]any{"Annotations": map[string]any{"DesiredTGUpdates": map[string]any{"probe": map[string]any{"Place": count}}}}
	}
	for _, test := range []struct {
		name, config, extra, want string
		fake                      *fakeNomadForPlacement
		ok                        bool
	}{
		{"a node that is not ready does not place", "", "", "node-a=down/eligible",
			&fakeNomadForPlacement{nodes: []map[string]any{downStub}, detail: healthy, plan: placementPlanPlaced}, false},
		{"a node updated exactly at fresh_after counts", "", "--fresh-after",
			"nomad placement: ok",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")},
				detail: func(int) map[string]any {
					return placementNodeDetail(startedAt, true, "bridge", "host")
				},
				plan: placementPlanPlaced,
			},
			true,
		},
		{"a truthy non-boolean Docker health does not count", "", "", "node-a=docker-unhealthy",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")},
				detail: func(int) map[string]any {
					doc := placementNodeDetail(now, true, "bridge", "host")
					doc["Drivers"].(map[string]any)["docker"].(map[string]any)["Healthy"] = "true"
					return doc
				}, plan: placementPlanPlaced}, false},
		{"a non-bridge network mode is not a host network", "", "", "node-a=no-host-network",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")},
				detail: func(int) map[string]any {
					return placementNodeDetail(now, true, "public")
				},
				plan: placementPlanPlaced,
			},
			false,
		},
		{"a plan that places zero allocations fails", "", "", "network_mode none: would place 0 of 1",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")}, detail: healthy,
				plan: func(string) map[string]any {
					return place(0)
				},
			},
			false,
		},
		{"a failed plan with no NodesAvailable reports the datacenter", "", "", "no node in datacenter dc-test",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")}, detail: healthy,
				plan: func(string) map[string]any {
					result := place(1)
					result["FailedTGAllocs"] = map[string]any{
						"probe": map[string]any{
							"NodesEvaluated":     1,
							"ConstraintFiltered": map[string]any{"missing network": 1},
						},
					}
					return result
				}}, false},
		{"a null nomad block is refused", `{"nomad": null}`, "", "names no valid nomad.datacenter",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")}, detail: healthy, plan: placementPlanPlaced}, false},
		{"an oversized ES config is refused", `{"nomad": {"datacenter": "dc-test"}}` + strings.Repeat(" ", (1<<20)+100), "", "is too large",
			&fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")}, detail: healthy, plan: placementPlanPlaced}, false},
		{
			"a datacenter name one character over the limit is refused",
			`{"nomad": {"datacenter": "` + strings.Repeat("d", 129) + `"}}`,
			"",
			"names no valid nomad.datacenter",
			&fakeNomadForPlacement{
				nodes:  []map[string]any{placementNodeStub("eligible")},
				detail: healthy,
				plan:   placementPlanPlaced,
			},
			false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := esConfig
			if test.config != "" {
				config = rulesWriteESConfig(t, test.config)
			}
			extra := []string{"--wait-seconds", "0"}
			if test.extra == "--fresh-after" {
				extra = append(extra, "--fresh-after", strconv.FormatInt(startedAt, 10))
			}
			output, err := run(t, test.fake, config, extra...)
			if test.ok {
				rulesExpectSuccess(t, test.name, output, err, test.want)
				return
			}
			rulesExpectRefusal(t, test.name, output, err, test.want)
			if len(test.fake.plans) != 0 && strings.Contains(test.name, "not ready") {
				t.Fatalf("placement planned on a node that is not ready: %d plans", len(test.fake.plans))
			}
		})
	}
	t.Run("an ES config that is a directory is refused", func(t *testing.T) {
		config := filepath.Join(t.TempDir(), "es.json")
		rulesMust(t, os.Mkdir(config, 0o700))
		fake := &fakeNomadForPlacement{
			nodes:  []map[string]any{placementNodeStub("eligible")},
			detail: healthy,
			plan:   placementPlanPlaced,
		}
		output, err := run(t, fake, config, "--wait-seconds", "0")
		rulesExpectRefusal(t, "config directory", output, err, "is not a regular file")
		if fake.requests != 0 {
			t.Fatalf("an ES config directory reached Nomad %d time(s)", fake.requests)
		}
	})
	for _, flag := range []string{"--es-token-owner", "--observer-token-owner"} {
		t.Run("an owner mismatch is refused before any request "+flag, func(t *testing.T) {
			fake := &fakeNomadForPlacement{nodes: []map[string]any{placementNodeStub("eligible")}, detail: healthy, plan: placementPlanPlaced}
			owner := strconv.Itoa(os.Geteuid()+1) + ":" + strconv.Itoa(os.Getegid())
			output, err := run(t, fake, esConfig, "--wait-seconds", "0", flag, owner)
			rulesExpectRefusal(t, flag, output, err, "owned by uid")
			if fake.requests != 0 {
				t.Fatalf("an owner mismatch reached Nomad %d time(s)", fake.requests)
			}
		})
	}
}

type rulesProvisionRequest struct {
	Method, Path, Token string
	Body                map[string]any
}

type rulesProvisionNomad struct {
	mu               sync.Mutex
	tokens           map[string]map[string]any
	requests         []rulesProvisionRequest
	nextID           int
	leaderBody       any
	anonymousStatus  int
	anonymousBody    any
	bootstrap        func(string) (int, any)
	createToken      func(map[string]any) (int, any)
	policies         []map[string]any
	grantPolicy      string
	grantProbeSecret string
}

func newRulesProvisionNomad() *rulesProvisionNomad {
	return &rulesProvisionNomad{tokens: map[string]map[string]any{}}
}

func (f *rulesProvisionNomad) snapshotRequests() []rulesProvisionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rulesProvisionRequest(nil), f.requests...)
}

func (f *rulesProvisionNomad) respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func (f *rulesProvisionNomad) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	token := r.Header.Get("X-Nomad-Token")
	f.requests = append(f.requests, rulesProvisionRequest{r.Method, r.URL.Path, token, body})
	ok := http.StatusOK
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/status/leader":
		value := f.leaderBody
		if value == nil {
			value = "127.0.0.1:4647"
		}
		f.respond(w, ok, value)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/acl/bootstrap":
		secret, _ := body["BootstrapSecret"].(string)
		if f.bootstrap != nil {
			status, response := f.bootstrap(secret)
			f.respond(w, status, response)
			return
		}
		f.tokens[secret] = map[string]any{"AccessorID": "management", "SecretID": secret, "Type": "management", "Name": "management"}
		f.respond(w, ok, map[string]any{"SecretID": secret, "Type": "management"})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/acl/token/self":
		doc, found := f.tokens[token]
		if token == "" {
			doc, found = map[string]any{"AccessorID": "anonymous", "Type": "client"}, true
		}
		if found {
			f.respond(w, ok, doc)
		} else {
			f.respond(w, http.StatusForbidden, nil)
		}
	case r.Method == http.MethodGet && r.URL.Path == "/v1/acl/policy/anonymous":
		status := f.anonymousStatus
		if status == 0 {
			status = http.StatusNotFound
		}
		f.respond(w, status, f.anonymousBody)
	case (r.Method == http.MethodPost || r.Method == http.MethodPut) &&
		(strings.HasPrefix(r.URL.Path, "/v1/namespace/") || strings.HasPrefix(r.URL.Path, "/v1/acl/policy/")):
		f.respond(w, ok, map[string]any{})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/acl/policies":
		list := []map[string]any{}
		if f.policies != nil {
			list = f.policies
		}
		f.respond(w, ok, list)
	case r.Method == http.MethodGet && (r.URL.Path == "/v1/acl/roles" || r.URL.Path == "/v1/acl/auth-methods"):
		f.respond(w, ok, []any{})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/acl/tokens":
		list := []map[string]any{}
		for _, doc := range f.tokens {
			list = append(list, doc)
		}
		f.respond(w, ok, list)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/acl/token":
		if f.createToken != nil {
			status, response := f.createToken(body)
			f.respond(w, status, response)
			return
		}
		f.nextID++
		secret := newRandomNomadToken()
		doc := map[string]any{"AccessorID": "accessor-" + strconv.Itoa(f.nextID), "SecretID": secret}
		for key, value := range body {
			doc[key] = value
		}
		f.tokens[secret] = doc
		if f.grantPolicy != "" {
			policies, isPolicies := body["Policies"].([]any)
			if isPolicies {
				for _, policy := range policies {
					if policy == f.grantPolicy {
						f.grantProbeSecret = secret
					}
				}
			}
		}
		f.respond(w, ok, doc)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/acl/token/"):
		accessor := strings.TrimPrefix(r.URL.Path, "/v1/acl/token/")
		for secret, doc := range f.tokens {
			if doc["AccessorID"] == accessor {
				delete(f.tokens, secret)
			}
		}
		f.respond(w, ok, true)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/namespace/"):
		if f.grantProbeSecret != "" && token == f.grantProbeSecret {
			f.respond(w, ok, map[string]any{"Name": nomadACLNamespace})
		} else {
			f.respond(w, http.StatusForbidden, nil)
		}
	default:
		f.respond(w, http.StatusForbidden, nil)
	}
}

type rulesProvisionServer struct {
	addr, caFile string
	mu           sync.RWMutex
	current      *rulesProvisionNomad
}

func startRulesProvisionServer(t *testing.T) *rulesProvisionServer {
	t.Helper()
	holder := &rulesProvisionServer{}
	server, material := startNomadTLSStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		holder.mu.RLock()
		fake := holder.current
		holder.mu.RUnlock()
		fake.ServeHTTP(w, r)
	}))
	holder.addr, holder.caFile = server.URL, material.caFile
	return holder
}

func (s *rulesProvisionServer) provision(t *testing.T, fake *rulesProvisionNomad, managementFile, esTokenFile string, extra ...string) (string, error) {
	t.Helper()
	s.mu.Lock()
	s.current = fake
	s.mu.Unlock()
	owner := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	args := append([]string{"provision", "--addr", s.addr, "--ca-file", s.caFile,
		"--management-token-file", managementFile, "--es-token-file", esTokenFile, "--es-token-owner", owner}, extra...)
	return runNomadACLTool(t, args...)
}

func rulesProvisionCase(t *testing.T) (string, string, *rulesProvisionNomad) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "nomad-acl")
	rulesMust(t, os.Mkdir(dir, 0o700))
	return filepath.Join(dir, "management-token"), filepath.Join(dir, "es-token"), newRulesProvisionNomad()
}

func rulesDirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	rulesMust(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestNomadACLToolProvisionWritesTokensWithCustody(t *testing.T) {
	server := startRulesProvisionServer(t)
	managementFile, esTokenFile, fake := rulesProvisionCase(t)
	output, err := server.provision(t, fake, managementFile, esTokenFile)
	rulesExpectSuccess(t, "fresh provision", output, err, "nomad acl: provisioned namespace")
	for path, wantMode := range map[string]os.FileMode{managementFile: 0o600, esTokenFile: 0o400} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != wantMode || !info.Mode().IsRegular() {
			t.Fatalf("%s has info %v err %v, want regular %v", path, info, err, wantMode)
		}
	}
	names := strings.Join(rulesDirEntries(t, filepath.Dir(managementFile)), ",")
	if len(rulesDirEntries(t, filepath.Dir(managementFile))) != 2 || !strings.Contains(names, "management-token") || !strings.Contains(names, "es-token") {
		t.Fatalf("provision left unexpected files beside the tokens: %v", names)
	}
	management, _ := os.ReadFile(managementFile)
	esToken, _ := os.ReadFile(esTokenFile)
	for _, secret := range []string{strings.TrimSpace(string(management)), strings.TrimSpace(string(esToken))} {
		if secret == "" || strings.Contains(output, secret) {
			t.Fatalf("provision printed a token secret or wrote an empty secret: output=%s", output)
		}
	}
}

func TestNomadACLToolProvisionRefusesALongManagementTokenFileName(t *testing.T) {
	server := startRulesProvisionServer(t)
	dir := filepath.Join(t.TempDir(), "nomad-acl")
	rulesMust(t, os.Mkdir(dir, 0o700))
	managementFile := filepath.Join(dir, strings.Repeat("m", 240))
	esTokenFile := filepath.Join(dir, "es-token")
	fake := newRulesProvisionNomad()
	output, err := server.provision(t, fake, managementFile, esTokenFile)
	rulesExpectRefusal(t, "long management token file name", output, err, "could not write")
	requests := fake.snapshotRequests()
	for _, request := range requests {
		if request.Method != http.MethodGet {
			t.Fatalf("provision sent %s %s after refusing to write the management token file",
				request.Method, request.Path)
		}
	}
	names := rulesDirEntries(t, dir)
	if len(names) != 0 {
		t.Fatalf("refused provision left files in the token folder: %v", names)
	}
}

func TestNomadACLToolProvisionChecksBootstrapAndTokenAnswers(t *testing.T) {
	server := startRulesProvisionServer(t)
	t.Run("a 200 bootstrap answer whose secret is not a management token is refused", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		fake.bootstrap = func(secret string) (int, any) {
			fake.tokens[secret] = map[string]any{"AccessorID": "bootstrap", "SecretID": secret, "Type": "client", "Policies": []string{}}
			return http.StatusOK, map[string]any{"SecretID": secret, "Type": "management"}
		}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "client token from bootstrap", output, err, "does not hold a working Nomad management token")
		_, statErr := os.Lstat(esTokenFile)
		if !os.IsNotExist(statErr) {
			t.Fatalf("refused provision wrote the ES token file: %v", statErr)
		}
	})
	t.Run("already bootstrapped in mixed case removes the new management file", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		existedAtBootstrap := false
		fake.bootstrap = func(string) (int, any) {
			_, statErr := os.Lstat(managementFile)
			existedAtBootstrap = statErr == nil
			return http.StatusBadRequest, map[string]string{"error": "Bootstrap already done"}
		}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "mixed case bootstrap done", output, err, "already bootstrapped by someone else")
		if !existedAtBootstrap {
			t.Fatal("the management token file was not written before bootstrap")
		}
		_, statErr := os.Lstat(managementFile)
		if !os.IsNotExist(statErr) {
			t.Fatalf("refused provision left its management token file: %v", statErr)
		}
	})
	t.Run("a server error carrying the bootstrap-done text keeps the management file", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		existedAtBootstrap := false
		keptSecret := ""
		fake.bootstrap = func(string) (int, any) {
			data, readErr := os.ReadFile(managementFile)
			existedAtBootstrap = readErr == nil && strings.TrimSpace(string(data)) != ""
			keptSecret = strings.TrimSpace(string(data))
			return http.StatusInternalServerError, map[string]string{"error": "bootstrap already done"}
		}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "500 bootstrap done text", output, err, "returned HTTP 500")
		if !existedAtBootstrap {
			t.Fatal("the management token file was not written before bootstrap")
		}
		data, readErr := os.ReadFile(managementFile)
		if readErr != nil || strings.TrimSpace(string(data)) != keptSecret {
			t.Fatalf("provision changed or removed the management token file after HTTP 500: %v", readErr)
		}
	})
	t.Run("a 400 for another reason keeps the management file and quotes the answer", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		existedAtBootstrap := false
		var before []byte
		fake.bootstrap = func(string) (int, any) {
			data, readErr := os.ReadFile(managementFile)
			existedAtBootstrap = readErr == nil
			before = data
			return http.StatusBadRequest, map[string]string{"error": "invalid acl token"}
		}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		want := "nomad acl: refused: nomad ACL bootstrap returned HTTP 400: " +
			`{"error":"invalid acl token"}; the management token was kept in the ` +
			"management token file, so a rerun can finish or reuse it\n"
		t.Logf("400 invalid acl token: err=%v output=%q", err, output)
		if err == nil || output != want {
			t.Fatalf("invalid acl token 400 was not refused as quoted: err=%v output=%q want=%q",
				err, output, want)
		}
		if !existedAtBootstrap {
			t.Fatal("the management token file was not written before bootstrap")
		}
		after, readErr := os.ReadFile(managementFile)
		if readErr != nil || !bytes.Equal(after, before) {
			t.Fatalf("provision changed or removed the management token file after HTTP 400: %v",
				readErr)
		}
	})
	t.Run("a created token answer without an accessor is refused", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		secret := newRandomNomadToken()
		fake.createToken = func(map[string]any) (int, any) {
			return http.StatusOK, map[string]any{"SecretID": secret, "Type": "client"}
		}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "created token without accessor", output, err, "nomad did not return a usable token")
		_, statErr := os.Lstat(esTokenFile)
		if !os.IsNotExist(statErr) {
			t.Fatalf("refused provision wrote the ES token file: %v", statErr)
		}
	})
	for _, test := range []struct {
		name   string
		fields map[string]any
	}{
		{"another name", map[string]any{"Name": "other-name", "Type": "client", "Policies": []string{"es-submit-v1"}}},
		{"an expiration", map[string]any{"Name": "es-submit-v1", "Type": "client", "Policies": []string{"es-submit-v1"}, "ExpirationTime": "2999-01-01T00:00:00Z"}},
	} {
		t.Run("existing ES token with "+test.name+" is replaced", func(t *testing.T) {
			managementFile, esTokenFile, fake := rulesProvisionCase(t)
			managementSecret, staleSecret := newRandomNomadToken(), newRandomNomadToken()
			rulesMust(t, os.WriteFile(managementFile, []byte(managementSecret+"\n"), 0o600))
			rulesMust(t, os.WriteFile(esTokenFile, []byte(staleSecret+"\n"), 0o400))
			fake.tokens[managementSecret] = map[string]any{
				"AccessorID": "management",
				"SecretID":   managementSecret,
				"Type":       "management",
				"Name":       "management-token",
				"Policies":   []string{},
			}
			doc := map[string]any{"AccessorID": "stale-accessor", "SecretID": staleSecret}
			for key, value := range test.fields {
				doc[key] = value
			}
			fake.tokens[staleSecret] = doc
			output, err := server.provision(t, fake, managementFile, esTokenFile)
			rulesExpectSuccess(t, test.name, output, err, "wrote a new es-submit-v1 token")
			if readNomadTokenFile(t, esTokenFile) == staleSecret {
				t.Fatalf("provision kept an existing ES token with %s", test.name)
			}
		})
	}
	t.Run("a management token in the ES token file is replaced", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		secret := newRandomNomadToken()
		rulesMust(t, os.WriteFile(managementFile, []byte(secret+"\n"), 0o600))
		rulesMust(t, os.WriteFile(esTokenFile, []byte(secret+"\n"), 0o400))
		fake.tokens[secret] = map[string]any{
			"AccessorID": "management",
			"SecretID":   secret,
			"Type":       "management",
			"Name":       "es-submit-v1",
			"Policies":   []string{"es-submit-v1"},
		}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectSuccess(t, "management token in ES file", output, err, "wrote a new es-submit-v1 token")
		if readNomadTokenFile(t, esTokenFile) == secret {
			t.Fatal("provision kept the management token as the ES client token")
		}
	})
}

func TestNomadACLToolProvisionRefusesUnsafeStatesSafely(t *testing.T) {
	server := startRulesProvisionServer(t)
	owner := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	t.Run("relative token path is refused before any request", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		output, err := server.provision(t, fake, filepath.Base(managementFile), esTokenFile)
		rulesExpectRefusal(t, "relative path", output, err, "must be a clean absolute path")
		requests := fake.snapshotRequests()
		if len(requests) != 0 {
			t.Fatalf("a relative token path sent requests to Nomad: %v", requests)
		}
	})
	t.Run("observer owner without observer token file is refused before any request", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		output, err := server.provision(t, fake, managementFile, esTokenFile, "--observer-token-owner", owner)
		rulesExpectRefusal(t, "observer owner without file", output, err, "needs --observer-token-file")
		requests := fake.snapshotRequests()
		if len(requests) != 0 {
			t.Fatalf("observer owner without file sent requests to Nomad: %v", requests)
		}
	})
	t.Run("duplicate token file paths are refused before any request", func(t *testing.T) {
		managementFile, _, fake := rulesProvisionCase(t)
		output, err := server.provision(t, fake, managementFile, managementFile)
		rulesExpectRefusal(t, "duplicate token paths", output, err, "must be different files")
		if len(fake.snapshotRequests()) != 0 {
			t.Fatalf("duplicate token paths sent requests to Nomad: %v", fake.snapshotRequests())
		}
		_, statErr := os.Lstat(managementFile)
		if !os.IsNotExist(statErr) {
			t.Fatalf("duplicate token paths wrote %s: %v", managementFile, statErr)
		}
	})
	t.Run("anonymous policy is refused before namespace or policy writes", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		fake.anonymousStatus, fake.anonymousBody = http.StatusOK, map[string]any{"Name": "anonymous"}
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "anonymous policy", output, err, "has an `anonymous` ACL policy")
		for _, request := range fake.snapshotRequests() {
			if request.Method == http.MethodPost && (strings.HasPrefix(request.Path, "/v1/namespace/") || strings.HasPrefix(request.Path, "/v1/acl/policy/")) {
				t.Fatalf("provision wrote %s %s before refusing the anonymous policy", request.Method, request.Path)
			}
		}
	})
	t.Run("another grant is refused before the ES token is created", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		fake.policies = []map[string]any{{"Name": "es-submit-v1"}, {"Name": "wider"}}
		fake.grantPolicy = "wider"
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "unsafe grant", output, err, "other ACL grants hold capabilities in es-submit-v1 (policy wider)")
		for _, request := range fake.snapshotRequests() {
			if request.Method == http.MethodPost && request.Path == "/v1/acl/token" && request.Body["Name"] == "es-submit-v1" {
				t.Fatalf("provision created the ES token before refusing the unsafe grant: %v", request.Body)
			}
		}
		_, statErr := os.Lstat(esTokenFile)
		if !os.IsNotExist(statErr) {
			t.Fatalf("refused provision wrote the ES token file: %v", statErr)
		}
	})
	t.Run("a token file that cannot be put in place leaves no temporary file", func(t *testing.T) {
		managementFile, esTokenFile, fake := rulesProvisionCase(t)
		rulesMust(t, os.Mkdir(esTokenFile, 0o700))
		output, err := server.provision(t, fake, managementFile, esTokenFile)
		rulesExpectRefusal(t, "folder in the place of the ES token file", output, err, "could not write ES token file")
		// The temporary file held a working ES token.
		got := strings.Join(rulesDirEntries(t, filepath.Dir(esTokenFile)), " ")
		if want := filepath.Base(esTokenFile) + " " + filepath.Base(managementFile); got != want {
			t.Fatalf("the failed write left %q in the token folder, want %q", got, want)
		}
	})
	if os.Geteuid() != 0 {
		for _, test := range []struct {
			name, owner string
		}{
			{
				"a non-root uid mismatch is refused and leaves no temporary file",
				strconv.Itoa(os.Geteuid()+1) + ":" + strconv.Itoa(os.Getegid()),
			},
			{
				"a non-root gid mismatch is refused and leaves no temporary file",
				strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid()+1),
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				managementFile, esTokenFile, fake := rulesProvisionCase(t)
				output, err := server.provision(t, fake, managementFile, esTokenFile,
					"--es-token-owner", test.owner)
				rulesExpectRefusal(t, test.name, output, err, "only root can write ES token file")
				_, statErr := os.Lstat(esTokenFile)
				if !os.IsNotExist(statErr) {
					t.Fatalf("refused provision wrote the ES token file: %v", statErr)
				}
				names := rulesDirEntries(t, filepath.Dir(managementFile))
				if len(names) != 1 || names[0] != "management-token" {
					t.Fatalf("refused provision left files behind: %v", names)
				}
			})
		}
	}
}

func TestNomadACLToolProvisionRefusesAWhitespaceLeader(t *testing.T) {
	server := startRulesProvisionServer(t)
	managementFile, esTokenFile, fake := rulesProvisionCase(t)
	fake.leaderBody = "   "
	output, err := server.provision(t, fake, managementFile, esTokenFile, "--leader-wait-seconds", "0")
	rulesExpectRefusal(t, "whitespace leader", output, err, "has no leader after 0s")
	for _, request := range fake.snapshotRequests() {
		if request.Path != "/v1/status/leader" {
			t.Fatalf("provision sent %s %s after a whitespace leader answer", request.Method, request.Path)
		}
	}
}
