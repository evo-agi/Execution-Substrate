package scripts_test

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	remoteAlphaDefaultProofReadPath           = "proof-secrets/data/runtime-identity-vault-login"
	remoteAlphaDefaultProofRuntimeSecretPath  = "proof-secrets/data/codex-runtime-profile"
	remoteAlphaDefaultProofRuntimeSecretField = "api_key"
	remoteAlphaDefaultProofRuntimeSecretValue = "proof-runtime-placeholder-token"
)

type fakeVaultServer struct {
	t                     *testing.T
	expectedJWT           string
	clientToken           string
	loginFail             bool
	loginStatus           int
	loginResponse         map[string]any
	loginRawBody          string
	healthStatus          int
	healthPayload         map[string]any
	healthRawBody         string
	proofPath             string
	proofResponse         map[string]any
	runtimeSecretPath     string
	runtimeSecretField    string
	runtimeSecretResponse map[string]any
	lookupCalls           int
	revokeCalls           int
	lookupFail            bool
	revokeFail            bool
}

func (f *fakeVaultServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.t.Helper()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/health":
		status := f.healthStatus
		if status == 0 {
			status = http.StatusOK
		}
		if f.healthRawBody != "" {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(f.healthRawBody))
			return
		}
		payload := f.healthPayload
		if payload == nil {
			payload = map[string]any{"initialized": true, "sealed": false, "storage_type": "file"}
		}
		writeJSON(w, status, payload)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/jwt/login":
		defer r.Body.Close()
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			f.t.Fatalf("decode login request: %v", err)
		}
		if got := strings.TrimSpace(fmt.Sprint(payload["role"])); got != "service_execution" {
			f.t.Fatalf("unexpected login role %q", got)
		}
		if got := strings.TrimSpace(fmt.Sprint(payload["jwt"])); got != f.expectedJWT {
			f.t.Fatalf("unexpected login jwt %q", got)
		}
		if f.loginFail {
			status := f.loginStatus
			if status == 0 {
				status = http.StatusForbidden
			}
			if f.loginRawBody != "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(f.loginRawBody))
				return
			}
			payload := f.loginResponse
			if payload == nil {
				payload = map[string]any{"errors": []string{"permission denied"}}
			}
			writeJSON(w, status, payload)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"auth": map[string]any{
				"client_token":   f.clientToken,
				"lease_duration": 300,
				"policies": []string{
					"default",
					"runtime-identity-proof",
				},
			},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/token/lookup-self":
		if got := r.Header.Get("X-Vault-Token"); got != f.clientToken {
			f.t.Fatalf("unexpected lookup token %q", got)
		}
		f.lookupCalls++
		if f.lookupFail {
			writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"policies": []string{"default", "runtime-identity-proof"},
				"ttl":      300,
			},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/token/revoke-self":
		if got := r.Header.Get("X-Vault-Token"); got != f.clientToken {
			f.t.Fatalf("unexpected revoke token %q", got)
		}
		f.revokeCalls++
		if f.revokeFail {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"revoke failed"}})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && f.proofPath != "" && r.URL.Path == "/v1/"+strings.TrimPrefix(f.proofPath, "/"):
		if got := r.Header.Get("X-Vault-Token"); got != f.clientToken {
			f.t.Fatalf("unexpected proof token %q", got)
		}
		if f.proofResponse != nil {
			writeJSON(w, http.StatusOK, f.proofResponse)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"proof": "ok",
			},
		})
	case r.Method == http.MethodGet && f.runtimeSecretPath != "" && r.URL.Path == "/v1/"+strings.TrimPrefix(f.runtimeSecretPath, "/"):
		if got := r.Header.Get("X-Vault-Token"); got != f.clientToken {
			f.t.Fatalf("unexpected runtime secret token %q", got)
		}
		if f.runtimeSecretResponse != nil {
			writeJSON(w, http.StatusOK, f.runtimeSecretResponse)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					f.runtimeSecretField: remoteAlphaDefaultProofRuntimeSecretValue,
				},
			},
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"not found"}})
	}
}

func writeJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		panic(err)
	}
}

func encodeJWTPart(t *testing.T, payload map[string]any) string {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal jwt payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func buildJWT(t *testing.T, subject string, audience []string) string {
	t.Helper()
	return buildJWTWithIssuer(t, subject, audience, "spiffe://execution.internal")
}

func buildJWTWithIssuer(t *testing.T, subject string, audience []string, issuer string) string {
	t.Helper()
	header := encodeJWTPart(t, map[string]any{
		"alg": "none",
		"typ": "JWT",
	})
	claims := encodeJWTPart(t, map[string]any{
		"sub": subject,
		"aud": audience,
		"iss": issuer,
	})
	return header + "." + claims + ".signature"
}

func writeExecutable(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func startFakeVault(t *testing.T, jwt string, loginFail bool, proofPath string, runtimeSecretPath string, runtimeSecretField string) (*httptest.Server, *fakeVaultServer, string) {
	t.Helper()

	state := &fakeVaultServer{
		t:                  t,
		expectedJWT:        jwt,
		clientToken:        "client-token-1234567890",
		loginFail:          loginFail,
		proofPath:          proofPath,
		runtimeSecretPath:  runtimeSecretPath,
		runtimeSecretField: runtimeSecretField,
	}
	server := httptest.NewTLSServer(state)
	t.Cleanup(server.Close)

	cert := server.Certificate()
	if cert == nil {
		t.Fatal("test server certificate was nil")
	}
	return server, state, encodeCertificatePEM(t, cert)
}

func startFakeVaultWithLoginFailure(t *testing.T, jwt string, status int, payload map[string]any, rawBody string) (*httptest.Server, *fakeVaultServer, string) {
	t.Helper()

	server, state, caBundlePEM := startFakeVault(
		t,
		jwt,
		true,
		"",
		remoteAlphaDefaultProofRuntimeSecretPath,
		remoteAlphaDefaultProofRuntimeSecretField,
	)
	state.loginStatus = status
	state.loginResponse = payload
	state.loginRawBody = rawBody
	return server, state, caBundlePEM
}

func encodeCertificatePEM(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
		t.Fatalf("encode certificate: %v", err)
	}
	return buf.String()
}

func writeWorkloadZoneConfig(t *testing.T, path, address, authMount, authRole, audience, caBundlePEM string) {
	t.Helper()
	payload := map[string]any{
		"vault_config": map[string]any{
			"address":       address,
			"auth_mount":    authMount,
			"auth_role":     authRole,
			"jwt_audience":  audience,
			"ca_bundle_pem": caBundlePEM,
		},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func setupFakeCommands(t *testing.T, dir, jwt string) {
	t.Helper()
	setupFakeCommandsWithBundle(t, dir, jwt, "spiffe://execution.internal")
}

func setupFakeCommandsWithBundle(t *testing.T, dir, jwt string, bundleOutput string) {
	t.Helper()

	writeExecutable(t, dir, "hostname", "#!/bin/sh\necho m75q-test\n")
	writeExecutable(t, dir, "id", `#!/bin/sh
if [ "$1" = "-u" ]; then
  echo 0
  exit 0
fi
if [ "$1" = "-nG" ] && [ "$2" = "ds" ]; then
  echo "ds adm wheel"
  exit 0
fi
exec /usr/bin/id "$@"
`)
	writeExecutable(t, dir, "systemctl", `#!/bin/sh
case "$1:$3" in
  is-active:vault|is-active:spire-agent|is-active:spire-server|is-enabled:vault|is-enabled:spire-agent|is-enabled:spire-server)
    exit 0
    ;;
esac
exit 1
`)
	writeExecutable(t, dir, "spire-agent", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "healthcheck" ]; then
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "fetch" ] && [ "$3" = "jwt" ]; then
  printf 'token: %s\n' %q
  exit 0
fi
exit 1
`, jwt, jwt))
	writeExecutable(t, dir, "spire-server", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "healthcheck" ]; then
  exit 0
fi
if [ "$1" = "bundle" ] && [ "$2" = "show" ]; then
  printf '%%s\n' %q
  exit 0
fi
if [ "$1" = "entry" ] && [ "$2" = "show" ]; then
  cat <<'EOF'
Entry ID         : test-entry
SPIFFE ID        : spiffe://execution.internal/workload
Selector         : unix:uid:0
Selector         : unix:gid:0
EOF
  exit 0
fi
exit 1
`, bundleOutput))
	writeExecutable(t, dir, "ss", `#!/bin/sh
cat <<'EOF'
LISTEN 0 128 172.17.0.1:8200 0.0.0.0:*
EOF
`)
}

func runSourcedHelper(t *testing.T, env []string, shellBody string) ([]byte, error) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_vault_workload_auth_check.sh")
	script := fmt.Sprintf("set -euo pipefail\nsource %q\n%s\n", helperPath, shellBody)
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	return cmd.CombinedOutput()
}

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return payload
}

func jsonMap(t *testing.T, value any) map[string]any {
	t.Helper()
	payload, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected map, got %T", value)
	}
	return payload
}

func jsonStringSlice(t *testing.T, value any) []string {
	t.Helper()
	values, ok := value.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T", value)
	}
	result := make([]string, 0, len(values))
	for _, item := range values {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("expected string slice entry, got %T", item)
		}
		result = append(result, text)
	}
	return result
}

func envWithPath(fakeBin string, extra ...string) []string {
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	values["PATH"] = fakeBin + string(os.PathListSeparator) + values["PATH"]
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

func runWorkloadAuthCheckForFakeVault(t *testing.T, jwt string, serverURL string, caBundlePEM string) (map[string]any, string, []byte, error) {
	t.Helper()
	return runWorkloadAuthCheckForFakeVaultWithBundle(t, jwt, serverURL, caBundlePEM, "spiffe://execution.internal")
}

func runWorkloadAuthCheckForFakeVaultWithBundle(t *testing.T, jwt string, serverURL string, caBundlePEM string, bundleOutput string) (map[string]any, string, []byte, error) {
	t.Helper()

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	setupFakeCommandsWithBundle(t, fakeBin, jwt, bundleOutput)

	configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
	summaryPath := filepath.Join(tmpDir, "vault-workload-auth-summary.json")
	writeWorkloadZoneConfig(t, configPath, serverURL, "jwt", "service_execution", "vault", caBundlePEM)

	output, err := runSourcedHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_VAULT_ADDRESS="+serverURL,
		"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
	), "remote_alpha_vault_workload_auth_check_main")
	if _, statErr := os.Stat(summaryPath); statErr != nil {
		return nil, "", output, err
	}

	return readJSONFile(t, summaryPath), mustRead(t, summaryPath), output, err
}

func TestRemoteAlphaVaultWorkloadAuthCheckPassWritesSafeSummary(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, caBundlePEM := startFakeVault(
		t,
		jwt,
		false,
		remoteAlphaDefaultProofReadPath,
		remoteAlphaDefaultProofRuntimeSecretPath,
		remoteAlphaDefaultProofRuntimeSecretField,
	)

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	setupFakeCommands(t, fakeBin, jwt)

	configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
	summaryPath := filepath.Join(tmpDir, "vault-workload-auth-summary.json")
	writeWorkloadZoneConfig(t, configPath, server.URL, "jwt", "service_execution", "vault", caBundlePEM)

	output, err := runSourcedHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_VAULT_ADDRESS="+server.URL,
		"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
	), "remote_alpha_vault_workload_auth_check_main")
	if err != nil {
		t.Fatalf("check failed: %v\n%s", err, output)
	}

	summary := readJSONFile(t, summaryPath)
	summaryText := mustRead(t, summaryPath)

	if got := summary["schema_version"]; got != "execution-substrate.remote-alpha.vault-workload-auth-summary.v1" {
		t.Fatalf("unexpected schema version %v", got)
	}
	if got := summary["vault_workload_auth_smoke"]; got != "pass" {
		t.Fatalf("unexpected smoke result %v", got)
	}

	vault := jsonMap(t, summary["vault"])
	if got := vault["address"]; got != server.URL {
		t.Fatalf("unexpected vault address %v", got)
	}
	if got := vault["auth_mount"]; got != "jwt" {
		t.Fatalf("unexpected auth mount %v", got)
	}
	if got := vault["role"]; got != "service_execution" {
		t.Fatalf("unexpected role %v", got)
	}
	if got := vault["audience"]; got != "vault" {
		t.Fatalf("unexpected audience %v", got)
	}
	if got := vault["initialized"]; got != true {
		t.Fatalf("unexpected initialized %v", got)
	}
	if got := vault["sealed"]; got != false {
		t.Fatalf("unexpected sealed %v", got)
	}
	if got := vault["storage"]; got != "file" {
		t.Fatalf("unexpected storage %v", got)
	}
	policies := jsonStringSlice(t, vault["policy_names"])
	if len(policies) != 2 || policies[1] != "runtime-identity-proof" {
		t.Fatalf("unexpected policies %v", policies)
	}

	spire := jsonMap(t, summary["spire"])
	if got := spire["trust_domain"]; got != "execution.internal" {
		t.Fatalf("unexpected trust domain %v", got)
	}

	workload := jsonMap(t, summary["workload"])
	if got := workload["spiffe_id"]; got != "spiffe://execution.internal/workload" {
		t.Fatalf("unexpected workload spiffe id %v", got)
	}
	selectors := jsonStringSlice(t, workload["registration_selector_scope"])
	if len(selectors) != 2 || selectors[0] != "unix:gid:0" || selectors[1] != "unix:uid:0" {
		t.Fatalf("unexpected selector scope %v", selectors)
	}
	if got := workload["registration_alpha_only"]; got != true {
		t.Fatalf("unexpected alpha-only marker %v", got)
	}

	authSmoke := jsonMap(t, summary["auth_smoke"])
	for field, want := range map[string]any{
		"jwt_fetch":                  "pass",
		"vault_login":                "pass",
		"token_lookup":               "pass",
		"proof_read":                 "pass",
		"proof_runtime_secret":       "pass",
		"token_revoked":              "pass",
		"jwt_audience_verified":      true,
		"jwt_subject_verified":       true,
		"jwt_issuer_verified":        true,
		"jwt_issuer_expected_source": "repo_bound_issuer_from_trust_domain",
		"jwt_issuer_expected_class":  "spiffe_trust_domain",
		"jwt_issuer_actual_class":    "matches_expected",
	} {
		if got := authSmoke[field]; got != want {
			t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
		}
	}
	requirements := jsonMap(t, summary["auth_smoke_requirements"])
	for field, want := range map[string]any{
		"token_lookup_required":         true,
		"proof_read_required":           true,
		"proof_runtime_secret_required": true,
		"token_revoked_required":        true,
		"proof_read_path":               remoteAlphaDefaultProofReadPath,
		"proof_runtime_secret_path":     remoteAlphaDefaultProofRuntimeSecretPath,
		"proof_runtime_secret_field":    remoteAlphaDefaultProofRuntimeSecretField,
	} {
		if got := requirements[field]; got != want {
			t.Fatalf("unexpected auth smoke requirement %s=%v want %v", field, got, want)
		}
	}
	proofRuntimeSecret := jsonMap(t, summary["proof_runtime_secret"])
	for field, want := range map[string]any{
		"status":         "pass",
		"path":           remoteAlphaDefaultProofRuntimeSecretPath,
		"field":          remoteAlphaDefaultProofRuntimeSecretField,
		"field_present":  true,
		"field_nonempty": true,
		"field_shape":    "string",
	} {
		if got := proofRuntimeSecret[field]; got != want {
			t.Fatalf("unexpected proof runtime secret %s=%v want %v", field, got, want)
		}
	}

	reachability := jsonMap(t, summary["reachability"])
	if got := reachability["host_vault_health"]; got != "pass" {
		t.Fatalf("unexpected host reachability %v", got)
	}
	if got := reachability["docker_bridge_vault_health"]; got != "not_exercised" {
		t.Fatalf("unexpected docker reachability %v", got)
	}

	config := jsonMap(t, summary["workload_zone_config"])
	if got := config["validation_result"]; got != "pass" {
		t.Fatalf("unexpected config validation %v", got)
	}
	if got := config["address"]; got != server.URL {
		t.Fatalf("unexpected config address %v", got)
	}
	if got := config["ca_bundle_present"]; got != true {
		t.Fatalf("unexpected ca bundle presence %v", got)
	}
	if digest := fmt.Sprint(config["digest"]); !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("unexpected config digest %q", digest)
	}

	security := jsonMap(t, summary["security"])
	for field, want := range map[string]any{
		"ds_not_in_docker_group":            true,
		"passwordless_sudo_for_ds":          false,
		"raw_spire_socket_access_ds":        false,
		"raw_spire_socket_access_uid_10000": false,
	} {
		if got := security[field]; got != want {
			t.Fatalf("unexpected security %s=%v want %v", field, got, want)
		}
	}

	redaction := jsonMap(t, summary["redaction"])
	for field := range redaction {
		if got := redaction[field]; got != false {
			t.Fatalf("unexpected redaction %s=%v", field, got)
		}
	}

	readiness := jsonMap(t, summary["readiness_not_claimed"])
	for field, want := range map[string]string{
		"runtime_profile_ready":        "not_claimed",
		"submit_ready":                 "not_claimed",
		"es_services_healthy":          "not_claimed",
		"producer_contract_compatible": "not_claimed",
		"retained_result_fetch":        "not_claimed",
	} {
		if got := readiness[field]; got != want {
			t.Fatalf("unexpected readiness %s=%v want %v", field, got, want)
		}
	}

	if strings.Contains(summaryText, jwt) {
		t.Fatal("summary unexpectedly contained jwt material")
	}
	if strings.Contains(summaryText, state.clientToken) {
		t.Fatal("summary unexpectedly contained client token material")
	}
	if strings.Contains(summaryText, remoteAlphaDefaultProofRuntimeSecretValue) {
		t.Fatal("summary unexpectedly contained runtime secret material")
	}
	if strings.Contains(summaryText, "-----BEGIN CERTIFICATE-----") {
		t.Fatal("summary unexpectedly contained certificate material")
	}
	if state.lookupCalls != 1 {
		t.Fatalf("expected one lookup call, got %d", state.lookupCalls)
	}
	if state.revokeCalls != 1 {
		t.Fatalf("expected one revoke call, got %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckSummaryRemainsC4EvidenceProjectionOnly(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, _, caBundlePEM := startFakeVault(
		t,
		jwt,
		false,
		remoteAlphaDefaultProofReadPath,
		remoteAlphaDefaultProofRuntimeSecretPath,
		remoteAlphaDefaultProofRuntimeSecretField,
	)

	summary, summaryText, output, err := runWorkloadAuthCheckForFakeVault(t, jwt, server.URL, caBundlePEM)
	if err != nil {
		t.Fatalf("check failed: %v\n%s", err, output)
	}

	forbiddenKeys := []string{
		"vault_token",
		"client_token",
		"root_token",
		"unseal_key",
		"jwt_svid",
		"x509_svid",
		"private_key",
		"api_key",
		"proof_secret",
		"secret_payload",
		"lease_id",
		"lease_duration",
		"raw_spire_socket",
		"runtime_profile_ready_authority",
		"submit_ready_authority",
		"producer_contract_authority",
	}
	for _, key := range forbiddenKeys {
		if strings.Contains(summaryText, `"`+key+`":`) {
			t.Fatalf("C4 workload-auth summary must not expose authority or secret-bearing key %q", key)
		}
	}

	readiness := jsonMap(t, summary["readiness_not_claimed"])
	for _, field := range []string{
		"runtime_profile_ready",
		"submit_ready",
		"es_services_healthy",
		"producer_contract_compatible",
		"retained_result_fetch",
	} {
		if got := readiness[field]; got != "not_claimed" {
			t.Fatalf("C4 workload-auth summary must keep %s as not_claimed, got %v", field, got)
		}
	}
	redaction := jsonMap(t, summary["redaction"])
	for _, field := range []string{
		"jwt_persisted",
		"vault_client_token_persisted",
		"root_token_persisted",
		"secret_payload_persisted",
	} {
		if got := redaction[field]; got != false {
			t.Fatalf("C4 workload-auth summary must keep redaction.%s=false, got %v", field, got)
		}
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckWritesSafeFailureSummaryOnVaultLoginFailure(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, caBundlePEM := startFakeVault(
		t,
		jwt,
		true,
		"",
		remoteAlphaDefaultProofRuntimeSecretPath,
		remoteAlphaDefaultProofRuntimeSecretField,
	)

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	setupFakeCommands(t, fakeBin, jwt)

	configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
	summaryPath := filepath.Join(tmpDir, "vault-workload-auth-summary.json")
	writeWorkloadZoneConfig(t, configPath, server.URL, "jwt", "service_execution", "vault", caBundlePEM)

	output, err := runSourcedHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_VAULT_ADDRESS="+server.URL,
		"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
	), "remote_alpha_vault_workload_auth_check_main")
	if err == nil {
		t.Fatalf("expected login failure, got success\n%s", output)
	}
	if _, statErr := os.Stat(summaryPath); statErr != nil {
		t.Fatalf("expected failure summary to be written: %v\n%s", statErr, output)
	}

	summary := readJSONFile(t, summaryPath)
	summaryText := mustRead(t, summaryPath)

	if got := summary["vault_workload_auth_smoke"]; got != "fail" {
		t.Fatalf("unexpected smoke result %v", got)
	}
	authSmoke := jsonMap(t, summary["auth_smoke"])
	for field, want := range map[string]any{
		"jwt_fetch":                      "pass",
		"vault_login":                    "fail",
		"token_lookup":                   "not_exercised",
		"proof_read":                     "not_exercised",
		"proof_runtime_secret":           "not_exercised",
		"token_revoked":                  "not_exercised",
		"jwt_audience_verified":          true,
		"jwt_subject_verified":           true,
		"jwt_issuer_verified":            true,
		"jwt_issuer_expected_source":     "repo_bound_issuer_from_trust_domain",
		"jwt_issuer_expected_class":      "spiffe_trust_domain",
		"jwt_issuer_actual_class":        "matches_expected",
		"vault_login_failure_phase":      "vault_login",
		"vault_login_failure_class":      "permission_denied",
		"vault_login_http_status":        float64(http.StatusForbidden),
		"vault_login_error_count":        float64(1),
		"vault_login_error_class":        "permission_denied",
		"vault_login_raw_error_recorded": false,
	} {
		if got := authSmoke[field]; got != want {
			t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
		}
	}
	requirements := jsonMap(t, summary["auth_smoke_requirements"])
	if got := requirements["proof_read_path"]; got != remoteAlphaDefaultProofReadPath {
		t.Fatalf("unexpected proof read path %v", got)
	}
	if got := requirements["proof_runtime_secret_path"]; got != remoteAlphaDefaultProofRuntimeSecretPath {
		t.Fatalf("unexpected proof runtime secret path %v", got)
	}
	if got := requirements["proof_runtime_secret_field"]; got != remoteAlphaDefaultProofRuntimeSecretField {
		t.Fatalf("unexpected proof runtime secret field %v", got)
	}

	if strings.Contains(summaryText, jwt) {
		t.Fatal("summary unexpectedly contained jwt material")
	}
	if strings.Contains(summaryText, state.clientToken) {
		t.Fatal("summary unexpectedly contained client token material")
	}
	if strings.Contains(summaryText, "permission denied") {
		t.Fatal("summary unexpectedly contained raw Vault login error text")
	}
	if state.lookupCalls != 0 {
		t.Fatalf("unexpected lookup calls %d", state.lookupCalls)
	}
	if state.revokeCalls != 0 {
		t.Fatalf("unexpected revoke calls %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckClassifiesVaultLoginHTTPFailures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		status     int
		payload    map[string]any
		wantClass  string
		wantHint   string
		rawSnippet string
	}{
		{
			name:       "400 invalid audience",
			status:     http.StatusBadRequest,
			payload:    map[string]any{"errors": []string{"audience claim does not match bound audience"}},
			wantClass:  "invalid_audience",
			rawSnippet: "audience claim does not match bound audience",
		},
		{
			name:       "403 permission denied",
			status:     http.StatusForbidden,
			payload:    map[string]any{"errors": []string{"permission denied"}},
			wantClass:  "permission_denied",
			rawSnippet: "permission denied",
		},
		{
			name:       "400 invalid issuer or validation key",
			status:     http.StatusBadRequest,
			payload:    map[string]any{"errors": []string{"error validating token: invalid issuer or validation key"}},
			wantClass:  "invalid_issuer_or_validation_key",
			wantHint:   "validation_key_mismatch_or_rotation",
			rawSnippet: "error validating token: invalid issuer or validation key",
		},
		{
			name:       "500 vault api error",
			status:     http.StatusInternalServerError,
			payload:    map[string]any{"errors": []string{"internal server error"}},
			wantClass:  "vault_api_error",
			rawSnippet: "internal server error",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
			server, state, caBundlePEM := startFakeVaultWithLoginFailure(t, jwt, tc.status, tc.payload, "")

			summary, summaryText, output, err := runWorkloadAuthCheckForFakeVault(t, jwt, server.URL, caBundlePEM)
			if err == nil {
				t.Fatalf("expected login failure, got success\n%s", output)
			}
			if got := summary["vault_workload_auth_smoke"]; got != "fail" {
				t.Fatalf("unexpected smoke result %v", got)
			}

			authSmoke := jsonMap(t, summary["auth_smoke"])
			for field, want := range map[string]any{
				"jwt_fetch":                      "pass",
				"jwt_audience_verified":          true,
				"jwt_subject_verified":           true,
				"jwt_issuer_verified":            true,
				"jwt_issuer_expected_source":     "repo_bound_issuer_from_trust_domain",
				"jwt_issuer_expected_class":      "spiffe_trust_domain",
				"jwt_issuer_actual_class":        "matches_expected",
				"vault_login":                    "fail",
				"vault_login_failure_phase":      "vault_login",
				"vault_login_failure_class":      tc.wantClass,
				"vault_login_http_status":        float64(tc.status),
				"vault_login_error_count":        float64(1),
				"vault_login_error_class":        tc.wantClass,
				"vault_login_raw_error_recorded": false,
				"token_lookup":                   "not_exercised",
				"proof_read":                     "not_exercised",
				"proof_runtime_secret":           "not_exercised",
				"token_revoked":                  "not_exercised",
			} {
				if got := authSmoke[field]; got != want {
					t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
				}
			}
			if tc.wantHint != "" {
				if got := authSmoke["vault_login_failure_alignment_hint"]; got != tc.wantHint {
					t.Fatalf("unexpected vault login failure alignment hint %v want %v", got, tc.wantHint)
				}
			}

			if strings.Contains(summaryText, jwt) {
				t.Fatal("summary unexpectedly contained jwt material")
			}
			if strings.Contains(summaryText, state.clientToken) {
				t.Fatal("summary unexpectedly contained client token material")
			}
			if strings.Contains(summaryText, tc.rawSnippet) {
				t.Fatalf("summary unexpectedly contained raw Vault login error text %q", tc.rawSnippet)
			}
			if state.lookupCalls != 0 {
				t.Fatalf("unexpected lookup calls %d", state.lookupCalls)
			}
			if state.revokeCalls != 0 {
				t.Fatalf("unexpected revoke calls %d", state.revokeCalls)
			}
		})
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckRecordsSafeIssuerMismatchHint(t *testing.T) {
	t.Parallel()

	jwt := buildJWTWithIssuer(t, "spiffe://execution.internal/workload", []string{"vault"}, "https://issuer.example.invalid")
	server, state, caBundlePEM := startFakeVaultWithLoginFailure(t, jwt, http.StatusBadRequest, map[string]any{
		"errors": []string{"invalid issuer or validation key"},
	}, "")

	summary, summaryText, output, err := runWorkloadAuthCheckForFakeVault(t, jwt, server.URL, caBundlePEM)
	if err == nil {
		t.Fatalf("expected issuer mismatch login failure, got success\n%s", output)
	}

	authSmoke := jsonMap(t, summary["auth_smoke"])
	for field, want := range map[string]any{
		"jwt_fetch":                          "pass",
		"jwt_audience_verified":              true,
		"jwt_subject_verified":               true,
		"jwt_issuer_verified":                false,
		"jwt_issuer_expected_source":         "repo_bound_issuer_from_trust_domain",
		"jwt_issuer_expected_class":          "spiffe_trust_domain",
		"jwt_issuer_actual_class":            "https_url",
		"vault_login":                        "fail",
		"vault_login_failure_class":          "invalid_issuer_or_validation_key",
		"vault_login_failure_alignment_hint": "issuer_mismatch",
		"vault_login_raw_error_recorded":     false,
		"token_lookup":                       "not_exercised",
		"proof_read":                         "not_exercised",
		"proof_runtime_secret":               "not_exercised",
		"token_revoked":                      "not_exercised",
	} {
		if got := authSmoke[field]; got != want {
			t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
		}
	}

	for _, forbidden := range []string{
		jwt,
		"issuer.example.invalid",
		"invalid issuer or validation key",
		state.clientToken,
	} {
		if strings.Contains(summaryText, forbidden) {
			t.Fatalf("summary unexpectedly contained raw issuer/JWT/Vault material %q", forbidden)
		}
	}
	if state.lookupCalls != 0 {
		t.Fatalf("unexpected lookup calls %d", state.lookupCalls)
	}
	if state.revokeCalls != 0 {
		t.Fatalf("unexpected revoke calls %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckDerivesIssuerFromBundleTrustDomainMap(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, caBundlePEM := startFakeVaultWithLoginFailure(t, jwt, http.StatusBadRequest, map[string]any{
		"errors": []string{"error validating token: invalid issuer or validation key"},
	}, "")
	bundleOutput := `{"trust_domains":{"execution.internal":{"keys":[{"kty":"RSA","use":"jwt-svid"}]}}}`

	summary, summaryText, output, err := runWorkloadAuthCheckForFakeVaultWithBundle(t, jwt, server.URL, caBundlePEM, bundleOutput)
	if err == nil {
		t.Fatalf("expected validation-key login failure, got success\n%s", output)
	}

	spire := jsonMap(t, summary["spire"])
	if got := spire["trust_domain"]; got != "execution.internal" {
		t.Fatalf("unexpected trust domain %v", got)
	}

	authSmoke := jsonMap(t, summary["auth_smoke"])
	for field, want := range map[string]any{
		"jwt_fetch":                          "pass",
		"jwt_audience_verified":              true,
		"jwt_subject_verified":               true,
		"jwt_issuer_verified":                true,
		"jwt_issuer_expected_source":         "repo_bound_issuer_from_trust_domain",
		"jwt_issuer_expected_class":          "spiffe_trust_domain",
		"jwt_issuer_actual_class":            "matches_expected",
		"vault_login":                        "fail",
		"vault_login_failure_class":          "invalid_issuer_or_validation_key",
		"vault_login_failure_alignment_hint": "validation_key_mismatch_or_rotation",
		"vault_login_raw_error_recorded":     false,
		"token_lookup":                       "not_exercised",
		"proof_read":                         "not_exercised",
		"proof_runtime_secret":               "not_exercised",
		"token_revoked":                      "not_exercised",
	} {
		if got := authSmoke[field]; got != want {
			t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
		}
	}

	for _, forbidden := range []string{
		jwt,
		bundleOutput,
		"error validating token: invalid issuer or validation key",
		state.clientToken,
	} {
		if strings.Contains(summaryText, forbidden) {
			t.Fatalf("summary unexpectedly contained raw JWT/bundle/Vault material %q", forbidden)
		}
	}
	if state.lookupCalls != 0 {
		t.Fatalf("unexpected lookup calls %d", state.lookupCalls)
	}
	if state.revokeCalls != 0 {
		t.Fatalf("unexpected revoke calls %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckClassifiesMissingLoginTokenAsInvalidResponse(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	rawMarker := "raw-login-response-marker-missing-client-token"
	server, state, caBundlePEM := startFakeVaultWithLoginFailure(t, jwt, http.StatusOK, map[string]any{
		"auth": map[string]any{
			"lease_duration": 300,
			"policies":       []string{"default"},
		},
		"debug": rawMarker,
	}, "")

	summary, summaryText, output, err := runWorkloadAuthCheckForFakeVault(t, jwt, server.URL, caBundlePEM)
	if err == nil {
		t.Fatalf("expected missing client token failure, got success\n%s", output)
	}

	authSmoke := jsonMap(t, summary["auth_smoke"])
	for field, want := range map[string]any{
		"vault_login":                    "fail",
		"vault_login_failure_phase":      "vault_login",
		"vault_login_failure_class":      "invalid_response",
		"vault_login_http_status":        float64(http.StatusOK),
		"vault_login_error_count":        float64(0),
		"vault_login_error_class":        "invalid_response",
		"vault_login_raw_error_recorded": false,
		"token_lookup":                   "not_exercised",
		"proof_read":                     "not_exercised",
		"proof_runtime_secret":           "not_exercised",
		"token_revoked":                  "not_exercised",
	} {
		if got := authSmoke[field]; got != want {
			t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
		}
	}

	if strings.Contains(summaryText, rawMarker) {
		t.Fatal("summary unexpectedly contained raw Vault login response body")
	}
	if strings.Contains(summaryText, jwt) {
		t.Fatal("summary unexpectedly contained jwt material")
	}
	if strings.Contains(summaryText, state.clientToken) {
		t.Fatal("summary unexpectedly contained client token material")
	}
	if state.lookupCalls != 0 {
		t.Fatalf("unexpected lookup calls %d", state.lookupCalls)
	}
	if state.revokeCalls != 0 {
		t.Fatalf("unexpected revoke calls %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckDoesNotPersistSecretLikeLoginErrors(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	vaultToken := "hvs.secretmaterial123456"
	rootToken := "root-token-secret-value"
	proofSecret := remoteAlphaDefaultProofRuntimeSecretValue
	apiKey := "sk-live-secret-api-key-123456"
	privateKey := "-----BEGIN PRIVATE KEY-----"
	rawHeader := "X-Vault-Token: " + vaultToken
	authHeader := "Authorization: Bearer " + vaultToken
	rawMarker := "raw-login-response-marker-secret-bearing"
	rawError := strings.Join([]string{
		"role rejected",
		rawMarker,
		jwt,
		vaultToken,
		rootToken,
		proofSecret,
		apiKey,
		privateKey,
		rawHeader,
		authHeader,
	}, " ")

	server, state, caBundlePEM := startFakeVaultWithLoginFailure(t, jwt, http.StatusBadRequest, map[string]any{
		"errors": []string{rawError},
	}, "")

	summary, summaryText, output, err := runWorkloadAuthCheckForFakeVault(t, jwt, server.URL, caBundlePEM)
	if err == nil {
		t.Fatalf("expected secret-bearing login error failure, got success\n%s", output)
	}

	authSmoke := jsonMap(t, summary["auth_smoke"])
	for field, want := range map[string]any{
		"vault_login":                    "fail",
		"vault_login_failure_phase":      "vault_login",
		"vault_login_failure_class":      "role_missing_or_rejected",
		"vault_login_http_status":        float64(http.StatusBadRequest),
		"vault_login_error_count":        float64(1),
		"vault_login_error_class":        "role_missing_or_rejected",
		"vault_login_raw_error_recorded": false,
		"token_lookup":                   "not_exercised",
		"proof_read":                     "not_exercised",
		"proof_runtime_secret":           "not_exercised",
		"token_revoked":                  "not_exercised",
	} {
		if got := authSmoke[field]; got != want {
			t.Fatalf("unexpected auth smoke %s=%v want %v", field, got, want)
		}
	}

	for _, forbidden := range []string{
		jwt,
		vaultToken,
		rootToken,
		proofSecret,
		apiKey,
		privateKey,
		rawHeader,
		authHeader,
		rawMarker,
		rawError,
	} {
		if strings.Contains(summaryText, forbidden) {
			t.Fatalf("summary unexpectedly contained secret or raw login material %q", forbidden)
		}
	}
	if state.lookupCalls != 0 {
		t.Fatalf("unexpected lookup calls %d", state.lookupCalls)
	}
	if state.revokeCalls != 0 {
		t.Fatalf("unexpected revoke calls %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckSourceKeepsLoginFailureTriageRedacted(t *testing.T) {
	t.Parallel()

	source := mustRead(t, "scripts/internal/remote_alpha_vault_workload_auth_check.sh")
	for _, required := range []string{
		"SAFE_CLASSES",
		"error_count",
		"failure_class",
		"raw_error_recorded",
		"vault_login_raw_error_recorded",
		"remote_alpha_vault_validate_summary_file",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("workload-auth check source missing redaction/classification guard %q", required)
		}
	}
	for _, forbidden := range []string{
		"VAULT_TOKEN=",
		"ROOT_TOKEN",
		"Authorization",
		"raw_headers",
		"Traceback",
		".out",
		"tee ",
		"script ",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("workload-auth check source unexpectedly contains forbidden logging/env/report surface %q", forbidden)
		}
	}
}

func TestRemoteAlphaVaultValidateSummaryRejectsSecretLikeMaterial(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	summaryPath := filepath.Join(tmpDir, "summary.json")
	secretSummary := `{"schema_version":"execution-substrate.remote-alpha.vault-workload-auth-summary.v1","bad":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGVjdXRpb24uaW50ZXJuYWwvd29ya2xvYWQifQ.signature","token":"hvs.secretmaterial123456"}`
	if err := os.WriteFile(summaryPath, []byte(secretSummary), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}

	output, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_vault_validate_summary_file %q", summaryPath))
	if err == nil {
		t.Fatalf("expected validator to fail for secret-like material")
	}
	if !strings.Contains(string(output), "summary contains secret-like material") {
		t.Fatalf("unexpected validator output %q", output)
	}
}

func TestRemoteAlphaVaultValidateWorkloadZoneConfigRejectsMismatchedAudience(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
	writeWorkloadZoneConfig(t, configPath, "https://127.0.0.1:8200", "jwt", "service_execution", "wrong-audience", "")

	output, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf(
		"remote_alpha_vault_validate_workload_zone_config %q %q %q %q %q",
		configPath,
		"https://127.0.0.1:8200",
		"jwt",
		"service_execution",
		"vault",
	))
	if err != nil {
		t.Fatalf("validation helper failed unexpectedly: %v\n%s", err, output)
	}

	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("unmarshal validation output: %v\n%s", err, output)
	}
	if got := payload["validation_result"]; got != "fail" {
		t.Fatalf("unexpected validation result %v", got)
	}
	if message := fmt.Sprint(payload["validation_error"]); !strings.Contains(message, "jwt_audience") {
		t.Fatalf("unexpected validation error %q", message)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckJWTClaimsAlignWithBootstrapConfig(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	output, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf(
		"printf '%%s' %q | remote_alpha_vault_jwt_metadata %q %q %q %q",
		jwt,
		"spiffe://execution.internal/workload",
		"vault",
		"spiffe://execution.internal",
		"repo_bound_issuer_from_trust_domain",
	))
	if err != nil {
		t.Fatalf("jwt metadata helper failed: %v\n%s", err, output)
	}
	var payload map[string]any
	if err := json.Unmarshal(output, &payload); err != nil {
		t.Fatalf("unmarshal jwt metadata output: %v\n%s", err, output)
	}
	for field, want := range map[string]any{
		"status":                    "pass",
		"subject_matches_expected":  true,
		"audience_matches_expected": true,
		"issuer_matches_expected":   true,
		"issuer_expected_source":    "repo_bound_issuer_from_trust_domain",
		"issuer_expected_class":     "spiffe_trust_domain",
		"issuer_actual_class":       "matches_expected",
	} {
		if got := payload[field]; got != want {
			t.Fatalf("unexpected jwt metadata %s=%#v want %#v", field, got, want)
		}
	}
	if strings.Contains(string(output), jwt) {
		t.Fatal("jwt metadata output unexpectedly contained JWT material")
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckFailsWhenRequiredProofReadDoesNotPass(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, caBundlePEM := startFakeVault(
		t,
		jwt,
		false,
		"",
		remoteAlphaDefaultProofRuntimeSecretPath,
		remoteAlphaDefaultProofRuntimeSecretField,
	)

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	setupFakeCommands(t, fakeBin, jwt)

	configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
	summaryPath := filepath.Join(tmpDir, "vault-workload-auth-summary.json")
	writeWorkloadZoneConfig(t, configPath, server.URL, "jwt", "service_execution", "vault", caBundlePEM)

	output, err := runSourcedHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_VAULT_ADDRESS="+server.URL,
		"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
	), "remote_alpha_vault_workload_auth_check_main")
	if err == nil {
		t.Fatalf("expected proof read failure, got success\n%s", output)
	}

	summary := readJSONFile(t, summaryPath)
	if got := summary["vault_workload_auth_smoke"]; got != "fail" {
		t.Fatalf("unexpected smoke result %v", got)
	}
	authSmoke := jsonMap(t, summary["auth_smoke"])
	if got := authSmoke["token_lookup"]; got != "pass" {
		t.Fatalf("unexpected token lookup result %v", got)
	}
	if got := authSmoke["proof_read"]; got != "not_exercised" {
		t.Fatalf("unexpected proof read result %v", got)
	}
	if got := authSmoke["proof_runtime_secret"]; got != "pass" {
		t.Fatalf("unexpected proof runtime secret result %v", got)
	}
	failureReasons, ok := summary["failure_reasons"].([]any)
	if !ok {
		t.Fatalf("unexpected failure reasons payload %T", summary["failure_reasons"])
	}
	joined := make([]string, 0, len(failureReasons))
	for _, item := range failureReasons {
		joined = append(joined, fmt.Sprint(item))
	}
	if !strings.Contains(strings.Join(joined, " | "), "proof path was not present") {
		t.Fatalf("expected proof read failure reason, got %v", joined)
	}
	if state.lookupCalls != 1 {
		t.Fatalf("expected one lookup call, got %d", state.lookupCalls)
	}
	if state.revokeCalls != 1 {
		t.Fatalf("expected one revoke call, got %d", state.revokeCalls)
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckFailsWhenRequiredProofRuntimeSecretDoesNotPass(t *testing.T) {
	t.Parallel()

	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, caBundlePEM := startFakeVault(
		t,
		jwt,
		false,
		remoteAlphaDefaultProofReadPath,
		"",
		remoteAlphaDefaultProofRuntimeSecretField,
	)

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	setupFakeCommands(t, fakeBin, jwt)

	configPath := filepath.Join(tmpDir, "workload-zone-vault-config.json")
	summaryPath := filepath.Join(tmpDir, "vault-workload-auth-summary.json")
	writeWorkloadZoneConfig(t, configPath, server.URL, "jwt", "service_execution", "vault", caBundlePEM)

	output, err := runSourcedHelper(t, envWithPath(fakeBin,
		"REMOTE_ALPHA_VAULT_ADDRESS="+server.URL,
		"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH="+configPath,
		"REMOTE_ALPHA_SUMMARY_PATH="+summaryPath,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false",
		"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false",
	), "remote_alpha_vault_workload_auth_check_main")
	if err == nil {
		t.Fatalf("expected proof runtime secret failure, got success\n%s", output)
	}

	summary := readJSONFile(t, summaryPath)
	if got := summary["vault_workload_auth_smoke"]; got != "fail" {
		t.Fatalf("unexpected smoke result %v", got)
	}
	authSmoke := jsonMap(t, summary["auth_smoke"])
	if got := authSmoke["proof_read"]; got != "pass" {
		t.Fatalf("unexpected proof read result %v", got)
	}
	if got := authSmoke["proof_runtime_secret"]; got != "not_exercised" {
		t.Fatalf("unexpected proof runtime secret result %v", got)
	}
	proofRuntimeSecret := jsonMap(t, summary["proof_runtime_secret"])
	if got := proofRuntimeSecret["path"]; got != remoteAlphaDefaultProofRuntimeSecretPath {
		t.Fatalf("unexpected proof runtime secret path %v", got)
	}
	if got := proofRuntimeSecret["field"]; got != remoteAlphaDefaultProofRuntimeSecretField {
		t.Fatalf("unexpected proof runtime secret field %v", got)
	}
	failureReasons, ok := summary["failure_reasons"].([]any)
	if !ok {
		t.Fatalf("unexpected failure reasons payload %T", summary["failure_reasons"])
	}
	joined := make([]string, 0, len(failureReasons))
	for _, item := range failureReasons {
		joined = append(joined, fmt.Sprint(item))
	}
	if !strings.Contains(strings.Join(joined, " | "), "proof runtime secret path was not present") {
		t.Fatalf("expected proof runtime secret failure reason, got %v", joined)
	}
	if state.lookupCalls != 1 {
		t.Fatalf("expected one lookup call, got %d", state.lookupCalls)
	}
	if state.revokeCalls != 1 {
		t.Fatalf("expected one revoke call, got %d", state.revokeCalls)
	}
}

func workloadAuthRequire(t *testing.T, ok bool, format string, args ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(format, args...)
	}
}

func workloadAuthParseJSONOutput(t *testing.T, output []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	err := json.Unmarshal(bytes.TrimSpace(output), &payload)
	workloadAuthRequire(t, err == nil, "unmarshal helper output: %v\n%s", err, output)
	return payload
}

func workloadAuthWriteTestFile(t *testing.T, path, content string) {
	t.Helper()
	err := os.WriteFile(path, []byte(content), 0o600)
	workloadAuthRequire(t, err == nil, "write %s: %v", path, err)
}

func workloadAuthWriteTestCA(t *testing.T, ca string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	workloadAuthWriteTestFile(t, path, ca)
	return path
}

func workloadAuthRunHelperOutput(t *testing.T, body string) string {
	t.Helper()
	output, err := runSourcedHelper(t, os.Environ(), body)
	workloadAuthRequire(t, err == nil, "sourced helper failed: %v\n%s", err, output)
	return string(output)
}

func workloadAuthRunHelperJSON(t *testing.T, body string) map[string]any {
	t.Helper()
	return workloadAuthParseJSONOutput(t, []byte(workloadAuthRunHelperOutput(t, body)))
}

func TestRemoteAlphaVaultWorkloadAuthCheckPrepareOutputDirRules(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	open, real, link := filepath.Join(tmp, "open"), filepath.Join(tmp, "real"), filepath.Join(tmp, "link")
	workloadAuthRequire(t, os.Mkdir(open, 0o777) == nil && os.Chmod(open, 0o777) == nil && os.Mkdir(real, 0o755) == nil && os.Symlink(real, link) == nil, "setup rules fixtures")
	for _, tc := range []struct{ name, path, want string }{
		{"dotdot", tmp + "/sub/../out", "has a '..' component"}, {"empty", "", "no folder given"},
		{"world writable", open, "can be written by its group or others"}, {"symlink", link, "not a directory or is a symbolic link"},
	} {
		out, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_prepare_output_dir %q", tc.path))
		workloadAuthRequire(t, err != nil && strings.Contains(string(out), tc.want), "%s: expected refusal %q, err=%v output=%q", tc.name, tc.want, err, out)
	}
	created := filepath.Join(tmp, "created", "leaf")
	out, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf("umask 0\nremote_alpha_prepare_output_dir %q", created))
	workloadAuthRequire(t, err == nil, "prepare failed: %v\n%s", err, out)
	info, statErr := os.Stat(created)
	workloadAuthRequire(t, statErr == nil && info.Mode().Perm() == 0o755, "created mode=%v err=%v", info, statErr)
}
func TestRemoteAlphaVaultWorkloadAuthCheckDefaults(t *testing.T) {
	t.Parallel()
	names := []string{"VAULT_ADDRESS", "VAULT_AUTH_MOUNT", "VAULT_ROLE", "VAULT_AUDIENCE", "WORKLOAD_SPIFFE_ID", "WORKLOAD_ZONE_CONFIG_PATH", "SUMMARY_PATH", "SPIRE_AGENT_SOCKET_PATH", "SPIRE_SERVER_SOCKET_PATH", "VAULT_SERVICE_NAME", "SPIRE_AGENT_SERVICE_NAME", "SPIRE_SERVER_SERVICE_NAME", "PROOF_READ_PATH", "PROOF_RUNTIME_SECRET_PATH", "PROOF_RUNTIME_SECRET_FIELD"}
	body := "remote_alpha_vault_workload_auth_defaults\n"
	for _, name := range names {
		body += fmt.Sprintf("printf '%%s|' \"$REMOTE_ALPHA_%s\"\n", name)
	}
	output, err := runSourcedHelper(t, os.Environ(), body)
	workloadAuthRequire(t, err == nil, "defaults failed: %v\n%s", err, output)
	want := "https://172.17.0.1:8200|jwt|service_execution|vault|spiffe://execution.internal/workload|/etc/execution-substrate/vault/workload-zone-vault-config.json|/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-summary.json|/run/spire/sockets/agent.sock|/run/spire/server/private/api.sock|vault|spire-agent|spire-server|proof-secrets/data/runtime-identity-vault-login|proof-secrets/data/codex-runtime-profile|api_key|"
	workloadAuthRequire(t, string(output) == want, "defaults = %q, want %q", output, want)
}

func TestRemoteAlphaVaultWorkloadAuthCheckArgsAndRefusals(t *testing.T) {
	t.Parallel()
	flags := map[string]string{"--vault-address": "https://example.invalid:8443", "--auth-mount": "m", "--role": "r", "--audience": "a", "--workload-spiffe-id": "spiffe://example.invalid/workload", "--workload-zone-config-path": "/c", "--summary-path": "/s", "--proof-read-path": "p", "--proof-runtime-secret-path": "rp", "--proof-runtime-secret-field": "rf", "--container-probe-image": "img", "--spire-agent-socket-path": "as", "--spire-server-socket-path": "ss"}
	var args strings.Builder
	for key, value := range flags {
		fmt.Fprintf(&args, " %s %q", key, value)
	}
	body := fmt.Sprintf("remote_alpha_vault_workload_auth_defaults\nremote_alpha_vault_workload_auth_parse_args%s\nprintf '%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s' \"$REMOTE_ALPHA_VAULT_WORKLOAD_AUTH_SHOW_HELP\" \"$REMOTE_ALPHA_VAULT_ADDRESS\" \"$REMOTE_ALPHA_VAULT_AUTH_MOUNT\" \"$REMOTE_ALPHA_VAULT_ROLE\" \"$REMOTE_ALPHA_VAULT_AUDIENCE\" \"$REMOTE_ALPHA_WORKLOAD_SPIFFE_ID\" \"$REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH\" \"$REMOTE_ALPHA_SUMMARY_PATH\" \"$REMOTE_ALPHA_PROOF_READ_PATH\" \"$REMOTE_ALPHA_PROOF_RUNTIME_SECRET_PATH\" \"$REMOTE_ALPHA_PROOF_RUNTIME_SECRET_FIELD\" \"$REMOTE_ALPHA_CONTAINER_PROBE_IMAGE\" \"$REMOTE_ALPHA_SPIRE_AGENT_SOCKET_PATH\" \"$REMOTE_ALPHA_SPIRE_SERVER_SOCKET_PATH\"", args.String())
	out, err := runSourcedHelper(t, os.Environ(), body)
	want := "false|https://example.invalid:8443|m|r|a|spiffe://example.invalid/workload|/c|/s|p|rp|rf|img|as|ss"
	workloadAuthRequire(t, err == nil && string(out) == want, "parse args err=%v got=%q want=%q", err, out, want)
	out, err = runSourcedHelper(t, os.Environ(), "rc=0\nremote_alpha_vault_workload_auth_parse_args --bogus || rc=$?\nprintf '\\nexit=%d\\n' \"$rc\"")
	text := string(out)
	workloadAuthRequire(t, err == nil && strings.Contains(text, "unknown argument: --bogus") && strings.Contains(text, "Usage:") && strings.Contains(text, "exit=2"), "unknown argument err=%v output=%q", err, out)
	sumPath := filepath.Join(t.TempDir(), "missing", "summary.json")
	body = "id() { echo 1000; }\nrc=0\nremote_alpha_vault_workload_auth_check_main --help || rc=$?\nprintf '\\nexit=%d\\n' \"$rc\""
	out, err = runSourcedHelper(t, envWithPath(filepath.Join(t.TempDir(), "bin"), "REMOTE_ALPHA_SUMMARY_PATH="+sumPath), body)
	text = string(out)
	workloadAuthRequire(t, err == nil && strings.Contains(text, "Usage:") && strings.Contains(text, "exit=0") && !strings.Contains(text, "must run as root"), "help err=%v output=%q", err, out)
	_, statErr := os.Stat(sumPath)
	workloadAuthRequire(t, statErr != nil, "help wrote summary")
	parent := filepath.Join(t.TempDir(), "missing")
	body = "id() { echo 1000; }\nrc=0\nremote_alpha_vault_workload_auth_check_main || rc=$?\nprintf '\\nexit=%d\\n' \"$rc\""
	out, err = runSourcedHelper(t, envWithPath(filepath.Join(t.TempDir(), "bin"), "REMOTE_ALPHA_SUMMARY_PATH="+filepath.Join(parent, "summary.json")), body)
	text = string(out)
	workloadAuthRequire(t, err == nil && strings.Contains(text, "must run as root") && strings.Contains(text, "exit=1") && !strings.Contains(text, "is required"), "root refusal err=%v output=%q", err, out)
	_, statErr = os.Stat(parent)
	workloadAuthRequire(t, statErr != nil, "root refusal created summary folder")
	out, err = runSourcedHelper(t, os.Environ(), "remote_alpha_vault_require_command no-such-command-for-test")
	workloadAuthRequire(t, err != nil && strings.Contains(string(out), "no-such-command-for-test is required"), "missing command err=%v output=%q", err, out)
}
func TestRemoteAlphaVaultWorkloadAuthCheckValidateConfigRefusals(t *testing.T) {
	t.Parallel()
	base := []string{"https://127.0.0.1:8200", "jwt", "service_execution", "vault"}
	valid := func(address, mount, role, audience, ca string) func(*testing.T, string) {
		return func(t *testing.T, path string) { writeWorkloadZoneConfig(t, path, address, mount, role, audience, ca) }
	}
	cases := []struct {
		name  string
		write func(*testing.T, string)
		args  []string
		want  string
	}{
		{"missing file", func(*testing.T, string) {}, base, "workload-zone config file does not exist"},
		{"invalid json", func(t *testing.T, p string) { workloadAuthWriteTestFile(t, p, "{") }, base, "decode workload-zone config json"},
		{"missing vault_config", func(t *testing.T, p string) { workloadAuthWriteTestFile(t, p, "{}") }, base, "missing vault_config"},
		{"missing address", valid("", "jwt", "service_execution", "vault", ""), base, "vault_config.address is required"},
		{"http address", valid("http://127.0.0.1:8200", "jwt", "service_execution", "vault", ""), []string{"http://127.0.0.1:8200", "jwt", "service_execution", "vault"}, "must be a valid absolute https URL"},
		{
			"address without host",
			valid("https:///x", "jwt", "service_execution", "vault", ""),
			[]string{"https:///x", "jwt", "service_execution", "vault"},
			"vault_config.address must be a valid absolute https URL",
		},
		{
			"missing auth mount",
			valid("https://127.0.0.1:8200", "", "service_execution", "vault", ""),
			base,
			"vault_config.auth_mount is required",
		},
		{
			"missing auth role",
			valid("https://127.0.0.1:8200", "jwt", "", "vault", ""),
			base,
			"vault_config.auth_role is required",
		},
		{
			"missing jwt audience",
			valid("https://127.0.0.1:8200", "jwt", "service_execution", "", ""),
			base,
			"vault_config.jwt_audience is required",
		},
		{"bad ca bundle", valid("https://127.0.0.1:8200", "jwt", "service_execution", "vault", "not-a-cert"), base, "ca_bundle_pem is invalid"},
		{"mismatched address", valid("https://127.0.0.1:8200", "jwt", "service_execution", "vault", ""), []string{"https://127.0.0.1:9999", "jwt", "service_execution", "vault"}, "vault_config.address="},
		{"mismatched mount", valid("https://127.0.0.1:8200", "jwt", "service_execution", "vault", ""), []string{"https://127.0.0.1:8200", "k8s", "service_execution", "vault"}, "vault_config.auth_mount="},
		{"mismatched role", valid("https://127.0.0.1:8200", "jwt", "service_execution", "vault", ""), []string{"https://127.0.0.1:8200", "jwt", "other", "vault"}, "vault_config.auth_role="},
		{"mismatched audience", valid("https://127.0.0.1:8200", "jwt", "service_execution", "vault", ""), []string{"https://127.0.0.1:8200", "jwt", "service_execution", "other"}, "vault_config.jwt_audience="},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "workload-zone-vault-config.json")
		tc.write(t, path)
		out, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_vault_validate_workload_zone_config %q %q %q %q %q", path, tc.args[0], tc.args[1], tc.args[2], tc.args[3]))
		workloadAuthRequire(t, err == nil, "%s validator failed: %v\n%s", tc.name, err, out)
		payload := workloadAuthParseJSONOutput(t, out)
		workloadAuthRequire(t, payload["validation_result"] == "fail" && strings.Contains(fmt.Sprint(payload["validation_error"]), tc.want), "%s expected refusal %q, got %s", tc.name, tc.want, out)
	}
}
func TestRemoteAlphaVaultWorkloadAuthCheckWriteCaBundleRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	meta, out := filepath.Join(dir, "meta.json"), filepath.Join(dir, "ca.pem")
	workloadAuthWriteTestFile(t, meta, `{"ca_bundle_pem":"PEMDATA"}`)
	output, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_vault_write_ca_bundle %q %q", meta, out))
	workloadAuthRequire(t, err == nil, "write CA bundle failed: %v\n%s", err, output)
	data, readErr := os.ReadFile(out)
	info, statErr := os.Stat(out)
	workloadAuthRequire(t, readErr == nil && statErr == nil && string(data) == "PEMDATA" && info.Mode().Perm() == 0o600, "CA bundle data=%q info=%v read=%v stat=%v", data, info, readErr, statErr)
	emptyOut := filepath.Join(dir, "empty.pem")
	workloadAuthWriteTestFile(t, meta, `{"ca_bundle_pem":""}`)
	output, err = runSourcedHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_vault_write_ca_bundle %q %q", meta, emptyOut))
	_, statErr = os.Stat(emptyOut)
	workloadAuthRequire(t, err != nil && statErr != nil, "empty CA bundle should refuse without writing: err=%v output=%s", err, output)
}
func TestRemoteAlphaVaultWorkloadAuthCheckValidateSummaryRejections(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, summary, deny, want string }{
		{"jwt only", `{"bad":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.sig"}`, "", "summary contains secret-like material"},
		{"hvs token only", `{"token":"hvs.secretmaterial123456"}`, "", "summary contains secret-like material"},
		{"s token only", `{"token":"s.abcdefghijklmnop"}`, "", "summary contains secret-like material"},
		{"b token only", `{"token":"b.abcdefghijklmnop"}`, "", "summary contains secret-like material"},
		{"pem only", `{"pem":"-----BEGIN CERTIFICATE-----"}`, "", "summary contains secret-like material"},
		{"denied value", `{"value":"plain-denied-value"}`, "plain-denied-value", "summary contains denied runtime secret material"},
		{"safe summary", `{"ok":true}`, "", ""},
	} {
		path := filepath.Join(t.TempDir(), "summary.json")
		workloadAuthWriteTestFile(t, path, tc.summary)
		out, err := runSourcedHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_vault_validate_summary_file %q %q", path, tc.deny))
		workloadAuthRequire(t, err == nil == (tc.want == ""), "%s unexpected exit err=%v output=%q", tc.name, err, out)
		if tc.want != "" {
			workloadAuthRequire(t, strings.Contains(string(out), tc.want), "%s expected refusal %q, output=%q", tc.name, tc.want, out)
		}
	}
}
func TestRemoteAlphaVaultWorkloadAuthCheckJWTMetadataRules(t *testing.T) {
	t.Parallel()
	jwtWith := func(sub, aud any) string {
		return encodeJWTPart(t, map[string]any{"alg": "none"}) + "." + encodeJWTPart(t, map[string]any{"sub": sub, "aud": aud, "iss": "spiffe://execution.internal"}) + ".sig"
	}
	call := func(jwt string) map[string]any {
		return workloadAuthRunHelperJSON(t, fmt.Sprintf("printf '%%s' %q | remote_alpha_vault_jwt_metadata %q %q %q %q", jwt, "spiffe://execution.internal/workload", "vault", "spiffe://execution.internal", "source"))
	}
	workloadAuthRequire(t, call(jwtWith("spiffe://execution.internal/other", []string{"vault"}))["status"] == "fail", "mismatched subject passed")
	payload := call(jwtWith("spiffe://execution.internal/workload", "vault"))
	workloadAuthRequire(t, payload["status"] == "pass" && payload["audience_matches_expected"] == true, "string audience failed: %v", payload)
	malformed := workloadAuthRunHelperJSON(t, `printf 'not-a-jwt' | remote_alpha_vault_jwt_metadata "spiffe://execution.internal/workload" vault "spiffe://execution.internal" source`)
	workloadAuthRequire(t, malformed["status"] == "fail" && strings.Contains(fmt.Sprint(malformed["error"]), "at least two segments"), "undecodable jwt passed: %v", malformed)
	otherAudience := call(jwtWith("spiffe://execution.internal/workload", []string{"other"}))
	workloadAuthRequire(t, otherAudience["status"] == "fail" && otherAudience["audience_matches_expected"] == false && strings.Contains(fmt.Sprint(otherAudience["error"]), "jwt claims did not match expected subject/audience"), "wrong audience passed: %v", otherAudience)
	besideOthers := call(jwtWith("spiffe://execution.internal/workload", []string{"other", "vault"}))
	workloadAuthRequire(
		t,
		besideOthers["status"] == "pass" && besideOthers["audience_matches_expected"] == true,
		"audience beside others failed: %v",
		besideOthers,
	)
}
func TestRemoteAlphaVaultWorkloadAuthCheckLookupProofSecretAndRevokeRules(t *testing.T) {
	t.Parallel()
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	start := func(t *testing.T) (*fakeVaultServer, string, string) {
		server, state, ca := startFakeVault(t, jwt, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
		return state, server.URL, workloadAuthWriteTestCA(t, ca)
	}
	state, url, caPath := start(t)
	payload := workloadAuthRunHelperJSON(t, fmt.Sprintf("printf '%%s' %q | remote_alpha_vault_lookup_self %q %q", state.clientToken, url, caPath))
	workloadAuthRequire(t, payload["status"] == "pass" && payload["token_ttl_seconds"] == float64(300) && len(jsonStringSlice(t, payload["policy_names"])) == 2, "unexpected lookup metadata %v", payload)
	state, url, caPath = start(t)
	state.proofResponse = map[string]any{"errors": []string{"oops"}}
	payload = workloadAuthRunHelperJSON(t, fmt.Sprintf("printf '%%s' %q | remote_alpha_vault_proof_read %q %q %q", state.clientToken, url, caPath, remoteAlphaDefaultProofReadPath))
	workloadAuthRequire(t, payload["status"] == "fail" && strings.Contains(fmt.Sprint(payload["error"]), "did not include data"), "unexpected proof result %v", payload)
	for _, tc := range []struct {
		name     string
		value    any
		include  bool
		shape    string
		present  bool
		nonempty bool
		status   string
		wantErr  string
	}{
		{"absent", nil, false, "absent", false, false, "fail", "was not present"},
		{"null", nil, true, "null", true, false, "fail", "was null"},
		{"whitespace", "   ", true, "string", true, false, "fail", "was empty"},
		{"bool", true, true, "bool", true, true, "pass", ""},
	} {
		state, url, caPath = start(t)
		data := map[string]any{}
		if tc.include {
			data[remoteAlphaDefaultProofRuntimeSecretField] = tc.value
		}
		state.runtimeSecretResponse = map[string]any{"data": map[string]any{"data": data}}
		payload = workloadAuthRunHelperJSON(t, fmt.Sprintf("printf '%%s' %q | remote_alpha_vault_secret_field_probe %q %q %q %q", state.clientToken, url, caPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField))
		workloadAuthRequire(t, payload["status"] == tc.status && payload["field_shape"] == tc.shape && payload["field_present"] == tc.present && payload["field_nonempty"] == tc.nonempty && strings.Contains(fmt.Sprint(payload["error"]), tc.wantErr), "%s unexpected secret result %v", tc.name, payload)
	}
	state, url, caPath = start(t)
	state.revokeFail = true
	payload = workloadAuthRunHelperJSON(t, fmt.Sprintf("printf '%%s' %q | remote_alpha_vault_revoke_self %q %q", state.clientToken, url, caPath))
	workloadAuthRequire(t, payload["status"] == "fail" && strings.Contains(fmt.Sprint(payload["error"]), "token revoke failed with status 500"), "unexpected revoke result %v", payload)
}

const workloadAuthStubShell = `id() { if [ "$1" = "-u" ]; then echo "${STUB_UID:-0}"; elif [ "$1" = "-nG" ]; then echo "${STUB_GROUPS:-ds adm wheel}"; fi; }
hostname() { echo "${STUB_HOSTNAME:-m75q-test}"; }
systemctl() { case "$1:$3" in is-active:vault|is-active:spire-agent|is-active:spire-server|is-enabled:vault|is-enabled:spire-agent|is-enabled:spire-server) return 0;; esac; return 1; }
spire-agent() { if [ "$1" = "healthcheck" ]; then [ "${STUB_AGENT_HEALTHCHECK:-pass}" = pass ]; return; fi; if [ "$1" = "api" ] && [ "$2" = "fetch" ] && [ "$3" = "jwt" ]; then printf 'token: %s\n' "${STUB_JWT}"; return 0; fi; return 1; }
spire-server() { if [ "$1" = "healthcheck" ]; then [ "${STUB_SERVER_HEALTHCHECK:-pass}" = pass ]; return; fi; if [ "$1" = "bundle" ] && [ "$2" = "show" ]; then printf '%s\n' "${STUB_BUNDLE_OUTPUT:-spiffe://execution.internal}"; return 0; fi; if [ "$1" = "entry" ] && [ "$2" = "show" ]; then if [ -n "${STUB_ENTRY_FAIL:-}" ]; then return 1; fi; if [ -n "${STUB_SELECTORS:-}" ]; then printf '%s\n' "${STUB_SELECTORS}"; else printf 'Selector         : unix:uid:0\nSelector         : unix:gid:0\n'; fi; return 0; fi; return 1; }
ss() { printf 'LISTEN 0 128 %s 0.0.0.0:*\n' "${STUB_LISTENER:-172.17.0.1:8200}"; [ -z "${STUB_EXTRA_LISTENER:-}" ] || printf 'LISTEN 0 128 %s 0.0.0.0:*\n' "$STUB_EXTRA_LISTENER"; }
docker() { if [ "$1" = "image" ]; then [ "${STUB_DOCKER_IMAGE:-present}" = present ]; return; fi; [ "${STUB_DOCKER_RUN:-pass}" = pass ]; }`

func workloadAuthRunStubbed(t *testing.T, jwt, serverURL, ca, preamble string, wantSummary bool, extra ...string) (map[string]any, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	configPath, summaryPath := filepath.Join(dir, "workload-zone-vault-config.json"), filepath.Join(dir, "summary.json")
	writeWorkloadZoneConfig(t, configPath, serverURL, "jwt", "service_execution", "vault", ca)
	extras := []string{"REMOTE_ALPHA_VAULT_ADDRESS=" + serverURL, "REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH=" + configPath, "REMOTE_ALPHA_SUMMARY_PATH=" + summaryPath, "REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false", "REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=false", "REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=false", "STUB_JWT=" + jwt, "STUB_LISTENER=" + strings.TrimPrefix(serverURL, "https://")}
	extras = append(extras, extra...)
	body := workloadAuthStubShell + "\n" + preamble + "set +e\n(set -e; remote_alpha_vault_workload_auth_check_main)\nprintf 'exit=%d\\n' \"$?\"\n"
	output, err := runSourcedHelper(t, envWithPath(filepath.Join(dir, "bin"), extras...), body)
	workloadAuthRequire(t, err == nil, "stubbed run failed: %v\n%s", err, output)
	if !wantSummary {
		return nil, summaryPath, output
	}
	_, statErr := os.Stat(summaryPath)
	workloadAuthRequire(t, statErr == nil, "expected summary: %v\n%s", statErr, output)
	return readJSONFile(t, summaryPath), summaryPath, output
}

func runWorkloadAuthCheckStubbed(t *testing.T, jwt, serverURL, ca, preamble string, extra ...string) (map[string]any, string, []byte) {
	t.Helper()
	return workloadAuthRunStubbed(t, jwt, serverURL, ca, preamble, true, extra...)
}

func workloadAuthStubExitCode(t *testing.T, output []byte) int {
	t.Helper()
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "exit=") {
			var code int
			if _, err := fmt.Sscanf(line, "exit=%d", &code); err == nil {
				return code
			}
		}
	}
	t.Fatalf("missing exit code in %q", output)
	return -1
}

func workloadAuthJSONPath(t *testing.T, summary map[string]any, path ...string) any {
	t.Helper()
	var cur any = summary
	for _, key := range path {
		cur = jsonMap(t, cur)[key]
	}
	return cur
}

func TestRemoteAlphaVaultWorkloadAuthCheckStubbedPass(t *testing.T) {
	t.Parallel()
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, ca := startFakeVault(t, jwt, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
	scriptTmp := filepath.Join(t.TempDir(), "tmp")
	workloadAuthRequire(t, os.MkdirAll(scriptTmp, 0o755) == nil, "mkdir tmp")
	summary, summaryPath, output := runWorkloadAuthCheckStubbed(t, jwt, server.URL, ca, "umask 077\n", "TMPDIR="+scriptTmp)
	workloadAuthRequire(t, workloadAuthStubExitCode(t, output) == 0, "exit output=%s", output)
	workloadAuthRequire(t, strings.Contains(string(output), "wrote "+summaryPath+"\n"), "missing wrote line %q", output)
	for _, secret := range []string{jwt, state.clientToken, remoteAlphaDefaultProofRuntimeSecretValue, ca} {
		workloadAuthRequire(t, secret == "" || !strings.Contains(string(output), secret), "output leaked %q: %s", secret, output)
	}
	info, err := os.Stat(summaryPath)
	workloadAuthRequire(t, err == nil && info.Mode().Perm() == 0o644, "summary mode err=%v info=%v", err, info)
	entries, err := os.ReadDir(scriptTmp)
	workloadAuthRequire(t, err == nil && len(entries) == 0, "temp leftovers %v err=%v", entries, err)
	checkedAt := fmt.Sprint(summary["checked_at"])
	workloadAuthRequire(t, len(checkedAt) == 20 && strings.HasSuffix(checkedAt, "Z") && strings.Contains(checkedAt, "T"), "checked_at = %q", checkedAt)
	host := jsonMap(t, summary["host_identity"])
	workloadAuthRequire(t, host["hostname"] == "m75q-test" && host["euid"] == float64(0) && host["summary_kind"] == "safe_host_local", "host_identity = %v", host)
	vault := jsonMap(t, summary["vault"])
	listeners := jsonStringSlice(t, vault["listener_addresses"])
	workloadAuthRequire(t, vault["token_ttl_seconds"] == float64(300) && vault["listener_scope_ok"] == true && vault["service_active"] == true && len(listeners) == 1 && listeners[0] == strings.TrimPrefix(server.URL, "https://"), "vault summary = %v", vault)
	workloadAuthRequire(t, jsonMap(t, summary["spire"])["agent_service_active"] == true, "spire summary")
	workloadAuthRequire(t, summary["vault_workload_auth_smoke"] == "pass", "smoke = %v", summary["vault_workload_auth_smoke"])
}

func TestRemoteAlphaVaultWorkloadAuthCheckStubbedVerdicts(t *testing.T) {
	t.Parallel()
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	invalidSubject := buildJWT(t, "not-a-spiffe-id", []string{"vault"})
	health := func(initialized, sealed bool) func(*fakeVaultServer) {
		return func(s *fakeVaultServer) {
			s.healthPayload = map[string]any{"initialized": initialized, "sealed": sealed, "storage_type": "file"}
		}
	}
	cases := []struct {
		name       string
		jwtInvalid bool
		configure  func(*fakeVaultServer)
		env        []string
		badConfig  bool
		wantExit   int
		field      []string
		want       any
		smoke      string
	}{
		{"health uninitialized", false, health(false, false), nil, false, 1, []string{"vault", "initialized"}, false, ""},
		{"health sealed", false, health(true, true), nil, false, 1, []string{"vault", "sealed"}, true, ""},
		{"health status fail", false, func(s *fakeVaultServer) { s.healthRawBody = "not json" }, nil, false, 1, []string{"reachability", "host_vault_health"}, "fail", ""},
		{"agent health fail", false, nil, []string{"STUB_AGENT_HEALTHCHECK=fail"}, false, 1, []string{"spire", "agent_healthcheck"}, "fail", ""},
		{"server health fail", false, nil, []string{"STUB_SERVER_HEALTHCHECK=fail"}, false, 1, []string{"spire", "server_healthcheck"}, "fail", ""},
		{"trust unknown", true, nil, []string{"REMOTE_ALPHA_WORKLOAD_SPIFFE_ID=not-a-spiffe-id", "STUB_BUNDLE_OUTPUT=not-a-bundle"}, false, 1, []string{"spire", "trust_domain"}, "unknown", ""},
		{"lookup fail", false, func(s *fakeVaultServer) { s.lookupFail = true }, nil, false, 1, []string{"auth_smoke", "token_lookup"}, "fail", "fail"},
		{"revoke fail", false, func(s *fakeVaultServer) { s.revokeFail = true }, nil, false, 1, []string{"auth_smoke", "token_revoked"}, "fail", "fail"},
		{"container fail", false, nil, []string{"REMOTE_ALPHA_CONTAINER_PROBE_IMAGE=probe-image", "STUB_DOCKER_RUN=fail"}, false, 1, []string{"reachability", "docker_bridge_vault_health"}, "fail", ""},
		{"container pass", false, nil, []string{"REMOTE_ALPHA_CONTAINER_PROBE_IMAGE=probe-image", "STUB_DOCKER_RUN=pass"}, false, 0, []string{"reachability", "docker_bridge_vault_health"}, "pass", ""},
		{
			"container image absent",
			false,
			nil,
			[]string{"REMOTE_ALPHA_CONTAINER_PROBE_IMAGE=missing-probe-image", "STUB_DOCKER_IMAGE=absent"},
			false,
			0,
			[]string{"reachability", "docker_bridge_vault_health"},
			"not_exercised",
			"",
		},
		{"docker group", false, nil, []string{"STUB_GROUPS=ds adm docker"}, false, 1, []string{"security", "ds_not_in_docker_group"}, false, ""},
		{"passwordless sudo", false, nil, []string{"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=true"}, false, 1, []string{"security", "passwordless_sudo_for_ds"}, true, ""},
		{"raw socket ds", false, nil, []string{"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_DS=true"}, false, 1, []string{"security", "raw_spire_socket_access_ds"}, true, ""},
		{"raw socket uid", false, nil, []string{"REMOTE_ALPHA_TEST_RAW_SPIRE_SOCKET_ACCESS_UID_10000=true"}, false, 1, []string{"security", "raw_spire_socket_access_uid_10000"}, true, ""},
		{"config validation fail", false, nil, nil, true, 1, []string{"workload_zone_config", "validation_result"}, "fail", ""},
		{"login fail", false, func(s *fakeVaultServer) { s.loginFail = true }, nil, false, 1, []string{"auth_smoke", "vault_login"}, "fail", "fail"},
		{"jwt fail", true, nil, nil, false, 1, []string{"auth_smoke", "jwt_fetch"}, "fail", "fail"},
		{"mixed listener scope", false, nil, []string{"STUB_EXTRA_LISTENER=127.0.0.1:1"}, false, 0, []string{"vault", "listener_scope_ok"}, false, ""},
		{"uid-only selector", false, nil, []string{"STUB_SELECTORS=Selector         : unix:uid:0"}, false, 0, []string{"workload", "registration_alpha_only"}, false, ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			jwtValue := jwt
			if tc.jwtInvalid {
				jwtValue = invalidSubject
			}
			server, state, ca := startFakeVault(t, jwtValue, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
			if tc.configure != nil {
				tc.configure(state)
			}
			env := tc.env
			if tc.badConfig {
				badConfig := filepath.Join(t.TempDir(), "bad-config.json")
				writeWorkloadZoneConfig(t, badConfig, server.URL, "jwt", "service_execution", "wrong-audience", ca)
				env = append([]string{"REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH=" + badConfig}, env...)
			}
			summary, _, output := runWorkloadAuthCheckStubbed(t, jwtValue, server.URL, ca, "", env...)
			workloadAuthRequire(t, workloadAuthStubExitCode(t, output) == tc.wantExit, "exit want %d output=%s", tc.wantExit, output)
			workloadAuthRequire(t, workloadAuthJSONPath(t, summary, tc.field...) == tc.want, "%v = %#v want %#v", tc.field, workloadAuthJSONPath(t, summary, tc.field...), tc.want)
			workloadAuthRequire(t, tc.smoke == "" || summary["vault_workload_auth_smoke"] == tc.smoke, "smoke = %v want %q", summary["vault_workload_auth_smoke"], tc.smoke)
		})
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckLoginRawFailures(t *testing.T) {
	t.Parallel()
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	cases := []struct {
		name       string
		configure  func(*fakeVaultServer)
		closed     bool
		wantClass  string
		tokenValue string
	}{
		{"404 auth mount", func(s *fakeVaultServer) {
			s.loginFail, s.loginStatus = true, http.StatusNotFound
			s.loginResponse = map[string]any{"errors": []string{"not found"}}
		}, false, "auth_mount_missing_or_unreachable", ""},
		{"403 with token body", func(s *fakeVaultServer) {
			s.loginFail, s.loginStatus = true, http.StatusForbidden
			s.loginResponse = map[string]any{"auth": map[string]any{"client_token": "leaked-login-token"}}
		}, false, "permission_denied", "leaked-login-token"},
		{"200 without token", func(s *fakeVaultServer) {
			s.loginFail, s.loginStatus = true, http.StatusOK
			s.loginResponse = map[string]any{"auth": map[string]any{"lease_duration": 300, "policies": []string{"default"}}}
		}, false, "invalid_response", ""},
		{"wrong subject", func(s *fakeVaultServer) {
			s.loginFail, s.loginStatus = true, http.StatusBadRequest
			s.loginResponse = map[string]any{"errors": []string{"bound_subject does not match expected"}}
		}, false, "invalid_subject", ""},
		{"undecodable jwt", func(s *fakeVaultServer) {
			s.loginFail, s.loginStatus = true, http.StatusBadRequest
			s.loginResponse = map[string]any{"errors": []string{"invalid jwt token: malformed"}}
		}, false, "invalid_jwt", ""},
		{
			"invalid jwt word",
			func(s *fakeVaultServer) {
				s.loginFail, s.loginStatus = true, http.StatusBadRequest
				s.loginResponse = map[string]any{"errors": []string{"jwt invalid"}}
			},
			false,
			"invalid_jwt",
			"",
		},
		{
			"malformed jwt word",
			func(s *fakeVaultServer) {
				s.loginFail, s.loginStatus = true, http.StatusBadRequest
				s.loginResponse = map[string]any{"errors": []string{"jwt malformed"}}
			},
			false,
			"invalid_jwt",
			"",
		},
		{
			"expired jwt word",
			func(s *fakeVaultServer) {
				s.loginFail, s.loginStatus = true, http.StatusBadRequest
				s.loginResponse = map[string]any{"errors": []string{"jwt expired"}}
			},
			false,
			"invalid_jwt",
			"",
		},
		{
			"parse jwt word",
			func(s *fakeVaultServer) {
				s.loginFail, s.loginStatus = true, http.StatusBadRequest
				s.loginResponse = map[string]any{"errors": []string{"jwt parse"}}
			},
			false,
			"invalid_jwt",
			"",
		},
		{
			"not valid jwt word",
			func(s *fakeVaultServer) {
				s.loginFail, s.loginStatus = true, http.StatusBadRequest
				s.loginResponse = map[string]any{"errors": []string{"jwt not valid"}}
			},
			false,
			"invalid_jwt",
			"",
		},
		{"no answer", nil, true, "tls_or_connectivity_error", ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server, state, ca := startFakeVault(t, jwt, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
			if tc.configure != nil {
				tc.configure(state)
			}
			var env []string
			if tc.closed {
				env = []string{"REMOTE_ALPHA_VAULT_ADDRESS=https://127.0.0.1:1"}
			}
			summary, summaryPath, output := runWorkloadAuthCheckStubbed(t, jwt, server.URL, ca, "", env...)
			summaryText, combined := mustRead(t, summaryPath), string(output)
			workloadAuthRequire(t, workloadAuthStubExitCode(t, output) == 1, "%s exit output=%q", tc.name, combined)
			workloadAuthRequire(t, summary["vault_workload_auth_smoke"] == "fail", "%s smoke=%v output=%q", tc.name, summary["vault_workload_auth_smoke"], combined)
			auth := jsonMap(t, summary["auth_smoke"])
			workloadAuthRequire(t, auth["vault_login"] == "fail" && auth["vault_login_failure_class"] == tc.wantClass, "%s auth=%v output=%q", tc.name, auth, combined)
			workloadAuthRequire(
				t,
				strings.Contains(summaryText, fmt.Sprintf(`"vault_login_failure_class": "%s"`, tc.wantClass)),
				"%s raw summary missing failure class %q: %s",
				tc.name,
				tc.wantClass,
				summaryText,
			)
			for _, secret := range []string{jwt, tc.tokenValue, state.clientToken} {
				workloadAuthRequire(t, secret == "" || (!strings.Contains(combined, secret) && !strings.Contains(summaryText, secret)), "%s leaked %q stdout/stderr=%q summary=%s", tc.name, secret, combined, summaryText)
			}
		})
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckJWTMetadataFailureRedacts(t *testing.T) {
	t.Parallel()
	badSubject := buildJWT(t, "spiffe://execution.internal/other", []string{"vault"})
	badPayload := "eyJhbGciOiJub25lIn0.bm90LWpzb24.sig"
	for _, tc := range []struct{ name, token string }{{"wrong subject", badSubject}, {"undecodable", badPayload}} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server, state, ca := startFakeVault(t, tc.token, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
			summary, summaryPath, output := runWorkloadAuthCheckStubbed(t, tc.token, server.URL, ca, "")
			summaryText, combined := mustRead(t, summaryPath), string(output)
			workloadAuthRequire(t, workloadAuthStubExitCode(t, output) == 1, "%s exit output=%q", tc.name, combined)
			workloadAuthRequire(t, summary["vault_workload_auth_smoke"] == "fail", "%s smoke=%v", tc.name, summary["vault_workload_auth_smoke"])
			workloadAuthRequire(t, jsonMap(t, summary["auth_smoke"])["jwt_fetch"] == "fail", "%s summary=%v", tc.name, summary["auth_smoke"])
			for _, secret := range []string{tc.token, state.clientToken} {
				workloadAuthRequire(t, !strings.Contains(combined, secret) && !strings.Contains(summaryText, secret), "%s leaked %q stdout/stderr=%q summary=%s", tc.name, secret, combined, summaryText)
			}
		})
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckTrustDomainRules(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, bundleOutput string, failBundle bool, spiffeID string) (string, error) {
		t.Helper()
		body := fmt.Sprintf("remote_alpha_vault_workload_auth_defaults\nspire-server() { if [ \"$1\" = bundle ] && [ \"$2\" = show ]; then if %t; then return 1; fi; printf '%%s\\n' %q; return 0; fi; return 1; }\nexport REMOTE_ALPHA_WORKLOAD_SPIFFE_ID=%q\nremote_alpha_vault_spire_trust_domain", failBundle, bundleOutput, spiffeID)
		out, err := runSourcedHelper(t, os.Environ(), body)
		return strings.TrimSpace(string(out)), err
	}
	out, err := run(t, "", true, "spiffe://fallback.example/workload")
	workloadAuthRequire(t, err == nil && out == "fallback.example", "fallback trust domain err=%v out=%q", err, out)
	out, err = run(t, "", true, "not-a-spiffe-id")
	workloadAuthRequire(t, err != nil && out == "", "empty fallback should refuse, err=%v out=%q", err, out)
	out, err = run(t, `{"trust_domains":{"bundle.example":{"keys":[]}}}`, false, "spiffe://workload.example/workload")
	workloadAuthRequire(t, err == nil && out == "bundle.example", "bundle trust_domains value err=%v out=%q", err, out)
	out, err = run(t, `{"trust_domains":{"bundle.example":{"keys":[]},"second.example":{"keys":[]}}}`, false, "spiffe://workload.example/workload")
	workloadAuthRequire(t, err == nil && out == "workload.example", "mismatched bundle trust_domains err=%v out=%q", err, out)
	out, err = run(t, "", true, "spiffe:///x")
	workloadAuthRequire(t, err != nil && out == "", "empty trust domain should refuse, err=%v out=%q", err, out)
	runBundleOnly := func(t *testing.T, bundleOutput, spiffeID string) (string, error) {
		t.Helper()
		body := "remote_alpha_vault_workload_auth_defaults\n" +
			"remote_alpha_vault_trust_domain_from_spiffe_id() { return 1; }\n" +
			fmt.Sprintf("spire-server() { if [ \"$1\" = bundle ] && [ \"$2\" = show ]; then printf '%%s\\n' %q; return 0; fi; return 1; }\n", bundleOutput) +
			fmt.Sprintf("export REMOTE_ALPHA_WORKLOAD_SPIFFE_ID=%q\nremote_alpha_vault_spire_trust_domain", spiffeID)
		out, err := runSourcedHelper(t, os.Environ(), body)
		return strings.TrimSpace(string(out)), err
	}
	out, err = runBundleOnly(t, `{"trust_domains":{"first.example":{"keys":[]},"workload.example":{"keys":[]}}}`, "spiffe://workload.example/workload")
	workloadAuthRequire(t, err == nil && out == "workload.example", "bundle workload trust domain second err=%v out=%q", err, out)
}
func TestRemoteAlphaVaultWorkloadAuthCheckRegistrationEntryFailure(t *testing.T) {
	t.Parallel()
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, _, ca := startFakeVault(t, jwt, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
	summary, _, output := runWorkloadAuthCheckStubbed(t, jwt, server.URL, ca, "", "STUB_ENTRY_FAIL=1")
	workload := jsonMap(t, summary["workload"])
	workloadAuthRequire(t, len(jsonStringSlice(t, workload["registration_selector_scope"])) == 0, "entry failure reported selectors %v output=%s", workload["registration_selector_scope"], output)
	workloadAuthRequire(t, workload["registration_alpha_only"] == false, "entry failure reported alpha_only %v", workload["registration_alpha_only"])
}

func workloadAuthWriteSyntheticSummary(t *testing.T, statuses map[string]string, envOverrides map[string]string) map[string]any {
	t.Helper()
	dir := t.TempDir()
	metas := []struct{ name, body string }{
		{"config", `{"validation_result":"pass","error":""}`},
		{"health", `{"status":"pass","http_status":200,"initialized":true,"sealed":false,"storage":"file","error":""}`},
		{"jwt", `{"status":"%s","subject_matches_expected":true,"audience_matches_expected":true,"issuer_matches_expected":true,"issuer_expected_source":"source","issuer_expected_class":"spiffe_trust_domain","issuer_actual_class":"matches_expected","error":""}`},
		{"login", `{"status":"%s","error_class":"unknown","failure_class":"unknown","failure_phase":"","error_count":0,"raw_error_recorded":false,"error":""}`},
		{"lookup", `{"status":"pass","policy_names":["default"],"token_ttl_seconds":300,"error":""}`},
		{"proof", `{"status":"pass","error":""}`},
		{"runtime", `{"status":"pass","path":"p","field":"f","field_present":true,"field_nonempty":true,"field_shape":"string","error":""}`},
		{"revoke", `{"status":"pass","error":""}`},
	}
	paths := make([]string, 0, len(metas))
	for _, meta := range metas {
		status := "pass"
		if value, ok := statuses[meta.name]; ok {
			status = value
		}
		body := meta.body
		if strings.Contains(body, "%s") {
			body = fmt.Sprintf(body, status)
		}
		path := filepath.Join(dir, meta.name+".json")
		workloadAuthWriteTestFile(t, path, body)
		paths = append(paths, fmt.Sprintf("%q", path))
	}
	env := []string{
		"REMOTE_ALPHA_SUMMARY_SCHEMA_VERSION=execution-substrate.remote-alpha.vault-workload-auth-summary.v1",
		"REMOTE_ALPHA_CHECKED_AT=2026-12-23T00:00:00Z", "REMOTE_ALPHA_HOSTNAME=h", "REMOTE_ALPHA_EFFECTIVE_UID=0",
		"REMOTE_ALPHA_VAULT_ADDRESS=https://127.0.0.1", "REMOTE_ALPHA_VAULT_AUTH_MOUNT=jwt", "REMOTE_ALPHA_VAULT_ROLE=service_execution",
		"REMOTE_ALPHA_VAULT_AUDIENCE=vault", "REMOTE_ALPHA_TRUST_DOMAIN=execution.internal", "REMOTE_ALPHA_SPIRE_AGENT_SOCKET_PATH=/run/spire/sockets/agent.sock",
		"REMOTE_ALPHA_SPIRE_AGENT_HEALTHCHECK=pass", "REMOTE_ALPHA_SPIRE_SERVER_HEALTHCHECK=pass", "REMOTE_ALPHA_WORKLOAD_SPIFFE_ID=spiffe://execution.internal/workload",
		"REMOTE_ALPHA_CONTAINER_PROBE_STATUS=not_exercised", "REMOTE_ALPHA_WORKLOAD_ZONE_CONFIG_PATH=/cfg", "REMOTE_ALPHA_PROOF_READ_PATH=p",
		"REMOTE_ALPHA_PROOF_RUNTIME_SECRET_PATH=p", "REMOTE_ALPHA_PROOF_RUNTIME_SECRET_FIELD=f", `REMOTE_ALPHA_LISTENER_ADDRESSES_JSON=["127.0.0.1:443"]`, `REMOTE_ALPHA_SELECTORS_JSON=["unix:uid:0","unix:gid:0"]`,
	}
	for key, value := range envOverrides {
		env = append(env, key+"="+value)
	}
	summaryPath := filepath.Join(dir, "summary.json")
	output, err := runSourcedHelper(t, envWithPath(filepath.Join(dir, "bin"), env...), fmt.Sprintf("remote_alpha_vault_write_summary %q %s", summaryPath, strings.Join(paths, " ")))
	workloadAuthRequire(t, err == nil, "write summary failed: %v\n%s", err, output)
	return readJSONFile(t, summaryPath)
}

func TestRemoteAlphaVaultWorkloadAuthCheckWriteSummaryRules(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]string{"https://127.0.0.1": "443", "https://127.0.0.1:8443": "8443"} {
		out, err := runSourcedHelper(t, envWithPath(filepath.Join(t.TempDir(), "bin"), "REMOTE_ALPHA_VAULT_ADDRESS="+address), "ss() { :; }\nremote_alpha_vault_listener_addresses_json")
		workloadAuthRequire(t, err == nil && strings.TrimSpace(string(out)) == want, "listener port for %q err=%v out=%q", address, err, out)
	}
	summary := workloadAuthWriteSyntheticSummary(t, nil, nil)
	workloadAuthRequire(t, summary["vault_workload_auth_smoke"] == "pass" && jsonMap(t, summary["vault"])["listener_scope_ok"] == true, "default listener scope summary=%v", summary["vault"])
	summary = workloadAuthWriteSyntheticSummary(t, nil, map[string]string{"REMOTE_ALPHA_LISTENER_ADDRESSES_JSON": `["127.0.0.1:8443"]`})
	workloadAuthRequire(t, jsonMap(t, summary["vault"])["listener_scope_ok"] == false, "wrong listener port should not match: %v", summary["vault"])
	for _, failing := range []string{"login", "jwt"} {
		failing := failing
		t.Run(failing, func(t *testing.T) {
			t.Parallel()
			summary := workloadAuthWriteSyntheticSummary(t, map[string]string{failing: "fail"}, nil)
			workloadAuthRequire(t, summary["vault_workload_auth_smoke"] == "fail", "%s fail smoke=%v", failing, summary["vault_workload_auth_smoke"])
		})
	}
}

func TestRemoteAlphaVaultWorkloadAuthCheckRejectsSecretInSummary(t *testing.T) {
	t.Parallel()
	jwt := buildJWT(t, "spiffe://execution.internal/workload", []string{"vault"})
	server, state, ca := startFakeVault(t, jwt, false, remoteAlphaDefaultProofReadPath, remoteAlphaDefaultProofRuntimeSecretPath, remoteAlphaDefaultProofRuntimeSecretField)
	_, summaryPath, output := workloadAuthRunStubbed(t, jwt, server.URL, ca, "", false, "STUB_HOSTNAME="+state.clientToken)
	text := string(output)
	code := workloadAuthStubExitCode(t, output)
	workloadAuthRequire(t, code != 0 && strings.Count(text, "summary contains denied runtime secret material") == 1 && !strings.Contains(text, state.clientToken), "expected summary secret refusal, exit=%d output=%q", code, text)
	_, statErr := os.Stat(summaryPath)
	workloadAuthRequire(t, statErr != nil, "summary should not remain, stat err=%v", statErr)
}
