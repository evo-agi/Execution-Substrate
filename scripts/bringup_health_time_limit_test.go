package scripts_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type bringupHealthTLSServer struct {
	URL     string
	server  *httptest.Server
	stop    chan struct{}
	stopped sync.Once
}

func startBringupHealthTLSServer(
	t *testing.T,
	material NomadCheckTimeLimitTLSMaterial,
	handler func(http.ResponseWriter, *http.Request, <-chan struct{}),
) *bringupHealthTLSServer {
	t.Helper()
	stop := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, stop)
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{material.Certificate},
	}
	server.StartTLS()
	fixture := &bringupHealthTLSServer{
		URL:    server.URL,
		server: server,
		stop:   stop,
	}
	t.Cleanup(func() {
		fixture.stopped.Do(func() {
			close(fixture.stop)
		})
		fixture.server.Close()
	})
	return fixture
}

func bringupHealthWriteCredentials(t *testing.T, material NomadCheckTimeLimitTLSMaterial) (string, string) {
	t.Helper()
	if len(material.Certificate.Certificate) == 0 {
		t.Fatal("TLS material has no leaf certificate")
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: material.Certificate.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(material.Certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	root := t.TempDir()
	certPath := filepath.Join(root, "caller.pem")
	keyPath := filepath.Join(root, "caller-key.pem")
	writeBringupTestFile(t, certPath, certPEM)
	writeBringupTestFile(t, keyPath, keyPEM)
	return certPath, keyPath
}

func bringupHealthEnv(
	material NomadCheckTimeLimitTLSMaterial,
	certPath string,
	keyPath string,
	url string,
	readyTimeoutSeconds string,
	wait bool,
) []string {
	waitForReady := "0"
	if wait {
		waitForReady = "1"
	}
	return []string{
		"BRINGUP_PROFILE=prepare-only",
		"VERIFY_RUNTIME_CONFIG=0",
		"WAIT_FOR_READY=" + waitForReady,
		"READY_TIMEOUT_SECONDS=" + readyTimeoutSeconds,
		"ARS_URL=" + url,
		"EGS_URL=" + url,
		"AGS_URL=" + url,
		"ES_URL=" + url,
		"CA_CERT=" + material.CAFile,
		"CALLER_CERT=" + certPath,
		"CALLER_KEY=" + keyPath,
	}
}

func runBringupHealthCheck(t *testing.T, env []string, home string) (bringupRunResult, time.Duration) {
	t.Helper()
	script := "bash scripts/10_health_check.sh"
	if home != "" {
		script = "export HOME=" + shellQuote(home) + "\n" + script
	}
	start := time.Now()
	result := runBringupScript(t, script, nil, env...)
	return result, time.Since(start)
}

func TestBringupHealthCheckStopsOnSilentServer(t *testing.T) {
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	certPath, keyPath := bringupHealthWriteCredentials(t, material)

	t.Run("takes the connection and never answers", func(t *testing.T) {
		var hits atomic.Int64
		server := startBringupHealthTLSServer(t, material, func(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
			hits.Add(1)
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		})
		env := bringupHealthEnv(material, certPath, keyPath, server.URL, "2", true)
		result, elapsed := runBringupHealthCheck(t, env, "")
		label := "10_health_check.sh silent server"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		wantLine := "artifact-registry: did not answer in time within 2s"
		if got := strings.Count(result.stdout+result.stderr, wantLine); got != 1 {
			t.Fatalf("%s printed %d copies of %q, want 1:\nstdout=%s\nstderr=%s",
				label, got, wantLine, result.stdout, result.stderr)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("%s took %s, want less than 8s:\nstdout=%s\nstderr=%s",
				label, elapsed, result.stdout, result.stderr)
		}
		if hits.Load() < 1 {
			t.Fatalf("%s made no health request", label)
		}
	})

	t.Run("sends the head and then nothing", func(t *testing.T) {
		var hits atomic.Int64
		server := startBringupHealthTLSServer(t, material, func(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{"status":"healthy"`)); err != nil {
				return
			}
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		})
		env := bringupHealthEnv(material, certPath, keyPath, server.URL, "2", true)
		result, elapsed := runBringupHealthCheck(t, env, "")
		label := "10_health_check.sh head then nothing"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		wantLine := "artifact-registry: did not answer in time within 2s"
		if got := strings.Count(result.stdout+result.stderr, wantLine); got != 1 {
			t.Fatalf("%s printed %d copies of %q, want 1:\nstdout=%s\nstderr=%s",
				label, got, wantLine, result.stdout, result.stderr)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("%s took %s, want less than 8s:\nstdout=%s\nstderr=%s",
				label, elapsed, result.stdout, result.stderr)
		}
		if hits.Load() < 1 {
			t.Fatalf("%s made no health request", label)
		}
	})

	t.Run("single check also stops", func(t *testing.T) {
		server := startBringupHealthTLSServer(t, material, func(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		})
		env := bringupHealthEnv(material, certPath, keyPath, server.URL, "2", false)
		result, elapsed := runBringupHealthCheck(t, env, "")
		label := "10_health_check.sh single check"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		wantLine := "artifact-registry: did not answer in time within 2s"
		if got := strings.Count(result.stdout+result.stderr, wantLine); got != 1 {
			t.Fatalf("%s printed %d copies of %q, want 1:\nstdout=%s\nstderr=%s",
				label, got, wantLine, result.stdout, result.stderr)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("%s took %s, want less than 8s:\nstdout=%s\nstderr=%s",
				label, elapsed, result.stdout, result.stderr)
		}
	})

	t.Run("answers in time", func(t *testing.T) {
		var hits atomic.Int64
		server := startBringupHealthTLSServer(t, material, func(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte(`{"status":"healthy","ready":true}`)); err != nil {
				return
			}
		})
		env := bringupHealthEnv(material, certPath, keyPath, server.URL, "2", true)
		result, elapsed := runBringupHealthCheck(t, env, "")
		label := "10_health_check.sh healthy server"
		requireBringupExitCode(t, label, result.err, 0)
		requireBringupNoTraceback(t, label, result)
		for _, line := range []string{
			"artifact-registry: status=healthy ready=true",
			"execution-governance: status=healthy ready=true",
			"artifact-governance: status=healthy ready=true",
			"execution: status=healthy ready=true",
		} {
			if !strings.Contains(result.stdout, line) {
				t.Fatalf("%s output lacks %q:\nstdout=%s\nstderr=%s",
					label, line, result.stdout, result.stderr)
			}
		}
		if strings.Contains(result.stdout+result.stderr, "did not answer in time") {
			t.Fatalf("%s reported a timeout for a healthy server:\nstdout=%s\nstderr=%s",
				label, result.stdout, result.stderr)
		}
		if hits.Load() != 4 {
			t.Fatalf("%s made %d health requests, want 4:\nstdout=%s\nstderr=%s",
				label, hits.Load(), result.stdout, result.stderr)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("%s took %s, want less than 8s:\nstdout=%s\nstderr=%s",
				label, elapsed, result.stdout, result.stderr)
		}
	})
}

func TestBringupHealthCheckIgnoresOperatorCurlrc(t *testing.T) {
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	certPath, keyPath := bringupHealthWriteCredentials(t, material)
	home := t.TempDir()
	writeBringupTestFile(t, filepath.Join(home, ".curlrc"), []byte("location\nmax-time = 60\n"))

	t.Run("redirect is not followed", func(t *testing.T) {
		var slowHits atomic.Int64
		server := startBringupHealthTLSServer(t, material, func(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
			if r.URL.Path == "/slow" {
				slowHits.Add(1)
				select {
				case <-stop:
				case <-r.Context().Done():
				}
				return
			}
			if r.URL.Path != "/health" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Location", "/slow")
			w.WriteHeader(http.StatusFound)
		})
		env := bringupHealthEnv(material, certPath, keyPath, server.URL, "2", false)
		result, elapsed := runBringupHealthCheck(t, env, home)
		label := "10_health_check.sh operator curlrc redirect"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		want := "artifact-registry: health request failed for " + server.URL + "/health: HTTP 302"
		if !strings.Contains(result.stdout+result.stderr, want) {
			t.Fatalf("%s output lacks %q:\nstdout=%s\nstderr=%s",
				label, want, result.stdout, result.stderr)
		}
		if strings.Contains(result.stdout+result.stderr, "did not answer in time") {
			t.Fatalf("%s reported a timeout instead of HTTP 302:\nstdout=%s\nstderr=%s",
				label, result.stdout, result.stderr)
		}
		if slowHits.Load() != 0 {
			t.Fatalf("%s followed the redirect %d times, want 0:\nstdout=%s\nstderr=%s",
				label, slowHits.Load(), result.stdout, result.stderr)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("%s took %s, want less than 8s:\nstdout=%s\nstderr=%s",
				label, elapsed, result.stdout, result.stderr)
		}
	})

	t.Run("max-time in curlrc does not replace the limit", func(t *testing.T) {
		server := startBringupHealthTLSServer(t, material, func(w http.ResponseWriter, r *http.Request, stop <-chan struct{}) {
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		})
		env := bringupHealthEnv(material, certPath, keyPath, server.URL, "2", false)
		result, elapsed := runBringupHealthCheck(t, env, home)
		label := "10_health_check.sh operator curlrc max-time"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		want := "artifact-registry: did not answer in time within 2s"
		if !strings.Contains(result.stdout+result.stderr, want) {
			t.Fatalf("%s output lacks %q:\nstdout=%s\nstderr=%s",
				label, want, result.stdout, result.stderr)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("%s took %s, want less than 8s:\nstdout=%s\nstderr=%s",
				label, elapsed, result.stdout, result.stderr)
		}
	})
}

func TestBringupWaitForServiceReadyUsesRemainingTime(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "remaining-time.log")
	script := `source scripts/internal/bringup.sh
unset SECONDS
SECONDS=0
sleep() { SECONDS=$((SECONDS + 1)); }
check_service_ready_once() {
  printf '%s\n' "$4" >> "$BRINGUP_TEST_REMAINING_TIME_LOG"
  return 1
}
wait_for_service_ready "artifact-registry" "https://ars.invalid:8443" "" 2
`
	result := runBringupScript(t, script, nil,
		"BRINGUP_TEST_REMAINING_TIME_LOG="+logPath,
	)
	label := "wait_for_service_ready remaining time"
	requireBringupExitCode(t, label, result.err, 1)
	requireBringupNoTraceback(t, label, result)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), "2\n1\n"; got != want {
		t.Fatalf("%s remaining-time arguments = %q, want %q:\nstdout=%s\nstderr=%s",
			label, got, want, result.stdout, result.stderr)
	}
}

func TestBringupWorkloadZoneVaultBlobReadTimeLimit(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	blob := `{"vault_config":{"address":"https://vault.internal:8200","auth_mount":"jwt","auth_role":"r","jwt_audience":"a"}}`
	fakeCurl := `#!/bin/sh
printf 'first=%s\n' "${1:-}" >> "$BRINGUP_TEST_CURL_LOG"
while [ $# -gt 0 ]; do
  if [ "$1" = "--max-time" ]; then
    printf 'max-time=%s\n' "$2" >> "$BRINGUP_TEST_CURL_LOG"
    shift 2
    continue
  fi
  shift
done
if [ -n "${BRINGUP_TEST_CURL_EXIT:-}" ]; then
  exit "$BRINGUP_TEST_CURL_EXIT"
fi
printf '%s\n200' '` + blob + `'
`
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fakeCurl), 0o700); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	config, err := json.Marshal(map[string]any{
		"runtime_config": map[string]any{
			"workload_zone_vault_config_ref": map[string]any{"digest": digest},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "es.json")
	writeBringupTestFile(t, configPath, config)
	caPath := filepath.Join(root, "ca.pem")
	certPath := filepath.Join(root, "caller.pem")
	keyPath := filepath.Join(root, "caller-key.pem")
	writeBringupTestFile(t, caPath, []byte("stand-in\n"))
	writeBringupTestFile(t, certPath, []byte("stand-in\n"))
	writeBringupTestFile(t, keyPath, []byte("stand-in\n"))
	script := "source scripts/internal/bringup.sh\ncheck_workload_zone_vault_blob \"$ES_CONFIG\"\n"
	baseEnv := []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"ES_CONFIG=" + configPath,
		"ARS_URL=https://ars.internal:8443",
		"CA_CERT=" + caPath,
		"ARS_READ_CERT=" + certPath,
		"ARS_READ_KEY=" + keyPath,
	}

	t.Run("fixed limit", func(t *testing.T) {
		logPath := filepath.Join(root, "curl-args-success.log")
		env := append(append([]string(nil), baseEnv...), "BRINGUP_TEST_CURL_LOG="+logPath)
		result := runBringupScript(t, script, nil, env...)
		label := "check_workload_zone_vault_blob fixed limit"
		requireBringupExitCode(t, label, result.err, 0)
		requireBringupNoTraceback(t, label, result)
		want := "workload-zone vault blob: digest=" + digest + " vault_ca_bundle=absent ready=true"
		if got := strings.TrimSpace(result.stdout); got != want {
			t.Fatalf("%s stdout = %q, want %q:\nstderr=%s", label, got, want, result.stderr)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := string(data), "first=-q\nmax-time=300\n"; got != want {
			t.Fatalf("%s curl arguments = %q, want %q", label, got, want)
		}
	})

	t.Run("timeout line", func(t *testing.T) {
		logPath := filepath.Join(root, "curl-args-timeout.log")
		env := append(append([]string(nil), baseEnv...),
			"BRINGUP_TEST_CURL_LOG="+logPath,
			"BRINGUP_TEST_CURL_EXIT=28",
		)
		result := runBringupScript(t, script, nil, env...)
		label := "check_workload_zone_vault_blob timeout"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		want := "workload-zone vault blob read failed for digest " + digest +
			": artifact-registry did not answer in time within 300s"
		if got := strings.TrimSpace(result.stderr); got != want {
			t.Fatalf("%s stderr = %q, want %q:\nstdout=%s", label, got, want, result.stdout)
		}
	})
}

func TestBringupRefusesInvalidReadyTimeout(t *testing.T) {
	for _, value := range []string{"0", "-1", "abc", "1.5", "08", " 5", "3601"} {
		for _, script := range []string{"scripts/01_bringup.sh --help", "scripts/10_health_check.sh --help"} {
			result := runBringupScript(t, "bash "+script, nil, "READY_TIMEOUT_SECONDS="+value)
			label := script + " READY_TIMEOUT_SECONDS=" + value
			requireBringupExitCode(t, label, result.err, 1)
			requireBringupNoTraceback(t, label, result)
			want := "READY_TIMEOUT_SECONDS must be a whole number from 1 to 3600: " + value
			if got := strings.TrimSpace(result.stderr); got != want {
				t.Fatalf("%s stderr = %q, want %q", label, got, want)
			}
			if result.stdout != "" {
				t.Errorf("%s printed to stdout: %q", label, result.stdout)
			}
		}
	}
	for _, value := range []string{"1", "3600"} {
		for _, script := range []string{"scripts/01_bringup.sh --help", "scripts/10_health_check.sh --help"} {
			result := runBringupScript(t, "bash "+script, nil, "READY_TIMEOUT_SECONDS="+value)
			label := script + " READY_TIMEOUT_SECONDS=" + value
			requireBringupExitCode(t, label, result.err, 0)
			requireBringupNoTraceback(t, label, result)
			if strings.Contains(result.stderr, "READY_TIMEOUT_SECONDS must be") {
				t.Errorf("%s refused a valid value: %s", label, result.stderr)
			}
		}
	}
	for _, tc := range []struct {
		script string
		extra  string
	}{
		{"bash scripts/01_bringup.sh check", "ARS_CONFIG is required"},
		{"bash scripts/10_health_check.sh", "ARS_URL is required"},
	} {
		result := runBringupScript(t, tc.script, nil, "READY_TIMEOUT_SECONDS=0")
		label := tc.script + " active action"
		requireBringupExitCode(t, label, result.err, 1)
		requireBringupNoTraceback(t, label, result)
		if !strings.Contains(result.stderr, "READY_TIMEOUT_SECONDS must be a whole number from 1 to 3600: 0") {
			t.Fatalf("%s refused with %q, want the timeout refusal", label, result.stderr)
		}
		if strings.Contains(result.stderr, tc.extra) {
			t.Errorf("%s reached the environment check before refusing the timeout: %s", label, result.stderr)
		}
	}
	for _, tc := range []struct {
		script string
		want   string
	}{
		{"bash scripts/01_bringup.sh --help", "READY_TIMEOUT_SECONDS=30            readiness wait timeout per dependency, a whole number"},
		{"bash scripts/10_health_check.sh --help", "READY_TIMEOUT_SECONDS=30            readiness wait timeout per dependency, a whole number from 1 to 3600"},
	} {
		result := runBringupScript(t, tc.script, nil)
		requireBringupExitCode(t, tc.script+" usage", result.err, 0)
		if !strings.Contains(result.stdout, tc.want) {
			t.Errorf("%s usage lacks %q:\n%s", tc.script, tc.want, result.stdout)
		}
	}
}
