package scripts_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const nomadACLDeadlineDriver = `import importlib.util, sys
spec = importlib.util.spec_from_file_location("nomad_acl", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
mod.HTTP_TIMEOUT_SECONDS = float(sys.argv[2])
# The socket owner check has its own tests; this test exercises the request deadline.
mod.require_nomads_socket = lambda sock, nomad_uid, base: None
sys.exit(mod.main(sys.argv[3:]))
`

const nomadACLSlowConnectDriver = `import http.client, importlib.util, os, sys, time
spec = importlib.util.spec_from_file_location("nomad_acl", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
mod.HTTP_TIMEOUT_SECONDS = float(sys.argv[2])
mod.require_nomads_socket = lambda sock, nomad_uid, base: None
real_connect = http.client.HTTPConnection.connect
def slow_connect(self):
    time.sleep(float(os.environ["NOMAD_ACL_CONNECT_DELAY_SECONDS"]))
    real_connect(self)
http.client.HTTPConnection.connect = slow_connect
nomad = mod.Nomad(sys.argv[3], sys.argv[4], 0)
status, payload = nomad.request("GET", sys.argv[5])
print(f"{status} {payload.decode()}")
`

const userIdentityCallServiceDriver = `import importlib.util, json, os, sys, time
spec = importlib.util.spec_from_file_location("ra_user_identity", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
delay = float(os.environ.get("USER_IDENTITY_CONNECT_DELAY_SECONDS", "0"))
if delay > 0:
    real_connect = mod.http.client.HTTPSConnection.connect
    def slow_connect(self):
        time.sleep(delay)
        real_connect(self)
    mod.http.client.HTTPSConnection.connect = slow_connect
with open(sys.argv[2], encoding="utf-8") as layout_file:
    layout = mod.Layout(**json.load(layout_file))
result = mod.call_service(
    layout, sys.argv[3], int(sys.argv[4]), sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8]
)
print(json.dumps(result, sort_keys=True))
`

type hostToolDeadlineSlowAnswer struct {
	head           string
	body           []byte
	trickleHead    bool
	after          []byte
	headThenWait   bool
	noAnswer       bool
	slowPrefix     int
	requestStarted chan time.Time
}

func hostToolDeadlineHTTPResponse(status, contentType string, body []byte) (string, []byte) {
	head := fmt.Sprintf(
		"HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status,
		contentType,
		len(body),
	)
	return head, body
}

func hostToolDeadlinePaddedJSON(raw string, size int) []byte {
	return []byte(raw + strings.Repeat(" ", size-len(raw)))
}

func hostToolDeadlineHostPort(t *testing.T, address string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(strings.TrimPrefix(address, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func startSlowTLSAnswerServer(
	t *testing.T,
	material NomadCheckTimeLimitTLSMaterial,
	answer hostToolDeadlineSlowAnswer,
	delay time.Duration,
) string {
	t.Helper()
	if answer.slowPrefix > len(answer.body) {
		t.Fatalf("slow prefix %d is longer than the %d-byte answer", answer.slowPrefix, len(answer.body))
	}
	if answer.slowPrefix > 0 && answer.trickleHead {
		t.Fatal("a slow prefix needs the head sent at once")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.Certificate},
	})
	stop := make(chan struct{})
	var mu sync.Mutex
	var conns []net.Conn
	var wg sync.WaitGroup
	var connections atomic.Int32
	t.Cleanup(func() {
		close(stop)
		_ = tlsListener.Close()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	writeSlow := func(conn net.Conn, data []byte) bool {
		for _, value := range data {
			if _, err := conn.Write([]byte{value}); err != nil {
				return false
			}
			timer := time.NewTimer(delay)
			select {
			case <-stop:
				timer.Stop()
				return false
			case <-timer.C:
			}
		}
		return true
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			index := connections.Add(1)
			wg.Add(1)
			go func(client net.Conn, index int32) {
				defer wg.Done()
				defer client.Close()
				_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
				reader := bufio.NewReader(client)
				for {
					line, err := reader.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				if index > 1 && answer.after != nil {
					_, _ = client.Write(answer.after)
					return
				}
				if index == 1 && answer.requestStarted != nil {
					select {
					case answer.requestStarted <- time.Now():
					default:
					}
				}
				if answer.noAnswer {
					<-stop
					return
				}
				if answer.trickleHead {
					if writeSlow(client, []byte(answer.head)) {
						_, _ = client.Write(answer.body)
					}
					return
				}
				if _, err := client.Write([]byte(answer.head)); err != nil {
					return
				}
				if answer.headThenWait {
					<-stop
					return
				}
				if answer.slowPrefix > 0 {
					if writeSlow(client, answer.body[:answer.slowPrefix]) {
						<-stop
					}
					return
				}
				writeSlow(client, answer.body)
			}(conn, index)
		}
	}()
	return "https://" + listener.Addr().String()
}

func runNomadACLWithDeadline(t *testing.T, timeout string, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	commandArgs := []string{
		"-I",
		"-c",
		nomadACLDeadlineDriver,
		repoPath("scripts/internal/nomad_acl.py"),
		timeout,
	}
	commandArgs = append(commandArgs, args...)
	command := exec.CommandContext(ctx, "python3", commandArgs...)
	command.Dir = executionSubstrateRepoRoot
	command.Env = []string{"PATH=" + os.Getenv("PATH")}
	command.WaitDelay = 5 * time.Second
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("python timed out: %v\n%s", ctx.Err(), output)
	}
	if err == nil {
		return string(output), 0
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run python: %v\n%s", err, output)
	}
	return string(output), exitError.ExitCode()
}

func TestNomadACLRequestDeadlineEndsSlowAnswers(t *testing.T) {
	const limit = 2 * time.Second
	tokenDir := t.TempDir()
	if err := os.Chmod(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(tokenDir, "es-token")
	if err := os.WriteFile(tokenPath, []byte("5e5f0c1d-2b3a-4c4d-8e9f-a0b1c2d3e4f5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := hostToolDeadlinePaddedJSON(`{"AccessorID":"anonymous"}`, 120)
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	after := []byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	for _, row := range []struct {
		name         string
		trickleHead  bool
		status       string
		limit        time.Duration
		headThenWait bool
		noAnswer     bool
		slowPrefix   int
		measure      bool
	}{
		{name: "head at once then body one byte at a time", trickleHead: false, status: "200 OK", limit: limit},
		{name: "head one byte at a time", trickleHead: true, status: "200 OK", limit: limit},
		{name: "error answer body one byte at a time", trickleHead: false, status: "500 Internal Server Error", limit: limit},
		{name: "head at once then nothing more with the connection open", status: "200 OK", limit: limit, headThenWait: true},
		{name: "request read then no answer at all", status: "200 OK", limit: limit, noAnswer: true},
		{name: "half the limit of body bytes then nothing more", status: "200 OK", limit: 4 * time.Second, slowPrefix: 20, measure: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			head, payload := hostToolDeadlineHTTPResponse(row.status, "application/json", body)
			var requestStarted chan time.Time
			if row.measure {
				requestStarted = make(chan time.Time, 1)
			}
			address := startSlowTLSAnswerServer(t, material, hostToolDeadlineSlowAnswer{
				head:           head,
				body:           payload,
				trickleHead:    row.trickleHead,
				after:          after,
				headThenWait:   row.headThenWait,
				noAnswer:       row.noAnswer,
				slowPrefix:     row.slowPrefix,
				requestStarted: requestStarted,
			}, 100*time.Millisecond)
			start := time.Now()
			output, code := runNomadACLWithDeadline(
				t,
				strconv.FormatFloat(row.limit.Seconds(), 'f', -1, 64),
				"check",
				"--addr",
				address,
				"--ca-file",
				material.CAFile,
				"--es-token-file",
				tokenPath,
				"--nomad-uid",
				strconv.Itoa(os.Geteuid()),
			)
			elapsed := time.Since(start)
			want := fmt.Sprintf("nomad acl: refused: nomad is unreachable at %s: timed out", address)
			if code != 1 || strings.TrimSpace(output) != want {
				t.Fatalf("%s: code=%d output=%q, want exit 1 with %q", row.name, code, output, want)
			}
			if row.measure {
				var requestStart time.Time
				select {
				case requestStart = <-requestStarted:
				default:
					t.Fatalf("%s: the server did not see the request start", row.name)
				}
				measured := time.Since(requestStart)
				bound := row.limit + row.limit/4
				if measured >= bound {
					t.Fatalf("%s: helper ended %s after the request start, want less than %s", row.name, measured, bound)
				}
			} else if elapsed >= 4*row.limit {
				t.Fatalf("%s: helper held for %s, want less than %s", row.name, elapsed, 4*row.limit)
			}
		})
	}
}

func runRuntimeSecurityBoundaryFakeHostWithin(
	t *testing.T,
	host runtimeSecurityBoundaryFakeHost,
	dataDir string,
	timeout time.Duration,
	extraEnv []string,
	args ...string,
) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_runtime_security_boundary_check.sh")
	command := exec.CommandContext(ctx, "/bin/bash", append([]string{scriptPath}, args...)...)
	command.Dir = executionSubstrateRepoRoot
	command.Env = runtimeSecurityBoundaryFakeHostEnvironment(t, host.binDir, dataDir, extraEnv...)
	command.WaitDelay = 5 * time.Second
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("checker timed out: %v\nstdout=%s\nstderr=%s", ctx.Err(), stdout.String(), stderr.String())
	}
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run checker: %v", err)
	}
	return stdout.String(), stderr.String(), exitError.ExitCode()
}

func TestRuntimeSecurityBoundaryNomadAnswerDeadline(t *testing.T) {
	const limit = 2 * time.Second
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	configPath, workloadPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t, host)
	args := []string{"--config-path", configPath, "--workload-zone-config-path", workloadPath}
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	raw := `{"config":{"Datacenter":"dc1","Server":{"Enabled":true}},` +
		`"member":{"name":"nomad-one","addr":"127.0.0.1"},"Pad":"` + strings.Repeat("x", 60) + `"}`
	body := []byte(raw)
	after := []byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	for _, row := range []struct {
		name         string
		trickleHead  bool
		limit        time.Duration
		headThenWait bool
		noAnswer     bool
		slowPrefix   int
		measure      bool
	}{
		{name: "head at once then body one byte at a time", trickleHead: false, limit: limit},
		{name: "head one byte at a time", trickleHead: true, limit: limit},
		{name: "head at once then nothing more with the connection open", limit: limit, headThenWait: true},
		{name: "request read then no answer at all", limit: limit, noAnswer: true},
		{name: "half the limit of body bytes then nothing more", limit: 4 * time.Second, slowPrefix: 20, measure: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			head, payload := hostToolDeadlineHTTPResponse("200 OK", "application/json", body)
			var requestStarted chan time.Time
			if row.measure {
				requestStarted = make(chan time.Time, 1)
			}
			address := startSlowTLSAnswerServer(t, material, hostToolDeadlineSlowAnswer{
				head:           head,
				body:           payload,
				trickleHead:    row.trickleHead,
				after:          after,
				headThenWait:   row.headThenWait,
				noAnswer:       row.noAnswer,
				slowPrefix:     row.slowPrefix,
				requestStarted: requestStarted,
			}, 100*time.Millisecond)
			_, port := hostToolDeadlineHostPort(t, address)
			extraEnv := []string{
				"NOMAD_CACERT=" + material.CAFile,
				"FAKE_NOMAD_PORT=" + port,
				"FAKE_NOMAD_TIMEOUT_SECONDS=" + strconv.FormatFloat(row.limit.Seconds(), 'f', -1, 64),
			}
			start := time.Now()
			stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostWithin(
				t, host, dataDir, 60*time.Second, extraEnv, args...,
			)
			elapsed := time.Since(start)
			if code != 1 {
				t.Fatalf("%s: code=%d stderr=%q, want exit 1", row.name, code, stderr)
			}
			parsed := parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
			nomad := mustJSONMapField(t, mustJSONMapField(t, parsed, "runtime_chain"), "nomad")
			apiError := fmt.Sprint(nomad["api_error"])
			if !strings.Contains(strings.ToLower(apiError), "timed out") ||
				nomad["agent_api_observed"] != false ||
				nomad["node_api_observed"] != false {
				t.Fatalf(
					"%s: api_error=%q agent_observed=%v node_observed=%v, want timed out before any observation",
					row.name,
					apiError,
					nomad["agent_api_observed"],
					nomad["node_api_observed"],
				)
			}
			if row.measure {
				var requestStart time.Time
				select {
				case requestStart = <-requestStarted:
				default:
					t.Fatalf("%s: the server did not see the request start", row.name)
				}
				measured := time.Since(requestStart)
				bound := row.limit + row.limit/4
				if measured >= bound {
					t.Fatalf("%s: checker ended %s after the request start, want less than %s", row.name, measured, bound)
				}
			} else if elapsed >= 4*row.limit {
				t.Fatalf("%s: checker held for %s, want less than %s", row.name, elapsed, 4*row.limit)
			}
		})
	}
}

func TestRuntimeSecurityBoundaryNomadAnswerSizeLimit(t *testing.T) {
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	configPath, workloadPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t, host)
	args := []string{"--config-path", configPath, "--workload-zone-config-path", workloadPath}
	const maxAnswerBytes = 16 * 1024 * 1024
	oversized := bytes.Repeat([]byte(" "), maxAnswerBytes+1)
	caPath, port := startRuntimeSecurityBoundaryNomadServer(t, http.HandlerFunc(
		func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(oversized)
		},
	), "tls13")
	extraEnv := []string{
		"NOMAD_CACERT=" + caPath,
		"FAKE_NOMAD_PORT=" + port,
		"FAKE_NOMAD_TIMEOUT_SECONDS=60",
	}
	stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostWithin(
		t, host, dataDir, 60*time.Second, extraEnv, args...,
	)
	if code != 1 {
		t.Fatalf("oversized Nomad answer: code=%d stderr=%q, want exit 1", code, stderr)
	}
	parsed := parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
	nomad := mustJSONMapField(t, mustJSONMapField(t, parsed, "runtime_chain"), "nomad")
	apiError := fmt.Sprint(nomad["api_error"])
	if apiError != "answer is larger than 16 MiB" ||
		nomad["agent_api_observed"] != false ||
		nomad["node_api_observed"] != false {
		t.Fatalf(
			"oversized Nomad answer: api_error=%q agent_observed=%v node_observed=%v, want size refusal",
			apiError,
			nomad["agent_api_observed"],
			nomad["node_api_observed"],
		)
	}
}

func hostToolDeadlineLayout(t *testing.T, timeout time.Duration) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"request_timeout_seconds": timeout.Seconds()})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "layout.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func hostToolDeadlineClientPair(t *testing.T, material NomadCheckTimeLimitTLSMaterial) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: material.Certificate.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(material.Certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

type hostToolDeadlineUserIdentityResult struct {
	Outcome string `json:"outcome"`
	Status  int    `json:"status"`
	Detail  string `json:"detail"`
}

func startHostToolDeadlineAnswerServer(t *testing.T, material NomadCheckTimeLimitTLSMaterial, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(body))
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.Certificate},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func runUserIdentityCallService(
	t *testing.T,
	layoutPath string,
	host string,
	port string,
	service string,
	certFile string,
	keyFile string,
	serverCA string,
	extraEnv ...string,
) hostToolDeadlineUserIdentityResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(
		ctx,
		"python3",
		"-I",
		"-c",
		userIdentityCallServiceDriver,
		userIdentityModule,
		layoutPath,
		host,
		port,
		service,
		certFile,
		keyFile,
		serverCA,
	)
	command.Dir = executionSubstrateRepoRoot
	command.Env = append([]string{"PATH=" + os.Getenv("PATH")}, extraEnv...)
	command.WaitDelay = 5 * time.Second
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("python timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil {
		t.Fatalf("user identity call failed: %v\n%s", err, output)
	}
	var result hostToolDeadlineUserIdentityResult
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("decode call result: %v\n%s", err, output)
	}
	return result
}

func TestUserIdentityServiceCallDeadline(t *testing.T) {
	const limit = 2 * time.Second
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	certFile, keyFile := hostToolDeadlineClientPair(t, material)
	body := hostToolDeadlinePaddedJSON(`{}`, 120)
	for _, row := range []struct {
		name         string
		trickleHead  bool
		limit        time.Duration
		headThenWait bool
		noAnswer     bool
		slowPrefix   int
		measure      bool
	}{
		{name: "head at once then body one byte at a time", trickleHead: false, limit: limit},
		{name: "head one byte at a time", trickleHead: true, limit: limit},
		{name: "head at once then nothing more with the connection open", limit: limit, headThenWait: true},
		{name: "request read then no answer at all", limit: limit, noAnswer: true},
		{name: "half the limit of body bytes then nothing more", limit: 4 * time.Second, slowPrefix: 20, measure: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			head, payload := hostToolDeadlineHTTPResponse("200 OK", "application/json", body)
			var requestStarted chan time.Time
			if row.measure {
				requestStarted = make(chan time.Time, 1)
			}
			address := startSlowTLSAnswerServer(t, material, hostToolDeadlineSlowAnswer{
				head:           head,
				body:           payload,
				trickleHead:    row.trickleHead,
				headThenWait:   row.headThenWait,
				noAnswer:       row.noAnswer,
				slowPrefix:     row.slowPrefix,
				requestStarted: requestStarted,
			}, 100*time.Millisecond)
			host, port := hostToolDeadlineHostPort(t, address)
			layoutPath := hostToolDeadlineLayout(t, row.limit)
			start := time.Now()
			result := runUserIdentityCallService(
				t, layoutPath, host, port, "es", certFile, keyFile, material.CAFile,
			)
			elapsed := time.Since(start)
			limitSeconds := strconv.FormatFloat(row.limit.Seconds(), 'f', -1, 64)
			wantDetail := fmt.Sprintf("no whole answer from %s:%s within %s seconds", host, port, limitSeconds)
			if result.Outcome != "unreachable" || result.Status != 0 || result.Detail != wantDetail {
				t.Fatalf(
					"%s: result=%+v, want outcome unreachable, status 0, detail %q",
					row.name,
					result,
					wantDetail,
				)
			}
			if row.measure {
				var requestStart time.Time
				select {
				case requestStart = <-requestStarted:
				default:
					t.Fatalf("%s: the server did not see the request start", row.name)
				}
				measured := time.Since(requestStart)
				bound := row.limit + row.limit/4
				if measured >= bound {
					t.Fatalf("%s: helper ended %s after the request start, want less than %s", row.name, measured, bound)
				}
			} else if elapsed >= 4*row.limit {
				t.Fatalf("%s: helper held for %s, want less than %s", row.name, elapsed, 4*row.limit)
			}
		})
	}
}

func TestUserIdentityServiceCallRefusesOversizedAnswer(t *testing.T) {
	const maxResponseBytes = 64 * 1024
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	certFile, keyFile := hostToolDeadlineClientPair(t, material)
	layoutPath := hostToolDeadlineLayout(t, 10*time.Second)
	oversized := bytes.Repeat([]byte("x"), maxResponseBytes+1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(oversized)
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.Certificate},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	host, port := hostToolDeadlineHostPort(t, server.URL)
	result := runUserIdentityCallService(
		t, layoutPath, host, port, "es", certFile, keyFile, material.CAFile,
	)
	wantDetail := fmt.Sprintf("the answer from %s:%s is larger than 64 KiB", host, port)
	if result.Outcome != "unreachable" || result.Status != 0 || result.Detail != wantDetail {
		t.Fatalf(
			"oversized answer: result=%+v, want outcome unreachable, status 0, detail %q",
			result,
			wantDetail,
		)
	}
}

func TestNomadACLRequestDeadlineStartsAfterHandshake(t *testing.T) {
	const limit = 2 * time.Second
	const delay = 3 * time.Second
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	server := startHostToolDeadlineAnswerServer(t, material, `{"ok":true}`)
	host, port := hostToolDeadlineHostPort(t, server.URL)
	address := "https://" + host + ":" + port
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(
		ctx,
		"python3",
		"-I",
		"-c",
		nomadACLSlowConnectDriver,
		repoPath("scripts/internal/nomad_acl.py"),
		strconv.FormatFloat(limit.Seconds(), 'f', -1, 64),
		address,
		material.CAFile,
		"/v1/agent/self",
	)
	command.Dir = executionSubstrateRepoRoot
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"NOMAD_ACL_CONNECT_DELAY_SECONDS=" + strconv.FormatFloat(delay.Seconds(), 'f', -1, 64),
	}
	command.WaitDelay = 5 * time.Second
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("python timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil || strings.TrimSpace(string(output)) != `200 {"ok":true}` {
		t.Fatalf("slow connect then an immediate answer: err=%v output=%q, want HTTP 200 with the answer", err, output)
	}
}

func TestRuntimeSecurityBoundaryNomadConnectDeadlineStartsAfterHandshake(t *testing.T) {
	const limit = 2 * time.Second
	const delay = 3 * time.Second
	host := newRuntimeSecurityBoundaryFakeHost(t)
	dataDir := newRuntimeSecurityBoundaryFakeData(t)
	configPath, workloadPath, _ := writeRuntimeSecurityBoundaryStandardConfig(t, host)
	args := []string{"--config-path", configPath, "--workload-zone-config-path", workloadPath}
	standIn := &runtimeSecurityBoundaryNomadStandIn{}
	caPath, port := startRuntimeSecurityBoundaryNomadServer(t, http.HandlerFunc(standIn.handler), "tls13")
	extraEnv := []string{
		"NOMAD_CACERT=" + caPath,
		"FAKE_NOMAD_PORT=" + port,
		"FAKE_NOMAD_TIMEOUT_SECONDS=" + strconv.FormatFloat(limit.Seconds(), 'f', -1, 64),
		"FAKE_NOMAD_CONNECT_DELAY_SECONDS=" + strconv.FormatFloat(delay.Seconds(), 'f', -1, 64),
	}
	stdout, stderr, code := runRuntimeSecurityBoundaryFakeHostWithin(
		t, host, dataDir, 60*time.Second, extraEnv, args...,
	)
	if code != 1 {
		t.Fatalf("code=%d stderr=%q, want exit 1", code, stderr)
	}
	parsed := parseRuntimeSecurityBoundaryOutput(t, []byte(stdout))
	nomad := mustJSONMapField(t, mustJSONMapField(t, parsed, "runtime_chain"), "nomad")
	apiError := fmt.Sprint(nomad["api_error"])
	if apiError != "" || nomad["agent_api_observed"] != true || nomad["node_api_observed"] != true {
		t.Fatalf("slow connect then immediate answers: api_error=%q agent_observed=%v node_observed=%v",
			apiError, nomad["agent_api_observed"], nomad["node_api_observed"])
	}
	if got := standIn.take(); len(got) != 3 {
		t.Fatalf("requests = %q, want three answered requests", got)
	}
}

func TestUserIdentityServiceCallDeadlineStartsAfterHandshake(t *testing.T) {
	const limit = 2 * time.Second
	const delay = 3 * time.Second
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	certFile, keyFile := hostToolDeadlineClientPair(t, material)
	server := startHostToolDeadlineAnswerServer(t, material, `{}`)
	host, port := hostToolDeadlineHostPort(t, server.URL)
	layoutPath := hostToolDeadlineLayout(t, limit)
	result := runUserIdentityCallService(
		t,
		layoutPath,
		host,
		port,
		"es",
		certFile,
		keyFile,
		material.CAFile,
		"USER_IDENTITY_CONNECT_DELAY_SECONDS="+strconv.FormatFloat(delay.Seconds(), 'f', -1, 64),
	)
	if result.Outcome != "authorized" || result.Status != 200 ||
		result.Detail != "ES accepted the caller and returned its contract" {
		t.Fatalf("slow connect then an immediate answer: result=%+v, want authorized with HTTP 200", result)
	}
}

const hostToolDeadlineSocketDriver = `import io, socket, sys, time
for path in sys.argv[1:]:
    text = open(path, encoding="utf-8").read()
    start = text.index("class _DeadlineRaw")
    rest = text[start:]
    end = len(rest)
    for marker in ("\nclass _NomadsConnection", "\nclass _DeadlineHTTPSConnection", "\ndef call_service"):
        index = rest.find(marker)
        if index >= 0:
            end = min(end, index)
    namespace = {"io": io, "socket": socket, "time": time}
    exec(rest[:end], namespace)
    deadline_socket = namespace["_DeadlineSocket"]
    class FakeSocket:
        def __init__(self, failure=None):
            self.timeouts = []
            self.sent = []
            self.failure = failure
        def settimeout(self, value):
            self.timeouts.append(value)
        def sendall(self, data):
            self.sent.append(data)
            if self.failure is not None:
                raise self.failure
    expired = FakeSocket()
    try:
        deadline_socket(expired, time.monotonic() - 1).sendall(b"request")
    except TimeoutError as error:
        assert str(error) == "timed out", (path, error)
    else:
        raise AssertionError(f"{path}: expired sendall did not time out")
    assert expired.sent == [], (path, expired.sent)
    alive = FakeSocket()
    deadline_socket(alive, time.monotonic() + 5).sendall(b"request")
    assert alive.sent == [b"request"], (path, alive.sent)
    assert len(alive.timeouts) == 1 and 0 < alive.timeouts[0] <= 5, (path, alive.timeouts)
    timed_out = FakeSocket(failure=socket.timeout("synthetic send timeout"))
    try:
        deadline_socket(timed_out, time.monotonic() + 5).sendall(b"request")
    except TimeoutError as error:
        assert str(error) == "timed out", (path, error)
    else:
        raise AssertionError(f"{path}: socket timeout was not mapped to TimeoutError")
print("ok")
`

func TestHostToolRequestDeadlineSocketsBoundSending(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(
		ctx,
		"python3",
		"-I",
		"-c",
		hostToolDeadlineSocketDriver,
		repoPath("scripts/internal/remote_alpha_user_identity.py"),
		repoPath("scripts/internal/nomad_acl.py"),
		repoPath("scripts/internal/remote_alpha_runtime_security_boundary_check.sh"),
	)
	command.Dir = executionSubstrateRepoRoot
	command.Env = []string{"PATH=" + os.Getenv("PATH")}
	command.WaitDelay = 5 * time.Second
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("python timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil || strings.TrimSpace(string(output)) != "ok" {
		t.Fatalf("deadline sockets: err=%v output=%q", err, output)
	}
}

func TestHostToolRequestDeadlinesKeepTheirFormerLimits(t *testing.T) {
	for _, row := range []struct {
		path    string
		pattern string
		former  float64
	}{
		{
			path:    "scripts/internal/nomad_acl.py",
			pattern: `(?m)^HTTP_TIMEOUT_SECONDS = ([0-9.]+)$`,
			former:  10,
		},
		{
			path:    "scripts/internal/remote_alpha_runtime_security_boundary_check.sh",
			pattern: `(?m)^HTTP_TIMEOUT_SECONDS = ([0-9.]+)$`,
			former:  3,
		},
		{
			path:    "scripts/internal/remote_alpha_user_identity.py",
			pattern: `(?m)^    request_timeout_seconds: float = ([0-9.]+)$`,
			former:  15,
		},
	} {
		t.Run(row.path, func(t *testing.T) {
			text := string(mustRead(t, repoPath(row.path)))
			matches := regexp.MustCompile(row.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) != 1 {
				t.Fatalf("%s: found %d deadline definitions, want 1", row.path, len(matches))
			}
			seconds, err := strconv.ParseFloat(matches[0][1], 64)
			if err != nil {
				t.Fatal(err)
			}
			if seconds < row.former {
				t.Fatalf(
					"%s: deadline %v s is shorter than the former %v s timeout",
					row.path,
					seconds,
					row.former,
				)
			}
		})
	}
}
