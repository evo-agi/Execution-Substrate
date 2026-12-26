package scripts_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// The Python Nomad checks in scripts/70_linux_setup.sh and
// scripts/internal/bringup.sh bound each connection and each reading of a
// node detail answer to ten seconds. These tests run those functions against
// a TLS 1.3 Nomad stand-in with a CA of the test, shortening the limit in the
// copied function text so the failure cases do not wait ten seconds.

const (
	NomadCheckTimeLimitNodeID      = "node/1?x y"
	NomadCheckTimeLimitNodeName    = "fixture"
	NomadCheckTimeLimitNodePath    = "/v1/node/node%2F1%3Fx%20y"
	NomadCheckTimeLimitToken       = "9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9"
	NomadCheckTimeLimitShortSecond = "2"
)

const (
	NomadCheckTimeLimitDetailNothing         = "nothing"
	NomadCheckTimeLimitDetailHeaderHalf      = "header-half"
	NomadCheckTimeLimitDetailHeaderHalfStall = "header-half-stall"
	NomadCheckTimeLimitDetailJSONList        = "json-list"
	NomadCheckTimeLimitDetailHTTP500         = "http-500"
	NomadCheckTimeLimitDetailRight           = "right"
	NomadCheckTimeLimitNodesNothing          = "nodes-nothing"
)

const NomadCheckTimeLimitReadyDetail = `{"Attributes":{"cpu.totalcompute":"4000"},` +
	`"Drivers":{"docker":{"Healthy":true,"HealthDescription":"Healthy"}},` +
	`"NodeResources":{"Networks":[{"Mode":"host"}]}}`

const NomadCheckTimeLimitZeroCPUDetail = `{"Attributes":{"cpu.totalcompute":"0"}}`

const NomadCheckTimeLimitAgent = `{"config":{"DevMode":false,"Server":{"JobGCThreshold":"24h","EvalGCThreshold":""}},"stats":{"serf":{"encrypted":"true"}}}`

const NomadCheckTimeLimitReadySummary = "mode=non-dev ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000"

const NomadCheckTimeLimitQualifySummary = "mode=non-dev gossip=encrypted ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000"

var NomadCheckTimeLimitHeredoc = regexp.MustCompile(`<<-?'?([A-Za-z_]+)'?`)

type NomadCheckTimeLimitRequest struct {
	Method string
	Target string
	Token  string
}

type NomadCheckTimeLimitRecorder struct {
	mu       sync.Mutex
	requests []NomadCheckTimeLimitRequest
}

func (r *NomadCheckTimeLimitRecorder) NomadCheckTimeLimitRecord(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, NomadCheckTimeLimitRequest{
		Method: req.Method,
		Target: req.RequestURI,
		Token:  req.Header.Get("X-Nomad-Token"),
	})
}

func (r *NomadCheckTimeLimitRecorder) NomadCheckTimeLimitRequests() []NomadCheckTimeLimitRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]NomadCheckTimeLimitRequest(nil), r.requests...)
}

func NomadCheckTimeLimitWait(r *http.Request, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-r.Context().Done():
		return false
	case <-timer.C:
		return true
	}
}

func NomadCheckTimeLimitWriteHalf(w http.ResponseWriter, r *http.Request, body string, stall bool) {
	full := []byte(body)
	half := len(full) / 2
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(full)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(full[:half])
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if !stall {
		panic(http.ErrAbortHandler)
	}
	if !NomadCheckTimeLimitWait(r, 5*time.Second) {
		return
	}
	_, _ = w.Write(full[half:])
}

type NomadCheckTimeLimitTLSMaterial struct {
	Certificate   tls.Certificate
	CAFile        string
	caKey         *ecdsa.PrivateKey
	caCertificate *x509.Certificate
}

func NomadCheckTimeLimitIssueTLSMaterial(t *testing.T) NomadCheckTimeLimitTLSMaterial {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "NomadCheckTimeLimit CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCertificate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return NomadCheckTimeLimitTLSMaterial{
		Certificate:   tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
		CAFile:        caFile,
		caKey:         caKey,
		caCertificate: caCertificate,
	}
}

func NomadCheckTimeLimitOtherHostMaterial(t *testing.T, material NomadCheckTimeLimitTLSMaterial) NomadCheckTimeLimitTLSMaterial {
	t.Helper()
	if material.caKey == nil || material.caCertificate == nil {
		t.Fatal("TLS material lacks its CA key or certificate")
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "other.invalid"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.2")},
		DNSNames:              []string{"other.invalid"},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, material.caCertificate, &leafKey.PublicKey, material.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return NomadCheckTimeLimitTLSMaterial{
		Certificate:   tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
		CAFile:        material.CAFile,
		caKey:         material.caKey,
		caCertificate: material.caCertificate,
	}
}

func NomadCheckTimeLimitTLSServer(
	t *testing.T,
	material NomadCheckTimeLimitTLSMaterial,
	minVersion uint16,
	maxVersion uint16,
	handler http.Handler,
) (*httptest.Server, *NomadCheckTimeLimitRecorder) {
	t.Helper()
	recorder := &NomadCheckTimeLimitRecorder{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.NomadCheckTimeLimitRecord(r)
		handler.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{material.Certificate},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, recorder
}

func NomadCheckTimeLimitTLSStandIn(t *testing.T, mode string, nodesBody string, detailBody string) (*httptest.Server, string, *NomadCheckTimeLimitRecorder) {
	t.Helper()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	caFile := material.CAFile
	recorder := &NomadCheckTimeLimitRecorder{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.NomadCheckTimeLimitRecord(r)
		target := r.URL.EscapedPath()
		if target == "/v1/nodes" {
			if mode == NomadCheckTimeLimitNodesNothing {
				if NomadCheckTimeLimitWait(r, 5*time.Second) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, nodesBody)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, nodesBody)
			return
		}
		if !strings.HasPrefix(target, "/v1/node/") {
			http.NotFound(w, r)
			return
		}
		switch mode {
		case NomadCheckTimeLimitDetailNothing:
			if NomadCheckTimeLimitWait(r, 5*time.Second) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, detailBody)
			}
		case NomadCheckTimeLimitDetailHeaderHalf:
			NomadCheckTimeLimitWriteHalf(w, r, detailBody, false)
		case NomadCheckTimeLimitDetailHeaderHalfStall:
			NomadCheckTimeLimitWriteHalf(w, r, detailBody, true)
		case NomadCheckTimeLimitDetailJSONList:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "[]")
		case NomadCheckTimeLimitDetailHTTP500:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"boom"}`)
		case NomadCheckTimeLimitDetailRight, NomadCheckTimeLimitNodesNothing:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, detailBody)
		default:
			http.Error(w, "unexpected detail mode", http.StatusInternalServerError)
		}
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.Certificate},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, caFile, recorder
}

func NomadCheckTimeLimitFunction(t *testing.T, text string, name string) string {
	t.Helper()
	start := strings.Index(text, "\n"+name+"() {\n")
	if start < 0 {
		t.Fatalf("script has no %s", name)
	}
	start++
	terminator := ""
	offset := start
	for _, line := range strings.SplitAfter(text[start:], "\n") {
		offset += len(line)
		line = strings.TrimSuffix(line, "\n")
		switch {
		case terminator != "":
			if strings.TrimLeft(line, "\t") == terminator {
				terminator = ""
			}
		case line == "}":
			return text[start:offset]
		default:
			if m := NomadCheckTimeLimitHeredoc.FindStringSubmatch(line); m != nil {
				terminator = m[1]
			}
		}
	}
	t.Fatalf("%s does not end", name)
	return ""
}

func NomadCheckTimeLimitShorten(t *testing.T, function string) string {
	t.Helper()
	const tenSeconds = "HTTP_TIMEOUT_SECONDS = 10"
	if got := strings.Count(function, tenSeconds); got != 1 {
		t.Fatalf("function holds %d copies of %q, want 1", got, tenSeconds)
	}
	return strings.Replace(function, tenSeconds, "HTTP_TIMEOUT_SECONDS = "+NomadCheckTimeLimitShortSecond, 1)
}

func NomadCheckTimeLimitPythonProgram(t *testing.T, function string) string {
	t.Helper()
	const opener = "python3 -I - <<'PY'"
	if got := strings.Count(function, opener); got != 1 {
		t.Fatalf("function holds %d Python programs, want 1", got)
	}
	start := strings.Index(function, opener)
	rest := function[start+len(opener):]
	newline := strings.Index(rest, "\n")
	if newline < 0 {
		t.Fatal("the Python program does not start on a later line")
	}
	programStart := newline + 1
	end := strings.Index(rest[programStart:], "\nPY\n")
	if end < 0 {
		t.Fatal("the Python program does not end")
	}
	return rest[programStart : programStart+end+1]
}

func NomadCheckTimeLimitRunBash(t *testing.T, script string, args []string, env ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	commandArgs := append([]string{"-c", script, "nomad-check-time-limit-test"}, args...)
	command := exec.CommandContext(ctx, "bash", commandArgs...)
	command.Dir = executionSubstrateRepoRoot
	command.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	command.WaitDelay = 5 * time.Second
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("bash timed out: %v\n%s", ctx.Err(), output)
	}
	return string(output), err
}

func NomadCheckTimeLimitRunPython(t *testing.T, program string, args []string, env ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	commandArgs := append([]string{"-I", "-"}, args...)
	command := exec.CommandContext(ctx, "python3", commandArgs...)
	command.Dir = executionSubstrateRepoRoot
	command.Stdin = strings.NewReader(program)
	command.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("python timed out: %v\n%s", ctx.Err(), output)
	}
	return string(output), err
}

func NomadCheckTimeLimitNodesBody() string {
	return fmt.Sprintf(`[{"ID":%q,"Name":%q,"Status":"ready"}]`, NomadCheckTimeLimitNodeID, NomadCheckTimeLimitNodeName)
}

func NomadCheckTimeLimitRequireNoTraceback(t *testing.T, label string, output string) {
	t.Helper()
	if strings.Contains(output, "Traceback") {
		t.Fatalf("%s printed a Python traceback:\n%s", label, output)
	}
}

func NomadCheckTimeLimitRequireExitCode(t *testing.T, label string, err error, want int) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want exit code %d", label, want)
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok || exitError.ExitCode() != want {
		t.Fatalf("%s failed with %v, want exit code %d", label, err, want)
	}
}

func NomadCheckTimeLimitRequireDetailRequest(t *testing.T, requests []NomadCheckTimeLimitRequest) {
	t.Helper()
	if len(requests) == 0 {
		t.Fatal("the stand-in received no request")
	}
	for _, request := range requests {
		if strings.Contains(request.Target, NomadCheckTimeLimitToken) {
			t.Fatalf("the token appeared in the request target %q", request.Target)
		}
		if request.Token != NomadCheckTimeLimitToken {
			t.Fatalf("request %s %s carried token %q, want the token in the header", request.Method, request.Target, request.Token)
		}
	}
	found := false
	for _, request := range requests {
		if request.Method != http.MethodGet {
			t.Fatalf("request %s %s is not a GET", request.Method, request.Target)
		}
		if request.Target == NomadCheckTimeLimitNodePath {
			found = true
		}
	}
	if !found {
		t.Fatalf("requests %v lacked one escaped node detail path %s", requests, NomadCheckTimeLimitNodePath)
	}
}

func NomadCheckTimeLimitRequireFailure(t *testing.T, label string, output string, err error, want ...string) {
	t.Helper()
	NomadCheckTimeLimitRequireExitCode(t, label, err, 1)
	NomadCheckTimeLimitRequireNoTraceback(t, label, output)
	wantDetail := NomadCheckTimeLimitNodeName + "=detail-unavailable:"
	if got := strings.Count(output, wantDetail); got != 1 {
		t.Fatalf("%s printed %d node detail failure lines, want 1:\n%s", label, got, output)
	}
	detailLine := ""
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, wantDetail) {
			detailLine = line
		}
	}
	if strings.TrimSpace(strings.SplitN(detailLine, wantDetail, 2)[1]) == "" {
		t.Fatalf("%s printed an empty detail-unavailable reason: %q", label, detailLine)
	}
	for _, text := range want {
		if !strings.Contains(output, text) {
			t.Fatalf("%s output lacks %q:\n%s", label, text, output)
		}
	}
}

func NomadCheckTimeLimitRunReadySummary(t *testing.T, function string, address string, caFile string, nodesBody string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	leaderPath := filepath.Join(dir, "leader.json")
	nodesPath := filepath.Join(dir, "nodes.json")
	agentPath := filepath.Join(dir, "agent.json")
	tokenPath := filepath.Join(dir, "token")
	files := map[string]string{
		leaderPath: `"127.0.0.1:4647"`,
		nodesPath:  nodesBody,
		agentPath:  NomadCheckTimeLimitAgent,
		tokenPath:  NomadCheckTimeLimitToken + "\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := function + "\nnomad_ready_summary \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6\" || exit $?\n"
	return NomadCheckTimeLimitRunBash(t, script, []string{address, leaderPath, nodesPath, agentPath, tokenPath, caFile})
}

func NomadCheckTimeLimitRunQualify(t *testing.T, function string, address string, caFile string, nodesBody string) (string, error) {
	t.Helper()
	preamble := `sudo() { "$@"; }
systemctl() { return 0; }
restart_nomad() { return 0; }
docker_ready_for_operator() { return 0; }
save_nomad_management_token() { return 0; }
bootstrap_nomad_acl() { return 0; }
finish_nomad_first_start() { return 0; }
require_nomad_listener() { return 0; }
cleanup_tempfiles() { rm -f "$@"; }
nomad_curl() {
  local arg last=""
  for arg in "$@"; do
    last="$arg"
  done
  case "$last" in
    */v1/agent/self) printf '%s\n' "${FAKE_NOMAD_AGENT}" ;;
    */v1/nodes) printf '%s\n' "${FAKE_NOMAD_NODES}" ;;
    */v1/status/leader) printf '"127.0.0.1:4647"\n' ;;
    *) return 1 ;;
  esac
}
nomad_token_curl() {
  shift
  nomad_curl "$@"
}
`
	script := preamble + function + `
if qualify_supported_substrate; then
  printf 'QUALIFY_READY=%s\n' "${SUPPORTED_SUBSTRATE_READY:-}"
else
  printf 'QUALIFY_FAILED\n'
  exit 1
fi
`
	return NomadCheckTimeLimitRunBash(t, script, nil,
		"NOMAD_HTTP_ADDR="+address,
		"NOMAD_QUALIFY_TOKEN="+NomadCheckTimeLimitToken,
		"NOMAD_CACERT="+caFile,
		"FAKE_NOMAD_AGENT="+NomadCheckTimeLimitAgent,
		"FAKE_NOMAD_NODES="+nodesBody,
	)
}

func NomadCheckTimeLimitRunVisibilityDiagnostics(t *testing.T, function string, address string, caFile string) (string, error) {
	t.Helper()
	preamble := `sudo() { "$@"; }
require_nomad_listener() { return 0; }
`
	script := preamble + function + `
report_nomad_cpu_visibility_diagnostics || true
printf 'AFTER\n'
`
	return NomadCheckTimeLimitRunBash(t, script, nil,
		"NOMAD_HTTP_ADDR="+address,
		"NOMAD_QUALIFY_TOKEN="+NomadCheckTimeLimitToken,
		"NOMAD_CACERT="+caFile,
	)
}

func TestNomadCheckTimeLimitScriptUsesTenSecondsAndQuotesNodeID(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	for _, test := range []struct {
		name     string
		text     string
		function string
		opens    int
	}{
		{"report_nomad_cpu_visibility_diagnostics", linuxSetup, "report_nomad_cpu_visibility_diagnostics", 2},
		{"qualify_supported_substrate", linuxSetup, "qualify_supported_substrate", 1},
		{"nomad_ready_summary", bringup, "nomad_ready_summary", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := NomadCheckTimeLimitFunction(t, test.text, test.function)
			if got := strings.Count(function, "HTTP_TIMEOUT_SECONDS = 10"); got != 1 {
				t.Fatalf("%s holds %d copies of HTTP_TIMEOUT_SECONDS = 10, want 1", test.function, got)
			}
			if got := strings.Count(function, "nomad_opener.open("); got != test.opens {
				t.Fatalf("%s opens %d Nomad requests, want %d", test.function, got, test.opens)
			}
			if got := strings.Count(function, "timeout=HTTP_TIMEOUT_SECONDS"); got != test.opens {
				t.Fatalf("%s passes the timeout to %d requests, want %d", test.function, got, test.opens)
			}
			if !strings.Contains(function, "import urllib.parse") {
				t.Fatalf("%s does not import urllib.parse", test.function)
			}
			if got := strings.Count(function, `urllib.parse.quote(node_id, safe="")`); got != 1 {
				t.Fatalf("%s quotes node_id %d times, want 1", test.function, got)
			}
			if strings.Contains(function, "/v1/node/{node_id}") {
				t.Fatalf("%s still puts node_id into the path unquoted", test.function)
			}
		})
	}
}

func TestNomadCheckTimeLimitBringupReadySummaryDetails(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	nodesBody := NomadCheckTimeLimitNodesBody()
	for _, test := range []struct {
		name        string
		mode        string
		detailBody  string
		wantFailure bool
		want        []string
	}{
		{"no answer times out", NomadCheckTimeLimitDetailNothing, NomadCheckTimeLimitReadyDetail, true, []string{"timed out"}},
		{"header and half body break", NomadCheckTimeLimitDetailHeaderHalf, NomadCheckTimeLimitReadyDetail, true, nil},
		{"header and half body stall", NomadCheckTimeLimitDetailHeaderHalfStall, NomadCheckTimeLimitReadyDetail, true, []string{"timed out"}},
		{"JSON list", NomadCheckTimeLimitDetailJSONList, NomadCheckTimeLimitReadyDetail, true, []string{"not a JSON object"}},
		{"HTTP 500", NomadCheckTimeLimitDetailHTTP500, NomadCheckTimeLimitReadyDetail, true, []string{"HTTP 500"}},
		{"right answer", NomadCheckTimeLimitDetailRight, NomadCheckTimeLimitReadyDetail, false, []string{NomadCheckTimeLimitReadySummary}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, caFile, recorder := NomadCheckTimeLimitTLSStandIn(t, test.mode, nodesBody, test.detailBody)
			output, err := NomadCheckTimeLimitRunReadySummary(t, function, server.URL, caFile, nodesBody)
			requests := recorder.NomadCheckTimeLimitRequests()
			if len(requests) != 1 {
				t.Fatalf("nomad_ready_summary made %d requests, want 1: %v\n%s", len(requests), requests, output)
			}
			NomadCheckTimeLimitRequireDetailRequest(t, requests)
			if test.wantFailure {
				NomadCheckTimeLimitRequireFailure(t, test.name, output, err, test.want...)
				return
			}
			if err != nil {
				t.Fatalf("nomad_ready_summary refused the right answer: %v\n%s", err, output)
			}
			NomadCheckTimeLimitRequireNoTraceback(t, test.name, output)
			for _, text := range test.want {
				if !strings.Contains(output, text) {
					t.Fatalf("nomad_ready_summary output lacks %q:\n%s", text, output)
				}
			}
		})
	}
}

func TestNomadCheckTimeLimitQualifySupportedSubstrateDetails(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "qualify_supported_substrate"))
	nodesBody := NomadCheckTimeLimitNodesBody()
	for _, test := range []struct {
		name        string
		mode        string
		detailBody  string
		wantFailure bool
		want        []string
	}{
		{"no answer times out", NomadCheckTimeLimitDetailNothing, NomadCheckTimeLimitReadyDetail, true, []string{"timed out"}},
		{"header and half body break", NomadCheckTimeLimitDetailHeaderHalf, NomadCheckTimeLimitReadyDetail, true, nil},
		{"header and half body stall", NomadCheckTimeLimitDetailHeaderHalfStall, NomadCheckTimeLimitReadyDetail, true, []string{"timed out"}},
		{"JSON list", NomadCheckTimeLimitDetailJSONList, NomadCheckTimeLimitReadyDetail, true, []string{"not a JSON object"}},
		{"HTTP 500", NomadCheckTimeLimitDetailHTTP500, NomadCheckTimeLimitReadyDetail, true, []string{"HTTP 500"}},
		{"right answer", NomadCheckTimeLimitDetailRight, NomadCheckTimeLimitReadyDetail, false, []string{NomadCheckTimeLimitQualifySummary}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, caFile, recorder := NomadCheckTimeLimitTLSStandIn(t, test.mode, nodesBody, test.detailBody)
			output, err := NomadCheckTimeLimitRunQualify(t, function, server.URL, caFile, nodesBody)
			requests := recorder.NomadCheckTimeLimitRequests()
			if len(requests) != 1 {
				t.Fatalf("qualify made %d requests, want 1: %v\n%s", len(requests), requests, output)
			}
			NomadCheckTimeLimitRequireDetailRequest(t, requests)
			if test.wantFailure {
				NomadCheckTimeLimitRequireFailure(t, test.name, output, err, test.want...)
				return
			}
			if err != nil {
				t.Fatalf("qualify refused the right answer: %v\n%s", err, output)
			}
			NomadCheckTimeLimitRequireNoTraceback(t, test.name, output)
			if !strings.Contains(output, "QUALIFY_READY=1") {
				t.Fatalf("qualify did not set SUPPORTED_SUBSTRATE_READY=1:\n%s", output)
			}
			for _, text := range test.want {
				if !strings.Contains(output, text) {
					t.Fatalf("qualify output lacks %q:\n%s", text, output)
				}
			}
		})
	}
}

func TestNomadCheckTimeLimitVisibilityDiagnosticsFunction(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "report_nomad_cpu_visibility_diagnostics"))
	nodesBody := NomadCheckTimeLimitNodesBody()
	for _, test := range []struct {
		name       string
		mode       string
		detailBody string
		wantOutput string
		wantCount  int
	}{
		{"no answer times out", NomadCheckTimeLimitDetailNothing, NomadCheckTimeLimitZeroCPUDetail, "AFTER\n", 2},
		{"header and half body break", NomadCheckTimeLimitDetailHeaderHalf, NomadCheckTimeLimitZeroCPUDetail, "AFTER\n", 2},
		{"header and half body stall", NomadCheckTimeLimitDetailHeaderHalfStall, NomadCheckTimeLimitZeroCPUDetail, "AFTER\n", 2},
		{"JSON list", NomadCheckTimeLimitDetailJSONList, NomadCheckTimeLimitZeroCPUDetail, "AFTER\n", 2},
		{"HTTP 500", NomadCheckTimeLimitDetailHTTP500, NomadCheckTimeLimitZeroCPUDetail, "AFTER\n", 2},
		{"node list times out", NomadCheckTimeLimitNodesNothing, NomadCheckTimeLimitZeroCPUDetail, "AFTER\n", 1},
		{"right answer prints diagnostics", NomadCheckTimeLimitDetailRight, NomadCheckTimeLimitZeroCPUDetail,
			"nomad: ready node(s) still report cpu.totalcompute=0 under the root-managed non-dev service", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, caFile, recorder := NomadCheckTimeLimitTLSStandIn(t, test.mode, nodesBody, test.detailBody)
			output, err := NomadCheckTimeLimitRunVisibilityDiagnostics(t, function, server.URL, caFile)
			if err != nil {
				t.Fatalf("report_nomad_cpu_visibility_diagnostics returned %v:\n%s", err, output)
			}
			NomadCheckTimeLimitRequireNoTraceback(t, test.name, output)
			requests := recorder.NomadCheckTimeLimitRequests()
			if len(requests) != test.wantCount {
				t.Fatalf("%s made %d requests, want %d: %v\n%s", test.name, len(requests), test.wantCount, requests, output)
			}
			if len(requests) > 0 && requests[0].Target != "/v1/nodes" {
				t.Fatalf("%s first request was %q, want /v1/nodes", test.name, requests[0].Target)
			}
			for _, request := range requests {
				if strings.Contains(request.Target, NomadCheckTimeLimitToken) {
					t.Fatalf("the token appeared in the request target %q", request.Target)
				}
				if request.Token != NomadCheckTimeLimitToken {
					t.Fatalf("request %s %s carried token %q, want the token in the header", request.Method, request.Target, request.Token)
				}
			}
			if test.mode != NomadCheckTimeLimitNodesNothing {
				NomadCheckTimeLimitRequireDetailRequest(t, requests)
			}
			if test.mode == NomadCheckTimeLimitDetailRight {
				if !strings.Contains(output, test.wantOutput) || !strings.HasSuffix(output, "AFTER\n") {
					t.Fatalf("diagnostics output lacks %q or the call after it:\n%s", test.wantOutput, output)
				}
				return
			}
			if output != test.wantOutput {
				t.Fatalf("diagnostics did not stay silent and let setup go on: %q", output)
			}
		})
	}
}

func TestNomadCheckTimeLimitVisibilityDiagnosticsProgramHasNoTraceback(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "report_nomad_cpu_visibility_diagnostics"))
	program := NomadCheckTimeLimitPythonProgram(t, function)
	nodesBody := NomadCheckTimeLimitNodesBody()
	for _, mode := range []string{
		NomadCheckTimeLimitDetailNothing,
		NomadCheckTimeLimitDetailHeaderHalf,
		NomadCheckTimeLimitDetailJSONList,
		NomadCheckTimeLimitDetailHTTP500,
	} {
		t.Run(mode, func(t *testing.T) {
			server, caFile, _ := NomadCheckTimeLimitTLSStandIn(t, mode, nodesBody, NomadCheckTimeLimitZeroCPUDetail)
			output, err := NomadCheckTimeLimitRunPython(t, program, []string{server.URL},
				"NOMAD_TOKEN="+NomadCheckTimeLimitToken,
				"NOMAD_CACERT="+caFile,
			)
			if err == nil {
				t.Fatalf("diagnostics program accepted %s:\n%s", mode, output)
			}
			NomadCheckTimeLimitRequireNoTraceback(t, "diagnostics program "+mode, output)
		})
	}
}

const (
	NomadCheckTimeLimitCurlFlags      = "--connect-timeout 5 --max-time 10"
	NomadCheckTimeLimitCurlShortFlags = "--connect-timeout 2 --max-time 2"
	NomadCheckTimeLimitWaitMargin     = 15 * time.Second
)

const (
	NomadCheckTimeLimitHangAfterTLS  = "hang-after-tls"
	NomadCheckTimeLimitHangHandshake = "hang-handshake"
)

const NomadCheckTimeLimitPostureAgent = `{"config":{` +
	`"DevMode":false,"Client":{"Enabled":true,"Options":{"driver.allowlist":"docker"}},` +
	`"Plugins":[{"Name":"docker","Config":{"allow_privileged":false,` +
	`"allow_caps":["chown","dac_override","fowner","kill","setgid","setuid","setpcap"]}}],` +
	`"TLSConfig":{"EnableHTTP":true,"EnableRPC":true,"TLSMinVersion":"tls13",` +
	`"VerifyServerHostname":true,"RPCUpgradeMode":false}},` +
	`"stats":{"serf":{"encrypted":"true"}}}`

func NomadCheckTimeLimitShortenCurl(t *testing.T, function string) string {
	t.Helper()
	if got := strings.Count(function, NomadCheckTimeLimitCurlFlags); got != 1 {
		t.Fatalf("function holds %d copies of %q, want 1", got, NomadCheckTimeLimitCurlFlags)
	}
	return strings.Replace(function, NomadCheckTimeLimitCurlFlags, NomadCheckTimeLimitCurlShortFlags, 1)
}

func NomadCheckTimeLimitTokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(NomadCheckTimeLimitToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func NomadCheckTimeLimitBringupFunctions(t *testing.T, extra ...string) string {
	t.Helper()
	nomadACL := mustRead(t, repoPath("scripts/internal/nomad_acl.sh"))
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	parts := []string{}
	for _, name := range []string{
		"nomad_token_from_file",
		"nomad_curl",
		"nomad_api_get",
		"nomad_acl_state_check",
		"nomad_runtime_posture_check",
	} {
		function := NomadCheckTimeLimitFunction(t, nomadACL, name)
		if name == "nomad_curl" {
			function = NomadCheckTimeLimitShortenCurl(t, function)
		}
		parts = append(parts, function)
	}
	for _, name := range extra {
		parts = append(parts, NomadCheckTimeLimitFunction(t, bringup, name))
	}
	parts = append(parts, "nomad_schedulability_mode_line() { return 0; }\n")
	return strings.Join(parts, "\n")
}

func NomadCheckTimeLimitBootstrapHarness(t *testing.T) string {
	t.Helper()
	text := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	start := strings.Index(text, "# BEGIN nomad_acl_bootstrap")
	end := strings.Index(text, "# END nomad_acl_bootstrap")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("70_linux_setup.sh lacks the nomad_acl_bootstrap block")
	}
	block := NomadCheckTimeLimitShortenCurl(t, text[start:end])
	// The tests in es/app hold how the setup writes its token file; macOS has
	// no flock and no sync -f.
	return block + `
sudo() { "$@"; }
sync() { return 0; }
nomad_management_token_write() { [ -e "$1" ] || (umask 077 && cat >"$1"); }
require_nomad_listener() { return 0; }
`
}

func NomadCheckTimeLimitQualifyHarness(t *testing.T) string {
	t.Helper()
	text := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	start := strings.Index(text, "# BEGIN nomad_acl_bootstrap")
	end := strings.Index(text, "# END nomad_acl_bootstrap")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("70_linux_setup.sh lacks the nomad_acl_bootstrap block")
	}
	block := NomadCheckTimeLimitShortenCurl(t, text[start:end])
	qualify := NomadCheckTimeLimitFunction(t, text, "qualify_supported_substrate")
	stubs := `sudo() { "$@"; }
systemctl() { return 0; }
restart_nomad() { return 0; }
docker_ready_for_operator() { return 0; }
save_nomad_management_token() { return 0; }
bootstrap_nomad_acl() { return 0; }
finish_nomad_first_start() { return 0; }
require_nomad_listener() { return 0; }
cleanup_tempfiles() { rm -f "$@"; }
`
	return block + "\n" + qualify + "\n" + stubs
}

func NomadCheckTimeLimitRunBashTimed(t *testing.T, script string, args []string, env ...string) (string, error, time.Duration) {
	t.Helper()
	start := time.Now()
	output, err := NomadCheckTimeLimitRunBash(t, script, args, env...)
	return output, err, time.Since(start)
}

func NomadCheckTimeLimitStartHangServer(t *testing.T, mode string, material NomadCheckTimeLimitTLSMaterial) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var mu sync.Mutex
	conns := []net.Conn{}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		close(stop)
		_ = listener.Close()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			if mode == NomadCheckTimeLimitHangAfterTLS {
				wg.Add(1)
				go func(raw net.Conn) {
					defer wg.Done()
					tlsConn := tls.Server(raw, &tls.Config{
						MinVersion:   tls.VersionTLS13,
						MaxVersion:   tls.VersionTLS13,
						Certificates: []tls.Certificate{material.Certificate},
					})
					_ = tlsConn.Handshake()
					<-stop
				}(conn)
			}
		}
	}()
	return "https://" + listener.Addr().String()
}

func NomadCheckTimeLimitCurlStandIn(t *testing.T, hangPath string) (*httptest.Server, string, *NomadCheckTimeLimitRecorder) {
	t.Helper()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	nodesBody := NomadCheckTimeLimitNodesBody()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == hangPath {
			NomadCheckTimeLimitWait(r, 5*time.Second)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status/leader":
			_, _ = io.WriteString(w, "\"127.0.0.1:4647\"\n")
		case "/v1/acl/token/self":
			_, _ = io.WriteString(w, `{"AccessorID":"anonymous","Name":"Anonymous Token","Type":"client"}`+"\n")
		case "/v1/acl/policy/anonymous":
			http.NotFound(w, r)
		case "/v1/agent/self":
			_, _ = io.WriteString(w, NomadCheckTimeLimitPostureAgent+"\n")
		case "/v1/nodes":
			_, _ = io.WriteString(w, nodesBody+"\n")
		default:
			http.NotFound(w, r)
		}
	})
	server, recorder := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13, handler)
	return server, material.CAFile, recorder
}

func NomadCheckTimeLimitRequestPaths(requests []NomadCheckTimeLimitRequest) []string {
	paths := make([]string, 0, len(requests))
	for _, request := range requests {
		paths = append(paths, request.Target)
	}
	return paths
}

func NomadCheckTimeLimitRequireRequestTokens(t *testing.T, label string, requests []NomadCheckTimeLimitRequest) {
	t.Helper()
	for _, request := range requests {
		if strings.Contains(request.Target, NomadCheckTimeLimitToken) {
			t.Fatalf("%s put the token into the request target %q", label, request.Target)
		}
		want := ""
		if request.Target == "/v1/agent/self" || request.Target == "/v1/nodes" {
			want = NomadCheckTimeLimitToken
		}
		if request.Token != want {
			t.Fatalf("%s request %s %s carried token %q, want %q", label, request.Method, request.Target, request.Token, want)
		}
	}
}

func NomadCheckTimeLimitRunHangFunction(t *testing.T, kind string, address string, caFile string) (string, error, time.Duration, int) {
	t.Helper()
	dir := t.TempDir()
	tokenFile := NomadCheckTimeLimitTokenFile(t)
	baseEnv := []string{
		"NOMAD_CACERT=" + caFile,
	}
	switch kind {
	case "check_nomad_ready_once":
		script := NomadCheckTimeLimitBringupFunctions(t, "check_nomad_ready_once") + "\ncheck_nomad_ready_once || exit $?\n"
		env := append(baseEnv, "NOMAD_ADDR="+address, "NOMAD_TOKEN_FILE="+tokenFile)
		output, err, elapsed := NomadCheckTimeLimitRunBashTimed(t, script, nil, env...)
		return output, err, elapsed, 0
	case "wait_for_nomad_leader":
		script := NomadCheckTimeLimitBringupFunctions(t, "wait_for_nomad_leader") + "\nwait_for_nomad_leader 1 || exit $?\n"
		env := append(baseEnv, "NOMAD_ADDR="+address)
		output, err, elapsed := NomadCheckTimeLimitRunBashTimed(t, script, nil, env...)
		return output, err, elapsed, 1
	case "wait_for_nomad_ready":
		script := NomadCheckTimeLimitBringupFunctions(t, "check_nomad_ready_once", "wait_for_nomad_ready") + "\nwait_for_nomad_ready 1 || exit $?\n"
		env := append(baseEnv, "NOMAD_ADDR="+address, "NOMAD_TOKEN_FILE="+tokenFile)
		output, err, elapsed := NomadCheckTimeLimitRunBashTimed(t, script, nil, env...)
		return output, err, elapsed, 1
	case "bootstrap_nomad_acl":
		script := NomadCheckTimeLimitBootstrapHarness(t) + "\nbootstrap_nomad_acl || exit $?\n"
		env := append(baseEnv,
			"NOMAD_HTTP_ADDR="+address,
			"NOMAD_ACL_DIR="+dir,
			"NOMAD_ACL_MANAGEMENT_TOKEN_FILE="+filepath.Join(dir, "management-token"),
			"NOMAD_LEADER_WAIT_SECONDS=1",
			"NOMAD_SERVICE_UID="+strconv.Itoa(os.Geteuid()),
		)
		output, err, elapsed := NomadCheckTimeLimitRunBashTimed(t, script, nil, env...)
		return output, err, elapsed, 1
	case "qualify_supported_substrate":
		script := NomadCheckTimeLimitQualifyHarness(t) + `
if qualify_supported_substrate; then
  printf 'QUALIFY_READY=%s\n' "${SUPPORTED_SUBSTRATE_READY:-}"
else
  printf 'QUALIFY_FAILED\n'
  exit 1
fi
`
		env := append(baseEnv,
			"NOMAD_HTTP_ADDR="+address,
			"NOMAD_QUALIFY_TOKEN="+NomadCheckTimeLimitToken,
		)
		output, err, elapsed := NomadCheckTimeLimitRunBashTimed(t, script, nil, env...)
		return output, err, elapsed, 0
	default:
		t.Fatalf("unknown hanging function %q", kind)
	}
	return "", nil, 0, 0
}

func NomadCheckTimeLimitRunQualifyCurl(t *testing.T, address string, caFile string) (string, error, time.Duration) {
	t.Helper()
	script := NomadCheckTimeLimitQualifyHarness(t) + `
if qualify_supported_substrate; then
  printf 'QUALIFY_READY=%s\n' "${SUPPORTED_SUBSTRATE_READY:-}"
else
  printf 'QUALIFY_FAILED\n'
  exit 1
fi
`
	return NomadCheckTimeLimitRunBashTimed(t, script, nil,
		"NOMAD_HTTP_ADDR="+address,
		"NOMAD_CACERT="+caFile,
		"NOMAD_QUALIFY_TOKEN="+NomadCheckTimeLimitToken,
	)
}

func NomadCheckTimeLimitRunCheckCurl(t *testing.T, address string, caFile string) (string, error, time.Duration) {
	t.Helper()
	script := NomadCheckTimeLimitBringupFunctions(t, "check_nomad_ready_once") + "\ncheck_nomad_ready_once || exit $?\n"
	return NomadCheckTimeLimitRunBashTimed(t, script, nil,
		"NOMAD_ADDR="+address,
		"NOMAD_CACERT="+caFile,
		"NOMAD_TOKEN_FILE="+NomadCheckTimeLimitTokenFile(t),
	)
}

func NomadCheckTimeLimitRawTLSServer(t *testing.T, material NomadCheckTimeLimitTLSMaterial, payload string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.Certificate},
	})
	var mu sync.Mutex
	conns := []net.Conn{}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = tlsListener.Close()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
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
			wg.Add(1)
			go func(client net.Conn) {
				defer wg.Done()
				defer client.Close()
				buffer := make([]byte, 4096)
				_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = client.Read(buffer)
				_, _ = io.WriteString(client, payload)
			}(conn)
		}
	}()
	return "https://" + listener.Addr().String()
}

func NomadCheckTimeLimitRunWrongDetailCheck(
	t *testing.T,
	check string,
	bringupFunction string,
	qualifyFunction string,
	detailBody string,
) NomadCheckTimeLimitDetailResult {
	t.Helper()
	nodesBody := NomadCheckTimeLimitNodesBody()
	server, caFile, recorder := NomadCheckTimeLimitTLSStandIn(t, NomadCheckTimeLimitDetailRight, nodesBody, detailBody)
	switch check {
	case "nomad_ready_summary":
		output, err := NomadCheckTimeLimitRunReadySummary(t, bringupFunction, server.URL, caFile, nodesBody)
		return NomadCheckTimeLimitDetailResult{
			Check:    check,
			Output:   output,
			Err:      err,
			Requests: recorder.NomadCheckTimeLimitRequests(),
		}
	case "qualify_supported_substrate":
		output, err := NomadCheckTimeLimitRunQualify(t, qualifyFunction, server.URL, caFile, nodesBody)
		return NomadCheckTimeLimitDetailResult{
			Check:    check,
			Output:   output,
			Err:      err,
			Requests: recorder.NomadCheckTimeLimitRequests(),
		}
	default:
		t.Fatalf("unknown node detail check %q", check)
	}
	return NomadCheckTimeLimitDetailResult{}
}

func NomadCheckTimeLimitRunWrongDetail(t *testing.T, bringupFunction string, qualifyFunction string, detailBody string) []NomadCheckTimeLimitDetailResult {
	t.Helper()
	checks := []string{"nomad_ready_summary", "qualify_supported_substrate"}
	results := []NomadCheckTimeLimitDetailResult{}
	for _, check := range checks {
		results = append(results, NomadCheckTimeLimitRunWrongDetailCheck(t, check, bringupFunction, qualifyFunction, detailBody))
	}
	return results
}

func NomadCheckTimeLimitRequireCurlTLS13(t *testing.T) {
	t.Helper()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	server, _ := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	script := "curl --noproxy '*' --proto =https --tlsv1.3 --cacert \"$1\" --capath /dev/null --max-time 2 --silent --show-error \"$2\"\n"
	output, err := NomadCheckTimeLimitRunBash(t, script, []string{material.CAFile, server.URL})
	if err == nil {
		return
	}
	if strings.Contains(output, "was not found built-in") || strings.Contains(output, "curl: (4)") {
		t.Skipf("curl on this host does not support --tlsv1.3: %v output=%s", err, strings.TrimSpace(output))
	}
	t.Fatalf("curl could not reach a TLS 1.3 stand-in with Nomad's CA: %v output=%s", err, output)
}

type NomadCheckTimeLimitDetailResult struct {
	Check    string
	Output   string
	Err      error
	Requests []NomadCheckTimeLimitRequest
}

func NomadCheckTimeLimitDetailWithPart(part string, value string) string {
	attributes := `{"cpu.totalcompute":"4000"}`
	drivers := `{"docker":{"Healthy":true,"HealthDescription":"Healthy"}}`
	nodeResources := `{"Networks":[{"Mode":"host"}]}`
	switch part {
	case "Attributes":
		attributes = value
	case "Drivers":
		drivers = value
	case "Drivers.docker":
		drivers = `{"docker":` + value + `}`
	case "NodeResources":
		nodeResources = value
	case "NodeResources.Networks":
		nodeResources = `{"Networks":` + value + `}`
	default:
		return ""
	}
	return `{"Attributes":` + attributes + `,"Drivers":` + drivers + `,"NodeResources":` + nodeResources + `}`
}

func NomadCheckTimeLimitValidNomadHandler(detailBody string) http.Handler {
	nodesBody := NomadCheckTimeLimitNodesBody()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/nodes":
			_, _ = io.WriteString(w, nodesBody)
		case strings.HasPrefix(r.URL.Path, "/v1/node/"):
			_, _ = io.WriteString(w, detailBody)
		default:
			http.NotFound(w, r)
		}
	})
}

func NomadCheckTimeLimitProxyCounter(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int64
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			_ = conn.Close()
		}
	}()
	return "http://" + listener.Addr().String(), &count
}

func NomadCheckTimeLimitNodeProgram(t *testing.T, kind string, bringupFunction string, qualifyFunction string, diagnosticsFunction string) string {
	t.Helper()
	switch kind {
	case "nomad_ready_summary":
		return NomadCheckTimeLimitPythonProgram(t, bringupFunction)
	case "qualify_supported_substrate":
		return NomadCheckTimeLimitPythonProgram(t, qualifyFunction)
	case "report_nomad_cpu_visibility_diagnostics":
		return NomadCheckTimeLimitPythonProgram(t, diagnosticsFunction)
	default:
		t.Fatalf("unknown node program %q", kind)
	}
	return ""
}

func NomadCheckTimeLimitRunNodeProgram(t *testing.T, kind string, program string, address string, caFile string, extraEnv ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	leaderPath := filepath.Join(dir, "leader.json")
	nodesPath := filepath.Join(dir, "nodes.json")
	agentPath := filepath.Join(dir, "agent.json")
	tokenPath := filepath.Join(dir, "token")
	files := map[string]string{
		leaderPath: `"127.0.0.1:4647"`,
		nodesPath:  NomadCheckTimeLimitNodesBody(),
		agentPath:  NomadCheckTimeLimitAgent,
		tokenPath:  NomadCheckTimeLimitToken + "\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := append([]string{}, extraEnv...)
	args := []string{}
	switch kind {
	case "nomad_ready_summary":
		args = []string{address, leaderPath, nodesPath, agentPath, tokenPath, caFile}
	case "qualify_supported_substrate":
		env = append(env, "NOMAD_TOKEN="+NomadCheckTimeLimitToken, "NOMAD_CACERT="+caFile)
		args = []string{address, leaderPath, agentPath, nodesPath}
	case "report_nomad_cpu_visibility_diagnostics":
		env = append(env, "NOMAD_TOKEN="+NomadCheckTimeLimitToken, "NOMAD_CACERT="+caFile)
		args = []string{address}
	default:
		t.Fatalf("unknown node program %q", kind)
	}
	return NomadCheckTimeLimitRunPython(t, program, args, env...)
}

func TestNomadCheckTimeLimitCurlFunctionsPassBothLimits(t *testing.T) {
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	binDir := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "curl-args")
	fakeCurl := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$FAKE_NOMAD_CHECK_TIME_LIMIT_CURL_ARGS\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte(fakeCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	nomadACL := mustRead(t, repoPath("scripts/internal/nomad_acl.sh"))
	for _, test := range []struct {
		name string
		text string
		env  []string
	}{
		{
			name: "70_linux_setup.sh",
			text: linuxSetup,
			env:  []string{"NOMAD_CACERT=" + material.CAFile},
		},
		{
			name: "internal/nomad_acl.sh",
			text: nomadACL,
			env: []string{
				"NOMAD_ADDR=https://127.0.0.1:4646",
				"NOMAD_CACERT=" + material.CAFile,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := NomadCheckTimeLimitFunction(t, test.text, "nomad_curl")
			if got := strings.Count(function, NomadCheckTimeLimitCurlFlags); got != 1 {
				t.Fatalf("%s nomad_curl holds %d copies of %q, want 1", test.name, got, NomadCheckTimeLimitCurlFlags)
			}
			script := function + "\nnomad_curl --fail --silent https://127.0.0.1:9/v1/nodes\n"
			env := append([]string{}, test.env...)
			env = append(env, "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			env = append(env, "FAKE_NOMAD_CHECK_TIME_LIMIT_CURL_ARGS="+argsFile)
			if err := os.Remove(argsFile); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			output, err := NomadCheckTimeLimitRunBash(t, script, nil, env...)
			if err != nil {
				t.Fatalf("%s nomad_curl failed with the fake curl: %v output=%s", test.name, err, output)
			}
			data, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			foundConnect := false
			foundMax := false
			for index := 0; index+1 < len(args); index++ {
				if args[index] == "--connect-timeout" && args[index+1] == "5" {
					foundConnect = true
				}
				if args[index] == "--max-time" && args[index+1] == "10" {
					foundMax = true
				}
			}
			if !foundConnect || !foundMax {
				t.Fatalf("%s nomad_curl passed args %q, want --connect-timeout 5 and --max-time 10", test.name, args)
			}
		})
	}
}

func TestNomadCheckTimeLimitFunctionsStopOnHangingServer(t *testing.T) {
	functions := []struct {
		name   string
		want   func(address string) string
		isWait bool
	}{
		{
			name: "check_nomad_ready_once",
			want: func(address string) string {
				return "nomad: leader request failed for " + address + "/v1/status/leader"
			},
		},
		{
			name: "wait_for_nomad_leader",
			want: func(address string) string {
				return "nomad: no leader at " + address + " within 1s"
			},
			isWait: true,
		},
		{
			name: "wait_for_nomad_ready",
			want: func(address string) string {
				return "nomad: leader request failed for " + address + "/v1/status/leader"
			},
			isWait: true,
		},
		{
			name: "bootstrap_nomad_acl",
			want: func(address string) string {
				return "nomad: no leader within 1s, so this run stops here"
			},
			isWait: true,
		},
		{
			name: "qualify_supported_substrate",
			want: func(address string) string {
				return "nomad: leader request failed for " + address + "/v1/status/leader"
			},
		},
	}
	for _, mode := range []string{NomadCheckTimeLimitHangAfterTLS, NomadCheckTimeLimitHangHandshake} {
		t.Run(mode, func(t *testing.T) {
			material := NomadCheckTimeLimitIssueTLSMaterial(t)
			for _, function := range functions {
				t.Run(function.name, func(t *testing.T) {
					NomadCheckTimeLimitRequireCurlTLS13(t)
					address := NomadCheckTimeLimitStartHangServer(t, mode, material)
					output, err, elapsed, waitSeconds := NomadCheckTimeLimitRunHangFunction(t, function.name, address, material.CAFile)
					NomadCheckTimeLimitRequireExitCode(t, function.name+" "+mode, err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, function.name+" "+mode, output)
					want := function.want(address)
					if !strings.Contains(output, want) {
						t.Fatalf("%s against a hanging %s server did not print %q: %v output=%s", function.name, mode, want, err, output)
					}
					if function.isWait {
						bound := time.Duration(waitSeconds)*time.Second + 2*time.Second + NomadCheckTimeLimitWaitMargin
						if elapsed >= bound {
							t.Fatalf("%s took %s, want less than %s (%ds wait plus one 2s try plus margin)", function.name, elapsed, bound, waitSeconds)
						}
					}
				})
			}
		})
	}
}

func TestNomadCheckTimeLimitBootstrapLeaderDeadline(t *testing.T) {
	NomadCheckTimeLimitRequireCurlTLS13(t)
	const waitSeconds = 6
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	address := NomadCheckTimeLimitStartHangServer(t, NomadCheckTimeLimitHangAfterTLS, material)
	aclDir := t.TempDir()
	management := filepath.Join(aclDir, "management-token")
	script := NomadCheckTimeLimitBootstrapHarness(t) + "\nbootstrap_nomad_acl || exit $?\n"
	output, err, elapsed := NomadCheckTimeLimitRunBashTimed(t, script, nil,
		"NOMAD_HTTP_ADDR="+address,
		"NOMAD_CACERT="+material.CAFile,
		"NOMAD_ACL_DIR="+aclDir,
		"NOMAD_ACL_MANAGEMENT_TOKEN_FILE="+management,
		"NOMAD_LEADER_WAIT_SECONDS="+strconv.Itoa(waitSeconds),
		"NOMAD_SERVICE_UID="+strconv.Itoa(os.Geteuid()),
	)
	want := "nomad: no leader within 6s, so this run stops here"
	NomadCheckTimeLimitRequireExitCode(t, "bootstrap deadline", err, 1)
	if !strings.Contains(output, want) {
		t.Fatalf("bootstrap without a leader did not refuse with %q: %v output=%s", want, err, output)
	}
	NomadCheckTimeLimitRequireNoTraceback(t, "bootstrap deadline", output)
	bound := time.Duration(waitSeconds)*time.Second + 2*time.Second + 10*time.Second
	if elapsed >= bound {
		t.Fatalf("bootstrap leader wait took %s, want less than %s (wait plus one try plus margin)", elapsed, bound)
	}
	if _, err := os.Lstat(management); !os.IsNotExist(err) {
		t.Fatalf("bootstrap saved a secret without a leader: %v", err)
	}
}

func TestNomadCheckTimeLimitCurlCallsNameTheHangingRequest(t *testing.T) {
	checkRows := []struct {
		name  string
		path  string
		paths []string
		want  func(address string) string
	}{
		{
			name:  "leader",
			path:  "/v1/status/leader",
			paths: []string{"/v1/status/leader"},
			want: func(address string) string {
				return "nomad: leader request failed for " + address + "/v1/status/leader"
			},
		},
		{
			name:  "acl self",
			path:  "/v1/acl/token/self",
			paths: []string{"/v1/status/leader", "/v1/acl/token/self"},
			want: func(address string) string {
				return "nomad: ACL self request failed for " + address + "/v1/acl/token/self"
			},
		},
		{
			name:  "anonymous policy",
			path:  "/v1/acl/policy/anonymous",
			paths: []string{"/v1/status/leader", "/v1/acl/token/self", "/v1/acl/policy/anonymous"},
			want: func(address string) string {
				return "nomad: an anonymous ACL policy exists or could not be checked (HTTP 000)"
			},
		},
		{
			name:  "agent self",
			path:  "/v1/agent/self",
			paths: []string{"/v1/status/leader", "/v1/acl/token/self", "/v1/acl/policy/anonymous", "/v1/agent/self"},
			want: func(address string) string {
				return "nomad: agent self request failed for " + address + "/v1/agent/self"
			},
		},
		{
			name:  "nodes",
			path:  "/v1/nodes",
			paths: []string{"/v1/status/leader", "/v1/acl/token/self", "/v1/acl/policy/anonymous", "/v1/agent/self", "/v1/nodes"},
			want: func(address string) string {
				return "nomad: node request failed for " + address + "/v1/nodes"
			},
		},
	}
	for _, row := range checkRows {
		t.Run("check_nomad_ready_once "+row.name, func(t *testing.T) {
			NomadCheckTimeLimitRequireCurlTLS13(t)
			server, caFile, recorder := NomadCheckTimeLimitCurlStandIn(t, row.path)
			output, err, _ := NomadCheckTimeLimitRunCheckCurl(t, server.URL, caFile)
			NomadCheckTimeLimitRequireExitCode(t, "check_nomad_ready_once "+row.name, err, 1)
			NomadCheckTimeLimitRequireNoTraceback(t, "check_nomad_ready_once "+row.name, output)
			requests := recorder.NomadCheckTimeLimitRequests()
			if got, want := strings.Join(NomadCheckTimeLimitRequestPaths(requests), ", "), strings.Join(row.paths, ", "); got != want {
				t.Fatalf("check_nomad_ready_once requests were %q, want %q:\n%s", got, want, output)
			}
			NomadCheckTimeLimitRequireRequestTokens(t, "check_nomad_ready_once "+row.name, requests)
			if want := row.want(server.URL); !strings.Contains(output, want) {
				t.Fatalf("check output lacks %q: %v output=%s", want, err, output)
			}
		})
	}
	qualifyRows := []struct {
		name  string
		path  string
		paths []string
		want  func(address string) string
	}{
		{
			name:  "leader",
			path:  "/v1/status/leader",
			paths: []string{"/v1/status/leader"},
			want: func(address string) string {
				return "nomad: leader request failed for " + address + "/v1/status/leader"
			},
		},
		{
			name:  "agent self",
			path:  "/v1/agent/self",
			paths: []string{"/v1/status/leader", "/v1/agent/self"},
			want: func(address string) string {
				return "nomad: agent self request failed for " + address + "/v1/agent/self"
			},
		},
		{
			name:  "nodes",
			path:  "/v1/nodes",
			paths: []string{"/v1/status/leader", "/v1/agent/self", "/v1/nodes"},
			want: func(address string) string {
				return "nomad: node request failed for " + address + "/v1/nodes"
			},
		},
	}
	for _, row := range qualifyRows {
		t.Run("qualify_supported_substrate "+row.name, func(t *testing.T) {
			NomadCheckTimeLimitRequireCurlTLS13(t)
			server, caFile, recorder := NomadCheckTimeLimitCurlStandIn(t, row.path)
			output, err, _ := NomadCheckTimeLimitRunQualifyCurl(t, server.URL, caFile)
			NomadCheckTimeLimitRequireExitCode(t, "qualify_supported_substrate "+row.name, err, 1)
			NomadCheckTimeLimitRequireNoTraceback(t, "qualify_supported_substrate "+row.name, output)
			requests := recorder.NomadCheckTimeLimitRequests()
			if got, want := strings.Join(NomadCheckTimeLimitRequestPaths(requests), ", "), strings.Join(row.paths, ", "); got != want {
				t.Fatalf("qualify requests were %q, want %q:\n%s", got, want, output)
			}
			NomadCheckTimeLimitRequireRequestTokens(t, "qualify_supported_substrate "+row.name, requests)
			if want := row.want(server.URL); !strings.Contains(output, want) {
				t.Fatalf("qualify output lacks %q: %v output=%s", want, err, output)
			}
		})
	}
}

func TestNomadCheckTimeLimitBootstrapLostAnswerKeepsSecret(t *testing.T) {
	NomadCheckTimeLimitRequireCurlTLS13(t)
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	aclDir := t.TempDir()
	management := filepath.Join(aclDir, "management-token")
	var mu sync.Mutex
	bootstrapBodies := []string{}
	bootstrapRequests := 0
	firstHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status/leader":
			_, _ = io.WriteString(w, "\"127.0.0.1:4647\"\n")
		case "/v1/acl/token/self":
			http.Error(w, "token not found", http.StatusForbidden)
		case "/v1/acl/bootstrap":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			bootstrapRequests++
			bootstrapBodies = append(bootstrapBodies, string(body))
			mu.Unlock()
			NomadCheckTimeLimitWait(r, 5*time.Second)
		default:
			http.NotFound(w, r)
		}
	})
	firstServer, firstRecorder := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13, firstHandler)
	script := NomadCheckTimeLimitBootstrapHarness(t) + "\nsave_nomad_management_token && bootstrap_nomad_acl || exit $?\n"
	env := func(address string) []string {
		return []string{
			"NOMAD_HTTP_ADDR=" + address,
			"NOMAD_CACERT=" + material.CAFile,
			"NOMAD_ACL_DIR=" + aclDir,
			"NOMAD_ACL_MANAGEMENT_TOKEN_FILE=" + management,
			"NOMAD_LEADER_WAIT_SECONDS=5",
			"NOMAD_SERVICE_UID=" + strconv.Itoa(os.Geteuid()),
		}
	}
	output, err := NomadCheckTimeLimitRunBash(t, script, nil, env(firstServer.URL)...)
	NomadCheckTimeLimitRequireExitCode(t, "bootstrap lost answer", err, 1)
	if !strings.Contains(output, "nomad acl: bootstrap returned HTTP 000:") {
		t.Fatalf("bootstrap timeout did not take the failed bootstrap path: %v output=%s", err, output)
	}
	NomadCheckTimeLimitRequireNoTraceback(t, "bootstrap lost answer", output)
	saved, err := os.ReadFile(management)
	if err != nil {
		t.Fatalf("bootstrap timeout removed the saved secret: %v output=%s", err, output)
	}
	snapshot := string(saved)
	secret := strings.TrimSpace(snapshot)
	if secret == "" {
		t.Fatalf("bootstrap saved an empty secret: %q", snapshot)
	}
	requests := firstRecorder.NomadCheckTimeLimitRequests()
	wantPaths := "/v1/status/leader, /v1/acl/token/self, /v1/acl/bootstrap"
	if len(requests) != 3 {
		t.Fatalf("first bootstrap made %d request(s), want 3: %v\n%s", len(requests), requests, output)
	}
	if got := strings.Join(NomadCheckTimeLimitRequestPaths(requests), ", "); got != wantPaths {
		t.Fatalf("first bootstrap requests were %q, want %q:\n%s", got, wantPaths, output)
	}
	if requests[1].Token != secret {
		t.Fatalf("bootstrap token/self request carried %q, want the saved secret %q", requests[1].Token, secret)
	}
	for _, request := range requests {
		if strings.Contains(request.Target, secret) {
			t.Fatalf("bootstrap put the secret into the request target %q", request.Target)
		}
	}
	mu.Lock()
	gotBootstrapBodies := append([]string(nil), bootstrapBodies...)
	gotBootstrapRequests := bootstrapRequests
	mu.Unlock()
	if gotBootstrapRequests != 1 || len(gotBootstrapBodies) != 1 {
		t.Fatalf("first Nomad saw %d bootstrap request(s) with bodies %q, want 1", gotBootstrapRequests, gotBootstrapBodies)
	}
	wantBody := fmt.Sprintf("{\"BootstrapSecret\":\"%s\"}\n", secret)
	if gotBootstrapBodies[0] != wantBody {
		t.Fatalf("raw bootstrap request body %q, want %q", gotBootstrapBodies[0], wantBody)
	}
	var secondMu sync.Mutex
	secondPaths := []string{}
	secondBootstrap := 0
	secondHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondMu.Lock()
		secondPaths = append(secondPaths, r.URL.Path)
		if r.URL.Path == "/v1/acl/bootstrap" {
			secondBootstrap++
		}
		secondMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status/leader":
			_, _ = io.WriteString(w, "\"127.0.0.1:4647\"\n")
		case "/v1/acl/token/self":
			if r.Header.Get("X-Nomad-Token") != secret {
				http.Error(w, "token not found", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"AccessorID":"management","Type":"management"}`+"\n")
		case "/v1/acl/bootstrap":
			http.Error(w, "bootstrap must not be called", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})
	secondServer, _ := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13, secondHandler)
	output, err = NomadCheckTimeLimitRunBash(t, script, nil, env(secondServer.URL)...)
	if err != nil || !strings.Contains(output, "nomad acl: enforced; management token in "+management+" (root only)") {
		t.Fatalf("the second run did not succeed with the saved secret: %v output=%s", err, output)
	}
	NomadCheckTimeLimitRequireNoTraceback(t, "bootstrap rerun", output)
	secondMu.Lock()
	gotSecondPaths := append([]string(nil), secondPaths...)
	gotSecondBootstrap := secondBootstrap
	secondMu.Unlock()
	if gotSecondBootstrap != 0 {
		t.Fatalf("the second run sent %d bootstrap request(s): %q", gotSecondBootstrap, gotSecondPaths)
	}
	if got := strings.Join(gotSecondPaths, ", "); got != "/v1/status/leader, /v1/acl/token/self" {
		t.Fatalf("second run requests were %q, want only leader and token/self", got)
	}
	kept, err := os.ReadFile(management)
	if err != nil {
		t.Fatalf("second run removed the saved secret: %v output=%s", err, output)
	}
	if string(kept) != snapshot {
		t.Fatalf("the saved secret changed from %q to %q", snapshot, string(kept))
	}
}

func TestNomadCheckTimeLimitDetailReasonIsBoundedAndEscaped(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	bringupFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	qualifyFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "qualify_supported_substrate"))
	nodesBody := NomadCheckTimeLimitNodesBody()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	payloads := []struct {
		name          string
		payload       string
		wantSubstring string
		wantExact     string
	}{
		{"not HTTP with line break", "garbage line\n\n", "garbage line", ""},
		{"blank first line", "\n\n", "", ""},
		{"long first line", strings.Repeat("x", 5000) + "\n\n", "", strings.Repeat("x", 200)},
		{"escape character", "junk\x1b[31m\n\n", "\\x1b", ""},
		{"200 escape characters", strings.Repeat("\x1b", 200) + "\n\n", "", strings.Repeat("\\x1b", 50)},
	}
	for _, payload := range payloads {
		t.Run(payload.name, func(t *testing.T) {
			address := NomadCheckTimeLimitRawTLSServer(t, material, payload.payload)
			checks := []struct {
				name  string
				lines int
				run   func(t *testing.T) (string, error)
			}{
				{
					name:  "nomad_ready_summary",
					lines: 2,
					run: func(t *testing.T) (string, error) {
						return NomadCheckTimeLimitRunReadySummary(t, bringupFunction, address, material.CAFile, nodesBody)
					},
				},
				{
					name:  "qualify_supported_substrate",
					lines: 3,
					run: func(t *testing.T) (string, error) {
						return NomadCheckTimeLimitRunQualify(t, qualifyFunction, address, material.CAFile, nodesBody)
					},
				},
			}
			for _, check := range checks {
				t.Run(check.name, func(t *testing.T) {
					output, err := check.run(t)
					NomadCheckTimeLimitRequireExitCode(t, check.name, err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, check.name+" "+payload.name, output)
					marker := NomadCheckTimeLimitNodeName + "=detail-unavailable:"
					if got := strings.Count(output, marker); got != 1 {
						t.Fatalf("%s printed %d detail-unavailable reasons, want 1: %v output=%s", check.name, got, err, output)
					}
					lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
					if len(lines) != check.lines {
						t.Fatalf("%s printed %d lines, want %d (reason on one line): %q", check.name, len(lines), check.lines, output)
					}
					reason := ""
					for _, line := range lines {
						if index := strings.Index(line, marker); index >= 0 {
							reason = line[index+len(marker):]
						}
					}
					if reason == "" {
						t.Fatalf("%s printed an empty detail-unavailable reason: %q", check.name, output)
					}
					if count := utf8.RuneCountInString(reason); count > 200 {
						t.Fatalf("%s printed a %d-character reason, want at most 200: %q", check.name, count, reason)
					}
					for _, character := range reason {
						if character < 0x20 || character == 0x7f {
							t.Fatalf("%s printed a raw control character %q in the reason: %q", check.name, character, reason)
						}
					}
					if payload.wantSubstring != "" && !strings.Contains(reason, payload.wantSubstring) {
						t.Fatalf("%s reason %q lacks %q", check.name, reason, payload.wantSubstring)
					}
					if payload.wantExact != "" && reason != payload.wantExact {
						t.Fatalf("%s reason is %q, want %q", check.name, reason, payload.wantExact)
					}
				})
			}
		})
	}
}

type nomadDisplayNameRow struct {
	name        string
	nameJSON    string
	idJSON      string
	wantShown   string
	wantSuccess bool
}

func nomadDisplayNameRows() []nomadDisplayNameRow {
	return []nomadDisplayNameRow{
		{
			name:        "line break",
			nameJSON:    `"line\nbreak"`,
			idJSON:      `"node-1"`,
			wantShown:   `line\nbreak`,
			wantSuccess: true,
		},
		{
			name:        "escape character",
			nameJSON:    `"esc\u001b"`,
			idJSON:      `"node-1"`,
			wantShown:   `esc\x1b`,
			wantSuccess: true,
		},
		{
			name:        "carriage return",
			nameJSON:    `"car\rriage"`,
			idJSON:      `"node-1"`,
			wantShown:   `car\rriage`,
			wantSuccess: true,
		},
		{
			name:        "lone surrogate",
			nameJSON:    `"lone\ud800"`,
			idJSON:      `"node-1"`,
			wantShown:   `lone\ud800`,
			wantSuccess: true,
		},
		{
			name:        "text direction",
			nameJSON:    `"dir\u202eend"`,
			idJSON:      `"node-1"`,
			wantShown:   `dir\u202eend`,
			wantSuccess: true,
		},
		{
			name:        "plain name with an umlaut",
			nameJSON:    `"Grüße  node"`,
			idJSON:      `"node-1"`,
			wantShown:   "Grüße  node",
			wantSuccess: true,
		},
		{
			name:        "trimmed ends",
			nameJSON:    `" \t padded  name\n "`,
			idJSON:      `"node-1"`,
			wantShown:   "padded  name",
			wantSuccess: true,
		},
		{
			name:        "blank name falls back to ID with escapes",
			nameJSON:    `"   "`,
			idJSON:      `"id\nwith\u001b"`,
			wantShown:   `id\nwith\x1b`,
			wantSuccess: true,
		},
		{
			name:        "missing name falls back to ID",
			nameJSON:    `null`,
			idJSON:      `"node-1"`,
			wantShown:   "node-1",
			wantSuccess: true,
		},
		{
			name:        "empty name and ID show unknown",
			nameJSON:    `""`,
			idJSON:      `""`,
			wantShown:   "unknown",
			wantSuccess: false,
		},
		{
			name:        "long plain name",
			nameJSON:    `"` + strings.Repeat("a", 201) + `"`,
			idJSON:      `"node-1"`,
			wantShown:   strings.Repeat("a", 200),
			wantSuccess: true,
		},
		{
			name:        "long escaped name",
			nameJSON:    `"` + strings.Repeat(`\u001b`, 60) + `"`,
			idJSON:      `"node-1"`,
			wantShown:   strings.Repeat(`\x1b`, 50),
			wantSuccess: true,
		},
	}
}

func runBringupNomadDisplayCheck(
	t *testing.T,
	function string,
	address string,
	caFile string,
	leader string,
	nodes string,
) bringupRunResult {
	t.Helper()
	root := t.TempDir()
	leaderPath := filepath.Join(root, "leader.json")
	nodesPath := filepath.Join(root, "nodes.json")
	agentPath := filepath.Join(root, "agent.json")
	tokenPath := filepath.Join(root, "token")
	writeBringupTestFile(t, leaderPath, []byte(leader))
	writeBringupTestFile(t, nodesPath, []byte(nodes))
	writeBringupTestFile(t, agentPath, []byte(NomadCheckTimeLimitAgent))
	writeBringupTestFile(t, tokenPath, []byte(NomadCheckTimeLimitToken+"\n"))
	args := []string{address, leaderPath, nodesPath, agentPath, tokenPath, caFile}
	return runBringupExtractedFunction(t, function, "nomad_ready_summary", args...)
}

func runLinuxSetupQualifyDisplayCheck(
	t *testing.T,
	function string,
	address string,
	caFile string,
	leader string,
	nodes string,
	agent string,
) bringupRunResult {
	t.Helper()
	preamble := `sudo() { "$@"; }
systemctl() { return 0; }
restart_nomad() { return 0; }
docker_ready_for_operator() { return 0; }
save_nomad_management_token() { return 0; }
bootstrap_nomad_acl() { return 0; }
finish_nomad_first_start() { return 0; }
require_nomad_listener() { return 0; }
cleanup_tempfiles() { rm -f "$@"; }
nomad_curl() {
  local arg last=""
  for arg in "$@"; do
    last="$arg"
  done
  case "$last" in
    */v1/agent/self) printf '%s\n' "${FAKE_NOMAD_AGENT}" ;;
    */v1/nodes) printf '%s\n' "${FAKE_NOMAD_NODES}" ;;
    */v1/status/leader) printf '%s\n' "${FAKE_NOMAD_LEADER}" ;;
    *) return 1 ;;
  esac
}
nomad_token_curl() {
  shift
  nomad_curl "$@"
}
`
	script := preamble + function + `
if qualify_supported_substrate; then
  printf 'QUALIFY_READY=%s\n' "${SUPPORTED_SUBSTRATE_READY:-}"
else
  printf 'QUALIFY_FAILED\n'
  exit 1
fi
`
	return runBringupScript(t, script, nil,
		"NOMAD_HTTP_ADDR="+address,
		"NOMAD_QUALIFY_TOKEN="+NomadCheckTimeLimitToken,
		"NOMAD_CACERT="+caFile,
		"FAKE_NOMAD_AGENT="+agent,
		"FAKE_NOMAD_NODES="+nodes,
		"FAKE_NOMAD_LEADER="+leader,
	)
}

func requireNomadDisplayOutput(
	t *testing.T,
	label string,
	result bringupRunResult,
	wantStdout string,
	wantStderr string,
	wantExit int,
) {
	t.Helper()
	requireBringupExitCode(t, label, result.err, wantExit)
	requireBringupNoTraceback(t, label, result)
	if result.stdout != wantStdout {
		t.Fatalf("%s stdout = %q, want %q", label, result.stdout, wantStdout)
	}
	if result.stderr != wantStderr {
		t.Fatalf("%s stderr = %q, want %q", label, result.stderr, wantStderr)
	}
}

func nomadDisplayDetailBody(descriptionJSON string) string {
	return `{"Attributes":{"cpu.totalcompute":"4000"},` +
		`"Drivers":{"docker":{"Healthy":false,"HealthDescription":` + descriptionJSON + `}},` +
		`"NodeResources":{"Networks":[{"Mode":"host"}]}}`
}

func TestBringupNomadReadySummaryEscapesDisplayedValues(t *testing.T) {
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	defaultLeader := `"127.0.0.1:4647"`
	defaultNodes := NomadCheckTimeLimitNodesBody()
	for _, row := range nomadDisplayNameRows() {
		t.Run(row.name, func(t *testing.T) {
			singleNodes := fmt.Sprintf(
				`[{"ID":%s,"Name":%s,"Status":"ready"}]`,
				row.idJSON,
				row.nameJSON,
			)
			if row.wantSuccess {
				server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
					t,
					NomadCheckTimeLimitDetailRight,
					singleNodes,
					NomadCheckTimeLimitReadyDetail,
				)
				result := runBringupNomadDisplayCheck(
					t,
					function,
					server.URL,
					caFile,
					defaultLeader,
					singleNodes,
				)
				wantStdout := fmt.Sprintf(
					"nomad: leader=127.0.0.1:4647 mode=non-dev ready_nodes=1 schedulable_nodes=1 "+
						"%s:cpu.totalcompute=4000\n",
					row.wantShown,
				)
				requireNomadDisplayOutput(t, "nomad_ready_summary "+row.name, result, wantStdout, "", 0)
			}
			twoNodes := fmt.Sprintf(
				`[{"ID":%s,"Name":%s,"Status":"ready"},`+
					`{"ID":"node-2","Name":"second-node","Status":"ready"}]`,
				row.idJSON,
				row.nameJSON,
			)
			caFile := NomadCheckTimeLimitIssueTLSMaterial(t).CAFile
			result := runBringupNomadDisplayCheck(
				t,
				function,
				"https://127.0.0.1:1",
				caFile,
				defaultLeader,
				twoNodes,
			)
			wantStderr := fmt.Sprintf(
				"nomad: 2 ready client nodes (%s, second-node); ES supports exactly one: stop the others\n",
				row.wantShown,
			)
			requireNomadDisplayOutput(
				t,
				"nomad_ready_summary "+row.name+" two ready nodes",
				result,
				"",
				wantStderr,
				1,
			)
		})
	}
	t.Run("leader with control characters", func(t *testing.T) {
		leader := `"lead\ner\u001b\r\u202e\ud800"`
		wantLeader := `lead\ner\x1b\r\u202e\ud800`
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			NomadCheckTimeLimitReadyDetail,
		)
		result := runBringupNomadDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			leader,
			defaultNodes,
		)
		wantStdout := fmt.Sprintf(
			"nomad: leader=%s mode=non-dev ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000\n",
			wantLeader,
		)
		requireNomadDisplayOutput(t, "nomad_ready_summary leader", result, wantStdout, "", 0)
	})
	t.Run("leader longer than 200 characters", func(t *testing.T) {
		leader := `"` + strings.Repeat("l", 250) + `"`
		wantLeader := strings.Repeat("l", 200)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			NomadCheckTimeLimitReadyDetail,
		)
		result := runBringupNomadDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			leader,
			defaultNodes,
		)
		wantStdout := fmt.Sprintf(
			"nomad: leader=%s mode=non-dev ready_nodes=1 schedulable_nodes=1 fixture:cpu.totalcompute=4000\n",
			wantLeader,
		)
		requireNomadDisplayOutput(t, "nomad_ready_summary long leader", result, wantStdout, "", 0)
	})
	t.Run("driver message with control characters", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`"bad\ner\u001b\r\u202e\ud800\u00fc"`)
		wantDescription := "bad\\ner\\x1b\\r\\u202e\\ud800ü"
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runBringupNomadDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network\n" +
			"nomad: fixture=docker:" + wantDescription + "\n"
		requireNomadDisplayOutput(t, "nomad_ready_summary driver message", result, "", wantStderr, 1)
	})
	t.Run("driver message longer than 200 characters", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`"` + strings.Repeat("d", 250) + `"`)
		wantDescription := strings.Repeat("d", 200)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runBringupNomadDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network\n" +
			"nomad: fixture=docker:" + wantDescription + "\n"
		requireNomadDisplayOutput(t, "nomad_ready_summary long driver message", result, "", wantStderr, 1)
	})
	t.Run("blank driver message falls back to unhealthy", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`"   "`)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runBringupNomadDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network\n" +
			"nomad: fixture=docker:unhealthy\n"
		requireNomadDisplayOutput(t, "nomad_ready_summary blank driver message", result, "", wantStderr, 1)
	})
	t.Run("non-string driver message is printed", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`7`)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runBringupNomadDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network\n" +
			"nomad: fixture=docker:7\n"
		requireNomadDisplayOutput(t, "nomad_ready_summary non-string driver message", result, "", wantStderr, 1)
	})
}

func TestLinuxSetupQualifyEscapesDisplayedValues(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	function := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "qualify_supported_substrate"))
	defaultLeader := `"127.0.0.1:4647"`
	defaultNodes := NomadCheckTimeLimitNodesBody()
	for _, row := range nomadDisplayNameRows() {
		t.Run(row.name, func(t *testing.T) {
			singleNodes := fmt.Sprintf(
				`[{"ID":%s,"Name":%s,"Status":"ready"}]`,
				row.idJSON,
				row.nameJSON,
			)
			if row.wantSuccess {
				server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
					t,
					NomadCheckTimeLimitDetailRight,
					singleNodes,
					NomadCheckTimeLimitReadyDetail,
				)
				result := runLinuxSetupQualifyDisplayCheck(
					t,
					function,
					server.URL,
					caFile,
					defaultLeader,
					singleNodes,
					NomadCheckTimeLimitAgent,
				)
				wantStdout := "==> Enabling and starting Nomad\n" +
					fmt.Sprintf(
						"nomad: leader=127.0.0.1:4647 mode=non-dev gossip=encrypted ready_nodes=1 "+
							"schedulable_nodes=1 %s:cpu.totalcompute=4000\n",
						row.wantShown,
					) +
					"QUALIFY_READY=1\n"
				requireNomadDisplayOutput(t, "qualify "+row.name, result, wantStdout, "", 0)
			}
			twoNodes := fmt.Sprintf(
				`[{"ID":%s,"Name":%s,"Status":"ready"},`+
					`{"ID":"node-2","Name":"second-node","Status":"ready"}]`,
				row.idJSON,
				row.nameJSON,
			)
			caFile := NomadCheckTimeLimitIssueTLSMaterial(t).CAFile
			result := runLinuxSetupQualifyDisplayCheck(
				t,
				function,
				"https://127.0.0.1:1",
				caFile,
				defaultLeader,
				twoNodes,
				NomadCheckTimeLimitAgent,
			)
			wantStderr := fmt.Sprintf(
				"nomad: 2 ready client nodes (%s, second-node); ES supports exactly one: stop the others\n",
				row.wantShown,
			)
			requireNomadDisplayOutput(
				t,
				"qualify "+row.name+" two ready nodes",
				result,
				"==> Enabling and starting Nomad\nQUALIFY_FAILED\n",
				wantStderr,
				1,
			)
		})
	}
	t.Run("leader with control characters", func(t *testing.T) {
		leader := `"lead\ner\u001b\r\u202e\ud800"`
		wantLeader := `lead\ner\x1b\r\u202e\ud800`
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			NomadCheckTimeLimitReadyDetail,
		)
		result := runLinuxSetupQualifyDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			leader,
			defaultNodes,
			NomadCheckTimeLimitAgent,
		)
		wantStdout := "==> Enabling and starting Nomad\n" +
			fmt.Sprintf(
				"nomad: leader=%s mode=non-dev gossip=encrypted ready_nodes=1 "+
					"schedulable_nodes=1 fixture:cpu.totalcompute=4000\n",
				wantLeader,
			) +
			"QUALIFY_READY=1\n"
		requireNomadDisplayOutput(t, "qualify leader", result, wantStdout, "", 0)
	})
	t.Run("leader longer than 200 characters", func(t *testing.T) {
		leader := `"` + strings.Repeat("l", 250) + `"`
		wantLeader := strings.Repeat("l", 200)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			NomadCheckTimeLimitReadyDetail,
		)
		result := runLinuxSetupQualifyDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			leader,
			defaultNodes,
			NomadCheckTimeLimitAgent,
		)
		wantStdout := "==> Enabling and starting Nomad\n" +
			fmt.Sprintf(
				"nomad: leader=%s mode=non-dev gossip=encrypted ready_nodes=1 "+
					"schedulable_nodes=1 fixture:cpu.totalcompute=4000\n",
				wantLeader,
			) +
			"QUALIFY_READY=1\n"
		requireNomadDisplayOutput(t, "qualify long leader", result, wantStdout, "", 0)
	})
	t.Run("driver message with control characters", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`"bad\ner\u001b\r\u202e\ud800\u00fc"`)
		wantDescription := "bad\\ner\\x1b\\r\\u202e\\ud800ü"
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runLinuxSetupQualifyDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
			NomadCheckTimeLimitAgent,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network; " +
			"fixture=docker:" + wantDescription + "\n"
		requireNomadDisplayOutput(
			t,
			"qualify driver message",
			result,
			"==> Enabling and starting Nomad\nQUALIFY_FAILED\n",
			wantStderr,
			1,
		)
	})
	t.Run("driver message longer than 200 characters", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`"` + strings.Repeat("d", 250) + `"`)
		wantDescription := strings.Repeat("d", 200)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runLinuxSetupQualifyDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
			NomadCheckTimeLimitAgent,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network; " +
			"fixture=docker:" + wantDescription + "\n"
		requireNomadDisplayOutput(
			t,
			"qualify long driver message",
			result,
			"==> Enabling and starting Nomad\nQUALIFY_FAILED\n",
			wantStderr,
			1,
		)
	})
	t.Run("blank driver message falls back to unhealthy", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`"   "`)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runLinuxSetupQualifyDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
			NomadCheckTimeLimitAgent,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network; " +
			"fixture=docker:unhealthy\n"
		requireNomadDisplayOutput(
			t,
			"qualify blank driver message",
			result,
			"==> Enabling and starting Nomad\nQUALIFY_FAILED\n",
			wantStderr,
			1,
		)
	})
	t.Run("non-string driver message is printed", func(t *testing.T) {
		detailBody := nomadDisplayDetailBody(`7`)
		server, caFile, _ := NomadCheckTimeLimitTLSStandIn(
			t,
			NomadCheckTimeLimitDetailRight,
			defaultNodes,
			detailBody,
		)
		result := runLinuxSetupQualifyDisplayCheck(
			t,
			function,
			server.URL,
			caFile,
			defaultLeader,
			defaultNodes,
			NomadCheckTimeLimitAgent,
		)
		wantStderr := "nomad: no ready client nodes with positive cpu.totalcompute, healthy docker driver and a host-mode network; " +
			"fixture=docker:7\n"
		requireNomadDisplayOutput(
			t,
			"qualify non-string driver message",
			result,
			"==> Enabling and starting Nomad\nQUALIFY_FAILED\n",
			wantStderr,
			1,
		)
	})
}

func TestNomadCheckTimeLimitWrongDetailPartsAreRefused(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	bringupFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	qualifyFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "qualify_supported_substrate"))
	parts := []struct {
		name   string
		values []struct {
			kind  string
			value string
		}
	}{
		{
			name: "Attributes",
			values: []struct {
				kind  string
				value string
			}{
				{"string", `"x"`},
				{"list", `[]`},
				{"number", `7`},
			},
		},
		{
			name: "Drivers",
			values: []struct {
				kind  string
				value string
			}{
				{"string", `"x"`},
				{"list", `[]`},
				{"number", `7`},
			},
		},
		{
			name: "Drivers.docker",
			values: []struct {
				kind  string
				value string
			}{
				{"string", `"x"`},
				{"list", `[]`},
				{"number", `7`},
			},
		},
		{
			name: "NodeResources",
			values: []struct {
				kind  string
				value string
			}{
				{"string", `"x"`},
				{"list", `[]`},
				{"number", `7`},
			},
		},
		{
			name: "NodeResources.Networks",
			values: []struct {
				kind  string
				value string
			}{
				{"string", `"x"`},
				{"list", `["x"]`},
				{"number", `7`},
			},
		},
	}
	for _, part := range parts {
		for _, value := range part.values {
			t.Run(part.name+" "+value.kind, func(t *testing.T) {
				detailBody := NomadCheckTimeLimitDetailWithPart(part.name, value.value)
				if detailBody == "" {
					t.Fatalf("test built no detail for part %q", part.name)
				}
				results := NomadCheckTimeLimitRunWrongDetail(t, bringupFunction, qualifyFunction, detailBody)
				for _, result := range results {
					label := result.Check + " " + part.name + " " + value.kind
					NomadCheckTimeLimitRequireExitCode(t, label, result.Err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, label, result.Output)
					want := NomadCheckTimeLimitNodeName + "=detail-unavailable:not a JSON object"
					if got := strings.Count(result.Output, want); got != 1 {
						t.Fatalf("%s printed %d copies of %q, want 1: %v output=%s", label, got, want, result.Err, result.Output)
					}
					for _, forbidden := range []string{"=cpu.totalcompute:", "=docker:", "=no-host-network:"} {
						if strings.Contains(result.Output, forbidden) {
							t.Fatalf("%s also printed %q: %v output=%s", label, forbidden, result.Err, result.Output)
						}
					}
					if len(result.Requests) != 1 {
						t.Fatalf("%s made %d detail request(s), want 1: %v\n%s", label, len(result.Requests), result.Requests, result.Output)
					}
					NomadCheckTimeLimitRequireDetailRequest(t, result.Requests)
				}
			})
		}
	}
}

func TestNomadCheckTimeLimitMissingDetailPartsAreTreatedAsBefore(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	bringupFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	qualifyFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "qualify_supported_substrate"))
	readyDrivers := `"Drivers":{"docker":{"Healthy":true,"HealthDescription":"Healthy"}}`
	readyNetworks := `"NodeResources":{"Networks":[{"Mode":"host"}]}`
	readyAttributes := `"Attributes":{"cpu.totalcompute":"4000"}`
	rows := []struct {
		name       string
		detailBody string
		want       string
	}{
		{"missing Attributes", `{` + readyDrivers + `,` + readyNetworks + `}`, "fixture=cpu.totalcompute:0"},
		{"missing Drivers", `{` + readyAttributes + `,` + readyNetworks + `}`, "fixture=docker:unhealthy"},
		{"missing Drivers.docker", `{` + readyAttributes + `,"Drivers":{},` + readyNetworks + `}`, "fixture=docker:unhealthy"},
		{"missing NodeResources", `{` + readyAttributes + `,` + readyDrivers + `}`, "fixture=no-host-network"},
		{"missing NodeResources.Networks", `{` + readyAttributes + `,` + readyDrivers + `,"NodeResources":{}}`, "fixture=no-host-network"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			checks := []string{"nomad_ready_summary", "qualify_supported_substrate"}
			for _, check := range checks {
				t.Run(check, func(t *testing.T) {
					if runtime.GOOS == "darwin" && row.name == "missing Attributes" && check == "nomad_ready_summary" {
						t.Skip("nomad_ready_summary reads /proc/cpuinfo when every reason has cpu.totalcompute=0, and macOS has none")
					}
					result := NomadCheckTimeLimitRunWrongDetailCheck(t, check, bringupFunction, qualifyFunction, row.detailBody)
					label := result.Check + " " + row.name
					NomadCheckTimeLimitRequireExitCode(t, label, result.Err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, label, result.Output)
					if !strings.Contains(result.Output, row.want) {
						t.Fatalf("%s output lacks %q: %v output=%s", label, row.want, result.Err, result.Output)
					}
					if strings.Contains(result.Output, "=detail-unavailable:") {
						t.Fatalf("%s treated a missing part as wrong: %v output=%s", label, result.Err, result.Output)
					}
					if len(result.Requests) != 1 {
						t.Fatalf("%s made %d detail request(s), want 1: %v\n%s", label, len(result.Requests), result.Requests, result.Output)
					}
					NomadCheckTimeLimitRequireDetailRequest(t, result.Requests)
				})
			}
		})
	}
}

func TestNomadCheckTimeLimitNodeProgramsKeepHTTPSRules(t *testing.T) {
	linuxSetup := mustRead(t, repoPath("scripts/70_linux_setup.sh"))
	bringup := mustRead(t, repoPath("scripts/internal/bringup.sh"))
	bringupFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, bringup, "nomad_ready_summary"))
	qualifyFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "qualify_supported_substrate"))
	diagnosticsFunction := NomadCheckTimeLimitShorten(t, NomadCheckTimeLimitFunction(t, linuxSetup, "report_nomad_cpu_visibility_diagnostics"))
	kinds := []string{
		"nomad_ready_summary",
		"qualify_supported_substrate",
		"report_nomad_cpu_visibility_diagnostics",
	}
	programs := map[string]string{}
	for _, kind := range kinds {
		programs[kind] = NomadCheckTimeLimitNodeProgram(
			t,
			kind,
			bringupFunction,
			qualifyFunction,
			diagnosticsFunction,
		)
	}
	details := map[string]string{
		"nomad_ready_summary":                     NomadCheckTimeLimitReadyDetail,
		"qualify_supported_substrate":             NomadCheckTimeLimitReadyDetail,
		"report_nomad_cpu_visibility_diagnostics": NomadCheckTimeLimitZeroCPUDetail,
	}
	rules := []string{"redirect", "proxy", "tls12", "other-ca", "other-host"}
	for _, rule := range rules {
		for _, kind := range kinds {
			t.Run(rule+"/"+kind, func(t *testing.T) {
				material := NomadCheckTimeLimitIssueTLSMaterial(t)
				detailBody := details[kind]
				program := programs[kind]
				switch rule {
				case "redirect":
					targetServer, targetRecorder := NomadCheckTimeLimitTLSServer(t, material,
						tls.VersionTLS13, tls.VersionTLS13, NomadCheckTimeLimitValidNomadHandler(detailBody))
					mainHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						switch {
						case r.URL.Path == "/v1/nodes":
							_, _ = io.WriteString(w, NomadCheckTimeLimitNodesBody())
						case strings.HasPrefix(r.URL.Path, "/v1/node/"):
							http.Redirect(w, r, targetServer.URL+r.URL.RequestURI(), http.StatusFound)
						default:
							http.NotFound(w, r)
						}
					})
					mainServer, mainRecorder := NomadCheckTimeLimitTLSServer(t, material,
						tls.VersionTLS13, tls.VersionTLS13, mainHandler)
					output, err := NomadCheckTimeLimitRunNodeProgram(t, kind, program, mainServer.URL, material.CAFile)
					NomadCheckTimeLimitRequireExitCode(t, rule+" "+kind, err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, rule+" "+kind, output)
					if got := targetRecorder.NomadCheckTimeLimitRequests(); len(got) != 0 {
						t.Fatalf("redirect target got %d request(s), want 0: %v\n%s", len(got), got, output)
					}
					detailCount := 0
					for _, request := range mainRecorder.NomadCheckTimeLimitRequests() {
						if strings.HasPrefix(request.Target, "/v1/node/") {
							detailCount++
						}
					}
					if detailCount != 1 {
						t.Fatalf("main server got %d detail request(s), want 1:\n%s", detailCount, output)
					}
					if kind == "report_nomad_cpu_visibility_diagnostics" {
						if strings.TrimSpace(output) != "" {
							t.Fatalf("diagnostics program printed on a redirect: %q", output)
						}
					} else {
						NomadCheckTimeLimitRequireFailure(t, rule+" "+kind, output, err, "HTTP 302")
					}
				case "proxy":
					mainServer, mainRecorder := NomadCheckTimeLimitTLSServer(t, material,
						tls.VersionTLS13, tls.VersionTLS13, NomadCheckTimeLimitValidNomadHandler(detailBody))
					proxyURL, proxyCount := NomadCheckTimeLimitProxyCounter(t)
					env := []string{
						"HTTPS_PROXY=" + proxyURL,
						"https_proxy=" + proxyURL,
						"HTTP_PROXY=" + proxyURL,
						"http_proxy=" + proxyURL,
						"ALL_PROXY=" + proxyURL,
						"all_proxy=" + proxyURL,
						"NO_PROXY=",
						"no_proxy=",
					}
					output, err := NomadCheckTimeLimitRunNodeProgram(t, kind, program, mainServer.URL, material.CAFile, env...)
					if err != nil {
						t.Fatalf("%s used the proxy or failed directly: %v output=%s", kind, err, output)
					}
					NomadCheckTimeLimitRequireNoTraceback(t, rule+" "+kind, output)
					if got := proxyCount.Load(); got != 0 {
						t.Fatalf("proxy got %d connection(s), want 0:\n%s", got, output)
					}
					requests := mainRecorder.NomadCheckTimeLimitRequests()
					if len(requests) == 0 {
						t.Fatalf("%s made no direct request:\n%s", kind, output)
					}
					NomadCheckTimeLimitRequireDetailRequest(t, requests)
				case "tls12":
					server, recorder := NomadCheckTimeLimitTLSServer(t, material,
						tls.VersionTLS12, tls.VersionTLS12, NomadCheckTimeLimitValidNomadHandler(detailBody))
					output, err := NomadCheckTimeLimitRunNodeProgram(t, kind, program, server.URL, material.CAFile)
					NomadCheckTimeLimitRequireExitCode(t, rule+" "+kind, err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, rule+" "+kind, output)
					if got := recorder.NomadCheckTimeLimitRequests(); len(got) != 0 {
						t.Fatalf("TLS 1.2 server got %d request(s), want 0: %v\n%s", len(got), got, output)
					}
					if kind == "report_nomad_cpu_visibility_diagnostics" {
						if strings.TrimSpace(output) != "" {
							t.Fatalf("diagnostics program printed on TLS 1.2 refusal: %q", output)
						}
					} else {
						NomadCheckTimeLimitRequireFailure(t, rule+" "+kind, output, err)
					}
				case "other-ca":
					other := NomadCheckTimeLimitIssueTLSMaterial(t)
					server, recorder := NomadCheckTimeLimitTLSServer(t, other,
						tls.VersionTLS13, tls.VersionTLS13, NomadCheckTimeLimitValidNomadHandler(detailBody))
					output, err := NomadCheckTimeLimitRunNodeProgram(t, kind, program, server.URL, material.CAFile)
					NomadCheckTimeLimitRequireExitCode(t, rule+" "+kind, err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, rule+" "+kind, output)
					if got := recorder.NomadCheckTimeLimitRequests(); len(got) != 0 {
						t.Fatalf("other CA server got %d request(s), want 0: %v\n%s", len(got), got, output)
					}
					if kind == "report_nomad_cpu_visibility_diagnostics" {
						if strings.TrimSpace(output) != "" {
							t.Fatalf("diagnostics program printed on another CA refusal: %q", output)
						}
					} else {
						NomadCheckTimeLimitRequireFailure(t, rule+" "+kind, output, err)
					}
				case "other-host":
					otherHost := NomadCheckTimeLimitOtherHostMaterial(t, material)
					server, recorder := NomadCheckTimeLimitTLSServer(t, otherHost,
						tls.VersionTLS13, tls.VersionTLS13, NomadCheckTimeLimitValidNomadHandler(detailBody))
					output, err := NomadCheckTimeLimitRunNodeProgram(t, kind, program, server.URL, material.CAFile)
					NomadCheckTimeLimitRequireExitCode(t, rule+" "+kind, err, 1)
					NomadCheckTimeLimitRequireNoTraceback(t, rule+" "+kind, output)
					if got := recorder.NomadCheckTimeLimitRequests(); len(got) != 0 {
						t.Fatalf("other host server got %d request(s), want 0: %v\n%s", len(got), got, output)
					}
					if kind == "report_nomad_cpu_visibility_diagnostics" {
						if strings.TrimSpace(output) != "" {
							t.Fatalf("diagnostics program printed on another host refusal: %q", output)
						}
					} else {
						NomadCheckTimeLimitRequireFailure(t, rule+" "+kind, output, err)
					}
				}
			})
		}
	}
}

func NomadCheckTimeLimitLeaderRequestStandIn(t *testing.T, mode string) (*httptest.Server, string, *NomadCheckTimeLimitRecorder) {
	t.Helper()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status/leader" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "40")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `"127.0.0.1:4647"`)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if mode == "close" {
			panic(http.ErrAbortHandler)
		}
		NomadCheckTimeLimitWait(r, 5*time.Second)
	})
	server, recorder := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13, handler)
	return server, material.CAFile, recorder
}

func NomadCheckTimeLimitTokenSelfStandIn(t *testing.T, mode string) (*httptest.Server, string, *NomadCheckTimeLimitRecorder) {
	t.Helper()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status/leader":
			_, _ = io.WriteString(w, "\"127.0.0.1:4647\"\n")
		case "/v1/acl/token/self":
			switch mode {
			case "stall":
				NomadCheckTimeLimitWait(r, 5*time.Second)
			case "break":
				w.Header().Set("Content-Length", "40")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"Type":"`)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				panic(http.ErrAbortHandler)
			default:
				http.NotFound(w, r)
			}
		case "/v1/acl/bootstrap":
			_, _ = io.WriteString(w, `{"SecretID":"bootstrapped","Type":"management"}`+"\n")
		default:
			http.NotFound(w, r)
		}
	})
	server, recorder := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13, handler)
	return server, material.CAFile, recorder
}

func NomadCheckTimeLimitEmptyLeaderStandIn(t *testing.T) (*httptest.Server, string, *NomadCheckTimeLimitRecorder) {
	t.Helper()
	material := NomadCheckTimeLimitIssueTLSMaterial(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/status/leader" {
			_, _ = io.WriteString(w, "\"\"\n")
			return
		}
		http.NotFound(w, r)
	})
	server, recorder := NomadCheckTimeLimitTLSServer(t, material, tls.VersionTLS13, tls.VersionTLS13, handler)
	return server, material.CAFile, recorder
}

func TestNomadCheckTimeLimitLeaderRequestMustSucceed(t *testing.T) {
	for _, mode := range []string{"close", "stall"} {
		t.Run(mode, func(t *testing.T) {
			NomadCheckTimeLimitRequireCurlTLS13(t)
			server, caFile, recorder := NomadCheckTimeLimitLeaderRequestStandIn(t, mode)
			aclDir := t.TempDir()
			management := filepath.Join(aclDir, "management-token")
			script := NomadCheckTimeLimitBootstrapHarness(t) + "\nbootstrap_nomad_acl || exit $?\n"
			output, err := NomadCheckTimeLimitRunBash(t, script, nil,
				"NOMAD_HTTP_ADDR="+server.URL,
				"NOMAD_CACERT="+caFile,
				"NOMAD_ACL_DIR="+aclDir,
				"NOMAD_ACL_MANAGEMENT_TOKEN_FILE="+management,
				"NOMAD_LEADER_WAIT_SECONDS=2",
				"NOMAD_SERVICE_UID="+strconv.Itoa(os.Geteuid()),
			)
			NomadCheckTimeLimitRequireExitCode(t, "leader request "+mode, err, 1)
			NomadCheckTimeLimitRequireNoTraceback(t, "leader request "+mode, output)
			want := "nomad: no leader within 2s, so this run stops here"
			if !strings.Contains(output, want) {
				t.Fatalf("bootstrap did not refuse a failed leader request (%s): %v output=%s", mode, err, output)
			}
			requests := recorder.NomadCheckTimeLimitRequests()
			if len(requests) == 0 {
				t.Fatalf("bootstrap sent no leader request (%s)", mode)
			}
			for _, request := range requests {
				if request.Target != "/v1/status/leader" {
					t.Fatalf("bootstrap sent %s %s after a failed leader request, want only leader requests", request.Method, request.Target)
				}
			}
			if _, err := os.Lstat(management); !os.IsNotExist(err) {
				t.Fatalf("bootstrap saved a secret after a failed leader request (%s): %v", mode, err)
			}
		})
	}
}

func TestNomadCheckTimeLimitBootstrapTokenCheckNoAnswerStops(t *testing.T) {
	cases := []struct {
		name  string
		mode  string
		saved bool
	}{
		{"never answers with a saved secret", "stall", true},
		{"never answers without a saved secret", "stall", false},
		{"status line then breaks off", "break", true},
	}
	uuidPattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			NomadCheckTimeLimitRequireCurlTLS13(t)
			server, caFile, recorder := NomadCheckTimeLimitTokenSelfStandIn(t, test.mode)
			aclDir := t.TempDir()
			tmpDir := t.TempDir()
			management := filepath.Join(aclDir, "management-token")
			saved := ""
			if test.saved {
				saved = NomadCheckTimeLimitToken + "\n"
				if err := os.WriteFile(management, []byte(saved), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			script := NomadCheckTimeLimitBootstrapHarness(t) + "\nsave_nomad_management_token && bootstrap_nomad_acl || exit $?\n"
			output, err := NomadCheckTimeLimitRunBash(t, script, nil,
				"NOMAD_HTTP_ADDR="+server.URL,
				"NOMAD_CACERT="+caFile,
				"NOMAD_ACL_DIR="+aclDir,
				"NOMAD_ACL_MANAGEMENT_TOKEN_FILE="+management,
				"NOMAD_LEADER_WAIT_SECONDS=5",
				"NOMAD_SERVICE_UID="+strconv.Itoa(os.Geteuid()),
				"TMPDIR="+tmpDir,
			)
			NomadCheckTimeLimitRequireExitCode(t, "token self "+test.name, err, 1)
			NomadCheckTimeLimitRequireNoTraceback(t, "token self "+test.name, output)
			want := "nomad acl: the management token check got no answer; " + management +
				" is kept, and the script can be run again"
			lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
			if len(lines) != 1 || lines[0] != want {
				t.Fatalf("token self no-answer message was %q, want one line %q: %v", output, want, err)
			}
			requests := recorder.NomadCheckTimeLimitRequests()
			wantPaths := "/v1/status/leader, /v1/acl/token/self"
			if got := strings.Join(NomadCheckTimeLimitRequestPaths(requests), ", "); got != wantPaths {
				t.Fatalf("token self requests were %q, want %q:\n%s", got, wantPaths, output)
			}
			data, err := os.ReadFile(management)
			if err != nil {
				t.Fatalf("token self no-answer path removed the secret file: %v output=%s", err, output)
			}
			if test.saved {
				if string(data) != saved {
					t.Fatalf("saved secret changed from %q to %q", saved, string(data))
				}
			} else {
				secret := strings.TrimSuffix(string(data), "\n")
				if !uuidPattern.MatchString(secret) || string(data) != secret+"\n" {
					t.Fatalf("generated secret file holds %q, want one token and a newline", string(data))
				}
			}
			secret := strings.TrimSuffix(string(data), "\n")
			if requests[1].Token != secret {
				t.Fatalf("token self request carried %q, want the secret %q", requests[1].Token, secret)
			}
			for _, request := range requests {
				if strings.Contains(request.Target, secret) {
					t.Fatalf("secret appeared in request target %q", request.Target)
				}
			}
			entries, err := os.ReadDir(tmpDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("token self no-answer path left temporary files: %v", entries)
			}
		})
	}
}

func TestNomadCheckTimeLimitLeaderWaitPausesBetweenTries(t *testing.T) {
	const waitSeconds = 2
	t.Run("bootstrap_nomad_acl", func(t *testing.T) {
		NomadCheckTimeLimitRequireCurlTLS13(t)
		server, caFile, recorder := NomadCheckTimeLimitEmptyLeaderStandIn(t)
		aclDir := t.TempDir()
		management := filepath.Join(aclDir, "management-token")
		script := NomadCheckTimeLimitBootstrapHarness(t) + "\nbootstrap_nomad_acl || exit $?\n"
		output, err := NomadCheckTimeLimitRunBash(t, script, nil,
			"NOMAD_HTTP_ADDR="+server.URL,
			"NOMAD_CACERT="+caFile,
			"NOMAD_ACL_DIR="+aclDir,
			"NOMAD_ACL_MANAGEMENT_TOKEN_FILE="+management,
			"NOMAD_LEADER_WAIT_SECONDS="+strconv.Itoa(waitSeconds),
			"NOMAD_SERVICE_UID="+strconv.Itoa(os.Geteuid()),
		)
		NomadCheckTimeLimitRequireExitCode(t, "bootstrap pause", err, 1)
		NomadCheckTimeLimitRequireNoTraceback(t, "bootstrap pause", output)
		if want := "nomad: no leader within 2s, so this run stops here"; !strings.Contains(output, want) {
			t.Fatalf("bootstrap empty-leader wait lacked %q: %v output=%s", want, err, output)
		}
		requests := recorder.NomadCheckTimeLimitRequests()
		if len(requests) == 0 || len(requests) > waitSeconds+1 {
			t.Fatalf("bootstrap empty-leader wait made %d requests, want 1 to %d", len(requests), waitSeconds+1)
		}
		for _, request := range requests {
			if request.Target != "/v1/status/leader" {
				t.Fatalf("bootstrap empty-leader wait sent %s %s", request.Method, request.Target)
			}
		}
	})
	t.Run("wait_for_nomad_leader", func(t *testing.T) {
		NomadCheckTimeLimitRequireCurlTLS13(t)
		server, caFile, recorder := NomadCheckTimeLimitEmptyLeaderStandIn(t)
		script := NomadCheckTimeLimitBringupFunctions(t, "wait_for_nomad_leader") +
			"\nwait_for_nomad_leader 2 || exit $?\n"
		output, err := NomadCheckTimeLimitRunBash(t, script, nil,
			"NOMAD_ADDR="+server.URL,
			"NOMAD_CACERT="+caFile,
		)
		NomadCheckTimeLimitRequireExitCode(t, "wait_for_nomad_leader pause", err, 1)
		NomadCheckTimeLimitRequireNoTraceback(t, "wait_for_nomad_leader pause", output)
		want := "nomad: no leader at " + server.URL + " within 2s"
		if !strings.Contains(output, want) {
			t.Fatalf("wait_for_nomad_leader lacked %q: %v output=%s", want, err, output)
		}
		requests := recorder.NomadCheckTimeLimitRequests()
		if len(requests) == 0 || len(requests) > waitSeconds+1 {
			t.Fatalf("wait_for_nomad_leader made %d requests, want 1 to %d", len(requests), waitSeconds+1)
		}
		for _, request := range requests {
			if request.Target != "/v1/status/leader" {
				t.Fatalf("wait_for_nomad_leader sent %s %s", request.Method, request.Target)
			}
		}
	})
}
