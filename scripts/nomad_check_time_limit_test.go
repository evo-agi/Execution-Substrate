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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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

const NomadCheckTimeLimitAgent = `{"config":{"DevMode":false},"stats":{"serf":{"encrypted":"true"}}}`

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

func NomadCheckTimeLimitTLSStandIn(t *testing.T, mode string, nodesBody string, detailBody string) (*httptest.Server, string, *NomadCheckTimeLimitRecorder) {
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
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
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
	if err == nil {
		t.Fatalf("%s succeeded, want a failure:\n%s", label, output)
	}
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
	script := function + "\nnomad_ready_summary \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6\"\n"
	return NomadCheckTimeLimitRunBash(t, script, []string{address, leaderPath, nodesPath, agentPath, tokenPath, caFile})
}

func NomadCheckTimeLimitRunQualify(t *testing.T, function string, address string, caFile string, nodesBody string) (string, error) {
	t.Helper()
	preamble := `sudo() { "$@"; }
systemctl() { return 0; }
restart_nomad() { return 0; }
docker_ready_for_operator() { return 0; }
bootstrap_nomad_acl() { return 0; }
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
