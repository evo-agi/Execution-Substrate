package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission"
	"execution-substrate/internal/callerauth"
)

const wantCrossOriginRefusalBody = `{"success":false,"error":"cross-origin request denied","code":"cross_origin_request_denied"}` + "\n"

// crossOriginFixture serves handler over real mutual-TLS HTTP connections,
// with callerauth's listener and ConnContext hook as ES's server uses them.
type crossOriginFixture struct {
	t          *testing.T
	address    string
	ca         *x509.Certificate
	caKey      *ecdsa.PrivateKey
	roots      *x509.CertPool
	nextSerial int64
}

func newCrossOriginFixture(t *testing.T, handler http.Handler) *crossOriginFixture {
	t.Helper()
	fixture := &crossOriginFixture{t: t, nextSerial: 3}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cross-origin-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	fixture.ca = caCert
	fixture.caKey = caKey
	fixture.roots = x509.NewCertPool()
	fixture.roots.AddCert(caCert)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cross-origin-test-server"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)
	serverConfig := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey, Leaf: serverCert}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS12,
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ConnContext = callerauth.ConnContext
	listener, err := callerauth.NewListener(server.Listener, serverConfig, server.Config)
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	fixture.address = server.Listener.Addr().String()
	return fixture
}

func (f *crossOriginFixture) client(t *testing.T, spiffePath string) *http.Client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse("spiffe://execution.internal/" + strings.Trim(spiffePath, "/"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(f.nextSerial),
		Subject:      pkix.Name{CommonName: "cross-origin-test-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	f.nextSerial++
	der, err := x509.CreateCertificate(rand.Reader, template, f.ca, &key.PublicKey, f.caKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      f.roots,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: certificate}},
			MinVersion:   tls.VersionTLS12,
		},
	}
	client := &http.Client{Transport: transport, Timeout: 60 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

type crossOriginAnswer struct {
	status      int
	body        string
	contentType string
	conn        net.Conn
	reused      bool
}

func (f *crossOriginFixture) do(t *testing.T, client *http.Client, method, requestPath, body string, headers map[string]string) crossOriginAnswer {
	t.Helper()
	var conn net.Conn
	var reused bool
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		conn = info.Conn
		reused = info.Reused
	}}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), method, "https://"+f.address+requestPath, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, requestPath, err)
	}
	raw, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatalf("%s %s: read body: %v", method, requestPath, readErr)
	}
	if closeErr != nil {
		t.Fatalf("%s %s: close body: %v", method, requestPath, closeErr)
	}
	return crossOriginAnswer{
		status:      response.StatusCode,
		body:        string(raw),
		contentType: response.Header.Get("Content-Type"),
		conn:        conn,
		reused:      reused,
	}
}

type crossOriginServiceCounts struct {
	health           int
	producerContract int
	prepare          int
	submit           int
	status           int
	logs             int
	incomplete       int
	result           int
	cancel           int
	refusals         []fakeRefusal
}

func (c *crossOriginServiceCounts) service() fakeLifecycleService {
	return fakeLifecycleService{
		healthCalls:           &c.health,
		producerContractCalls: &c.producerContract,
		prepareCalls:          &c.prepare,
		submitCalls:           &c.submit,
		statusCalls:           &c.status,
		logsCalls:             &c.logs,
		incompleteAllowed:     &c.incomplete,
		resultCalls:           &c.result,
		cancelCalls:           &c.cancel,
		refusals:              &c.refusals,
	}
}

func (c *crossOriginServiceCounts) total() int {
	return c.health + c.producerContract + c.prepare + c.submit + c.status +
		c.logs + c.incomplete + c.result + c.cancel + len(c.refusals)
}

func TestESRefusesCrossOriginRequestsBeforeTheService(t *testing.T) {
	counts := &crossOriginServiceCounts{}
	fixture := newCrossOriginFixture(t, NewServer(counts.service(), "bootstrap-ca", []string{"operator/local"}, func() bool { return true }).Handler())
	routes := []struct {
		name       string
		path       string
		body       string
		wantStatus int
		calls      *int
	}{
		{name: "prepare", path: "/v1/executions:prepare", body: runRequestBody, wantStatus: http.StatusOK, calls: &counts.prepare},
		{name: "submit", path: "/v1/executions:submit", body: runRequestBody, wantStatus: http.StatusAccepted, calls: &counts.submit},
		{name: "cancel", path: "/v1/executions/run-0123456789abcdef:cancel", wantStatus: http.StatusOK, calls: &counts.cancel},
	}
	for _, route := range routes {
		route := route
		t.Run(route.name, func(t *testing.T) {
			client := fixture.client(t, "operator/local")
			cases := []struct {
				name    string
				headers map[string]string
				refused bool
			}{
				{name: "sec_fetch_site_cross_site", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, refused: true},
				{name: "sec_fetch_site_same_site", headers: map[string]string{"Sec-Fetch-Site": "same-site"}, refused: true},
				{name: "sec_fetch_site_same_origin", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}},
				{name: "sec_fetch_site_none", headers: map[string]string{"Sec-Fetch-Site": "none"}},
				{name: "origin_other_host", headers: map[string]string{"Origin": "https://other.example"}, refused: true},
				{name: "origin_same_host", headers: map[string]string{"Origin": "https://" + fixture.address}},
				{name: "origin_null", headers: map[string]string{"Origin": "null"}, refused: true},
				{name: "no_browser_headers"},
			}
			for _, tc := range cases {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					before := counts.total()
					beforeRoute := *route.calls
					beforeRefusals := len(counts.refusals)
					answer := fixture.do(t, client, http.MethodPost, route.path, route.body, tc.headers)
					if tc.refused {
						if answer.status != http.StatusForbidden {
							t.Fatalf("status %d body %q, want 403", answer.status, answer.body)
						}
						if answer.body != wantCrossOriginRefusalBody {
							t.Fatalf("body %q, want %q", answer.body, wantCrossOriginRefusalBody)
						}
						if answer.contentType != "application/json" {
							t.Fatalf("Content-Type %q, want application/json", answer.contentType)
						}
						if counts.total() != before || *route.calls != beforeRoute || len(counts.refusals) != beforeRefusals {
							t.Fatalf("the service was called for a refused request: total %d want %d, route %d want %d, refusals %d want %d",
								counts.total(), before, *route.calls, beforeRoute, len(counts.refusals), beforeRefusals)
						}
						follow := fixture.do(t, client, http.MethodPost, route.path, route.body, nil)
						if follow.status != route.wantStatus {
							t.Fatalf("follow-up status %d body %q, want %d", follow.status, follow.body, route.wantStatus)
						}
						if follow.reused == false || follow.conn != answer.conn {
							t.Fatalf("the connection after a refusal was not used again: reused %t, same connection %t", follow.reused, follow.conn == answer.conn)
						}
						if *route.calls != beforeRoute+1 || counts.total() != before+1 {
							t.Fatalf("the follow-up request reached the service %d times, want 1", *route.calls-beforeRoute)
						}
						return
					}
					if answer.status != route.wantStatus {
						t.Fatalf("status %d body %q, want %d", answer.status, answer.body, route.wantStatus)
					}
					if *route.calls != beforeRoute+1 || counts.total() != before+1 {
						t.Fatalf("the allowed request reached the service %d times, want 1", *route.calls-beforeRoute)
					}
				})
			}
		})
	}
}

func TestCrossSiteGETOfStatusIsAnsweredAsBefore(t *testing.T) {
	counts := &crossOriginServiceCounts{}
	service := counts.service()
	service.statusResult = admission.ExecutionStatusResult{Success: true, RunID: "run-0123456789abcdef", Status: "running"}
	fixture := newCrossOriginFixture(t, NewServer(service, "bootstrap-ca", []string{"operator/local"}, func() bool { return true }).Handler())
	client := fixture.client(t, "operator/local")
	before := fixture.do(t, client, http.MethodGet, "/v1/executions/run-0123456789abcdef/status", "", nil)
	if before.status != http.StatusOK {
		t.Fatalf("status %d body %q, want 200", before.status, before.body)
	}
	if counts.status != 1 || counts.total() != 1 {
		t.Fatalf("the service was called %d times (%d in total), want 1", counts.status, counts.total())
	}
	// Another site can send a safe GET and cannot read the answer, and the
	// request changes nothing; the client certificate still names the caller.
	crossSite := fixture.do(t, client, http.MethodGet, "/v1/executions/run-0123456789abcdef/status", "", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if crossSite.status != before.status {
		t.Fatalf("cross-site status %d, want %d", crossSite.status, before.status)
	}
	if crossSite.body != before.body {
		t.Fatalf("cross-site body %q, want %q", crossSite.body, before.body)
	}
	if counts.status != 2 || counts.total() != 2 {
		t.Fatalf("the service was called %d times (%d in total), want 2", counts.status, counts.total())
	}
}

func TestCrossOriginRefusalComesBeforeCallerAuthorization(t *testing.T) {
	counts := &crossOriginServiceCounts{}
	fixture := newCrossOriginFixture(t, NewServer(counts.service(), "bootstrap-ca", []string{"operator/local"}, func() bool { return true }).Handler())
	client := fixture.client(t, "service/release-bot")
	refused := fixture.do(t, client, http.MethodPost, "/v1/executions:submit", runRequestBody, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if refused.status != http.StatusForbidden || refused.body != wantCrossOriginRefusalBody {
		t.Fatalf("cross-origin answer %d %q, want 403 %q", refused.status, refused.body, wantCrossOriginRefusalBody)
	}
	if counts.total() != 0 {
		t.Fatalf("the service was called for a refused caller %d times", counts.total())
	}
	callerRefused := fixture.do(t, client, http.MethodPost, "/v1/executions:submit", runRequestBody, nil)
	if callerRefused.status != http.StatusForbidden || callerRefused.body != "Caller not authorized for this operation" {
		t.Fatalf("caller refusal %d %q, want 403 plain text", callerRefused.status, callerRefused.body)
	}
	if counts.total() != 0 {
		t.Fatalf("the service was called for a refused caller %d times", counts.total())
	}
}

type failingRequestBody struct {
	reads int
}

func (b *failingRequestBody) Read([]byte) (int, error) {
	b.reads++
	return 0, errors.New("the body must not be read")
}

func (b *failingRequestBody) Close() error {
	return nil
}

func TestCrossOriginRefusalComesBeforeBodyRead(t *testing.T) {
	counts := &crossOriginServiceCounts{}
	handler := NewServer(counts.service(), "bootstrap-ca", []string{"operator/local"}, func() bool { return true }).Handler()
	body := &failingRequestBody{}
	request := authorizedLifecycleRequest(http.MethodPost, "/v1/executions:submit")
	request.Body = body
	request.ContentLength = -1
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || recorder.Body.String() != wantCrossOriginRefusalBody {
		t.Fatalf("answer %d %q, want 403 %q", recorder.Code, recorder.Body.String(), wantCrossOriginRefusalBody)
	}
	if body.reads != 0 {
		t.Fatalf("the body was read %d times, want 0", body.reads)
	}
	if counts.total() != 0 {
		t.Fatalf("the service was called for a refused request %d times", counts.total())
	}
}

func TestCrossOriginRefusalOfAnUnknownPathIsForbidden(t *testing.T) {
	counts := &crossOriginServiceCounts{}
	fixture := newCrossOriginFixture(t, NewServer(counts.service(), "bootstrap-ca", []string{"operator/local"}, func() bool { return true }).Handler())
	client := fixture.client(t, "operator/local")
	for _, row := range []struct {
		name string
		path string
	}{
		{name: "unknown_path", path: "/v1/executions:missing"},
	} {
		row := row
		t.Run(row.name, func(t *testing.T) {
			before := counts.total()
			refused := fixture.do(t, client, http.MethodPost, row.path, runRequestBody, map[string]string{"Sec-Fetch-Site": "cross-site"})
			if refused.status != http.StatusForbidden || refused.body != wantCrossOriginRefusalBody {
				t.Fatalf("answer %d %q, want 403 %q", refused.status, refused.body, wantCrossOriginRefusalBody)
			}
			if counts.total() != before {
				t.Fatalf("the service was called for a refused request %d times", counts.total()-before)
			}
			follow := fixture.do(t, client, http.MethodPost, row.path, runRequestBody, nil)
			if follow.status != http.StatusNotFound {
				t.Fatalf("without browser headers answer %d %q, want 404", follow.status, follow.body)
			}
			if counts.total() != before {
				t.Fatalf("the service was called for an unknown path %d times", counts.total()-before)
			}
		})
	}
}

func TestCrossOriginRefusalWritesTheUsualRequestLog(t *testing.T) {
	var logged strings.Builder
	previous := log.Writer()
	log.SetOutput(&logged)
	restored := false
	restore := func() {
		if !restored {
			restored = true
			log.SetOutput(previous)
		}
	}
	defer restore()
	counts := &crossOriginServiceCounts{}
	handler := NewServer(counts.service(), "bootstrap-ca", []string{"operator/local"}, func() bool { return true }).Handler()
	marker := "marked-request-text"
	request := httptest.NewRequest(http.MethodPost, "/v1/executions:submit?probe="+marker, strings.NewReader(`{"probe":"`+marker+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://forged.example/"+marker)
	request.Header.Set("Sec-Fetch-Site", "cross-site-"+marker)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	restore()
	if recorder.Code != http.StatusForbidden || recorder.Body.String() != wantCrossOriginRefusalBody {
		t.Fatalf("answer %d %q, want 403 %q", recorder.Code, recorder.Body.String(), wantCrossOriginRefusalBody)
	}
	logText := logged.String()
	if strings.Count(logText, "\n") != 1 || strings.Count(logText, `"event":"inbound_request_complete"`) != 1 {
		t.Fatalf("the refusal wrote %q, want exactly one inbound_request_complete line", logText)
	}
	if strings.Contains(logText, marker) {
		t.Fatalf("the log holds marked request text %q: %s", marker, logText)
	}
	start := strings.Index(logText, "{")
	if start < 0 {
		t.Fatalf("the log has no JSON event: %q", logText)
	}
	var event struct {
		Event     string `json:"event"`
		TraceID   string `json:"trace_id"`
		RequestID string `json:"request_id"`
		Route     string `json:"route"`
		Status    string `json:"status"`
		Duration  string `json:"duration"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSuffix(logText[start:], "\n")), &event); err != nil {
		t.Fatalf("the log line is not JSON: %v in %q", err, logText)
	}
	if event.Event != "inbound_request_complete" {
		t.Fatalf("event %q, want inbound_request_complete", event.Event)
	}
	if event.TraceID == "" || event.RequestID == "" {
		t.Fatalf("trace and request IDs are missing in %q", logText)
	}
	if event.Route != "POST /v1/executions:submit" {
		t.Fatalf("route %q, want %q", event.Route, "POST /v1/executions:submit")
	}
	if event.Status != "client_error" {
		t.Fatalf("status %q, want client_error", event.Status)
	}
	if event.Duration == "" {
		t.Fatalf("duration is missing in %q", logText)
	}
	if counts.total() != 0 {
		t.Fatalf("the service was called for a refused request %d times", counts.total())
	}
}
