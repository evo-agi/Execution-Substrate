package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

// operationalRulesEndpoint is a loopback TLS Nomad stand-in for the
// operational provider, with the same certificate pin and template as its
// ordinary fixture.
type operationalRulesEndpoint struct {
	server   *httptest.Server
	provider *operationalProvider
	realm    operationalRealm
}

func newOperationalRulesEndpoint(t *testing.T, handler http.HandlerFunc) *operationalRulesEndpoint {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	target, err := netip.ParseAddrPort(strings.TrimPrefix(server.URL, "https://"))
	operationalRulesMust(t, err)
	template := operationalProofTemplate(t)
	realm := operationalRealm{
		host: "127.0.0.1", port: target.Port(), region: "global",
		spki:     sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo),
		template: sha256.Sum256(operationalFrame([]byte("ESOHJTPL1"), template)),
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	provider, err := newOperationalLoopbackProvider(realm, target, roots, template, testNomadToken)
	operationalRulesMust(t, err)
	return &operationalRulesEndpoint{server: server, provider: provider, realm: realm}
}

func operationalRulesJSONHeaders() http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("X-Nomad-Index", fmt.Sprint(operationalTestIndex))
	return h
}

func operationalRulesWrite(w http.ResponseWriter, status int, headers http.Header, body string) {
	for name, values := range headers {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func operationalRulesHandler(status int, headers http.Header, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { operationalRulesWrite(w, status, headers, body) }
}

func operationalRulesTruncatedHandler(headers http.Header, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for name, values := range headers {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		panic(http.ErrAbortHandler)
	}
}

func operationalRegisterFields() map[string]any {
	return map[string]any{
		"EvalID": operationalTestEvaluation, "EvalCreateIndex": operationalTestIndex,
		"JobModifyIndex": operationalTestIndex, "Index": operationalTestIndex,
		"LastContact": 0, "KnownLeader": false, "NextToken": "", "Warnings": "",
	}
}

func operationalRulesMarshal(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	operationalRulesMust(t, err)
	return string(encoded)
}

func operationalRulesMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func operationalRulesCheck(t *testing.T, ok bool, message string, args ...any) {
	t.Helper()
	if ok {
		return
	}
	if len(args) == 0 {
		t.Fatal(message)
	}
	t.Fatalf(message, args...)
}

func operationalRulesReject(t *testing.T, call func() error, target error, message string, args ...any) {
	t.Helper()
	err := call()
	if errors.Is(err, target) {
		return
	}
	text := message
	if len(args) > 0 {
		text = fmt.Sprintf(message, args...)
	}
	t.Fatalf("%s: got error %v, want %v", text, err, target)
}

func operationalRulesGoJSON(t *testing.T, value any) []byte {
	t.Helper()
	var convert func(any) any
	convert = func(v any) any {
		switch x := v.(type) {
		case privateJSONNumber:
			return json.RawMessage(string(x))
		case map[string]any:
			out := make(map[string]any, len(x))
			for k, v := range x {
				out[k] = convert(v)
			}
			return out
		case []any:
			out := make([]any, len(x))
			for i, v := range x {
				out[i] = convert(v)
			}
			return out
		default:
			return v
		}
	}
	encoded, err := json.Marshal(convert(value))
	operationalRulesMust(t, err)
	return encoded
}

func TestReliableSubmitOutcomeRulesHoldForEveryKind(t *testing.T) {
	run := reliableSubmitTestRunRef(t)
	receipt := reliableSubmitTestReceiptRef(t)

	for _, tc := range []struct {
		kind    reliableSubmitOutcomeKind
		run     reliablesubmit.RunRef
		receipt reliablesubmit.ReceiptRef
	}{
		{reliableSubmitOutcomePendingAfterAssignment, run, receipt},
		{reliableSubmitOutcomeProvablyNotAccepted, reliablesubmit.RunRef{}, reliablesubmit.ReceiptRef{}},
		{reliableSubmitOutcomeProvablyNotAccepted, run, receipt},
		{reliableSubmitOutcomeConflictingReuse, reliablesubmit.RunRef{}, receipt},
		{reliableSubmitOutcomeExpiredUnavailableCorrelation, run, reliablesubmit.ReceiptRef{}},
		{reliableSubmitOutcomeExpiredUnavailableCorrelation, reliablesubmit.RunRef{}, receipt},
		{reliableSubmitOutcomeTemporaryStoreUnavailable, run, reliablesubmit.ReceiptRef{}},
		{reliableSubmitOutcomeTemporaryStoreUnavailable, reliablesubmit.RunRef{}, receipt},
		{reliableSubmitOutcomeCorruptUnsupportedStore, run, reliablesubmit.ReceiptRef{}},
		{reliableSubmitOutcomeUnauthorized, run, reliablesubmit.ReceiptRef{}},
	} {
		operationalRulesReject(t, func() error {
			_, err := newReliableSubmitOutcome(tc.kind, tc.run, tc.receipt)
			return err
		}, errReliableSubmitInvalidOutcome, "expected invalid outcome for %s", tc.kind)
	}
}

func TestReliableSubmitExactReplayOutcomeRules(t *testing.T) {
	run := reliableSubmitTestRunRef(t)
	receipt := reliableSubmitTestReceiptRef(t)
	accepted, err := newReliableSubmitOutcome(reliableSubmitOutcomeAccepted, run, receipt)
	operationalRulesMust(t, err)
	replay, err := newReliableSubmitExactReplayOutcome(accepted)
	operationalRulesCheck(t, err == nil, "accepted outcome exact replay: %v", err)
	operationalRulesCheck(t,
		replay.kindValue() == reliableSubmitOutcomeAcceptedExactReplay,
		"exact replay kind = %q, want %q",
		replay.kindValue(), reliableSubmitOutcomeAcceptedExactReplay)
	gotRun, runOK := replay.runRefValue()
	operationalRulesCheck(t, runOK && gotRun.Equal(run), "exact replay did not retain the accepted run ref")
	gotReceipt, receiptOK := replay.receiptRefValue()
	operationalRulesCheck(t, receiptOK && gotReceipt.Equal(receipt), "exact replay did not retain the accepted receipt ref")
	operationalRulesCheck(t, replay.acceptedSubmissionReferenceAvailableValue(), "accepted exact replay must expose accepted reference availability")

	unsafe, err := newReliableSubmitOutcome(reliableSubmitOutcomeConflictingReuse, reliablesubmit.RunRef{}, reliablesubmit.ReceiptRef{})
	operationalRulesMust(t, err)
	untyped := reliableSubmitOutcome{exactRetryOfSameRequestSafe: true}
	for _, invalid := range []reliableSubmitOutcome{unsafe, untyped} {
		operationalRulesReject(t, func() error {
			_, err := newReliableSubmitExactReplayOutcome(invalid)
			return err
		}, errReliableSubmitInvalidOutcome, "invalid exact replay outcome")
	}
}

func TestReliableSubmitDisclosurePolicyRejectsUnknown(t *testing.T) {
	got, err := reliableSubmitDisclosureFromPureModelPolicy(reliablesubmit.RunRefDisclosurePolicy(255))
	operationalRulesCheck(t,
		errors.Is(err, errReliableSubmitInvalidOutcome) && got == "",
		"unknown disclosure policy = %q, %v; want empty and invalid outcome",
		got, err)
}

func TestReliableSubmitClaimRefsUseFixedDomainSeparation(t *testing.T) {
	const callerURI = "spiffe://execution.internal/control-plane/rules"
	keyText := reliableSubmitTestKeyString(0x42)
	rawKey, err := decodeCanonicalReliableSubmitKey(keyText)
	operationalRulesMust(t, err)
	refs, err := deriveReliableSubmitClaimRefs(callerURI, rawKey)
	operationalRulesMust(t, err)
	callerDigest := sha256.Sum256([]byte("es/reliable-submit/caller-ref/v1\x00" + callerURI))
	wantCaller, err := reliablesubmit.NewCallerRef(callerDigest[:])
	operationalRulesMust(t, err)
	keyHash := sha256.New()
	_, _ = keyHash.Write([]byte("es/reliable-submit/submit-key-ref/v1\x00"))
	_, _ = keyHash.Write(callerDigest[:])
	_, _ = keyHash.Write(rawKey[:])
	wantKey, err := reliablesubmit.NewSubmitKeyRef(keyHash.Sum(nil))
	operationalRulesMust(t, err)
	wantClaim, err := reliablesubmit.NewClaimID(wantCaller, wantKey)
	operationalRulesMust(t, err)
	operationalRulesCheck(t,
		refs.callerRef.Equal(wantCaller) && refs.submitKeyRef.Equal(wantKey) && refs.claimID.Equal(wantClaim),
		"claim refs differ from the fixed caller and submit-key domain derivations")
}

func TestReliableSubmitCallerURIRules(t *testing.T) {
	key, err := decodeCanonicalReliableSubmitKey(reliableSubmitTestKeyString(0x43))
	operationalRulesMust(t, err)
	for _, uri := range []string{
		"https://execution.internal/caller",
		" spiffe://execution.internal/caller",
		"spiffe://execution.internal/caller ",
		"spiffe://",
	} {
		t.Run(uri, func(t *testing.T) {
			operationalRulesReject(t, func() error {
				_, err := deriveReliableSubmitClaimRefs(uri, key)
				return err
			}, errReliableSubmitInvalidCaller, "caller URI %q accepted by parser", uri)
		})
	}
}

func TestReliableSubmitRequestRetainsItsInvocationAndResources(t *testing.T) {
	key := reliableSubmitTestKeyString(0x37)
	payload := reliableSubmitTestPayload(key)
	payload["resources"] = map[string]any{"cpu": 5, "memory_mb": 64}
	invocation := payload["invocation"].(map[string]any)
	invocation["argv"] = []string{"run", "arg"}
	invocation["env"] = map[string]string{"SAFE_KEY": "safe"}
	invocation["annotations"] = map[string]string{"note": "kept"}
	invocation["mounts"] = []any{map[string]any{
		"source": map[string]any{"artifact_digest": "sha256:mount"}, "target_path": "/data", "read_only": true,
	}}
	body := reliableSubmitMarshalPayload(t, payload)
	validated, err := parseValidatedReliableSubmitRequest(body, reliableSubmitTestCallerURI)
	operationalRulesMust(t, err)
	operationalRulesCheck(t,
		validated.resourcesGiven && validated.resources == (ExecutionResources{CPU: 5, MemoryMB: 64}),
		"resources = %+v (given %t), want cpu 5 memory 64 given",
		validated.resources, validated.resourcesGiven)
	wantInvocation := ArtifactInvocation{
		Argv: []string{"run", "arg"}, Env: map[string]string{"SAFE_KEY": "safe"},
		Annotations: map[string]string{"note": "kept"},
		Mounts:      []RuntimeMount{{Source: MountSource{ArtifactDigest: "sha256:mount"}, TargetPath: "/data", ReadOnly: true}},
	}
	operationalRulesCheck(t, reflect.DeepEqual(validated.invocation.Argv, wantInvocation.Argv) &&
		reflect.DeepEqual(validated.invocation.Env, wantInvocation.Env) &&
		reflect.DeepEqual(validated.invocation.Annotations, wantInvocation.Annotations) &&
		reflect.DeepEqual(validated.invocation.Mounts, wantInvocation.Mounts), "validated invocation lost fields: %+v", validated.invocation)
	zeroCPU := reliableSubmitTestPayload(key)
	zeroCPU["resources"] = map[string]any{"cpu": 0, "memory_mb": 64}
	operationalRulesReject(t, func() error {
		_, err := parseValidatedReliableSubmitRequest(reliableSubmitMarshalPayload(t, zeroCPU), reliableSubmitTestCallerURI)
		return err
	}, errReliableSubmitInvalidRequest, "zero cpu accepted by parser")
	operationalRulesReject(t, func() error {
		_, err := parseValidatedReliableSubmitRequest(reliableSubmitMarshalPayload(t, reliableSubmitTestPayload(key)), "not-a-spiffe-uri")
		return err
	}, errReliableSubmitInvalidCaller, "invalid caller URI accepted by parser")
	for _, suffix := range []string{" ", "\n", "\r", "\t"} {
		if _, err := parseValidatedReliableSubmitRequest(append(append([]byte(nil), body...), suffix...), reliableSubmitTestCallerURI); err != nil {
			t.Fatalf("trailing JSON whitespace %q rejected: %v", suffix, err)
		}
	}
}

func TestReliableSubmitKeyAcceptsEveryBase64URLAlphabetCharacter(t *testing.T) {
	for index := 0; index < 64; index++ {
		raw := make([]byte, reliableSubmitKeyRawLength)
		raw[0] = byte(index << 2)
		encoded := base64.RawURLEncoding.EncodeToString(raw)
		key, err := decodeCanonicalReliableSubmitKey(encoded)
		operationalRulesCheck(t, err == nil, "alphabet index %d (%c) rejected: %v", index, encoded[0], err)
		operationalRulesCheck(t, bytes.Equal(key[:], raw), "alphabet index %d decoded %x, want %x", index, key[:], raw)
	}
}

func TestOperationalJSONReaderBoundsAndSyntax(t *testing.T) {
	for _, raw := range []string{"[]x", "\"\xff\"", `{"\x:1}`, `{"a":"x`, `["x`, `"x`, `-`, `{"a":1 `, `[1 `, `{`, `[`, `{"a" 1}`, `[1 2]`} {
		if _, err := parseOperationalJSON([]byte(raw), 200000); err == nil {
			t.Fatalf("malformed or invalid input accepted: %q", raw)
		}
	}
	exact := []byte("null    ")
	if _, err := parseOperationalJSON(exact, len(exact)); err != nil {
		t.Fatalf("input at the byte limit refused: %v", err)
	}
	if _, err := parseOperationalJSON(append(append([]byte(nil), exact...), ' '), len(exact)); err == nil {
		t.Fatal("input one byte over the limit accepted")
	}
	nested := func(depth int) []byte { return []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth)) }
	array := func(elements int) []byte { return []byte("[" + strings.Repeat("0,", elements-1) + "0]") }
	keyObject := func(length int) []byte { return []byte(`{"` + strings.Repeat("k", length) + `":0}`) }
	longString := func(length int) []byte { return []byte(`"` + strings.Repeat("s", length) + `"`) }
	for _, tc := range []struct {
		name  string
		raw   []byte
		limit int
		ok    bool
	}{
		{"depth 16", nested(16), 100, true}, {"depth 17", nested(17), 100, false},
		{"8192 nodes", array(8191), 40000, true}, {"8193 nodes", array(8192), 40000, false},
		{"65536-byte key", keyObject(65536), 200000, true}, {"65537-byte key", keyObject(65537), 200000, false},
		{"65536-byte string", longString(65536), 200000, true}, {"65537-byte string", longString(65537), 200000, false},
	} {
		_, err := parseOperationalJSON(tc.raw, tc.limit)
		operationalRulesCheck(t, (err == nil) == tc.ok, "%s error = %v, want accepted %t", tc.name, err, tc.ok)
	}
}

func TestOperationalJSONCanonicalEscapes(t *testing.T) {
	raw := []byte(`"\"\\\b\f\n\r\t \u0000\u001f é"`)
	value, err := parseOperationalJSON(raw, 1000)
	operationalRulesMust(t, err)
	if got := string(appendOperationalJSON(nil, value)); got != string(raw) {
		t.Fatalf("canonical JSON = %q, want %q", got, raw)
	}
}

func TestOperationalJSONRejectsUnrenderableValues(t *testing.T) {
	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Fatal("unsupported JSON value rendered without panic")
			}
		}()
		_ = appendOperationalJSON(nil, int(1))
	}()
}

func TestOperationalTemplateRefusesUncommissionedShapes(t *testing.T) {
	for _, tc := range []struct {
		name, template, job string
		valid               bool
	}{
		{"valid whole leaf", `{"Meta":{"$job0":"/Meta"},"Stop":false}`, `{"Meta":{"k":"v"}}`, true},
		{"extra literal with dollar key", `{"ID":{"$job0":"/ID"},"extra":{"$x":1}}`, `{"ID":"x"}`, false},
		{"extra literal with nested placeholder", `{"ID":{"$job0":"/ID"},"extra":{"nested":[{"$x":1}]}}`, `{"ID":"x"}`, false},
		{"array length mismatch", `[]`, `[1]`, false},
		{"array source with object template", `{}`, `[]`, false},
		{"map source with array template", `[]`, `{}`, false},
		{"slot has extra key", `{"Meta":{"$job0":"/Meta","extra":true}}`, `{"Meta":{"k":"v"}}`, false},
		{"slot points elsewhere", `{"Meta":{"$job0":"/Datacenters"}}`, `{"Meta":{"k":"v"}}`, false},
		{"array placeholder error propagates", `{"Items":[{"$job0":"/Wrong"}]}`, `{"Items":[1]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template, err := parseOperationalJSON([]byte(tc.template), 65536)
			if err != nil {
				t.Fatal(err)
			}
			job, err := parseOperationalJSON([]byte(tc.job), 65536)
			if err != nil {
				t.Fatal(err)
			}
			_, err = renderOperationalTemplate(template, job, "")
			operationalRulesCheck(t, (err == nil) == tc.valid, "render error = %v, want valid %t", err, tc.valid)
		})
	}
}

func TestOperationalProviderConstructorRules(t *testing.T) {
	_, server, target, pin := newOperationalTestReceiver(t, "")
	template := operationalProofTemplate(t)
	digest := sha256.Sum256(operationalFrame([]byte("ESOHJTPL1"), template))
	base := operationalRealm{spki: pin, host: "127.0.0.1", port: target.Port(), region: "global", template: digest}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	realmWith := func(change func(*operationalRealm)) operationalRealm {
		realm := base
		change(&realm)
		return realm
	}
	provider, err := newOperationalLoopbackProvider(base, target, roots, template, testNomadToken)
	operationalRulesCheck(t, err == nil && provider != nil, "control provider refused: %v", err)
	for _, tc := range []struct {
		name     string
		target   netip.AddrPort
		roots    *x509.CertPool
		realm    operationalRealm
		template []byte
	}{
		{
			"non-loopback target",
			netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), target.Port()),
			roots,
			base,
			template,
		},
		{
			"target port mismatch",
			netip.AddrPortFrom(target.Addr(), target.Port()+1),
			roots,
			base,
			template,
		},
		{"nil root pool", target, nil, base, template},
		{
			"empty realm host",
			target,
			roots,
			realmWith(func(r *operationalRealm) { r.host = "" }),
			template,
		},
		{
			"zero SPKI pin",
			target,
			roots,
			realmWith(func(r *operationalRealm) { r.spki = [32]byte{} }),
			template,
		},
		{
			"template digest mismatch",
			target,
			roots,
			realmWith(func(r *operationalRealm) { r.template = sha256.Sum256([]byte("other")) }),
			template,
		},
		{"malformed template", target, roots, base, []byte("{")},
		{
			"non-object template",
			target,
			roots,
			realmWith(func(r *operationalRealm) { r.template = operationalDigest("ESOHJTPL1", []byte("[]")) }),
			[]byte("[]"),
		},
		{
			"padded template over limit",
			target,
			roots,
			base,
			append(append([]byte(nil), template...), bytes.Repeat([]byte{' '}, 65537-len(template))...),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider, err := newOperationalLoopbackProvider(tc.realm, tc.target, tc.roots, tc.template, testNomadToken)
			operationalRulesCheck(t, err != nil && provider == nil, "provider accepted: %v", err)
		})
	}
}

func TestOperationalProviderPreparedExchangeRules(t *testing.T) {
	endpoint := newOperationalRulesEndpoint(t, operationalRulesHandler(200, operationalRulesJSONHeaders(), "null"))
	before := time.Now()
	post, err := endpoint.provider.prepareExchange(context.Background(), http.MethodPost, "/v1/jobs", []byte("{}"))
	after := time.Now()
	operationalRulesMust(t, err)
	defer post.cancel()
	deadline, hasDeadline := post.request.Context().Deadline()
	operationalRulesCheck(t, hasDeadline, "prepared request has no deadline")
	operationalRulesCheck(t, deadline.Compare(before.Add(5*time.Second)) >= 0 && deadline.Compare(after.Add(5*time.Second)) <= 0,
		"exchange deadline = %v, want between %v and %v", deadline, before.Add(5*time.Second), after.Add(5*time.Second))
	operationalRulesCheck(t,
		post.request.Header.Get("Accept-Encoding") == "identity",
		"Accept-Encoding = %q, want identity",
		post.request.Header.Get("Accept-Encoding"))
	operationalRulesCheck(t,
		post.request.ContentLength == 2 && post.request.Header.Get("Content-Type") == "application/json" && post.request.Body != nil,
		"POST request content = length %d type %q body %t",
		post.request.ContentLength, post.request.Header.Get("Content-Type"), post.request.Body != nil)
	operationalRulesCheck(t, post.transport.MaxResponseHeaderBytes == 16384 && post.transport.TLSHandshakeTimeout == 2*time.Second,
		"transport bounds = header %d handshake %s", post.transport.MaxResponseHeaderBytes, post.transport.TLSHandshakeTimeout)
	cert := endpoint.server.Certificate()
	verify := post.transport.TLSClientConfig.VerifyConnection
	state := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
	err = verify(state)
	operationalRulesCheck(t, err == nil, "matching pin refused: %v", err)
	err = verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	operationalRulesCheck(t, errors.Is(err, errOperationalEvidence), "missing verified chains error = %v, want operational evidence", err)
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("missing peer certificates panicked: %v", recovered)
			}
		}()
		err := verify(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}})
		operationalRulesCheck(t, errors.Is(err, errOperationalEvidence), "missing peer certificates error = %v, want operational evidence", err)
	}()
	endpoint.provider.realm.spki = [32]byte{7}
	pinned, err := endpoint.provider.prepareExchange(context.Background(), http.MethodPost, "/v1/jobs", []byte("{}"))
	operationalRulesMust(t, err)
	defer pinned.cancel()
	err = pinned.transport.TLSClientConfig.VerifyConnection(state)
	operationalRulesCheck(t, errors.Is(err, errOperationalEvidence), "mismatched SPKI pin error = %v, want operational evidence", err)
}

func TestOperationalProviderHeaderRules(t *testing.T) {
	single := func(values ...string) http.Header {
		h := make(http.Header)
		for _, v := range values {
			h.Add("X-Nomad-Index", v)
		}
		return h
	}
	for _, values := range [][]string{{"7", "7"}, {"0"}, {"07"}, {"18446744073709551616"}} {
		if n, ok := operationalHeaderIndex(single(values...)); ok {
			t.Fatalf("index header %v accepted as %d", values, n)
		}
	}
	h := make(http.Header)
	h.Add("X-Test", "value")
	operationalRulesCheck(t, operationalSingleHeader(h, "X-Test", "value"), "single header exact value rules failed")
	if operationalSingleHeader(h, "X-Test", "other") {
		t.Fatal("single header accepted a wrong value")
	}
	if operationalSingleHeader(http.Header{}, "X-Test", "value") {
		t.Fatal("single header accepted a missing value")
	}
	h.Add("X-Test", "value")
	if operationalSingleHeader(h, "X-Test", "value") {
		t.Fatal("duplicate header accepted")
	}
	for name, header := range map[string]http.Header{
		"missing type":        {},
		"duplicate type":      {"Content-Type": {"application/json", "application/json"}},
		"wrong type":          {"Content-Type": {"text/plain"}},
		"malformed mime type": {"Content-Type": {`application/json; charset="`}},
		"latin1 charset":      {"Content-Type": {"application/json; charset=latin1"}},
		"extra media param":   {"Content-Type": {"application/json; charset=utf-8; extra=1"}},
		"gzip encoding":       {"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}},
	} {
		if operationalJSONHeaders(header) {
			t.Fatalf("%s accepted: %v", name, header)
		}
	}
}

func TestOperationalProviderValueParsers(t *testing.T) {
	value, ok := operationalUint(privateJSONNumber("73"))
	operationalRulesCheck(t, ok && value == 73, "uint 73 = %d, %t", value, ok)
	for _, value := range []any{privateJSONNumber("-1"), "73", true, nil} {
		n, ok := operationalUint(value)
		operationalRulesCheck(t, ok == false && n == 0, "operationalUint(%#v) = %d, %t; want refusal", value, n, ok)
	}

	valid := operationalTestEvaluation
	moved := func(pos int) string {
		b := []byte(valid)
		prev := b[pos-1]
		b[pos-1] = '-'
		b[pos] = prev
		return string(b)
	}
	extraHyphens := []byte(valid)
	extraHyphens[0], extraHyphens[1] = '-', '-'
	for _, tc := range []struct {
		name  string
		value any
		ok    bool
	}{
		{"canonical", valid, true},
		{"short", "short", false},
		{"uppercase", strings.ToUpper(valid), false},
		{"moved hyphen 8", moved(8), false},
		{"moved hyphen 13", moved(13), false},
		{"moved hyphen 18", moved(18), false},
		{"moved hyphen 23", moved(23), false},
		{"extra hyphens", string(extraHyphens), false},
		{"zero UUID", "00000000-0000-0000-0000-000000000000", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := operationalEvalID(tc.value)
			if tc.ok {
				operationalRulesCheck(t, ok && id != [16]byte{}, "operationalEvalID(%#v) = %x, %t; want ok=true", tc.value, id, ok)
				return
			}
			operationalRulesCheck(t, ok == false, "operationalEvalID(%#v) = %x, %t; want ok=false", tc.value, id, ok)
		})
	}
}

type operationalRulesNetError struct{ timeout bool }

func (e operationalRulesNetError) Error() string   { return "test net error" }
func (e operationalRulesNetError) Timeout() bool   { return e.timeout }
func (e operationalRulesNetError) Temporary() bool { return false }

type operationalRulesDeadlineMatchError struct{}

func (operationalRulesDeadlineMatchError) Error() string { return "test deadline match error" }
func (operationalRulesDeadlineMatchError) Is(target error) bool {
	return target == context.DeadlineExceeded
}

func TestOperationalExchangeFailureMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want reliablesubmit.OperationalReason
	}{
		{"canceled", context.Canceled, reliablesubmit.OperationalCanceled},
		{"net timeout", operationalRulesNetError{true}, reliablesubmit.OperationalTimeout},
		{"net non-timeout", operationalRulesNetError{false}, reliablesubmit.OperationalIO},
		{"deadline match without net error", operationalRulesDeadlineMatchError{}, reliablesubmit.OperationalTimeout},
		{"operational evidence", fmt.Errorf("wrapped: %w", errOperationalEvidence), reliablesubmit.OperationalContinuity},
		{"other", errors.New("other"), reliablesubmit.OperationalIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := operationalExchangeFailure(tc.err); got != tc.want {
				t.Fatalf("exchange failure(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestOperationalProviderRegisterResponseRules(t *testing.T) {
	wantEval, _ := operationalEvalID(operationalTestEvaluation)
	pad := func(size int) string {
		body := operationalRulesMarshal(t, operationalRegisterFields())
		return body + strings.Repeat(" ", size-len(body))
	}
	for _, tc := range []struct {
		name, body string
		status     int
		mutate     func(map[string]any, http.Header)
		handler    http.HandlerFunc
		accepted   bool
		reason     reliablesubmit.OperationalReason
		collision  bool
		refusal    int
	}{
		{"valid", "", 0, nil, nil, true, 0, false, 0},
		{"extra field", "", 0, func(f map[string]any, _ http.Header) { f["Extra"] = 1 }, nil, false, reliablesubmit.OperationalMalformed, false, 0},
		{
			"invalid EvalID",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["EvalID"] = "short" },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"wrong-type LastContact",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["LastContact"] = "0" },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"negative LastContact",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["LastContact"] = -1 },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"nonzero LastContact",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["LastContact"] = 1 },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"JobModifyIndex mismatch",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["JobModifyIndex"] = 72 },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"EvalCreateIndex mismatch",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["EvalCreateIndex"] = 72 },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{"header index mismatch", "", 0, func(f map[string]any, _ http.Header) {
			f["Index"], f["JobModifyIndex"], f["EvalCreateIndex"] = 74, 74, 74
		}, nil, false, reliablesubmit.OperationalContinuity, false, 0},
		{
			"nonempty Warnings",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["Warnings"] = "warn" },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"nonempty NextToken",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["NextToken"] = "next" },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{
			"KnownLeader true",
			"",
			0,
			func(f map[string]any, _ http.Header) { f["KnownLeader"] = true },
			nil,
			false,
			reliablesubmit.OperationalContinuity,
			false,
			0,
		},
		{"server error", "", http.StatusInternalServerError, nil, nil, false, reliablesubmit.OperationalHTTPRefusal, false, 0},
		{"conflict", "", http.StatusConflict, nil, nil, false, reliablesubmit.OperationalHTTPRefusal, true, 0},
		{"unauthorized", "", http.StatusUnauthorized, nil, nil, false, reliablesubmit.OperationalHTTPRefusal, false, http.StatusUnauthorized},
		{"forbidden", "", http.StatusForbidden, nil, nil, false, reliablesubmit.OperationalHTTPRefusal, false, http.StatusForbidden},
		{"body at limit", pad(16384), 0, nil, nil, true, 0, false, 0},
		{"body over limit", pad(16385), 0, nil, nil, false, reliablesubmit.OperationalMalformed, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(w http.ResponseWriter, q *http.Request) {
				if tc.handler != nil {
					tc.handler(w, q)
					return
				}
				fields, headers := operationalRegisterFields(), operationalRulesJSONHeaders()
				if tc.mutate != nil {
					tc.mutate(fields, headers)
				}
				status, body := tc.status, tc.body
				if status == 0 {
					status = http.StatusOK
				}
				if body == "" {
					body = operationalRulesMarshal(t, fields)
				}
				operationalRulesWrite(w, status, headers, body)
			}
			endpoint := newOperationalRulesEndpoint(t, handler)
			prepared, err := endpoint.provider.prepareRegister(context.Background(), []byte("{}"))
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.cancel()
			ack := endpoint.provider.register(prepared)
			if tc.accepted {
				if ack.reason != reliablesubmit.OperationalReasonNone || ack.collision || ack.nomadRefusal != 0 ||
					ack.index != operationalTestIndex || ack.evaluation != wantEval {
					t.Fatalf("ack = %+v, want accepted index %d", ack, operationalTestIndex)
				}
				return
			}
			if ack.reason != tc.reason || ack.collision != tc.collision || ack.nomadRefusal != tc.refusal ||
				ack.index != 0 || ack.evaluation != [16]byte{} {
				t.Fatalf("ack = %+v, want refusal reason %v collision=%t status=%d", ack, tc.reason, tc.collision, tc.refusal)
			}
		})
	}
}

func TestOperationalProviderExchangeRules(t *testing.T) {
	header := func(change func(http.Header)) http.Header {
		h := operationalRulesJSONHeaders()
		if change != nil {
			change(h)
		}
		return h
	}
	read := func(change func(http.Header)) http.Header {
		h := header(func(h http.Header) {
			h.Set("X-Nomad-KnownLeader", "true")
			h.Set("X-Nomad-LastContact", "0")
		})
		if change != nil {
			change(h)
		}
		return h
	}
	for _, tc := range []struct {
		name, method string
		limit        int
		handler      http.HandlerFunc
		wantReason   reliablesubmit.OperationalReason
	}{
		{
			"bad response headers",
			http.MethodPost,
			0,
			operationalRulesHandler(200, header(func(h http.Header) { h.Set("Content-Type", "text/plain") }), "null"),
			reliablesubmit.OperationalMalformed,
		},
		{
			"missing index header",
			http.MethodPost,
			0,
			operationalRulesHandler(200, http.Header{"Content-Type": {"application/json"}}, "null"),
			reliablesubmit.OperationalContinuity,
		},
		{
			"GET nonzero LastContact",
			http.MethodGet,
			0,
			operationalRulesHandler(200, read(func(h http.Header) { h.Set("X-Nomad-LastContact", "1") }), "{}"),
			reliablesubmit.OperationalContinuity,
		},
		{
			"GET NextToken header",
			http.MethodGet,
			0,
			operationalRulesHandler(200, read(func(h http.Header) { h.Set("X-Nomad-NextToken", "next") }), "{}"),
			reliablesubmit.OperationalContinuity,
		},
		{"valid GET", http.MethodGet, 0, operationalRulesHandler(200, read(nil), "{}"), reliablesubmit.OperationalReasonNone},
		{"exact body limit", http.MethodPost, 8, operationalRulesHandler(200, header(nil), "null    "), reliablesubmit.OperationalReasonNone},
		{"body past limit", http.MethodPost, 8, operationalRulesHandler(200, header(nil), "null    x"), reliablesubmit.OperationalMalformed},
		{"malformed body", http.MethodPost, 0, operationalRulesHandler(200, header(nil), "{"), reliablesubmit.OperationalMalformed},
		{"truncated body", http.MethodPost, 0, operationalRulesTruncatedHandler(header(nil), "null"), reliablesubmit.OperationalIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := newOperationalRulesEndpoint(t, tc.handler)
			var body []byte
			if tc.method == http.MethodPost {
				body = []byte("{}")
			}
			prepared, err := endpoint.provider.prepareExchange(context.Background(), tc.method, "/v1/jobs", body)
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.cancel()
			limit := tc.limit
			if limit == 0 {
				limit = 16384
			}
			if response, reason := endpoint.provider.exchange(prepared, limit); reason != tc.wantReason || response.status != 0 {
				t.Fatalf("exchange = reason %v status %d, want %v status 0", reason, response.status, tc.wantReason)
			}
		})
	}
}

func operationalRulesReadHeaders() http.Header {
	h := operationalRulesJSONHeaders()
	h.Set("X-Nomad-KnownLeader", "true")
	h.Set("X-Nomad-LastContact", "0")
	return h
}

func operationalRulesEval(jobID, id, trigger string) map[string]any {
	return map[string]any{
		"ID": id, "Namespace": operationalNamespace, "JobID": jobID, "Type": "batch",
		"Priority": 50, "TriggeredBy": trigger, "CreateIndex": operationalTestIndex,
		"ModifyIndex": operationalTestIndex, "JobModifyIndex": operationalTestIndex,
	}
}

type operationalObservationHarness struct {
	t          *testing.T
	fixture    *operationalFixture
	endpoint   *operationalRulesEndpoint
	provider   *operationalProvider
	run        resolvedRunProjection
	projection reliablesubmit.OperationalProjection
	job        operationalJob
	key        [32]byte
	jobMutate  func(map[string]any, http.Header)
	evalMutate func([]any, http.Header) []any
	jobRaw     string
	evalRaw    string
	respond    func(string) (int, http.Header, []byte)
}

func newOperationalObservationHarness(t *testing.T) *operationalObservationHarness {
	t.Helper()
	fixture := makeOperationalFixture(t, "inconclusive")
	if out := fixture.submit(); out.kind != operationalAmbiguous {
		t.Fatalf("fixture did not stop at a marker: %s", operationalResultText(out))
	}
	var projection reliablesubmit.OperationalProjection
	check, err := fixture.borrowOperationalClaim(context.Background(),
		func(_ *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, _ operationalJob) {
			projection = p
		})
	operationalRulesCheck(t,
		err == nil && check.Disposition() == reliablesubmit.OperationalCurrent && projection.Revision() == 5,
		"marker projection unavailable: disposition=%d revision=%d err=%v",
		check.Disposition(), projection.Revision(), err)
	caller, err := newSyntheticCallerFact(fixture.domain.caller.String())
	operationalRulesMust(t, err)
	delivery, err := parsePrivateReplayDelivery(fixture.raw, caller)
	operationalRulesMust(t, err)
	original, err := fixture.service.composeOperationalOriginal(context.Background(), delivery, fixture.domain.keys, fixture.domain.realm)
	operationalRulesMust(t, err)
	runID, jobID, ok := projection.Locator()
	operationalRulesCheck(t, ok, "marker projection has no locator")
	h := &operationalObservationHarness{
		t: t, fixture: fixture, projection: projection, key: [32]byte{9},
		run: newResolvedRunProjection(original.resolved.plan, original.resolved.host, caller.grant,
			executionLocator{RunID: runID, jobID: jobID}),
	}
	h.endpoint = newOperationalRulesEndpoint(t, func(w http.ResponseWriter, q *http.Request) {
		status, headers, body := h.serve(q.URL.Path)
		operationalRulesWrite(w, status, headers, string(body))
	})
	h.provider = h.endpoint.provider
	h.job, err = h.provider.project(h.run, jobID)
	operationalRulesMust(t, err)
	return h
}

func (h *operationalObservationHarness) reset() {
	h.jobMutate, h.evalMutate, h.respond, h.jobRaw, h.evalRaw = nil, nil, nil, "", ""
}

func (h *operationalObservationHarness) defaultJobMap() map[string]any {
	raw := appendOperationalJSON(nil, h.job.job)
	var expanded map[string]any
	if err := json.Unmarshal(raw, &expanded); err != nil {
		h.t.Fatal(err)
	}
	meta, ok := expanded["Meta"].(map[string]any)
	if !ok {
		h.t.Fatal("projected job has no Meta object")
	}
	meta[operationalCorrelation] = h.job.carrier(h.key, h.projection)
	for key, value := range map[string]any{
		"CreateIndex": operationalTestIndex, "JobModifyIndex": operationalTestIndex, "ModifyIndex": operationalTestIndex,
		"Version": 0, "Status": "pending", "StatusDescription": "", "Stable": false, "SubmitTime": 17,
		"Stop": false, "Periodic": nil, "ParameterizedJob": nil,
	} {
		expanded[key] = value
	}
	return expanded
}

func (h *operationalObservationHarness) jobBody() (http.Header, []byte) {
	headers, job := operationalRulesReadHeaders(), h.defaultJobMap()
	if h.jobMutate != nil {
		h.jobMutate(job, headers)
	}
	return headers, []byte(operationalRulesMarshal(h.t, job))
}

func (h *operationalObservationHarness) evalBody() (http.Header, []byte) {
	headers := operationalRulesReadHeaders()
	list := []any{operationalRulesEval(h.job.name, operationalTestEvaluation, "job-register")}
	if h.evalMutate != nil {
		list = h.evalMutate(list, headers)
	}
	return headers, []byte(operationalRulesMarshal(h.t, list))
}

func (h *operationalObservationHarness) serve(path string) (int, http.Header, []byte) {
	if h.respond != nil {
		return h.respond(path)
	}
	evaluations := strings.HasSuffix(path, "/evaluations")
	if evaluations && h.evalRaw != "" {
		return http.StatusOK, operationalRulesReadHeaders(), []byte(h.evalRaw)
	}
	if !evaluations && h.jobRaw != "" {
		return http.StatusOK, operationalRulesReadHeaders(), []byte(h.jobRaw)
	}
	if evaluations {
		headers, body := h.evalBody()
		return http.StatusOK, headers, body
	}
	headers, body := h.jobBody()
	return http.StatusOK, headers, body
}

func (h *operationalObservationHarness) observe(ack operationalAck) (*verifiedOperationalObservation, reliablesubmit.OperationalReason) {
	return h.provider.observe(context.Background(), h.job, h.projection, h.key, ack)
}

func TestOperationalProviderObserveAcceptsQualifiedAnswers(t *testing.T) {
	h := newOperationalObservationHarness(t)
	operationalRulesCheck(t,
		h.job.job["Region"] == h.endpoint.realm.region && h.job.job["Namespace"] == operationalNamespace && string(h.job.job["Priority"].(privateJSONNumber)) == "50",
		"projected job fields = %#v", h.job.job)
	result, reason := h.observe(operationalAck{})
	qualified := reason == reliablesubmit.OperationalReasonNone && result != nil &&
		result.self == result && result.index == operationalTestIndex && result.evaluation != [16]byte{}
	operationalRulesCheck(t, qualified, "qualified observation = %+v, reason %v", result, reason)
	for _, status := range []string{"pending", "running", "dead"} {
		t.Run(status, func(t *testing.T) {
			h.reset()
			h.jobMutate = func(job map[string]any, _ http.Header) { job["Status"] = status }
			result, reason := h.observe(operationalAck{})
			operationalRulesCheck(t, reason == reliablesubmit.OperationalReasonNone && result != nil, "status %q refused: %v", status, reason)
		})
	}
	t.Run("maximum evaluation count", func(t *testing.T) {
		h.reset()
		h.evalMutate = func(list []any, _ http.Header) []any {
			for n := 1; n <= 63; n++ {
				list = append(list, operationalRulesEval(h.job.name,
					fmt.Sprintf("00000000-0000-4000-8000-%012x", n), "unrelated"))
			}
			return list
		}
		result, reason := h.observe(operationalAck{})
		operationalRulesCheck(t, result != nil && reason == reliablesubmit.OperationalReasonNone,
			"maximum evaluation count: result=%v reason=%v", result != nil, reason)
	})
	template := h.provider.template
	h.provider.template = map[string]any{"ID": map[string]any{"$job0": "/Missing"}}
	_, err := h.provider.project(h.run, h.job.name)
	operationalRulesCheck(t, err != nil, "projected a job through a template that does not match it")
	h.provider.template = template
	for _, tc := range []struct {
		name string
		eval bool
		size int
		want reliablesubmit.OperationalReason
	}{
		{"job at response limit", false, 262144, reliablesubmit.OperationalReasonNone},
		{"job over response limit", false, 262145, reliablesubmit.OperationalMalformed},
		{"evaluations at response limit", true, 262144, reliablesubmit.OperationalReasonNone},
		{"evaluations over response limit", true, 262145, reliablesubmit.OperationalMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.reset()
			h.respond = func(path string) (int, http.Header, []byte) {
				var headers http.Header
				var body []byte
				if strings.HasSuffix(path, "/evaluations") {
					headers, body = h.evalBody()
				} else {
					headers, body = h.jobBody()
				}
				if strings.HasSuffix(path, "/evaluations") == tc.eval {
					body = append(body, bytes.Repeat([]byte{' '}, tc.size-len(body))...)
				}
				return http.StatusOK, headers, body
			}
			_, reason := h.observe(operationalAck{})
			operationalRulesCheck(t, reason == tc.want, "reason = %v, want %v", reason, tc.want)
		})
	}
}

func TestOperationalProviderObserveRefusesUnqualifiedAnswers(t *testing.T) {
	h := newOperationalObservationHarness(t)
	idBytes, _ := operationalEvalID(operationalTestEvaluation)
	extra := func(mutate func(map[string]any)) func([]any, http.Header) []any {
		return func(list []any, _ http.Header) []any {
			entry := operationalRulesEval(h.job.name, fmt.Sprintf("00000000-0000-4000-8000-%012x", len(list)), "unrelated")
			if mutate != nil {
				mutate(entry)
			}
			return append(list, entry)
		}
	}
	jobChange := func(change func(map[string]any, http.Header)) func(map[string]any, http.Header) { return change }
	changeFirst := func(change func(map[string]any)) func([]any, http.Header) []any {
		return func(list []any, _ http.Header) []any {
			change(list[0].(map[string]any))
			return list
		}
	}
	for _, tc := range []struct {
		name            string
		job             func(map[string]any, http.Header)
		eval            func([]any, http.Header) []any
		jobRaw, evalRaw string
		ack             func() operationalAck
		want            reliablesubmit.OperationalReason
	}{
		{"non-object job", nil, nil, "[]", "", nil, reliablesubmit.OperationalMalformed},
		{
			"missing Version",
			jobChange(func(j map[string]any, _ http.Header) { delete(j, "Version") }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{"nonzero Version", jobChange(func(j map[string]any, _ http.Header) { j["Version"] = 1 }), nil, "", "", nil, reliablesubmit.OperationalContinuity},
		{
			"missing StatusDescription",
			jobChange(func(j map[string]any, _ http.Header) { delete(j, "StatusDescription") }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"overlong StatusDescription",
			jobChange(func(j map[string]any, _ http.Header) { j["StatusDescription"] = strings.Repeat("d", 4097) }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"missing Stable",
			jobChange(func(j map[string]any, _ http.Header) { delete(j, "Stable") }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"zero SubmitTime",
			jobChange(func(j map[string]any, _ http.Header) { j["SubmitTime"] = 0 }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"unsigned SubmitTime",
			jobChange(func(j map[string]any, _ http.Header) { j["SubmitTime"] = json.Number("9223372036854775808") }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{"ModifyIndex below JobModifyIndex", jobChange(func(j map[string]any, headers http.Header) {
			j["ModifyIndex"] = 72
			headers.Set("X-Nomad-Index", "72")
		}), nil, "", "", nil, reliablesubmit.OperationalContinuity},
		{
			"header differs from ModifyIndex",
			jobChange(func(_ map[string]any, headers http.Header) { headers.Set("X-Nomad-Index", "74") }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"unknown status",
			jobChange(func(j map[string]any, _ http.Header) { j["Status"] = "queued" }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"changed default field",
			jobChange(func(j map[string]any, _ http.Header) { j["Stop"] = true }),
			nil,
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"zero registration with empty evaluations",
			jobChange(func(j map[string]any, _ http.Header) { j["CreateIndex"], j["JobModifyIndex"] = 0, 0 }),
			func([]any, http.Header) []any { return []any{} },
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{"stale evaluations", nil, func(list []any, headers http.Header) []any {
			headers.Set("X-Nomad-Index", "72")
			entry := list[0].(map[string]any)
			entry["TriggeredBy"], entry["CreateIndex"], entry["ModifyIndex"], entry["JobModifyIndex"] = "unrelated", 72, 72, 72
			return list
		}, "", "", nil, reliablesubmit.OperationalContinuity},
		{"empty evaluations below registration index", nil, func(_ []any, headers http.Header) []any {
			headers.Set("X-Nomad-Index", "72")
			return []any{}
		}, "", "", nil, reliablesubmit.OperationalInconclusive},
		{"non-array evaluations", nil, nil, "", "{}", nil, reliablesubmit.OperationalMalformed},
		{"too many evaluations", nil, func(list []any, _ http.Header) []any {
			for n := 1; n <= 64; n++ {
				list = append(list, operationalRulesEval(h.job.name, fmt.Sprintf("00000000-0000-4000-8000-%012x", n), "unrelated"))
			}
			return list
		}, "", "", nil, reliablesubmit.OperationalMalformed},
		{"missing registration evaluation", nil, func(list []any, _ http.Header) []any {
			list[0].(map[string]any)["TriggeredBy"] = "unrelated"
			return list
		}, "", "", nil, reliablesubmit.OperationalInconclusive},
		{"invalid evaluation ID", nil, extra(func(e map[string]any) { e["ID"] = "short" }), "", "", nil, reliablesubmit.OperationalContinuity},
		{"duplicate evaluation ID", nil, func(list []any, _ http.Header) []any {
			entry := operationalRulesEval(h.job.name, "00000000-0000-4000-8000-00000000000e", "unrelated")
			return append(list, entry, entry)
		}, "", "", nil, reliablesubmit.OperationalContinuity},
		{"second registration evaluation", nil, func(list []any, _ http.Header) []any {
			return append(list, operationalRulesEval(h.job.name, "00000000-0000-4000-8000-000000000001", "job-register"))
		}, "", "", nil, reliablesubmit.OperationalContinuity},
		{
			"registration evaluation wrong priority",
			nil,
			changeFirst(func(e map[string]any) { e["Priority"] = 49 }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"registration evaluation wrong CreateIndex",
			nil,
			changeFirst(func(e map[string]any) { e["CreateIndex"] = 72 }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{"empty TriggeredBy", nil, extra(func(e map[string]any) { e["TriggeredBy"] = "" }), "", "", nil, reliablesubmit.OperationalContinuity},
		{
			"long TriggeredBy",
			nil,
			extra(func(e map[string]any) { e["TriggeredBy"] = strings.Repeat("a", 65) }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{"wrong-type Priority", nil, extra(func(e map[string]any) { e["Priority"] = "50" }), "", "", nil, reliablesubmit.OperationalContinuity},
		{"Priority over limit", nil, extra(func(e map[string]any) { e["Priority"] = 101 }), "", "", nil, reliablesubmit.OperationalContinuity},
		{"zero evaluation CreateIndex", nil, extra(func(e map[string]any) { e["CreateIndex"] = 0 }), "", "", nil, reliablesubmit.OperationalContinuity},
		{
			"zero evaluation JobModifyIndex",
			nil,
			extra(func(e map[string]any) { e["JobModifyIndex"] = 0 }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"evaluation ModifyIndex before CreateIndex",
			nil,
			extra(func(e map[string]any) { e["ModifyIndex"] = 72 }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"evaluation ModifyIndex beyond response index",
			nil,
			extra(func(e map[string]any) { e["ModifyIndex"] = 74 }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{
			"foreign evaluation namespace",
			nil,
			extra(func(e map[string]any) { e["Namespace"] = "other" }),
			"",
			"",
			nil,
			reliablesubmit.OperationalContinuity,
		},
		{"non-batch evaluation", nil, extra(func(e map[string]any) { e["Type"] = "service" }), "", "", nil, reliablesubmit.OperationalContinuity},
		{
			"control character in trigger",
			nil,
			extra(func(e map[string]any) { e["TriggeredBy"] = "bad\x01" }),
			"",
			"",
			nil,
			reliablesubmit.OperationalMalformed,
		},
		{
			"high byte in trigger",
			nil,
			extra(func(e map[string]any) { e["TriggeredBy"] = "bad\u0080" }),
			"",
			"",
			nil,
			reliablesubmit.OperationalMalformed,
		},
		{"ack evaluation mismatch", nil, nil, "", "", func() operationalAck {
			changed := idBytes
			changed[0] ^= 0xff
			return operationalAck{index: operationalTestIndex, evaluation: changed}
		}, reliablesubmit.OperationalContinuity},
		{
			"ack index mismatch",
			nil,
			nil,
			"",
			"",
			func() operationalAck { return operationalAck{index: operationalTestIndex + 1, evaluation: idBytes} },
			reliablesubmit.OperationalContinuity,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.reset()
			h.jobMutate, h.evalMutate, h.jobRaw, h.evalRaw = tc.job, tc.eval, tc.jobRaw, tc.evalRaw
			ack := operationalAck{}
			if tc.ack != nil {
				ack = tc.ack()
			}
			result, reason := h.observe(ack)
			t.Logf("%s: reason=%v", tc.name, reason)
			if result != nil || reason != tc.want {
				t.Fatalf("observe = result %v reason %v, want %v", result != nil, reason, tc.want)
			}
		})
	}
}

func TestOperationalObservationBindingRefusesForgedContext(t *testing.T) {
	h := newOperationalObservationHarness(t)
	observed, reason := h.observe(operationalAck{})
	operationalRulesCheck(t, reason == reliablesubmit.OperationalReasonNone && observed != nil, "control observation = %v, reason %v", observed, reason)
	check, err := h.fixture.borrowOperationalClaim(context.Background(),
		func(access *reliablesubmit.OperationalAccess, projection reliablesubmit.OperationalProjection, _ operationalJob) {
			other := &operationalProvider{}
			changedJob := h.job
			changedJob.name = "esoh-job-forged"
			forgedBinding := *observed
			forgedBinding.self = &forgedBinding
			forgedBinding.binding.run = "other-run"
			forgedIntent := *observed
			forgedIntent.self = &forgedIntent
			forgedIntent.intent = [32]byte{1}
			forgedSelf := *observed
			forgedSelf.self = nil
			missingLocator := &verifiedOperationalObservation{issuer: h.provider}
			missingLocator.self = missingLocator
			var zeroJob operationalJob
			var zeroProjection reliablesubmit.OperationalProjection
			var missing *verifiedOperationalObservation
			calls := map[string]func() (*reliablesubmit.OperationalPositiveProof, error){
				"nil observation": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return missing.bindOperationalObservation(h.provider, access, projection, h.job, h.key)
				},
				"missing self": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return forgedSelf.bindOperationalObservation(h.provider, access, projection, h.job, h.key)
				},
				"wrong issuer": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return observed.bindOperationalObservation(other, access, projection, h.job, h.key)
				},
				"job name differs": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return observed.bindOperationalObservation(h.provider, access, projection, changedJob, h.key)
				},
				"binding differs": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return forgedBinding.bindOperationalObservation(h.provider, access, projection, h.job, h.key)
				},
				"intent differs": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return forgedIntent.bindOperationalObservation(h.provider, access, projection, h.job, h.key)
				},
				"missing locator": func() (*reliablesubmit.OperationalPositiveProof, error) {
					return missingLocator.bindOperationalObservation(h.provider, access, zeroProjection, zeroJob, h.key)
				},
			}
			for name, call := range calls {
				t.Run(name, func(t *testing.T) {
					defer func() {
						if recovered := recover(); recovered != nil {
							t.Fatalf("forged context panicked: %v", recovered)
						}
					}()
					operationalRulesReject(t, func() error {
						_, err := call()
						return err
					}, errOperationalEvidence, "forged context error, want operational evidence")
				})
			}
		})
	operationalRulesCheck(t,
		err == nil && check.Disposition() == reliablesubmit.OperationalCurrent,
		"borrow marker claim: disposition=%d err=%v", check.Disposition(), err)
}

func TestOperationalProviderSizeBounds(t *testing.T) {
	f := makeOperationalFixture(t, "", "alpha")
	largest := operationalLargestArgvThatFits(t, f, "a", 65536)
	f.raw = operationalArgvVariant(t, f, "a", largest, 0x41)
	caller, err := newSyntheticCallerFact(f.domain.caller.String())
	operationalRulesMust(t, err)
	delivery, err := parsePrivateReplayDelivery(f.raw, caller)
	operationalRulesMust(t, err)
	original, err := f.service.composeOperationalOriginal(context.Background(), delivery, f.domain.keys, f.domain.realm)
	operationalRulesMust(t, err)
	stage, name := reliablesubmit.OperationalLocatorShape()
	run := newResolvedRunProjection(original.resolved.plan, original.resolved.host, caller.grant, executionLocator{RunID: stage, jobID: name})
	job, err := f.domain.provider.project(run, name)
	operationalRulesMust(t, err)
	raw := operationalRulesGoJSON(t, job.job)
	operationalRulesCheck(t, len(raw) == 65536, "largest fitting job is %d bytes, want 65536", len(raw))

	requestJob := operationalJob{job: map[string]any{"Meta": map[string]any{}, "Pad": ""}}
	base, err := requestJob.request("c")
	operationalRulesMust(t, err)
	pad := 131072 - len(base)
	requestJob.job["Pad"] = strings.Repeat("a", pad)
	body, err := requestJob.request("c")
	operationalRulesCheck(t, err == nil && len(body) == 131072, "POST body at limit = %d bytes, %v; want 131072", len(body), err)
	requestJob.job["Pad"] = strings.Repeat("a", pad+1)
	if _, err := requestJob.request("c"); err == nil {
		t.Fatal("POST body one byte over the limit accepted")
	}
}

func TestOperationalProviderObservePreconditions(t *testing.T) {
	h := newOperationalObservationHarness(t)
	job := h.job
	job.name = "esoh-job-other"
	job.locator = operationalLocator(h.endpoint.realm, job.name)
	result, reason := h.provider.observe(context.Background(), job, h.projection, h.key, operationalAck{})
	operationalRulesCheck(t, result == nil && reason == reliablesubmit.OperationalIntegrity,
		"job name mismatch = result %v reason %v", result != nil, reason)
	job = h.job
	job.locator = operationalLocator(h.endpoint.realm, "esoh-job-other")
	result, reason = h.provider.observe(context.Background(), job, h.projection, h.key, operationalAck{})
	operationalRulesCheck(t, result == nil && reason == reliablesubmit.OperationalIntegrity,
		"job locator mismatch = result %v reason %v", result != nil, reason)
}

func TestOperationalProviderTransportDialRules(t *testing.T) {
	endpoint := newOperationalRulesEndpoint(t, operationalRulesHandler(http.StatusOK, operationalRulesJSONHeaders(), "null"))
	prepared, err := endpoint.provider.prepareExchange(context.Background(), http.MethodGet, "/v1/jobs", nil)
	operationalRulesMust(t, err)
	defer prepared.cancel()
	for _, tc := range []struct {
		name    string
		network string
		addr    string
	}{
		{"wrong network", "udp", prepared.request.URL.Host},
		{"wrong address", "tcp", "127.0.0.1:1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operationalRulesReject(t, func() error {
				conn, err := prepared.transport.DialContext(context.Background(), tc.network, tc.addr)
				if conn != nil {
					_ = conn.Close()
				}
				return err
			}, errOperationalEvidence, "transport dial accepts only tcp to the pinned host")
		})
	}
}

func TestOperationalProviderObserveRequiresMarkerRevision(t *testing.T) {
	f := makeOperationalFixture(t, "")
	f.submit()
	var projection reliablesubmit.OperationalProjection
	var job operationalJob
	check, err := f.borrowOperationalClaim(context.Background(),
		func(_ *reliablesubmit.OperationalAccess, p reliablesubmit.OperationalProjection, j operationalJob) {
			projection, job = p, j
		})
	operationalRulesMust(t, err)
	operationalRulesCheck(t, check.Disposition() == reliablesubmit.OperationalCurrent, "borrow accepted claim: disposition=%d", check.Disposition())
	operationalRulesCheck(t, projection.Revision() == 6, "accepted projection revision = %d, want 6", projection.Revision())
	requests := 0
	f.domain.provider.exchangeEntry = func(string) { requests++ }
	result, reason := f.domain.provider.observe(context.Background(), job, projection, [32]byte{9}, operationalAck{})
	f.domain.provider.exchangeEntry = nil
	operationalRulesCheck(t, result == nil && reason == reliablesubmit.OperationalIntegrity && requests == 0,
		"observe on accepted revision = result %v reason %v requests %d, want nil Integrity 0", result != nil, reason, requests)
}

func TestOperationalProviderObserveMapsPrepareFailureToUnavailable(t *testing.T) {
	h := newOperationalObservationHarness(t)
	realm := h.endpoint.realm
	realm.host = "bad host"
	provider := *h.provider
	provider.realm = realm
	provider.exchangeEntry = nil
	job := h.job
	job.locator = operationalLocator(realm, job.name)
	result, reason := provider.observe(context.Background(), job, h.projection, h.key, operationalAck{})
	operationalRulesCheck(t, result == nil && reason == reliablesubmit.OperationalUnavailable,
		"observe prepare failure = result %v reason %v, want nil Unavailable", result != nil, reason)
}
