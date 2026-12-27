package app_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"execution-substrate/egs/contract"
)

type modelAnswer struct {
	TrustModel struct {
		Format       string          `json:"format"`
		Nonce        string          `json:"nonce"`
		RuntimeTrust json.RawMessage `json:"runtime_trust"`
		Sequence     int64           `json:"sequence"`
	} `json:"trust_model"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func fetchNoncedModel(t *testing.T, addr string, fixture *tlsFixture, query string) (int, []byte) {
	t.Helper()
	response := doRequest(t, addr, http.MethodGet, contract.NoncedTrustModelPath+query, fixture.clientTLSConfig(t, "service/execution", false))
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body
}

// The v2 trust model EGS serves over mTLS echoes the nonce, carries
// publication.update_revision as its sequence, and verifies under EGS's key
// over bytes built here by hand from the pinned layout, not by the contract
// package (.docs/system_overview/contracts.md, section 8).
func TestNoncedTrustModelIsSignedOverTheNonceTheSequenceAndTheLists(t *testing.T) {
	fixture := newTLSFixture(t)
	cfg := buildConfig(fixture)
	service := startTestApp(t, fixture, cfg)

	nonces := []string{
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
	}
	var signatures []string
	for _, nonce := range nonces {
		status, body := fetchNoncedModel(t, service.Addr(), fixture, "?nonce="+nonce)
		if status != http.StatusOK {
			t.Fatalf("status %d: %s", status, body)
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		var answer modelAnswer
		if err := decoder.Decode(&answer); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if answer.TrustModel.Format != "execution-substrate.egs-trust-model/v2" || answer.TrustModel.Nonce != nonce ||
			answer.TrustModel.Sequence != int64(cfg.Publication.UpdateRevision) || answer.Algorithm != "ed25519" || answer.KeyID != fixture.keyID {
			t.Fatalf("unexpected v2 trust model: %s", body)
		}
		trust, err := cfg.RuntimeTrust.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		document := `{"format":"execution-substrate.egs-trust-model/v2","nonce":"` + nonce +
			`","runtime_trust":` + string(trust) + `,"sequence":7}`
		// EGS signs a statement about it, written out here (contracts.md §3).
		statementAbout := func(document string) []byte {
			digest := sha256.Sum256([]byte(document))
			return []byte(`{"schema":{"name":"execution-substrate.signed-statement","version":"v1"},"document":{"kind":"trust-model","digest":"sha256:` +
				hex.EncodeToString(digest[:]) + `"}}`)
		}
		signature, err := base64.StdEncoding.DecodeString(answer.Signature)
		if err != nil || !ed25519.Verify(fixture.publicKey, statementAbout(document), signature) {
			t.Fatalf("signature does not verify over the pinned statement (%v)", err)
		}
		other := strings.Replace(document, nonce, nonces[1-len(signatures)], 1)
		if ed25519.Verify(fixture.publicKey, statementAbout(other), signature) {
			t.Fatal("signature verifies for another nonce")
		}
		signatures = append(signatures, answer.Signature)
	}
	if signatures[0] == signatures[1] {
		t.Fatal("two nonces got one signature")
	}
}

// A request whose raw query is not exactly "nonce=" and a valid nonce is
// refused before anything is signed, whatever a query parser would decode it
// to, and the v1 route is unchanged by the v2 route.
func TestNoncedTrustModelRefusesARequestWithoutExactlyOneNonce(t *testing.T) {
	fixture := newTLSFixture(t)
	service := startTestApp(t, fixture, buildConfig(fixture))
	good := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	for name, query := range map[string]string{
		"no query":              "",
		"empty nonce":           "?nonce=",
		"two nonces":            "?nonce=" + good + "&nonce=" + good,
		"another parameter":     "?nonce=" + good + "&x=1",
		"padded":                "?nonce=" + url.QueryEscape(good+"="),
		"standard alphabet":     "?nonce=" + url.QueryEscape(base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))),
		"31 bytes":              "?nonce=" + base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
		"noncanonical spelling": "?nonce=" + good[:42] + "B",
		"bad escape":            "?nonce=%zz",
		"other name":            "?challenge=" + good,
		"empty parameter after": "?nonce=" + good + "&",
		"empty parameter first": "?&nonce=" + good,
		"escaped name":          "?%6eonce=" + good,
		"escaped nonce":         "?nonce=%" + strings.ToUpper(hex.EncodeToString([]byte(good[:1]))) + good[1:],
		"upper-case name":       "?NONCE=" + good,
		"semicolon":             "?nonce=" + good + ";x",
		"empty pair after":      "?nonce=" + good + "&=",
		"space before":          "?+nonce=" + good,
	} {
		status, body := fetchNoncedModel(t, service.Addr(), fixture, query)
		if status != http.StatusBadRequest || !strings.Contains(string(body), "exactly one query parameter, nonce") {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	if status, body := fetchNoncedModel(t, service.Addr(), fixture, "?nonce="+good); status != http.StatusOK {
		t.Fatalf("control: the one spelling was refused: %d %s", status, body)
	}
	response := doRequest(t, service.Addr(), http.MethodGet, "/v1/trust-model", fixture.clientTLSConfig(t, "service/execution", false))
	defer response.Body.Close()
	var v1 map[string]json.RawMessage
	if err := json.NewDecoder(response.Body).Decode(&v1); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for key := range v1 {
		keys = append(keys, key)
	}
	if len(keys) != 6 || v1["payload_digest"] == nil || v1["publication"] == nil || v1["trust_model"] != nil {
		t.Fatalf("v1 response changed: %v", keys)
	}
}
