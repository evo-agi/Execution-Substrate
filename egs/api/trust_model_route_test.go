package api_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
	"execution-substrate/internal/callerauth/callerauthtest"
	"execution-substrate/internal/secretstore"
)

// TrustModelResponseLengths measures each route's body with the real encoder
// and the longest nonce, signature and payload digest that can occur, and the
// bodies the routes then send are exactly those lengths.
func TestTrustModelResponseLengthsMatchTheBodiesTheRoutesSend(t *testing.T) {
	trust := contract.RuntimeTrustPolicy{
		SignerPolicy: contract.SignerPolicy{
			AllowedSigners: []string{" ags-b ", "ags-a"},
			RevokedSigners: []string{"ags-old"},
		},
		ArtifactPolicy: contract.ArtifactPolicy{
			RevokedArtifacts: []string{"sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)},
		},
	}
	publication := contract.PublicationMetadata{Version: "  1.0.0  ", UpdateRevision: int(contract.MaxTrustModelSequence)}
	const keyID = "egs-trust-model<&>key"
	measurementKeyID := "  " + keyID + "  "
	payloadDigest := "sha256:" + strings.Repeat("1", 64)
	signature := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	result := sign.Result{
		RuntimeTrust:  trust.Normalized(),
		Algorithm:     "ed25519",
		KeyID:         keyID,
		PayloadDigest: payloadDigest,
		Signature:     signature,
	}
	noncedResult := sign.NoncedTrustModelResult{
		TrustModel: contract.NoncedTrustModel{
			Format:       contract.NoncedTrustModelFormat,
			Nonce:        testNonce,
			RuntimeTrust: trust.Normalized(),
			Sequence:     int64(publication.UpdateRevision),
		},
		Algorithm: "ed25519",
		KeyID:     keyID,
		Signature: signature,
	}
	signer := &countingSigner{signResult: result, noncedResult: noncedResult}
	server := api.NewServer(trust, publication, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	v1Bytes, v2Bytes := contract.TrustModelResponseLengths(trust, publication, measurementKeyID)
	v1 := callerauthtest.Serve(t, server.Handler(), http.MethodGet, "/v1/trust-model", "", state)
	v2 := callerauthtest.Serve(t, server.Handler(), http.MethodGet, contract.NoncedTrustModelPath+"?nonce="+testNonce, "", state)
	if v1.Code != http.StatusOK || v2.Code != http.StatusOK {
		t.Fatalf("routes answered %d %q and %d %q", v1.Code, v1.Body.String(), v2.Code, v2.Body.String())
	}
	trustJSON := `{"signer_policy":{"allowed_signers":["ags-a","ags-b"],"revoked_signers":["ags-old"]},` +
		`"artifact_policy":{"revoked_artifacts":["sha256:` + strings.Repeat("a", 64) + `","sha256:` +
		strings.Repeat("b", 64) + `"]}}`
	escapedKeyID := `egs-trust-model\u003c\u0026\u003ekey`
	wantV1 := `{"runtime_trust":` + trustJSON + `,"algorithm":"ed25519","key_id":"` + escapedKeyID +
		`","payload_digest":"` + payloadDigest + `","signature":"` + signature +
		`","publication":{"version":"1.0.0","update_revision":` +
		fmt.Sprintf("%d", contract.MaxTrustModelSequence) + `}}` + "\n"
	wantV2 := `{"trust_model":{"format":"` + contract.NoncedTrustModelFormat + `","nonce":"` + testNonce +
		`","runtime_trust":` + trustJSON + `,"sequence":` +
		fmt.Sprintf("%d", contract.MaxTrustModelSequence) + `},"algorithm":"ed25519","key_id":"` + escapedKeyID +
		`","signature":"` + signature + `"}` + "\n"
	if int64(v1.Body.Len()) != v1Bytes {
		t.Fatalf("v1 body is %d bytes, measured %d", v1.Body.Len(), v1Bytes)
	}
	if int64(v2.Body.Len()) != v2Bytes {
		t.Fatalf("v2 body is %d bytes, measured %d", v2.Body.Len(), v2Bytes)
	}
	if v1.Body.String() != wantV1 {
		t.Fatalf("raw v1 body = %q, want %q", v1.Body.String(), wantV1)
	}
	if v2.Body.String() != wantV2 {
		t.Fatalf("raw v2 body = %q, want %q", v2.Body.String(), wantV2)
	}
}

// The v1 trust model route signs the configured trust lists in normalized
// form, and answers the signer's result beside the normalized publication.
func TestEGSTrustModelSignsTheNormalizedConfigurationAndAnswersTheResult(t *testing.T) {
	trust := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{" signer-b ", "signer-a"}}}
	publication := contract.PublicationMetadata{Version: "  2026-12-23  ", UpdateRevision: 9}
	result := sign.Result{
		RuntimeTrust:  contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{"signed-signer"}}},
		Algorithm:     "test-algorithm",
		KeyID:         "test-key",
		PayloadDigest: "sha256:" + strings.Repeat("1", 64),
		Signature:     "test-signature",
	}
	signer := &countingSigner{signResult: result}
	server := api.NewServer(trust, publication, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, "/v1/trust-model", "", state)

	var got api.SignedRuntimeTrustResponse
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("answer %q: %v", response.Body.String(), err)
	}
	want := api.SignedRuntimeTrustResponse{
		RuntimeTrust:  result.RuntimeTrust,
		Algorithm:     result.Algorithm,
		KeyID:         result.KeyID,
		PayloadDigest: result.PayloadDigest,
		Signature:     result.Signature,
		Publication:   publication.Normalized(),
	}
	if response.Code != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("trust model answered %d %+v, want 200 %+v", response.Code, got, want)
	}
	if signer.count() != 1 || !reflect.DeepEqual(signer.lastTrust, trust.Normalized()) {
		t.Fatalf("signer saw trust %+v in %d call(s), want %+v", signer.lastTrust, signer.count(), trust.Normalized())
	}
}

// The v2 trust model route signs the v1 lists in normalized form, the
// request's nonce, and publication.update_revision as the sequence, and
// answers the signer's result.
func TestEGSNoncedTrustModelSignsTheRequestAndAnswersTheResult(t *testing.T) {
	trust := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{" signer-b ", "signer-a"}}}
	result := sign.NoncedTrustModelResult{
		TrustModel: contract.NoncedTrustModel{
			Format:       contract.NoncedTrustModelFormat,
			Nonce:        testNonce,
			RuntimeTrust: trust.Normalized(),
			Sequence:     9,
		},
		Algorithm: "test-algorithm",
		KeyID:     "test-key",
		Signature: "test-signature",
	}
	signer := &countingSigner{noncedResult: result}
	server := api.NewServer(trust, contract.PublicationMetadata{Version: "2026-12-23", UpdateRevision: 9}, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, contract.NoncedTrustModelPath+"?nonce="+testNonce, "", state)

	var got api.SignedNoncedTrustModelResponse
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("answer %q: %v", response.Body.String(), err)
	}
	want := api.SignedNoncedTrustModelResponse{
		TrustModel: result.TrustModel,
		Algorithm:  result.Algorithm,
		KeyID:      result.KeyID,
		Signature:  result.Signature,
	}
	if response.Code != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("nonced trust model answered %d %+v, want 200 %+v", response.Code, got, want)
	}
	wantModel := contract.NoncedTrustModel{
		Format:       contract.NoncedTrustModelFormat,
		Nonce:        testNonce,
		RuntimeTrust: trust.Normalized(),
		Sequence:     9,
	}
	if signer.count() != 1 || !reflect.DeepEqual(signer.lastNonced, wantModel) {
		t.Fatalf("signer saw trust model %+v in %d call(s), want %+v", signer.lastNonced, signer.count(), wantModel)
	}
}

// Without a signature neither route answers a trust model. The caller learns
// whether another try can work, and the reason goes into EGS's log only.
func TestEGSTrustModelRoutesWithoutASignature(t *testing.T) {
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	const (
		away    = `{"error":"EGS got no signature, because the secret store is not available; ask again once it is"}` + "\n"
		refused = `{"error":"EGS cannot sign the trust model; its operator finds the reason in the signing_failure line of EGS's log"}` + "\n"
	)
	for _, target := range []string{"/v1/trust-model", contract.NoncedTrustModelPath + "?nonce=" + testNonce} {
		for _, tc := range []struct {
			err    error
			status int
			body   string
		}{
			{fmt.Errorf("%w: it is sealed", secretstore.ErrUnavailable), http.StatusServiceUnavailable, away},
			{fmt.Errorf("%w: role egs", secretstore.ErrRefused), http.StatusInternalServerError, refused},
			{errors.New("does not verify"), http.StatusInternalServerError, refused},
		} {
			var logged bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&logged)
			signer := &countingSigner{signErr: tc.err, noncedErr: tc.err}
			server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true })
			response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, target, "", state)
			log.SetOutput(previous)
			if response.Code != tc.status || response.Body.String() != tc.body || signer.count() != 1 {
				t.Errorf("%s, %v: %d %q after %d signer call(s), want %d %q", target, tc.err, response.Code, response.Body.String(), signer.count(), tc.status, tc.body)
			}
			line := regexp.MustCompile(`\{"event":"signing_failure","trace_id":"[0-9a-f]{32}","request_id":"[0-9a-f]{16}","service":"execution-governance","dependency":"secret-store","error":"` + tc.err.Error() + `"\}`)
			if len(line.FindAllString(logged.String(), -1)) != 1 {
				t.Errorf("%s, %v: EGS logged %q, want one line %s", target, tc.err, logged.String(), line)
			}
		}
	}
}
