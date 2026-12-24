package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
	"execution-substrate/internal/callerauth/callerauthtest"
)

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

// A v1 signing failure is a 500 with the failure message, not a signed answer.
func TestEGSTrustModelAnswersSignerFailure(t *testing.T) {
	signer := &countingSigner{signErr: errors.New("synthetic signer failure")}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{}, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, "/v1/trust-model", "", state)

	var got api.ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("answer %q: %v", response.Body.String(), err)
	}
	want := api.ErrorResponse{Error: "failed to sign trust model"}
	if response.Code != http.StatusInternalServerError || got != want || signer.count() != 1 {
		t.Fatalf("signer failure answered %d %+v with %d signer call(s), want 500 %+v", response.Code, got, signer.count(), want)
	}
	if wantBody := "{\"error\":\"failed to sign trust model\"}\n"; response.Body.String() != wantBody {
		t.Fatalf("signer failure body %q, want %q", response.Body.String(), wantBody)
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

// A v2 signing failure is a 500 with the failure message, not a signed answer.
func TestEGSNoncedTrustModelAnswersSignerFailure(t *testing.T) {
	signer := &countingSigner{noncedErr: errors.New("synthetic signer failure")}
	server := api.NewServer(contract.RuntimeTrustPolicy{}, contract.PublicationMetadata{UpdateRevision: 1}, signer, testBootstrapIssuer, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("service/execution")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodGet, contract.NoncedTrustModelPath+"?nonce="+testNonce, "", state)

	var got api.ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("answer %q: %v", response.Body.String(), err)
	}
	want := api.ErrorResponse{Error: "failed to sign trust model"}
	if response.Code != http.StatusInternalServerError || got != want || signer.count() != 1 {
		t.Fatalf("signer failure answered %d %+v with %d signer call(s), want 500 %+v", response.Code, got, signer.count(), want)
	}
}
