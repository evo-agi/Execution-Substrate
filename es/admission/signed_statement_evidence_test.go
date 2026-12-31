package admission

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"execution-substrate/es/admission/internal/reliablesubmit"
	"execution-substrate/internal/contracts/evidence"
)

// sealedOverTheRecordItself seals record as AGS did before it signed
// statements: with a good signature of the trusted key over the canonical
// claims (contracts.md §3). evidence.Verify tells such a seal apart, for the
// carry-over of revocations only.
func sealedOverTheRecordItself(t *testing.T, record evidence.ArtifactEvidence, keyID string, key ed25519.PrivateKey) evidence.ArtifactEvidence {
	t.Helper()
	canonical, err := record.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	record.Seal = evidence.NewSeal(canonical, keyID, "ed25519", base64.StdEncoding.EncodeToString(ed25519.Sign(key, canonical)))
	if err := evidence.Verify(record, keyID, "ed25519", key.Public().(ed25519.PublicKey)); !errors.Is(err, evidence.ErrRetiredSeal) {
		t.Fatalf("the seal is not one from before the statements: got %v, want ErrRetiredSeal", err)
	}
	return record
}

// ES admits no artifact whose record AGS sealed before it signed statements.
// It refuses it like any other whose signature does not verify.
func TestPrepareRefusesARecordSealedOverTheRecordItself(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	service := fixture.service()
	prepare := func(record evidence.ArtifactEvidence) *Error {
		_, err := service.prepareArtifactFromDiscovery(t.Context(), fixture.prepareRequest(), fixture.trustModel, discoveredArtifactWithEvidence(t, fixture.discovery, record))
		return err
	}
	if err := prepare(fixture.evidence); err != nil {
		t.Fatalf("control: the record sealed over its statement: %+v", err)
	}
	err := prepare(sealedOverTheRecordItself(t, fixture.evidence, fixture.keyID, fixture.privateKey))
	if err == nil || err.Status != http.StatusForbidden || err.Code != codeArtifactEvidenceInvalid || err.Message != "artifact evidence signature verification failed" {
		t.Fatalf("a record sealed over the record itself: got %+v, want 403 %s", err, codeArtifactEvidenceInvalid)
	}
}

// The same holds for a retained original whose record was sealed that way.
func TestRetainedOriginalSealedOverTheRecordItselfIsDenied(t *testing.T) {
	f := makeOperationalFixture(t, "")
	original, err := verifyOperationalOriginal(operationalV2Original(t, f).wire, f.domain.keys, f.domain.realm)
	if err != nil {
		t.Fatal(err)
	}
	f.confirm()
	if reason := f.service.qualifyOperationalRetained(deliveredBy(context.Background(), f.domain), original, f.domain.realm); reason != reliablesubmit.OperationalReasonNone {
		t.Fatalf("control: reason %d", reason)
	}
	var record evidence.ArtifactEvidence
	if err := json.Unmarshal([]byte(f.expectedEvidence), &record); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(sealedOverTheRecordItself(t, record, record.Seal.KeyID, ed25519.PrivateKey(f.signerPrivateKey)))
	if err != nil {
		t.Fatal(err)
	}
	original.resolved.provenanceRecord = string(encoded)
	if reason := f.service.qualifyOperationalRetained(deliveredBy(context.Background(), f.domain), original, f.domain.realm); reason != reliablesubmit.OperationalDenied {
		t.Fatalf("a retained record sealed over the record itself: reason %d, want OperationalDenied", reason)
	}
}
