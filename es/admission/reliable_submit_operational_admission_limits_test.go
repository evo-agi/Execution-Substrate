package admission

// Tests of documented limits of the operational handoff, written by the
// red-team of the combined change of PR #12 and its fix PR #13 (report
// 13-red-team.md, section 5, L1 to L3) and adopted unchanged in substance.
// Each pins the behaviour the owner document names in its limits (§8:
// CP-RELEASE). Each passes because the limit exists and fails with "LIMIT
// CHANGED" when a change closes or moves it. Such a change must update the
// owner document's limits and this test in the same commit, so a limit cannot
// close or widen without the documents saying so. L2 (CP-ROLLBACK) was closed
// for this path by the v2 trust model, and L1 (ordinary Submit reading trust
// only at startup) by each admission asking EGS; their tests now pin the
// refusals. L4, from audit 01 of PR #109
// (F1), is the part of CP-ROLLBACK the floor leaves open: a sequence that a
// confirmation saw but no process advanced to is not a floor. CP-RELEASE is
// answered now: L3 pins what is left of it, one executable started with
// another runtime setting, and
// TestOperationalAdmissionAnotherReleaseCannotJoinAndItsAdvanceFences pins the
// answer.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/admission/internal/admissionstate"
	"execution-substrate/es/admission/internal/reliablesubmit"
)

func operationalLimitPrepareRequest(t *testing.T, f *operationalFixture) PrepareRequest {
	t.Helper()
	var request struct {
		Invocation ArtifactInvocation `json:"invocation"`
	}
	if err := json.Unmarshal(f.raw, &request); err != nil {
		t.Fatal(err)
	}
	return PrepareRequest{SchemaVersion: "v1", Invocation: request.Invocation}
}

// Startup-only trust, closed (formerly limit L1). Each admission asks EGS for
// the trust model (.docs/system_overview/contracts.md, "v2 trust model
// rules"), so in ONE process the ordinary path refuses an artifact EGS revoked
// at its next admission, beside the private path's supersession, and nothing
// reloads: Initialize still refuses to run in a commissioned process. A
// process that never commissioned the private path refuses the same way
// without calling Initialize again.
func TestOperationalOrdinaryPathRefusesARevocationWithoutAReload(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	request := operationalLimitPrepareRequest(t, f)
	if _, err := f.service.Prepare(ctx, request); err != nil {
		t.Fatalf("baseline ordinary Prepare refused: %+v", err)
	}
	// A process that never commissioned the private path, started before the
	// revocation from the same trust.
	plain, egs := operationalUncommissionedService(t, f, nil)
	if err := plain.Initialize(ctx); err != nil {
		t.Fatalf("plain Initialize: %v", err)
	}
	if _, perr := plain.Prepare(ctx, request); perr != nil {
		t.Fatalf("plain baseline Prepare refused: %+v", perr)
	}
	artifact := operationalFixtureEvidence(t, f).Claims.Package.Identity.ArtifactDigest
	revoked := snapshotRuntimeTrustModel(*f.service.trustModel)
	revoked.ArtifactPolicy.RevokedArtifacts = append(revoked.ArtifactPolicy.RevokedArtifacts, artifact)
	f.egs.serve(revoked)

	f.service.confirmOperationalAdmission(ctx)
	if !f.service.operational.Inspect(f.service).Superseded {
		t.Fatal("private path did not latch supersession")
	}
	if out := f.submit(); out.kind != operationalUnavailable {
		t.Fatalf("private path admitted after the revocation: %s", operationalResultText(out))
	}
	if _, perr := f.service.Prepare(ctx, request); perr == nil || perr.Code != codeArtifactRevoked {
		t.Fatalf("same process, ordinary Prepare after EGS revoked %s: %+v, want %s", artifact, perr, codeArtifactRevoked)
	}
	if err := f.service.Initialize(ctx); err == nil {
		t.Fatal("Initialize reloaded trust in a commissioned process")
	}

	egs.serve(revoked)
	if _, perr := plain.Prepare(ctx, request); perr == nil || perr.Code != codeArtifactRevoked {
		t.Fatalf("plain Prepare after EGS revoked %s, with no reload: %+v, want %s", artifact, perr, codeArtifactRevoked)
	}
}

// CP-ROLLBACK, closed for this path (formerly limit L2). The v2 trust model
// signs the caller's nonce with the sequence and the lists, so an answer
// recorded while the commissioned trust was current answers its own nonce
// only. Replayed after EGS revoked the claim's artifact, it confirms nothing:
// the last confirmation ages past the limit and the claim stops before its
// next effect. The control is the same run with the live answer, which
// confirms; the live answer after the revocation latches supersession.
func TestOperationalRollbackReplayConfirmsNothing(t *testing.T) {
	ctx := context.Background()
	// age makes the seed's confirmation older than the limit and leaves any
	// later confirmation as it is.
	age := func(t *testing.T, f *operationalFixture) time.Time {
		t.Helper()
		seeded := f.service.operational.Inspect(f.service).Confirmed
		if seeded.IsZero() {
			t.Fatal("control: the seed did not confirm")
		}
		operationalHooks(f.service).skew = func() time.Duration {
			if f.service.operational.Inspect(f.service).Confirmed.Equal(seeded) {
				return admissionstate.ConfirmationLimit
			}
			return 0
		}
		return seeded
	}
	t.Run("control: a live confirmation", func(t *testing.T) {
		f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalAssign)
		seeded := age(t, f)
		out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
		assertOperationalCompleted(t, f, out, "a live confirmation of the commissioned trust")
		if confirmed := f.service.operational.Inspect(f.service).Confirmed; !confirmed.After(seeded) || f.egs.count() != 3 {
			t.Fatalf("control: the run did not confirm again: confirmed=%v seeded=%v trust requests=%d", confirmed, seeded, f.egs.count())
		}
	})
	f, _, seeded := operationalSeedAt(t, reliablesubmit.OperationalAssign)
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, egscontract.NoncedTrustModelNonceBytes))
	response, err := f.service.egsClient.getWithQuery(ctx, egscontract.NoncedTrustModelPath,
		url.Values{egscontract.NoncedTrustModelNonceParameter: {nonce}})
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("record: %d %v", response.StatusCode, err)
	}
	// Control: the recorded answer is genuine. It verifies under the key the
	// Service holds and names the commissioned trust and sequence.
	var answer signedNoncedTrustModelResponse
	if err := json.Unmarshal(recorded, &answer); err != nil {
		t.Fatal(err)
	}
	canonical, err := answer.TrustModel.CanonicalBytes()
	if err != nil || f.service.trustModelVerifier.verifyDetached(canonical, answer.KeyID, answer.Algorithm, answer.Signature) != nil ||
		answer.TrustModel.Nonce != nonce || answer.TrustModel.Sequence != operationalInstalledView(f.service).Sequence() {
		t.Fatalf("control: the recorded answer is not a valid answer for the commissioned trust: %v", err)
	}
	revoked := snapshotRuntimeTrustModel(*f.service.trustModel)
	revoked.ArtifactPolicy.RevokedArtifacts = append(revoked.ArtifactPolicy.RevokedArtifacts,
		operationalFixtureEvidence(t, f).Claims.Package.Identity.ArtifactDigest)
	f.egs.serve(revoked)
	// The path to EGS now answers every request with the recorded answer.
	live := f.service.egsClient
	var replays atomic.Int32
	f.service.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		replays.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(recorded)
	}))
	f.service.egsClient.client.Timeout = 5 * time.Second
	confirmed := age(t, f)
	out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	assertOperationalRefusal(t, f, seeded, out, reliablesubmit.OperationalUnavailable)
	status := f.service.operational.Inspect(f.service)
	if replays.Load() != 1 || status.Superseded || !status.Confirmed.Equal(confirmed) {
		t.Fatalf("the replayed answer changed the state: replays=%d superseded=%t confirmed=%v want %v",
			replays.Load(), status.Superseded, status.Confirmed, confirmed)
	}
	// The live answer names the revocation under a higher sequence.
	f.service.egsClient = live
	out = f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	assertOperationalRefusal(t, f, seeded, out, reliablesubmit.OperationalUnavailable)
	if !f.service.operational.Inspect(f.service).Superseded {
		t.Fatal("the live answer after the revocation did not latch supersession")
	}
}

// A seen sequence is not a floor (L4; audit 01 of PR #109, F1). The floor is
// the sequence the domain admitted under, not every sequence a process saw.
// A confirmation that finds a revocation under a higher sequence latches
// supersession in its own process and leaves the row as it was. If EGS then
// serves the floor's trust again (its configuration restored from an older
// copy) before a restarted process advances to the revocation, a restarted
// process that loaded the old lists commissions them, confirms them and sends
// the revoked artifact's claim. The owner document names this limit (§3
// "Admission content, digest, token and view", "Rollback and replay" and the
// §8 CP-ROLLBACK row) and the revocation runbook forbids the restore. The
// contrast is TestOperationalAdmissionTrustFloorAcrossRestarts: once a
// process has advanced to the revocation, the same restore is refused.
func TestOperationalLimitSeenSequenceIsNotAFloor(t *testing.T) {
	ctx := context.Background()
	f, _, seeded := operationalSeedAt(t, reliablesubmit.OperationalAssign)
	before := operationalAdmissionRowAt(t, f)
	if !before.Present || before.Generation != 1 || before.Sequence != 1 || before.State != 1 {
		t.Fatalf("control: the seed is not enabled at generation 1 under sequence 1: %+v", before)
	}
	original := snapshotRuntimeTrustModel(*f.service.trustModel)
	revoked := snapshotRuntimeTrustModel(original)
	revoked.ArtifactPolicy.RevokedArtifacts = append(revoked.ArtifactPolicy.RevokedArtifacts,
		operationalFixtureEvidence(t, f).Claims.Package.Identity.ArtifactDigest)
	// EGS publishes the revocation under sequence 2, and the running process
	// sees it at its next confirmation.
	f.egs.serveAt(revoked, 2)
	f.service.confirmOperationalAdmission(ctx)
	if !f.service.operational.Inspect(f.service).Superseded {
		t.Fatal("control: the confirmation of the revocation did not latch supersession")
	}
	out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	assertOperationalRefusal(t, f, seeded, out, reliablesubmit.OperationalUnavailable)
	if row := operationalAdmissionRowAt(t, f); row != before {
		t.Fatalf("LIMIT CHANGED (update the owner document §3 and §8, the revocation runbook and this test): the seen sequence moved the row: %+v -> %+v", before, row)
	}
	// EGS is restored from an older configuration and serves the old lists
	// under the old sequence; a restarted process loaded them.
	restarted, egs := operationalUncommissionedService(t, f, func(s *Service) { *s.trustModel = snapshotRuntimeTrustModel(original) })
	egs.serveAt(original, 1)
	if err := restarted.commissionOperationalAdmission(ctx, f.domain); err != nil {
		t.Fatalf("LIMIT CHANGED (update the owner document §3 and §8, the revocation runbook and this test): the restored trust under the floor is refused: %v", err)
	}
	if row := operationalAdmissionRowAt(t, f); row != before {
		t.Fatalf("control: joining the stored generation changed the row: %+v -> %+v", before, row)
	}
	restarted.confirmOperationalAdmission(ctx)
	if _, current := restarted.currentOperationalAdmission(f.domain.realm); !current || restarted.operational.Inspect(restarted).Superseded {
		t.Fatalf("LIMIT CHANGED (update the owner document §3 and §8, the revocation runbook and this test): the restored trust is not confirmed as current: current=%t", current)
	}
	sent := restarted.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	if sent.kind != operationalAccepted {
		t.Fatalf("LIMIT CHANGED (update the owner document §3 and §8, the revocation runbook and this test): the restarted process refused the revoked artifact's claim: %s", operationalResultText(sent))
	}
	assertOperationalCompleted(t, f, sent, "the restarted process under the restored trust")
	t.Logf("revocation seen under sequence 2, row kept %d; restored EGS at sequence 1: the restarted process sent the revoked artifact's claim (%s)",
		before.Sequence, operationalResultText(sent))
}

type operationalLimitRefuseAll struct{}

func (operationalLimitRefuseAll) RequiredInputClasses(AdmissionPolicyContext) []AdmissionPolicyInputClass {
	return nil
}
func (operationalLimitRefuseAll) Evaluate(context.Context, AdmissionPolicyContext) AdmissionPolicyDecision {
	return AdmissionPolicyDecision{Allow: false, PolicyID: "red-team-new-release", ReasonCode: "denied"}
}

// CP-RELEASE (L3), what the answer leaves. The digest covers the release, the
// build information of the ES binary and the SHA-256 of its executable, and
// not what the executable reads when it runs outside ES's configuration. A
// process of the same executable whose policy refuses what the old process
// allows, because it was started with another runtime setting such as
// GODEBUG, presents the same digest, joins the old generation and fences
// nobody. The stricter proof evaluator stands in for the changed behaviour:
// like such a setting, it is outside the digest. Such a process runs the same
// executable, so it presents the release of the first.
func TestOperationalLimitSameReleaseJoinsAndDoesNotFence(t *testing.T) {
	ctx := context.Background()
	f, _, _ := operationalSeedAt(t, reliablesubmit.OperationalAssign)
	before := operationalAdmissionRowAt(t, f)
	newer := operationalProofService(t, f, func(s *Service) {
		s.operationalProof = &operationalAdmissionProofHooks{stricter: operationalLimitRefuseAll{}}
		if s.operationalRelease != f.service.operationalRelease || s.operationalRelease == "" {
			t.Fatal("control: the second process does not present the release of the first")
		}
	})
	if row := operationalAdmissionRowAt(t, f); row != before {
		t.Fatalf("the second process changed the row: %+v -> %+v", before, row)
	}
	refused := newer.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	if refused.reason != reliablesubmit.OperationalDenied {
		t.Fatalf("the second process did not deny: %s", operationalResultText(refused))
	}
	out := f.service.handoffOperational(ctx, f.reopen(), f.domain.caller, f.raw)
	assertOperationalCompleted(t, f, out, "first process after the second joined")
	t.Logf("second process denied (%s); first process on the same generation sent the job (%s)", operationalResultText(refused), operationalResultText(out))
}
