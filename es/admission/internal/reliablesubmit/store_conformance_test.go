package reliablesubmit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type claimStoreConformanceFactory struct {
	name        string
	open        func(*testing.T) claimStoreConformanceHandle
	openCurrent func(*testing.T) claimStoreConformanceHandle
	// modelSeeded reports that open returns a store whose initial durable
	// state was prepared from this fixture's setup by the factory itself.
	modelSeeded bool
	modelState  claimStoreModelStartState
}

type claimStoreConformanceHandle struct {
	store  claimStore
	close  func(*testing.T)
	reopen func(*testing.T) claimStoreConformanceHandle
}

func runClaimStoreConformance(t *testing.T, factory claimStoreConformanceFactory) {
	t.Run(factory.name+"/create-reopen-replay-conflict", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		service := mustDurableService(t, handle.store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		if created.kind != durableClaimOutcomeEstablished {
			t.Fatalf("establish outcome = %+v", created)
		}
		replayed, err := service.exactReplayOrLoad(context.Background(), exactReplayRequest{claim: f.claim, binding: f.binding})
		if err != nil {
			t.Fatalf("exactReplayOrLoad: %v", err)
		}
		if replayed.kind != durableClaimOutcomeExactReplay || replayed.underlyingReplayKind != KindPendingBeforeAssignment {
			t.Fatalf("replay outcome = %+v", replayed)
		}
		conflict, err := service.exactReplayOrLoad(context.Background(), exactReplayRequest{claim: f.claim, binding: f.otherBind})
		if err != nil {
			t.Fatalf("conflict load: %v", err)
		}
		if conflict.kind != durableClaimOutcomeConflict || conflict.hasRecord {
			t.Fatalf("conflict disclosed record: %+v", conflict)
		}
	})

	t.Run(factory.name+"/concurrent-one-winner", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		service := mustDurableService(t, handle.store, fixedClaimClock{now: f.now})
		var wg sync.WaitGroup
		results := make(chan durableClaimOutcomeKind, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
					claim:    f.claim,
					plan:     f.plan,
					mutation: f.mutation,
				})
				if err != nil {
					t.Errorf("establishOrLoadClaim: %v", err)
					return
				}
				results <- outcome.kind
			}()
		}
		wg.Wait()
		close(results)
		created := 0
		replayed := 0
		for result := range results {
			switch result {
			case durableClaimOutcomeEstablished:
				created++
			case durableClaimOutcomeExactReplay:
				replayed++
			default:
				t.Fatalf("unexpected concurrent outcome %v", result)
			}
		}
		if created != 1 || replayed != 7 {
			t.Fatalf("created=%d replayed=%d, want 1/7", created, replayed)
		}
	})

	t.Run(factory.name+"/load-not-found", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		_, err := handle.store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
		if !errors.Is(err, errClaimStoreNotFound) {
			t.Fatalf("load missing error = %v", err)
		}
	})

	t.Run(factory.name+"/cross-caller-isolation", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		firstFixture := newDurableFixture(t)
		firstService := mustDurableService(t, handle.store, fixedClaimClock{now: firstFixture.now})
		first := mustServiceEstablish(t, firstService, firstFixture)

		secondFixture := firstFixture
		secondFixture.caller = mustPrivateCallerRef(t, []byte("private-caller-reference-other"))
		secondFixture.claim = mustPrivateClaimID(t, secondFixture.caller, secondFixture.submitKey)
		secondFixture.plan = mustPrivateBoundPlan(t, secondFixture.binding, secondFixture.witness)
		secondService := mustDurableService(t, handle.store, fixedClaimClock{now: secondFixture.now})
		second := mustServiceEstablish(t, secondService, secondFixture)
		if second.kind != durableClaimOutcomeEstablished {
			t.Fatalf("second caller outcome = %+v", second)
		}
		loadedFirst, err := handle.store.loadClaim(context.Background(), loadClaimQuery{claim: firstFixture.claim})
		if err != nil {
			t.Fatalf("load first caller: %v", err)
		}
		if !loadedFirst.equal(first.record) {
			t.Fatalf("first caller record changed")
		}
		if loadedFirst.claim.Equal(second.record.claim) {
			t.Fatalf("cross-caller claims collapsed")
		}
	})

	t.Run(factory.name+"/cas-run-immutability-and-effect-order", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		service := mustDurableService(t, handle.store, &manualClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		if _, err := service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			intent:           f.intent,
			mutation:         mustPrivateMutationRef(t, []byte("intent-before-assignment")),
		}); !errors.Is(err, ErrInvalidPhase) {
			t.Fatalf("intent before assignment error = %v", err)
		}
		assigned, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("assignRun: %v", err)
		}
		stale, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         mustPrivateMutationRef(t, []byte("stale")),
		})
		if err != nil {
			t.Fatalf("stale same-run assignment: %v", err)
		}
		if stale.kind != durableClaimOutcomeStale {
			t.Fatalf("stale outcome = %+v", stale)
		}
		if _, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			run:              f.otherRun,
			mutation:         mustPrivateMutationRef(t, []byte("different-run")),
		}); !errors.Is(err, ErrRunAssignmentMismatch) {
			t.Fatalf("different run error = %v", err)
		}
		if _, err := service.recordProviderDispatchAttempt(context.Background(), recordProviderDispatchAttemptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			dispatch:         f.dispatch,
			mutation:         mustPrivateMutationRef(t, []byte("dispatch-before-intent")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("dispatch before intent error = %v", err)
		}
		intent, err := service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			intent:           f.intent,
			mutation:         mustPrivateMutationRef(t, []byte("intent")),
		})
		if err != nil {
			t.Fatalf("recordProviderEffectIntent: %v", err)
		}
		dispatch, err := service.recordProviderDispatchAttempt(context.Background(), recordProviderDispatchAttemptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: intent.record.revision,
			dispatch:         f.dispatch,
			mutation:         mustPrivateMutationRef(t, []byte("dispatch")),
		})
		if err != nil {
			t.Fatalf("recordProviderDispatchAttempt: %v", err)
		}
		if _, err := service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			receipt:          ReceiptRef{},
			accepted:         f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("accepted-without-receipt")),
		}); !errors.Is(err, ErrInvalidPhase) {
			t.Fatalf("accepted without receipt error = %v", err)
		}
		if _, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: intent.record.revision,
			run:              f.run,
			kind:             durableProviderObservationAmbiguous,
			observation:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("stale-provider-observation")),
		}); err != nil {
			t.Fatalf("stale provider observation returned backend error instead of stale outcome: %v", err)
		}
		provider, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.run,
			kind:             durableProviderObservationAmbiguous,
			observation:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("provider-observation")),
		})
		if err != nil {
			t.Fatalf("recordProviderCallObservation: %v", err)
		}
		if provider.kind != durableClaimOutcomeProviderObservationRecorded {
			t.Fatalf("provider observation outcome = %+v", provider)
		}
	})

	t.Run(factory.name+"/latest-operation-replay-conflict-and-cas-loser", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		service := mustDurableService(t, handle.store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		assigned, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("assignRun: %v", err)
		}
		replayed, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("assign replay: %v", err)
		}
		if replayed.kind != durableClaimOutcomeAssigned || !replayed.record.equal(assigned.record) {
			t.Fatalf("assign replay outcome = %+v", replayed)
		}
		conflict, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.otherRun,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("same mutation conflict: %v", err)
		}
		if conflict.kind != durableClaimOutcomeConflict || conflict.hasRecord {
			t.Fatalf("same mutation conflict outcome = %+v", conflict)
		}

		other := newDurableFixture(t)
		other.caller = mustPrivateCallerRef(t, []byte("private-caller-reference-cas-loser"))
		other.claim = mustPrivateClaimID(t, other.caller, other.submitKey)
		other.plan = mustPrivateBoundPlan(t, other.binding, other.witness)
		casLoser := &conformanceCASLoserStore{claimStore: handle.store}
		casService := mustDurableService(t, casLoser, fixedClaimClock{now: other.now})
		casCreated := mustServiceEstablish(t, casService, other)
		casAssigned, err := casService.assignRun(context.Background(), assignRunRequest{
			claim:            other.claim,
			binding:          other.binding,
			expectedRevision: casCreated.record.revision,
			run:              other.run,
			mutation:         other.nextMut,
		})
		if err != nil {
			t.Fatalf("CAS-loser assign: %v", err)
		}
		if casAssigned.kind != durableClaimOutcomeAssigned || !casLoser.injected {
			t.Fatalf("CAS-loser replay outcome=%+v injected=%v", casAssigned, casLoser.injected)
		}
	})

	t.Run(factory.name+"/accepted-tombstone-and-no-reuse", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		service := mustDurableService(t, handle.store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		assigned := mustServiceAssign(t, service, f, created.record.revision)
		intent := mustServiceIntent(t, service, f, assigned.record.revision)
		dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
		accepted, err := service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			receipt:          f.receipt,
			accepted:         f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("accepted")),
		})
		if err != nil {
			t.Fatalf("acceptWithReceipt: %v", err)
		}
		if !accepted.acceptedReferenceAvailable || accepted.observationKind != KindAccepted {
			t.Fatalf("accepted disclosure = %+v", accepted)
		}
		tombstoned, err := service.tombstoneOrExpire(context.Background(), tombstoneClaimRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: accepted.record.revision,
			state:            durableRetentionTombstoned,
			reason:           "retained no-reuse marker",
			mutation:         mustPrivateMutationRef(t, []byte("tombstone")),
		})
		if err != nil {
			t.Fatalf("tombstoneOrExpire: %v", err)
		}
		if tombstoned.kind != durableClaimOutcomeExpiredUnavailable {
			t.Fatalf("tombstone outcome = %+v", tombstoned)
		}
		reused, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
			claim:    f.claim,
			plan:     f.plan,
			mutation: mustPrivateMutationRef(t, []byte("reuse")),
		})
		if err != nil {
			t.Fatalf("reuse establish: %v", err)
		}
		if reused.kind != durableClaimOutcomeExpiredUnavailable {
			t.Fatalf("tombstoned claim was reused: %+v", reused)
		}
	})

	t.Run(factory.name+"/unsupported-codec-fails-closed", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		record := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
		record.codecVersion = durableClaimCodecVersion + 1
		_, err := handle.store.establishClaim(context.Background(), establishClaimCommand{record: record})
		if !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("unsupported codec establish error = %v", err)
		}
	})

	t.Run(factory.name+"/commit-uncertainty-reload-compare", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		faulty := &commitUnknownAfterAppliedCASStore{claimStore: handle.store}
		service := mustDurableService(t, faulty, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		assigned, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("assign after injected commit uncertainty: %v", err)
		}
		if assigned.kind != durableClaimOutcomeAssigned || !assigned.record.lastMutation.equal(f.nextMut) {
			t.Fatalf("commit uncertainty was not positively resolved: %+v", assigned)
		}
	})

	t.Run(factory.name+"/sanitized-errors", func(t *testing.T) {
		handle := factory.open(t)
		defer handle.close(t)
		f := newDurableFixture(t)
		_, err := handle.store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
		if err == nil {
			t.Fatalf("expected not found")
		}
		for _, secret := range []string{"private-caller-reference", "private-submit-key-reference"} {
			if stringsContains(err.Error(), secret) {
				t.Fatalf("store error leaked private value %q: %v", secret, err)
			}
		}
	})

	t.Run(factory.name+"/reopen", func(t *testing.T) {
		f := newDurableFixture(t)
		handle := factory.open(t)
		service := mustDurableService(t, handle.store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		handle.close(t)
		reopened := handle.reopen(t)
		defer reopened.close(t)
		loaded, err := reopened.store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
		if err != nil {
			t.Fatalf("load after reopen: %v", err)
		}
		if !loaded.equal(created.record) {
			t.Fatalf("reopened record mismatch")
		}
	})

	t.Run(factory.name+"/admission-commission-repeat-fence-and-commit-unknown", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		installation := [32]byte{0x11}
		digest := [32]byte{0x22}
		floor := OperationalTrustFloor{Sequence: 1, Digest: [32]byte{0x33}}
		first := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 1, digest: digest}

		before, ok := handle.store.operationalAdmissionHint(ctx)
		if !ok || before.Valid() {
			t.Fatalf("empty admission hint = valid:%t ok:%t", before.Valid(), ok)
		}
		counts := &countingAdmissionWriter{}
		row, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first)),
		})
		if err != nil || !row.enabled().Valid() || row.enabled() != first || counts.inserts != 1 {
			t.Fatalf("commission: err=%v token=%+v inserts=%d", err, row.enabled(), counts.inserts)
		}
		counts = &countingAdmissionWriter{}
		repeated, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first)),
		})
		if err != nil || repeated.enabled() != first || counts.inserts != 0 || counts.advances != 0 || counts.withdrawals != 0 {
			t.Fatalf("repeated commission: err=%v token=%+v writes=%d/%d/%d", err, repeated.enabled(), counts.inserts, counts.advances, counts.withdrawals)
		}
		counts = &countingAdmissionWriter{}
		withdrawn, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionWithdrawStep(ctx, first)),
		})
		if err != nil || withdrawn.enabled().Valid() || counts.withdrawals != 1 {
			t.Fatalf("withdraw: err=%v enabled=%t withdrawals=%d", err, withdrawn.enabled().Valid(), counts.withdrawals)
		}
		counts = &countingAdmissionWriter{}
		if _, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionWithdrawStep(ctx, first)),
		}); err != nil || counts.withdrawals != 0 {
			t.Fatalf("repeated withdraw: err=%v withdrawals=%d", err, counts.withdrawals)
		}
		if hint, ok := handle.store.operationalAdmissionHint(ctx); !ok || hint.Valid() {
			t.Fatalf("withdrawn admission hint = valid:%t ok:%t", hint.Valid(), ok)
		}
		var turnToken OperationalAdmissionToken
		var turnOK bool
		result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
			op:      0,
			qualify: func() error { return nil },
			step: func(writer claimWriter) operationalTurnResult {
				turnToken, turnOK = writer.operationalAdmission(ctx)
				return operationalTurnResult{kind: OperationalNoChange}
			},
		})
		if result.kind != OperationalNoChange || !turnOK || turnToken.Valid() {
			t.Fatalf("fenced writer turn: kind=%d tokenValid=%t ok=%t", result.kind, turnToken.Valid(), turnOK)
		}

		// A commit whose acknowledgement is lost still returns the unknown
		// outcome after a real commit, and a repeated idempotent call converges.
		unknownHandle := factory.openCurrent(t)
		defer unknownHandle.close(t)
		counts = &countingAdmissionWriter{}
		lost := errors.New("lost commit answer")
		if _, err := unknownHandle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first)),
			commitAttempt: func(ctx context.Context, commit func() error) error {
				if err := commit(); err != nil {
					return err
				}
				return lost
			},
		}); !errors.Is(err, errClaimStoreCommitUnknown) {
			t.Fatalf("admission commit unknown error = %v", err)
		}
		if hint, ok := unknownHandle.store.operationalAdmissionHint(ctx); !ok || hint != first {
			t.Fatalf("lost-answer admission reload: token=%+v ok:%t want %+v", hint, ok, first)
		}
		counts = &countingAdmissionWriter{}
		converged, err := unknownHandle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first)),
		})
		if err != nil || converged.enabled() != first || counts.inserts != 0 {
			t.Fatalf("converged admission: err=%v token=%+v inserts=%d", err, converged.enabled(), counts.inserts)
		}
		unknownNoWrite := factory.openCurrent(t)
		defer unknownNoWrite.close(t)
		counts = &countingAdmissionWriter{}
		if _, err := unknownNoWrite.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first)),
			commitAttempt: func(ctx context.Context, commit func() error) error {
				return lost
			},
		}); !errors.Is(err, errClaimStoreCommitUnknown) {
			t.Fatalf("unwritten admission commit unknown error = %v", err)
		}
		if hint, ok := unknownNoWrite.store.operationalAdmissionHint(ctx); !ok || hint.Valid() {
			t.Fatalf("unwritten unknown admission visible: valid:%t ok:%t", hint.Valid(), ok)
		}
		counts = &countingAdmissionWriter{}
		retried, err := unknownNoWrite.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: countAdmissionStep(counts, operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first)),
		})
		if err != nil || retried.enabled() != first || counts.inserts != 1 {
			t.Fatalf("retried admission: err=%v token=%+v inserts=%d", err, retried.enabled(), counts.inserts)
		}

		// Two concurrent advances from generation 1 have one winner.
		raceHandle := factory.openCurrent(t)
		defer raceHandle.close(t)
		if _, err := raceHandle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first),
		}); err != nil {
			t.Fatalf("race commission: %v", err)
		}
		const writers = 8
		outcomes := make([]struct {
			row operationalAdmissionRow
			err error
		}, writers)
		var wg sync.WaitGroup
		for i := 0; i < writers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				nextDigest := [32]byte{byte(i + 1), 0x44}
				nextToken := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 2, digest: nextDigest}
				outcomes[i].row, outcomes[i].err = raceHandle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
					qualify: func() error { return nil }, step: operationalAdmissionAdvanceStep(ctx, installation, 1, nextDigest, floor, 1, nextToken),
				})
			}(i)
		}
		wg.Wait()
		winners := 0
		var winnerToken OperationalAdmissionToken
		for i, outcome := range outcomes {
			if outcome.err == nil {
				if !outcome.row.enabled().Valid() || outcome.row.enabled().generation != 2 || outcome.row.enabled().digest != ([32]byte{byte(i + 1), 0x44}) {
					t.Fatalf("winner %d advance token = %+v", i, outcome.row.enabled())
				}
				winners++
				winnerToken = outcome.row.enabled()
			} else if !errors.Is(outcome.err, errOperationalAdmissionRefused) {
				t.Fatalf("advance loser %d error = %v", i, outcome.err)
			}
		}
		if winners != 1 {
			t.Fatalf("concurrent advance winners = %d, want 1", winners)
		}
		if hint, ok := raceHandle.store.operationalAdmissionHint(ctx); !ok || hint != winnerToken {
			t.Fatalf("stored admission token = %+v ok:%t winner %+v", hint, ok, winnerToken)
		}
	})

	t.Run(factory.name+"/replay-key-retired-and-revoked", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		keys := fixtureReplayKeys(t, 151)
		if _, err := handle.store.reserveReplaySealUse(ctx, keys, [32]byte{0x55}, false); err != nil {
			t.Fatalf("reserve key use: %v", err)
		}
		if err := handle.store.checkOriginalReplayKeys(ctx, keys, true); err != nil {
			t.Fatalf("active keys refused: %v", err)
		}
		if err := handle.store.transitionReplayKeyState(ctx, keys.bindingID, replayKeyStateRetired); err != nil {
			t.Fatalf("retire binding key: %v", err)
		}
		if err := handle.store.checkOriginalReplayKeys(ctx, keys, true); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("retired key active check = %v", err)
		}
		if err := handle.store.checkOriginalReplayKeys(ctx, keys, false); err != nil {
			t.Fatalf("retired key retained check = %v", err)
		}
		if usable, err := handle.store.operationalExpiryKeysUsable(ctx, keys); err != nil || !usable {
			t.Fatalf("retired key expiry usability = %t, %v", usable, err)
		}
		if _, err := handle.store.reserveReplaySealUse(ctx, keys, [32]byte{0x55}, false); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("reserve with retired key error = %v", err)
		}
		if err := handle.store.transitionReplayKeyState(ctx, keys.bindingID, replayKeyStateRevoked); err != nil {
			t.Fatalf("revoke binding key: %v", err)
		}
		if err := handle.store.checkOriginalReplayKeys(ctx, keys, false); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("revoked key retained check = %v", err)
		}
		if usable, err := handle.store.operationalExpiryKeysUsable(ctx, keys); err != nil || usable {
			t.Fatalf("revoked key expiry usability = %t, %v", usable, err)
		}
	})

	t.Run(factory.name+"/operational-writer-reads-keys-and-updates", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		installation := [32]byte{0x71}
		digest := [32]byte{0x72}
		floor := OperationalTrustFloor{Sequence: 1, Digest: [32]byte{0x73}}
		first := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 1, digest: digest}
		if _, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step:    operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first),
		}); err != nil {
			t.Fatalf("commission admission: %v", err)
		}
		keys := fixtureReplayKeys(t, 201)
		conformanceRegisterActiveKeys(t, handle.store, keys)
		f := newConformanceOperationalFixture(t, 101)
		record := conformanceOperationalRecord(t, f, keys, 102)
		before := conformanceInsertOperational(t, handle.store, record)

		var read durableClaimRecord
		var readErr error
		result := conformanceTurn(handle.store, 0, func(writer claimWriter) operationalTurnResult {
			read, readErr = writer.readClaim(ctx, before.claim)
			return operationalTurnResult{kind: OperationalNoChange}
		})
		if result.kind != OperationalNoChange || readErr != nil || !read.equal(before) {
			t.Fatalf("readClaim present: kind=%d err=%v equal=%t", result.kind, readErr, read.equal(before))
		}
		missing := newConformanceOperationalFixture(t, 105)
		result = conformanceTurn(handle.store, 0, func(writer claimWriter) operationalTurnResult {
			_, readErr = writer.readClaim(ctx, missing.claim)
			return operationalTurnResult{kind: OperationalNoChange}
		})
		if result.kind != OperationalNoChange || !errors.Is(readErr, errClaimStoreNotFound) {
			t.Fatalf("readClaim missing: kind=%d err=%v", result.kind, readErr)
		}

		var slotErr error
		result = conformanceTurn(handle.store, 0, func(writer claimWriter) operationalTurnResult {
			slotErr = writer.requireNewOperationalSlot(ctx, before.claim)
			return operationalTurnResult{kind: OperationalNoChange}
		})
		if result.kind != OperationalNoChange || !errors.Is(slotErr, errOperationalOccupied) {
			t.Fatalf("occupied slot: kind=%d err=%v", result.kind, slotErr)
		}

		next := conformanceOperationalAssigned(t, before, 1)
		mismatch := next.clone()
		mismatch.retention.state = durableRetentionTombstoned
		var written durableClaimRecord
		var updateErr error
		result = conformanceTurn(handle.store, OperationalAssign, func(writer claimWriter) operationalTurnResult {
			_, updateErr = writer.updateOperationalRow(ctx, before, mismatch)
			return operationalTurnResult{kind: OperationalRefused}
		})
		if result.kind != OperationalRefused || !errors.Is(updateErr, errClaimStoreUnavailable) {
			t.Fatalf("updateOperationalRow readback mismatch: kind=%d err=%v", result.kind, updateErr)
		}
		loadedBefore, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
		if err != nil || !loadedBefore.equal(before) {
			t.Fatalf("readback mismatch changed row: err=%v equal=%t", err, loadedBefore.equal(before))
		}
		result = conformanceTurn(handle.store, OperationalAssign, func(writer claimWriter) operationalTurnResult {
			written, updateErr = writer.updateOperationalRow(ctx, before, next)
			if updateErr != nil {
				return operationalTurnResult{kind: OperationalRefused}
			}
			return operationalTurnResult{kind: OperationalApplied, record: written}
		})
		if result.kind != OperationalApplied || updateErr != nil || !written.equal(next) {
			t.Fatalf("updateOperationalRow current: kind=%d err=%v equal=%t", result.kind, updateErr, written.equal(next))
		}
		result = conformanceTurn(handle.store, OperationalAssign, func(writer claimWriter) operationalTurnResult {
			_, updateErr = writer.updateOperationalRow(ctx, before, next)
			return operationalTurnResult{kind: OperationalRefused}
		})
		if result.kind != OperationalRefused || !errors.Is(updateErr, errClaimStoreUnavailable) {
			t.Fatalf("updateOperationalRow stale: kind=%d err=%v", result.kind, updateErr)
		}
		loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
		if err != nil || !loaded.equal(next) {
			t.Fatalf("stale update changed row: err=%v equal=%t", err, loaded.equal(next))
		}

		keyChecks := func(keys PrivateReplayKeys, activeOnly bool) error {
			var checkErr error
			result := conformanceTurn(handle.store, 0, func(writer claimWriter) operationalTurnResult {
				checkErr = writer.requireOperationalKeys(ctx, keys, activeOnly)
				return operationalTurnResult{kind: OperationalNoChange}
			})
			if result.kind != OperationalNoChange {
				t.Fatalf("requireOperationalKeys activeOnly=%t turn kind=%d", activeOnly, result.kind)
			}
			return checkErr
		}
		if err := keyChecks(keys, true); err != nil {
			t.Fatalf("active keys activeOnly=true: %v", err)
		}
		if err := keyChecks(keys, false); err != nil {
			t.Fatalf("active keys activeOnly=false: %v", err)
		}
		missingKeys := fixtureReplayKeys(t, 202)
		if err := keyChecks(missingKeys, false); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("missing keys activeOnly=false error = %v", err)
		}
		if err := keyChecks(missingKeys, true); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("missing keys activeOnly=true error = %v", err)
		}
		if err := handle.store.checkOriginalReplayKeys(ctx, missingKeys, false); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("missing keys were registered: %v", err)
		}
		if usable, err := handle.store.operationalExpiryKeysUsable(ctx, missingKeys); err != nil || usable {
			t.Fatalf("missing keys registry state usable=%t err=%v", usable, err)
		}
		if err := handle.store.transitionReplayKeyState(ctx, keys.bindingID, replayKeyStateRetired); err != nil {
			t.Fatalf("retire key: %v", err)
		}
		if err := keyChecks(keys, false); err != nil {
			t.Fatalf("retired keys activeOnly=false: %v", err)
		}
		if err := keyChecks(keys, true); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("retired keys activeOnly=true error = %v", err)
		}
	})

	t.Run(factory.name+"/operational-turn-rollback-commit-outcome-and-fences", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		ctx := context.Background()
		newReady := func(t *testing.T) (claimStoreConformanceHandle, durableClaimRecord, PrivateReplayKeys) {
			t.Helper()
			handle := factory.openCurrent(t)
			installation := [32]byte{0x81}
			digest := [32]byte{0x82}
			floor := OperationalTrustFloor{Sequence: 1, Digest: [32]byte{0x83}}
			first := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 1, digest: digest}
			if _, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
				qualify: func() error { return nil },
				step:    operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first),
			}); err != nil {
				t.Fatalf("commission admission: %v", err)
			}
			keys := fixtureReplayKeys(t, 211)
			conformanceRegisterActiveKeys(t, handle.store, keys)
			f := newConformanceOperationalFixture(t, 111)
			record := conformanceInsertOperational(t, handle.store, conformanceOperationalRecord(t, f, keys, 112))
			return handle, record, keys
		}

		t.Run("RealRollback", func(t *testing.T) {
			handle, before, _ := newReady(t)
			defer handle.close(t)
			next := conformanceOperationalAssigned(t, before, 2)
			result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
				op: OperationalAssign,
				step: func(writer claimWriter) operationalTurnResult {
					written, err := writer.updateOperationalRow(ctx, before, next)
					if err != nil {
						return operationalTurnResult{kind: OperationalRefused}
					}
					return operationalTurnResult{kind: OperationalApplied, record: written}
				},
				qualify: func() error { return nil },
				fault:   operationalCommitFault{op: OperationalAssign, rollback: true},
			})
			if result.kind != OperationalDefinitelyNotApplied {
				t.Fatalf("rolled-back turn kind=%d", result.kind)
			}
			loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
			if err != nil || !loaded.equal(before) {
				t.Fatalf("rolled-back row changed: err=%v equal=%t", err, loaded.equal(before))
			}
		})

		t.Run("LostAnswerOwnCommitConfirmed", func(t *testing.T) {
			handle, before, _ := newReady(t)
			defer handle.close(t)
			next := conformanceOperationalAssigned(t, before, 3)
			lost := 0
			result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
				op: OperationalAssign,
				step: func(writer claimWriter) operationalTurnResult {
					written, err := writer.updateOperationalRow(ctx, before, next)
					if err != nil {
						return operationalTurnResult{kind: OperationalRefused}
					}
					return operationalTurnResult{kind: OperationalApplied, record: written}
				},
				qualify: func() error { return nil },
				fault: operationalCommitFault{op: OperationalAssign, replyLost: func() {
					lost++
				}},
			})
			if result.kind != OperationalOwnCommitConfirmed || lost != 1 {
				t.Fatalf("lost answer turn kind=%d replyLost=%d", result.kind, lost)
			}
			loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
			if err != nil || !loaded.equal(next) {
				t.Fatalf("lost answer row: err=%v equal=%t", err, loaded.equal(next))
			}
		})

		t.Run("LostAnswerMarkerNotDirect", func(t *testing.T) {
			handle, before, _ := newReady(t)
			defer handle.close(t)
			next := conformanceOperationalAssigned(t, before, 4)
			result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
				op: OperationalMark,
				step: func(writer claimWriter) operationalTurnResult {
					written, err := writer.updateOperationalRow(ctx, before, next)
					if err != nil {
						return operationalTurnResult{kind: OperationalRefused}
					}
					return operationalTurnResult{kind: OperationalApplied, record: written}
				},
				qualify: func() error { return nil },
				fault:   operationalCommitFault{op: OperationalMark},
			})
			if result.kind != OperationalOwnCommitConfirmed {
				t.Fatalf("lost marker answer kind=%d, want OperationalOwnCommitConfirmed", result.kind)
			}
			loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
			if err != nil || !loaded.equal(next) {
				t.Fatalf("lost marker row: err=%v equal=%t", err, loaded.equal(next))
			}
		})

		t.Run("UnknownStoredRowMismatch", func(t *testing.T) {
			handle, before, _ := newReady(t)
			defer handle.close(t)
			expected := before.clone()
			expected.revision++
			result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
				op: OperationalEstablish,
				step: func(claimWriter) operationalTurnResult {
					return operationalTurnResult{kind: OperationalApplied, record: expected}
				},
				qualify: func() error { return nil },
				fault:   operationalCommitFault{op: OperationalEstablish},
			})
			if result.kind != OperationalUnknown {
				t.Fatalf("unknown mismatch kind=%d, want OperationalUnknown", result.kind)
			}
			loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
			if err != nil || !loaded.equal(before) {
				t.Fatalf("unknown mismatch changed row: err=%v equal=%t", err, loaded.equal(before))
			}
		})

		t.Run("QualifyBeforeLockAndUnderLock", func(t *testing.T) {
			handle := factory.openCurrent(t)
			defer handle.close(t)
			installation := [32]byte{0x91}
			digest := [32]byte{0x92}
			floor := OperationalTrustFloor{Sequence: 1, Digest: [32]byte{0x93}}
			first := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 1, digest: digest}
			if _, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
				qualify: func() error { return nil },
				step:    operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first),
			}); err != nil {
				t.Fatalf("commission admission: %v", err)
			}
			keys := fixtureReplayKeys(t, 212)
			conformanceRegisterActiveKeys(t, handle.store, keys)
			f := newConformanceOperationalFixture(t, 121)
			record := conformanceOperationalRecord(t, f, keys, 122)
			beforeLock := errors.New("before-lock qualification failed")
			stepRuns := 0
			result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
				op: OperationalEstablish,
				step: func(writer claimWriter) operationalTurnResult {
					stepRuns++
					written, err := writer.insertOperationalClaim(ctx, record)
					if err != nil {
						return operationalTurnResult{kind: OperationalRefused}
					}
					return operationalTurnResult{kind: OperationalApplied, record: written}
				},
				qualify: func() error { return beforeLock },
			})
			if result.kind != OperationalRefused || stepRuns != 0 {
				t.Fatalf("before-lock qualify: kind=%d stepRuns=%d", result.kind, stepRuns)
			}
			if _, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: record.claim}); !errors.Is(err, errClaimStoreNotFound) {
				t.Fatalf("before-lock qualify wrote: %v", err)
			}
			underLock := errors.New("under-lock qualification failed")
			qualifyCalls := 0
			result = handle.store.runOperationalTurn(ctx, operationalTurnSpec{
				op: OperationalEstablish,
				step: func(writer claimWriter) operationalTurnResult {
					stepRuns++
					written, err := writer.insertOperationalClaim(ctx, record)
					if err != nil {
						return operationalTurnResult{kind: OperationalRefused}
					}
					return operationalTurnResult{kind: OperationalApplied, record: written}
				},
				qualify: func() error {
					qualifyCalls++
					if qualifyCalls == 1 {
						return nil
					}
					return underLock
				},
			})
			if result.kind != OperationalRefused || stepRuns != 0 || qualifyCalls != 2 {
				t.Fatalf("under-lock qualify: kind=%d stepRuns=%d calls=%d", result.kind, stepRuns, qualifyCalls)
			}
			if _, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: record.claim}); !errors.Is(err, errClaimStoreNotFound) {
				t.Fatalf("under-lock qualify wrote: %v", err)
			}
		})
	})

	t.Run(factory.name+"/operational-turn-concurrent-and-scope-reservation", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		ctx := context.Background()
		commission := func(t *testing.T, store claimStore) {
			t.Helper()
			installation := [32]byte{0xa1}
			digest := [32]byte{0xa2}
			floor := OperationalTrustFloor{Sequence: 1, Digest: [32]byte{0xa3}}
			first := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 1, digest: digest}
			if _, err := store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
				qualify: func() error { return nil },
				step:    operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first),
			}); err != nil {
				t.Fatalf("commission admission: %v", err)
			}
		}

		t.Run("ConcurrentTurnsOneWinner", func(t *testing.T) {
			handle := factory.openCurrent(t)
			defer handle.close(t)
			commission(t, handle.store)
			keys := fixtureReplayKeys(t, 221)
			conformanceRegisterActiveKeys(t, handle.store, keys)
			f := newConformanceOperationalFixture(t, 131)
			record := conformanceOperationalRecord(t, f, keys, 132)
			const writers = 8
			results := make([]operationalTurnResult, writers)
			var wg sync.WaitGroup
			for i := 0; i < writers; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					results[i] = conformanceTurn(handle.store, OperationalEstablish, func(writer claimWriter) operationalTurnResult {
						if err := writer.requireNewOperationalSlot(ctx, record.claim); err != nil {
							return operationalTurnResult{kind: OperationalRefused}
						}
						written, err := writer.insertOperationalClaim(ctx, record)
						if err != nil {
							return operationalTurnResult{kind: OperationalRefused}
						}
						return operationalTurnResult{kind: OperationalApplied, record: written}
					})
				}(i)
			}
			wg.Wait()
			applied, refused := 0, 0
			var winning durableClaimRecord
			for _, result := range results {
				switch result.kind {
				case OperationalApplied:
					applied++
					winning = result.record
				case OperationalRefused:
					refused++
				default:
					t.Fatalf("unexpected concurrent turn kind %d", result.kind)
				}
			}
			if applied != 1 || refused != writers-1 {
				t.Fatalf("concurrent operational turns applied=%d refused=%d", applied, refused)
			}
			loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: record.claim})
			if err != nil || !loaded.equal(winning) {
				t.Fatalf("concurrent winning record: err=%v equal=%t", err, loaded.equal(winning))
			}
		})

		t.Run("ReserveWithOperationalOriginal", func(t *testing.T) {
			handle := factory.openCurrent(t)
			defer handle.close(t)
			commission(t, handle.store)
			keys := fixtureReplayKeys(t, 222)
			conformanceRegisterActiveKeys(t, handle.store, keys)
			f := newConformanceOperationalFixture(t, 141)
			record := conformanceOperationalRecord(t, f, keys, 142)
			frozen := conformanceOperationalOriginal(t, record, keys)
			permit, err := handle.store.reserveReplaySealUseWithScope(ctx, keys, frozen.digest, false, frozen)
			if err != nil || permit == nil {
				t.Fatalf("free-slot operational reservation: permit=%t err=%v", permit != nil, err)
			}
			conformanceInsertOperational(t, handle.store, record)
			if _, err := handle.store.reserveReplaySealUseWithScope(ctx, keys, frozen.digest, false, frozen); !errors.Is(err, errOperationalOccupied) {
				t.Fatalf("occupied-slot operational reservation error = %v", err)
			}
			retiredKeys := fixtureReplayKeys(t, 223)
			conformanceRegisterActiveKeys(t, handle.store, retiredKeys)
			if err := handle.store.transitionReplayKeyState(ctx, retiredKeys.bindingID, replayKeyStateRetired); err != nil {
				t.Fatalf("retire operational key: %v", err)
			}
			retiredFixture := newConformanceOperationalFixture(t, 145)
			retiredRecord := conformanceOperationalRecord(t, retiredFixture, retiredKeys, 146)
			retiredFrozen := conformanceOperationalOriginal(t, retiredRecord, retiredKeys)
			if _, err := handle.store.reserveReplaySealUseWithScope(ctx, retiredKeys, retiredFrozen.digest, false, retiredFrozen); !errors.Is(err, errClaimStoreUnavailable) {
				t.Fatalf("retired-key operational reservation error = %v", err)
			}
		})
	})

	t.Run(factory.name+"/permit-fresh-load-budget-and-allocation", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		f := newConformanceOperationalFixture(t, 25)
		if _, err := handle.store.loadClaimFresh(ctx, loadClaimQuery{claim: f.claim}); !errors.Is(err, errClaimStoreNotFound) {
			t.Fatalf("fresh load missing claim = %v", err)
		}
		if err := handle.store.checkFixtureBudget(); err != nil {
			t.Fatalf("fixture budget: %v", err)
		}
		handle.store.beforeProgressCompareAndSwap()
		keys := fixtureReplayKeys(t, 181)
		digest := [32]byte{0x68}
		permit, err := handle.store.reserveReplaySealUse(ctx, keys, digest, false)
		if err != nil || permit == nil {
			t.Fatalf("reserve permit: permit=%t err=%v", permit != nil, err)
		}
		if err := handle.store.consumeReplaySealPermit(ctx, keys, digest, permit); err != nil {
			t.Fatalf("consume permit: %v", err)
		}
		if err := handle.store.consumeReplaySealPermit(ctx, keys, digest, permit); !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("repeated permit consumption = %v", err)
		}
		allocationErr := errors.New("modeled allocation failure")
		allocs := 0
		if err := handle.store.runReplayObjectAllocation(ctx, func() error {
			allocs++
			return allocationErr
		}); !errors.Is(err, allocationErr) || allocs != 1 {
			t.Fatalf("failed allocation: err=%v calls=%d", err, allocs)
		}
		if err := handle.store.runReplayObjectAllocation(ctx, func() error {
			allocs++
			return nil
		}); err != nil || allocs != 2 {
			t.Fatalf("successful allocation: err=%v calls=%d", err, allocs)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if err := handle.store.runReplayObjectAllocation(canceled, func() error {
			allocs++
			return nil
		}); !errors.Is(err, errClaimStoreUnavailable) || allocs != 2 {
			t.Fatalf("canceled allocation: err=%v calls=%d", err, allocs)
		}
	})

	t.Run(factory.name+"/progress-stale-revision-and-commit-unknown", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		keys := fixtureReplayKeys(t, 161)
		f := newConformanceOperationalFixture(t, 21)
		if _, err := handle.store.reserveReplaySealUse(ctx, keys, [32]byte{0x66}, false); err != nil {
			t.Fatalf("reserve progress keys: %v", err)
		}
		d := conformanceProgressDescriptor(t, keys, 22)
		initial, err := newProgressInitialClaim(f.claim, f.plan, durablePhasePendingBeforeAssignment, d, f.now)
		if err != nil {
			t.Fatalf("newProgressInitialClaim: %v", err)
		}
		established, err := handle.store.establishProgressRow(ctx, initial)
		if err != nil || !established.applied || established.record.progressRowID == 0 {
			t.Fatalf("establish progress: %v applied=%t", err, established.applied)
		}
		repeated, err := handle.store.establishProgressRow(ctx, initial)
		if err != nil || !repeated.occupied || repeated.applied || !repeated.record.equal(established.record) {
			t.Fatalf("repeated establish progress: err=%v occupied=%t applied=%t equal=%t", err, repeated.occupied, repeated.applied, repeated.record.equal(established.record))
		}
		pre, err := NewPendingBeforeAssignment(f.claim, f.plan)
		if err != nil {
			t.Fatalf("pending before: %v", err)
		}
		run := mustPrivateRunRef(t, bytes.Repeat([]byte{0x77}, 32))
		assigned, err := AssignRun(pre, run)
		if err != nil {
			t.Fatalf("AssignRun: %v", err)
		}
		mutation := NewFixtureMutationRef([32]byte{12}).value
		op, err := deriveDurableOperationDescriptor(mutation, durableOperationAssignRun, established.record.revision, operationPartRunRef(run))
		if err != nil {
			t.Fatalf("assign operation: %v", err)
		}
		at := someClaimTime(f.now)
		next, err := established.record.withPhaseAndOperation(assigned, op, f.now, at, established.record.effects, established.record.retention)
		if err != nil {
			t.Fatalf("next progress record: %v", err)
		}
		applied, err := handle.store.compareAndSwapProgress(ctx, established.record, next, keys)
		if err != nil || !applied.applied || !applied.record.equal(next) {
			t.Fatalf("progress CAS: err=%v applied=%t", err, applied.applied)
		}
		stale, err := handle.store.compareAndSwapProgress(ctx, established.record, next, keys)
		if err != nil || !stale.occupied || stale.applied || !stale.record.equal(next) {
			t.Fatalf("stale progress CAS: err=%v occupied=%t applied=%t equal=%t", err, stale.occupied, stale.applied, stale.record.equal(next))
		}
		facts := applied.record.effects
		intent := NewFixtureFactRef([32]byte{13}).value
		facts.intent = newDurableEffectRefTime(intent, f.now)
		intentOp, err := deriveDurableOperationDescriptor(NewFixtureMutationRef([32]byte{14}).value,
			durableOperationRecordProviderEffectIntent, applied.record.revision, operationPartFactRef(intent))
		if err != nil {
			t.Fatalf("intent operation: %v", err)
		}
		nextIntent, err := applied.record.withPhaseAndOperation(assigned, intentOp, f.now, at, facts, applied.record.retention)
		if err != nil {
			t.Fatalf("next intent record: %v", err)
		}
		if err := handle.store.injectClaimCommitFaultForTesting(PrivateReplayClaimCommitResponseLost); err != nil {
			t.Fatalf("inject commit fault: %v", err)
		}
		unknown, err := handle.store.compareAndSwapProgress(ctx, applied.record, nextIntent, keys)
		if !errors.Is(err, errClaimStoreCommitUnknown) || unknown.applied || !unknown.unknown || !unknown.recoverable {
			t.Fatalf("progress commit unknown: err=%v applied=%t unknown=%t recoverable=%t", err, unknown.applied, unknown.unknown, unknown.recoverable)
		}
		loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: f.claim})
		if err != nil || !loaded.equal(nextIntent) {
			t.Fatalf("progress reload after unknown commit: err=%v equal=%t revision=%d", err, loaded.equal(nextIntent), loaded.revision)
		}
	})

	t.Run(factory.name+"/progress-claim-missing-or-another-original", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		keys := fixtureReplayKeys(t, 161)
		if _, err := handle.store.reserveReplaySealUse(ctx, keys, [32]byte{0x65}, false); err != nil {
			t.Fatalf("reserve progress keys: %v", err)
		}
		progressNext := func(t *testing.T, before durableClaimRecord) durableClaimRecord {
			t.Helper()
			pre, err := NewPendingBeforeAssignment(before.claim, before.plan)
			if err != nil {
				t.Fatalf("pending before assignment: %v", err)
			}
			run := mustPrivateRunRef(t, bytes.Repeat([]byte{0x74}, 32))
			assigned, err := AssignRun(pre, run)
			if err != nil {
				t.Fatalf("assign run: %v", err)
			}
			op, err := deriveDurableOperationDescriptor(NewFixtureMutationRef([32]byte{0x75}).value,
				durableOperationAssignRun, before.revision, operationPartRunRef(run))
			if err != nil {
				t.Fatalf("assign operation: %v", err)
			}
			at := someClaimTime(before.createdAt)
			next, err := before.withPhaseAndOperation(assigned, op, before.createdAt, at, before.effects, before.retention)
			if err != nil {
				t.Fatalf("next progress record: %v", err)
			}
			return next
		}
		missingFixture := newConformanceOperationalFixture(t, 33)
		missingDescriptor := conformanceProgressDescriptor(t, keys, 34)
		missingBefore, err := newProgressInitialClaim(
			missingFixture.claim, missingFixture.plan, durablePhasePendingBeforeAssignment, missingDescriptor, missingFixture.now)
		if err != nil {
			t.Fatalf("missing progress initial: %v", err)
		}
		missingBefore.progressRowID = 1
		missingNext := progressNext(t, missingBefore)
		reply, err := handle.store.compareAndSwapProgress(ctx, missingBefore, missingNext, keys)
		if !errors.Is(err, errClaimStoreUnavailable) || reply.applied || reply.occupied || reply.unknown {
			t.Fatalf("missing progress claim: reply=%+v error=%v", reply, err)
		}
		if _, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: missingBefore.claim}); !errors.Is(err, errClaimStoreNotFound) {
			t.Fatalf("missing progress claim was written: %v", err)
		}
		storedFixture := newConformanceOperationalFixture(t, 35)
		storedDescriptor := conformanceProgressDescriptor(t, keys, 36)
		storedInitial, err := newProgressInitialClaim(
			storedFixture.claim, storedFixture.plan, durablePhasePendingBeforeAssignment, storedDescriptor, storedFixture.now)
		if err != nil {
			t.Fatalf("stored progress initial: %v", err)
		}
		stored, err := handle.store.establishProgressRow(ctx, storedInitial)
		if err != nil || !stored.applied {
			t.Fatalf("establish stored progress: applied=%t error=%v", stored.applied, err)
		}
		otherBefore := stored.record.clone()
		otherBefore.replay.intentMAC[0] ^= 0xff
		otherNext := progressNext(t, otherBefore)
		reply, err = handle.store.compareAndSwapProgress(ctx, otherBefore, otherNext, keys)
		if !errors.Is(err, errClaimStoreUnavailable) || reply.applied || reply.occupied || reply.unknown {
			t.Fatalf("another progress original: reply=%+v error=%v", reply, err)
		}
		loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: stored.record.claim})
		if err != nil || !loaded.equal(stored.record) {
			t.Fatalf("another progress original changed stored claim: equal=%t error=%v", loaded.equal(stored.record), err)
		}
	})

	t.Run(factory.name+"/operational-full-store-and-expired-row", func(t *testing.T) {
		if factory.openCurrent == nil {
			t.Fatal("conformance factory has no current-schema handle")
		}
		handle := factory.openCurrent(t)
		defer handle.close(t)
		ctx := context.Background()
		installation := [32]byte{0x51}
		digest := [32]byte{0x52}
		floor := OperationalTrustFloor{Sequence: 1, Digest: [32]byte{0x53}}
		first := OperationalAdmissionToken{installation: installation, epoch: 1, generation: 1, digest: digest}
		if _, err := handle.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil }, step: operationalAdmissionCommissionStep(ctx, installation, 1, digest, floor, first),
		}); err != nil {
			t.Fatalf("operational commission: %v", err)
		}
		keys := fixtureReplayKeys(t, 171)
		if _, err := handle.store.reserveReplaySealUse(ctx, keys, [32]byte{0x67}, false); err != nil {
			t.Fatalf("reserve operational keys: %v", err)
		}
		inserted := make([]durableClaimRecord, 0, 4)
		for i := 0; i < 4; i++ {
			f := newConformanceOperationalFixture(t, byte(30+i*4))
			record := conformanceOperationalRecord(t, f, keys, byte(40+i))
			written := conformanceInsertOperational(t, handle.store, record)
			if written.progressRowID == 0 || !written.claim.Equal(record.claim) || written.revision != 1 {
				t.Fatalf("inserted operational record %d = %+v", i, written)
			}
			inserted = append(inserted, written)
		}
		fifthFixture := newConformanceOperationalFixture(t, 70)
		fifth := conformanceOperationalRecord(t, fifthFixture, keys, 71)
		var slotErr error
		result := handle.store.runOperationalTurn(ctx, operationalTurnSpec{
			op:      OperationalEstablish,
			qualify: func() error { return nil },
			step: func(writer claimWriter) operationalTurnResult {
				slotErr = writer.requireNewOperationalSlot(ctx, fifth.claim)
				return operationalTurnResult{kind: OperationalRefused}
			},
		})
		if result.kind != OperationalRefused || !errors.Is(slotErr, errOperationalCapacity) {
			t.Fatalf("full operational store: kind=%d slotErr=%v", result.kind, slotErr)
		}
		before := inserted[0]
		expired, err := expiredOperationalRecord(before, before.updatedAt.Add(time.Second), keys)
		if err != nil {
			t.Fatalf("expired operational record: %v", err)
		}
		result = handle.store.runOperationalTurn(ctx, operationalTurnSpec{
			op:      OperationalExpire,
			qualify: func() error { return nil },
			step: func(writer claimWriter) operationalTurnResult {
				written, err := writer.expireOperationalRow(ctx, before, expired)
				if err != nil {
					return operationalTurnResult{kind: OperationalRefused}
				}
				return operationalTurnResult{kind: OperationalApplied, record: written}
			},
		})
		if result.kind != OperationalApplied {
			t.Fatalf("expire operational row: kind=%d", result.kind)
		}
		loaded, err := handle.store.loadClaim(ctx, loadClaimQuery{claim: before.claim})
		if err != nil || !loaded.equal(expired) || loaded.retention.state != durableRetentionTombstoned {
			t.Fatalf("expired row reload: err=%v equal=%t retention=%d", err, loaded.equal(expired), loaded.retention.state)
		}
		cutoff := time.Unix(1730001000, 0).UTC()
		filter := operationalExpiryKeyFilter{usable: true, keys: keys}
		if count, err := handle.store.operationalExpiryUnverifiable(ctx, cutoff, filter); err != nil || count != 0 {
			t.Fatalf("unverifiable matching claims = %d, %v", count, err)
		}
		if count, err := handle.store.operationalExpiryUnverifiable(ctx, cutoff, operationalExpiryKeyFilter{usable: false, keys: keys}); err != nil || count != 3 {
			t.Fatalf("unverifiable claims under foreign keys = %d, %v", count, err)
		}
		page, err := handle.store.operationalExpiryCandidates(ctx, cutoff, operationalExpiryPosition{}, filter, 10)
		if err != nil || len(page) != 3 {
			t.Fatalf("operational expiry candidates = %d, %v", len(page), err)
		}
		for i := 1; i < len(page); i++ {
			if page[i].position.updatedAt < page[i-1].position.updatedAt ||
				page[i].position.updatedAt == page[i-1].position.updatedAt && page[i].position.rowid <= page[i-1].position.rowid {
				t.Fatalf("expiry candidate order at %d: %+v then %+v", i, page[i-1].position, page[i].position)
			}
		}
	})
}

func conformanceTurn(store claimStore, op OperationalOperation, step func(claimWriter) operationalTurnResult) operationalTurnResult {
	return store.runOperationalTurn(context.Background(), operationalTurnSpec{
		op: op, step: step, qualify: func() error { return nil },
	})
}

func conformanceRegisterActiveKeys(t *testing.T, store claimStore, keys PrivateReplayKeys) {
	t.Helper()
	if _, err := store.reserveReplaySealUse(context.Background(), keys, [32]byte{0x6a}, false); err != nil {
		t.Fatalf("register replay keys: %v", err)
	}
}

func conformanceOperationalOriginal(t *testing.T, record durableClaimRecord, keys PrivateReplayKeys) *PrivateReplayFrozen {
	t.Helper()
	raw := operationalFixturePayload(t, record, keys, t.TempDir())
	frozen, err := freezeReplayOriginal(operationalReplayFormat, record.claim, record.plan, keys, raw)
	if err != nil {
		t.Fatalf("freeze operational original: %v", err)
	}
	return &frozen
}

func conformanceOperationalAssigned(t *testing.T, before durableClaimRecord, seed byte) durableClaimRecord {
	t.Helper()
	pre, err := NewPendingBeforeAssignment(before.claim, before.plan)
	if err != nil {
		t.Fatalf("pending before assignment: %v", err)
	}
	run := mustPrivateRunRef(t, []byte("esoh-"+strings.Repeat(string([]byte{byte('a' + seed%26)}), 64)))
	assigned, err := AssignRun(pre, run)
	if err != nil {
		t.Fatalf("assign run: %v", err)
	}
	op, err := deriveDurableOperationDescriptor(NewFixtureMutationRef([32]byte{seed}).value,
		durableOperationAssignRun, before.revision, operationPartRunRef(run))
	if err != nil {
		t.Fatalf("assign operation: %v", err)
	}
	at := before.updatedAt.Add(time.Second)
	next, err := before.withPhaseAndOperation(assigned, op, at, someClaimTime(at), before.effects, before.retention)
	if err != nil {
		t.Fatalf("assigned operational record: %v", err)
	}
	return next
}

type countingAdmissionWriter struct {
	operationalAdmissionWriter
	inserts     int
	advances    int
	withdrawals int
}

func (w *countingAdmissionWriter) insertOperationalAdmission(ctx context.Context, installation [32]byte, epoch uint64,
	digest [32]byte, floor OperationalTrustFloor, now int64) error {
	w.inserts++
	return w.operationalAdmissionWriter.insertOperationalAdmission(ctx, installation, epoch, digest, floor, now)
}

func (w *countingAdmissionWriter) advanceOperationalAdmission(ctx context.Context, generation uint64, digest [32]byte,
	floor OperationalTrustFloor, now int64, expectedGeneration uint64) error {
	w.advances++
	return w.operationalAdmissionWriter.advanceOperationalAdmission(ctx, generation, digest, floor, now, expectedGeneration)
}

func (w *countingAdmissionWriter) withdrawOperationalAdmission(ctx context.Context, now int64) error {
	w.withdrawals++
	return w.operationalAdmissionWriter.withdrawOperationalAdmission(ctx, now)
}

func countAdmissionStep(counts *countingAdmissionWriter,
	step func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error)) func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
	return func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
		counts.operationalAdmissionWriter = writer
		return step(counts, row, now)
	}
}

func newConformanceOperationalFixture(t *testing.T, seed byte) durableFixture {
	t.Helper()
	f := newDurableFixture(t)
	f.caller = mustPrivateCallerRef(t, bytes.Repeat([]byte{seed}, 32))
	f.submitKey = mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{seed + 1}, 32))
	f.claim = mustPrivateClaimID(t, f.caller, f.submitKey)
	f.binding = mustPrivatePlanBinding(t, bytes.Repeat([]byte{seed + 2}, 16))
	f.plan = mustPrivateBoundPlan(t, f.binding, f.witness)
	f.now = time.Unix(1730000000+int64(seed), 123).UTC()
	f.later = f.now.Add(time.Second)
	return f
}

func conformanceProgressDescriptor(t *testing.T, keys PrivateReplayKeys, seed byte) replayClaimDescriptor {
	t.Helper()
	var objectID, fileSHA, intentMAC, contextMAC [32]byte
	objectID[0] = seed
	fileSHA[0] = seed + 1
	intentMAC[0] = seed + 2
	contextMAC[0] = seed + 3
	d := replayClaimDescriptor{
		scope: 2, intentFormat: 1, wrapperFormat: 2, payloadFormat: 2, algorithm: 1,
		ref: replayObjectRef(objectID), size: 64, fileSHA: fileSHA,
		bindingKeyID: keys.bindingID, bindingKeyFP: keys.bindingFP,
		envelopeKeyID: keys.envelopeID, envelopeKeyFP: keys.envelopeFP,
		intentMAC: intentMAC, contextMAC: contextMAC,
	}
	if !d.validForScope(2) {
		t.Fatal("conformance progress descriptor invalid")
	}
	return d
}

func conformanceOperationalDescriptor(t *testing.T, keys PrivateReplayKeys, seed byte) replayClaimDescriptor {
	t.Helper()
	var objectID, fileSHA, intentMAC, contextMAC [32]byte
	objectID[0] = seed
	fileSHA[0] = seed + 1
	intentMAC[0] = seed + 2
	contextMAC[0] = seed + 3
	d := replayClaimDescriptor{
		scope: 3, intentFormat: 1, wrapperFormat: 3, payloadFormat: 3, algorithm: 1,
		ref: replayObjectRef(objectID), size: 64, fileSHA: fileSHA,
		bindingKeyID: keys.bindingID, bindingKeyFP: keys.bindingFP,
		envelopeKeyID: keys.envelopeID, envelopeKeyFP: keys.envelopeFP,
		intentMAC: intentMAC, contextMAC: contextMAC,
	}
	if !d.validForScope(3) {
		t.Fatal("conformance operational descriptor invalid")
	}
	return d
}

func conformanceOperationalRecord(t *testing.T, f durableFixture, keys PrivateReplayKeys, seed byte) durableClaimRecord {
	t.Helper()
	record, err := newOperationalRecord(f.claim, f.plan, conformanceOperationalDescriptor(t, keys, seed), f.now,
		mustPrivateMutationRef(t, bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatalf("newOperationalRecord: %v", err)
	}
	return record
}

func conformanceInsertOperational(t *testing.T, store claimStore, record durableClaimRecord) durableClaimRecord {
	t.Helper()
	ctx := context.Background()
	var written durableClaimRecord
	result := store.runOperationalTurn(ctx, operationalTurnSpec{
		op:      OperationalEstablish,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			r, err := writer.insertOperationalClaim(ctx, record)
			if err != nil {
				return operationalTurnResult{kind: OperationalRefused}
			}
			written = r
			return operationalTurnResult{kind: OperationalApplied, record: r}
		},
	})
	if result.kind != OperationalApplied {
		t.Fatalf("operational insert result = %d", result.kind)
	}
	return written
}

type commitUnknownAfterAppliedCASStore struct {
	claimStore
	injected bool
}

func (s *commitUnknownAfterAppliedCASStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	result, err := s.claimStore.compareAndSwapClaim(ctx, cmd)
	if err != nil {
		return result, err
	}
	if result.applied && !s.injected {
		s.injected = true
		return compareAndSwapClaimStoreResult{}, errClaimStoreCommitUnknown
	}
	return result, nil
}

type conformanceCASLoserStore struct {
	claimStore
	injected bool
}

func (s *conformanceCASLoserStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	result, err := s.claimStore.compareAndSwapClaim(ctx, cmd)
	if err != nil {
		return result, err
	}
	if result.applied && !s.injected {
		s.injected = true
		return compareAndSwapClaimStoreResult{record: result.record, found: true}, nil
	}
	return result, nil
}

func mustServiceAssign(t *testing.T, service *durableClaimService, f durableFixture, revision claimRevision) durableClaimOutcome {
	t.Helper()
	outcome, err := service.assignRun(context.Background(), assignRunRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: revision,
		run:              f.run,
		mutation:         mustPrivateMutationRef(t, []byte("assign-"+strconv.FormatInt(int64(revision), 10))),
	})
	if err != nil {
		t.Fatalf("assignRun: %v", err)
	}
	return outcome
}

func mustServiceIntent(t *testing.T, service *durableClaimService, f durableFixture, revision claimRevision) durableClaimOutcome {
	t.Helper()
	outcome, err := service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: revision,
		intent:           f.intent,
		mutation:         mustPrivateMutationRef(t, []byte("intent-"+strconv.FormatInt(int64(revision), 10))),
	})
	if err != nil {
		t.Fatalf("recordProviderEffectIntent: %v", err)
	}
	return outcome
}

func mustServiceDispatch(t *testing.T, service *durableClaimService, f durableFixture, revision claimRevision) durableClaimOutcome {
	t.Helper()
	outcome, err := service.recordProviderDispatchAttempt(context.Background(), recordProviderDispatchAttemptRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: revision,
		dispatch:         f.dispatch,
		mutation:         mustPrivateMutationRef(t, []byte("dispatch-"+strconv.FormatInt(int64(revision), 10))),
	})
	if err != nil {
		t.Fatalf("recordProviderDispatchAttempt: %v", err)
	}
	return outcome
}

func stringsContains(s string, substr string) bool {
	return strings.Index(s, substr) >= 0
}

// The model below is the small in-memory reading of the promises in store.go.
// It deliberately keeps no SQLite, connection, SQL or schema behaviour: each
// method quotes the sentence of store.go that its few rules follow.

type claimStoreModelClaimKey struct {
	caller    string
	submitKey string
}

func claimStoreModelKeyOf(claim ClaimID) claimStoreModelClaimKey {
	return claimStoreModelClaimKey{
		caller:    string(claim.caller.ref.value),
		submitKey: string(claim.submitKey.ref.value),
	}
}

type claimStoreModelKey struct {
	purpose     int
	fingerprint [32]byte
	state       int
}

type claimStoreModelPermit struct {
	keys       int
	envelopeID string
	envelopeFP [32]byte
	digest     [32]byte
	issuer     uint64
	burned     bool
}

type claimStoreModelAdmission struct {
	present   bool
	state     int64
	token     OperationalAdmissionToken
	floor     OperationalTrustFloor
	updatedAt int64
}

type claimStoreModel struct {
	// claims maps every present claim identity to the record the store must
	// return. Revision and phase are fields of that record.
	claims     map[claimStoreModelClaimKey]durableClaimRecord
	keys       map[string]claimStoreModelKey
	grants     map[string]uint64
	aggregate  uint64
	admission  claimStoreModelAdmission
	permits    map[int]claimStoreModelPermit
	nextPermit int
	// generation changes whenever a store value is opened, so a permit bound
	// to an old store value stays foreign after a close and reopen.
	generation uint64
}

func newClaimStoreModel() *claimStoreModel {
	return &claimStoreModel{
		claims:  map[claimStoreModelClaimKey]durableClaimRecord{},
		keys:    map[string]claimStoreModelKey{},
		grants:  map[string]uint64{},
		permits: map[int]claimStoreModelPermit{},
	}
}

func (m *claimStoreModel) clone() *claimStoreModel {
	out := &claimStoreModel{
		claims:     make(map[claimStoreModelClaimKey]durableClaimRecord, len(m.claims)),
		keys:       make(map[string]claimStoreModelKey, len(m.keys)),
		grants:     make(map[string]uint64, len(m.grants)),
		aggregate:  m.aggregate,
		admission:  m.admission,
		permits:    make(map[int]claimStoreModelPermit, len(m.permits)),
		nextPermit: m.nextPermit,
		generation: m.generation,
	}
	for key, record := range m.claims {
		out.claims[key] = record.clone()
	}
	for id, key := range m.keys {
		out.keys[id] = key
	}
	for id, count := range m.grants {
		out.grants[id] = count
	}
	for id, permit := range m.permits {
		out.permits[id] = permit
	}
	return out
}

func (m *claimStoreModel) record(claim ClaimID) (durableClaimRecord, bool) {
	record, ok := m.claims[claimStoreModelKeyOf(claim)]
	return record, ok
}

// establish follows store.go:
// "establishClaim atomically establishes a claim when no claim with the same
// caller and submit-key identity exists, or loads the existing claim." and
// "A known-successful commit reports created=true only for the writer that
// inserted the new row."
func (m *claimStoreModel) establish(claim ClaimID, candidate durableClaimRecord) (durableClaimRecord, bool, error) {
	key := claimStoreModelKeyOf(claim)
	if existing, ok := m.claims[key]; ok {
		return existing.clone(), false, nil
	}
	m.claims[key] = candidate.clone()
	return candidate.clone(), true, nil
}

// load follows store.go:
// "loadClaim returns the claim for query.claim from one consistent read
// observation. A missing claim reports errClaimStoreNotFound."
func (m *claimStoreModel) load(claim ClaimID) (durableClaimRecord, error) {
	record, ok := m.claims[claimStoreModelKeyOf(claim)]
	if !ok {
		return durableClaimRecord{}, errClaimStoreNotFound
	}
	return record.clone(), nil
}

// compareAndSwap follows store.go:
// "compareAndSwapClaim applies cmd.next exactly when the stored claim still has
// cmd.expectedRevision." and "A stale revision returns the current record with
// applied=false and found=true; a missing claim returns found=false."
func (m *claimStoreModel) compareAndSwap(claim ClaimID, expected claimRevision,
	next durableClaimRecord) (compareAndSwapClaimStoreResult, error) {
	key := claimStoreModelKeyOf(claim)
	current, ok := m.claims[key]
	if !ok {
		return compareAndSwapClaimStoreResult{found: false}, nil
	}
	if current.revision != expected {
		return compareAndSwapClaimStoreResult{record: current.clone(), applied: false, found: true}, nil
	}
	m.claims[key] = next.clone()
	return compareAndSwapClaimStoreResult{record: next.clone(), applied: true, found: true}, nil
}

// loadFresh follows store.go:
// "loadClaimFresh reads query.claim through an independent read observation
// that verifies the store is in its current state without migrating it or
// reusing any transaction whose outcome may be unknown." and "A missing claim
// reports errClaimStoreNotFound."
func (m *claimStoreModel) loadFresh(claim ClaimID) (durableClaimRecord, error) {
	record, ok := m.claims[claimStoreModelKeyOf(claim)]
	if !ok {
		return durableClaimRecord{}, errClaimStoreNotFound
	}
	return record.clone(), nil
}

func (m *claimStoreModel) keyUsable(id string, purpose int, fingerprint [32]byte, activeOnly bool) bool {
	key, ok := m.keys[id]
	if !ok || key.purpose != purpose || key.fingerprint != fingerprint {
		return false
	}
	if key.state == replayKeyStateRevoked {
		return false
	}
	if activeOnly && key.state != replayKeyStateActive {
		return false
	}
	return true
}

// checkOriginalReplayKeys follows store.go:
// "checkOriginalReplayKeys verifies in one read observation that the key
// registry holds both keys in keys with their purposes and fingerprints and
// that neither is revoked. A missing key is never registered. When activeOnly
// is true both keys must also be active; when false a retired key remains
// usable." and "A refused key state (missing, mismatched, activeOnly-retired,
// revoked) reports errClaimStoreUnavailable".
func (m *claimStoreModel) checkOriginalReplayKeys(keys PrivateReplayKeys, activeOnly bool) error {
	if !keys.valid {
		return errClaimStoreUnsupported
	}
	if !m.keyUsable(keys.bindingID, replayKeyPurposeBinding, keys.bindingFP, activeOnly) ||
		!m.keyUsable(keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP, activeOnly) {
		return errClaimStoreUnavailable
	}
	return nil
}

// transitionReplayKeyState follows store.go:
// "transitionReplayKeyState atomically moves the registered key keyID to
// target, which is retired or revoked. An invalid key identifier or target
// reports errClaimStoreUnsupported. A missing key or a write matched by
// anything other than one row reports errClaimStoreUnavailable".
func (m *claimStoreModel) transitionReplayKeyState(keyID string, target int) error {
	if !replayKeyIDValid(keyID) || (target != replayKeyStateRetired && target != replayKeyStateRevoked) {
		return errClaimStoreUnsupported
	}
	key, ok := m.keys[keyID]
	if !ok {
		return errClaimStoreUnavailable
	}
	switch {
	case key.state == replayKeyStateActive && (target == replayKeyStateRetired || target == replayKeyStateRevoked):
	case key.state == replayKeyStateRetired && target == replayKeyStateRevoked:
	default:
		return errClaimStoreCorrupt
	}
	key.state = target
	m.keys[keyID] = key
	return nil
}

// reserveReplaySealUse follows store.go:
// "reserveReplaySealUse atomically ensures the binding and envelope keys in
// keys are registered and active, enforces the per-key and aggregate
// seal-use reservation bounds and commits one increment of the envelope
// key's grant count. In that same transaction a missing key is inserted
// active; an existing key must match its purpose and fingerprint and must
// be active" and "Only a known successful commit returns a one-use permit
// bound to this store value."
func (m *claimStoreModel) reserveReplaySealUse(pair int, keys PrivateReplayKeys, digest [32]byte,
	isolated bool) (int, error) {
	if err := m.checkReplaySealGrant(keys, isolated); err != nil {
		return -1, err
	}
	m.applyReplaySealGrant(keys)
	return m.issueReplaySealPermit(pair, keys, digest), nil
}

// reserveReplaySealUseWithScope follows store.go:
// "reserveReplaySealUseWithScope performs the reservation of reserveReplaySealUse
// in one writer transaction. When operational is nil it registers missing keys
// active exactly as reserveReplaySealUse does. When operational is non-nil,
// isolatedLifetimeProfile must be false, the frozen original must be an
// operational original whose digest equals frozenDigest, and a free operational
// claim slot and active registered keys are required before the grant commits;
// in this operational case a missing key is refused with
// errClaimStoreUnavailable and never registered. The same permit, rollback,
// discard and commit-unknown guarantees hold."
func (m *claimStoreModel) reserveReplaySealUseWithScope(pair int, keys PrivateReplayKeys,
	digest [32]byte, isolated bool, operational *PrivateReplayFrozen) (int, error) {
	if !keys.valid {
		return -1, errClaimStoreUnsupported
	}
	if operational == nil {
		return m.reserveReplaySealUse(pair, keys, digest, isolated)
	}
	if isolated || operational.format != operationalReplayFormat || !operational.claim.Valid() ||
		operational.digest != digest {
		return -1, errClaimStoreUnsupported
	}
	if err := m.requireNewOperationalSlot(operational.claim); err != nil {
		return -1, err
	}
	if err := m.requireOperationalKeys(keys, true); err != nil {
		return -1, err
	}
	return m.grantReplaySealUse(pair, keys, digest, isolated)
}

// grantReplaySealUse holds the grant decision shared by both reservations. It
// follows store.go: "reserveReplaySealUse atomically ensures the binding and
// envelope keys in keys are registered and active, enforces the per-key and
// aggregate seal-use reservation bounds and commits one increment of the
// envelope key's grant count." and "Only a known successful commit returns a
// one-use permit bound to this store value."
func (m *claimStoreModel) grantReplaySealUse(pair int, keys PrivateReplayKeys, digest [32]byte,
	isolated bool) (int, error) {
	if err := m.checkReplaySealGrant(keys, isolated); err != nil {
		return -1, err
	}
	m.applyReplaySealGrant(keys)
	return m.issueReplaySealPermit(pair, keys, digest), nil
}

// checkReplaySealGrant follows store.go: "an existing key must match its
// purpose and fingerprint and must be active" and "enforces the per-key and
// aggregate seal-use reservation bounds".
func (m *claimStoreModel) checkReplaySealGrant(keys PrivateReplayKeys, isolated bool) error {
	if !keys.valid {
		return errClaimStoreUnsupported
	}
	for _, key := range []struct {
		id      string
		purpose int
		fp      [32]byte
	}{
		{keys.bindingID, replayKeyPurposeBinding, keys.bindingFP},
		{keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP},
	} {
		if known, ok := m.keys[key.id]; ok &&
			(known.purpose != key.purpose || known.fingerprint != key.fp || known.state != replayKeyStateActive) {
			return errClaimStoreUnavailable
		}
	}
	if m.grants[keys.envelopeID] >= replayMaxKeyGrants {
		return errClaimStoreUnsupported
	}
	if !isolated && m.aggregate >= replayFixtureGrantLimit {
		return errClaimStoreUnsupported
	}
	return nil
}

func (m *claimStoreModel) applyReplaySealGrant(keys PrivateReplayKeys) {
	if _, ok := m.keys[keys.bindingID]; !ok {
		m.keys[keys.bindingID] = claimStoreModelKey{purpose: replayKeyPurposeBinding, fingerprint: keys.bindingFP, state: replayKeyStateActive}
	}
	if _, ok := m.keys[keys.envelopeID]; !ok {
		m.keys[keys.envelopeID] = claimStoreModelKey{purpose: replayKeyPurposeEnvelope, fingerprint: keys.envelopeFP, state: replayKeyStateActive}
	}
	m.grants[keys.envelopeID]++
	m.aggregate++
}

func (m *claimStoreModel) issueReplaySealPermit(pair int, keys PrivateReplayKeys, digest [32]byte) int {
	id := m.nextPermit
	m.nextPermit++
	m.permits[id] = claimStoreModelPermit{
		keys: pair, envelopeID: keys.envelopeID, envelopeFP: keys.envelopeFP,
		digest: digest, issuer: m.generation,
	}
	return id
}

// reserveReplaySealUseDiscarded follows store.go: "Each failure returns no
// permit; a failed pre-commit cleanup reports errClaimStoreCommitUnknown after
// a confirmed discard and errClaimStoreUnavailable otherwise, and a commit
// error reports the commit error (errClaimStoreCommitUnknown for an unknown
// outcome) after a confirmed discard or errClaimStoreUnavailable when the
// uncertain transaction could not be discarded." A discarded transaction
// commits no key or grant and returns no permit.
func (m *claimStoreModel) reserveReplaySealUseDiscarded(keys PrivateReplayKeys, isolated bool) error {
	if err := m.checkReplaySealGrant(keys, isolated); err != nil {
		return err
	}
	return errClaimStoreCommitUnknown
}

// reserveReplaySealUseUnknownCommitted follows store.go: "reserveReplaySealUse
// atomically ensures the binding and envelope keys in keys are registered and
// active, enforces the per-key and aggregate seal-use reservation bounds and
// commits one increment of the envelope key's grant count." and "Only a known
// successful commit returns a one-use permit bound to this store value." An
// unknown COMMIT that actually committed keeps its inserted keys and grant
// increment, but returns no permit.
func (m *claimStoreModel) reserveReplaySealUseUnknownCommitted(keys PrivateReplayKeys,
	isolated bool) error {
	if err := m.checkReplaySealGrant(keys, isolated); err != nil {
		return err
	}
	m.applyReplaySealGrant(keys)
	return errClaimStoreCommitUnknown
}

// consumeReplaySealPermit follows store.go:
// "consumeReplaySealPermit burns the process-local permit before checking the
// active original keys, so a foreign-store permit, a mismatched permit or a
// failed key check never restores it. A permit issued by a different store
// value is refused and remains burned. A refused key state or failed check
// reports errClaimStoreUnavailable and never authorizes publication."
func (m *claimStoreModel) consumeReplaySealPermit(permitID int, keys PrivateReplayKeys,
	digest [32]byte) error {
	if permitID < 0 {
		return errClaimStoreUnavailable
	}
	permit, ok := m.permits[permitID]
	if !ok {
		return errClaimStoreUnavailable
	}
	wasBurned := permit.burned
	permit.burned = true
	m.permits[permitID] = permit
	if wasBurned || permit.issuer != m.generation || permit.envelopeID != keys.envelopeID ||
		permit.envelopeFP != keys.envelopeFP || permit.digest != digest {
		return errClaimStoreUnavailable
	}
	if m.checkOriginalReplayKeys(keys, true) != nil {
		return errClaimStoreUnavailable
	}
	return nil
}

// consumeReplaySealPermitCanceled follows store.go: "consumeReplaySealPermit
// burns the process-local permit before checking the active original keys, so
// a foreign-store permit, a mismatched permit or a failed key check never
// restores it." and "A refused key state or failed check reports
// errClaimStoreUnavailable and never authorizes publication." A canceled check
// is a failed key check.
func (m *claimStoreModel) consumeReplaySealPermitCanceled(permitID int) error {
	if permitID < 0 {
		return errClaimStoreUnavailable
	}
	permit, ok := m.permits[permitID]
	if !ok {
		return errClaimStoreUnavailable
	}
	permit.burned = true
	m.permits[permitID] = permit
	return errClaimStoreUnavailable
}

func (m *claimStoreModel) admissionEnabledToken() OperationalAdmissionToken {
	if !m.admission.present || m.admission.state != operationalAdmissionEnabled {
		return OperationalAdmissionToken{}
	}
	return m.admission.token
}

// operationalAdmissionHint follows store.go:
// "operationalAdmissionHint reads the enabled admission token on an
// independent read path outside a writer turn. A readable domain without
// an enabled row (missing or withdrawn) reports the zero token with
// ok=true. An unreadable or interrupted observation reports ok=false and
// never a stale token."
func (m *claimStoreModel) operationalAdmissionHint(canceled bool) (OperationalAdmissionToken, bool) {
	if canceled {
		return OperationalAdmissionToken{}, false
	}
	return m.admissionEnabledToken(), true
}

type claimStoreModelAdmissionOutcome struct {
	row   operationalAdmissionRow
	wrote bool
	err   error
}

func (m *claimStoreModel) admissionRow() operationalAdmissionRow {
	return operationalAdmissionRow{
		present:   m.admission.present,
		token:     m.admission.token,
		floor:     m.admission.floor,
		state:     m.admission.state,
		updatedAt: m.admission.updatedAt,
	}
}

// writeOperationalAdmission follows store.go:
// "writeOperationalAdmission runs turn in one exclusive writer transaction."
// "A step that reports wrote=false writes nothing and its result is returned.
// A step that reports wrote=true must produce the returned row: the operation
// reads the row back and requires equality before committing. Any step error
// rolls back without changing the row."
// commissionAdmission also follows operational_admission.go:
// "CommissionOperationalAdmission creates generation 1 on an empty domain, or
// adopts the stored generation when the enabled row already carries the same
// installation, epoch, digest and trust floor. Anything else is refused."
func (m *claimStoreModel) commissionAdmission(installation [32]byte, epoch uint64, digest [32]byte,
	floor OperationalTrustFloor) claimStoreModelAdmissionOutcome {
	first := OperationalAdmissionToken{installation: installation, epoch: epoch, generation: 1, digest: digest}
	if m.admission.present {
		if m.admission.state == operationalAdmissionEnabled && m.admission.token.installation == installation &&
			m.admission.token.epoch == epoch && m.admission.token.digest == digest && m.admission.floor == floor {
			return claimStoreModelAdmissionOutcome{row: m.admissionRow()}
		}
		return claimStoreModelAdmissionOutcome{err: errOperationalAdmissionRefused}
	}
	m.admission = claimStoreModelAdmission{present: true, state: operationalAdmissionEnabled, token: first, floor: floor}
	return claimStoreModelAdmissionOutcome{row: m.admissionRow(), wrote: true}
}

// advanceAdmission also follows operational_admission.go:
// "The row must be at the expected generation with a different digest, enabled
// or withdrawn, and the new trust floor must cover the stored one; the row
// becomes the next generation, enabled, under the new floor. A row already at
// the next generation with this digest and floor and enabled is success. Trust
// older than the stored floor is refused with its own error, and anything else
// is refused."
func (m *claimStoreModel) advanceAdmission(installation [32]byte, epoch uint64, digest [32]byte,
	floor OperationalTrustFloor, expectedGeneration uint64) claimStoreModelAdmissionOutcome {
	next := OperationalAdmissionToken{installation: installation, epoch: epoch, generation: expectedGeneration + 1, digest: digest}
	if !m.admission.present || m.admission.token.installation != installation || m.admission.token.epoch != epoch {
		return claimStoreModelAdmissionOutcome{err: errOperationalAdmissionRefused}
	}
	if m.admission.token == next && m.admission.floor == floor && m.admission.state == operationalAdmissionEnabled {
		return claimStoreModelAdmissionOutcome{row: m.admissionRow()}
	}
	if m.admission.token.generation != expectedGeneration || m.admission.token.digest == digest {
		return claimStoreModelAdmissionOutcome{err: errOperationalAdmissionRefused}
	}
	if !floor.covers(m.admission.floor) {
		return claimStoreModelAdmissionOutcome{err: errOperationalAdmissionBelowFloor}
	}
	m.admission.present = true
	m.admission.state = operationalAdmissionEnabled
	m.admission.token = next
	m.admission.floor = floor
	return claimStoreModelAdmissionOutcome{row: m.admissionRow(), wrote: true}
}

// withdrawAdmission also follows operational_admission.go:
// "The presented token must name the stored installation and epoch; its
// generation need not match, so a process that has been fenced can still stop
// the domain. An already withdrawn row is success."
func (m *claimStoreModel) withdrawAdmission(token OperationalAdmissionToken) claimStoreModelAdmissionOutcome {
	if !m.admission.present || m.admission.token.installation != token.installation ||
		m.admission.token.epoch != token.epoch {
		return claimStoreModelAdmissionOutcome{err: errOperationalAdmissionRefused}
	}
	if m.admission.state == operationalAdmissionWithdrawn {
		return claimStoreModelAdmissionOutcome{row: m.admissionRow()}
	}
	m.admission.state = operationalAdmissionWithdrawn
	return claimStoreModelAdmissionOutcome{row: m.admissionRow(), wrote: true}
}

func (m *claimStoreModel) operationalCount() int {
	count := 0
	for _, record := range m.claims {
		if record.codecVersion == durableClaimCodecVersionOperational {
			count++
		}
	}
	return count
}

// requireNewOperationalSlot follows store.go:
// "requireNewOperationalSlot verifies under the writer lock that no claim
// occupies claim's caller/key identity and that fewer than four
// operational claims exist. An occupied identity reports
// errOperationalOccupied; a full store reports errOperationalCapacity".
func (m *claimStoreModel) requireNewOperationalSlot(claim ClaimID) error {
	if _, ok := m.claims[claimStoreModelKeyOf(claim)]; ok {
		return errOperationalOccupied
	}
	if m.operationalCount() >= 4 {
		return errOperationalCapacity
	}
	return nil
}

// requireOperationalKeys follows store.go:
// "requireOperationalKeys verifies under the writer lock that both keys in
// keys are already registered with their purposes and fingerprints and
// neither revoked. It never registers a missing key: missing, mismatched
// or revoked keys report errClaimStoreUnavailable, as does a retired key
// when activeOnly is true; a retired key is accepted when activeOnly is
// false".
func (m *claimStoreModel) requireOperationalKeys(keys PrivateReplayKeys, activeOnly bool) error {
	if !keys.valid {
		return errClaimStoreUnavailable
	}
	if !m.keyUsable(keys.bindingID, replayKeyPurposeBinding, keys.bindingFP, activeOnly) ||
		!m.keyUsable(keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP, activeOnly) {
		return errClaimStoreUnavailable
	}
	return nil
}

func claimStoreModelReplayMatches(record durableClaimRecord, keys PrivateReplayKeys) bool {
	return record.replay.bindingKeyID == keys.bindingID &&
		record.replay.bindingKeyFP == keys.bindingFP &&
		record.replay.envelopeKeyID == keys.envelopeID &&
		record.replay.envelopeKeyFP == keys.envelopeFP
}

// operationalExpiryKeysUsable follows store.go:
// "operationalExpiryKeysUsable reports whether the key registry holds both
// keys in keys with their purposes and fingerprints and neither revoked, as
// retained-evidence verification requires." and "keys the registry refuses
// (missing, mismatched or revoked) report false with nil".
func (m *claimStoreModel) operationalExpiryKeysUsable(keys PrivateReplayKeys) (bool, error) {
	if !keys.valid {
		return false, nil
	}
	if m.keyUsable(keys.bindingID, replayKeyPurposeBinding, keys.bindingFP, false) &&
		m.keyUsable(keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP, false) {
		return true, nil
	}
	return false, nil
}

func claimStoreModelActiveOperational(record durableClaimRecord) bool {
	return record.codecVersion == durableClaimCodecVersionOperational &&
		record.retention.state == durableRetentionActive
}

// operationalExpiryUnverifiable follows store.go:
// "operationalExpiryUnverifiable counts active operational claims written
// before cutoff that do not match filter."
func (m *claimStoreModel) operationalExpiryUnverifiable(cutoff time.Time, keys PrivateReplayKeys,
	usable bool) (int, error) {
	count := 0
	for _, record := range m.claims {
		if !claimStoreModelActiveOperational(record) || !record.updatedAt.Before(cutoff) {
			continue
		}
		if usable && claimStoreModelReplayMatches(record, keys) {
			continue
		}
		count++
	}
	return count, nil
}

type claimStoreModelExpiryItem struct {
	claim     ClaimID
	updatedAt time.Time
}

// operationalExpiryCandidates follows store.go:
// "operationalExpiryCandidates reads one page of active operational claims
// written before cutoff and admitted by filter, oldest first, strictly
// after after and at most limit rows."
func (m *claimStoreModel) operationalExpiryCandidates(cutoff time.Time, after time.Time,
	afterSet bool, keys PrivateReplayKeys, usable bool, limit int) ([]claimStoreModelExpiryItem, error) {
	var items []claimStoreModelExpiryItem
	for _, record := range m.claims {
		if !claimStoreModelActiveOperational(record) || !record.updatedAt.Before(cutoff) {
			continue
		}
		if !usable || !claimStoreModelReplayMatches(record, keys) {
			continue
		}
		if afterSet && !record.updatedAt.After(after) {
			continue
		}
		items = append(items, claimStoreModelExpiryItem{claim: record.claim.clone(), updatedAt: record.updatedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].updatedAt.Equal(items[j].updatedAt) {
			left, right := claimStoreModelKeyOf(items[i].claim), claimStoreModelKeyOf(items[j].claim)
			if left.caller != right.caller {
				return left.caller < right.caller
			}
			return left.submitKey < right.submitKey
		}
		return items[i].updatedAt.Before(items[j].updatedAt)
	})
	if limit < 0 {
		limit = 0
	}
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

type claimStoreModelTurnPrediction struct {
	kind      OperationalDisposition
	reason    OperationalReason
	stepErr   error
	record    durableClaimRecord
	hasRecord bool
	inserted  bool
	claim     ClaimID
	cause     string
}

// operationalInsertTurn predicts the writer turn whose step checks the
// admission row, the operational slot and the active keys and then calls
// insertOperationalClaim. It follows store.go:
// "insertOperationalClaim inserts one new operational claim under the
// writer lock, records its assigned row identity, reads it back and
// requires exact equality. Any failure returns errClaimStoreUnavailable
// and the turn must refuse."
func (m *claimStoreModel) predictOperationalInsertTurn(claim ClaimID, candidate durableClaimRecord,
	keys PrivateReplayKeys, admission OperationalAdmissionToken) claimStoreModelTurnPrediction {
	if err := m.requireNewOperationalSlot(claim); err != nil {
		if errors.Is(err, errOperationalOccupied) {
			return claimStoreModelTurnPrediction{kind: OperationalOccupied, reason: OperationalOccupiedReason, stepErr: err, cause: "slot occupied"}
		}
		if errors.Is(err, errOperationalCapacity) {
			return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalCapacity, stepErr: err, cause: "no capacity"}
		}
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: err, cause: "refused"}
	}
	if err := m.requireOperationalKeys(keys, true); err != nil {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: err, cause: "keys"}
	}
	token := m.admissionEnabledToken()
	if !token.Valid() || token != admission {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "admission off"}
	}
	m.claims[claimStoreModelKeyOf(claim)] = candidate.clone()
	return claimStoreModelTurnPrediction{
		kind: OperationalApplied, record: candidate.clone(), hasRecord: true, inserted: true, claim: claim, cause: "success",
	}
}

// operationalUpdateTurn predicts the writer turn whose step checks admission
// and active keys and then applies updateOperationalRow. It follows store.go:
// "updateOperationalRow applies next to the operational row only when the
// stored row still matches before at before.revision and an active
// retention state, then reads it back and requires exact equality with
// next." and "a stale revision, a non-unit affected count or a readback error
// or mismatch returns errClaimStoreUnavailable."
func (m *claimStoreModel) predictOperationalUpdateTurn(claim ClaimID, before, next durableClaimRecord,
	keys PrivateReplayKeys, admission OperationalAdmissionToken, op OperationalOperation) claimStoreModelTurnPrediction {
	if err := m.requireOperationalKeys(keys, true); err != nil {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: err, cause: "keys"}
	}
	token := m.admissionEnabledToken()
	if !token.Valid() || token != admission {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "admission off"}
	}
	key := claimStoreModelKeyOf(claim)
	stored, ok := m.claims[key]
	if !ok {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "missing claim"}
	}
	if stored.codecVersion != durableClaimCodecVersionOperational {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "stored claim"}
	}
	if stored.retention.state != durableRetentionActive {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "expired row"}
	}
	if stored.revision != before.revision {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "old revision"}
	}
	if !stored.equal(before) {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "stored claim"}
	}
	m.claims[key] = next.clone()
	kind := OperationalApplied
	if op == OperationalMark {
		kind = OperationalMarkerDirect
	}
	return claimStoreModelTurnPrediction{kind: kind, record: next.clone(), hasRecord: true, claim: claim, cause: "success"}
}

// operationalExpireTurn predicts the writer turn whose step calls
// expireOperationalRow. It follows store.go:
// "expireOperationalRow applies next to the operational row only when the
// stored row still matches before at before.revision and an active
// retention state, reads it back requiring exact equality with next, and
// verifies that the row's custody object was queued for disposal in the
// same transaction."
func (m *claimStoreModel) predictOperationalExpireTurn(claim ClaimID, before, next durableClaimRecord) claimStoreModelTurnPrediction {
	key := claimStoreModelKeyOf(claim)
	stored, ok := m.claims[key]
	if !ok {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "missing claim"}
	}
	if stored.codecVersion != durableClaimCodecVersionOperational {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "stored claim"}
	}
	if stored.retention.state != durableRetentionActive {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "expired row"}
	}
	if stored.revision != before.revision {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "old revision"}
	}
	if !stored.equal(before) {
		return claimStoreModelTurnPrediction{kind: OperationalRefused, reason: OperationalUnavailable, stepErr: errClaimStoreUnavailable, cause: "stored claim"}
	}
	m.claims[key] = next.clone()
	return claimStoreModelTurnPrediction{kind: OperationalApplied, record: next.clone(), hasRecord: true, claim: claim, cause: "success"}
}

type claimStoreModelFixture struct {
	callers     [3]CallerRef
	submitKeys  [4]SubmitKeyRef
	claims      [3][4]ClaimID
	plans       [3][4]BoundPlan
	keys        [3]PrivateReplayKeys
	allKeys     map[string]PrivateReplayKeys
	clock       int64
	mutations   int64
	descriptors int64
	keySerial   int
}

type claimStoreModelStartState struct {
	operationalClaims int
	admission         bool
	keyPairs          int
}

func claimStoreModelStartStateForSeed(seed uint64) claimStoreModelStartState {
	state := claimStoreModelStartState{
		operationalClaims: int((seed / 8) % 5),
		admission:         (seed/4)%2 == 1,
		keyPairs:          int(seed % 4),
	}
	if !state.admission || state.keyPairs == 0 {
		state.operationalClaims = 0
	}
	return state
}

type claimStoreModelStartRecords struct {
	legacy      [4]durableClaimRecord
	legacyNext  durableClaimRecord
	operational []durableClaimRecord
}

func newClaimStoreModelFixture(t *testing.T) *claimStoreModelFixture {
	t.Helper()
	f := &claimStoreModelFixture{clock: time.Unix(1730000000, 0).UTC().UnixNano()}
	for c := 0; c < 3; c++ {
		f.callers[c] = mustPrivateCallerRef(t, bytes.Repeat([]byte{byte(0x41 + c)}, 32))
	}
	for k := 0; k < 4; k++ {
		f.submitKeys[k] = mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{byte(0x61 + k)}, 32))
	}
	witness := mustPrivateCompleteWitness(t)
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			f.claims[c][k] = mustPrivateClaimID(t, f.callers[c], f.submitKeys[k])
			seed := byte(0x10 + c*4 + k)
			binding := mustPrivatePlanBinding(t, bytes.Repeat([]byte{seed}, 16))
			f.plans[c][k] = mustPrivateBoundPlan(t, binding, witness)
		}
	}
	for i := 0; i < 3; i++ {
		f.keys[i] = fixtureReplayKeys(t, byte(21+i*20))
	}
	f.allKeys = map[string]PrivateReplayKeys{}
	for i := 0; i < 3; i++ {
		keys := f.keys[i]
		f.allKeys[keys.bindingID+"/"+keys.envelopeID] = keys
	}
	return f
}

// freshKeys returns a valid key pair that no fixture operation has registered.
// Its identifiers and material depend only on the fixture serial, so the model
// and the store receive the same values on every run.
func (f *claimStoreModelFixture) freshKeys(t *testing.T, tag string) PrivateReplayKeys {
	t.Helper()
	f.keySerial++
	n := f.keySerial
	bindingID := fmt.Sprintf("Model-%s-Binding-%d", tag, n)
	envelopeID := fmt.Sprintf("Model-%s-Envelope-%d", tag, n)
	binding := bytes.Repeat([]byte{'b'}, 32)
	envelope := bytes.Repeat([]byte{'e'}, 32)
	copy(binding, fmt.Sprintf("model-binding-%d", n))
	copy(envelope, fmt.Sprintf("model-envelope-%d", n))
	keys, err := NewPrivateReplayKeys(bindingID, binding, envelopeID, envelope)
	if err != nil {
		t.Fatalf("fresh model keys: %v", err)
	}
	if f.allKeys != nil {
		f.allKeys[keys.bindingID+"/"+keys.envelopeID] = keys
	}
	return keys
}

func (f *claimStoreModelFixture) freshClaimID(t *testing.T, tag string) ClaimID {
	t.Helper()
	f.keySerial++
	n := f.keySerial
	callerBytes := make([]byte, 32)
	keyBytes := make([]byte, 32)
	copy(callerBytes, []byte(fmt.Sprintf("model-%s-caller-%d", tag, n)))
	copy(keyBytes, []byte(fmt.Sprintf("model-%s-key-%d", tag, n)))
	caller := mustPrivateCallerRef(t, callerBytes)
	key := mustPrivateSubmitKeyRef(t, keyBytes)
	return mustPrivateClaimID(t, caller, key)
}

func (f *claimStoreModelFixture) operationalRecordForClaim(t *testing.T, claim ClaimID,
	plan BoundPlan, pair int, seed byte) durableClaimRecord {
	t.Helper()
	return f.operationalRecordWithKeys(t, claim, plan, f.keys[pair], seed)
}

func (f *claimStoreModelFixture) operationalRecordWithKeys(t *testing.T, claim ClaimID,
	plan BoundPlan, keys PrivateReplayKeys, seed byte) durableClaimRecord {
	t.Helper()
	mutation := f.nextMutation(t)
	record, err := newOperationalRecord(claim, plan, f.replayDescriptorForKeys(t, keys, 3, seed), f.nextTime(), mutation)
	if err != nil {
		t.Fatalf("model operational record for claim: %v", err)
	}
	return record
}

func claimStoreModelFrozenOriginal(t *testing.T, claim ClaimID, plan BoundPlan,
	keys PrivateReplayKeys) PrivateReplayFrozen {
	t.Helper()
	record := durableClaimRecord{claim: claim, plan: plan}
	raw := operationalFixturePayload(t, record, keys, "/model/fixture")
	frozen, err := freezeReplayOriginal(operationalReplayFormat, claim, plan, keys, raw)
	if err != nil {
		t.Fatalf("freeze model operational original: %v", err)
	}
	return frozen
}

func (f *claimStoreModelFixture) nextTime() time.Time {
	f.clock += int64(time.Second)
	return time.Unix(0, f.clock).UTC()
}

func (f *claimStoreModelFixture) nextMutation(t *testing.T) durableMutationRef {
	t.Helper()
	f.mutations++
	raw := make([]byte, 32)
	raw[0] = 0x6d
	value := uint64(f.mutations)
	for i := 0; i < 8; i++ {
		raw[31-i] = byte(value >> (8 * i))
	}
	return mustPrivateMutationRef(t, raw)
}

func (f *claimStoreModelFixture) replayDescriptor(t *testing.T, pair int, scope int64, seed byte) replayClaimDescriptor {
	t.Helper()
	return f.replayDescriptorForKeys(t, f.keys[pair], scope, seed)
}

func (f *claimStoreModelFixture) replayDescriptorForKeys(t *testing.T, keys PrivateReplayKeys,
	scope int64, seed byte) replayClaimDescriptor {
	t.Helper()
	f.descriptors++
	var intentMAC, contextMAC, fileSHA [32]byte
	for i := range intentMAC {
		intentMAC[i] = seed + byte(i)
		contextMAC[i] = seed + byte(i) + 1
		fileSHA[i] = seed + byte(i) + 2
	}
	d := replayClaimDescriptor{
		scope: scope, intentFormat: 1, wrapperFormat: scope, payloadFormat: scope, algorithm: 1,
		ref:  fmt.Sprintf("objects/v1/%064x", uint64(0x1000)+uint64(f.descriptors)),
		size: 100, fileSHA: fileSHA,
		bindingKeyID: keys.bindingID, bindingKeyFP: keys.bindingFP,
		envelopeKeyID: keys.envelopeID, envelopeKeyFP: keys.envelopeFP,
		intentMAC: intentMAC, contextMAC: contextMAC,
	}
	if !d.validForScope(scope) {
		t.Fatalf("model replay descriptor scope %d invalid", scope)
	}
	return d
}

func (f *claimStoreModelFixture) legacyRecord(t *testing.T, caller, key int) durableClaimRecord {
	t.Helper()
	claim, plan := f.claims[caller][key], f.plans[caller][key]
	phase, err := NewPendingBeforeAssignment(claim, plan)
	if err != nil {
		t.Fatalf("model pending phase: %v", err)
	}
	mutation := f.nextMutation(t)
	now := f.nextTime()
	operation, err := deriveDurableOperationDescriptor(mutation, durableOperationEstablishClaim, 0,
		operationPartUint16(durableOperationPartInitialPhase, uint16(durablePhasePendingBeforeAssignment)),
		operationPartOptionalClaimTime(durableOperationPartExpiresAt, noClaimTime()))
	if err != nil {
		t.Fatalf("model establish descriptor: %v", err)
	}
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase: phase, revision: initialClaimRevision, createdAt: now, updatedAt: now,
		retention: activeDurableRetention(), latestOperation: operation,
	})
	if err != nil {
		t.Fatalf("model legacy record: %v", err)
	}
	return record
}

func (f *claimStoreModelFixture) nextLegacyRecord(t *testing.T, current durableClaimRecord) durableClaimRecord {
	t.Helper()
	phase, err := current.phase.hydrate(current.claim, current.plan)
	if err != nil {
		t.Fatalf("model hydrate legacy phase: %v", err)
	}
	mutation := f.nextMutation(t)
	operation, err := deriveDurableOperationDescriptor(mutation, durableOperationAssignRun, current.revision)
	if err != nil {
		t.Fatalf("model legacy operation: %v", err)
	}
	next, err := current.withPhaseAndOperation(phase, operation, f.nextTime(),
		current.assignedAt, current.effects, current.retention)
	if err != nil {
		t.Fatalf("model next legacy record: %v", err)
	}
	return next
}

func (f *claimStoreModelFixture) syntheticRecord(t *testing.T, caller, key int, pair int, seed byte) durableClaimRecord {
	t.Helper()
	return f.syntheticRecordWithKeys(t, f.claims[caller][key], f.plans[caller][key], f.keys[pair], seed)
}

func (f *claimStoreModelFixture) syntheticRecordWithKeys(t *testing.T, claim ClaimID, plan BoundPlan,
	keys PrivateReplayKeys, seed byte) durableClaimRecord {
	t.Helper()
	phase, err := NewPendingBeforeAssignment(claim, plan)
	if err != nil {
		t.Fatalf("model pending phase: %v", err)
	}
	mutation := f.nextMutation(t)
	now := f.nextTime()
	operation, err := deriveDurableOperationDescriptor(mutation, durableOperationEstablishClaim, 0,
		operationPartUint16(durableOperationPartInitialPhase, uint16(durablePhasePendingBeforeAssignment)),
		operationPartOptionalClaimTime(durableOperationPartExpiresAt, noClaimTime()))
	if err != nil {
		t.Fatalf("model establish descriptor: %v", err)
	}
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase: phase, revision: initialClaimRevision, createdAt: now, updatedAt: now,
		retention: activeDurableRetention(), latestOperation: operation,
	})
	if err != nil {
		t.Fatalf("model synthetic record: %v", err)
	}
	record.codecVersion = durableClaimCodecVersionSynthetic
	record.replay = f.replayDescriptorForKeys(t, keys, 1, seed)
	if err := record.validate(); err != nil {
		t.Fatalf("model validate synthetic record: %v", err)
	}
	return record
}

func (f *claimStoreModelFixture) operationalRecord(t *testing.T, caller, key int, pair int, seed byte) durableClaimRecord {
	t.Helper()
	mutation := f.nextMutation(t)
	record, err := newOperationalRecord(f.claims[caller][key], f.plans[caller][key],
		f.replayDescriptor(t, pair, 3, seed), f.nextTime(), mutation)
	if err != nil {
		t.Fatalf("model operational record: %v", err)
	}
	return record
}

func (f *claimStoreModelFixture) startRecords(t *testing.T, state claimStoreModelStartState) claimStoreModelStartRecords {
	t.Helper()
	records := claimStoreModelStartRecords{}
	for key := 0; key < 4; key++ {
		records.legacy[key] = f.legacyRecord(t, 0, key)
	}
	records.legacyNext = f.nextLegacyRecord(t, records.legacy[0])
	for i := 0; i < state.operationalClaims; i++ {
		pair := i % state.keyPairs
		records.operational = append(records.operational,
			f.operationalRecord(t, 2, i, pair, byte(0x31+i)))
	}
	return records
}

func insertClaimStoreModelOperationalClaim(t *testing.T, store claimStore, ctx context.Context,
	candidate durableClaimRecord, keys PrivateReplayKeys, admission OperationalAdmissionToken) durableClaimRecord {
	t.Helper()
	var stepErr error
	result := store.runOperationalTurn(ctx, operationalTurnSpec{
		op:      OperationalEstablish,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			if err := writer.requireNewOperationalSlot(ctx, candidate.claim); err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused}
			}
			if err := writer.requireOperationalKeys(ctx, keys, true); err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused}
			}
			token, ok := writer.operationalAdmission(ctx)
			if !ok || !token.Valid() || token != admission {
				stepErr = errClaimStoreUnavailable
				return operationalTurnResult{kind: OperationalRefused}
			}
			written, err := writer.insertOperationalClaim(ctx, candidate)
			if err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused}
			}
			return operationalTurnResult{kind: OperationalApplied, record: written}
		},
	})
	if result.kind != OperationalApplied || stepErr != nil {
		t.Fatalf("setup insert operational claim: kind=%d stepErr=%v", result.kind, stepErr)
	}
	return result.record
}

func claimStoreModelKeyPairForRecord(f *claimStoreModelFixture, record durableClaimRecord) int {
	for pair := 0; pair < 3; pair++ {
		if claimStoreModelReplayMatches(record, f.keys[pair]) {
			return pair
		}
	}
	return 0
}

func applyClaimStoreModelStart(t *testing.T, handle claimStoreConformanceHandle, f *claimStoreModelFixture,
	state claimStoreModelStartState, records claimStoreModelStartRecords) claimStoreConformanceHandle {
	t.Helper()
	ctx := context.Background()
	for key := 0; key < 4; key++ {
		got, err := handle.store.establishClaim(ctx, establishClaimCommand{record: records.legacy[key]})
		if err != nil || !got.created || !got.record.equal(records.legacy[key]) {
			t.Fatalf("setup legacy establish key %d: created=%t err=%v", key, got.created, err)
		}
	}
	legacyNext := records.legacyNext
	legacyClaim := f.claims[0][0]
	cas, err := handle.store.compareAndSwapClaim(ctx, compareAndSwapClaimCommand{
		claim: legacyClaim, expectedRevision: records.legacy[0].revision, next: legacyNext,
	})
	if err != nil || !cas.applied || !cas.found || !cas.record.equal(legacyNext) {
		t.Fatalf("setup legacy cas: applied=%t found=%t err=%v", cas.applied, cas.found, err)
	}
	if err := handle.store.close(); err != nil {
		t.Fatalf("setup legacy close: %v", err)
	}
	current := handle.reopen(t)
	for pair := 0; pair < state.keyPairs; pair++ {
		keys := f.keys[pair]
		permit, err := current.store.reserveReplaySealUse(ctx, keys, claimStoreModelDigest(byte(0x30+pair)), false)
		if err != nil || permit == nil {
			t.Fatalf("setup reserve pair %d: permit=%t err=%v", pair, permit != nil, err)
		}
	}
	install, epoch, digest, floor := claimStoreModelAdmissionIdentity()
	first := OperationalAdmissionToken{installation: install, epoch: epoch, generation: 1, digest: digest}
	if state.admission {
		row, err := current.store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step:    operationalAdmissionCommissionStep(ctx, install, epoch, digest, floor, first),
		})
		if err != nil || row.enabled() != first {
			t.Fatalf("setup commission admission: valid=%t err=%v", row.enabled().Valid(), err)
		}
	}
	for i, candidate := range records.operational {
		pair := i % state.keyPairs
		written := insertClaimStoreModelOperationalClaim(t, current.store, ctx, candidate,
			f.keys[pair], first)
		if written.progressRowID <= 0 {
			t.Fatalf("setup operational insert %d has no slot", i)
		}
		expected := candidate.clone()
		expected.progressRowID = written.progressRowID
		if !written.equal(expected) {
			t.Fatalf("setup operational insert %d differs from fixture", i)
		}
	}
	return current
}

func (f *claimStoreModelFixture) nextOperationalRecord(t *testing.T, before durableClaimRecord) (durableClaimRecord, bool) {
	t.Helper()
	mutation := f.nextMutation(t)
	at := f.nextTime()
	switch before.phase.tag {
	case durablePhasePendingBeforeAssignment:
		pre, err := NewPendingBeforeAssignment(before.claim, before.plan)
		if err != nil {
			t.Fatalf("model operational pending: %v", err)
		}
		run, err := NewRunRef([]byte(fmt.Sprintf("esoh-%064x", f.mutations+1)))
		if err != nil {
			t.Fatalf("model operational run: %v", err)
		}
		assigned, err := AssignRun(pre, run)
		if err != nil {
			t.Fatalf("model operational assign: %v", err)
		}
		operation, err := deriveDurableOperationDescriptor(mutation, durableOperationAssignRun,
			before.revision, operationPartRunRef(run))
		if err != nil {
			t.Fatalf("model operational assign descriptor: %v", err)
		}
		next, err := before.withPhaseAndOperation(assigned, operation, at, someClaimTime(at),
			before.effects, before.retention)
		if err != nil {
			t.Fatalf("model operational assigned record: %v", err)
		}
		return next, true
	case durablePhaseEffectCapableAssigned:
		phase, err := before.hydratePhase()
		if err != nil {
			t.Fatalf("model hydrate operational assigned: %v", err)
		}
		effects := before.effects.clone()
		var kind durableOperationKind
		var tag byte
		switch {
		case !effects.intent.present():
			kind, tag = durableOperationRecordProviderEffectIntent, 0x71
			raw := bytes.Repeat([]byte{byte(f.mutations & 0xff), 0x21}, 16)
			fact, err := newDurableFactRef(raw)
			if err != nil {
				t.Fatalf("model operational intent fact: %v", err)
			}
			effects.intent = newDurableEffectRefTime(fact, at)
			operation, err := deriveDurableOperationDescriptor(mutation, kind, before.revision,
				operationPartFactRef(fact))
			if err != nil {
				t.Fatalf("model operational intent descriptor: %v", err)
			}
			next, err := before.withPhaseAndOperation(phase, operation, at, before.assignedAt, effects, before.retention)
			if err != nil {
				t.Fatalf("model operational intent record: %v", err)
			}
			return next, true
		case !effects.staging.present():
			kind, tag = durableOperationRecordStagingEvidence, 0x72
			raw := bytes.Repeat([]byte{byte(f.mutations & 0xff), tag}, 16)
			fact, err := newDurableFactRef(raw)
			if err != nil {
				t.Fatalf("model operational staging fact: %v", err)
			}
			effects.staging = newDurableEffectRefTime(fact, at)
			operation, err := deriveDurableOperationDescriptor(mutation, kind, before.revision,
				operationPartFactRef(fact))
			if err != nil {
				t.Fatalf("model operational staging descriptor: %v", err)
			}
			next, err := before.withPhaseAndOperation(phase, operation, at, before.assignedAt, effects, before.retention)
			if err != nil {
				t.Fatalf("model operational staging record: %v", err)
			}
			return next, true
		case !effects.dispatch.present():
			kind, tag = durableOperationRecordProviderDispatchAttempt, 0x73
			raw := bytes.Repeat([]byte{byte(f.mutations & 0xff), tag}, 16)
			fact, err := newDurableFactRef(raw)
			if err != nil {
				t.Fatalf("model operational dispatch fact: %v", err)
			}
			effects.dispatch = newDurableEffectRefTime(fact, at)
			operation, err := deriveDurableOperationDescriptor(mutation, kind, before.revision,
				operationPartFactRef(fact))
			if err != nil {
				t.Fatalf("model operational dispatch descriptor: %v", err)
			}
			next, err := before.withPhaseAndOperation(phase, operation, at, before.assignedAt, effects, before.retention)
			if err != nil {
				t.Fatalf("model operational dispatch record: %v", err)
			}
			return next, true
		default:
			return durableClaimRecord{}, false
		}
	default:
		return durableClaimRecord{}, false
	}
}

const (
	claimStoreModelEnvSeed   = "ES_RELIABLE_SUBMIT_MODEL_SEED"
	claimStoreModelEnvOrders = "ES_RELIABLE_SUBMIT_MODEL_ORDERS"
)

var claimStoreModelConstantSeeds = []uint64{365, 765, 925}

// claimStoreModelRequiredOutcomes is the written list of operation outcomes
// that every constant-order run must reach at least three times.
// Outcomes the model knows but this list leaves out, with the reason:
//   - establish-load new claim: caller 0 and its four keys are seeded present in
//     every start state, so establish-load always loads an existing claim.
//   - consume success: doConsume always presents an invalid or absent permit;
//     successful consumption is required under consume-unused and consume-twice.
//   - operational-update stored claim and old revision: its target record is the
//     stored row and the stale variant is the separate operational-update-old.
//   - operational-insert slot occupied: that refusal is required under
//     operational-insert-occupied.
//   - fault on a stored claim: it exercises the same unknown-commit resolution
//     as fault on a new claim and is reached opportunistically.
var claimStoreModelRequiredOutcomes = []claimStoreModelOutcome{
	{modelOpCheckKeys, "keys"},
	{modelOpOperationalInsert, "keys"},
	{modelOpOperationalUpdate, "keys"},
	{modelOpOperationalUpdateOld, "keys"},
	{modelOpReserve, "keys"},
	{modelOpExpiryKeysUsable, "keys"},
	{modelOpOperationalInsert, "admission off"},
	{modelOpOperationalUpdate, "admission off"},
	{modelOpOperationalUpdateOld, "admission off"},
	{modelOpCASOld, "old revision"},
	{modelOpOperationalUpdateOld, "old revision"},
	{modelOpOperationalExpire, "expired row"},
	{modelOpOperationalUpdate, "expired row"},
	{modelOpOperationalInsertOccupied, "slot occupied"},
	{modelOpOperationalInsert, "no capacity"},
	{modelOpEstablishCreate, "new claim"},
	{modelOpEstablishCreate, "stored claim"},
	{modelOpEstablishLoad, "stored claim"},
	{modelOpLoad, "reliable submit store: claim not found"},
	{modelOpLoadFresh, "reliable submit store: claim not found"},
	{modelOpCASMissing, "claim not found"},
	{modelOpFaultResponseLost, "fault on a new claim"},
	{modelOpFaultBeforeCommit, "fault on a new claim"},
	{modelOpOperationalRefuse, "write before a refusal"},
	{modelOpOperationalRefuse, "refusal without a write"},
	{modelOpOperationalQualifyFail, "qualification refused"},
	{modelOpOperationalUpdate, "missing claim"},
	{modelOpOperationalExpire, "missing claim"},
	{modelOpTransition, "missing key"},
	{modelOpTransitionRetire, "missing key"},
	{modelOpReserve, "reliable submit store: unsupported format"},
	{modelOpConsume, "reliable submit store: temporarily unavailable"},
	{modelOpConsumeUnused, "reliable submit store: temporarily unavailable"},
	{modelOpConsumeTwice, "reliable submit store: temporarily unavailable"},
	{modelOpAdmissionCommission, "operational handoff: admission refused"},
	{modelOpAdmissionAdvance, "operational handoff: admission refused"},
	{modelOpAdmissionAdvance, "operational handoff: admission trust is older than the stored floor"},
	{modelOpAdmissionWithdraw, "operational handoff: admission refused"},
	{modelOpContextEnded, "reliable submit store: temporarily unavailable"},
	{modelOpContextEnded, "operational admission hint unavailable"},
	{modelOpEstablishCreate, "success"},
	{modelOpEstablishLoad, "success"},
	{modelOpLoad, "success"},
	{modelOpCASRight, "success"},
	{modelOpLoadFresh, "success"},
	{modelOpCheckKeys, "success"},
	{modelOpTransitionRetire, "success"},
	{modelOpConsumeTwice, "success"},
	{modelOpAdmissionHint, "success"},
	{modelOpAdmissionCommission, "success"},
	{modelOpAdmissionAdvance, "success"},
	{modelOpOperationalInsert, "success"},
	{modelOpOperationalUpdate, "success"},
	{modelOpOperationalExpire, "success"},
	{modelOpExpiryKeysUsable, "success"},
	{modelOpExpiryScanAt, "success"},
	{modelOpExpiryScanAfter, "success"},
	{modelOpExpiryScanBefore, "success"},
	{modelOpExpiryScanRandom, "success"},
	{modelOpCloseReopen, "success"},
	{modelOpTransition, "success"},
	{modelOpReserve, "success"},
	{modelOpConsumeUnused, "success"},
	{modelOpAdmissionWithdraw, "success"},
	{modelOpTransition, "retired to retired"},
	{modelOpTransition, "revoked to retired"},
	{modelOpTransition, "revoked to revoked"},
	{modelOpReserveLimit, "discarded reservation"},
	{modelOpReserveLimit, "unknown committed reservation"},
	{modelOpReserveLimit, "last grant allowed"},
	{modelOpReserveLimit, "limit refused"},
	{modelOpConsumeMismatch, "other key pair refused"},
	{modelOpConsumeMismatch, "burned after other key pair"},
	{modelOpConsumeMismatch, "other frozen digest refused"},
	{modelOpConsumeMismatch, "burned after other frozen digest"},
	{modelOpKeyRegistryMismatch, "other purpose"},
	{modelOpKeyRegistryMismatch, "other fingerprint"},
	{modelOpReserveWithScope, "taken slot"},
	{modelOpReserveWithScope, "free slot"},
	{modelOpReserveWithScope, "unregistered key"},
	{modelOpAdmissionStaleToken, "stale token refused"},
	{modelOpAdmissionStaleToken, "stale token withdrawal"},
	{modelOpContextEndedWrite, "establish canceled before write"},
	{modelOpContextEndedWrite, "cas canceled before write"},
	{modelOpContextEndedWrite, "transition canceled before write"},
	{modelOpContextEndedWrite, "reserve canceled before write"},
	{modelOpContextEndedWrite, "scope reserve canceled before write"},
	{modelOpContextEndedWrite, "consume canceled before write"},
	{modelOpContextEndedWrite, "admission write canceled before write"},
	{modelOpContextEndedWrite, "turn canceled before write"},
	{modelOpContextEndedWrite, "allocation canceled before write"},
	{modelOpContextEndedWrite, "establish hook canceled"},
	{modelOpContextEndedWrite, "cas hook canceled"},
	{modelOpContextEndedWrite, "transition hook canceled"},
	{modelOpContextEndedWrite, "reserve hook canceled"},
	{modelOpContextEndedWrite, "scope hook canceled"},
	{modelOpContextEndedWrite, "consume hook canceled"},
	{modelOpContextEndedWrite, "admission step canceled"},
	{modelOpContextEndedWrite, "turn applied canceled"},
	{modelOpContextEndedWrite, "turn refused canceled"},
	{modelOpContextEndedWrite, "progress establish canceled before write"},
	{modelOpContextEndedWrite, "progress cas canceled before write"},
	{modelOpContextEndedWrite, "progress cas hook canceled"},
}

func claimStoreModelErrMatches(got, want error) bool {
	if want == nil {
		return got == nil
	}
	return got != nil && errors.Is(got, want)
}

func claimStoreModelErrorName(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

func claimStoreModelDigest(seed byte) [32]byte {
	var digest [32]byte
	for i := range digest {
		digest[i] = seed + byte(i*7+3)
	}
	if digest == [32]byte{} {
		digest[0] = seed + 1
	}
	return digest
}

func claimStoreModelAdmissionIdentity() ([32]byte, uint64, [32]byte, OperationalTrustFloor) {
	var install [32]byte
	for i := range install {
		install[i] = byte(0x31 + i)
	}
	return install, 1, claimStoreModelDigest(0x17),
		OperationalTrustFloor{Sequence: 10, Digest: claimStoreModelDigest(0x19)}
}

type claimStoreModelRun struct {
	t                    *testing.T
	seed                 uint64
	f                    *claimStoreModelFixture
	model                *claimStoreModel
	handle               claimStoreConformanceHandle
	observer             claimStoreConformanceHandle
	permits              map[int]*privateSealPermit
	permitKeys           map[int]PrivateReplayKeys
	rng                  *rand.Rand
	log                  []string
	ctx                  context.Context
	faultArmed           bool
	opIndex              int
	admissionAdvanceDone bool
	install              [32]byte
	epoch                uint64
	baseDigest           [32]byte
	baseFloor            OperationalTrustFloor
	stats                *claimStoreModelStats
	enhanced             map[string]bool
	establishCreateClaim ClaimID
	establishCreatePlan  BoundPlan
}

type claimStoreModelStats struct {
	mu       sync.Mutex
	ops      map[string]int
	outcomes map[string]int
}

func newClaimStoreModelStats() *claimStoreModelStats {
	return &claimStoreModelStats{
		ops:      map[string]int{},
		outcomes: map[string]int{},
	}
}

func (s *claimStoreModelStats) recordOperation(kind string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops[kind]++
}

func (s *claimStoreModelStats) recordOutcome(kind, cause string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outcomes[kind+": "+cause]++
}

func (s *claimStoreModelStats) recordSuccess(kind string) {
	s.recordOutcome(kind, "success")
}

func (s *claimStoreModelStats) recordRefusal(kind string, cause string) {
	s.recordOutcome(kind, cause)
}

func (s *claimStoreModelStats) recordError(kind string, expected error) {
	if expected == nil {
		s.recordSuccess(kind)
		return
	}
	s.recordRefusal(kind, claimStoreModelErrorName(expected))
}

func (s *claimStoreModelStats) recordTurn(kind string, pred claimStoreModelTurnPrediction) {
	switch pred.kind {
	case OperationalApplied, OperationalMarkerDirect, OperationalOwnCommitConfirmed:
		s.recordSuccess(kind)
	default:
		cause := pred.cause
		if cause == "" {
			cause = "operational refusal"
		}
		if pred.stepErr != nil {
			cause = pred.cause
			if cause == "" {
				cause = claimStoreModelErrorName(pred.stepErr)
			}
		} else if pred.kind == OperationalOccupied {
			cause = "slot occupied"
		} else if pred.reason == OperationalCapacity {
			cause = "no capacity"
		}
		s.recordRefusal(kind, cause)
	}
}

type claimStoreModelOutcome struct {
	op    string
	cause string
}

func (o claimStoreModelOutcome) String() string {
	return o.op + ": " + o.cause
}

func (s *claimStoreModelStats) printAndCheck(t *testing.T, constantRun bool) {
	t.Helper()
	s.mu.Lock()
	records := make([]claimStoreModelOutcome, 0, len(claimStoreModelRequiredOutcomes))
	records = append(records, claimStoreModelRequiredOutcomes...)
	names := make(map[string]bool, len(s.outcomes)+len(records))
	for name := range s.outcomes {
		names[name] = true
	}
	for _, required := range records {
		names[required.String()] = true
	}
	sortedNames := make([]string, 0, len(names))
	for name := range names {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)
	var lines []string
	lines = append(lines, "outcome counts over seeds:")
	lines = append(lines, "outcome | count")
	for _, name := range sortedNames {
		lines = append(lines, fmt.Sprintf("%s | %d", name, s.outcomes[name]))
	}
	table := strings.Join(lines, "\n")
	short := map[string]int{}
	missingOperations := map[string]bool{}
	if constantRun {
		for _, required := range claimStoreModelRequiredOutcomes {
			count := s.outcomes[required.String()]
			if count < 3 {
				short[required.String()] = count
			}
			if s.ops[required.op] == 0 {
				missingOperations[required.op] = true
			}
		}
	}
	s.mu.Unlock()
	t.Logf("%s", table)
	if len(short) != 0 {
		badNames := make([]string, 0, len(short))
		for kind := range short {
			badNames = append(badNames, fmt.Sprintf("%s (%d)", kind, short[kind]))
		}
		sort.Strings(badNames)
		t.Errorf("constant orders reach required outcomes fewer than 3 times: %s", strings.Join(badNames, ", "))
	}
	if len(missingOperations) != 0 {
		neverRan := make([]string, 0, len(missingOperations))
		for op := range missingOperations {
			neverRan = append(neverRan, op)
		}
		sort.Strings(neverRan)
		t.Errorf("constant orders never ran required operations: %s", strings.Join(neverRan, ", "))
	}
}

func (r *claimStoreModelRun) failf(format string, args ...any) {
	r.t.Helper()
	r.t.Fatalf("seed %d, operations:\n%s\n"+format, append([]any{r.seed, strings.Join(r.log, "\n")}, args...)...)
}

func (r *claimStoreModelRun) takeEnhanced(key string) bool {
	r.t.Helper()
	if !r.expandedProbeOrder() {
		return false
	}
	if r.enhanced[key] {
		return false
	}
	r.enhanced[key] = true
	return true
}

func (r *claimStoreModelRun) expandedProbeOrder() bool {
	return r.seed%16 == 13
}

func (r *claimStoreModelRun) logf(format string, args ...any) {
	r.log = append(r.log, fmt.Sprintf(format, args...))
}

func (r *claimStoreModelRun) compareError(op string, got, want error) {
	r.t.Helper()
	if !claimStoreModelErrMatches(got, want) {
		r.failf("%s: error = %s, model wants %s", op, claimStoreModelErrorName(got), claimStoreModelErrorName(want))
	}
}

func (r *claimStoreModelRun) compareRecord(op string, got, want durableClaimRecord, wantPresent bool) {
	r.t.Helper()
	if !wantPresent {
		if got.claim.Valid() || got.revision != 0 {
			r.failf("%s: got a record for an absent claim: %+v", op, got)
		}
		return
	}
	if !got.equal(want) {
		r.failf("%s: record differs from model: got revision=%d phase=%s retention=%d rowid=%d, want revision=%d phase=%s retention=%d rowid=%d",
			op, got.revision, got.phase.tag, got.retention.state, got.progressRowID,
			want.revision, want.phase.tag, want.retention.state, want.progressRowID)
	}
}

func (r *claimStoreModelRun) compareLoad(op string, claim ClaimID, got durableClaimRecord, gotErr error,
	want durableClaimRecord, found bool) {
	r.t.Helper()
	if !found {
		r.compareError(op, gotErr, errClaimStoreNotFound)
		r.compareRecord(op, got, durableClaimRecord{}, false)
		return
	}
	r.compareError(op, gotErr, nil)
	r.compareRecord(op, got, want, true)
}

func (r *claimStoreModelRun) verifyObserverClaim(op string, claim ClaimID) {
	r.t.Helper()
	got, err := r.observer.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
	want, ok := r.model.record(claim)
	r.compareLoad(op+" observer", claim, got, err, want, ok)
}

func (r *claimStoreModelRun) verifyObserverClaimFresh(op string, claim ClaimID) {
	r.t.Helper()
	got, err := r.observer.store.loadClaimFresh(r.ctx, loadClaimQuery{claim: claim})
	want, ok := r.model.record(claim)
	r.compareLoad(op+" observer-fresh", claim, got, err, want, ok)
}

func (r *claimStoreModelRun) verifyBothClaim(op string, claim ClaimID) {
	r.t.Helper()
	r.verifyObserverClaim(op, claim)
	want, ok := r.model.record(claim)
	got, err := r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
	r.compareLoad(op+" primary", claim, got, err, want, ok)
}

func (r *claimStoreModelRun) verifyObserverKeys(op string, pair int, activeOnly bool) {
	r.t.Helper()
	r.verifyObserverKeysForKeys(fmt.Sprintf("%s pair=%d", op, pair), r.f.keys[pair], activeOnly)
}

func (r *claimStoreModelRun) verifyObserverKeysForKeys(op string, keys PrivateReplayKeys, activeOnly bool) {
	r.t.Helper()
	want := r.model.checkOriginalReplayKeys(keys, activeOnly)
	got := r.observer.store.checkOriginalReplayKeys(r.ctx, keys, activeOnly)
	r.compareError(fmt.Sprintf("%s observer keys activeOnly=%t", op, activeOnly), got, want)
}

func (r *claimStoreModelRun) verifyBothKeys(op string, keys PrivateReplayKeys, activeOnly bool) {
	r.t.Helper()
	r.verifyObserverKeysForKeys(op, keys, activeOnly)
	want := r.model.checkOriginalReplayKeys(keys, activeOnly)
	got := r.handle.store.checkOriginalReplayKeys(r.ctx, keys, activeOnly)
	r.compareError(fmt.Sprintf("%s primary keys activeOnly=%t", op, activeOnly), got, want)
}

func (r *claimStoreModelRun) verifyObserverHint(op string) {
	r.t.Helper()
	wantToken, wantOK := r.model.operationalAdmissionHint(false)
	gotToken, gotOK := r.observer.store.operationalAdmissionHint(r.ctx)
	if gotOK != wantOK || gotToken != wantToken {
		r.failf("%s observer admission hint: got valid=%t ok=%t, model valid=%t ok=%t",
			op, gotToken.Valid(), gotOK, wantToken.Valid(), wantOK)
	}
}

func (r *claimStoreModelRun) verifyBothHint(op string) {
	r.t.Helper()
	r.verifyObserverHint(op)
	wantToken, wantOK := r.model.operationalAdmissionHint(false)
	gotToken, gotOK := r.handle.store.operationalAdmissionHint(r.ctx)
	if gotOK != wantOK || gotToken != wantToken {
		r.failf("%s primary admission hint: got valid=%t ok=%t, model valid=%t ok=%t",
			op, gotToken.Valid(), gotOK, wantToken.Valid(), wantOK)
	}
}

func (r *claimStoreModelRun) closePrimary(op string) {
	r.t.Helper()
	if err := r.handle.store.close(); err != nil {
		r.failf("%s close: %v", op, err)
	}
}

func (r *claimStoreModelRun) reopenPrimary(op string) {
	r.t.Helper()
	r.handle = r.handle.reopen(r.t)
	r.model.generation++
	r.logf("%s reopen generation=%d", op, r.model.generation)
}

func (r *claimStoreModelRun) restartPrimary(op string) {
	r.t.Helper()
	r.logf("%s close", op)
	r.closePrimary(op)
	r.reopenPrimary(op)
	r.faultArmed = false
}

func (r *claimStoreModelRun) runInsertTurn(candidate durableClaimRecord, keys PrivateReplayKeys,
	admission OperationalAdmissionToken, op OperationalOperation) (operationalTurnResult, error) {
	var stepErr error
	result := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
		op:      op,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			if err := writer.requireNewOperationalSlot(r.ctx, candidate.claim); err != nil {
				stepErr = err
				if errors.Is(err, errOperationalOccupied) {
					return operationalTurnResult{kind: OperationalOccupied, reason: OperationalOccupiedReason}
				}
				if errors.Is(err, errOperationalCapacity) {
					return operationalTurnResult{kind: OperationalRefused, reason: OperationalCapacity}
				}
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
			}
			if err := writer.requireOperationalKeys(r.ctx, keys, true); err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
			}
			token, ok := writer.operationalAdmission(r.ctx)
			if !ok || !token.Valid() || token != admission {
				stepErr = errClaimStoreUnavailable
				return operationalTurnResult{kind: OperationalRefused, reason: OperationalUnavailable}
			}
			written, err := writer.insertOperationalClaim(r.ctx, candidate)
			if err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
			}
			return operationalTurnResult{kind: OperationalApplied, record: written}
		},
	})
	return result, stepErr
}

func (r *claimStoreModelRun) runUpdateTurn(claim ClaimID, before, next durableClaimRecord,
	keys PrivateReplayKeys, admission OperationalAdmissionToken, op OperationalOperation) (operationalTurnResult, error) {
	var stepErr error
	result := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
		op:      op,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			if err := writer.requireOperationalKeys(r.ctx, keys, true); err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
			}
			token, ok := writer.operationalAdmission(r.ctx)
			if !ok || !token.Valid() || token != admission {
				stepErr = errClaimStoreUnavailable
				return operationalTurnResult{kind: OperationalRefused, reason: OperationalUnavailable}
			}
			written, err := writer.updateOperationalRow(r.ctx, before, next)
			if err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
			}
			return operationalTurnResult{kind: OperationalApplied, record: written}
		},
	})
	return result, stepErr
}

func (r *claimStoreModelRun) runExpireTurn(claim ClaimID, before, next durableClaimRecord) (operationalTurnResult, error) {
	var stepErr error
	result := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
		op:      OperationalExpire,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			written, err := writer.expireOperationalRow(r.ctx, before, next)
			if err != nil {
				stepErr = err
				return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
			}
			return operationalTurnResult{kind: OperationalApplied, record: written}
		},
	})
	return result, stepErr
}

func (r *claimStoreModelRun) compareTurnPrediction(op string, pred claimStoreModelTurnPrediction,
	result operationalTurnResult, stepErr error) {
	r.t.Helper()
	if result.kind != pred.kind || result.reason != pred.reason {
		r.failf("%s: turn result kind=%d reason=%d, model wants kind=%d reason=%d",
			op, result.kind, result.reason, pred.kind, pred.reason)
	}
	r.compareError(op+" step error", stepErr, pred.stepErr)
	if pred.hasRecord {
		if pred.inserted {
			if result.record.progressRowID <= 0 || !result.record.claim.Equal(pred.record.claim) {
				r.failf("%s: inserted operational record has invalid slot/claim: rowid=%d", op, result.record.progressRowID)
			}
		} else {
			r.compareRecord(op, result.record, pred.record, true)
		}
	} else if result.record.claim.Valid() || result.record.revision != 0 {
		r.failf("%s: refused turn returned record %+v", op, result.record)
	}
}

func claimStoreModelAdmissionRowMatches(want claimStoreModelAdmissionOutcome, got operationalAdmissionRow,
	oldUpdatedAt int64) (bool, string) {
	if want.wrote {
		if got.present != want.row.present || got.token != want.row.token ||
			got.floor != want.row.floor || got.state != want.row.state ||
			got.updatedAt < oldUpdatedAt || got.updatedAt <= 0 {
			return false, fmt.Sprintf("got present=%t validToken=%t state=%d updated=%d, want present=%t validToken=%t state=%d updated>=%d",
				got.present, got.token.Valid(), got.state, got.updatedAt,
				want.row.present, want.row.token.Valid(), want.row.state, oldUpdatedAt)
		}
		return true, ""
	}
	if got != want.row {
		return false, fmt.Sprintf("got present=%t validToken=%t state=%d updated=%d, want exact row present=%t validToken=%t state=%d updated=%d",
			got.present, got.token.Valid(), got.state, got.updatedAt,
			want.row.present, want.row.token.Valid(), want.row.state, want.row.updatedAt)
	}
	return true, ""
}

func (r *claimStoreModelRun) reserveWithObservation(op string, pair int, digest [32]byte, isolated bool) error {
	r.t.Helper()
	return r.reserveKeysWithObservation(op, pair, r.f.keys[pair], digest, isolated)
}

func (r *claimStoreModelRun) reserveKeysWithObservation(op string, pair int, keys PrivateReplayKeys,
	digest [32]byte, isolated bool) error {
	r.t.Helper()
	r.logf("%s pair=%d isolated=%t", op, pair, isolated)
	permitID, wantErr := r.model.reserveReplaySealUse(pair, keys, digest, isolated)
	permit, gotErr := r.handle.store.reserveReplaySealUse(r.ctx, keys, digest, isolated)
	r.compareError(op, gotErr, wantErr)
	if wantErr == nil {
		if permit == nil {
			r.failf("%s: model granted a permit, store returned nil", op)
		}
		r.permits[permitID] = permit
		r.permitKeys[permitID] = keys
	} else if permit != nil {
		r.failf("%s: refused reservation returned a permit", op)
	}
	r.verifyObserverKeysForKeys(op, keys, true)
	return wantErr
}

func (r *claimStoreModelRun) ensureActiveKeys(op string) (PrivateReplayKeys, int) {
	r.t.Helper()
	active := r.activeKeyPairs()
	if len(active) != 0 {
		pair := active[r.rng.Intn(len(active))]
		return r.f.keys[pair], pair
	}
	keys := r.f.freshKeys(r.t, "active")
	digest := claimStoreModelDigest(byte(0x70 + r.opIndex%0x40))
	wantErr := r.reserveKeysWithObservation(op+" setup active keys", -1, keys, digest, true)
	if wantErr != nil {
		r.failf("%s: setup active keys refused: %v", op, wantErr)
	}
	return keys, -1
}

func (r *claimStoreModelRun) registeredActiveKeys(op string) PrivateReplayKeys {
	r.t.Helper()
	keys := r.f.freshKeys(r.t, "active-extra")
	digest := claimStoreModelDigest(byte(0xa0 + r.opIndex%0x20))
	if wantErr := r.reserveKeysWithObservation(op, -1, keys, digest, true); wantErr != nil {
		r.failf("%s: register active keys refused: %v", op, wantErr)
	}
	return keys
}

func (r *claimStoreModelRun) unusedActivePermit(op string) (int, PrivateReplayKeys, [32]byte) {
	r.t.Helper()
	var active []int
	for id := 0; id < r.model.nextPermit; id++ {
		permit, ok := r.model.permits[id]
		if !ok || permit.burned || permit.issuer != r.model.generation {
			continue
		}
		if r.model.checkOriginalReplayKeys(r.permitKeys[id], true) != nil {
			continue
		}
		active = append(active, id)
	}
	if len(active) != 0 {
		id := active[r.rng.Intn(len(active))]
		return id, r.permitKeys[id], r.model.permits[id].digest
	}
	keys := r.f.freshKeys(r.t, "permit")
	digest := claimStoreModelDigest(byte(0xb0 + r.opIndex%0x40))
	if wantErr := r.reserveKeysWithObservation(op+" setup permit", -1, keys, digest, true); wantErr != nil {
		r.failf("%s: setup permit refused: %v", op, wantErr)
	}
	id := r.model.nextPermit - 1
	return id, keys, digest
}

func (r *claimStoreModelRun) doReserve(op string, pair int, digest [32]byte, isolated bool) {
	r.t.Helper()
	wantErr := r.reserveWithObservation(op, pair, digest, isolated)
	if wantErr == nil {
		r.stats.recordSuccess(op)
	} else if errors.Is(wantErr, errClaimStoreUnavailable) {
		r.stats.recordRefusal(op, "keys")
	} else {
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantErr))
	}
}

func (r *claimStoreModelRun) firstAdmissionToken() OperationalAdmissionToken {
	return OperationalAdmissionToken{
		installation: r.install,
		epoch:        r.epoch,
		generation:   1,
		digest:       r.baseDigest,
	}
}

func (r *claimStoreModelRun) doAdmissionCommission(op string) {
	r.t.Helper()
	r.logf("%s", op)
	enhanced := r.takeEnhanced(op + " commission")
	if enhanced && r.model.admission.present && r.model.admission.state == operationalAdmissionWithdrawn {
		cur := r.model.admission.token
		floor := r.model.admission.floor
		if !floor.Valid() {
			floor = r.baseFloor
		}
		digest := claimStoreModelDigest(byte(0x11 + r.opIndex%0x20))
		if digest == cur.digest {
			digest[0] ^= 0x55
		}
		r.advanceAdmissionForOp(op+" enable", cur.generation, digest, floor)
	}
	var token OperationalAdmissionToken
	var floor OperationalTrustFloor
	if r.model.admission.present {
		token = r.model.admission.token
		floor = r.model.admission.floor
	} else {
		token = r.firstAdmissionToken()
		floor = r.baseFloor
	}
	oldUpdated := r.model.admission.updatedAt
	want := r.model.commissionAdmission(token.installation, token.epoch, token.digest, floor)
	got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step: operationalAdmissionCommissionStep(r.ctx, token.installation, token.epoch,
			token.digest, floor, token),
	})
	r.compareError(op, gotErr, want.err)
	r.stats.recordError(op, want.err)
	if want.err == nil {
		ok, detail := claimStoreModelAdmissionRowMatches(want, got, oldUpdated)
		if !ok {
			r.failf("%s: admission row differs from model: %s", op, detail)
		}
		if want.wrote {
			r.model.admission.updatedAt = got.updatedAt
		}
	}
	r.verifyBothHint(op)
	if !enhanced {
		return
	}
	altToken := token
	altToken.digest[0] ^= 0x33
	altFloor := floor
	if altFloor.Valid() {
		altFloor.Digest[0] ^= 0x77
	}
	r.logf("%s refused altered digest=%x", op, altToken.digest[0])
	wantAlt := r.model.commissionAdmission(altToken.installation, altToken.epoch, altToken.digest, altFloor)
	gotAlt, gotAltErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step: operationalAdmissionCommissionStep(r.ctx, altToken.installation, altToken.epoch,
			altToken.digest, altFloor, altToken),
	})
	if !errors.Is(wantAlt.err, errOperationalAdmissionRefused) {
		r.failf("%s: altered commission model error = %v", op, wantAlt.err)
	}
	r.compareError(op+" altered", gotAltErr, wantAlt.err)
	r.logf("%s altered commission error=%s", op, claimStoreModelErrorName(gotAltErr))
	if gotAltErr == nil || wantAlt.wrote || gotAlt.present {
		r.failf("%s: altered commission wrote=%t row=%+v err=%v", op, wantAlt.wrote, gotAlt, gotAltErr)
	}
	r.stats.recordError(op, wantAlt.err)
	r.verifyBothHint(op + " altered")
}

func (r *claimStoreModelRun) doAdmissionAdvance(op string) {
	r.t.Helper()
	enhanced := r.takeEnhanced(op + " advance")
	r.ensureEnabledAdmission(op + " ensure")
	cur := r.model.admission.token
	floor := r.model.admission.floor
	if !floor.Valid() {
		floor = r.baseFloor
	}
	expectedGen := cur.generation
	digest := claimStoreModelDigest(byte(0x91 + r.opIndex%0x20))
	if digest == cur.digest {
		digest[0] ^= 0x5a
	}
	r.logf("%s success expectedGeneration=%d floorSequence=%d", op, expectedGen, floor.Sequence)
	oldUpdated := r.model.admission.updatedAt
	want := r.model.advanceAdmission(r.install, r.epoch, digest, floor, expectedGen)
	next := OperationalAdmissionToken{installation: r.install, epoch: r.epoch, generation: expectedGen + 1, digest: digest}
	got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step:    operationalAdmissionAdvanceStep(r.ctx, r.install, r.epoch, digest, floor, expectedGen, next),
	})
	r.compareError(op+" success", gotErr, want.err)
	r.stats.recordError(op, want.err)
	if want.err != nil || gotErr != nil {
		r.failf("%s: valid advance failed: want=%v got=%v", op, want.err, gotErr)
	}
	ok, detail := claimStoreModelAdmissionRowMatches(want, got, oldUpdated)
	if !ok {
		r.failf("%s: admission row differs from model: %s", op, detail)
	}
	if want.wrote {
		r.model.admission.updatedAt = got.updatedAt
	}
	r.verifyBothHint(op + " success")
	if !enhanced {
		return
	}
	current := r.model.admission.token
	badSeq := floor.Sequence
	if badSeq > 1 {
		badSeq--
	}
	badFloor := OperationalTrustFloor{Sequence: badSeq, Digest: claimStoreModelDigest(byte(0x21 + r.opIndex%0x20))}
	if badFloor.Digest == floor.Digest {
		badFloor.Digest[0] ^= 0x11
	}
	badDigest := claimStoreModelDigest(byte(0x31 + r.opIndex%0x20))
	if badDigest == current.digest {
		badDigest[0] ^= 0x5a
	}
	r.logf("%s below floor sequence=%d stored=%d", op, badFloor.Sequence, current.generation)
	wantBelow := r.model.advanceAdmission(r.install, r.epoch, badDigest, badFloor, current.generation)
	below, belowErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step: operationalAdmissionAdvanceStep(r.ctx, r.install, r.epoch, badDigest, badFloor,
			current.generation, OperationalAdmissionToken{installation: r.install, epoch: r.epoch,
				generation: current.generation + 1, digest: badDigest}),
	})
	if !errors.Is(wantBelow.err, errOperationalAdmissionBelowFloor) {
		r.failf("%s: below-floor model error = %v", op, wantBelow.err)
	}
	r.compareError(op+" below floor", belowErr, wantBelow.err)
	r.logf("%s below floor error=%s", op, claimStoreModelErrorName(belowErr))
	if belowErr == nil || below.present || below.updatedAt != 0 {
		r.failf("%s: below-floor advance row=%+v err=%v", op, below, belowErr)
	}
	r.stats.recordError(op, wantBelow.err)
	wrongDigest := claimStoreModelDigest(byte(0x41 + r.opIndex%0x20))
	if wrongDigest == current.digest {
		wrongDigest[0] ^= 0x5a
	}
	r.logf("%s refused expectedGeneration=%d storedGeneration=%d", op, current.generation+1, current.generation)
	wantRefused := r.model.advanceAdmission(r.install, r.epoch, wrongDigest, floor, current.generation+1)
	refused, refusedErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step: operationalAdmissionAdvanceStep(r.ctx, r.install, r.epoch, wrongDigest, floor,
			current.generation+1, OperationalAdmissionToken{installation: r.install, epoch: r.epoch,
				generation: current.generation + 2, digest: wrongDigest}),
	})
	if !errors.Is(wantRefused.err, errOperationalAdmissionRefused) {
		r.failf("%s: refused advance model error = %v", op, wantRefused.err)
	}
	r.compareError(op+" refused", refusedErr, wantRefused.err)
	r.logf("%s refused advance error=%s", op, claimStoreModelErrorName(refusedErr))
	if refusedErr == nil || refused.present || refused.updatedAt != 0 {
		r.failf("%s: refused advance row=%+v err=%v", op, refused, refusedErr)
	}
	r.stats.recordError(op, wantRefused.err)
	r.verifyBothHint(op + " refused")
}

func (r *claimStoreModelRun) doAdmissionWithdraw(op string) {
	r.t.Helper()
	enhanced := r.takeEnhanced(op + " withdraw")
	if !r.model.admission.present {
		r.commissionAdmissionForOp(op+" ensure", r.baseDigest, r.baseFloor)
	}
	token := r.model.admission.token
	r.logf("%s tokenValid=%t tokenGeneration=%d", op, token.Valid(), token.generation)
	oldUpdated := r.model.admission.updatedAt
	want := r.model.withdrawAdmission(token)
	got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step:    operationalAdmissionWithdrawStep(r.ctx, token),
	})
	r.compareError(op, gotErr, want.err)
	r.stats.recordError(op, want.err)
	if want.err == nil {
		ok, detail := claimStoreModelAdmissionRowMatches(want, got, oldUpdated)
		if !ok {
			r.failf("%s: admission row differs from model: %s", op, detail)
		}
		if want.wrote {
			r.model.admission.updatedAt = got.updatedAt
		}
	}
	r.verifyBothHint(op)
	if !enhanced {
		return
	}
	zero := OperationalAdmissionToken{}
	r.logf("%s refused zero token", op)
	wantZero := r.model.withdrawAdmission(zero)
	gotZero, gotZeroErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step:    operationalAdmissionWithdrawStep(r.ctx, zero),
	})
	if !errors.Is(wantZero.err, errOperationalAdmissionRefused) {
		r.failf("%s: zero-token withdrawal model error = %v", op, wantZero.err)
	}
	r.compareError(op+" zero token", gotZeroErr, wantZero.err)
	r.logf("%s zero-token withdrawal error=%s", op, claimStoreModelErrorName(gotZeroErr))
	if gotZeroErr == nil || gotZero.present || gotZero.updatedAt != 0 {
		r.failf("%s: zero-token withdrawal row=%+v err=%v", op, gotZero, gotZeroErr)
	}
	r.stats.recordError(op, wantZero.err)
	r.verifyBothHint(op + " zero token")
}

func (r *claimStoreModelRun) commissionAdmissionForOp(op string, digest [32]byte,
	floor OperationalTrustFloor) OperationalAdmissionToken {
	r.t.Helper()
	first := OperationalAdmissionToken{
		installation: r.install, epoch: r.epoch, generation: 1, digest: digest,
	}
	oldUpdated := r.model.admission.updatedAt
	r.logf("%s commission digest=%x floorSequence=%d", op, digest[0], floor.Sequence)
	want := r.model.commissionAdmission(r.install, r.epoch, digest, floor)
	if want.err != nil {
		r.failf("%s: model commission refused: %v", op, want.err)
	}
	got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step:    operationalAdmissionCommissionStep(r.ctx, r.install, r.epoch, digest, floor, first),
	})
	r.compareError(op+" commission", gotErr, want.err)
	if gotErr != nil {
		r.failf("%s: commission failed: %v", op, gotErr)
	}
	ok, detail := claimStoreModelAdmissionRowMatches(want, got, oldUpdated)
	if !ok {
		r.failf("%s: admission row differs from model: %s", op, detail)
	}
	if want.wrote {
		r.model.admission.updatedAt = got.updatedAt
	}
	r.verifyBothHint(op + " commission")
	return got.enabled()
}

func (r *claimStoreModelRun) advanceAdmissionForOp(op string, expectedGen uint64, digest [32]byte,
	floor OperationalTrustFloor) OperationalAdmissionToken {
	r.t.Helper()
	next := OperationalAdmissionToken{
		installation: r.install, epoch: r.epoch, generation: expectedGen + 1, digest: digest,
	}
	oldUpdated := r.model.admission.updatedAt
	r.logf("%s advance expectedGeneration=%d newGeneration=%d digest=%x floorSequence=%d",
		op, expectedGen, next.generation, digest[0], floor.Sequence)
	want := r.model.advanceAdmission(r.install, r.epoch, digest, floor, expectedGen)
	if want.err != nil {
		r.failf("%s: model advance refused: %v", op, want.err)
	}
	got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step:    operationalAdmissionAdvanceStep(r.ctx, r.install, r.epoch, digest, floor, expectedGen, next),
	})
	r.compareError(op+" advance", gotErr, want.err)
	if gotErr != nil {
		r.failf("%s: advance failed: %v", op, gotErr)
	}
	ok, detail := claimStoreModelAdmissionRowMatches(want, got, oldUpdated)
	if !ok {
		r.failf("%s: admission row differs from model: %s", op, detail)
	}
	if want.wrote {
		r.model.admission.updatedAt = got.updatedAt
	}
	r.verifyBothHint(op + " advance")
	return got.enabled()
}

func (r *claimStoreModelRun) ensureEnabledAdmission(op string) OperationalAdmissionToken {
	r.t.Helper()
	if !r.model.admission.present {
		return r.commissionAdmissionForOp(op, r.baseDigest, r.baseFloor)
	}
	if r.model.admission.state != operationalAdmissionEnabled {
		cur := r.model.admission.token
		floor := r.model.admission.floor
		if !floor.Valid() {
			floor = r.baseFloor
		}
		digest := claimStoreModelDigest(byte(0x61 + r.opIndex%0x20))
		if digest == cur.digest {
			digest[0] ^= 0x5a
		}
		return r.advanceAdmissionForOp(op, cur.generation, digest, floor)
	}
	return r.model.admission.token
}

func (r *claimStoreModelRun) activeKeyPairs() []int {
	var pairs []int
	for pair := 0; pair < 3; pair++ {
		keys := r.f.keys[pair]
		if r.model.keyUsable(keys.bindingID, replayKeyPurposeBinding, keys.bindingFP, true) &&
			r.model.keyUsable(keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP, true) {
			pairs = append(pairs, pair)
		}
	}
	return pairs
}

func (r *claimStoreModelRun) activeOrRandomPair() int {
	pairs := r.activeKeyPairs()
	if len(pairs) != 0 {
		return pairs[r.rng.Intn(len(pairs))]
	}
	return r.rng.Intn(3)
}

func (r *claimStoreModelRun) operationalRecords() []durableClaimRecord {
	var records []durableClaimRecord
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			record, ok := r.model.record(r.f.claims[c][k])
			if ok && record.codecVersion == durableClaimCodecVersionOperational {
				records = append(records, record)
			}
		}
	}
	return records
}

func claimStoreModelCanAdvanceOperational(record durableClaimRecord) bool {
	if record.retention.state != durableRetentionActive {
		return false
	}
	switch record.phase.tag {
	case durablePhasePendingBeforeAssignment:
		return true
	case durablePhaseEffectCapableAssigned:
		return !record.effects.dispatch.present()
	default:
		return false
	}
}

func (r *claimStoreModelRun) absentOperationalRecord(t *testing.T, pair int) durableClaimRecord {
	t.Helper()
	for c := 2; c >= 0; c-- {
		for k := 0; k < 4; k++ {
			claim := r.f.claims[c][k]
			if _, ok := r.model.record(claim); ok {
				continue
			}
			return r.f.operationalRecord(t, c, k, pair, byte(0x60+r.opIndex))
		}
	}
	return r.f.operationalRecord(t, 0, 0, pair, byte(0x60+r.opIndex))
}

func (r *claimStoreModelRun) doOperationalInsert(op string, caller int, key int, seed byte) {
	r.t.Helper()
	claim := r.f.claims[caller][key]
	pair := r.activeOrRandomPair()
	keys := r.f.keys[pair]
	r.logf("%s caller=%d key=%d pair=%d", op, caller, key, pair)
	candidate := r.f.operationalRecord(r.t, caller, key, pair, seed)
	admission := r.model.admissionEnabledToken()
	pred := r.model.predictOperationalInsertTurn(claim, candidate, keys, admission)
	result, stepErr := r.runInsertTurn(candidate, keys, admission, OperationalEstablish)
	r.compareTurnPrediction(op, pred, result, stepErr)
	if pred.inserted {
		written := result.record
		expected := candidate.clone()
		expected.progressRowID = written.progressRowID
		if !written.equal(expected) {
			r.failf("%s: inserted record differs from candidate by more than its slot: rowid=%d", op, written.progressRowID)
		}
		r.model.claims[claimStoreModelKeyOf(claim)] = written.clone()
	}
	r.stats.recordTurn(op, pred)
	r.verifyObserverClaim(op, claim)
}

func (r *claimStoreModelRun) doOperationalUpdate(op string, stale bool) {
	r.t.Helper()
	var candidates []durableClaimRecord
	for _, record := range r.operationalRecords() {
		if record.retention.state == durableRetentionActive && !claimStoreModelCanAdvanceOperational(record) {
			continue
		}
		if stale && record.retention.state != durableRetentionActive {
			continue
		}
		candidates = append(candidates, record)
	}
	var target durableClaimRecord
	var next durableClaimRecord
	var before durableClaimRecord
	if len(candidates) == 0 {
		pair := r.activeOrRandomPair()
		target = r.absentOperationalRecord(r.t, pair)
		before = target.clone()
		next = target.clone()
	} else {
		target = candidates[r.rng.Intn(len(candidates))]
		before = target.clone()
		if target.retention.state == durableRetentionActive && claimStoreModelCanAdvanceOperational(target) {
			candidate, ok := r.f.nextOperationalRecord(r.t, target)
			if !ok {
				r.failf("%s: operational candidate disappeared", op)
			}
			next = candidate
			if stale {
				before.revision--
			}
		} else {
			next = target.clone()
		}
	}
	pair := claimStoreModelKeyPairForRecord(r.f, target)
	keys := r.keysForRecord(target)
	opValue := []OperationalOperation{OperationalAssign, OperationalIntent, OperationalStamp, OperationalMark}[r.rng.Intn(4)]
	r.logf("%s claim %v stale=%t operation=%d pair=%d", op, claimStoreModelKeyOf(target.claim), stale, opValue, pair)
	admission := r.model.admissionEnabledToken()
	pred := r.model.predictOperationalUpdateTurn(target.claim, before, next, keys, admission, opValue)
	result, stepErr := r.runUpdateTurn(target.claim, before, next, keys, admission, opValue)
	r.compareTurnPrediction(op, pred, result, stepErr)
	r.stats.recordTurn(op, pred)
	r.verifyObserverClaim(op, target.claim)
	r.doOperationalUpdateDeterministic(op, stale)
}

func (r *claimStoreModelRun) doOperationalUpdateDeterministic(op string, stale bool) {
	r.t.Helper()
	if !r.takeEnhanced(op + " update deterministic") {
		return
	}
	zeroAdmission := OperationalAdmissionToken{}
	freshKeys := r.f.freshKeys(r.t, "update-keys")
	targetClaim, _ := r.existingClaim()
	r.logf("%s deterministic keys refusal", op)
	keyPred := r.model.predictOperationalUpdateTurn(targetClaim, durableClaimRecord{},
		durableClaimRecord{}, freshKeys, r.model.admissionEnabledToken(), OperationalAssign)
	keyResult, keyErr := r.runUpdateTurn(targetClaim, durableClaimRecord{},
		durableClaimRecord{}, freshKeys, r.model.admissionEnabledToken(), OperationalAssign)
	r.compareTurnPrediction(op+" keys", keyPred, keyResult, keyErr)
	if keyPred.cause != "keys" {
		r.failf("%s: deterministic keys cause = %q", op, keyPred.cause)
	}
	r.stats.recordTurn(op, keyPred)
	r.verifyBothClaim(op+" keys", targetClaim)
	keys, _ := r.ensureActiveKeys(op + " deterministic")
	r.logf("%s deterministic admission refusal", op)
	admissionPred := r.model.predictOperationalUpdateTurn(targetClaim, durableClaimRecord{},
		durableClaimRecord{}, keys, zeroAdmission, OperationalAssign)
	admissionResult, admissionErr := r.runUpdateTurn(targetClaim, durableClaimRecord{},
		durableClaimRecord{}, keys, zeroAdmission, OperationalAssign)
	r.compareTurnPrediction(op+" admission", admissionPred, admissionResult, admissionErr)
	if admissionPred.cause != "admission off" {
		r.failf("%s: deterministic admission cause = %q", op, admissionPred.cause)
	}
	r.stats.recordTurn(op, admissionPred)
	r.verifyBothClaim(op+" admission", targetClaim)
	token := r.ensureEnabledAdmission(op + " deterministic")
	missingClaim, missingPlan := r.anyAbsentClaim()
	missing := r.f.operationalRecordWithKeys(r.t, missingClaim, missingPlan, keys, byte(0x63+r.opIndex))
	r.logf("%s deterministic missing claim=%v", op, claimStoreModelKeyOf(missingClaim))
	missingPred := r.model.predictOperationalUpdateTurn(missingClaim, missing, missing, keys, token, OperationalAssign)
	missingResult, missingErr := r.runUpdateTurn(missingClaim, missing, missing, keys, token, OperationalAssign)
	r.compareTurnPrediction(op+" missing claim", missingPred, missingResult, missingErr)
	if missingPred.cause != "missing claim" {
		r.failf("%s: deterministic missing cause = %q", op, missingPred.cause)
	}
	r.stats.recordTurn(op, missingPred)
	r.verifyBothClaim(op+" missing claim", missingClaim)
	if stale {
		if !r.ensureActiveOperationalRecord(op+" old", true) {
			return
		}
		active, ok := r.firstOperational(func(record durableClaimRecord) bool {
			recordKeys := r.keysForRecord(record)
			return record.retention.state == durableRetentionActive &&
				claimStoreModelCanAdvanceOperational(record) &&
				r.model.requireOperationalKeys(recordKeys, true) == nil
		})
		if !ok {
			return
		}
		before := active.clone()
		before.revision--
		next := active.clone()
		r.logf("%s deterministic old revision claim=%v", op, claimStoreModelKeyOf(active.claim))
		oldPred := r.model.predictOperationalUpdateTurn(active.claim, before, next, keys, token, OperationalAssign)
		oldResult, oldErr := r.runUpdateTurn(active.claim, before, next, keys, token, OperationalAssign)
		r.compareTurnPrediction(op+" old revision", oldPred, oldResult, oldErr)
		if oldPred.cause != "old revision" {
			r.failf("%s: deterministic old revision cause = %q", op, oldPred.cause)
		}
		r.stats.recordTurn(op, oldPred)
		r.verifyBothClaim(op+" old revision", active.claim)
		return
	}
	if !r.ensureActiveOperationalRecord(op+" success", true) {
		return
	}
	active, ok := r.firstOperational(func(record durableClaimRecord) bool {
		recordKeys := r.keysForRecord(record)
		return record.retention.state == durableRetentionActive &&
			claimStoreModelCanAdvanceOperational(record) &&
			r.model.requireOperationalKeys(recordKeys, true) == nil
	})
	if ok {
		recordKeys := r.keysForRecord(active)
		before := active.clone()
		candidate, ok := r.f.nextOperationalRecord(r.t, active)
		if !ok {
			r.failf("%s: deterministic update candidate disappeared", op)
		}
		next := candidate
		r.logf("%s deterministic success claim=%v", op, claimStoreModelKeyOf(active.claim))
		successPred := r.model.predictOperationalUpdateTurn(active.claim, before, next, recordKeys, token, OperationalAssign)
		successResult, successErr := r.runUpdateTurn(active.claim, before, next, recordKeys, token, OperationalAssign)
		r.compareTurnPrediction(op+" success", successPred, successResult, successErr)
		if successPred.cause != "success" {
			r.failf("%s: deterministic success cause = %q", op, successPred.cause)
		}
		r.stats.recordTurn(op, successPred)
		r.verifyBothClaim(op+" success", active.claim)
	}
	expired, ok := r.firstOperational(func(record durableClaimRecord) bool {
		return record.retention.state != durableRetentionActive
	})
	if !ok {
		if !r.ensureActiveOperationalRecord(op+" expired", false) {
			return
		}
		active, activeOK := r.firstOperational(func(record durableClaimRecord) bool {
			return record.retention.state == durableRetentionActive
		})
		if !activeOK {
			return
		}
		built, err := expiredOperationalRecord(active, r.f.nextTime(), r.keysForRecord(active))
		if err != nil {
			r.failf("%s: deterministic expired record: %v", op, err)
		}
		expirePred := r.model.predictOperationalExpireTurn(active.claim, active, built)
		expireResult, expireErr := r.runExpireTurn(active.claim, active, built)
		r.compareTurnPrediction(op+" deterministic expire", expirePred, expireResult, expireErr)
		if expirePred.kind != OperationalApplied {
			r.failf("%s: deterministic expire kind=%d", op, expirePred.kind)
		}
		r.model.claims[claimStoreModelKeyOf(active.claim)] = expireResult.record.clone()
		r.verifyBothClaim(op+" deterministic expire", active.claim)
		expired = expireResult.record
	}
	r.logf("%s deterministic expired row claim=%v", op, claimStoreModelKeyOf(expired.claim))
	expiredPred := r.model.predictOperationalUpdateTurn(expired.claim, expired, expired, keys, token, OperationalAssign)
	expiredResult, expiredErr := r.runUpdateTurn(expired.claim, expired, expired, keys, token, OperationalAssign)
	r.compareTurnPrediction(op+" expired", expiredPred, expiredResult, expiredErr)
	if expiredPred.cause != "expired row" {
		r.failf("%s: deterministic expired cause = %q", op, expiredPred.cause)
	}
	r.stats.recordTurn(op, expiredPred)
	r.verifyBothClaim(op+" expired", expired.claim)
}

func (r *claimStoreModelRun) doOperationalExpire(op string) {
	r.t.Helper()
	targets := r.operationalRecords()
	var target durableClaimRecord
	var next durableClaimRecord
	if len(targets) == 0 {
		target = r.absentOperationalRecord(r.t, r.activeOrRandomPair())
		next = target.clone()
	} else {
		target = targets[r.rng.Intn(len(targets))]
		if target.retention.state == durableRetentionActive {
			built, err := expiredOperationalRecord(target, r.f.nextTime(), r.keysForRecord(target))
			if err != nil {
				r.failf("%s: build expired record: %v", op, err)
			}
			next = built
		} else {
			next = target.clone()
		}
	}
	r.logf("%s claim %v", op, claimStoreModelKeyOf(target.claim))
	pred := r.model.predictOperationalExpireTurn(target.claim, target, next)
	result, stepErr := r.runExpireTurn(target.claim, target, next)
	r.compareTurnPrediction(op, pred, result, stepErr)
	r.stats.recordTurn(op, pred)
	r.verifyObserverClaim(op, target.claim)
	if r.takeEnhanced(op + " expire missing") {
		missingClaim, missingPlan := r.anyAbsentClaim()
		missing := r.f.operationalRecordWithKeys(r.t, missingClaim, missingPlan, r.f.keys[0], byte(0x62+r.opIndex))
		r.logf("%s missing claim=%v", op, claimStoreModelKeyOf(missingClaim))
		missingPred := r.model.predictOperationalExpireTurn(missingClaim, missing, missing)
		missingResult, missingErr := r.runExpireTurn(missingClaim, missing, missing)
		r.compareTurnPrediction(op+" missing claim", missingPred, missingResult, missingErr)
		r.stats.recordTurn(op, missingPred)
		r.verifyBothClaim(op+" missing claim", missingClaim)
	}
	if r.takeEnhanced(op + " expire deterministic") {
		if !r.ensureActiveOperationalRecord(op+" expired", false) {
			return
		}
		var expired durableClaimRecord
		active, activeOK := r.firstOperational(func(record durableClaimRecord) bool {
			return record.retention.state == durableRetentionActive
		})
		if activeOK {
			built, err := expiredOperationalRecord(active, r.f.nextTime(), r.keysForRecord(active))
			if err != nil {
				r.failf("%s: deterministic expired record: %v", op, err)
			}
			setupPred := r.model.predictOperationalExpireTurn(active.claim, active, built)
			setupResult, setupErr := r.runExpireTurn(active.claim, active, built)
			r.compareTurnPrediction(op+" setup expire", setupPred, setupResult, setupErr)
			if setupPred.kind != OperationalApplied {
				r.failf("%s: setup expire kind=%d", op, setupPred.kind)
			}
			r.model.claims[claimStoreModelKeyOf(active.claim)] = setupResult.record.clone()
			r.stats.recordTurn(op, setupPred)
			r.verifyBothClaim(op+" setup expire", active.claim)
			expired = setupResult.record
		} else {
			var ok bool
			expired, ok = r.firstOperational(func(record durableClaimRecord) bool {
				return record.retention.state != durableRetentionActive
			})
			if !ok {
				return
			}
		}
		r.logf("%s deterministic expired claim=%v", op, claimStoreModelKeyOf(expired.claim))
		expirePred := r.model.predictOperationalExpireTurn(expired.claim, expired, expired)
		expireResult, expireErr := r.runExpireTurn(expired.claim, expired, expired)
		r.compareTurnPrediction(op+" deterministic expired", expirePred, expireResult, expireErr)
		if expirePred.cause != "expired row" {
			r.failf("%s: deterministic expired cause = %q", op, expirePred.cause)
		}
		r.stats.recordTurn(op, expirePred)
		r.verifyBothClaim(op+" deterministic expired", expired.claim)
	}
}

func (r *claimStoreModelRun) doOperationalRefuse(op string) {
	r.t.Helper()
	// A refused turn that first stages a real update must still roll it back.
	variant := 1
	var target durableClaimRecord
	var next durableClaimRecord
	staged := false
	if r.model.admissionEnabledToken().Valid() {
		var candidates []durableClaimRecord
		for _, record := range r.operationalRecords() {
			if !claimStoreModelCanAdvanceOperational(record) {
				continue
			}
			keys := r.keysForRecord(record)
			if r.model.requireOperationalKeys(keys, true) != nil {
				continue
			}
			candidates = append(candidates, record)
		}
		if len(candidates) != 0 {
			target = candidates[r.rng.Intn(len(candidates))]
			if candidate, ok := r.f.nextOperationalRecord(r.t, target); ok {
				next, staged = candidate, true
			}
		}
	}
	if !staged {
		variant = 0
	}
	r.logf("%s variant=%d staged=%t", op, variant, staged)
	var stepErr error
	stepCalls := 0
	result := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
		op:      OperationalAssign,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			stepCalls++
			if staged {
				if _, err := writer.updateOperationalRow(r.ctx, target, next); err != nil {
					stepErr = err
					return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
				}
			}
			return operationalTurnResult{kind: OperationalRefused}
		},
	})
	if result.kind != OperationalRefused || result.reason != OperationalReasonNone {
		r.failf("%s: result kind=%d reason=%d, want refused/no reason", op, result.kind, result.reason)
	}
	if stepCalls != 1 {
		r.failf("%s: step calls=%d, want 1", op, stepCalls)
	}
	r.compareError(op+" staged step", stepErr, nil)
	if staged {
		r.stats.recordRefusal(op, "write before a refusal")
	} else {
		r.stats.recordRefusal(op, "refusal without a write")
	}
	if staged {
		r.verifyObserverClaim(op, target.claim)
	} else {
		r.verifyObserverClaim(op, r.f.claims[0][0])
	}
	if r.takeEnhanced(op + " refuse unstaged") {
		r.logf("%s unstaged refusal", op)
		unstagedCalls := 0
		unstaged := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
			op:      OperationalAssign,
			qualify: func() error { return nil },
			step: func(claimWriter) operationalTurnResult {
				unstagedCalls++
				return operationalTurnResult{kind: OperationalRefused}
			},
		})
		if unstaged.kind != OperationalRefused || unstaged.reason != OperationalReasonNone || unstagedCalls != 1 {
			r.failf("%s: unstaged refusal kind=%d reason=%d calls=%d",
				op, unstaged.kind, unstaged.reason, unstagedCalls)
		}
		r.stats.recordRefusal(op, "refusal without a write")
		r.verifyBothClaim(op+" unstaged", r.f.claims[0][0])
	}
	if r.takeEnhanced(op + " refuse staged insert") {
		keys, _ := r.ensureActiveKeys(op + " staged")
		r.ensureEnabledAdmission(op + " staged")
		claim, plan := r.anyAbsentClaim()
		candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys, byte(0x5c+r.opIndex))
		var insertErr error
		stagedCalls := 0
		r.logf("%s staged insert refusal claim=%v", op, claimStoreModelKeyOf(claim))
		stagedResult := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
			op:      OperationalAssign,
			qualify: func() error { return nil },
			step: func(writer claimWriter) operationalTurnResult {
				stagedCalls++
				written, err := writer.insertOperationalClaim(r.ctx, candidate)
				if err != nil {
					insertErr = err
					return operationalTurnResult{kind: OperationalRefused, reason: operationalStorageReason(r.ctx, err)}
				}
				_ = written
				return operationalTurnResult{kind: OperationalRefused}
			},
		})
		r.compareError(op+" staged insert", insertErr, nil)
		if stagedResult.kind != OperationalRefused || stagedResult.reason != OperationalReasonNone || stagedCalls != 1 {
			r.failf("%s: staged insert refusal kind=%d reason=%d calls=%d",
				op, stagedResult.kind, stagedResult.reason, stagedCalls)
		}
		r.stats.recordRefusal(op, "write before a refusal")
		r.verifyBothClaim(op+" staged insert", claim)
	}
}

func (r *claimStoreModelRun) doOperationalQualifyFail(op string) {
	r.t.Helper()
	underLock := r.rng.Intn(2) == 1
	qualifyCalls := 0
	stepCalls := 0
	refusal := errors.New("modeled qualification refusal")
	r.logf("%s underLock=%t", op, underLock)
	result := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
		op: OperationalEstablish,
		qualify: func() error {
			qualifyCalls++
			if underLock && qualifyCalls == 1 {
				return nil
			}
			return refusal
		},
		step: func(claimWriter) operationalTurnResult {
			stepCalls++
			return operationalTurnResult{kind: OperationalApplied, record: durableClaimRecord{}}
		},
	})
	wantCalls := 1
	if underLock {
		wantCalls = 2
	}
	if result.kind != OperationalRefused || result.reason != OperationalReasonNone ||
		stepCalls != 0 || qualifyCalls != wantCalls {
		r.failf("%s: kind=%d reason=%d stepCalls=%d qualifyCalls=%d, want refused/no reason/0/%d",
			op, result.kind, result.reason, stepCalls, qualifyCalls, wantCalls)
	}
	r.stats.recordRefusal(op, "qualification refused")
	r.verifyObserverClaim(op, r.f.claims[0][0])
}

func (r *claimStoreModelRun) randomClaim() (int, int, ClaimID) {
	caller := r.rng.Intn(3)
	key := r.rng.Intn(4)
	return caller, key, r.f.claims[caller][key]
}

func (r *claimStoreModelRun) doEstablishCreate(op string) {
	r.t.Helper()
	order := [][2]int{{1, 0}, {1, 3}, {1, 1}, {1, 2}, {2, 0}, {2, 1}, {2, 2}, {2, 3}, {0, 0}, {0, 1}, {0, 2}, {0, 3}}
	keys, pair := r.ensureActiveKeys(op)
	var claim ClaimID
	var plan BoundPlan
	if r.establishCreateClaim.Valid() {
		claim, plan = r.establishCreateClaim, r.establishCreatePlan
	} else {
		found := false
		for _, slot := range order {
			candidateClaim := r.f.claims[slot[0]][slot[1]]
			if _, ok := r.model.record(candidateClaim); ok {
				continue
			}
			claim, plan = candidateClaim, r.f.plans[slot[0]][slot[1]]
			found = true
			break
		}
		if !found {
			claim, plan = r.f.freshClaimID(r.t, "establish"), r.f.plans[0][0]
		}
		r.establishCreateClaim, r.establishCreatePlan = claim, plan
	}
	r.logf("%s claim=%v pair=%d", op, claimStoreModelKeyOf(claim), pair)
	candidate := r.f.syntheticRecordWithKeys(r.t, claim, plan, keys, byte(0x41+r.opIndex))
	wantRecord, created, wantErr := r.model.establish(claim, candidate)
	got, gotErr := r.handle.store.establishClaim(r.ctx, establishClaimCommand{record: candidate})
	r.compareError(op, gotErr, wantErr)
	if got.created != created {
		r.failf("%s: created=%t, model wants %t", op, got.created, created)
	}
	r.compareRecord(op, got.record, wantRecord, true)
	if wantErr == nil {
		r.stats.recordSuccess(op)
		if created {
			r.stats.recordRefusal(op, "new claim")
		} else {
			r.stats.recordRefusal(op, "stored claim")
		}
	} else {
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantErr))
	}
	r.verifyBothClaim(op, claim)
	repeated := r.f.syntheticRecordWithKeys(r.t, claim, plan, keys, byte(0x42+r.opIndex))
	wantRepeated, repeatedCreated, repeatedErr := r.model.establish(claim, repeated)
	gotRepeated, gotRepeatedErr := r.handle.store.establishClaim(r.ctx, establishClaimCommand{record: repeated})
	r.compareError(op+" repeated", gotRepeatedErr, repeatedErr)
	if gotRepeated.created != repeatedCreated || repeatedCreated {
		r.failf("%s repeated: created=%t, model wants %t", op, gotRepeated.created, repeatedCreated)
	}
	r.compareRecord(op+" repeated", gotRepeated.record, wantRepeated, true)
	r.stats.recordRefusal(op, "stored claim")
	r.verifyBothClaim(op+" repeated", claim)
}

func (r *claimStoreModelRun) doEstablishLoad(op string) {
	r.t.Helper()
	key := r.rng.Intn(4)
	claim := r.f.claims[0][key]
	r.logf("%s caller=0 key=%d", op, key)
	candidate := r.f.legacyRecord(r.t, 0, key)
	wantRecord, created, wantErr := r.model.establish(claim, candidate)
	got, gotErr := r.handle.store.establishClaim(r.ctx, establishClaimCommand{record: candidate})
	r.compareError(op, gotErr, wantErr)
	if got.created != created {
		r.failf("%s: created=%t, model wants %t", op, got.created, created)
	}
	r.compareRecord(op, got.record, wantRecord, true)
	if wantErr == nil {
		r.stats.recordSuccess(op)
		if created {
			r.stats.recordRefusal(op, "new claim")
		} else {
			r.stats.recordRefusal(op, "stored claim")
		}
	} else {
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantErr))
	}
	r.verifyObserverClaim(op, claim)
}

func (r *claimStoreModelRun) doLoad(op string, fresh bool) {
	r.t.Helper()
	key := op + " load"
	if fresh {
		key = op + " load fresh"
	}
	if r.takeEnhanced(key) {
		present, _ := r.existingClaim()
		r.doLoadClaim(op, present, fresh)
		absent, _ := r.anyAbsentClaim()
		r.doLoadClaim(op, absent, fresh)
		return
	}
	_, _, claim := r.randomClaim()
	r.doLoadClaim(op, claim, fresh)
}

func (r *claimStoreModelRun) doLoadClaim(op string, claim ClaimID, fresh bool) {
	r.t.Helper()
	r.logf("%s claim=%v fresh=%t", op, claimStoreModelKeyOf(claim), fresh)
	var want durableClaimRecord
	var wantErr error
	if fresh {
		want, wantErr = r.model.loadFresh(claim)
	} else {
		want, wantErr = r.model.load(claim)
	}
	var got durableClaimRecord
	var gotErr error
	if fresh {
		got, gotErr = r.handle.store.loadClaimFresh(r.ctx, loadClaimQuery{claim: claim})
	} else {
		got, gotErr = r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
	}
	found := wantErr == nil
	r.compareLoad(op, claim, got, gotErr, want, found)
	r.stats.recordError(op, wantErr)
	if fresh {
		r.verifyObserverClaimFresh(op, claim)
	} else {
		r.verifyObserverClaim(op, claim)
	}
}

func (r *claimStoreModelRun) doCASRight(op string) {
	r.t.Helper()
	key := r.rng.Intn(4)
	claim := r.f.claims[0][key]
	current, ok := r.model.record(claim)
	if !ok {
		r.failf("%s: seeded legacy claim missing from model", op)
	}
	next := r.f.nextLegacyRecord(r.t, current)
	r.logf("%s claim=%v revision=%d->%d", op, claimStoreModelKeyOf(claim), current.revision, next.revision)
	wantResult, wantErr := r.model.compareAndSwap(claim, current.revision, next)
	gotResult, gotErr := r.handle.store.compareAndSwapClaim(r.ctx, compareAndSwapClaimCommand{
		claim: claim, expectedRevision: current.revision, next: next,
	})
	r.compareError(op, gotErr, wantErr)
	if gotResult.applied != wantResult.applied || gotResult.found != wantResult.found {
		r.failf("%s: result applied=%t found=%t, model wants applied=%t found=%t",
			op, gotResult.applied, gotResult.found, wantResult.applied, wantResult.found)
	}
	r.compareRecord(op, gotResult.record, wantResult.record, true)
	r.stats.recordSuccess(op)
	r.verifyObserverClaim(op, claim)
}

func (r *claimStoreModelRun) doCASOld(op string) {
	r.t.Helper()
	var claim ClaimID
	var current durableClaimRecord
	found := false
	for key := 0; key < 4 && !found; key++ {
		record, ok := r.model.record(r.f.claims[0][key])
		if ok && record.revision >= initialClaimRevision+1 {
			claim, current, found = r.f.claims[0][key], record, true
		}
	}
	if !found {
		r.failf("%s: no legacy claim has an older revision", op)
	}
	expected := current.revision - 1
	next := current.clone()
	r.logf("%s claim=%v storedRevision=%d expectedRevision=%d", op, claimStoreModelKeyOf(claim), current.revision, expected)
	wantResult, wantErr := r.model.compareAndSwap(claim, expected, next)
	gotResult, gotErr := r.handle.store.compareAndSwapClaim(r.ctx, compareAndSwapClaimCommand{
		claim: claim, expectedRevision: expected, next: next,
	})
	r.compareError(op, gotErr, wantErr)
	if gotResult.applied != wantResult.applied || gotResult.found != wantResult.found {
		r.failf("%s: result applied=%t found=%t, model wants applied=%t found=%t",
			op, gotResult.applied, gotResult.found, wantResult.applied, wantResult.found)
	}
	r.compareRecord(op, gotResult.record, wantResult.record, true)
	r.stats.recordRefusal(op, "old revision")
	r.verifyObserverClaim(op, claim)
}

func (r *claimStoreModelRun) doCASMissing(op string) {
	r.t.Helper()
	var claim ClaimID
	absCaller, absKey := 0, 0
	found := false
	for c := 0; c < 3 && !found; c++ {
		for k := 0; k < 4 && !found; k++ {
			if _, ok := r.model.record(r.f.claims[c][k]); !ok {
				claim, found = r.f.claims[c][k], true
				absCaller, absKey = c, k
			}
		}
	}
	if !found {
		r.logf("%s no absent claim", op)
		return
	}
	base := r.f.legacyRecord(r.t, absCaller, absKey)
	next := r.f.nextLegacyRecord(r.t, base)
	r.logf("%s claim=%v expectedRevision=1", op, claimStoreModelKeyOf(claim))
	wantResult, wantErr := r.model.compareAndSwap(claim, initialClaimRevision, next)
	gotResult, gotErr := r.handle.store.compareAndSwapClaim(r.ctx, compareAndSwapClaimCommand{
		claim: claim, expectedRevision: initialClaimRevision, next: next,
	})
	r.compareError(op, gotErr, wantErr)
	if gotResult.applied != wantResult.applied || gotResult.found != wantResult.found {
		r.failf("%s: result applied=%t found=%t, model wants applied=%t found=%t",
			op, gotResult.applied, gotResult.found, wantResult.applied, wantResult.found)
	}
	if gotResult.record.claim.Valid() {
		r.failf("%s: absent CAS returned a record", op)
	}
	r.stats.recordRefusal(op, "claim not found")
	r.verifyObserverClaim(op, claim)
}

func (r *claimStoreModelRun) doCheckKeys(op string) {
	r.t.Helper()
	if r.takeEnhanced(op + " deterministic") {
		keys, _ := r.ensureActiveKeys(op)
		for _, activeOnly := range []bool{true, false} {
			want := r.model.checkOriginalReplayKeys(keys, activeOnly)
			got := r.handle.store.checkOriginalReplayKeys(r.ctx, keys, activeOnly)
			r.compareError(fmt.Sprintf("%s active activeOnly=%t", op, activeOnly), got, want)
			if want != nil {
				r.failf("%s: active keys model refusal = %v", op, want)
			}
			r.logf("%s active activeOnly=%t error=%s", op, activeOnly, claimStoreModelErrorName(got))
			r.verifyBothKeys(op+" active", keys, activeOnly)
		}
		r.stats.recordSuccess(op)
		missing := r.f.freshKeys(r.t, "check-keys-missing")
		for _, activeOnly := range []bool{true, false} {
			want := r.model.checkOriginalReplayKeys(missing, activeOnly)
			got := r.handle.store.checkOriginalReplayKeys(r.ctx, missing, activeOnly)
			if !errors.Is(want, errClaimStoreUnavailable) {
				r.failf("%s: missing keys model refusal = %v", op, want)
			}
			r.compareError(fmt.Sprintf("%s missing activeOnly=%t", op, activeOnly), got, want)
			r.logf("%s missing activeOnly=%t error=%s", op, activeOnly, claimStoreModelErrorName(got))
			r.verifyBothKeys(op+" missing", missing, activeOnly)
		}
		r.stats.recordRefusal(op, "keys")
		return
	}
	pair := r.rng.Intn(3)
	activeOnly := r.rng.Intn(2) == 0
	r.logf("%s pair=%d activeOnly=%t", op, pair, activeOnly)
	wantErr := r.model.checkOriginalReplayKeys(r.f.keys[pair], activeOnly)
	gotErr := r.handle.store.checkOriginalReplayKeys(r.ctx, r.f.keys[pair], activeOnly)
	r.compareError(fmt.Sprintf("%s pair %d", op, pair), gotErr, wantErr)
	if wantErr == nil {
		r.stats.recordSuccess(op)
	} else {
		r.stats.recordRefusal(op, "keys")
	}
	r.verifyObserverKeys(op, pair, activeOnly)
}

func (r *claimStoreModelRun) doTransitionKey(op string, keyID string, target int, pair int) {
	r.t.Helper()
	r.logf("%s keyID=%s target=%d", op, keyID, target)
	previous, known := r.model.keys[keyID]
	wantErr := r.model.transitionReplayKeyState(keyID, target)
	gotErr := r.handle.store.transitionReplayKeyState(r.ctx, keyID, target)
	r.compareError(op, gotErr, wantErr)
	if wantErr == nil {
		r.stats.recordSuccess(op)
	} else if !known {
		r.stats.recordRefusal(op, "missing key")
	} else if previous.state == replayKeyStateRetired && target == replayKeyStateRetired {
		r.stats.recordRefusal(op, "retired to retired")
	} else if previous.state == replayKeyStateRevoked && target == replayKeyStateRetired {
		r.stats.recordRefusal(op, "revoked to retired")
	} else if previous.state == replayKeyStateRevoked && target == replayKeyStateRevoked {
		r.stats.recordRefusal(op, "revoked to revoked")
	} else {
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantErr))
	}
	if pair >= 0 {
		r.verifyObserverKeys(op, pair, true)
		r.verifyObserverKeys(op, pair, false)
	}
}

func (r *claimStoreModelRun) doRandomTransitionKey(op string) {
	r.t.Helper()
	type transitionChoice struct {
		pair   int
		keyID  string
		target int
	}
	var choices []transitionChoice
	for pair := 0; pair < 3; pair++ {
		for _, keyID := range []string{r.f.keys[pair].bindingID, r.f.keys[pair].envelopeID} {
			state, known := r.model.keys[keyID]
			switch {
			case !known:
				choices = append(choices, transitionChoice{pair: pair, keyID: keyID, target: replayKeyStateRetired})
			case state.state == replayKeyStateActive:
				target := replayKeyStateRetired
				if r.rng.Intn(4) != 0 {
					target = replayKeyStateRevoked
				}
				choices = append(choices, transitionChoice{pair: pair, keyID: keyID, target: target})
			case state.state == replayKeyStateRetired:
				choices = append(choices, transitionChoice{pair: pair, keyID: keyID, target: replayKeyStateRevoked})
				for range 3 {
					choices = append(choices, transitionChoice{pair: pair, keyID: keyID, target: replayKeyStateRetired})
				}
			case state.state == replayKeyStateRevoked:
				for range 3 {
					choices = append(choices, transitionChoice{pair: pair, keyID: keyID, target: replayKeyStateRetired})
				}
			}
		}
	}
	choices = append(choices,
		transitionChoice{pair: -1, keyID: fmt.Sprintf("Missing-Key-%d-A", r.opIndex), target: replayKeyStateRetired},
		transitionChoice{pair: -1, keyID: fmt.Sprintf("Missing-Key-%d-B", r.opIndex), target: replayKeyStateRetired},
		transitionChoice{pair: -1, keyID: fmt.Sprintf("Missing-Key-%d-C", r.opIndex), target: replayKeyStateRetired},
		transitionChoice{pair: -1, keyID: fmt.Sprintf("Missing-Key-%d-D", r.opIndex), target: replayKeyStateRetired},
	)
	choice := choices[r.rng.Intn(len(choices))]
	r.doTransitionKey(op, choice.keyID, choice.target, choice.pair)
	if r.takeEnhanced(op + " transition deterministic") {
		r.doTransitionKeyDeterministic(op)
	}
}

func (r *claimStoreModelRun) doTransitionKeyDeterministic(op string) {
	r.t.Helper()
	keys, pair := r.ensureActiveKeys(op)
	r.doTransitionKey(op, keys.bindingID, replayKeyStateRetired, pair)
	r.doTransitionKey(op, keys.bindingID, replayKeyStateRetired, pair)
	r.doTransitionKey(op, keys.bindingID, replayKeyStateRevoked, pair)
	r.doTransitionKey(op, keys.bindingID, replayKeyStateRetired, pair)
	r.doTransitionKey(op, keys.bindingID, replayKeyStateRevoked, pair)
	r.doTransitionKey(op, fmt.Sprintf("Missing-Key-%d-Deterministic", r.opIndex), replayKeyStateRetired, -1)
}

func (r *claimStoreModelRun) doTransitionKeyOfKind(op string, binding bool, target int) {
	r.t.Helper()
	var usable []int
	var fallback []int
	for pair := 0; pair < 3; pair++ {
		keyID := r.f.keys[pair].envelopeID
		if binding {
			keyID = r.f.keys[pair].bindingID
		}
		state, known := r.model.keys[keyID]
		if !known {
			fallback = append(fallback, pair)
			continue
		}
		if state.state == replayKeyStateActive ||
			(state.state == replayKeyStateRetired && target == replayKeyStateRevoked) {
			usable = append(usable, pair)
		}
	}
	pair := -1
	if len(usable) != 0 {
		pair = usable[r.rng.Intn(len(usable))]
	} else if len(fallback) != 0 {
		pair = fallback[r.rng.Intn(len(fallback))]
	} else {
		r.doTransitionKey(op, fmt.Sprintf("Missing-Key-%d", r.opIndex), target, -1)
		return
	}
	keyID := r.f.keys[pair].envelopeID
	if binding {
		keyID = r.f.keys[pair].bindingID
	}
	r.doTransitionKey(op, keyID, target, pair)
}

func (r *claimStoreModelRun) doReserveRandom(op string) {
	r.t.Helper()
	digest := claimStoreModelDigest(byte(0x20 + r.opIndex))
	if r.takeEnhanced(op + " reserve deterministic") {
		keys, pair := r.ensureActiveKeys(op)
		if wantErr := r.reserveKeysWithObservation(op+" success", pair, keys, digest, true); wantErr != nil {
			r.failf("%s: deterministic success refused: %v", op, wantErr)
		}
		r.stats.recordSuccess(op)
		alt := r.f.freshKeys(r.t, "reserve-wrong-purpose")
		wrongPurpose, err := NewPrivateReplayKeys(keys.envelopeID, keys.envelope[:],
			alt.envelopeID, alt.envelope[:])
		if err != nil {
			r.failf("%s: wrong purpose keys: %v", op, err)
		}
		r.logf("%s keys refusal", op)
		wantID, wantErr := r.model.reserveReplaySealUse(-1, wrongPurpose, digest, false)
		permit, gotErr := r.handle.store.reserveReplaySealUse(r.ctx, wrongPurpose, digest, false)
		if wantID >= 0 || !errors.Is(wantErr, errClaimStoreUnavailable) {
			r.failf("%s: model keys refusal id=%d err=%v", op, wantID, wantErr)
		}
		r.compareError(op+" keys", gotErr, wantErr)
		if permit != nil {
			r.failf("%s: keys refusal returned a permit", op)
		}
		r.logf("%s keys refusal error=%s", op, claimStoreModelErrorName(gotErr))
		r.stats.recordRefusal(op, "keys")
		r.verifyBothKeys(op+" keys", wrongPurpose, true)
		r.logf("%s invalid keys", op)
		wantInvalidID, wantInvalidErr := r.model.reserveReplaySealUse(pair, PrivateReplayKeys{}, digest, false)
		invalidPermit, gotInvalidErr := r.handle.store.reserveReplaySealUse(r.ctx, PrivateReplayKeys{}, digest, false)
		r.compareError(op+" invalid keys", gotInvalidErr, wantInvalidErr)
		if wantInvalidID >= 0 || invalidPermit != nil {
			r.failf("%s: invalid key reservation returned a permit", op)
		}
		r.logf("%s invalid keys error=%s", op, claimStoreModelErrorName(gotInvalidErr))
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantInvalidErr))
		r.verifyBothKeys(op+" invalid keys", PrivateReplayKeys{}, true)
		return
	}
	pair := r.pairForReservation()
	if refused, ok := r.pairForRefusedReservation(); ok && r.rng.Intn(3) != 0 {
		pair = refused
	} else if r.rng.Intn(3) == 0 {
		pair = r.rng.Intn(3)
	}
	isolated := r.rng.Intn(6) == 0
	r.doReserve(op, pair, digest, isolated)
}

func (r *claimStoreModelRun) pairForRefusedReservation() (int, bool) {
	for pair := 0; pair < 3; pair++ {
		keys := r.f.keys[pair]
		for _, key := range []struct {
			id      string
			purpose int
			fp      [32]byte
		}{
			{keys.bindingID, replayKeyPurposeBinding, keys.bindingFP},
			{keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP},
		} {
			if known, exists := r.model.keys[key.id]; exists &&
				(known.purpose != key.purpose || known.fingerprint != key.fp || known.state != replayKeyStateActive) {
				return pair, true
			}
		}
	}
	return 0, false
}

func (r *claimStoreModelRun) pairForReservation() int {
	var capable []int
	for pair := 0; pair < 3; pair++ {
		keys := r.f.keys[pair]
		ok := true
		for _, key := range []struct {
			id      string
			purpose int
			fp      [32]byte
		}{
			{keys.bindingID, replayKeyPurposeBinding, keys.bindingFP},
			{keys.envelopeID, replayKeyPurposeEnvelope, keys.envelopeFP},
		} {
			if known, exists := r.model.keys[key.id]; exists &&
				(known.purpose != key.purpose || known.fingerprint != key.fp || known.state != replayKeyStateActive) {
				ok = false
			}
		}
		if ok {
			capable = append(capable, pair)
		}
	}
	if len(capable) == 0 {
		return r.rng.Intn(3)
	}
	return capable[r.rng.Intn(len(capable))]
}

func (r *claimStoreModelRun) doConsume(op string) {
	r.t.Helper()
	permitID := -1
	pair := r.rng.Intn(3)
	digest := claimStoreModelDigest(byte(0x60 + r.opIndex))
	var invalid []int
	for id := 0; id < r.model.nextPermit; id++ {
		permit, ok := r.model.permits[id]
		if ok && (permit.burned || permit.issuer != r.model.generation) {
			invalid = append(invalid, id)
		}
	}
	if len(invalid) != 0 {
		permitID = invalid[r.rng.Intn(len(invalid))]
		pair = r.model.permits[permitID].keys
		digest = r.model.permits[permitID].digest
	}
	r.logf("%s permit=%d pair=%d", op, permitID, pair)
	keys := r.f.keys[0]
	if permitID < 0 && pair >= 0 {
		keys = r.f.keys[pair]
	}
	if permitID >= 0 {
		keys = r.permitKeys[permitID]
	}
	wantErr := r.model.consumeReplaySealPermit(permitID, keys, digest)
	var permit *privateSealPermit
	if permitID >= 0 {
		permit = r.permits[permitID]
	}
	gotErr := r.handle.store.consumeReplaySealPermit(r.ctx, keys, digest, permit)
	r.compareError(op, gotErr, wantErr)
	r.stats.recordError(op, wantErr)
	r.verifyObserverKeysForKeys(op, keys, true)
}

func (r *claimStoreModelRun) doConsumeUnused(op string) {
	r.t.Helper()
	enhanced := r.takeEnhanced(op + " consume unused extra")
	var activeUnused []int
	for id := 0; id < r.model.nextPermit; id++ {
		permit, ok := r.model.permits[id]
		if ok && !permit.burned && permit.issuer == r.model.generation {
			if r.model.requireOperationalKeys(r.permitKeys[id], true) == nil {
				activeUnused = append(activeUnused, id)
			}
		}
	}
	if len(activeUnused) == 0 {
		if !enhanced {
			return
		}
		keys := r.f.freshKeys(r.t, "consume-unused")
		digest := claimStoreModelDigest(byte(0x39 + r.opIndex%0x20))
		if wantErr := r.reserveKeysWithObservation(op+" setup", -1, keys, digest, true); wantErr != nil {
			r.failf("%s: setup permit refused: %v", op, wantErr)
		}
		activeUnused = append(activeUnused, r.model.nextPermit-1)
	}
	permitID := activeUnused[r.rng.Intn(len(activeUnused))]
	digest := r.model.permits[permitID].digest
	keys := r.permitKeys[permitID]
	r.logf("%s permit=%d", op, permitID)
	wantErr := r.model.consumeReplaySealPermit(permitID, keys, digest)
	permit := r.permits[permitID]
	gotErr := r.handle.store.consumeReplaySealPermit(r.ctx, keys, digest, permit)
	r.compareError(op+" success", gotErr, wantErr)
	r.logf("%s success error=%s", op, claimStoreModelErrorName(gotErr))
	r.stats.recordError(op, wantErr)
	r.verifyBothKeys(op, keys, true)
	if !enhanced {
		return
	}
	noneKeys := r.f.keys[0]
	noneDigest := claimStoreModelDigest(byte(0x61 + r.opIndex))
	r.logf("%s missing permit refusal", op)
	wantNone := r.model.consumeReplaySealPermit(-1, noneKeys, noneDigest)
	gotNone := r.handle.store.consumeReplaySealPermit(r.ctx, noneKeys, noneDigest, nil)
	r.compareError(op+" missing permit", gotNone, wantNone)
	r.logf("%s missing permit error=%s", op, claimStoreModelErrorName(gotNone))
	r.stats.recordError(op, wantNone)
	r.verifyBothKeys(op+" missing permit", noneKeys, true)
}

func (r *claimStoreModelRun) doConsumeTwice(op string) {
	r.t.Helper()
	pair := r.pairForReservation()
	keys := r.f.keys[pair]
	find := func() int {
		for id := 0; id < r.model.nextPermit; id++ {
			permit, ok := r.model.permits[id]
			if ok && permit.keys == pair && permit.issuer == r.model.generation && !permit.burned {
				return id
			}
		}
		return -1
	}
	permitID := find()
	if permitID < 0 {
		wantErr := r.reserveWithObservation(op+" reserve", pair, claimStoreModelDigest(byte(0xe0+r.opIndex)), true)
		if wantErr != nil {
			r.stats.recordRefusal(op, claimStoreModelErrorName(wantErr))
			return
		}
		permitID = find()
	}
	if permitID < 0 {
		r.failf("%s: no usable permit for pair %d", op, pair)
	}
	digest := r.model.permits[permitID].digest
	permit := r.permits[permitID]
	r.logf("%s permit=%d first", op, permitID)
	wantFirst := r.model.consumeReplaySealPermit(permitID, keys, digest)
	gotFirst := r.handle.store.consumeReplaySealPermit(r.ctx, keys, digest, permit)
	r.compareError(op+" first", gotFirst, wantFirst)
	if wantFirst == nil {
		r.stats.recordSuccess(op)
	} else {
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantFirst))
	}
	r.logf("%s permit=%d second", op, permitID)
	wantSecond := r.model.consumeReplaySealPermit(permitID, keys, digest)
	gotSecond := r.handle.store.consumeReplaySealPermit(r.ctx, keys, digest, permit)
	r.compareError(op+" second", gotSecond, wantSecond)
	if wantSecond == nil {
		r.stats.recordSuccess(op)
	} else {
		r.stats.recordRefusal(op, claimStoreModelErrorName(wantSecond))
	}
	r.verifyObserverKeysForKeys(op, keys, true)
}

func (r *claimStoreModelRun) doAdmissionHint(op string) {
	r.t.Helper()
	r.logf("%s", op)
	wantToken, wantOK := r.model.operationalAdmissionHint(false)
	gotToken, gotOK := r.handle.store.operationalAdmissionHint(r.ctx)
	if gotOK != wantOK || gotToken != wantToken {
		r.failf("%s: hint valid=%t ok=%t, model valid=%t ok=%t",
			op, gotToken.Valid(), gotOK, wantToken.Valid(), wantOK)
	}
	if wantOK {
		r.stats.recordSuccess(op)
	} else {
		r.stats.recordRefusal(op, "operational admission hint unavailable")
	}
	r.verifyObserverHint(op)
}

func (r *claimStoreModelRun) doExpiryKeysUsable(op string) {
	r.t.Helper()
	if r.takeEnhanced(op + " deterministic") {
		keys, _ := r.ensureActiveKeys(op)
		r.expiryKeysUsableCase(op+" active", keys)
		missing := r.f.freshKeys(r.t, "expiry-keys-missing")
		r.expiryKeysUsableCase(op+" missing", missing)
		return
	}
	pair := r.rng.Intn(3)
	r.expiryKeysUsableCase(op+fmt.Sprintf(" pair=%d", pair), r.f.keys[pair])
}

func (r *claimStoreModelRun) expiryKeysUsableCase(op string, keys PrivateReplayKeys) {
	r.t.Helper()
	r.logf("%s", op)
	want, wantErr := r.model.operationalExpiryKeysUsable(keys)
	got, gotErr := r.handle.store.operationalExpiryKeysUsable(r.ctx, keys)
	r.compareError(op, gotErr, wantErr)
	if got != want {
		r.failf("%s: usable=%t, model wants %t", op, got, want)
	}
	r.logf("%s usable=%t error=%s", op, got, claimStoreModelErrorName(gotErr))
	gotObserver, observerErr := r.observer.store.operationalExpiryKeysUsable(r.ctx, keys)
	r.compareError(op+" observer", observerErr, wantErr)
	if gotObserver != want {
		r.failf("%s observer: usable=%t, model wants %t", op, gotObserver, want)
	}
	switch {
	case wantErr != nil:
		r.stats.recordRefusal(modelOpExpiryKeysUsable, "keys")
	case want:
		r.stats.recordSuccess(modelOpExpiryKeysUsable)
	default:
		r.stats.recordRefusal(modelOpExpiryKeysUsable, "keys")
	}
}

func (r *claimStoreModelRun) doExpiryScan(op string, mode string) {
	r.t.Helper()
	var active []claimStoreModelExpiryItem
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			record, ok := r.model.record(r.f.claims[c][k])
			if ok && claimStoreModelActiveOperational(record) {
				active = append(active, claimStoreModelExpiryItem{claim: record.claim.clone(), updatedAt: record.updatedAt})
			}
		}
	}
	var target claimStoreModelExpiryItem
	hasTarget := len(active) != 0
	cutoff := time.Unix(0, 0).UTC()
	filterPair := r.rng.Intn(3)
	usable := true
	if hasTarget {
		target = active[r.rng.Intn(len(active))]
		switch mode {
		case "before":
			cutoff = target.updatedAt.Add(-time.Second)
		case "at":
			cutoff = target.updatedAt
		case "after":
			cutoff = target.updatedAt.Add(time.Second)
		default:
			switch r.rng.Intn(3) {
			case 0:
				cutoff = target.updatedAt.Add(-time.Second)
			case 1:
				cutoff = target.updatedAt
			default:
				cutoff = target.updatedAt.Add(time.Second)
			}
		}
		if record, ok := r.model.record(target.claim); ok {
			filterPair = claimStoreModelKeyPairForRecord(r.f, record)
		}
		if mode == "random" && r.rng.Intn(3) == 0 {
			filterPair = r.rng.Intn(3)
			usable = r.rng.Intn(2) == 0
		}
	}
	keys := r.f.keys[filterPair]
	limit := 1 + r.rng.Intn(3)
	if hasTarget {
		r.logf("%s mode=%s target=%v cutoff=%d filterPair=%d usable=%t limit=%d",
			op, mode, claimStoreModelKeyOf(target.claim), cutoff.UnixNano(), filterPair, usable, limit)
	} else {
		r.logf("%s mode=%s target=none cutoff=%d filterPair=%d usable=%t limit=%d",
			op, mode, cutoff.UnixNano(), filterPair, usable, limit)
	}
	filter := operationalExpiryKeyFilter{usable: usable, keys: keys}
	wantCount, wantCountErr := r.model.operationalExpiryUnverifiable(cutoff, keys, usable)
	gotCount, gotCountErr := r.handle.store.operationalExpiryUnverifiable(r.ctx, cutoff, filter)
	r.compareError(op+" unverifiable", gotCountErr, wantCountErr)
	if gotCount != wantCount {
		r.failf("%s unverifiable count=%d, model wants %d", op, gotCount, wantCount)
	}
	full, wantErr := r.model.operationalExpiryCandidates(cutoff, time.Time{}, false, keys, usable, 1024)
	if wantErr != nil {
		r.failf("%s: model candidates failed: %v", op, wantErr)
	}
	after := operationalExpiryPosition{}
	afterSet := false
	offset := 0
	var last operationalExpiryPosition
	for pageIndex := 0; pageIndex < 16; pageIndex++ {
		page, gotErr := r.handle.store.operationalExpiryCandidates(r.ctx, cutoff, after, filter, limit)
		r.compareError(fmt.Sprintf("%s candidates page %d", op, pageIndex), gotErr, nil)
		wantLen := len(full) - offset
		if wantLen > limit {
			wantLen = limit
		}
		if len(page) != wantLen {
			r.failf("%s candidates page %d: got %d rows, model wants %d", op, pageIndex, len(page), wantLen)
		}
		for i, row := range page {
			want := full[offset+i]
			if !row.claim.Equal(want.claim) {
				r.failf("%s candidates page %d row %d: claim=%v, model wants %v",
					op, pageIndex, i, claimStoreModelKeyOf(row.claim), claimStoreModelKeyOf(want.claim))
			}
			if row.position.updatedAt != want.updatedAt.UnixNano() {
				r.failf("%s candidates page %d row %d: updatedAt=%d, model wants %d",
					op, pageIndex, i, row.position.updatedAt, want.updatedAt.UnixNano())
			}
			if row.position.rowid <= 0 {
				r.failf("%s candidates page %d row %d: nonpositive position rowid=%d", op, pageIndex, i, row.position.rowid)
			}
			if afterSet && (row.position.updatedAt < after.updatedAt ||
				row.position.updatedAt == after.updatedAt && row.position.rowid <= after.rowid) {
				r.failf("%s candidates page %d row %d: position not strictly after cursor", op, pageIndex, i)
			}
			if pageIndex > 0 || i > 0 {
				if row.position.updatedAt < last.updatedAt ||
					row.position.updatedAt == last.updatedAt && row.position.rowid <= last.rowid {
					r.failf("%s candidates page %d row %d: positions not increasing", op, pageIndex, i)
				}
			}
			last = row.position
		}
		offset += len(page)
		if len(page) < limit {
			break
		}
		after, afterSet = last, true
	}
	if offset != len(full) {
		r.failf("%s candidates: read %d rows, model has %d", op, offset, len(full))
	}
	if wantCountErr != nil || wantErr != nil {
		expected := wantCountErr
		if expected == nil {
			expected = wantErr
		}
		r.stats.recordRefusal(op, claimStoreModelErrorName(expected))
	} else {
		r.stats.recordSuccess(op)
	}
	if hasTarget {
		r.verifyObserverClaim(op, target.claim)
	}
}

func (r *claimStoreModelRun) doContextEnded(op string) {
	r.t.Helper()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if !r.takeEnhanced(op + " variants") {
		_, _, claim := r.randomClaim()
		r.logf("%s variant=load claim=%v", op, claimStoreModelKeyOf(claim))
		got, gotErr := r.handle.store.loadClaim(canceled, loadClaimQuery{claim: claim})
		r.compareError(op+" load", gotErr, errClaimStoreUnavailable)
		r.compareRecord(op+" load", got, durableClaimRecord{}, false)
		r.stats.recordRefusal(op, claimStoreModelErrorName(errClaimStoreUnavailable))
		r.verifyBothClaim(op+" load", claim)
		return
	}
	_, _, claim := r.randomClaim()
	r.logf("%s variant=load claim=%v", op, claimStoreModelKeyOf(claim))
	got, gotErr := r.handle.store.loadClaim(canceled, loadClaimQuery{claim: claim})
	r.compareError(op+" load", gotErr, errClaimStoreUnavailable)
	r.compareRecord(op+" load", got, durableClaimRecord{}, false)
	r.stats.recordRefusal(op, claimStoreModelErrorName(errClaimStoreUnavailable))
	r.verifyBothClaim(op+" load", claim)
	pair := r.rng.Intn(3)
	for _, activeOnly := range []bool{true, false} {
		r.logf("%s variant=keys pair=%d activeOnly=%t", op, pair, activeOnly)
		gotErr := r.handle.store.checkOriginalReplayKeys(canceled, r.f.keys[pair], activeOnly)
		r.compareError(fmt.Sprintf("%s keys activeOnly=%t", op, activeOnly), gotErr, errClaimStoreUnavailable)
		r.logf("%s keys activeOnly=%t error=%s", op, activeOnly, claimStoreModelErrorName(gotErr))
	}
	r.stats.recordRefusal(op, claimStoreModelErrorName(errClaimStoreUnavailable))
	r.verifyBothKeys(op+" keys", r.f.keys[pair], true)
	r.logf("%s variant=hint", op)
	token, ok := r.handle.store.operationalAdmissionHint(canceled)
	if ok || token.Valid() {
		r.failf("%s: canceled hint valid=%t ok=%t, want invalid/false", op, token.Valid(), ok)
	}
	r.stats.recordRefusal(op, "operational admission hint unavailable")
	r.verifyBothHint(op + " hint")
}

func (r *claimStoreModelRun) doCloseReopen(op string) {
	r.t.Helper()
	r.restartPrimary(op)
	r.verifyOldPermitAfterReopen(op)
	_, _, claim := r.randomClaim()
	want, found := r.model.record(claim)
	got, gotErr := r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
	r.compareLoad(op+" reopened primary", claim, got, gotErr, want, found)
	r.stats.recordSuccess(op)
	r.verifyObserverClaim(op, claim)
	r.verifyObserverHint(op)
}

func (r *claimStoreModelRun) verifyOldPermitAfterReopen(op string) {
	r.t.Helper()
	for permitID := 0; permitID < r.model.nextPermit; permitID++ {
		permit, ok := r.model.permits[permitID]
		if !ok {
			continue
		}
		keys := r.permitKeys[permitID]
		if r.model.requireOperationalKeys(keys, true) != nil {
			continue
		}
		r.logf("%s old-permit=%d pair=%d", op, permitID, permit.keys)
		wantErr := r.model.consumeReplaySealPermit(permitID, keys, permit.digest)
		gotErr := r.handle.store.consumeReplaySealPermit(r.ctx, keys, permit.digest, r.permits[permitID])
		r.compareError(op+" old permit", gotErr, wantErr)
		r.stats.recordRefusal(modelOpConsume, claimStoreModelErrorName(wantErr))
		return
	}
}

func (r *claimStoreModelRun) doFaultCommit(op string, fault PrivateReplayClaimCommitFault, seed byte) {
	r.t.Helper()
	if r.faultArmed {
		r.failf("%s: a fault is already installed in the model", op)
	}
	var claim ClaimID
	var candidate durableClaimRecord
	activePairs := r.activeKeyPairs()
	var keys PrivateReplayKeys
	if len(activePairs) != 0 {
		keys = r.f.keys[activePairs[r.rng.Intn(len(activePairs))]]
	} else {
		keys, _ = r.ensureActiveKeys(op + " fault")
	}
	absentFound := false
	var absentPlan BoundPlan
	for c := 1; c < 3 && !absentFound; c++ {
		for k := 0; k < 4 && !absentFound; k++ {
			target := r.f.claims[c][k]
			if _, ok := r.model.record(target); ok {
				continue
			}
			claim, absentFound = target, true
			absentPlan = r.f.plans[c][k]
		}
	}
	if !absentFound {
		claim = r.f.claims[0][0]
		candidate = r.f.legacyRecord(r.t, 0, 0)
	} else {
		candidate = r.f.syntheticRecordWithKeys(r.t, claim, absentPlan, keys, seed)
	}
	beforeModel := r.model.clone()
	afterModel := beforeModel.clone()
	wantRecord, created, wantErr := afterModel.establish(claim, candidate)
	if wantErr != nil {
		r.failf("%s: model could not prepare the fault alternative: created=%t err=%v", op, created, wantErr)
	}
	r.logf("%s fault=%d claim=%v", op, fault, claimStoreModelKeyOf(claim))
	if err := r.handle.store.injectClaimCommitFaultForTesting(fault); err != nil {
		r.failf("%s: install fault: %v", op, err)
	}
	r.faultArmed = true
	got, gotErr := r.handle.store.establishClaim(r.ctx, establishClaimCommand{record: candidate})
	r.compareError(op+" trigger", gotErr, errClaimStoreCommitUnknown)
	if got.created || got.record.claim.Valid() {
		r.failf("%s: unknown commit returned a record: created=%t valid=%t", op, got.created, got.record.claim.Valid())
	}
	cause := "fault on a stored claim"
	if absentFound {
		cause = "fault on a new claim"
	}
	r.stats.recordRefusal(op, cause)
	r.logf("%s resolve-unknown load", op)
	loaded, loadErr := r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
	beforeRecord, beforePresent := beforeModel.record(claim)
	matchesBefore := false
	if beforePresent {
		matchesBefore = loadErr == nil && loaded.equal(beforeRecord)
	} else {
		matchesBefore = claimStoreModelErrMatches(loadErr, errClaimStoreNotFound) && !loaded.claim.Valid()
	}
	matchesAfter := loadErr == nil && loaded.equal(wantRecord)
	if matchesBefore && matchesAfter {
		beforeRecord, _ := beforeModel.record(claim)
		afterRecord, _ := afterModel.record(claim)
		if !beforeRecord.equal(afterRecord) {
			r.failf("%s: load after unknown commit matched two different possibilities", op)
		}
		matchesAfter = false
	}
	if matchesBefore == matchesAfter {
		r.failf("%s: load after unknown commit matched before=%t after=%t (err=%s)",
			op, matchesBefore, matchesAfter, claimStoreModelErrorName(loadErr))
	}
	if matchesBefore {
		r.model = beforeModel
		r.logf("%s resolved=absent", op)
	} else {
		r.model = afterModel
		r.logf("%s resolved=present", op)
	}
	r.verifyObserverClaim(op+" resolve", claim)
	r.restartPrimary(op + " clear-fault")
	chosen, chosenPresent := r.model.record(claim)
	gotAfter, gotAfterErr := r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
	r.compareLoad(op+" reopened", claim, gotAfter, gotAfterErr, chosen, chosenPresent)
	r.verifyObserverClaim(op+" reopened", claim)
}

func (r *claimStoreModelRun) existingClaim() (ClaimID, BoundPlan) {
	r.t.Helper()
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			claim := r.f.claims[c][k]
			if _, ok := r.model.record(claim); ok {
				return claim, r.f.plans[c][k]
			}
		}
	}
	r.failf("model has no present claim")
	return ClaimID{}, BoundPlan{}
}

func (r *claimStoreModelRun) freeOperationalClaim() (ClaimID, BoundPlan, bool) {
	r.t.Helper()
	if r.model.operationalCount() >= 4 {
		return ClaimID{}, BoundPlan{}, false
	}
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			claim := r.f.claims[c][k]
			if _, ok := r.model.record(claim); !ok {
				return claim, r.f.plans[c][k], true
			}
		}
	}
	return r.f.freshClaimID(r.t, "slot"), r.f.plans[0][0], true
}

func (r *claimStoreModelRun) anyAbsentClaim() (ClaimID, BoundPlan) {
	r.t.Helper()
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			claim := r.f.claims[c][k]
			if _, ok := r.model.record(claim); !ok {
				return claim, r.f.plans[c][k]
			}
		}
	}
	return r.f.freshClaimID(r.t, "absent"), r.f.plans[0][0]
}

func (r *claimStoreModelRun) firstOperational(pred func(durableClaimRecord) bool) (durableClaimRecord, bool) {
	r.t.Helper()
	for _, record := range r.operationalRecords() {
		if pred(record) {
			return record, true
		}
	}
	return durableClaimRecord{}, false
}

func (r *claimStoreModelRun) keysForRecord(record durableClaimRecord) PrivateReplayKeys {
	r.t.Helper()
	for _, keys := range r.f.allKeys {
		if claimStoreModelReplayMatches(record, keys) {
			return keys
		}
	}
	return r.f.keys[claimStoreModelKeyPairForRecord(r.f, record)]
}

func (r *claimStoreModelRun) ensureActiveOperationalRecord(op string, canAdvance bool) bool {
	r.t.Helper()
	if _, ok := r.firstOperational(func(record durableClaimRecord) bool {
		recordKeys := r.keysForRecord(record)
		return record.retention.state == durableRetentionActive &&
			(!canAdvance || claimStoreModelCanAdvanceOperational(record)) &&
			r.model.requireOperationalKeys(recordKeys, true) == nil
	}); ok {
		return true
	}
	claim, plan, free := r.freeOperationalClaim()
	if !free {
		return false
	}
	keys, _ := r.ensureActiveKeys(op)
	token := r.ensureEnabledAdmission(op)
	candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys, byte(0x67+r.opIndex%0x10))
	pred := r.model.predictOperationalInsertTurn(claim, candidate, keys, token)
	result, stepErr := r.runInsertTurn(candidate, keys, token, OperationalEstablish)
	r.compareTurnPrediction(op+" ensure record", pred, result, stepErr)
	if !pred.inserted {
		return false
	}
	written := result.record
	expected := candidate.clone()
	expected.progressRowID = written.progressRowID
	if !written.equal(expected) {
		r.failf("%s: ensured record differs from candidate: rowid=%d", op, written.progressRowID)
	}
	r.model.claims[claimStoreModelKeyOf(claim)] = written.clone()
	r.verifyBothClaim(op+" ensured record", claim)
	return true
}

// doReserveLimit follows store.go: "reserveReplaySealUse atomically ensures the
// binding and envelope keys in keys are registered and active, enforces the
// per-key and aggregate seal-use reservation bounds and commits one increment
// of the envelope key's grant count." and "Only a known successful commit
// returns a one-use permit bound to this store value." A discarded or
// commit-unknown reservation counts as those sentences say.
func (r *claimStoreModelRun) doReserveLimit(op string) {
	r.t.Helper()
	keys := r.f.freshKeys(r.t, "limit")
	r.logf("%s start aggregate=%d", op, r.model.aggregate)
	if r.model.aggregate <= replayFixtureGrantLimit-3 {
		digest := claimStoreModelDigest(byte(0xc1 + r.opIndex%0x20))
		if err := r.reserveKeysWithObservation(op+" register", -1, keys, digest, false); err != nil {
			r.failf("%s: register limit keys: %v", op, err)
		}
		store := sqliteStoreOf(r.handle.store)
		previousCommit := store.sealGrantCommit
		discardCtx, discardCancel := context.WithCancel(r.ctx)
		store.sealGrantCommit = func(callCtx context.Context, conn *sql.Conn) error {
			discardCancel()
			return commit(callCtx, conn)
		}
		wantDiscard := r.model.reserveReplaySealUseDiscarded(keys, false)
		discardPermit, discardErr := r.handle.store.reserveReplaySealUse(discardCtx, keys,
			claimStoreModelDigest(byte(0xd1+r.opIndex%0x20)), false)
		discardCancel()
		store.sealGrantCommit = previousCommit
		r.compareError(op+" discarded reservation", discardErr, wantDiscard)
		if discardPermit != nil {
			r.failf("%s: discarded reservation returned a permit", op)
		}
		r.logf("%s discarded reservation error=%s", op, claimStoreModelErrorName(discardErr))
		r.stats.recordRefusal(op, "discarded reservation")
		r.verifyBothKeys(op+" discarded", keys, true)

		store.sealGrantCommit = func(callCtx context.Context, conn *sql.Conn) error {
			if err := commit(callCtx, conn); err != nil {
				return err
			}
			return errClaimStoreCommitUnknown
		}
		wantUnknown := r.model.reserveReplaySealUseUnknownCommitted(keys, false)
		unknownPermit, unknownErr := r.handle.store.reserveReplaySealUse(r.ctx, keys,
			claimStoreModelDigest(byte(0xe1+r.opIndex%0x20)), false)
		store.sealGrantCommit = previousCommit
		r.compareError(op+" unknown committed reservation", unknownErr, wantUnknown)
		if unknownPermit != nil {
			r.failf("%s: unknown committed reservation returned a permit", op)
		}
		r.logf("%s unknown committed reservation error=%s", op, claimStoreModelErrorName(unknownErr))
		r.stats.recordRefusal(op, "unknown committed reservation")
		r.verifyBothKeys(op+" unknown committed", keys, true)
	}
	digest := claimStoreModelDigest(byte(0x91 + r.opIndex%0x20))
	for r.model.aggregate < replayFixtureGrantLimit {
		before := r.model.aggregate
		if err := r.reserveKeysWithObservation(op+" fill", -1, keys, digest, false); err != nil {
			r.failf("%s: fill grant at aggregate %d: %v", op, before, err)
		}
		if before+1 == replayFixtureGrantLimit {
			r.logf("%s last grant allowed aggregate=%d", op, r.model.aggregate)
			r.stats.recordOutcome(op, "last grant allowed")
		}
	}
	wantID, wantErr := r.model.reserveReplaySealUse(-1, keys, digest, false)
	permit, gotErr := r.handle.store.reserveReplaySealUse(r.ctx, keys, digest, false)
	r.compareError(op+" limit refusal", gotErr, wantErr)
	if wantID >= 0 || permit != nil {
		r.failf("%s: limit refusal returned a permit", op)
	}
	r.logf("%s limit refusal error=%s", op, claimStoreModelErrorName(gotErr))
	r.stats.recordRefusal(op, "limit refused")
	r.verifyBothKeys(op+" limit", keys, true)
}

// doConsumeMismatch follows store.go: "consumeReplaySealPermit burns the
// process-local permit before checking the active original keys, so a
// foreign-store permit, a mismatched permit or a failed key check never
// restores it. A permit issued by a different store value is refused and
// remains burned." It checks another key pair and another frozen digest, then
// reuses the same permit with the right values.
func (r *claimStoreModelRun) doConsumeMismatch(op string) {
	r.t.Helper()
	caseRun := func(label string, keyMismatch bool) {
		permitID, keys, digest := r.unusedActivePermit(op)
		permit := r.permits[permitID]
		wrongKeys := keys
		wrongDigest := digest
		if keyMismatch {
			wrongKeys = r.registeredActiveKeys(op + " other keys")
		} else {
			wrongDigest[0] ^= 0x01
		}
		r.logf("%s %s permit=%d", op, label, permitID)
		wantWrong := r.model.consumeReplaySealPermit(permitID, wrongKeys, wrongDigest)
		gotWrong := r.handle.store.consumeReplaySealPermit(r.ctx, wrongKeys, wrongDigest, permit)
		if !errors.Is(wantWrong, errClaimStoreUnavailable) {
			r.failf("%s: model mismatch outcome = %v", op, wantWrong)
		}
		r.compareError(op+" "+label+" refusal", gotWrong, wantWrong)
		r.logf("%s %s refusal error=%s", op, label, claimStoreModelErrorName(gotWrong))
		r.verifyBothKeys(op+" "+label+" mismatched", wrongKeys, true)
		wantRight := r.model.consumeReplaySealPermit(permitID, keys, digest)
		gotRight := r.handle.store.consumeReplaySealPermit(r.ctx, keys, digest, permit)
		if !errors.Is(wantRight, errClaimStoreUnavailable) {
			r.failf("%s: model burned outcome = %v", op, wantRight)
		}
		r.compareError(op+" "+label+" burned", gotRight, wantRight)
		r.logf("%s %s burned error=%s", op, label, claimStoreModelErrorName(gotRight))
		r.stats.recordRefusal(op, label+" refused")
		r.stats.recordRefusal(op, "burned after "+label)
		r.verifyBothKeys(op+" "+label+" original", keys, true)
	}
	caseRun("other key pair", true)
	caseRun("other frozen digest", false)
}

// doKeyRegistryMismatch follows store.go: "checkOriginalReplayKeys verifies in
// one read observation that the key registry holds both keys in keys with
// their purposes and fingerprints", "an existing key must match its purpose
// and fingerprint and must be active", and "`operationalExpiryKeysUsable`
// reports whether the key registry holds both keys in keys with their purposes
// and fingerprints and neither revoked".
func (r *claimStoreModelRun) doKeyRegistryMismatch(op string) {
	r.t.Helper()
	keys, _ := r.ensureActiveKeys(op)
	alt := r.registeredActiveKeys(op + " alt")
	extra := r.f.freshKeys(r.t, "key-mismatch-material")
	wrongPurposeBinding, err := NewPrivateReplayKeys(alt.envelopeID, alt.envelope[:],
		keys.envelopeID, keys.envelope[:])
	if err != nil {
		r.failf("%s: wrong purpose binding keys: %v", op, err)
	}
	wrongPurposeEnvelope, err := NewPrivateReplayKeys(keys.bindingID, keys.binding[:],
		alt.bindingID, alt.binding[:])
	if err != nil {
		r.failf("%s: wrong purpose envelope keys: %v", op, err)
	}
	wrongFingerprintBinding, err := NewPrivateReplayKeys(alt.bindingID, extra.binding[:],
		keys.envelopeID, keys.envelope[:])
	if err != nil {
		r.failf("%s: wrong fingerprint binding keys: %v", op, err)
	}
	wrongFingerprintEnvelope, err := NewPrivateReplayKeys(keys.bindingID, keys.binding[:],
		alt.envelopeID, extra.envelope[:])
	if err != nil {
		r.failf("%s: wrong fingerprint envelope keys: %v", op, err)
	}
	check := func(label string, candidate PrivateReplayKeys) {
		for _, activeOnly := range []bool{true, false} {
			want := r.model.checkOriginalReplayKeys(candidate, activeOnly)
			got := r.handle.store.checkOriginalReplayKeys(r.ctx, candidate, activeOnly)
			if !errors.Is(want, errClaimStoreUnavailable) {
				r.failf("%s %s model check = %v", op, label, want)
			}
			r.compareError(fmt.Sprintf("%s %s check activeOnly=%t", op, label, activeOnly), got, want)
			r.logf("%s %s check activeOnly=%t error=%s", op, label, activeOnly, claimStoreModelErrorName(got))
			r.verifyObserverKeysForKeys(fmt.Sprintf("%s %s", op, label), candidate, activeOnly)
		}
		wantUsable, wantErr := r.model.operationalExpiryKeysUsable(candidate)
		gotUsable, gotErr := r.handle.store.operationalExpiryKeysUsable(r.ctx, candidate)
		if wantUsable || wantErr != nil {
			r.failf("%s %s model expiry keys usable=%t err=%v", op, label, wantUsable, wantErr)
		}
		r.compareError(op+" "+label+" expiry keys", gotErr, wantErr)
		if gotUsable != wantUsable {
			r.failf("%s %s expiry keys usable=%t, model wants %t", op, label, gotUsable, wantUsable)
		}
		r.logf("%s %s expiry keys usable=%t error=%s", op, label, gotUsable, claimStoreModelErrorName(gotErr))
		observerUsable, observerErr := r.observer.store.operationalExpiryKeysUsable(r.ctx, candidate)
		r.compareError(op+" "+label+" observer expiry keys", observerErr, wantErr)
		if observerUsable != wantUsable {
			r.failf("%s %s observer expiry keys usable=%t, model wants %t",
				op, label, observerUsable, wantUsable)
		}
		digest := claimStoreModelDigest(byte(0xf1 + r.opIndex%0x10))
		wantReserveID, wantReserve := r.model.reserveReplaySealUse(-1, candidate, digest, false)
		permit, gotReserveErr := r.handle.store.reserveReplaySealUse(r.ctx, candidate, digest, false)
		if wantReserveID >= 0 || !errors.Is(wantReserve, errClaimStoreUnavailable) {
			r.failf("%s %s model reserve = %v", op, label, wantReserve)
		}
		r.compareError(op+" "+label+" reserve", gotReserveErr, wantReserve)
		if permit != nil {
			r.failf("%s %s mismatched reserve returned a permit", op, label)
		}
		r.logf("%s %s reserve error=%s", op, label, claimStoreModelErrorName(gotReserveErr))
		r.verifyBothKeys(op+" "+label+" after reserve", candidate, false)
	}
	check("other purpose binding", wrongPurposeBinding)
	check("other purpose envelope", wrongPurposeEnvelope)
	r.stats.recordRefusal(op, "other purpose")
	check("other fingerprint binding", wrongFingerprintBinding)
	check("other fingerprint envelope", wrongFingerprintEnvelope)
	r.stats.recordRefusal(op, "other fingerprint")
}

// doReserveWithScope follows store.go: "When operational is non-nil,
// isolatedLifetimeProfile must be false, the frozen original must be an
// operational original whose digest equals frozenDigest, and a free
// operational claim slot and active registered keys are required before the
// grant commits; in this operational case a missing key is refused with
// errClaimStoreUnavailable and never registered. The same permit, rollback,
// discard and commit-unknown guarantees hold."
func (r *claimStoreModelRun) doReserveWithScope(op string) {
	r.t.Helper()
	keys, pair := r.ensureActiveKeys(op)
	takenClaim, takenPlan := r.existingClaim()
	takenFrozen := claimStoreModelFrozenOriginal(r.t, takenClaim, takenPlan, keys)
	r.logf("%s taken claim=%v", op, claimStoreModelKeyOf(takenClaim))
	wantTaken, takenErr := r.model.reserveReplaySealUseWithScope(pair, keys, takenFrozen.digest, false, &takenFrozen)
	takenPermit, gotTakenErr := r.handle.store.reserveReplaySealUseWithScope(r.ctx, keys,
		takenFrozen.digest, false, &takenFrozen)
	if wantTaken >= 0 || !errors.Is(takenErr, errOperationalOccupied) {
		r.failf("%s: model taken outcome id=%d err=%v", op, wantTaken, takenErr)
	}
	r.compareError(op+" taken slot", gotTakenErr, takenErr)
	if wantTaken >= 0 || takenPermit != nil {
		r.failf("%s: taken slot returned a permit", op)
	}
	r.logf("%s taken slot error=%s", op, claimStoreModelErrorName(gotTakenErr))
	r.stats.recordRefusal(op, "taken slot")
	r.verifyBothClaim(op+" taken slot", takenClaim)
	freeClaim, freePlan, free := r.freeOperationalClaim()
	if !free {
		r.logf("%s no free operational slot", op)
		return
	}
	if r.model.aggregate < replayFixtureGrantLimit {
		freeFrozen := claimStoreModelFrozenOriginal(r.t, freeClaim, freePlan, keys)
		r.logf("%s free slot claim=%v", op, claimStoreModelKeyOf(freeClaim))
		wantFree, freeErr := r.model.reserveReplaySealUseWithScope(pair, keys, freeFrozen.digest, false, &freeFrozen)
		freePermit, gotFreeErr := r.handle.store.reserveReplaySealUseWithScope(r.ctx, keys,
			freeFrozen.digest, false, &freeFrozen)
		if freeErr != nil || wantFree < 0 {
			r.failf("%s: model free slot outcome id=%d err=%v", op, wantFree, freeErr)
		}
		r.compareError(op+" free slot", gotFreeErr, freeErr)
		if gotFreeErr != nil || freePermit == nil {
			r.failf("%s: free slot permit=%t err=%v", op, freePermit != nil, gotFreeErr)
		}
		r.permits[wantFree] = freePermit
		r.permitKeys[wantFree] = keys
		r.logf("%s free slot permit=%d", op, wantFree)
		r.stats.recordOutcome(op, "free slot")
		r.verifyBothKeys(op+" free slot", keys, true)
		r.verifyBothClaim(op+" free slot", freeClaim)
	}
	missing := r.f.freshKeys(r.t, "scope-missing")
	missingFrozen := claimStoreModelFrozenOriginal(r.t, freeClaim, freePlan, missing)
	r.logf("%s unregistered key claim=%v", op, claimStoreModelKeyOf(freeClaim))
	wantMissing, missingErr := r.model.reserveReplaySealUseWithScope(-1, missing,
		missingFrozen.digest, false, &missingFrozen)
	missingPermit, gotMissingErr := r.handle.store.reserveReplaySealUseWithScope(r.ctx, missing,
		missingFrozen.digest, false, &missingFrozen)
	if wantMissing >= 0 || !errors.Is(missingErr, errClaimStoreUnavailable) {
		r.failf("%s: model missing key outcome id=%d err=%v", op, wantMissing, missingErr)
	}
	r.compareError(op+" unregistered key", gotMissingErr, missingErr)
	if wantMissing >= 0 || missingPermit != nil {
		r.failf("%s: unregistered key returned a permit", op)
	}
	r.logf("%s unregistered key error=%s", op, claimStoreModelErrorName(gotMissingErr))
	r.stats.recordRefusal(op, "unregistered key")
	r.verifyBothKeys(op+" unregistered key", missing, true)
	r.verifyBothClaim(op+" unregistered key", freeClaim)
}

// doAdmissionStaleToken follows store.go's admission writer turn and the
// operational turn's token check: a token from before the last change of the
// admission row is refused for an operational write, while withdrawal names
// only installation and epoch and accepts its older generation.
func (r *claimStoreModelRun) doAdmissionStaleToken(op string) {
	r.t.Helper()
	var oldToken OperationalAdmissionToken
	if !r.model.admission.present {
		oldToken = r.commissionAdmissionForOp(op+" commission", r.baseDigest, r.baseFloor)
	} else {
		oldToken = r.model.admission.token
		if !oldToken.Valid() {
			r.failf("%s: present admission row has no valid token", op)
		}
	}
	newDigest := claimStoreModelDigest(byte(0x51 + r.opIndex%0x40))
	if newDigest == oldToken.digest {
		newDigest[0] ^= 0x5a
	}
	floor := r.model.admission.floor
	if !floor.Valid() {
		floor = r.baseFloor
	}
	r.advanceAdmissionForOp(op+" change", oldToken.generation, newDigest, floor)
	keys, pair := r.ensureActiveKeys(op)
	records := r.operationalRecords()
	if len(records) != 0 {
		target := records[r.rng.Intn(len(records))]
		before := target.clone()
		next := target.clone()
		pred := r.model.predictOperationalUpdateTurn(target.claim, before, next, keys, oldToken, OperationalAssign)
		r.logf("%s stale update claim=%v", op, claimStoreModelKeyOf(target.claim))
		result, stepErr := r.runUpdateTurn(target.claim, before, next, keys, oldToken, OperationalAssign)
		r.compareTurnPrediction(op+" stale update", pred, result, stepErr)
		if pred.cause != "admission off" {
			r.failf("%s: stale update model cause = %q", op, pred.cause)
		}
		r.logf("%s stale update refusal step error=%s", op, claimStoreModelErrorName(stepErr))
		r.verifyBothClaim(op+" stale update", target.claim)
	} else {
		claim, plan, ok := r.freeOperationalClaim()
		if !ok {
			r.failf("%s: no free operational slot for stale insert", op)
		}
		candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys, byte(0x67+r.opIndex%0x20))
		pred := r.model.predictOperationalInsertTurn(claim, candidate, keys, oldToken)
		r.logf("%s stale insert claim=%v", op, claimStoreModelKeyOf(claim))
		result, stepErr := r.runInsertTurn(candidate, keys, oldToken, OperationalEstablish)
		r.compareTurnPrediction(op+" stale insert", pred, result, stepErr)
		if pred.cause != "admission off" {
			r.failf("%s: stale insert model cause = %q", op, pred.cause)
		}
		r.logf("%s stale insert refusal step error=%s", op, claimStoreModelErrorName(stepErr))
		r.verifyBothClaim(op+" stale insert", claim)
	}
	_ = pair
	r.stats.recordRefusal(op, "stale token refused")
	oldUpdated := r.model.admission.updatedAt
	want := r.model.withdrawAdmission(oldToken)
	got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step:    operationalAdmissionWithdrawStep(r.ctx, oldToken),
	})
	if want.err != nil {
		r.failf("%s: model stale withdrawal refused: %v", op, want.err)
	}
	r.compareError(op+" stale withdrawal", gotErr, want.err)
	if gotErr != nil {
		r.failf("%s: stale withdrawal failed: %v", op, gotErr)
	}
	ok, detail := claimStoreModelAdmissionRowMatches(want, got, oldUpdated)
	if !ok {
		r.failf("%s: stale withdrawal row differs from model: %s", op, detail)
	}
	if want.wrote {
		r.model.admission.updatedAt = got.updatedAt
	}
	r.logf("%s stale withdrawal wrapped state=%d", op, got.state)
	r.stats.recordOutcome(op, "stale token withdrawal")
	r.verifyBothHint(op + " stale withdrawal")
}

func (r *claimStoreModelRun) verifyCanceledWriteError(op string, gotErr error) {
	r.t.Helper()
	if gotErr == nil {
		r.failf("%s: canceled write returned no error", op)
	}
	var storeErr claimStoreError
	if !errors.As(gotErr, &storeErr) {
		r.failf("%s: canceled write error %v is not a claim store classification", op, gotErr)
	}
	r.logf("%s error=%s", op, claimStoreModelErrorName(gotErr))
}

// doContextEndedWrite follows the durable guarantee sentences of store.go for
// each writing operation: a canceled request cannot produce a successful
// commitment, and each operation with a package hook between its read and write
// observes the end there. Afterwards both stores must read the model's state.
func (r *claimStoreModelRun) doContextEndedWrite(op string) {
	r.t.Helper()
	canceled, cancel := context.WithCancel(r.ctx)
	cancel()
	keys, _ := r.ensureActiveKeys(op)
	existing, _ := r.existingClaim()

	r.logf("%s establish before write", op)
	establishClaim, establishPlan := r.existingClaim()
	establishCandidate := r.f.syntheticRecordWithKeys(r.t, establishClaim, establishPlan, keys, 0x49)
	gotEst, gotEstErr := r.handle.store.establishClaim(canceled, establishClaimCommand{record: establishCandidate})
	r.verifyCanceledWriteError(op+" establish", gotEstErr)
	if gotEst.created || gotEst.record.claim.Valid() {
		r.failf("%s: canceled establish returned created=%t record=%t", op, gotEst.created, gotEst.record.claim.Valid())
	}
	r.stats.recordRefusal(op, "establish canceled before write")
	r.verifyBothClaim(op+" establish", establishClaim)

	r.logf("%s cas before write", op)
	casClaim, casRecord, ok := r.legacyClaimRecord()
	if !ok {
		r.failf("%s: no legacy claim for canceled CAS", op)
	}
	casNext := r.f.nextLegacyRecord(r.t, casRecord)
	gotCAS, gotCASErr := r.handle.store.compareAndSwapClaim(canceled, compareAndSwapClaimCommand{
		claim: casClaim, expectedRevision: casRecord.revision, next: casNext,
	})
	r.verifyCanceledWriteError(op+" cas", gotCASErr)
	if gotCAS.applied || gotCAS.found || gotCAS.record.claim.Valid() {
		r.failf("%s: canceled CAS returned result %+v", op, gotCAS)
	}
	r.stats.recordRefusal(op, "cas canceled before write")
	r.verifyBothClaim(op+" cas", casClaim)

	r.logf("%s transition before write", op)
	gotTransitionErr := r.handle.store.transitionReplayKeyState(canceled, keys.bindingID, replayKeyStateRetired)
	r.verifyCanceledWriteError(op+" transition", gotTransitionErr)
	r.stats.recordRefusal(op, "transition canceled before write")
	r.verifyBothKeys(op+" transition", keys, true)
	r.verifyBothKeys(op+" transition retained", keys, false)

	r.logf("%s reserve before write", op)
	reserveKeys := r.f.freshKeys(r.t, "reserve-cancel")
	reservePermit, reserveErr := r.handle.store.reserveReplaySealUse(canceled, reserveKeys,
		claimStoreModelDigest(byte(0x31+r.opIndex%0x20)), false)
	r.verifyCanceledWriteError(op+" reserve", reserveErr)
	if reservePermit != nil {
		r.failf("%s: canceled reserve returned a permit", op)
	}
	r.stats.recordRefusal(op, "reserve canceled before write")
	r.verifyBothKeys(op+" reserve", reserveKeys, true)

	r.logf("%s scope reserve before write", op)
	scopeKeys, _ := r.ensureActiveKeys(op + " scope")
	scopeClaim, scopePlan, scopeFree := r.freeOperationalClaim()
	if !scopeFree {
		scopeClaim, scopePlan = existing, r.f.plans[0][0]
	}
	scopeFrozen := claimStoreModelFrozenOriginal(r.t, scopeClaim, scopePlan, scopeKeys)
	scopePermit, scopeErr := r.handle.store.reserveReplaySealUseWithScope(canceled, scopeKeys,
		scopeFrozen.digest, false, &scopeFrozen)
	r.verifyCanceledWriteError(op+" scope reserve", scopeErr)
	if scopePermit != nil {
		r.failf("%s: canceled scope reserve returned a permit", op)
	}
	r.stats.recordRefusal(op, "scope reserve canceled before write")
	r.verifyBothKeys(op+" scope reserve", scopeKeys, true)

	r.logf("%s consume before write", op)
	consumeID, consumeKeys, consumeDigest := r.unusedActivePermit(op)
	wantConsumeErr := r.model.consumeReplaySealPermitCanceled(consumeID)
	gotConsumeErr := r.handle.store.consumeReplaySealPermit(canceled, consumeKeys, consumeDigest,
		r.permits[consumeID])
	r.compareError(op+" consume", gotConsumeErr, wantConsumeErr)
	r.logf("%s consume error=%s", op, claimStoreModelErrorName(gotConsumeErr))
	r.stats.recordRefusal(op, "consume canceled before write")
	r.verifyBothKeys(op+" consume", consumeKeys, true)

	r.logf("%s admission write before write", op)
	admissionQualify, admissionStep := 0, 0
	admissionRow, gotAdmissionErr := r.handle.store.writeOperationalAdmission(canceled, operationalAdmissionTurn{
		qualify: func() error {
			admissionQualify++
			return nil
		},
		step: func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
			admissionStep++
			return operationalAdmissionRow{}, false, nil
		},
	})
	r.compareError(op+" admission write", gotAdmissionErr, errClaimStoreUnavailable)
	r.logf("%s admission write error=%s", op, claimStoreModelErrorName(gotAdmissionErr))
	if admissionQualify != 0 || admissionStep != 0 || admissionRow.present {
		r.failf("%s: canceled admission write ran qualify=%d step=%d present=%t",
			op, admissionQualify, admissionStep, admissionRow.present)
	}
	r.stats.recordRefusal(op, "admission write canceled before write")
	r.verifyBothHint(op + " admission write")

	r.logf("%s turn before write", op)
	turnQualify, turnStep := 0, 0
	turnResult := r.handle.store.runOperationalTurn(canceled, operationalTurnSpec{
		op: OperationalAssign,
		qualify: func() error {
			turnQualify++
			return nil
		},
		step: func(claimWriter) operationalTurnResult {
			turnStep++
			return operationalTurnResult{kind: OperationalApplied}
		},
	})
	if turnResult.kind != OperationalRefused || turnResult.reason != OperationalReasonNone ||
		turnQualify != 0 || turnStep != 0 {
		r.failf("%s: canceled turn kind=%d reason=%d qualify=%d step=%d",
			op, turnResult.kind, turnResult.reason, turnQualify, turnStep)
	}
	r.logf("%s turn result kind=%d reason=%d", op, turnResult.kind, turnResult.reason)
	r.stats.recordRefusal(op, "turn canceled before write")
	r.verifyBothClaim(op+" turn", existing)

	r.logf("%s allocation before write", op)
	allocateCalled := false
	allocationErr := r.handle.store.runReplayObjectAllocation(canceled, func() error {
		allocateCalled = true
		return nil
	})
	r.compareError(op+" allocation", allocationErr, errClaimStoreUnavailable)
	r.logf("%s allocation error=%s", op, claimStoreModelErrorName(allocationErr))
	if allocateCalled {
		r.failf("%s: canceled allocation ran allocate", op)
	}
	r.stats.recordRefusal(op, "allocation canceled before write")
	r.progressContextChecks(op)

	r.establishWaitHook(op, keys)
	r.casHook(op)
	r.transitionBeginHook(op, keys)
	r.reserveCommitHook(op)
	r.scopeBeginHook(op)
	r.consumeReadHook(op)
	r.admissionStepHook(op)
	r.turnStepHooks(op, keys, existing)
}

func (r *claimStoreModelRun) progressContextChecks(op string) {
	r.t.Helper()
	// establishProgressRow follows store.go: "commits a new progress claim only
	// when no claim with the same identity exists and fewer than four synthetic
	// or progress (codec-3/4) claims are stored." compareAndSwapProgress
	// follows store.go: "The key check, read, revision decision, update and
	// readback commit in one writer transaction." A context that ends before
	// that transaction writes nothing; beforeProgressCompareAndSwap observes
	// the test-only instant between the caller's read and that write.
	keys, _ := r.ensureActiveKeys(op + " progress")
	store := sqliteStoreOf(r.handle.store)
	cancelClaim := r.f.freshClaimID(r.t, "progress-cancel")
	cancelDescriptor := conformanceProgressDescriptor(r.t, keys, byte(0x21+r.opIndex%0x20))
	cancelInitial, err := newProgressInitialClaim(cancelClaim, r.f.plans[0][0],
		durablePhasePendingBeforeAssignment, cancelDescriptor, r.f.nextTime())
	if err != nil {
		r.failf("%s: progress cancel record: %v", op, err)
	}
	r.logf("%s progress establish before write", op)
	canceled, cancel := context.WithCancel(r.ctx)
	cancel()
	cancelReply, cancelErr := r.handle.store.establishProgressRow(canceled, cancelInitial)
	r.compareError(op+" progress establish", cancelErr, errClaimStoreUnavailable)
	r.logf("%s progress establish error=%s", op, claimStoreModelErrorName(cancelErr))
	if cancelReply.applied || cancelReply.occupied || cancelReply.unknown || cancelReply.recoverable ||
		cancelReply.record.claim.Valid() {
		r.failf("%s: canceled progress establish returned %+v", op, cancelReply)
	}
	r.stats.recordRefusal(op, "progress establish canceled before write")
	r.verifyBothClaim(op+" progress establish", cancelClaim)

	progressClaim := r.f.freshClaimID(r.t, "progress")
	progressDescriptor := conformanceProgressDescriptor(r.t, keys, byte(0x31+r.opIndex%0x20))
	initial, err := newProgressInitialClaim(progressClaim, r.f.plans[0][0],
		durablePhasePendingBeforeAssignment, progressDescriptor, r.f.nextTime())
	if err != nil {
		r.failf("%s: progress record: %v", op, err)
	}
	initial.progressRowID = 7
	pre, err := NewPendingBeforeAssignment(progressClaim, r.f.plans[0][0])
	if err != nil {
		r.failf("%s: progress pending: %v", op, err)
	}
	run := mustPrivateRunRef(r.t, bytes.Repeat([]byte{byte(0x51 + r.opIndex%0x20)}, 32))
	assigned, err := AssignRun(pre, run)
	if err != nil {
		r.failf("%s: progress assign: %v", op, err)
	}
	progressMutation := r.f.nextMutation(r.t)
	progressOperation, err := deriveDurableOperationDescriptor(progressMutation,
		durableOperationAssignRun, initial.revision, operationPartRunRef(run))
	if err != nil {
		r.failf("%s: progress operation: %v", op, err)
	}
	progressAt := r.f.nextTime()
	next, err := initial.withPhaseAndOperation(assigned, progressOperation,
		progressAt, someClaimTime(progressAt), initial.effects, initial.retention)
	if err != nil {
		r.failf("%s: progress next record: %v", op, err)
	}
	r.logf("%s progress cas before write", op)
	canceledCAS, cancelCAS := context.WithCancel(r.ctx)
	cancelCAS()
	casReply, casErr := r.handle.store.compareAndSwapProgress(canceledCAS, initial, next, keys)
	r.compareError(op+" progress cas before write", casErr, errClaimStoreUnavailable)
	r.logf("%s progress cas before write error=%s", op, claimStoreModelErrorName(casErr))
	if casReply.applied || casReply.occupied || casReply.unknown || casReply.recoverable ||
		casReply.record.claim.Valid() {
		r.failf("%s: canceled progress CAS returned %+v", op, casReply)
	}
	r.stats.recordRefusal(op, "progress cas canceled before write")
	r.verifyBothClaim(op+" progress cas before write", progressClaim)
	r.logf("%s progress cas hook", op)
	hookCtx, hookCancel := context.WithCancel(r.ctx)
	hookCalled := false
	previousHook := store.progressBeforeCASTest
	store.progressBeforeCASTest = func() {
		hookCalled = true
		hookCancel()
	}
	store.beforeProgressCompareAndSwap()
	store.progressBeforeCASTest = previousHook
	if !hookCalled {
		r.failf("%s: beforeProgressCompareAndSwap did not run its observer", op)
	}
	hookReply, hookErr := r.handle.store.compareAndSwapProgress(hookCtx, initial, next, keys)
	r.compareError(op+" progress cas hook", hookErr, errClaimStoreUnavailable)
	r.logf("%s progress cas hook error=%s", op, claimStoreModelErrorName(hookErr))
	if hookReply.applied || hookReply.occupied || hookReply.unknown || hookReply.recoverable ||
		hookReply.record.claim.Valid() {
		r.failf("%s: hooked progress CAS returned %+v", op, hookReply)
	}
	r.stats.recordRefusal(op, "progress cas hook canceled")
	r.verifyBothClaim(op+" progress cas hook", progressClaim)
}

func (r *claimStoreModelRun) legacyClaimRecord() (ClaimID, durableClaimRecord, bool) {
	r.t.Helper()
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			claim := r.f.claims[c][k]
			record, ok := r.model.record(claim)
			if ok && record.codecVersion < durableClaimCodecVersionSynthetic {
				return claim, record, true
			}
		}
	}
	return ClaimID{}, durableClaimRecord{}, false
}

func (r *claimStoreModelRun) establishWaitHook(op string, keys PrivateReplayKeys) {
	r.t.Helper()
	r.logf("%s establish hook before commit", op)
	claim, plan := r.existingClaim()
	candidate := r.f.syntheticRecordWithKeys(r.t, claim, plan, keys, 0x4a)
	store := sqliteStoreOf(r.handle.store)
	previous := store.claimCommit
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	store.claimCommit = func(callCtx context.Context, conn *sql.Conn) error {
		operationCancel()
		return commit(callCtx, conn)
	}
	got, gotErr := r.handle.store.establishClaim(operationCtx, establishClaimCommand{record: candidate})
	store.claimCommit = previous
	r.compareError(op+" establish hook", gotErr, errClaimStoreCommitUnknown)
	r.logf("%s establish hook error=%s", op, claimStoreModelErrorName(gotErr))
	if got.created || got.record.claim.Valid() {
		r.failf("%s: canceled establish hook returned a record", op)
	}
	r.stats.recordRefusal(op, "establish hook canceled")
	r.verifyBothClaim(op+" establish hook", claim)
}

func (r *claimStoreModelRun) casHook(op string) {
	r.t.Helper()
	r.logf("%s cas hook after begin", op)
	claim, current, ok := r.legacyClaimRecord()
	if !ok {
		r.failf("%s: no legacy claim for CAS hook", op)
	}
	next := r.f.nextLegacyRecord(r.t, current)
	store := sqliteStoreOf(r.handle.store)
	previous := store.casAfterBegin
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	store.casAfterBegin = func(context.Context, *sql.Conn) error {
		operationCancel()
		return nil
	}
	result, gotErr := r.handle.store.compareAndSwapClaim(operationCtx, compareAndSwapClaimCommand{
		claim: claim, expectedRevision: current.revision, next: next,
	})
	store.casAfterBegin = previous
	r.verifyCanceledWriteError(op+" cas hook", gotErr)
	if result.applied || result.found || result.record.claim.Valid() {
		r.failf("%s: CAS hook returned result %+v", op, result)
	}
	r.stats.recordRefusal(op, "cas hook canceled")
	r.verifyBothClaim(op+" cas hook", claim)
}

func (r *claimStoreModelRun) transitionBeginHook(op string, keys PrivateReplayKeys) {
	r.t.Helper()
	r.logf("%s transition hook after begin", op)
	store := sqliteStoreOf(r.handle.store)
	previous := store.beginImmediateAttempt
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	store.beginImmediateAttempt = func(callCtx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(callCtx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		operationCancel()
		return nil
	}
	gotErr := r.handle.store.transitionReplayKeyState(operationCtx, keys.bindingID, replayKeyStateRetired)
	store.beginImmediateAttempt = previous
	r.verifyCanceledWriteError(op+" transition hook", gotErr)
	r.stats.recordRefusal(op, "transition hook canceled")
	r.verifyBothKeys(op+" transition hook", keys, true)
}

func (r *claimStoreModelRun) reserveCommitHook(op string) {
	r.t.Helper()
	r.logf("%s reserve hook before commit", op)
	reserveKeys := r.f.freshKeys(r.t, "reserve-hook")
	store := sqliteStoreOf(r.handle.store)
	previous := store.sealGrantCommit
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	store.sealGrantCommit = func(callCtx context.Context, conn *sql.Conn) error {
		operationCancel()
		return commit(callCtx, conn)
	}
	permit, gotErr := r.handle.store.reserveReplaySealUse(operationCtx, reserveKeys,
		claimStoreModelDigest(byte(0x41+r.opIndex%0x20)), true)
	store.sealGrantCommit = previous
	r.compareError(op+" reserve hook", gotErr, errClaimStoreCommitUnknown)
	r.logf("%s reserve hook error=%s", op, claimStoreModelErrorName(gotErr))
	if permit != nil {
		r.failf("%s: reserve hook returned a permit", op)
	}
	r.stats.recordRefusal(op, "reserve hook canceled")
	r.verifyBothKeys(op+" reserve hook", reserveKeys, true)
}

func (r *claimStoreModelRun) scopeBeginHook(op string) {
	r.t.Helper()
	r.logf("%s scope hook after begin", op)
	scopeKeys, _ := r.ensureActiveKeys(op + " scope hook")
	claim, plan, free := r.freeOperationalClaim()
	if !free {
		claim, plan = r.existingClaim()
	}
	frozen := claimStoreModelFrozenOriginal(r.t, claim, plan, scopeKeys)
	store := sqliteStoreOf(r.handle.store)
	previous := store.beginImmediateAttempt
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	store.beginImmediateAttempt = func(callCtx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(callCtx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		operationCancel()
		return nil
	}
	permit, gotErr := r.handle.store.reserveReplaySealUseWithScope(operationCtx, scopeKeys,
		frozen.digest, false, &frozen)
	store.beginImmediateAttempt = previous
	r.verifyCanceledWriteError(op+" scope hook", gotErr)
	if permit != nil {
		r.failf("%s: scope hook returned a permit", op)
	}
	r.stats.recordRefusal(op, "scope hook canceled")
	r.verifyBothKeys(op+" scope hook", scopeKeys, true)
}

func (r *claimStoreModelRun) consumeReadHook(op string) {
	r.t.Helper()
	r.logf("%s consume hook after first key read", op)
	permitID, keys, digest := r.unusedActivePermit(op)
	permit := r.permits[permitID]
	store := sqliteStoreOf(r.handle.store)
	previous := store.a1ReadAfterFirstKey
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	store.a1ReadAfterFirstKey = func(*sql.Conn) error {
		operationCancel()
		return nil
	}
	wantErr := r.model.consumeReplaySealPermitCanceled(permitID)
	gotErr := r.handle.store.consumeReplaySealPermit(operationCtx, keys, digest, permit)
	store.a1ReadAfterFirstKey = previous
	r.compareError(op+" consume hook", gotErr, wantErr)
	r.logf("%s consume hook error=%s", op, claimStoreModelErrorName(gotErr))
	wantAgain := r.model.consumeReplaySealPermit(permitID, keys, digest)
	gotAgain := r.handle.store.consumeReplaySealPermit(r.ctx, keys, digest, permit)
	r.compareError(op+" consume hook again", gotAgain, wantAgain)
	r.logf("%s consume hook again error=%s", op, claimStoreModelErrorName(gotAgain))
	r.stats.recordRefusal(op, "consume hook canceled")
	r.verifyBothKeys(op+" consume hook", keys, true)
}

func (r *claimStoreModelRun) admissionStepHook(op string) {
	r.t.Helper()
	r.logf("%s admission hook between read and write", op)
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	var stepErr error
	if !r.model.admission.present {
		install, epoch, digest, floor := claimStoreModelAdmissionIdentity()
		row, gotErr := r.handle.store.writeOperationalAdmission(operationCtx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step: func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
				operationCancel()
				stepErr = writer.insertOperationalAdmission(operationCtx, install, epoch, digest, floor, now)
				return operationalAdmissionRow{}, false, stepErr
			},
		})
		if gotErr == nil || stepErr == nil || !claimStoreModelErrMatches(gotErr, stepErr) ||
			row.present || row.updatedAt != 0 {
			r.failf("%s: admission step hook row=%+v stepErr=%v err=%v", op, row, stepErr, gotErr)
		}
		r.logf("%s admission step hook error=%s", op, claimStoreModelErrorName(gotErr))
	} else {
		expectedGen := r.model.admission.token.generation
		digest := claimStoreModelDigest(byte(0x71 + r.opIndex%0x20))
		if digest == r.model.admission.token.digest {
			digest[0] ^= 0x5a
		}
		floor := r.model.admission.floor
		if !floor.Valid() {
			floor = r.baseFloor
		}
		row, gotErr := r.handle.store.writeOperationalAdmission(operationCtx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step: func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
				operationCancel()
				stepErr = writer.advanceOperationalAdmission(operationCtx, expectedGen+1, digest, floor, now, expectedGen)
				return operationalAdmissionRow{}, false, stepErr
			},
		})
		if gotErr == nil || stepErr == nil || !claimStoreModelErrMatches(gotErr, stepErr) ||
			row.present || row.updatedAt != 0 {
			r.failf("%s: admission step hook row=%+v stepErr=%v err=%v", op, row, stepErr, gotErr)
		}
		r.logf("%s admission step hook error=%s", op, claimStoreModelErrorName(gotErr))
	}
	r.stats.recordRefusal(op, "admission step canceled")
	r.verifyBothHint(op + " admission step")
}

func (r *claimStoreModelRun) turnStepHooks(op string, keys PrivateReplayKeys, existing ClaimID) {
	r.t.Helper()
	r.logf("%s turn hook applied then canceled", op)
	operationCtx, operationCancel := context.WithCancel(r.ctx)
	defer operationCancel()
	result := r.handle.store.runOperationalTurn(operationCtx, operationalTurnSpec{
		op:      OperationalAssign,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			_, _ = writer.readClaim(operationCtx, existing)
			operationCancel()
			return operationalTurnResult{kind: OperationalApplied, record: durableClaimRecord{}}
		},
	})
	if result.kind != OperationalDefinitelyNotApplied || result.reason != OperationalReasonNone {
		r.failf("%s: applied canceled turn kind=%d reason=%d", op, result.kind, result.reason)
	}
	r.logf("%s turn applied canceled kind=%d reason=%d", op, result.kind, result.reason)
	r.stats.recordRefusal(op, "turn applied canceled")
	r.verifyBothClaim(op+" turn applied canceled", existing)

	r.logf("%s turn hook refused after canceled write", op)
	r.ensureEnabledAdmission(op + " turn hook")
	operationCtx2, operationCancel2 := context.WithCancel(r.ctx)
	defer operationCancel2()
	claim, plan := r.anyAbsentClaim()
	candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys, byte(0x75+r.opIndex%0x10))
	var turnStepErr error
	result2 := r.handle.store.runOperationalTurn(operationCtx2, operationalTurnSpec{
		op:      OperationalEstablish,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			_, _ = writer.readClaim(operationCtx2, existing)
			operationCancel2()
			_, turnStepErr = writer.insertOperationalClaim(operationCtx2, candidate)
			return operationalTurnResult{kind: OperationalRefused}
		},
	})
	r.compareError(op+" turn step canceled insert", turnStepErr, errClaimStoreUnavailable)
	r.logf("%s turn step canceled insert error=%s", op, claimStoreModelErrorName(turnStepErr))
	if result2.kind != OperationalRefused || result2.reason != OperationalCanceled {
		r.failf("%s: refused canceled turn kind=%d reason=%d", op, result2.kind, result2.reason)
	}
	r.logf("%s turn refused canceled kind=%d reason=%d", op, result2.kind, result2.reason)
	r.stats.recordRefusal(op, "turn refused canceled")
	r.verifyBothClaim(op+" turn refused canceled", claim)
}

const (
	modelOpEstablishCreate           = "establish-create"
	modelOpEstablishLoad             = "establish-load"
	modelOpLoad                      = "load"
	modelOpCASRight                  = "cas-right"
	modelOpCASOld                    = "cas-old"
	modelOpCASMissing                = "cas-missing"
	modelOpLoadFresh                 = "load-fresh"
	modelOpCheckKeys                 = "check-keys"
	modelOpTransitionRetire          = "transition-retire"
	modelOpTransition                = "transition"
	modelOpReserve                   = "reserve"
	modelOpConsume                   = "consume"
	modelOpConsumeUnused             = "consume-unused"
	modelOpConsumeTwice              = "consume-twice"
	modelOpAdmissionHint             = "admission-hint"
	modelOpAdmissionCommission       = "admission-commission"
	modelOpAdmissionAdvance          = "admission-advance"
	modelOpAdmissionWithdraw         = "admission-withdraw"
	modelOpOperationalInsert         = "operational-insert"
	modelOpOperationalInsertOccupied = "operational-insert-occupied"
	modelOpOperationalUpdate         = "operational-update"
	modelOpOperationalUpdateOld      = "operational-update-old"
	modelOpOperationalExpire         = "operational-expire"
	modelOpOperationalRefuse         = "operational-refuse"
	modelOpOperationalQualifyFail    = "operational-qualify-fail"
	modelOpExpiryKeysUsable          = "expiry-keys-usable"
	modelOpExpiryScanAt              = "expiry-scan-at"
	modelOpExpiryScanAfter           = "expiry-scan-after"
	modelOpExpiryScanBefore          = "expiry-scan-before"
	modelOpExpiryScanRandom          = "expiry-scan-random"
	modelOpContextEnded              = "context-ended"
	modelOpCloseReopen               = "close-reopen"
	modelOpFaultResponseLost         = "fault-response-lost"
	modelOpFaultBeforeCommit         = "fault-before-commit"
	modelOpReserveLimit              = "reserve-limit"
	modelOpConsumeMismatch           = "consume-mismatch"
	modelOpKeyRegistryMismatch       = "key-registry-mismatch"
	modelOpReserveWithScope          = "reserve-with-scope"
	modelOpAdmissionStaleToken       = "admission-stale-token"
	modelOpContextEndedWrite         = "context-ended-write"
)

func claimStoreModelMandatoryOps() []string {
	return []string{
		modelOpEstablishCreate,
		modelOpEstablishLoad,
		modelOpLoad,
		modelOpCASRight,
		modelOpCASOld,
		modelOpCASMissing,
		modelOpLoadFresh,
		modelOpCheckKeys,
		modelOpTransitionRetire,
		modelOpTransition,
		modelOpReserve,
		modelOpConsume,
		modelOpConsumeUnused,
		modelOpConsumeTwice,
		modelOpAdmissionHint,
		modelOpAdmissionCommission,
		modelOpAdmissionCommission,
		modelOpAdmissionAdvance,
		modelOpAdmissionWithdraw,
		modelOpOperationalInsert,
		modelOpOperationalInsertOccupied,
		modelOpOperationalUpdate,
		modelOpOperationalUpdateOld,
		modelOpOperationalExpire,
		modelOpOperationalRefuse,
		modelOpOperationalQualifyFail,
		modelOpExpiryKeysUsable,
		modelOpExpiryScanAt,
		modelOpExpiryScanAfter,
		modelOpExpiryScanBefore,
		modelOpExpiryScanRandom,
		modelOpContextEnded,
		modelOpCloseReopen,
		modelOpFaultResponseLost,
		modelOpFaultBeforeCommit,
		modelOpReserveLimit,
		modelOpConsumeMismatch,
		modelOpKeyRegistryMismatch,
		modelOpReserveWithScope,
		modelOpAdmissionStaleToken,
		modelOpContextEndedWrite,
	}
}

func claimStoreModelRandomOp(rng *rand.Rand) string {
	readChoices := []string{
		modelOpLoad, modelOpLoad, modelOpLoad, modelOpLoad,
		modelOpLoadFresh, modelOpLoadFresh, modelOpLoadFresh, modelOpLoadFresh,
		modelOpLoadFresh, modelOpLoadFresh,
		modelOpEstablishLoad,
		modelOpEstablishCreate,
		modelOpCASOld, modelOpCASMissing,
		modelOpCheckKeys, modelOpCheckKeys, modelOpCheckKeys, modelOpCheckKeys,
		modelOpCheckKeys, modelOpCheckKeys,
		modelOpCheckKeys, modelOpCheckKeys, modelOpCheckKeys, modelOpCheckKeys,
		modelOpAdmissionHint,
		modelOpAdmissionCommission, modelOpAdmissionCommission, modelOpAdmissionCommission,
		modelOpAdmissionWithdraw, modelOpAdmissionWithdraw, modelOpAdmissionWithdraw,
		modelOpAdmissionWithdraw, modelOpAdmissionWithdraw, modelOpAdmissionWithdraw,
		modelOpAdmissionWithdraw, modelOpAdmissionWithdraw,
		modelOpTransition, modelOpTransition, modelOpTransition, modelOpTransition,
		modelOpTransition, modelOpTransition, modelOpTransition, modelOpTransition,
		modelOpConsume,
		modelOpOperationalInsertOccupied,
		modelOpOperationalRefuse, modelOpOperationalQualifyFail,
		modelOpOperationalUpdateOld,
		modelOpExpiryKeysUsable, modelOpExpiryKeysUsable,
		modelOpExpiryKeysUsable, modelOpExpiryKeysUsable,
		modelOpExpiryScanAt, modelOpExpiryScanAfter, modelOpExpiryScanBefore,
		modelOpExpiryScanRandom,
		modelOpContextEnded,
	}
	writeChoices := []string{
		modelOpCASRight,
		modelOpReserve, modelOpReserve, modelOpReserve, modelOpReserve, modelOpReserve,
		modelOpConsumeUnused, modelOpConsumeUnused, modelOpConsumeUnused, modelOpConsumeUnused,
		modelOpOperationalInsert, modelOpOperationalInsert,
		modelOpOperationalUpdate, modelOpOperationalUpdate, modelOpOperationalUpdate, modelOpOperationalUpdate,
		modelOpOperationalExpire, modelOpOperationalExpire,
		modelOpAdmissionAdvance, modelOpAdmissionAdvance,
		modelOpCloseReopen,
	}
	if rng.Intn(2) == 0 {
		return writeChoices[rng.Intn(len(writeChoices))]
	}
	return readChoices[rng.Intn(len(readChoices))]
}

func claimStoreModelSeedsFromEnvironment(t *testing.T) []uint64 {
	t.Helper()
	seedText := strings.TrimSpace(os.Getenv(claimStoreModelEnvSeed))
	ordersText := strings.TrimSpace(os.Getenv(claimStoreModelEnvOrders))
	if seedText == "" && ordersText == "" {
		return append([]uint64(nil), claimStoreModelConstantSeeds...)
	}
	base := uint64(1)
	if seedText != "" {
		parsed, err := strconv.ParseUint(seedText, 10, 64)
		if err != nil {
			t.Fatalf("%s: %v", claimStoreModelEnvSeed, err)
		}
		base = parsed
	}
	if ordersText == "" {
		return []uint64{base}
	}
	orders, err := strconv.Atoi(ordersText)
	if err != nil || orders <= 0 {
		t.Fatalf("%s must be a positive integer: %q", claimStoreModelEnvOrders, ordersText)
	}
	seeds := make([]uint64, orders)
	for i := range seeds {
		seeds[i] = base + uint64(i)
	}
	return seeds
}

func runClaimStoreModelOrder(t *testing.T, factory claimStoreConformanceFactory, seed uint64, stats *claimStoreModelStats) {
	t.Helper()
	state := claimStoreModelStartStateForSeed(seed)
	if factory.modelSeeded && factory.modelState != state {
		t.Fatalf("model template start state %+v does not match seed state %+v", factory.modelState, state)
	}
	r := &claimStoreModelRun{
		t: t, seed: seed, f: newClaimStoreModelFixture(t), model: newClaimStoreModel(),
		permits:    map[int]*privateSealPermit{},
		permitKeys: map[int]PrivateReplayKeys{},
		enhanced:   map[string]bool{},
		rng:        rand.New(rand.NewSource(int64(seed))),
		ctx:        context.Background(),
		stats:      stats,
	}
	r.install, r.epoch, r.baseDigest, r.baseFloor = claimStoreModelAdmissionIdentity()
	defer func() {
		if r.observer.store != nil {
			_ = r.observer.store.close()
		}
		if r.handle.store != nil {
			_ = r.handle.store.close()
		}
	}()

	records := r.f.startRecords(t, state)
	r.logf("setup start state operational=%d admission=%t keyPairs=%d", state.operationalClaims, state.admission, state.keyPairs)
	if factory.modelSeeded {
		r.handle = factory.open(t)
		r.logf("setup open seeded store")
	} else {
		r.handle = factory.open(t)
		r.handle = applyClaimStoreModelStart(t, r.handle, r.f, state, records)
		r.logf("setup fresh store")
	}
	r.model.generation = 1
	r.observer = r.handle.reopen(t)
	r.logf("setup open observer store")
	r.initializeStartState(state, records)
	// Future records use timestamps and mutation values beyond the template's
	// seeded records.
	r.f.clock = time.Unix(1740000000, 0).UTC().UnixNano()
	r.f.mutations = 10000

	ops := claimStoreModelMandatoryOps()
	minimum := len(ops)
	if minimum < 30 {
		minimum = 30
	}
	length := minimum + r.rng.Intn(80-minimum+1)
	for len(ops) < length {
		ops = append(ops, claimStoreModelRandomOp(r.rng))
	}
	r.rng.Shuffle(len(ops), func(i, j int) { ops[i], ops[j] = ops[j], ops[i] })
	r.logf("order length=%d", len(ops))
	for _, kind := range ops {
		r.opIndex++
		r.executeModelOp(kind)
	}
	r.finalModelVerification()
}

func (r *claimStoreModelRun) initializeStartState(state claimStoreModelStartState, records claimStoreModelStartRecords) {
	r.t.Helper()
	for key := 0; key < 4; key++ {
		claim := r.f.claims[0][key]
		want := records.legacy[key]
		if key == 0 {
			want = records.legacyNext
		}
		got, gotErr := r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
		r.compareLoad(fmt.Sprintf("setup legacy key=%d", key), claim, got, gotErr, want, true)
		r.model.claims[claimStoreModelKeyOf(claim)] = want.clone()
	}
	for pair := 0; pair < state.keyPairs; pair++ {
		keys := r.f.keys[pair]
		r.model.keys[keys.bindingID] = claimStoreModelKey{
			purpose: replayKeyPurposeBinding, fingerprint: keys.bindingFP, state: replayKeyStateActive,
		}
		r.model.keys[keys.envelopeID] = claimStoreModelKey{
			purpose: replayKeyPurposeEnvelope, fingerprint: keys.envelopeFP, state: replayKeyStateActive,
		}
		r.model.grants[keys.envelopeID] = 1
		r.model.aggregate++
	}
	if state.admission {
		first := r.firstAdmissionToken()
		r.model.admission = claimStoreModelAdmission{
			present: true, state: operationalAdmissionEnabled, token: first, floor: r.baseFloor,
		}
		got, gotErr := r.handle.store.writeOperationalAdmission(r.ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step:    operationalAdmissionCommissionStep(r.ctx, r.install, r.epoch, r.baseDigest, r.baseFloor, first),
		})
		r.compareError("setup admission", gotErr, nil)
		if !got.present || got.state != operationalAdmissionEnabled || got.token != first ||
			got.floor != r.baseFloor || got.updatedAt <= 0 {
			r.failf("setup admission row differs: present=%t state=%d valid=%t updated=%d",
				got.present, got.state, got.token.Valid(), got.updatedAt)
		}
		r.model.admission.updatedAt = got.updatedAt
	}
	for i, candidate := range records.operational {
		claim := r.f.claims[2][i]
		loaded, gotErr := r.handle.store.loadClaim(r.ctx, loadClaimQuery{claim: claim})
		r.compareError(fmt.Sprintf("setup operational %d", i), gotErr, nil)
		if loaded.progressRowID <= 0 {
			r.failf("setup operational %d has no slot", i)
		}
		expected := candidate.clone()
		expected.progressRowID = loaded.progressRowID
		if !loaded.equal(expected) {
			r.failf("setup operational %d differs from fixture", i)
		}
		r.model.claims[claimStoreModelKeyOf(claim)] = loaded.clone()
	}
}

func (r *claimStoreModelRun) executeModelOp(kind string) {
	r.t.Helper()
	r.stats.recordOperation(kind)
	switch kind {
	case modelOpEstablishCreate:
		r.doEstablishCreate(kind)
	case modelOpEstablishLoad:
		r.doEstablishLoad(kind)
	case modelOpLoad:
		r.doLoad(kind, false)
	case modelOpCASRight:
		r.doCASRight(kind)
	case modelOpCASOld:
		r.doCASOld(kind)
	case modelOpCASMissing:
		r.doCASMissing(kind)
	case modelOpLoadFresh:
		r.doLoad(kind, true)
	case modelOpCheckKeys:
		r.doCheckKeys(kind)
	case modelOpTransitionRetire:
		r.doTransitionKeyOfKind(kind, true, replayKeyStateRetired)
		fresh := r.registeredActiveKeys(kind + " retire setup")
		r.doTransitionKey(kind, fresh.bindingID, replayKeyStateRetired, -1)
		r.doTransitionKey(kind, fmt.Sprintf("Missing-Key-%d-Retire", r.opIndex), replayKeyStateRetired, -1)
	case modelOpTransition:
		r.doRandomTransitionKey(kind)
	case modelOpReserve:
		r.doReserveRandom(kind)
	case modelOpConsume:
		r.doConsume(kind)
	case modelOpConsumeUnused:
		r.doConsumeUnused(kind)
	case modelOpConsumeTwice:
		r.doConsumeTwice(kind)
	case modelOpAdmissionHint:
		r.doAdmissionHint(kind)
	case modelOpAdmissionCommission:
		r.doAdmissionCommission(kind)
	case modelOpAdmissionAdvance:
		r.doAdmissionAdvance(kind)
	case modelOpAdmissionWithdraw:
		r.doAdmissionWithdraw(kind)
	case modelOpOperationalInsert:
		r.doOperationalInsertGeneric(kind)
	case modelOpOperationalInsertOccupied:
		caller, key := 0, r.rng.Intn(4)
		r.doOperationalInsert(kind, caller, key, byte(0x45+r.opIndex))
	case modelOpOperationalUpdate:
		r.doOperationalUpdate(kind, false)
	case modelOpOperationalUpdateOld:
		r.doOperationalUpdate(kind, true)
	case modelOpOperationalExpire:
		r.doOperationalExpire(kind)
	case modelOpOperationalRefuse:
		r.doOperationalRefuse(kind)
	case modelOpOperationalQualifyFail:
		r.doOperationalQualifyFail(kind)
	case modelOpExpiryKeysUsable:
		r.doExpiryKeysUsable(kind)
	case modelOpExpiryScanAt:
		r.doExpiryScan(kind, "at")
	case modelOpExpiryScanAfter:
		r.doExpiryScan(kind, "after")
	case modelOpExpiryScanBefore:
		r.doExpiryScan(kind, "before")
	case modelOpExpiryScanRandom:
		r.doExpiryScan(kind, "random")
	case modelOpContextEnded:
		r.doContextEnded(kind)
	case modelOpCloseReopen:
		r.doCloseReopen(kind)
	case modelOpFaultResponseLost:
		r.doFaultCommit(kind, PrivateReplayClaimCommitResponseLost, 0x91)
	case modelOpFaultBeforeCommit:
		r.doFaultCommit(kind, PrivateReplayClaimConnectionClosedBeforeCommit, 0x92)
	case modelOpReserveLimit:
		if r.expandedProbeOrder() {
			r.doReserveLimit(kind)
		}
	case modelOpConsumeMismatch:
		if r.expandedProbeOrder() {
			r.doConsumeMismatch(kind)
		}
	case modelOpKeyRegistryMismatch:
		if r.expandedProbeOrder() {
			r.doKeyRegistryMismatch(kind)
		}
	case modelOpReserveWithScope:
		if r.expandedProbeOrder() {
			r.doReserveWithScope(kind)
		}
	case modelOpAdmissionStaleToken:
		if r.expandedProbeOrder() {
			r.doAdmissionStaleToken(kind)
		}
	case modelOpContextEndedWrite:
		if r.expandedProbeOrder() {
			r.doContextEndedWrite(kind)
		}
	default:
		r.failf("unknown model operation %q", kind)
	}
}

func (r *claimStoreModelRun) operationalInsertAttempt(kind string, label string, claim ClaimID,
	candidate durableClaimRecord, keys PrivateReplayKeys, admission OperationalAdmissionToken) claimStoreModelTurnPrediction {
	r.t.Helper()
	r.logf("%s %s claim=%v", kind, label, claimStoreModelKeyOf(claim))
	pred := r.model.predictOperationalInsertTurn(claim, candidate, keys, admission)
	result, stepErr := r.runInsertTurn(candidate, keys, admission, OperationalEstablish)
	r.compareTurnPrediction(kind+" "+label, pred, result, stepErr)
	if pred.inserted {
		written := result.record
		expected := candidate.clone()
		expected.progressRowID = written.progressRowID
		if !written.equal(expected) {
			r.failf("%s %s: inserted record differs from candidate by more than its slot: rowid=%d",
				kind, label, written.progressRowID)
		}
		r.model.claims[claimStoreModelKeyOf(claim)] = written.clone()
	}
	r.stats.recordTurn(kind, pred)
	r.verifyBothClaim(kind+" "+label, claim)
	return pred
}

func (r *claimStoreModelRun) doOperationalInsertGeneric(op string) {
	r.t.Helper()
	if !r.takeEnhanced(op + " insert generic") {
		caller := 0
		key := r.rng.Intn(4)
		r.doOperationalInsert(op, caller, key, byte(0x55+r.opIndex))
		return
	}
	keys, _ := r.ensureActiveKeys(op)
	freeClaim, freePlan, free := r.freeOperationalClaim()
	if free {
		freshKeys := r.f.freshKeys(r.t, "insert-keys")
		freshCandidate := r.f.operationalRecordWithKeys(r.t, freeClaim, freePlan,
			freshKeys, byte(0x55+r.opIndex))
		keysPred := r.operationalInsertAttempt(op, "keys", freeClaim, freshCandidate,
			freshKeys, r.model.admissionEnabledToken())
		if keysPred.cause != "keys" {
			r.failf("%s: insert keys cause = %q", op, keysPred.cause)
		}
		admissionCandidate := r.f.operationalRecordWithKeys(r.t, freeClaim, freePlan,
			keys, byte(0x56+r.opIndex))
		admissionPred := r.operationalInsertAttempt(op, "admission off", freeClaim,
			admissionCandidate, keys, OperationalAdmissionToken{})
		if admissionPred.cause != "admission off" {
			r.failf("%s: insert admission cause = %q", op, admissionPred.cause)
		}
		token := r.ensureEnabledAdmission(op)
		for index := 0; ; index++ {
			claim, plan, ok := r.freeOperationalClaim()
			if !ok {
				break
			}
			candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys,
				byte(0x57+index+r.opIndex))
			pred := r.operationalInsertAttempt(op, fmt.Sprintf("success %d", index),
				claim, candidate, keys, token)
			if pred.cause != "success" {
				r.failf("%s: insert success %d cause = %q", op, index, pred.cause)
			}
		}
		claim, plan := r.anyAbsentClaim()
		candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys, byte(0x5f+r.opIndex))
		capacityPred := r.operationalInsertAttempt(op, "no capacity", claim, candidate,
			keys, OperationalAdmissionToken{})
		if capacityPred.cause != "no capacity" {
			r.failf("%s: insert capacity cause = %q", op, capacityPred.cause)
		}
		return
	}
	claim, plan := r.anyAbsentClaim()
	candidate := r.f.operationalRecordWithKeys(r.t, claim, plan, keys, byte(0x58+r.opIndex))
	capacityPred := r.operationalInsertAttempt(op, "no capacity", claim, candidate,
		keys, OperationalAdmissionToken{})
	if capacityPred.cause != "no capacity" {
		r.failf("%s: insert capacity cause = %q", op, capacityPred.cause)
	}
}

func (r *claimStoreModelRun) finalModelVerification() {
	r.t.Helper()
	r.logf("final verification")
	for c := 0; c < 3; c++ {
		for k := 0; k < 4; k++ {
			r.verifyObserverClaim("final", r.f.claims[c][k])
		}
	}
	for pair := 0; pair < 3; pair++ {
		for _, activeOnly := range []bool{true, false} {
			want := r.model.checkOriginalReplayKeys(r.f.keys[pair], activeOnly)
			got := r.observer.store.checkOriginalReplayKeys(r.ctx, r.f.keys[pair], activeOnly)
			r.compareError(fmt.Sprintf("final observer keys pair=%d activeOnly=%t", pair, activeOnly), got, want)
		}
		wantUsable, wantUsableErr := r.model.operationalExpiryKeysUsable(r.f.keys[pair])
		gotUsable, gotUsableErr := r.observer.store.operationalExpiryKeysUsable(r.ctx, r.f.keys[pair])
		r.compareError(fmt.Sprintf("final observer expiry keys pair=%d", pair), gotUsableErr, wantUsableErr)
		if gotUsable != wantUsable {
			r.failf("final observer expiry keys pair=%d usable=%t, model wants %t", pair, gotUsable, wantUsable)
		}
	}
	wantToken, wantOK := r.model.operationalAdmissionHint(false)
	gotToken, gotOK := r.observer.store.operationalAdmissionHint(r.ctx)
	if gotOK != wantOK || gotToken != wantToken {
		r.failf("final observer admission hint valid=%t ok=%t, model valid=%t ok=%t",
			gotToken.Valid(), gotOK, wantToken.Valid(), wantOK)
	}
	gotPrimaryToken, gotPrimaryOK := r.handle.store.operationalAdmissionHint(r.ctx)
	if gotPrimaryOK != wantOK || gotPrimaryToken != wantToken {
		r.failf("final primary admission hint valid=%t ok=%t, model valid=%t ok=%t",
			gotPrimaryToken.Valid(), gotPrimaryOK, wantToken.Valid(), wantOK)
	}
	// A present claim identity reports occupied; an absent identity reports
	// the model's slot answer.
	r.finalSlotCheck("final-slot-occupied", r.f.claims[0][0],
		r.model.requireNewOperationalSlot(r.f.claims[0][0]))
	slotChecked := false
	for c := 0; c < 3 && !slotChecked; c++ {
		for k := 0; k < 4 && !slotChecked; k++ {
			claim := r.f.claims[c][k]
			if _, ok := r.model.record(claim); !ok {
				want := r.model.requireNewOperationalSlot(claim)
				r.finalSlotCheck("final-slot-absent", claim, want)
				slotChecked = true
			}
		}
	}
	future := r.f.nextTime().Add(time.Hour)
	for _, pair := range []int{2, 0} {
		for _, usable := range []bool{true, false} {
			wantCount, wantErr := r.model.operationalExpiryUnverifiable(future, r.f.keys[pair], usable)
			gotCount, gotErr := r.observer.store.operationalExpiryUnverifiable(r.ctx, future,
				operationalExpiryKeyFilter{usable: usable, keys: r.f.keys[pair]})
			r.compareError(fmt.Sprintf("final observer expiry unverifiable pair=%d usable=%t", pair, usable), gotErr, wantErr)
			if gotCount != wantCount {
				r.failf("final observer expiry unverifiable pair=%d usable=%t count=%d, model wants %d",
					pair, usable, gotCount, wantCount)
			}
		}
	}
	finalWant, _ := r.model.operationalExpiryCandidates(future, time.Time{}, false, r.f.keys[2], true, 16)
	finalGot, finalErr := r.observer.store.operationalExpiryCandidates(r.ctx, future, operationalExpiryPosition{},
		operationalExpiryKeyFilter{usable: true, keys: r.f.keys[2]}, 16)
	r.compareError("final observer expiry candidates", finalErr, nil)
	if len(finalGot) != len(finalWant) {
		r.failf("final observer expiry candidates rows=%d, model wants %d", len(finalGot), len(finalWant))
	}
	for i := range finalWant {
		if !finalGot[i].claim.Equal(finalWant[i].claim) || finalGot[i].position.updatedAt != finalWant[i].updatedAt.UnixNano() {
			r.failf("final observer expiry candidate %d differs from model", i)
		}
	}
	probeModel := r.model.clone()
	digest := claimStoreModelDigest(0xf0)
	_, wantReserveErr := probeModel.reserveReplaySealUse(0, r.f.keys[0], digest, true)
	permit, gotErr := r.handle.store.reserveReplaySealUse(r.ctx, r.f.keys[0], digest, true)
	r.compareError("final reserve pair 0", gotErr, wantReserveErr)
	if wantReserveErr == nil && permit == nil {
		r.failf("final reserve pair 0 returned no permit")
	}
	if wantReserveErr != nil && permit != nil {
		r.failf("final reserve pair 0 returned a permit after refusal")
	}
}

func (r *claimStoreModelRun) finalSlotCheck(op string, claim ClaimID, wantErr error) {
	r.t.Helper()
	var gotErr error
	result := r.handle.store.runOperationalTurn(r.ctx, operationalTurnSpec{
		op:      OperationalEstablish,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			gotErr = writer.requireNewOperationalSlot(r.ctx, claim)
			return operationalTurnResult{kind: OperationalNoChange}
		},
	})
	if result.kind != OperationalNoChange {
		r.failf("%s: result kind=%d, want no change", op, result.kind)
	}
	r.compareError(op, gotErr, wantErr)
	r.verifyObserverClaim(op, claim)
}

func TestClaimStoreModelOrders(t *testing.T) {
	seeds := claimStoreModelSeedsFromEnvironment(t)
	constantRun := strings.TrimSpace(os.Getenv(claimStoreModelEnvSeed)) == "" &&
		strings.TrimSpace(os.Getenv(claimStoreModelEnvOrders)) == ""
	factories := map[claimStoreModelStartState]claimStoreConformanceFactory{}
	for _, seed := range seeds {
		state := claimStoreModelStartStateForSeed(seed)
		if _, ok := factories[state]; !ok {
			factories[state] = sqliteStoreModelConformanceFactory(t, state)
		}
	}
	stats := newClaimStoreModelStats()
	t.Cleanup(func() { stats.printAndCheck(t, constantRun) })
	for _, seed := range seeds {
		seed := seed
		factory := factories[claimStoreModelStartStateForSeed(seed)]
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			t.Parallel()
			runClaimStoreModelOrder(t, factory, seed, stats)
		})
	}
}
