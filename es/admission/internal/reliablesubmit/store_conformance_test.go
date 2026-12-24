package reliablesubmit

import (
	"bytes"
	"context"
	"errors"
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
