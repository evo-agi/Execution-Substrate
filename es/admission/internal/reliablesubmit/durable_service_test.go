package reliablesubmit

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

type memoryClaimStore struct {
	claimStore
	mu               sync.Mutex
	records          map[string]durableClaimRecord
	commitUnknownCAS bool
}

func newMemoryClaimStore() *memoryClaimStore {
	return &memoryClaimStore{records: make(map[string]durableClaimRecord)}
}

func (s *memoryClaimStore) establishClaim(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	key := claimMapKey(cmd.record.claim)
	if existing, ok := s.records[key]; ok {
		return establishClaimStoreResult{record: existing.clone(), created: false}, nil
	}
	s.records[key] = cmd.record.clone()
	return establishClaimStoreResult{record: cmd.record.clone(), created: true}, nil
}

func (s *memoryClaimStore) loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[claimMapKey(query.claim)]
	if !ok {
		return durableClaimRecord{}, errClaimStoreNotFound
	}
	return record.clone(), nil
}

func (s *memoryClaimStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	key := claimMapKey(cmd.claim)
	current, ok := s.records[key]
	if !ok {
		return compareAndSwapClaimStoreResult{found: false}, nil
	}
	if current.revision != cmd.expectedRevision || current.retention.state != durableRetentionActive {
		return compareAndSwapClaimStoreResult{record: current.clone(), found: true}, nil
	}
	s.records[key] = cmd.next.clone()
	if s.commitUnknownCAS {
		return compareAndSwapClaimStoreResult{}, errClaimStoreCommitUnknown
	}
	return compareAndSwapClaimStoreResult{record: cmd.next.clone(), applied: true, found: true}, nil
}

func claimMapKey(claim ClaimID) string {
	return string(opaqueRefBytes(claim.caller.ref)) + "\x00" + string(opaqueRefBytes(claim.submitKey.ref))
}

type countingClaimStore struct {
	claimStore
	mu       sync.Mutex
	casCount int
}

func (s *countingClaimStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	s.mu.Lock()
	s.casCount++
	s.mu.Unlock()
	return s.claimStore.compareAndSwapClaim(ctx, cmd)
}

func (s *countingClaimStore) compareAndSwapCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.casCount
}

type fixedLoadClaimStore struct {
	claimStore
	record   durableClaimRecord
	loadErr  error
	casCount int
}

func (s *fixedLoadClaimStore) establishClaim(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error) {
	_ = ctx
	_ = cmd
	return establishClaimStoreResult{}, errClaimStoreInternal
}

func (s *fixedLoadClaimStore) loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error) {
	_ = ctx
	_ = query
	if s.loadErr != nil {
		return durableClaimRecord{}, s.loadErr
	}
	return s.record.clone(), nil
}

func (s *fixedLoadClaimStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	_ = ctx
	_ = cmd
	s.casCount++
	return compareAndSwapClaimStoreResult{}, errClaimStoreInternal
}

type scriptedCASLoserStore struct {
	*memoryClaimStore
	casCount int
	after    func(compareAndSwapClaimCommand) durableClaimRecord
}

func (s *scriptedCASLoserStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	s.casCount++
	key := claimMapKey(cmd.claim)
	current, ok := s.records[key]
	if !ok {
		return compareAndSwapClaimStoreResult{found: false}, nil
	}
	if current.revision != cmd.expectedRevision || current.retention.state != durableRetentionActive {
		return compareAndSwapClaimStoreResult{record: current.clone(), found: true}, nil
	}
	winner := cmd.next.clone()
	if s.after != nil {
		winner = s.after(cmd)
	}
	s.records[key] = winner.clone()
	return compareAndSwapClaimStoreResult{record: winner.clone(), found: true}, nil
}

type manualClaimClock struct {
	now time.Time
}

func (c *manualClaimClock) Now() time.Time {
	return c.now
}

func TestDurableServiceEstablishReplayConflictAndClock(t *testing.T) {
	f := newDurableFixture(t)
	clock := &manualClaimClock{now: f.now}
	service := mustDurableService(t, newMemoryClaimStore(), clock)

	created, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim:    f.claim,
		plan:     f.plan,
		mutation: f.mutation,
	})
	if err != nil {
		t.Fatalf("establishOrLoadClaim: %v", err)
	}
	if created.kind != durableClaimOutcomeEstablished || !created.hasRecord {
		t.Fatalf("created outcome = %+v", created)
	}
	if !created.record.createdAt.Equal(f.now) || !created.record.updatedAt.Equal(f.now) {
		t.Fatalf("service did not use injected clock: %+v", created.record)
	}

	replayed, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim:    f.claim,
		plan:     f.plan,
		mutation: f.nextMut,
	})
	if err != nil {
		t.Fatalf("establish replay: %v", err)
	}
	if replayed.kind != durableClaimOutcomeExactReplay || replayed.underlyingReplayKind != KindPendingBeforeAssignment {
		t.Fatalf("replay outcome = %+v", replayed)
	}

	conflictPlan := mustPrivateBoundPlan(t, f.otherBind, f.witness)
	conflict, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim:    f.claim,
		plan:     conflictPlan,
		mutation: mustPrivateMutationRef(t, []byte("private-conflict-mutation")),
	})
	if err != nil {
		t.Fatalf("establish conflict: %v", err)
	}
	if conflict.kind != durableClaimOutcomeConflict || conflict.hasRecord || conflict.runRefDisclosure != RunRefDisclosureForbidden || conflict.acceptedReferenceAvailable {
		t.Fatalf("conflict disclosed record or accepted reference: %+v", conflict)
	}
}

func TestDurableServiceMutationOrderingAndTombstoneNoReuse(t *testing.T) {
	f := newDurableFixture(t)
	clock := &manualClaimClock{now: f.now}
	store := newMemoryClaimStore()
	service := mustDurableService(t, store, clock)
	created := mustServiceEstablish(t, service, f)

	if _, err := service.recordStagingEvidence(context.Background(), recordStagingEvidenceRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: created.record.revision,
		staging:          f.staging,
		mutation:         mustPrivateMutationRef(t, []byte("private-staging-before-intent")),
	}); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("expected staging before intent to fail, got %v", err)
	}

	clock.now = f.later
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
	if assigned.kind != durableClaimOutcomeAssigned || assigned.record.revision != created.record.revision+1 {
		t.Fatalf("assigned outcome = %+v", assigned)
	}

	stale, err := service.assignRun(context.Background(), assignRunRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: created.record.revision,
		run:              f.run,
		mutation:         mustPrivateMutationRef(t, []byte("private-stale-assignment")),
	})
	if err != nil {
		t.Fatalf("stale assignment: %v", err)
	}
	if stale.kind != durableClaimOutcomeStale {
		t.Fatalf("stale assignment outcome = %+v", stale)
	}

	if _, err := service.assignRun(context.Background(), assignRunRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: assigned.record.revision,
		run:              f.otherRun,
		mutation:         mustPrivateMutationRef(t, []byte("private-different-run")),
	}); !errors.Is(err, ErrRunAssignmentMismatch) {
		t.Fatalf("expected different run assignment mismatch, got %v", err)
	}

	intent, err := service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: assigned.record.revision,
		intent:           f.intent,
		mutation:         mustPrivateMutationRef(t, []byte("private-intent-mutation")),
	})
	if err != nil {
		t.Fatalf("recordProviderEffectIntent: %v", err)
	}
	staging, err := service.recordStagingEvidence(context.Background(), recordStagingEvidenceRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: intent.record.revision,
		staging:          f.staging,
		mutation:         mustPrivateMutationRef(t, []byte("private-staging-mutation")),
	})
	if err != nil {
		t.Fatalf("recordStagingEvidence: %v", err)
	}
	dispatch, err := service.recordProviderDispatchAttempt(context.Background(), recordProviderDispatchAttemptRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: staging.record.revision,
		dispatch:         f.dispatch,
		mutation:         mustPrivateMutationRef(t, []byte("private-dispatch-mutation")),
	})
	if err != nil {
		t.Fatalf("recordProviderDispatchAttempt: %v", err)
	}
	accepted, err := service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: dispatch.record.revision,
		receipt:          f.receipt,
		accepted:         f.observation,
		mutation:         mustPrivateMutationRef(t, []byte("private-accepted-mutation")),
	})
	if err != nil {
		t.Fatalf("acceptWithReceipt: %v", err)
	}
	if accepted.kind != durableClaimOutcomeAccepted || !accepted.acceptedReferenceAvailable {
		t.Fatalf("accepted outcome = %+v", accepted)
	}

	tombstoned, err := service.tombstoneOrExpire(context.Background(), tombstoneClaimRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: accepted.record.revision,
		state:            durableRetentionTombstoned,
		reason:           "retention elapsed",
		mutation:         mustPrivateMutationRef(t, []byte("private-tombstone-mutation")),
	})
	if err != nil {
		t.Fatalf("tombstoneOrExpire: %v", err)
	}
	if tombstoned.kind != durableClaimOutcomeExpiredUnavailable {
		t.Fatalf("tombstone outcome = %+v", tombstoned)
	}
	reuse, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim:    f.claim,
		plan:     f.plan,
		mutation: mustPrivateMutationRef(t, []byte("private-reuse-mutation")),
	})
	if err != nil {
		t.Fatalf("reuse establish: %v", err)
	}
	if reuse.kind != durableClaimOutcomeExpiredUnavailable {
		t.Fatalf("tombstoned claim was reused: %+v", reuse)
	}
}

func TestDurableServiceLatestOperationReplayConflictStaleNoopAndLegacy(t *testing.T) {
	t.Run("assign replay conflict stale and no-op", func(t *testing.T) {
		f := newDurableFixture(t)
		countingStore := &countingClaimStore{claimStore: newMemoryClaimStore()}
		service := mustDurableService(t, countingStore, fixedClaimClock{now: f.now})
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
		if assigned.kind != durableClaimOutcomeAssigned || countingStore.compareAndSwapCount() != 1 {
			t.Fatalf("initial assignment outcome=%+v cas=%d", assigned, countingStore.compareAndSwapCount())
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
		if replayed.kind != durableClaimOutcomeAssigned || !replayed.record.equal(assigned.record) || countingStore.compareAndSwapCount() != 1 {
			t.Fatalf("assignment replay outcome=%+v cas=%d", replayed, countingStore.compareAndSwapCount())
		}

		conflict, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.otherRun,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("same mutation different input conflict: %v", err)
		}
		if conflict.kind != durableClaimOutcomeConflict || conflict.hasRecord || countingStore.compareAndSwapCount() != 1 {
			t.Fatalf("conflict outcome=%+v cas=%d", conflict, countingStore.compareAndSwapCount())
		}

		stale, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         mustPrivateMutationRef(t, []byte("private-stale-after-assign")),
		})
		if err != nil {
			t.Fatalf("stale assignment: %v", err)
		}
		if stale.kind != durableClaimOutcomeStale {
			t.Fatalf("stale assignment outcome = %+v", stale)
		}

		noOp, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			run:              f.run,
			mutation:         mustPrivateMutationRef(t, []byte("private-noop-assignment")),
		})
		if err != nil {
			t.Fatalf("no-op assignment: %v", err)
		}
		if noOp.kind != durableClaimOutcomeAssigned || !noOp.record.latestOperation.equal(assigned.record.latestOperation) || countingStore.compareAndSwapCount() != 1 {
			t.Fatalf("no-op assignment rewrote descriptor or CASed: outcome=%+v cas=%d", noOp, countingStore.compareAndSwapCount())
		}
	})

	t.Run("legacy same mutation unavailable and later mutation upgrades", func(t *testing.T) {
		f := newDurableFixture(t)
		store := newMemoryClaimStore()
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		legacy := created.record.clone()
		legacy.codecVersion = durableClaimCodecVersionLegacy
		var err error
		legacy.latestOperation, err = newLegacyDurableLatestOperationDescriptor(legacy.lastMutation)
		if err != nil {
			t.Fatalf("legacy descriptor: %v", err)
		}
		store.records[claimMapKey(f.claim)] = legacy.clone()

		unavailable, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: legacy.revision,
			run:              f.run,
			mutation:         f.mutation,
		})
		if err != nil {
			t.Fatalf("legacy same-mutation replay: %v", err)
		}
		if unavailable.kind != durableClaimOutcomeUnavailable || unavailable.hasRecord {
			t.Fatalf("legacy same-mutation outcome = %+v", unavailable)
		}

		assigned, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: legacy.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("legacy upgrade assignment: %v", err)
		}
		if assigned.record.codecVersion != durableClaimCodecVersion || !assigned.record.latestOperation.complete() {
			t.Fatalf("legacy row did not upgrade to complete codec v2: %+v", assigned.record)
		}
	})
}

func TestDurableServiceExactLatestOperationReplayCoversMutationKinds(t *testing.T) {
	type replayCase struct {
		name string
		run  func(*testing.T, *durableClaimService, durableFixture)
	}
	for _, tc := range []replayCase{
		{
			name: "assign",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-assign"))
				request := assignRunRequest{claim: f.claim, binding: f.binding, expectedRevision: created.record.revision, run: f.run, mutation: mutation}
				first, err := service.assignRun(context.Background(), request)
				if err != nil {
					t.Fatalf("assignRun: %v", err)
				}
				replayed, err := service.assignRun(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "intent",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-intent"))
				request := recordProviderEffectIntentRequest{claim: f.claim, binding: f.binding, expectedRevision: assigned.record.revision, intent: f.intent, mutation: mutation}
				first, err := service.recordProviderEffectIntent(context.Background(), request)
				if err != nil {
					t.Fatalf("recordProviderEffectIntent: %v", err)
				}
				replayed, err := service.recordProviderEffectIntent(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "staging",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				intent := mustServiceIntent(t, service, f, assigned.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-staging"))
				request := recordStagingEvidenceRequest{claim: f.claim, binding: f.binding, expectedRevision: intent.record.revision, staging: f.staging, mutation: mutation}
				first, err := service.recordStagingEvidence(context.Background(), request)
				if err != nil {
					t.Fatalf("recordStagingEvidence: %v", err)
				}
				replayed, err := service.recordStagingEvidence(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "dispatch",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				intent := mustServiceIntent(t, service, f, assigned.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-dispatch"))
				request := recordProviderDispatchAttemptRequest{claim: f.claim, binding: f.binding, expectedRevision: intent.record.revision, dispatch: f.dispatch, mutation: mutation}
				first, err := service.recordProviderDispatchAttempt(context.Background(), request)
				if err != nil {
					t.Fatalf("recordProviderDispatchAttempt: %v", err)
				}
				replayed, err := service.recordProviderDispatchAttempt(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "provider observation",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				intent := mustServiceIntent(t, service, f, assigned.record.revision)
				dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-provider-observation"))
				request := recordProviderCallObservationRequest{claim: f.claim, binding: f.binding, expectedRevision: dispatch.record.revision, run: f.run, kind: durableProviderObservationPending, observation: f.observation, mutation: mutation}
				first, err := service.recordProviderCallObservation(context.Background(), request)
				if err != nil {
					t.Fatalf("recordProviderCallObservation: %v", err)
				}
				replayed, err := service.recordProviderCallObservation(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "reconciliation",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				intent := mustServiceIntent(t, service, f, assigned.record.revision)
				dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-reconciliation"))
				request := recordReconciliationEvidenceRequest{claim: f.claim, binding: f.binding, expectedRevision: dispatch.record.revision, run: f.run, kind: durableReconciliationPending, reconciliation: f.reconcile, mutation: mutation}
				first, err := service.recordReconciliationEvidence(context.Background(), request)
				if err != nil {
					t.Fatalf("recordReconciliationEvidence: %v", err)
				}
				replayed, err := service.recordReconciliationEvidence(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "accepted",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				intent := mustServiceIntent(t, service, f, assigned.record.revision)
				dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-accepted"))
				request := acceptWithReceiptRequest{claim: f.claim, binding: f.binding, expectedRevision: dispatch.record.revision, receipt: f.receipt, accepted: f.observation, mutation: mutation}
				first, err := service.acceptWithReceipt(context.Background(), request)
				if err != nil {
					t.Fatalf("acceptWithReceipt: %v", err)
				}
				replayed, err := service.acceptWithReceipt(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
				if !replayed.acceptedReferenceAvailable || !replayed.record.phase.receipt.Equal(f.receipt) {
					t.Fatalf("accepted replay did not retain receipt: %+v", replayed)
				}
			},
		},
		{
			name: "provably not accepted",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				assigned := mustServiceAssign(t, service, f, created.record.revision)
				intent := mustServiceIntent(t, service, f, assigned.record.revision)
				dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-not-accepted"))
				request := recordProvablyNotAcceptedRequest{claim: f.claim, binding: f.binding, expectedRevision: dispatch.record.revision, notAccepted: f.observation, mutation: mutation}
				first, err := service.recordProvablyNotAccepted(context.Background(), request)
				if err != nil {
					t.Fatalf("recordProvablyNotAccepted: %v", err)
				}
				replayed, err := service.recordProvablyNotAccepted(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
			},
		},
		{
			name: "tombstone expiry",
			run: func(t *testing.T, service *durableClaimService, f durableFixture) {
				created := mustServiceEstablish(t, service, f)
				mutation := mustPrivateMutationRef(t, []byte("private-replay-tombstone"))
				request := tombstoneClaimRequest{claim: f.claim, binding: f.binding, expectedRevision: created.record.revision, state: durableRetentionTombstoned, reason: "retention elapsed", mutation: mutation}
				first, err := service.tombstoneOrExpire(context.Background(), request)
				if err != nil {
					t.Fatalf("tombstoneOrExpire: %v", err)
				}
				replayed, err := service.tombstoneOrExpire(context.Background(), request)
				assertOperationReplay(t, first, replayed, err)
				different, err := service.tombstoneOrExpire(context.Background(), tombstoneClaimRequest{claim: f.claim, binding: f.binding, expectedRevision: first.record.revision, state: durableRetentionTombstoned, reason: "retention elapsed", mutation: mustPrivateMutationRef(t, []byte("private-later-tombstone"))})
				if err != nil {
					t.Fatalf("different tombstone mutation: %v", err)
				}
				if different.kind != durableClaimOutcomeExpiredUnavailable || different.hasRecord {
					t.Fatalf("different inactive mutation outcome = %+v", different)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
			tc.run(t, service, f)
		})
	}
}

func TestDurableServiceMutationDerivesDescriptorAfterLoadedValidation(t *testing.T) {
	f := newDurableFixture(t)
	valid := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
	corrupt := valid.clone()
	corrupt.codecVersion = durableClaimCodecVersion + 1

	other := newDurableFixture(t)
	other.caller = mustPrivateCallerRef(t, []byte("private-loaded-other-caller"))
	other.claim = mustPrivateClaimID(t, other.caller, other.submitKey)
	other.plan = mustPrivateBoundPlan(t, other.binding, other.witness)
	wrongClaim := mustPrivateRecord(t, mustPrivatePendingBefore(t, other), other)

	tests := []struct {
		name      string
		record    durableClaimRecord
		binding   PlanBinding
		wantErr   error
		wantKind  durableClaimOutcomeKind
		wantNoErr bool
	}{
		{
			name:    "corrupt record before malformed descriptor",
			record:  corrupt,
			binding: f.binding,
			wantErr: errInvalidDurableRecord,
		},
		{
			name:    "loaded claim identity mismatch",
			record:  wrongClaim,
			binding: f.binding,
			wantErr: errClaimStoreCorrupt,
		},
		{
			name:      "plan binding conflict",
			record:    valid,
			binding:   f.otherBind,
			wantKind:  durableClaimOutcomeConflict,
			wantNoErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &fixedLoadClaimStore{record: tc.record}
			service := mustDurableService(t, store, fixedClaimClock{now: f.now})
			builderCalls := 0
			applyCalls := 0
			outcome, err := service.mutate(context.Background(), mutationRequest{
				claim:            f.claim,
				binding:          tc.binding,
				expectedRevision: initialClaimRevision,
				mutation:         f.nextMut,
				operationKind:    durableOperationInvalid,
				operationInput: func() []durableOperationInputPart {
					builderCalls++
					return []durableOperationInputPart{operationPartRunRef(f.run)}
				},
				successKind: durableClaimOutcomeAssigned,
				apply: func(record durableClaimRecord, nowUTC time.Time, operation durableLatestOperationDescriptor) (durableClaimRecord, error) {
					_ = nowUTC
					_ = operation
					applyCalls++
					return record, nil
				},
			})
			if tc.wantNoErr {
				if err != nil {
					t.Fatalf("mutate returned error: %v", err)
				}
				if outcome.kind != tc.wantKind {
					t.Fatalf("outcome kind = %v, want %v", outcome.kind, tc.wantKind)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("mutate error = %v, want %v", err, tc.wantErr)
			}
			if builderCalls != 0 || applyCalls != 0 || store.casCount != 0 {
				t.Fatalf("validation failure called builder=%d apply=%d cas=%d", builderCalls, applyCalls, store.casCount)
			}
		})
	}
}

func TestDurableServiceLoadedClaimIdentityMismatchFailsClosedBeforeReplayApplyCAS(t *testing.T) {
	f := newDurableFixture(t)
	other := newDurableFixture(t)
	other.caller = mustPrivateCallerRef(t, []byte("private-loaded-claim-mismatch-caller"))
	other.claim = mustPrivateClaimID(t, other.caller, other.submitKey)
	other.plan = mustPrivateBoundPlan(t, other.binding, other.witness)

	operation, err := deriveDurableOperationDescriptor(f.nextMut, durableOperationAssignRun, initialClaimRevision, operationPartRunRef(f.run))
	if err != nil {
		t.Fatalf("derive would-be replay descriptor: %v", err)
	}
	pending, err := NewPendingBeforeAssignment(other.claim, other.plan)
	if err != nil {
		t.Fatalf("wrong-claim pending phase: %v", err)
	}
	assigned, err := AssignRun(pending, f.run)
	if err != nil {
		t.Fatalf("wrong-claim assignment phase: %v", err)
	}
	wrongClaimRecord, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase:           assigned,
		revision:        initialClaimRevision + 1,
		createdAt:       f.now,
		updatedAt:       f.later,
		assignedAt:      someClaimTime(f.later),
		retention:       activeDurableRetention(),
		latestOperation: operation,
	})
	if err != nil {
		t.Fatalf("wrong-claim record: %v", err)
	}
	store := &fixedLoadClaimStore{record: wrongClaimRecord}
	service := mustDurableService(t, store, fixedClaimClock{now: f.now})
	builderCalls := 0
	applyCalls := 0
	outcome, err := service.mutate(context.Background(), mutationRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: initialClaimRevision,
		mutation:         f.nextMut,
		operationKind:    durableOperationAssignRun,
		operationInput: func() []durableOperationInputPart {
			builderCalls++
			return []durableOperationInputPart{operationPartRunRef(f.run)}
		},
		successKind: durableClaimOutcomeAssigned,
		apply: func(record durableClaimRecord, nowUTC time.Time, operation durableLatestOperationDescriptor) (durableClaimRecord, error) {
			_ = nowUTC
			_ = operation
			applyCalls++
			return record, nil
		},
	})
	if !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("wrong-claim load error = %v", err)
	}
	if outcome.kind == durableClaimOutcomeAssigned || outcome.hasRecord {
		t.Fatalf("wrong-claim load returned replay/apply outcome: %+v", outcome)
	}
	if builderCalls != 0 || applyCalls != 0 || store.casCount != 0 {
		t.Fatalf("wrong-claim load called builder=%d apply=%d cas=%d", builderCalls, applyCalls, store.casCount)
	}
	message := err.Error()
	for _, forbidden := range []string{
		"private-caller-reference",
		"private-loaded-claim-mismatch-caller",
		"private-submit-key-reference",
	} {
		if stringsContains(message, forbidden) {
			t.Fatalf("wrong-claim error disclosed claim material")
		}
	}
}

func TestDurableServiceCASLoserClassifiesLatestOperation(t *testing.T) {
	t.Run("duplicate loser reloads replay", func(t *testing.T) {
		f := newDurableFixture(t)
		store := &scriptedCASLoserStore{memoryClaimStore: newMemoryClaimStore()}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		outcome, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("assign CAS loser: %v", err)
		}
		if outcome.kind != durableClaimOutcomeAssigned || outcome.record.revision != created.record.revision+1 || store.casCount != 1 {
			t.Fatalf("CAS loser replay outcome=%+v cas=%d", outcome, store.casCount)
		}
	})

	t.Run("same mutation different descriptor conflicts", func(t *testing.T) {
		f := newDurableFixture(t)
		store := &scriptedCASLoserStore{
			memoryClaimStore: newMemoryClaimStore(),
			after: func(cmd compareAndSwapClaimCommand) durableClaimRecord {
				winner := cmd.next.clone()
				operation, err := deriveDurableOperationDescriptor(cmd.next.lastMutation, durableOperationAssignRun, cmd.expectedRevision, operationPartRunRef(f.otherRun))
				if err != nil {
					t.Fatalf("derive conflicting winner descriptor: %v", err)
				}
				winner.latestOperation = operation
				return winner
			},
		}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		outcome, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		if err != nil {
			t.Fatalf("assign CAS conflict: %v", err)
		}
		if outcome.kind != durableClaimOutcomeConflict || outcome.hasRecord || store.casCount != 1 {
			t.Fatalf("CAS conflict outcome=%+v cas=%d", outcome, store.casCount)
		}
	})

	t.Run("duplicate loser reuses one derived descriptor", func(t *testing.T) {
		f := newDurableFixture(t)
		store := &scriptedCASLoserStore{memoryClaimStore: newMemoryClaimStore()}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		builderCalls := 0
		applyCalls := 0
		outcome, err := service.mutate(context.Background(), mutationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			mutation:         f.nextMut,
			operationKind:    durableOperationAssignRun,
			operationInput: func() []durableOperationInputPart {
				builderCalls++
				return []durableOperationInputPart{operationPartRunRef(f.run)}
			},
			successKind: durableClaimOutcomeAssigned,
			apply: func(record durableClaimRecord, nowUTC time.Time, operation durableLatestOperationDescriptor) (durableClaimRecord, error) {
				applyCalls++
				phase, err := record.hydratePhase()
				if err != nil {
					return durableClaimRecord{}, err
				}
				pre, ok := phase.(PreAssignmentPhase)
				if !ok {
					return durableClaimRecord{}, ErrInvalidPhase
				}
				assigned, err := AssignRun(pre, f.run)
				if err != nil {
					return durableClaimRecord{}, err
				}
				return record.withPhaseAndOperation(assigned, operation, nowUTC, someClaimTime(nowUTC), record.effects, record.retention)
			},
		})
		if err != nil {
			t.Fatalf("mutate CAS loser: %v", err)
		}
		if outcome.kind != durableClaimOutcomeAssigned || !outcome.hasRecord {
			t.Fatalf("CAS loser outcome = %+v", outcome)
		}
		if builderCalls != 1 || applyCalls != 1 || store.casCount != 1 {
			t.Fatalf("calls builder=%d apply=%d cas=%d", builderCalls, applyCalls, store.casCount)
		}
	})
}

func TestDurableServiceReloadsAfterCommitOutcomeUnknown(t *testing.T) {
	f := newDurableFixture(t)
	store := newMemoryClaimStore()
	service := mustDurableService(t, store, &manualClaimClock{now: f.now})
	created := mustServiceEstablish(t, service, f)
	store.commitUnknownCAS = true

	assigned, err := service.assignRun(context.Background(), assignRunRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: created.record.revision,
		run:              f.run,
		mutation:         f.nextMut,
	})
	if err != nil {
		t.Fatalf("assignRun with commit unknown but committed state: %v", err)
	}
	if assigned.kind != durableClaimOutcomeAssigned || !assigned.record.lastMutation.equal(f.nextMut) {
		t.Fatalf("commit-unknown reload did not prove success: %+v", assigned)
	}
}

func TestDurableServiceProviderObservationRequiresDispatchAndProgressesPhase(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind durableProviderObservationKind
		want Kind
	}{
		{name: "pending", kind: durableProviderObservationPending, want: KindPendingAfterAssignment},
		{name: "ambiguous", kind: durableProviderObservationAmbiguous, want: KindAmbiguousAfterAssignment},
		{name: "call uncertain", kind: durableProviderObservationCallUncertain, want: KindAmbiguousAfterAssignment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
			created := mustServiceEstablish(t, service, f)
			assigned := mustServiceAssign(t, service, f, created.record.revision)
			intent := mustServiceIntent(t, service, f, assigned.record.revision)
			dispatch := mustServiceDispatch(t, service, f, intent.record.revision)

			outcome, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
				claim:            f.claim,
				binding:          f.binding,
				expectedRevision: dispatch.record.revision,
				run:              f.run,
				kind:             tc.kind,
				observation:      f.observation,
				mutation:         mustPrivateMutationRef(t, []byte("private-provider-"+tc.name)),
			})
			if err != nil {
				t.Fatalf("recordProviderCallObservation: %v", err)
			}
			if outcome.kind != durableClaimOutcomeProviderObservationRecorded || outcome.observationKind != tc.want {
				t.Fatalf("provider observation outcome = %+v, want phase %v", outcome, tc.want)
			}
			if outcome.record.phase.tag == durablePhaseEffectCapableAssigned {
				t.Fatalf("provider observation remained effect-capable assigned")
			}
		})
	}

	t.Run("negative preconditions", func(t *testing.T) {
		f := newDurableFixture(t)
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		if _, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			kind:             durableProviderObservationPending,
			observation:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-provider-before-assignment")),
		}); !errors.Is(err, ErrInvalidPhase) {
			t.Fatalf("provider before assignment error = %v", err)
		}

		assigned := mustServiceAssign(t, service, f, created.record.revision)
		if _, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			run:              f.run,
			kind:             durableProviderObservationPending,
			observation:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-provider-before-intent")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("provider before intent error = %v", err)
		}

		intent := mustServiceIntent(t, service, f, assigned.record.revision)
		dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
		if _, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.otherRun,
			kind:             durableProviderObservationPending,
			observation:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-provider-wrong-run")),
		}); !errors.Is(err, ErrRunAssignmentMismatch) {
			t.Fatalf("provider wrong run error = %v", err)
		}
		if _, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.run,
			kind:             durableProviderObservationPending,
			observation:      durableFactRef{},
			mutation:         mustPrivateMutationRef(t, []byte("private-provider-empty-fact")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("provider empty fact error = %v", err)
		}
	})
}

func TestDurableServiceReconciliationEvidencePreconditionsAndPhase(t *testing.T) {
	t.Run("validated no dispatch evidence", func(t *testing.T) {
		f := newDurableFixture(t)
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		assigned := mustServiceAssign(t, service, f, created.record.revision)
		intent := mustServiceIntent(t, service, f, assigned.record.revision)
		outcome, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: intent.record.revision,
			run:              f.run,
			kind:             durableReconciliationNoDispatch,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-no-dispatch")),
		})
		if err != nil {
			t.Fatalf("recordReconciliationEvidence no dispatch: %v", err)
		}
		if outcome.kind != durableClaimOutcomeReconciliationRecorded || outcome.observationKind != KindEffectCapableAssigned {
			t.Fatalf("no-dispatch reconciliation outcome = %+v", outcome)
		}
	})

	for _, tc := range []struct {
		name string
		kind durableReconciliationKind
		want Kind
	}{
		{name: "pending", kind: durableReconciliationPending, want: KindPendingAfterAssignment},
		{name: "ambiguous", kind: durableReconciliationAmbiguous, want: KindAmbiguousAfterAssignment},
		{name: "inconsistent", kind: durableReconciliationInconsistent, want: KindAmbiguousAfterAssignment},
		{name: "not accepted", kind: durableReconciliationNotAccepted, want: KindProvablyNotAcceptedAfterAssignment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
			created := mustServiceEstablish(t, service, f)
			assigned := mustServiceAssign(t, service, f, created.record.revision)
			intent := mustServiceIntent(t, service, f, assigned.record.revision)
			dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
			outcome, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
				claim:            f.claim,
				binding:          f.binding,
				expectedRevision: dispatch.record.revision,
				run:              f.run,
				kind:             tc.kind,
				reconciliation:   f.reconcile,
				mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-"+tc.name)),
			})
			if err != nil {
				t.Fatalf("recordReconciliationEvidence: %v", err)
			}
			if outcome.kind != durableClaimOutcomeReconciliationRecorded || outcome.observationKind != tc.want {
				t.Fatalf("reconciliation outcome = %+v, want phase %v", outcome, tc.want)
			}
		})
	}

	t.Run("accepted reconciliation requires accepted phase", func(t *testing.T) {
		f := newDurableFixture(t)
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		assigned := mustServiceAssign(t, service, f, created.record.revision)
		intent := mustServiceIntent(t, service, f, assigned.record.revision)
		dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
		if _, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.run,
			kind:             durableReconciliationAccepted,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-accepted-too-early")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("accepted reconciliation before accepted phase error = %v", err)
		}

		accepted, err := service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			receipt:          f.receipt,
			accepted:         f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-accepted-before-reconcile")),
		})
		if err != nil {
			t.Fatalf("acceptWithReceipt: %v", err)
		}
		outcome, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: accepted.record.revision,
			run:              f.run,
			kind:             durableReconciliationAccepted,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-accepted")),
		})
		if err != nil {
			t.Fatalf("record accepted reconciliation: %v", err)
		}
		if outcome.observationKind != KindAccepted {
			t.Fatalf("accepted reconciliation outcome = %+v", outcome)
		}
	})

	t.Run("negative preconditions", func(t *testing.T) {
		f := newDurableFixture(t)
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		if _, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			kind:             durableReconciliationNoDispatch,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-before-assignment")),
		}); !errors.Is(err, ErrInvalidPhase) {
			t.Fatalf("reconciliation before assignment error = %v", err)
		}

		assigned := mustServiceAssign(t, service, f, created.record.revision)
		if _, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			run:              f.run,
			kind:             durableReconciliationNoDispatch,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-before-intent")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("reconciliation before intent error = %v", err)
		}

		intent := mustServiceIntent(t, service, f, assigned.record.revision)
		dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
		if _, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.run,
			kind:             durableReconciliationNoDispatch,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-no-dispatch-after-marker")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("no-dispatch reconciliation after marker error = %v", err)
		}
		if _, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.run,
			kind:             durableReconciliationPending,
			reconciliation:   durableFactRef{},
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-empty-fact")),
		}); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("empty reconciliation fact error = %v", err)
		}
		if _, err := service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: dispatch.record.revision,
			run:              f.otherRun,
			kind:             durableReconciliationPending,
			reconciliation:   f.reconcile,
			mutation:         mustPrivateMutationRef(t, []byte("private-reconcile-wrong-run")),
		}); !errors.Is(err, ErrRunAssignmentMismatch) {
			t.Fatalf("wrong-run reconciliation error = %v", err)
		}
	})
}

func TestDurableServiceCommitUnknownDoesNotFalsePositive(t *testing.T) {
	for _, tc := range []struct {
		name    string
		loadErr error
		after   func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord
	}{
		{name: "reload unavailable", loadErr: errClaimStoreUnavailable},
		{name: "reload corrupt", loadErr: errClaimStoreCorrupt},
		{
			name: "mutation differs",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				next.lastMutation = mustPrivateMutationRef(t, []byte("private-other-mutation"))
				return next
			},
		},
		{
			name: "revision differs",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				next.revision++
				return next
			},
		},
		{
			name: "record differs",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				next.effects.intent = newDurableEffectRefTime(f.intent, f.later)
				return next
			},
		},
		{
			name: "descriptor kind differs",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				operation, err := deriveDurableOperationDescriptor(next.lastMutation, durableOperationRecordProviderEffectIntent, initialClaimRevision, operationPartFactRef(f.intent))
				if err != nil {
					t.Fatalf("derive kind-mismatch descriptor: %v", err)
				}
				next.latestOperation = operation
				return next
			},
		},
		{
			name: "descriptor digest differs",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				operation, err := deriveDurableOperationDescriptor(next.lastMutation, durableOperationAssignRun, initialClaimRevision, operationPartRunRef(f.otherRun))
				if err != nil {
					t.Fatalf("derive digest-mismatch descriptor: %v", err)
				}
				next.latestOperation = operation
				return next
			},
		},
		{
			name: "legacy descriptor differs",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				legacy, err := newLegacyDurableLatestOperationDescriptor(next.lastMutation)
				if err != nil {
					t.Fatalf("legacy descriptor: %v", err)
				}
				next.codecVersion = durableClaimCodecVersionLegacy
				next.latestOperation = legacy
				return next
			},
		},
		{
			name: "later unrelated mutation",
			after: func(t *testing.T, f durableFixture, next durableClaimRecord) durableClaimRecord {
				next.revision++
				next.updatedAt = f.later
				next.lastMutation = mustPrivateMutationRef(t, []byte("private-later-unrelated-mutation"))
				return next
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			initial := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
			store := &scriptedCommitUnknownStore{
				current: initial,
				has:     true,
				loadErr: tc.loadErr,
				after: func(next durableClaimRecord) durableClaimRecord {
					if tc.after == nil {
						return next
					}
					return tc.after(t, f, next)
				},
			}
			service := mustDurableService(t, store, fixedClaimClock{now: f.now})
			outcome, err := service.assignRun(context.Background(), assignRunRequest{
				claim:            f.claim,
				binding:          f.binding,
				expectedRevision: initial.revision,
				run:              f.run,
				mutation:         f.nextMut,
			})
			if err == nil {
				t.Fatalf("commit unknown case returned success: %+v", outcome)
			}
			if outcome.kind == durableClaimOutcomeAssigned {
				t.Fatalf("commit unknown falsely proved assignment: %+v", outcome)
			}
		})
	}
}

type scriptedCommitUnknownStore struct {
	claimStore
	mu       sync.Mutex
	current  durableClaimRecord
	has      bool
	compared bool
	loadErr  error
	after    func(durableClaimRecord) durableClaimRecord
}

func (s *scriptedCommitUnknownStore) establishClaim(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.has {
		return establishClaimStoreResult{record: s.current.clone()}, nil
	}
	s.current = cmd.record.clone()
	s.has = true
	return establishClaimStoreResult{record: s.current.clone(), created: true}, nil
}

func (s *scriptedCommitUnknownStore) loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error) {
	_ = ctx
	_ = query
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.compared && s.loadErr != nil {
		return durableClaimRecord{}, s.loadErr
	}
	if !s.has {
		return durableClaimRecord{}, errClaimStoreNotFound
	}
	return s.current.clone(), nil
}

func (s *scriptedCommitUnknownStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.has {
		return compareAndSwapClaimStoreResult{found: false}, nil
	}
	if s.current.revision != cmd.expectedRevision {
		return compareAndSwapClaimStoreResult{record: s.current.clone(), found: true}, nil
	}
	next := cmd.next.clone()
	if s.after != nil {
		next = s.after(next)
	}
	s.current = next
	s.compared = true
	return compareAndSwapClaimStoreResult{}, errClaimStoreCommitUnknown
}

func mustDurableService(t *testing.T, store claimStore, clock claimClock) *durableClaimService {
	t.Helper()
	service, err := newDurableClaimService(store, clock)
	if err != nil {
		t.Fatalf("newDurableClaimService: %v", err)
	}
	return service
}

func mustServiceEstablish(t *testing.T, service *durableClaimService, f durableFixture) durableClaimOutcome {
	t.Helper()
	outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim:    f.claim,
		plan:     f.plan,
		mutation: f.mutation,
	})
	if err != nil {
		t.Fatalf("establishOrLoadClaim: %v", err)
	}
	return outcome
}

func assertOperationReplay(t *testing.T, first durableClaimOutcome, replayed durableClaimOutcome, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("operation replay: %v", err)
	}
	if replayed.kind != first.kind {
		t.Fatalf("replay kind = %v, want %v", replayed.kind, first.kind)
	}
	if !replayed.hasRecord || !first.hasRecord || !replayed.record.equal(first.record) {
		t.Fatalf("replay record mismatch: first=%+v replayed=%+v", first, replayed)
	}
	if replayed.observationKind != first.observationKind ||
		replayed.runRefDisclosure != first.runRefDisclosure ||
		replayed.acceptedReferenceAvailable != first.acceptedReferenceAvailable {
		t.Fatalf("replay disclosure changed: first=%+v replayed=%+v", first, replayed)
	}
}

type scriptedClaimStore struct {
	claimStore
	establishFn func(context.Context, establishClaimCommand) (establishClaimStoreResult, error)
	loadFn      func(context.Context, loadClaimQuery) (durableClaimRecord, error)
	casFn       func(context.Context, compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error)
}

func (s *scriptedClaimStore) establishClaim(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error) {
	if s.establishFn != nil {
		return s.establishFn(ctx, cmd)
	}
	return s.claimStore.establishClaim(ctx, cmd)
}
func (s *scriptedClaimStore) loadClaim(ctx context.Context, query loadClaimQuery) (durableClaimRecord, error) {
	if s.loadFn != nil {
		return s.loadFn(ctx, query)
	}
	return s.claimStore.loadClaim(ctx, query)
}
func (s *scriptedClaimStore) compareAndSwapClaim(ctx context.Context, cmd compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
	if s.casFn != nil {
		return s.casFn(ctx, cmd)
	}
	return s.claimStore.compareAndSwapClaim(ctx, cmd)
}
func expectedEstablishOperation(
	t *testing.T,
	mutation durableMutationRef,
	initial durablePhaseTag,
	expiresAt optionalClaimTime,
) durableLatestOperationDescriptor {
	t.Helper()
	tag := initial
	if tag == 0 {
		tag = durablePhasePendingBeforeAssignment
	}
	operation, err := deriveDurableOperationDescriptor(
		mutation,
		durableOperationEstablishClaim,
		0,
		operationPartUint16(durableOperationPartInitialPhase, uint16(tag)),
		operationPartOptionalClaimTime(durableOperationPartExpiresAt, expiresAt),
	)
	if err != nil {
		t.Fatalf("derive establish descriptor: %v", err)
	}
	return operation
}
func TestDurableServiceConstructionRequiresStore(t *testing.T) {
	service, err := newDurableClaimService(nil, fixedClaimClock{})
	if service != nil || !errors.Is(err, errClaimStoreInternal) {
		t.Fatalf("nil store constructor: service=%v err=%v", service, err)
	}
}
func TestDurableServiceEstablishPhaseDescriptorExpiryAndLoadedReplay(t *testing.T) {
	f := newDurableFixture(t)
	clock := &manualClaimClock{now: f.now}
	store := newMemoryClaimStore()
	service := mustDurableService(t, store, clock)
	created := mustServiceEstablish(t, service, f)
	if created.kind != durableClaimOutcomeEstablished || !created.hasRecord || created.observationKind != KindPendingBeforeAssignment {
		t.Fatalf("initial establishment outcome = %+v", created)
	}
	if created.record.phase.tag != durablePhasePendingBeforeAssignment || !created.record.expiresAt.equal(noClaimTime()) {
		t.Fatalf("initial establishment record = %+v", created.record)
	}
	if !created.record.latestOperation.equal(expectedEstablishOperation(t, f.mutation, 0, noClaimTime())) {
		t.Fatal("initial establishment descriptor did not bind default phase and absent expiry")
	}
	replayed, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.nextMut})
	if err != nil {
		t.Fatalf("establish replay: %v", err)
	}
	if replayed.kind != durableClaimOutcomeExactReplay ||
		!replayed.hasRecord ||
		replayed.observationKind != KindExactReplay ||
		replayed.underlyingReplayKind != KindPendingBeforeAssignment {
		t.Fatalf("establish replay outcome = %+v", replayed)
	}
	if !replayed.record.equal(created.record) || !replayed.record.lastMutation.equal(f.mutation) {
		t.Fatalf("establish replay rewrote stored record: %+v", replayed.record)
	}
	conflictPlan := mustPrivateBoundPlan(t, f.otherBind, f.witness)
	conflict, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim: f.claim, plan: conflictPlan, mutation: mustPrivateMutationRef(t, []byte("private-establish-conflict")),
	})
	if err != nil {
		t.Fatalf("establish conflict: %v", err)
	}
	if conflict.kind != durableClaimOutcomeConflict || conflict.hasRecord ||
		conflict.observationKind != KindConflict || conflict.runRefDisclosure != RunRefDisclosureForbidden ||
		conflict.acceptedReferenceAvailable {
		t.Fatalf("establish conflict outcome = %+v", conflict)
	}
	ambiguousFixture := f
	ambiguousFixture.submitKey = mustPrivateSubmitKeyRef(t, []byte("private-ambiguous-initial-key"))
	ambiguousFixture.claim = mustPrivateClaimID(t, ambiguousFixture.caller, ambiguousFixture.submitKey)
	expiresAt := someClaimTime(f.later)
	ambiguousMutation := mustPrivateMutationRef(t, []byte("private-ambiguous-initial-mutation"))
	ambiguous, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim: ambiguousFixture.claim, plan: ambiguousFixture.plan, mutation: ambiguousMutation,
		initialPhase: durablePhaseAmbiguousBeforeAssignment, expiresAt: expiresAt,
	})
	if err != nil {
		t.Fatalf("ambiguous initial phase establishment: %v", err)
	}
	if ambiguous.kind != durableClaimOutcomeEstablished || ambiguous.observationKind != KindAmbiguousBeforeAssignment ||
		ambiguous.record.phase.tag != durablePhaseAmbiguousBeforeAssignment || !ambiguous.record.expiresAt.equal(expiresAt) ||
		!ambiguous.record.latestOperation.equal(expectedEstablishOperation(t, ambiguousMutation, durablePhaseAmbiguousBeforeAssignment, expiresAt)) {
		t.Fatalf("ambiguous initial phase outcome = %+v", ambiguous)
	}
	pendingFixture := f
	pendingFixture.submitKey = mustPrivateSubmitKeyRef(t, []byte("private-explicit-pending-key"))
	pendingFixture.claim = mustPrivateClaimID(t, pendingFixture.caller, pendingFixture.submitKey)
	pendingExplicit, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim: pendingFixture.claim, plan: pendingFixture.plan, mutation: mustPrivateMutationRef(t, []byte("private-explicit-pending-mutation")),
		initialPhase: durablePhasePendingBeforeAssignment,
	})
	if err != nil {
		t.Fatalf("explicit pending initial phase: %v", err)
	}
	if pendingExplicit.kind != durableClaimOutcomeEstablished || pendingExplicit.record.phase.tag != durablePhasePendingBeforeAssignment ||
		pendingExplicit.observationKind != KindPendingBeforeAssignment {
		t.Fatalf("explicit pending initial phase outcome = %+v", pendingExplicit)
	}
	invalidFixture := f
	invalidFixture.submitKey = mustPrivateSubmitKeyRef(t, []byte("private-invalid-initial-key"))
	invalidFixture.claim = mustPrivateClaimID(t, invalidFixture.caller, invalidFixture.submitKey)
	beforeRecords := len(store.records)
	_, err = service.establishOrLoadClaim(context.Background(), establishClaimRequest{
		claim:        invalidFixture.claim,
		plan:         invalidFixture.plan,
		mutation:     mustPrivateMutationRef(t, []byte("private-invalid-initial-mutation")),
		initialPhase: durablePhaseAccepted,
	})
	if !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("invalid initial phase error = %v", err)
	}
	if len(store.records) != beforeRecords {
		t.Fatal("invalid initial phase stored a claim")
	}
	assigned, err := service.assignRun(context.Background(), assignRunRequest{
		claim: ambiguousFixture.claim, binding: ambiguousFixture.binding, expectedRevision: ambiguous.record.revision,
		run: f.run, mutation: mustPrivateMutationRef(t, []byte("private-expiring-assign")),
	})
	if err != nil {
		t.Fatalf("assign expiring claim: %v", err)
	}
	if assigned.kind != durableClaimOutcomeAssigned || !assigned.record.expiresAt.equal(expiresAt) {
		t.Fatalf("assignment did not preserve expiry: %+v", assigned)
	}
	clock.now = f.later
	expiredMutation, err := service.assignRun(context.Background(), assignRunRequest{
		claim: ambiguousFixture.claim, binding: ambiguousFixture.binding, expectedRevision: assigned.record.revision,
		run: f.run, mutation: mustPrivateMutationRef(t, []byte("private-expired-mutation")),
	})
	if err != nil {
		t.Fatalf("expired mutation: %v", err)
	}
	if expiredMutation.kind != durableClaimOutcomeExpiredUnavailable || expiredMutation.hasRecord ||
		expiredMutation.observationKind != KindExpiredUnavailable ||
		expiredMutation.runRefDisclosure != RunRefDisclosureForbidden || expiredMutation.acceptedReferenceAvailable {
		t.Fatalf("expired mutation outcome = %+v", expiredMutation)
	}
	expiredLoad, err := service.exactReplayOrLoad(context.Background(), exactReplayRequest{claim: ambiguousFixture.claim, binding: ambiguousFixture.binding})
	if err != nil {
		t.Fatalf("expired exact replay load: %v", err)
	}
	if expiredLoad.kind != durableClaimOutcomeExpiredUnavailable || expiredLoad.hasRecord ||
		expiredLoad.observationKind != KindExpiredUnavailable ||
		expiredLoad.runRefDisclosure != RunRefDisclosureForbidden || expiredLoad.acceptedReferenceAvailable {
		t.Fatalf("expired exact replay load outcome = %+v", expiredLoad)
	}
}
func TestDurableServiceStoreErrorReloadAndCASOutcomes(t *testing.T) {
	f := newDurableFixture(t)
	check := func(t *testing.T, outcome durableClaimOutcome, err, wantErr error, wantKind durableClaimOutcomeKind, wantRecord bool) {
		t.Helper()
		t.Logf("outcome=%+v error=%v", outcome, err)
		if !errors.Is(err, wantErr) || outcome.kind != wantKind || outcome.hasRecord != wantRecord {
			t.Fatalf("outcome=%+v err=%v wantErr=%v wantKind=%v wantRecord=%t", outcome, err, wantErr, wantKind, wantRecord)
		}
	}
	initial := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
	assign := func(t *testing.T, service *durableClaimService, revision claimRevision) (durableClaimOutcome, error) {
		return service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
	}
	t.Run("establish commit unknown reloads committed claim", func(t *testing.T) {
		base := newMemoryClaimStore()
		var stored establishClaimStoreResult
		store := &scriptedClaimStore{claimStore: base, establishFn: func(ctx context.Context, cmd establishClaimCommand) (establishClaimStoreResult, error) {
			var err error
			stored, err = base.establishClaim(ctx, cmd)
			if err != nil {
				return establishClaimStoreResult{}, err
			}
			return establishClaimStoreResult{}, errClaimStoreCommitUnknown
		}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.mutation})
		if err != nil || outcome.kind != durableClaimOutcomeEstablished || !outcome.hasRecord || !outcome.record.equal(stored.record) {
			t.Fatalf("establish reload outcome=%+v err=%v", outcome, err)
		}
	})
	t.Run("establish commit unknown discarded reports unavailable", func(t *testing.T) {
		store := &scriptedClaimStore{claimStore: newMemoryClaimStore(), establishFn: func(context.Context, establishClaimCommand) (establishClaimStoreResult, error) {
			return establishClaimStoreResult{}, errClaimStoreCommitUnknown
		}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.mutation})
		check(t, outcome, err, errClaimStoreCommitUnknown, durableClaimOutcomeUnavailable, false)
	})
	t.Run("establish commit unknown preserves reload error", func(t *testing.T) {
		for _, reloadErr := range []error{errClaimStoreCorrupt, errClaimStoreUnavailable} {
			store := &scriptedClaimStore{claimStore: newMemoryClaimStore(),
				establishFn: func(context.Context, establishClaimCommand) (establishClaimStoreResult, error) {
					return establishClaimStoreResult{}, errClaimStoreCommitUnknown
				},
				loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
					return durableClaimRecord{}, reloadErr
				}}
			service := mustDurableService(t, store, fixedClaimClock{now: f.now})
			outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.mutation})
			check(t, outcome, err, reloadErr, durableClaimOutcomeInvalid, false)
		}
	})
	t.Run("establish store failure is returned", func(t *testing.T) {
		store := &scriptedClaimStore{claimStore: newMemoryClaimStore(), establishFn: func(context.Context, establishClaimCommand) (establishClaimStoreResult, error) {
			return establishClaimStoreResult{}, errClaimStoreUnavailable
		}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.mutation})
		check(t, outcome, err, errClaimStoreUnavailable, durableClaimOutcomeInvalid, false)
	})
	t.Run("establish commit unknown differing reload uses requested binding", func(t *testing.T) {
		conflictPlan := mustPrivateBoundPlan(t, f.otherBind, f.witness)
		conflictPhase, err := NewPendingBeforeAssignment(f.claim, conflictPlan)
		if err != nil {
			t.Fatalf("conflict phase: %v", err)
		}
		winner := mustPrivateRecord(t, conflictPhase, f)
		store := &scriptedClaimStore{claimStore: newMemoryClaimStore(),
			establishFn: func(context.Context, establishClaimCommand) (establishClaimStoreResult, error) {
				return establishClaimStoreResult{}, errClaimStoreCommitUnknown
			},
			loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
				return winner.clone(), nil
			}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.mutation})
		check(t, outcome, err, errClaimStoreCommitUnknown, durableClaimOutcomeUnavailable, false)
	})
	t.Run("mutate missing claim load error is returned", func(t *testing.T) {
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		outcome, err := assign(t, service, initial.revision)
		check(t, outcome, err, errClaimStoreNotFound, durableClaimOutcomeInvalid, false)
	})
	t.Run("mutate CAS error other than unknown is returned", func(t *testing.T) {
		service := mustDurableService(t, &fixedLoadClaimStore{record: initial}, fixedClaimClock{now: f.now})
		outcome, err := assign(t, service, initial.revision)
		check(t, outcome, err, errClaimStoreInternal, durableClaimOutcomeInvalid, false)
	})
	t.Run("CAS missing claim error is preserved", func(t *testing.T) {
		store := &scriptedClaimStore{claimStore: newMemoryClaimStore(),
			loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
				return initial.clone(), nil
			},
			casFn: func(context.Context, compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
				return compareAndSwapClaimStoreResult{found: false}, nil
			}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := assign(t, service, initial.revision)
		check(t, outcome, err, errClaimStoreNotFound, durableClaimOutcomeInvalid, false)
	})
	t.Run("CAS loser binding conflict is conflict not stale", func(t *testing.T) {
		conflictPlan := mustPrivateBoundPlan(t, f.otherBind, f.witness)
		store := &scriptedCASLoserStore{memoryClaimStore: newMemoryClaimStore(), after: func(cmd compareAndSwapClaimCommand) durableClaimRecord {
			phase, err := NewPendingBeforeAssignment(f.claim, conflictPlan)
			if err != nil {
				t.Fatalf("conflict loser phase: %v", err)
			}
			winner, err := newDurableClaimRecord(newDurableClaimRecordInput{
				phase:           phase,
				revision:        cmd.next.revision,
				createdAt:       f.now,
				updatedAt:       f.now,
				retention:       activeDurableRetention(),
				latestOperation: cmd.next.latestOperation,
			})
			if err != nil {
				t.Fatalf("conflict loser record: %v", err)
			}
			return winner
		}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		outcome, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		check(t, outcome, err, nil, durableClaimOutcomeConflict, false)
	})
	t.Run("CAS loser different mutation is stale", func(t *testing.T) {
		store := &scriptedCASLoserStore{memoryClaimStore: newMemoryClaimStore(), after: func(cmd compareAndSwapClaimCommand) durableClaimRecord {
			winner := cmd.next.clone()
			otherMutation := mustPrivateMutationRef(t, []byte("private-cas-loser-other-mutation"))
			operation, err := deriveDurableOperationDescriptor(otherMutation, durableOperationAssignRun, cmd.expectedRevision, operationPartRunRef(f.run))
			if err != nil {
				t.Fatalf("derive loser descriptor: %v", err)
			}
			winner.lastMutation = otherMutation
			winner.latestOperation = operation
			return winner
		}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		outcome, err := service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			run:              f.run,
			mutation:         f.nextMut,
		})
		check(t, outcome, err, nil, durableClaimOutcomeStale, true)
	})
	t.Run("mutate commit unknown reload missing reports unavailable", func(t *testing.T) {
		loads := 0
		store := &scriptedClaimStore{claimStore: newMemoryClaimStore(),
			loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
				loads++
				if loads == 1 {
					return initial.clone(), nil
				}
				return durableClaimRecord{}, errClaimStoreNotFound
			},
			casFn: func(context.Context, compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
				return compareAndSwapClaimStoreResult{}, errClaimStoreCommitUnknown
			}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := assign(t, service, initial.revision)
		if loads != 2 {
			t.Fatalf("unknown commit reload count = %d", loads)
		}
		check(t, outcome, err, errClaimStoreCommitUnknown, durableClaimOutcomeUnavailable, false)
	})
	t.Run("mutate commit unknown differing reload reports unavailable", func(t *testing.T) {
		loads := 0
		store := &scriptedClaimStore{claimStore: newMemoryClaimStore(),
			loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
				loads++
				if loads == 1 {
					return initial.clone(), nil
				}
				advanced := initial.clone()
				advanced.updatedAt = f.later
				return advanced, nil
			},
			casFn: func(context.Context, compareAndSwapClaimCommand) (compareAndSwapClaimStoreResult, error) {
				return compareAndSwapClaimStoreResult{}, errClaimStoreCommitUnknown
			}}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		outcome, err := assign(t, service, initial.revision)
		if loads != 2 {
			t.Fatalf("unknown commit reload count = %d", loads)
		}
		check(t, outcome, err, errClaimStoreCommitUnknown, durableClaimOutcomeUnavailable, true)
	})
	t.Run("other caller record with same binding is corrupt", func(t *testing.T) {
		otherCaller := mustPrivateCallerRef(t, []byte("private-other-caller"))
		otherClaim := mustPrivateClaimID(t, otherCaller, f.submitKey)
		otherPhase, err := NewPendingBeforeAssignment(otherClaim, f.plan)
		if err != nil {
			t.Fatalf("other caller phase: %v", err)
		}
		wrongRecord := mustPrivateRecord(t, otherPhase, f)
		establishService := mustDurableService(t, &scriptedCommitUnknownStore{current: wrongRecord, has: true}, fixedClaimClock{now: f.now})
		outcome, err := establishService.establishOrLoadClaim(context.Background(), establishClaimRequest{claim: f.claim, plan: f.plan, mutation: f.nextMut})
		check(t, outcome, err, errClaimStoreCorrupt, durableClaimOutcomeInvalid, false)
		loadService := mustDurableService(t, &fixedLoadClaimStore{record: wrongRecord}, fixedClaimClock{now: f.now})
		loadOutcome, err := loadService.exactReplayOrLoad(context.Background(), exactReplayRequest{claim: f.claim, binding: f.binding})
		check(t, loadOutcome, err, errClaimStoreCorrupt, durableClaimOutcomeInvalid, false)
	})
	t.Run("exact replay load errors and conflict metadata", func(t *testing.T) {
		missingStore := &scriptedClaimStore{claimStore: newMemoryClaimStore(), loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
			return durableClaimRecord{}, errClaimStoreNotFound
		}}
		missingService := mustDurableService(t, missingStore, fixedClaimClock{now: f.now})
		outcome, err := missingService.exactReplayOrLoad(context.Background(), exactReplayRequest{claim: f.claim, binding: f.binding})
		check(t, outcome, err, errClaimStoreNotFound, durableClaimOutcomeInvalid, false)
		conflictService := mustDurableService(t, &fixedLoadClaimStore{record: initial}, fixedClaimClock{now: f.now})
		conflict, err := conflictService.exactReplayOrLoad(context.Background(), exactReplayRequest{claim: f.claim, binding: f.otherBind})
		check(t, conflict, err, nil, durableClaimOutcomeConflict, false)
		if conflict.observationKind != KindConflict || conflict.runRefDisclosure != RunRefDisclosureForbidden || conflict.acceptedReferenceAvailable {
			t.Fatalf("conflict outcome = %+v", conflict)
		}
	})
	t.Run("zero run on assigned claim is invalid phase", func(t *testing.T) {
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		assigned := mustServiceAssign(t, service, f, created.record.revision)
		outcome, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			run:              RunRef{},
			kind:             durableProviderObservationPending,
			observation:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-zero-run-observation")),
		})
		check(t, outcome, err, ErrInvalidPhase, durableClaimOutcomeInvalid, false)
	})
	t.Run("accept and reject without dispatch are invalid record", func(t *testing.T) {
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		accepted, err := service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			receipt:          f.receipt,
			accepted:         f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-accept-before-dispatch")),
		})
		check(t, accepted, err, errInvalidDurableRecord, durableClaimOutcomeInvalid, false)
		rejected, err := service.recordProvablyNotAccepted(context.Background(), recordProvablyNotAcceptedRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			notAccepted:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-reject-before-dispatch")),
		})
		check(t, rejected, err, errInvalidDurableRecord, durableClaimOutcomeInvalid, false)
	})
	t.Run("accept and reject after terminal decision return candidate phase error", func(t *testing.T) {
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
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
			mutation:         mustPrivateMutationRef(t, []byte("private-accept-terminal")),
		})
		if err != nil || accepted.kind != durableClaimOutcomeAccepted {
			t.Fatalf("accept terminal precondition outcome=%+v err=%v", accepted, err)
		}
		again, err := service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: accepted.record.revision,
			receipt:          f.receipt,
			accepted:         f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-accept-after-accepted")),
		})
		check(t, again, err, ErrInvalidProviderOutcomeCandidatePhase, durableClaimOutcomeInvalid, false)
		reject, err := service.recordProvablyNotAccepted(context.Background(), recordProvablyNotAcceptedRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: accepted.record.revision,
			notAccepted:      f.observation,
			mutation:         mustPrivateMutationRef(t, []byte("private-reject-after-accepted")),
		})
		check(t, reject, err, ErrInvalidProviderOutcomeCandidatePhase, durableClaimOutcomeInvalid, false)
	})
	t.Run("nil operation input builder is refused without apply or CAS", func(t *testing.T) {
		store := &countingClaimStore{claimStore: newMemoryClaimStore()}
		service := mustDurableService(t, store, fixedClaimClock{now: f.now})
		created := mustServiceEstablish(t, service, f)
		casBefore, applied := store.compareAndSwapCount(), false
		outcome, err := service.mutate(context.Background(), mutationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: created.record.revision,
			mutation:         f.nextMut,
			operationKind:    durableOperationAssignRun,
			successKind:      durableClaimOutcomeAssigned,
			apply: func(record durableClaimRecord, _ time.Time, _ durableLatestOperationDescriptor) (durableClaimRecord, error) {
				applied = true
				return record, nil
			}})
		check(t, outcome, err, errInvalidDurableOperationInputBinding, durableClaimOutcomeInvalid, false)
		if applied || store.compareAndSwapCount() != casBefore {
			t.Fatalf("nil operation input applied=%t cas=%d", applied, store.compareAndSwapCount())
		}
	})
}

type serviceMutationCall func(*testing.T, *durableClaimService, durableFixture, durableMutationRef, claimRevision) (durableClaimOutcome, error)
type serviceMutationSetup func(*testing.T, *durableClaimService, durableFixture) durableClaimOutcome

func prepareServiceEstablished(t *testing.T, service *durableClaimService, f durableFixture) durableClaimOutcome {
	t.Helper()
	return mustServiceEstablish(t, service, f)
}
func prepareServiceAssigned(t *testing.T, service *durableClaimService, f durableFixture) durableClaimOutcome {
	t.Helper()
	created := mustServiceEstablish(t, service, f)
	return mustServiceAssign(t, service, f, created.record.revision)
}
func prepareServiceIntent(t *testing.T, service *durableClaimService, f durableFixture) durableClaimOutcome {
	t.Helper()
	assigned := prepareServiceAssigned(t, service, f)
	return mustServiceIntent(t, service, f, assigned.record.revision)
}
func prepareServiceDispatch(t *testing.T, service *durableClaimService, f durableFixture) durableClaimOutcome {
	t.Helper()
	intent := prepareServiceIntent(t, service, f)
	return mustServiceDispatch(t, service, f, intent.record.revision)
}
func callServiceAssign(run func(durableFixture) RunRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.assignRun(context.Background(), assignRunRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			run:              run(f),
		})
	}
}
func callServiceIntent(fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			intent:           fact(f),
		})
	}
}
func callServiceStaging(fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.recordStagingEvidence(context.Background(), recordStagingEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			staging:          fact(f),
		})
	}
}
func callServiceDispatch(fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.recordProviderDispatchAttempt(context.Background(), recordProviderDispatchAttemptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			dispatch:         fact(f),
		})
	}
}
func callServiceProvider(run func(durableFixture) RunRef, kind durableProviderObservationKind, fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			run:              run(f),
			kind:             kind,
			observation:      fact(f),
		})
	}
}
func callServiceReconciliation(run func(durableFixture) RunRef, kind durableReconciliationKind, fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			run:              run(f),
			kind:             kind,
			reconciliation:   fact(f),
		})
	}
}
func callServiceAccept(receipt func(durableFixture) ReceiptRef, fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			receipt:          receipt(f),
			accepted:         fact(f),
		})
	}
}
func callServiceReject(fact func(durableFixture) durableFactRef) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.recordProvablyNotAccepted(context.Background(), recordProvablyNotAcceptedRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			notAccepted:      fact(f),
		})
	}
}
func callServiceTombstone(state durableRetentionState, reason string) serviceMutationCall {
	return func(_ *testing.T, service *durableClaimService, f durableFixture, mutation durableMutationRef, revision claimRevision) (durableClaimOutcome, error) {
		return service.tombstoneOrExpire(context.Background(), tombstoneClaimRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			state:            state,
			reason:           reason,
		})
	}
}
func TestDurableServiceSameMutationChangedInputConflicts(t *testing.T) {
	otherReceipt := mustPrivateReceiptRef(t, []byte("private-receipt-reference-other"))
	fixedStagingFact := durableFactRef{ref: opaqueRef{value: []byte("fixed-conflict-staging-evidence")}}
	fixtureRun := func(f durableFixture) RunRef { return f.run }
	otherRun := func(f durableFixture) RunRef { return f.otherRun }
	fixtureIntent := func(f durableFixture) durableFactRef { return f.intent }
	fixtureStaging := func(f durableFixture) durableFactRef { return f.staging }
	fixtureDispatch := func(f durableFixture) durableFactRef { return f.dispatch }
	fixtureObservation := func(f durableFixture) durableFactRef { return f.observation }
	fixtureReconcile := func(f durableFixture) durableFactRef { return f.reconcile }
	fixtureReceipt := func(f durableFixture) ReceiptRef { return f.receipt }
	otherReceiptRef := func(durableFixture) ReceiptRef { return otherReceipt }
	fixedStagingFirst := func(
		_ *testing.T,
		service *durableClaimService,
		f durableFixture,
		mutation durableMutationRef,
		revision claimRevision,
	) (durableClaimOutcome, error) {
		return service.recordStagingEvidence(context.Background(), recordStagingEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: revision,
			mutation:         mutation,
			staging:          fixedStagingFact,
		})
	}
	fixedStagingPart := func(durableFixture) []durableOperationInputPart {
		return []durableOperationInputPart{
			{
				tag:   durableOperationPartFactRef,
				value: []byte("fixed-conflict-staging-evidence"),
			},
		}
	}
	cases := []struct {
		name     string
		setup    serviceMutationSetup
		first    serviceMutationCall
		second   serviceMutationCall
		parts    func(durableFixture) []durableOperationInputPart
		wantKind durableClaimOutcomeKind
		wantOp   durableOperationKind
	}{
		{
			name:   "assign run",
			setup:  prepareServiceEstablished,
			first:  callServiceAssign(fixtureRun),
			second: callServiceAssign(otherRun),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{operationPartRunRef(f.run)}
			},
			wantKind: durableClaimOutcomeAssigned,
			wantOp:   durableOperationAssignRun,
		},
		{
			name:   "intent fact",
			setup:  prepareServiceAssigned,
			first:  callServiceIntent(fixtureIntent),
			second: callServiceIntent(fixtureStaging),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{operationPartFactRef(f.intent)}
			},
			wantKind: durableClaimOutcomeEffectIntentRecorded,
			wantOp:   durableOperationRecordProviderEffectIntent,
		},
		{
			name:     "staging fact",
			setup:    prepareServiceIntent,
			first:    fixedStagingFirst,
			second:   callServiceStaging(fixtureDispatch),
			parts:    fixedStagingPart,
			wantKind: durableClaimOutcomeStagingEvidenceRecorded,
			wantOp:   durableOperationRecordStagingEvidence,
		},
		{
			name:   "dispatch fact",
			setup:  prepareServiceIntent,
			first:  callServiceDispatch(fixtureDispatch),
			second: callServiceDispatch(fixtureObservation),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{operationPartFactRef(f.dispatch)}
			},
			wantKind: durableClaimOutcomeDispatchAttemptRecorded,
			wantOp:   durableOperationRecordProviderDispatchAttempt,
		},
		{
			name:   "provider observation run",
			setup:  prepareServiceDispatch,
			first:  callServiceProvider(fixtureRun, durableProviderObservationPending, fixtureObservation),
			second: callServiceProvider(otherRun, durableProviderObservationPending, fixtureObservation),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartRunRef(f.run),
					operationPartUint16(durableOperationPartObservationKind, uint16(durableProviderObservationPending)),
					operationPartFactRef(f.observation),
				}
			},
			wantKind: durableClaimOutcomeProviderObservationRecorded,
			wantOp:   durableOperationRecordProviderCallObservation,
		},
		{
			name:   "provider observation kind",
			setup:  prepareServiceDispatch,
			first:  callServiceProvider(fixtureRun, durableProviderObservationPending, fixtureObservation),
			second: callServiceProvider(fixtureRun, durableProviderObservationAmbiguous, fixtureObservation),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartRunRef(f.run),
					operationPartUint16(durableOperationPartObservationKind, uint16(durableProviderObservationPending)),
					operationPartFactRef(f.observation),
				}
			},
			wantKind: durableClaimOutcomeProviderObservationRecorded,
			wantOp:   durableOperationRecordProviderCallObservation,
		},
		{
			name:   "provider observation fact",
			setup:  prepareServiceDispatch,
			first:  callServiceProvider(fixtureRun, durableProviderObservationPending, fixtureObservation),
			second: callServiceProvider(fixtureRun, durableProviderObservationPending, fixtureIntent),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartRunRef(f.run),
					operationPartUint16(durableOperationPartObservationKind, uint16(durableProviderObservationPending)),
					operationPartFactRef(f.observation),
				}
			},
			wantKind: durableClaimOutcomeProviderObservationRecorded,
			wantOp:   durableOperationRecordProviderCallObservation,
		},
		{
			name:   "reconciliation run",
			setup:  prepareServiceDispatch,
			first:  callServiceReconciliation(fixtureRun, durableReconciliationPending, fixtureReconcile),
			second: callServiceReconciliation(otherRun, durableReconciliationPending, fixtureReconcile),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartRunRef(f.run),
					operationPartUint16(durableOperationPartReconciliationKind, uint16(durableReconciliationPending)),
					operationPartFactRef(f.reconcile),
				}
			},
			wantKind: durableClaimOutcomeReconciliationRecorded,
			wantOp:   durableOperationRecordReconciliationEvidence,
		},
		{
			name:   "reconciliation kind",
			setup:  prepareServiceDispatch,
			first:  callServiceReconciliation(fixtureRun, durableReconciliationPending, fixtureReconcile),
			second: callServiceReconciliation(fixtureRun, durableReconciliationAmbiguous, fixtureReconcile),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartRunRef(f.run),
					operationPartUint16(durableOperationPartReconciliationKind, uint16(durableReconciliationPending)),
					operationPartFactRef(f.reconcile),
				}
			},
			wantKind: durableClaimOutcomeReconciliationRecorded,
			wantOp:   durableOperationRecordReconciliationEvidence,
		},
		{
			name:   "reconciliation fact",
			setup:  prepareServiceDispatch,
			first:  callServiceReconciliation(fixtureRun, durableReconciliationPending, fixtureReconcile),
			second: callServiceReconciliation(fixtureRun, durableReconciliationPending, fixtureIntent),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartRunRef(f.run),
					operationPartUint16(durableOperationPartReconciliationKind, uint16(durableReconciliationPending)),
					operationPartFactRef(f.reconcile),
				}
			},
			wantKind: durableClaimOutcomeReconciliationRecorded,
			wantOp:   durableOperationRecordReconciliationEvidence,
		},
		{
			name:   "accept receipt",
			setup:  prepareServiceDispatch,
			first:  callServiceAccept(fixtureReceipt, fixtureObservation),
			second: callServiceAccept(otherReceiptRef, fixtureObservation),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartReceiptRef(f.receipt),
					operationPartFactRef(f.observation),
				}
			},
			wantKind: durableClaimOutcomeAccepted,
			wantOp:   durableOperationAcceptWithReceipt,
		},
		{
			name:   "accept evidence fact",
			setup:  prepareServiceDispatch,
			first:  callServiceAccept(fixtureReceipt, fixtureObservation),
			second: callServiceAccept(fixtureReceipt, fixtureIntent),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartReceiptRef(f.receipt),
					operationPartFactRef(f.observation),
				}
			},
			wantKind: durableClaimOutcomeAccepted,
			wantOp:   durableOperationAcceptWithReceipt,
		},
		{
			name:   "reject fact",
			setup:  prepareServiceDispatch,
			first:  callServiceReject(fixtureObservation),
			second: callServiceReject(fixtureIntent),
			parts: func(f durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{operationPartFactRef(f.observation)}
			},
			wantKind: durableClaimOutcomeProvablyNotAccepted,
			wantOp:   durableOperationRecordProvablyNotAccepted,
		},
		{
			name:   "tombstone state",
			setup:  prepareServiceEstablished,
			first:  callServiceTombstone(durableRetentionTombstoned, "retention elapsed"),
			second: callServiceTombstone(durableRetentionExpired, "retention elapsed"),
			parts: func(durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartUint16(durableOperationPartRetentionState, uint16(durableRetentionTombstoned)),
					operationPartString(durableOperationPartRetentionReason, "retention elapsed"),
				}
			},
			wantKind: durableClaimOutcomeExpiredUnavailable,
			wantOp:   durableOperationTombstoneOrExpire,
		},
		{
			name:   "tombstone reason",
			setup:  prepareServiceEstablished,
			first:  callServiceTombstone(durableRetentionTombstoned, "retention elapsed"),
			second: callServiceTombstone(durableRetentionTombstoned, "other retention reason"),
			parts: func(durableFixture) []durableOperationInputPart {
				return []durableOperationInputPart{
					operationPartUint16(durableOperationPartRetentionState, uint16(durableRetentionTombstoned)),
					operationPartString(durableOperationPartRetentionReason, "retention elapsed"),
				}
			},
			wantKind: durableClaimOutcomeExpiredUnavailable,
			wantOp:   durableOperationTombstoneOrExpire,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			base := newMemoryClaimStore()
			store := &countingClaimStore{claimStore: base}
			clock := &manualClaimClock{now: f.now}
			service := mustDurableService(t, store, clock)
			prepared := tc.setup(t, service, f)
			clock.now = f.later
			revision := prepared.record.revision
			mutation := mustPrivateMutationRef(t, []byte("private-conflict-"+tc.name))
			casBefore := store.compareAndSwapCount()
			first, err := tc.first(t, service, f, mutation, revision)
			if err != nil {
				t.Fatalf("first call: %v", err)
			}
			if first.kind != tc.wantKind ||
				!first.hasRecord ||
				first.record.latestOperation.kind != tc.wantOp ||
				store.compareAndSwapCount() != casBefore+1 {
				t.Fatalf("first outcome=%+v cas=%d wantOp=%v", first, store.compareAndSwapCount(), tc.wantOp)
			}
			expectedOperation, err := deriveDurableOperationDescriptor(mutation, tc.wantOp, revision, tc.parts(f)...)
			if err != nil {
				t.Fatalf("derive operation descriptor: %v", err)
			}
			if !first.record.latestOperation.equal(expectedOperation) {
				t.Fatal("operation descriptor did not bind the committed predecessor revision and inputs")
			}
			var effectAt optionalClaimTime
			switch tc.wantOp {
			case durableOperationRecordProviderEffectIntent:
				effectAt = first.record.effects.intent.at
			case durableOperationRecordStagingEvidence:
				effectAt = first.record.effects.staging.at
			case durableOperationRecordProviderDispatchAttempt:
				effectAt = first.record.effects.dispatch.at
			case durableOperationRecordProviderCallObservation,
				durableOperationAcceptWithReceipt,
				durableOperationRecordProvablyNotAccepted:
				effectAt = first.record.effects.provider.fact.at
			case durableOperationRecordReconciliationEvidence:
				effectAt = first.record.effects.reconciliation.fact.at
			case durableOperationTombstoneOrExpire:
				effectAt = first.record.retention.unavailableAt
			}
			if effectAt.valid && !effectAt.equal(someClaimTime(f.later)) {
				t.Fatalf("effect timestamp = %+v, want %v", effectAt, f.later)
			}
			if !first.record.updatedAt.Equal(f.later) {
				t.Fatalf("updatedAt = %v, want %v", first.record.updatedAt, f.later)
			}
			conflict, err := tc.second(t, service, f, mutation, revision)
			if err != nil {
				t.Fatalf("second call: %v", err)
			}
			if conflict.kind != durableClaimOutcomeConflict ||
				conflict.hasRecord ||
				conflict.observationKind != KindConflict ||
				conflict.runRefDisclosure != RunRefDisclosureForbidden ||
				conflict.acceptedReferenceAvailable ||
				store.compareAndSwapCount() != casBefore+1 {
				t.Fatalf("second outcome=%+v cas=%d", conflict, store.compareAndSwapCount())
			}
			loaded, err := base.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
			if err != nil || !loaded.equal(first.record) {
				t.Fatalf("conflict changed stored record: %v", err)
			}
		})
	}
	t.Run("different operation kinds with same fact conflict", func(t *testing.T) {
		f := newDurableFixture(t)
		service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
		assigned := prepareServiceAssigned(t, service, f)
		mutation := mustPrivateMutationRef(t, []byte("private-cross-kind"))
		first, err := service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			mutation:         mutation,
			intent:           f.intent,
		})
		if err != nil {
			t.Fatalf("intent call: %v", err)
		}
		conflict, err := service.recordStagingEvidence(context.Background(), recordStagingEvidenceRequest{
			claim:            f.claim,
			binding:          f.binding,
			expectedRevision: assigned.record.revision,
			mutation:         mutation,
			staging:          f.intent,
		})
		if err != nil {
			t.Fatalf("staging call: %v", err)
		}
		if conflict.kind != durableClaimOutcomeConflict ||
			conflict.hasRecord ||
			conflict.observationKind != KindConflict {
			t.Fatalf("cross-kind outcome first=%+v conflict=%+v", first, conflict)
		}
	})
}

func TestDurableServiceExistingEffectDuplicatesAndConflicts(t *testing.T) {
	type effectCall func(*testing.T, *durableClaimService, durableFixture, durableMutationRef, claimRevision, durableFactRef) (durableClaimOutcome, error)
	cases := []struct {
		name     string
		setup    serviceMutationSetup
		call     effectCall
		fact     func(durableFixture) durableFactRef
		altFact  func(durableFixture) durableFactRef
		wantKind durableClaimOutcomeKind
	}{
		{
			name: "intent", setup: prepareServiceAssigned,
			call: func(
				_ *testing.T,
				service *durableClaimService,
				f durableFixture,
				mutation durableMutationRef,
				revision claimRevision,
				fact durableFactRef,
			) (durableClaimOutcome, error) {
				return service.recordProviderEffectIntent(context.Background(), recordProviderEffectIntentRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: revision,
					mutation:         mutation,
					intent:           fact,
				})
			},
			fact: func(f durableFixture) durableFactRef { return f.intent }, altFact: func(f durableFixture) durableFactRef { return f.staging },
			wantKind: durableClaimOutcomeEffectIntentRecorded,
		},
		{
			name: "staging", setup: prepareServiceIntent,
			call: func(
				_ *testing.T,
				service *durableClaimService,
				f durableFixture,
				mutation durableMutationRef,
				revision claimRevision,
				fact durableFactRef,
			) (durableClaimOutcome, error) {
				return service.recordStagingEvidence(context.Background(), recordStagingEvidenceRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: revision,
					mutation:         mutation,
					staging:          fact,
				})
			},
			fact: func(f durableFixture) durableFactRef { return f.staging }, altFact: func(f durableFixture) durableFactRef { return f.dispatch },
			wantKind: durableClaimOutcomeStagingEvidenceRecorded,
		},
		{
			name: "dispatch", setup: prepareServiceIntent,
			call: func(
				_ *testing.T,
				service *durableClaimService,
				f durableFixture,
				mutation durableMutationRef,
				revision claimRevision,
				fact durableFactRef,
			) (durableClaimOutcome, error) {
				return service.recordProviderDispatchAttempt(context.Background(), recordProviderDispatchAttemptRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: revision,
					mutation:         mutation,
					dispatch:         fact,
				})
			},
			fact: func(f durableFixture) durableFactRef { return f.dispatch }, altFact: func(f durableFixture) durableFactRef { return f.observation },
			wantKind: durableClaimOutcomeDispatchAttemptRecorded,
		},
		{
			name: "provider observation", setup: prepareServiceDispatch,
			call: func(
				_ *testing.T,
				service *durableClaimService,
				f durableFixture,
				mutation durableMutationRef,
				revision claimRevision,
				fact durableFactRef,
			) (durableClaimOutcome, error) {
				return service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: revision,
					mutation:         mutation,
					run:              f.run,
					kind:             durableProviderObservationPending,
					observation:      fact,
				})
			},
			fact: func(f durableFixture) durableFactRef { return f.observation }, altFact: func(f durableFixture) durableFactRef { return f.intent },
			wantKind: durableClaimOutcomeProviderObservationRecorded,
		},
		{
			name: "reconciliation", setup: prepareServiceDispatch,
			call: func(
				_ *testing.T,
				service *durableClaimService,
				f durableFixture,
				mutation durableMutationRef,
				revision claimRevision,
				fact durableFactRef,
			) (durableClaimOutcome, error) {
				return service.recordReconciliationEvidence(context.Background(), recordReconciliationEvidenceRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: revision,
					mutation:         mutation,
					run:              f.run,
					kind:             durableReconciliationPending,
					reconciliation:   fact,
				})
			},
			fact: func(f durableFixture) durableFactRef { return f.reconcile }, altFact: func(f durableFixture) durableFactRef { return f.intent },
			wantKind: durableClaimOutcomeReconciliationRecorded,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			base := newMemoryClaimStore()
			store := &countingClaimStore{claimStore: base}
			service := mustDurableService(t, store, fixedClaimClock{now: f.now})
			prepared := tc.setup(t, service, f)
			revision := prepared.record.revision
			firstMutation := mustPrivateMutationRef(t, []byte("private-effect-first-"+tc.name))
			first, err := tc.call(t, service, f, firstMutation, revision, tc.fact(f))
			if err != nil {
				t.Fatalf("first effect: %v", err)
			}
			if first.kind != tc.wantKind || !first.hasRecord {
				t.Fatalf("first effect outcome = %+v", first)
			}
			casCount := store.compareAndSwapCount()
			duplicateMutation := mustPrivateMutationRef(t, []byte("private-effect-duplicate-"+tc.name))
			duplicate, err := tc.call(t, service, f, duplicateMutation, first.record.revision, tc.fact(f))
			if err != nil {
				t.Fatalf("duplicate effect: %v", err)
			}
			if duplicate.kind != tc.wantKind || !duplicate.hasRecord || !duplicate.record.equal(first.record) ||
				duplicate.record.lastMutation.equal(duplicateMutation) || store.compareAndSwapCount() != casCount {
				t.Fatalf("duplicate effect outcome=%+v cas=%d", duplicate, store.compareAndSwapCount())
			}
			conflict, err := tc.call(t, service, f, mustPrivateMutationRef(t, []byte("private-effect-conflict-"+tc.name)), first.record.revision, tc.altFact(f))
			t.Logf("conflicting %s error: %v", tc.name, err)
			if !errors.Is(err, errInvalidDurableRecord) || conflict.hasRecord || store.compareAndSwapCount() != casCount {
				t.Fatalf("conflicting effect outcome=%+v err=%v cas=%d", conflict, err, store.compareAndSwapCount())
			}
			loaded, err := base.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
			if err != nil || !loaded.equal(first.record) {
				t.Fatalf("effect conflict changed stored record: %v", err)
			}
		})
	}
}
func TestDurableServiceTombstonePreservesRequestedRetentionState(t *testing.T) {
	f := newDurableFixture(t)
	clock := &manualClaimClock{now: f.now}
	service := mustDurableService(t, newMemoryClaimStore(), clock)
	created := mustServiceEstablish(t, service, f)
	clock.now = f.later
	outcome, err := service.tombstoneOrExpire(context.Background(), tombstoneClaimRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: created.record.revision,
		state:            durableRetentionExpired,
		reason:           "retention elapsed",
		mutation:         f.nextMut,
	})
	if err != nil {
		t.Fatalf("tombstone expiry: %v", err)
	}
	if outcome.kind != durableClaimOutcomeExpiredUnavailable ||
		!outcome.hasRecord ||
		outcome.acceptedReferenceAvailable ||
		outcome.record.retention.state != durableRetentionExpired ||
		!outcome.record.retention.unavailableAt.equal(someClaimTime(f.later)) ||
		!outcome.record.updatedAt.Equal(f.later) ||
		outcome.record.retention.reason != "retention elapsed" {
		t.Fatalf("tombstone expiry outcome = %+v", outcome)
	}
}

func TestDurableServiceTerminalEvidenceConstructorsRequireEveryField(t *testing.T) {
	f := newDurableFixture(t)
	run := NewFixtureRunRef([32]byte{11})
	marker := NewFixtureFactRef([32]byte{12})
	fact := NewFixtureFactRef([32]byte{23})
	receipt := NewFixtureReceiptRef([32]byte{24})
	validClaim, validRun, validMarker, validFact, validReceipt := f.claim, run, marker, fact, receipt
	cases := []struct {
		name      string
		claim     ClaimID
		run       FixtureRunRef
		marker    FixtureFactRef
		fact      FixtureFactRef
		receipt   FixtureReceiptRef
		notAccept bool
	}{
		{"accepted zero claim", ClaimID{}, validRun, validMarker, validFact, validReceipt, false},
		{"accepted zero run", validClaim, FixtureRunRef{}, validMarker, validFact, validReceipt, false},
		{"accepted zero marker", validClaim, validRun, FixtureFactRef{}, validFact, validReceipt, false},
		{"accepted zero fact", validClaim, validRun, validMarker, FixtureFactRef{}, validReceipt, false},
		{"accepted zero receipt", validClaim, validRun, validMarker, validFact, FixtureReceiptRef{}, false},
		{"not-accepted zero claim", ClaimID{}, validRun, validMarker, validFact, FixtureReceiptRef{}, true},
		{"not-accepted zero run", validClaim, FixtureRunRef{}, validMarker, validFact, FixtureReceiptRef{}, true},
		{"not-accepted zero marker", validClaim, validRun, FixtureFactRef{}, validFact, FixtureReceiptRef{}, true},
		{"not-accepted zero fact", validClaim, validRun, validMarker, FixtureFactRef{}, FixtureReceiptRef{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.notAccept {
				_, err = NewFixtureNotAcceptedEvidence(tc.claim, tc.run, tc.marker, tc.fact)
			} else {
				_, err = NewFixtureAcceptedEvidence(tc.claim, tc.run, tc.marker, tc.fact, tc.receipt)
			}
			t.Logf("%s error: %v", tc.name, err)
			if !errors.Is(err, errClaimStoreUnavailable) {
				t.Fatalf("%s error = %v", tc.name, err)
			}
		})
	}
}
func TestDurableServiceMalformedFixtureCommands(t *testing.T) {
	fact := NewFixtureFactRef([32]byte{14})
	run := NewFixtureRunRef([32]byte{11})
	marker := NewFixtureFactRef([32]byte{12})
	pending := func(t *testing.T) *progressTestFixture {
		f := progressFixture(t)
		f.establish(FixturePendingBeforeAssignment)
		return f
	}
	assigned := func(t *testing.T) *progressTestFixture {
		f := progressFixture(t)
		f.assignAndIntent(FixturePendingBeforeAssignment)
		return f
	}
	marked := func(t *testing.T) *progressTestFixture {
		f := assigned(t)
		f.step(3, 3, f.markerCommand(), FixtureAssigned)
		return f
	}
	cases := []struct {
		name  string
		setup func(*testing.T) *progressTestFixture
		rev   int64
		cmd   FixtureProgressCommand
	}{
		{"assign zero run", pending, 1, FixtureAssignRun{Run: FixtureRunRef{}}},
		{"intent zero fact", pending, 1, FixtureRecordIntent{Fact: FixtureFactRef{}}},
		{"staging zero fact", assigned, 3, FixtureRecordStaging{Fact: FixtureFactRef{}}},
		{"marker zero run", assigned, 3, FixtureRecordMarker{Run: FixtureRunRef{}, Marker: marker}},
		{"marker zero fact", assigned, 3, FixtureRecordMarker{Run: run, Marker: FixtureFactRef{}}},
		{"provider invalid kind", marked, 4, FixtureRecordProvider{Run: run, Kind: FixtureProviderKind(0), Fact: fact}},
		{"provider zero run", marked, 4, FixtureRecordProvider{Run: FixtureRunRef{}, Kind: FixtureProviderPending, Fact: fact}},
		{"provider zero fact", marked, 4, FixtureRecordProvider{Run: run, Kind: FixtureProviderPending, Fact: FixtureFactRef{}}},
		{"reconciliation invalid kind", marked, 4, FixtureRecordReconciliation{Run: run, Kind: FixtureReconciliationKind(0), Fact: fact}},
		{"reconciliation high kind", marked, 4, FixtureRecordReconciliation{Run: run, Kind: FixtureReconciliationKind(7), Fact: fact}},
		{"reconciliation zero run", marked, 4, FixtureRecordReconciliation{Run: FixtureRunRef{}, Kind: FixtureReconciledPending, Fact: fact}},
		{"reconciliation zero fact", marked, 4, FixtureRecordReconciliation{Run: run, Kind: FixtureReconciledPending, Fact: FixtureFactRef{}}},
		{"unknown command", pending, 1, nil},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.setup(t)
			before := f.record()
			state, p, err := f.apply(tc.rev, byte(50+i), tc.cmd)
			t.Logf("%s error: %v", tc.name, err)
			if !errors.Is(err, errClaimStoreUnavailable) || state != FixtureProgressRefused ||
				p.Revision() != 0 || p.Phase() != 0 || !before.equal(f.record()) {
				t.Fatalf("malformed command outcome=%d revision=%d phase=%d err=%v", state, p.Revision(), p.Phase(), err)
			}
		})
	}
}
func TestDurableServiceFixtureMarkerDescriptorBindsRun(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	after := f.step(3, 80, f.markerCommand(), FixtureAssigned)
	conflictCommand := FixtureRecordMarker{Run: NewFixtureRunRef([32]byte{99}), Marker: f.marker}
	state, p, err := f.apply(3, 80, conflictCommand)
	if err != nil || state != FixtureProgressConflict || p.Revision() != 0 || !after.equal(f.record()) {
		t.Fatalf("changed marker run replay: state=%d revision=%d err=%v", state, p.Revision(), err)
	}
}
func TestDurableServiceApplyFixtureProgressRefusesInvalidIdentityAndConfirmationAccess(t *testing.T) {
	t.Run("invalid expected or mutation", func(t *testing.T) {
		f := progressFixture(t)
		f.establish(FixturePendingBeforeAssignment)
		before := f.record()
		for i, tc := range []struct {
			name     string
			expected int64
			mutation FixtureMutationRef
		}{
			{"zero expected", 0, NewFixtureMutationRef([32]byte{50})},
			{"negative expected", -1, NewFixtureMutationRef([32]byte{51})},
			{"zero mutation", 1, FixtureMutationRef{}},
		} {
			var state FixtureProgressDisposition
			var p FixtureProgress
			var opErr error
			outer, err := f.use(f.verify, func(ctx context.Context, access *ProgressAccess) error {
				state, p, opErr = f.custody.ApplyFixtureProgress(ctx, access, tc.expected, tc.mutation, FixtureAssignRun{Run: f.run})
				return nil
			})
			if err != nil || outer != FixtureProgressCurrent {
				t.Fatalf("outer use %s: status=%d err=%v", tc.name, outer, err)
			}
			t.Logf("%s error: %v", tc.name, opErr)
			if !errors.Is(opErr, errClaimStoreUnavailable) || state != FixtureProgressRefused || p.Revision() != 0 {
				t.Fatalf("invalid input %d: state=%d revision=%d err=%v", i, state, p.Revision(), opErr)
			}
		}
		if !before.equal(f.record()) {
			t.Fatal("invalid ApplyFixtureProgress input changed record")
		}
	})
	t.Run("confirmation access refuses mutation", func(t *testing.T) {
		f := progressFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		l, frozen, published := f.prepare(ctx, FixturePendingBeforeAssignment)
		store := f.custody.custody.sqliteStore()
		store.claimCommit = func(callCtx context.Context, conn *sql.Conn) error {
			err := commit(callCtx, conn)
			if err != nil {
				return err
			}
			return errors.New("lost establishment commit response")
		}
		attempt, status, err := f.custody.EstablishProgress(ctx, frozen, published)
		store.claimCommit = nil
		if !errors.Is(err, errClaimStoreCommitUnknown) || status != FixtureProgressWriteUnknown || attempt.token == nil {
			t.Fatalf("establishment precondition: status=%d err=%v", status, err)
		}
		before := f.record()
		var gotState FixtureProgressDisposition
		var gotProgress FixtureProgress
		var gotErr error
		finalStatus, err := f.custody.WithAuthenticatedProgressOriginal(ctx, l, f.keys, f.intent, attempt, f.verify, func(access *ProgressAccess) error {
			gotState, gotProgress, gotErr = f.custody.ApplyFixtureProgress(ctx, access, 1, NewFixtureMutationRef([32]byte{61}), FixtureAssignRun{Run: f.run})
			return nil
		})
		if err != nil || finalStatus != FixtureProgressOwnCommitConfirmed {
			t.Fatalf("confirmation use: status=%d err=%v", finalStatus, err)
		}
		if !errors.Is(gotErr, errClaimStoreUnavailable) || gotState != FixtureProgressRefused || gotProgress.Revision() != 0 {
			t.Fatalf("confirmation mutation outcome=%d revision=%d err=%v", gotState, gotProgress.Revision(), gotErr)
		}
		if !before.equal(f.record()) {
			t.Fatal("confirmation access mutation changed record")
		}
	})
}
func TestDurableServiceMutationRechecksOriginalAfterCommit(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	calls := 0
	var state FixtureProgressDisposition
	var p FixtureProgress
	var opErr error
	verify := func(view *ProgressOriginalView) (ProgressOriginalMatch, error) {
		calls++
		if calls == 2 {
			return ProgressOriginalMatch{}, errClaimStoreUnavailable
		}
		return f.verify(view)
	}
	outer, outerErr := f.use(verify, func(ctx context.Context, access *ProgressAccess) error {
		state, p, opErr = f.custody.ApplyFixtureProgress(
			ctx,
			access,
			3,
			NewFixtureMutationRef([32]byte{55}),
			f.markerCommand(),
		)
		return opErr
	})
	if calls != 2 {
		t.Fatalf("original verify calls = %d", calls)
	}
	t.Logf("outer use status=%d error=%v", outer, outerErr)
	if outer != FixtureProgressCurrent || outerErr != errClaimStoreUnavailable {
		t.Fatalf("outer use status=%d error=%v", outer, outerErr)
	}
	if state != FixtureProgressCommitted || p.Revision() != 0 || !errors.Is(opErr, errClaimStoreUnavailable) {
		t.Fatalf("post-commit verification failure outcome=%d revision=%d err=%v", state, p.Revision(), opErr)
	}
	r := f.record()
	if r.revision != 4 || !r.effects.dispatch.present() {
		t.Fatalf("committed mutation was not retained: revision=%d", r.revision)
	}
}

func runFixtureServiceWithRecord(
	t *testing.T,
	f *progressTestFixture,
	crafted durableClaimRecord,
	call func(context.Context, *durableClaimService, *progressAccessState) (durableClaimOutcome, error),
) (durableClaimOutcome, error) {
	t.Helper()
	original := f.record()
	baseStore := f.custody.custody.store
	override := &scriptedClaimStore{
		claimStore: baseStore,
		loadFn: func(context.Context, loadClaimQuery) (durableClaimRecord, error) {
			return crafted.clone(), nil
		},
	}
	f.custody.custody.store = override
	defer func() {
		f.custody.custody.store = baseStore
	}()
	state := &progressAccessState{
		issuer:   f.custody,
		life:     &progressOriginalLifetime{ctx: context.Background()},
		original: original,
		keys:     f.keys,
	}
	service, err := newDurableClaimService(override, fixedClaimClock{now: original.updatedAt})
	if err != nil {
		t.Fatalf("newDurableClaimService: %v", err)
	}
	return call(context.Background(), service, state)
}

func TestDurableServiceEarlyEffectChecksRefuseExistingEffectOnInconsistentRecord(t *testing.T) {
	t.Run("staging requires intent", func(t *testing.T) {
		f := progressFixture(t)
		f.assignAndIntent(FixturePendingBeforeAssignment)
		original := f.record()
		fact := NewFixtureFactRef([32]byte{0x31}).value
		crafted := original.clone()
		crafted.effects = durableEffectFacts{
			staging: newDurableEffectRefTime(fact, original.updatedAt),
		}
		request := recordStagingEvidenceRequest{
			claim:            original.claim,
			binding:          original.plan.Binding(),
			expectedRevision: crafted.revision,
			mutation:         durableMutationRef{ref: opaqueRef{value: []byte("fixed-staging-without-intent")}},
			staging:          fact,
		}
		outcome, err := runFixtureServiceWithRecord(
			t,
			f,
			crafted,
			func(ctx context.Context, service *durableClaimService, state *progressAccessState) (durableClaimOutcome, error) {
				request.progress = state
				return service.recordStagingEvidence(ctx, request)
			},
		)
		t.Logf("staging without intent error: %v", err)
		if !errors.Is(err, errInvalidDurableRecord) || outcome.hasRecord {
			t.Fatalf("staging without intent outcome=%+v err=%v", outcome, err)
		}
		if !original.equal(f.record()) {
			t.Fatal("staging without intent changed the stored record")
		}
	})
	t.Run("provider observation requires intent", func(t *testing.T) {
		f := progressFixture(t)
		f.assignAndIntent(FixturePendingBeforeAssignment)
		original := f.record()
		dispatchFact := NewFixtureFactRef([32]byte{0x32}).value
		observationFact := NewFixtureFactRef([32]byte{0x33}).value
		crafted := original.clone()
		crafted.effects = durableEffectFacts{
			dispatch: newDurableEffectRefTime(dispatchFact, original.updatedAt),
			provider: durableProviderObservation{
				kind: durableProviderObservationPending,
				fact: newDurableEffectRefTime(observationFact, original.updatedAt),
			},
		}
		request := recordProviderCallObservationRequest{
			claim:            original.claim,
			binding:          original.plan.Binding(),
			expectedRevision: crafted.revision,
			mutation:         durableMutationRef{ref: opaqueRef{value: []byte("fixed-provider-without-intent")}},
			run:              f.run.value,
			kind:             durableProviderObservationPending,
			observation:      observationFact,
		}
		outcome, err := runFixtureServiceWithRecord(
			t,
			f,
			crafted,
			func(ctx context.Context, service *durableClaimService, state *progressAccessState) (durableClaimOutcome, error) {
				request.progress = state
				return service.recordProviderCallObservation(ctx, request)
			},
		)
		t.Logf("provider observation without intent error: %v", err)
		if !errors.Is(err, errInvalidDurableRecord) || outcome.hasRecord {
			t.Fatalf("provider observation without intent outcome=%+v err=%v", outcome, err)
		}
		if !original.equal(f.record()) {
			t.Fatal("provider observation without intent changed the stored record")
		}
	})
	t.Run("provider observation requires dispatch", func(t *testing.T) {
		f := progressFixture(t)
		f.assignAndIntent(FixturePendingBeforeAssignment)
		original := f.record()
		observationFact := NewFixtureFactRef([32]byte{0x34}).value
		crafted := original.clone()
		crafted.effects.provider = durableProviderObservation{
			kind: durableProviderObservationPending,
			fact: newDurableEffectRefTime(observationFact, original.updatedAt),
		}
		request := recordProviderCallObservationRequest{
			claim:            original.claim,
			binding:          original.plan.Binding(),
			expectedRevision: crafted.revision,
			mutation:         durableMutationRef{ref: opaqueRef{value: []byte("fixed-provider-without-dispatch")}},
			run:              f.run.value,
			kind:             durableProviderObservationPending,
			observation:      observationFact,
		}
		outcome, err := runFixtureServiceWithRecord(
			t,
			f,
			crafted,
			func(ctx context.Context, service *durableClaimService, state *progressAccessState) (durableClaimOutcome, error) {
				request.progress = state
				return service.recordProviderCallObservation(ctx, request)
			},
		)
		t.Logf("provider observation without dispatch error: %v", err)
		if !errors.Is(err, errInvalidDurableRecord) || outcome.hasRecord {
			t.Fatalf("provider observation without dispatch outcome=%+v err=%v", outcome, err)
		}
		if !original.equal(f.record()) {
			t.Fatal("provider observation without dispatch changed the stored record")
		}
	})
	t.Run("reconciliation requires intent", func(t *testing.T) {
		f := progressFixture(t)
		f.assignAndIntent(FixturePendingBeforeAssignment)
		original := f.record()
		dispatchFact := NewFixtureFactRef([32]byte{0x35}).value
		reconciliationFact := NewFixtureFactRef([32]byte{0x36}).value
		crafted := original.clone()
		crafted.effects = durableEffectFacts{
			dispatch: newDurableEffectRefTime(dispatchFact, original.updatedAt),
			reconciliation: durableReconciliationFact{
				kind: durableReconciliationPending,
				fact: newDurableEffectRefTime(reconciliationFact, original.updatedAt),
			},
		}
		request := recordReconciliationEvidenceRequest{
			claim:            original.claim,
			binding:          original.plan.Binding(),
			expectedRevision: crafted.revision,
			mutation:         durableMutationRef{ref: opaqueRef{value: []byte("fixed-reconciliation-without-intent")}},
			run:              f.run.value,
			kind:             durableReconciliationPending,
			reconciliation:   reconciliationFact,
		}
		outcome, err := runFixtureServiceWithRecord(
			t,
			f,
			crafted,
			func(ctx context.Context, service *durableClaimService, state *progressAccessState) (durableClaimOutcome, error) {
				request.progress = state
				return service.recordReconciliationEvidence(ctx, request)
			},
		)
		t.Logf("reconciliation without intent error: %v", err)
		if !errors.Is(err, errInvalidDurableRecord) || outcome.hasRecord {
			t.Fatalf("reconciliation without intent outcome=%+v err=%v", outcome, err)
		}
		if !original.equal(f.record()) {
			t.Fatal("reconciliation without intent changed the stored record")
		}
	})
}

func TestDurableServiceProviderCallObservationRefusesTerminalKindsOnExistingProvider(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     durableProviderObservationKind
		accepted bool
	}{
		{"accepted", durableProviderObservationAccepted, true},
		{"not accepted", durableProviderObservationNotAccepted, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDurableFixture(t)
			service := mustDurableService(t, newMemoryClaimStore(), fixedClaimClock{now: f.now})
			created := mustServiceEstablish(t, service, f)
			assigned := mustServiceAssign(t, service, f, created.record.revision)
			intent := mustServiceIntent(t, service, f, assigned.record.revision)
			dispatch := mustServiceDispatch(t, service, f, intent.record.revision)
			var terminal durableClaimOutcome
			var err error
			if tc.accepted {
				terminal, err = service.acceptWithReceipt(context.Background(), acceptWithReceiptRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: dispatch.record.revision,
					mutation:         mustPrivateMutationRef(t, []byte("private-terminal-accept-before-kind")),
					receipt:          f.receipt,
					accepted:         f.observation,
				})
			} else {
				terminal, err = service.recordProvablyNotAccepted(context.Background(), recordProvablyNotAcceptedRequest{
					claim:            f.claim,
					binding:          f.binding,
					expectedRevision: dispatch.record.revision,
					mutation:         mustPrivateMutationRef(t, []byte("private-terminal-reject-before-kind")),
					notAccepted:      f.observation,
				})
			}
			if err != nil {
				t.Fatalf("terminal precondition: %v", err)
			}
			outcome, err := service.recordProviderCallObservation(context.Background(), recordProviderCallObservationRequest{
				claim:            f.claim,
				binding:          f.binding,
				expectedRevision: terminal.record.revision,
				mutation:         mustPrivateMutationRef(t, []byte("private-provider-terminal-kind")),
				run:              f.run,
				kind:             tc.kind,
				observation:      f.observation,
			})
			t.Logf("terminal provider observation kind error: %v", err)
			if !errors.Is(err, errInvalidDurableRecord) || outcome.hasRecord {
				t.Fatalf("terminal provider observation kind outcome=%+v err=%v", outcome, err)
			}
		})
	}
}

func TestDurableServiceApplyFixtureProgressRefusesClosedCustody(t *testing.T) {
	f := progressFixture(t)
	f.establish(FixturePendingBeforeAssignment)
	var state FixtureProgressDisposition
	var progress FixtureProgress
	var opErr error
	outer, err := f.use(f.verify, func(ctx context.Context, access *ProgressAccess) error {
		err := f.custody.Close()
		if err != nil {
			return err
		}
		state, progress, opErr = f.custody.ApplyFixtureProgress(
			ctx,
			access,
			1,
			NewFixtureMutationRef([32]byte{0x60}),
			FixtureAssignRun{Run: f.run},
		)
		return nil
	})
	if outer != FixtureProgressCurrent || err != nil {
		t.Fatalf("outer closed custody use: status=%d err=%v", outer, err)
	}
	t.Logf("closed custody error: %v", opErr)
	if !errors.Is(opErr, errClaimStoreUnavailable) || state != FixtureProgressRefused || progress.Revision() != 0 {
		t.Fatalf("closed custody outcome=%d revision=%d err=%v", state, progress.Revision(), opErr)
	}
}

func TestDurableServiceFixtureMutationRejectsEndedAccessLifetimeBeforeCAS(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	before := f.record()
	var state FixtureProgressDisposition
	var progress FixtureProgress
	var opErr error
	outer, err := f.use(f.verify, func(ctx context.Context, access *ProgressAccess) error {
		store := f.custody.custody.sqliteStore()
		store.progressBeforeCASTest = func() {
			access.state.life.closed.Store(true)
		}
		state, progress, opErr = f.custody.ApplyFixtureProgress(
			ctx,
			access,
			3,
			NewFixtureMutationRef([32]byte{0x61}),
			FixtureRecordStaging{Fact: NewFixtureFactRef([32]byte{0x62})},
		)
		store.progressBeforeCASTest = nil
		return nil
	})
	if outer != FixtureProgressCurrent || err != nil {
		t.Fatalf("outer ended lifetime use: status=%d err=%v", outer, err)
	}
	t.Logf("ended lifetime error: %v", opErr)
	if !errors.Is(opErr, errClaimStoreUnavailable) || state != FixtureProgressRefused || progress.Revision() != 0 {
		t.Fatalf("ended lifetime outcome=%d revision=%d err=%v", state, progress.Revision(), opErr)
	}
	if !before.equal(f.record()) {
		t.Fatal("ended lifetime changed the stored record")
	}
}

func TestDurableServiceFixtureMutationRejectsUnqualifiedCustodyBeforeCAS(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	var state FixtureProgressDisposition
	var progress FixtureProgress
	var opErr error
	outer, err := f.use(f.verify, func(ctx context.Context, access *ProgressAccess) error {
		store := f.custody.custody.sqliteStore()
		store.progressBeforeCASTest = func() {
			_ = f.custody.Close()
		}
		state, progress, opErr = f.custody.ApplyFixtureProgress(
			ctx,
			access,
			3,
			NewFixtureMutationRef([32]byte{0x63}),
			FixtureRecordStaging{Fact: NewFixtureFactRef([32]byte{0x64})},
		)
		return nil
	})
	if outer != FixtureProgressCurrent || err != nil {
		t.Fatalf("outer unqualified custody use: status=%d err=%v", outer, err)
	}
	t.Logf("unqualified custody error: %v", opErr)
	if !errors.Is(opErr, errClaimStoreUnavailable) || state != FixtureProgressRefused || progress.Revision() != 0 {
		t.Fatalf("unqualified custody outcome=%d revision=%d err=%v", state, progress.Revision(), opErr)
	}
}

func TestDurableServiceProviderObservationInvalidKindOnExistingProvider(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	f.step(3, 3, f.markerCommand(), FixtureAssigned)
	before := f.record()
	fact := NewFixtureFactRef([32]byte{0x41}).value
	crafted := before.clone()
	crafted.effects.provider = durableProviderObservation{
		kind: durableProviderObservationInvalid,
		fact: newDurableEffectRefTime(fact, before.updatedAt),
	}
	request := recordProviderCallObservationRequest{
		claim:            before.claim,
		binding:          before.plan.Binding(),
		expectedRevision: crafted.revision,
		mutation:         durableMutationRef{ref: opaqueRef{value: []byte("invalid-provider-observation-kind")}},
		run:              f.run.value,
		kind:             durableProviderObservationInvalid,
		observation:      fact,
	}
	outcome, err := runFixtureServiceWithRecord(
		t,
		f,
		crafted,
		func(ctx context.Context, service *durableClaimService, state *progressAccessState) (durableClaimOutcome, error) {
			request.progress = state
			return service.recordProviderCallObservation(ctx, request)
		},
	)
	t.Logf("invalid provider observation kind error: %v", err)
	if !errors.Is(err, errInvalidDurableRecord) || outcome.hasRecord || !before.equal(f.record()) {
		t.Fatalf("invalid provider observation kind outcome=%+v err=%v", outcome, err)
	}
}

func TestDurableServiceFixtureReconciliationDispatchGuard(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	record := f.record()
	for _, kind := range []durableReconciliationKind{durableReconciliationPending, durableReconciliationAmbiguous} {
		if currentFixtureReconciliation(record, kind) {
			t.Fatalf("reconciliation kind %d accepted a record without dispatch", kind)
		}
	}
}

func TestDurableServiceFixtureReconciliationAcceptedGuard(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	marked := f.step(3, 3, f.markerCommand(), FixtureAssigned)
	if currentFixtureReconciliation(marked, durableReconciliationAccepted) {
		t.Fatal("accepted reconciliation accepted a marked record")
	}
	receipt := NewFixtureReceiptRef([32]byte{24})
	accepted := f.step(4, 4, FixtureAccept{Evidence: f.acceptedEvidence(23, receipt), Receipt: receipt}, FixtureAccepted)
	if !currentFixtureReconciliation(accepted, durableReconciliationAccepted) {
		t.Fatal("accepted reconciliation refused an accepted record")
	}
	pendingProvider := accepted.clone()
	pendingProvider.effects.provider.kind = durableProviderObservationPending
	if currentFixtureReconciliation(pendingProvider, durableReconciliationAccepted) {
		t.Fatal("accepted reconciliation accepted a non-accepted provider observation")
	}
}

func TestDurableServicePhaseForReconciliationRequiresDispatch(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	record := f.record()
	phase, err := phaseForReconciliation(record, durableReconciliationPending)
	t.Logf("pending reconciliation without dispatch error: %v", err)
	if !errors.Is(err, errInvalidDurableRecord) || phase != nil {
		t.Fatalf("pending reconciliation without dispatch phase=%v err=%v", phase, err)
	}
}

func TestDurableServiceWithPhaseAndOperationProgressGuards(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	base := f.record()
	current, err := base.hydratePhase()
	if err != nil {
		t.Fatalf("hydrate progress record: %v", err)
	}
	operation := base.latestOperation.clone()
	if !operation.complete() {
		t.Fatal("progress record operation incomplete")
	}
	otherClaim := mustPrivateClaimID(t, mustPrivateCallerRef(t, []byte("other-progress-caller")), mustPrivateSubmitKeyRef(t, []byte("other-progress-key")))
	otherPlan := mustPrivateBoundPlan(t, mustPrivatePlanBinding(t, []byte("other-progress-binding")), f.base.plan.Witness())
	otherWitness := f.base.plan.Witness()
	otherWitness.resolutions[int(EffectivePlanCategoryOutputIdentity)-1] = EffectivePlanExplicitlyInapplicable
	otherWitnessPlan := mustPrivateBoundPlan(t, f.base.plan.Binding(), otherWitness)
	assignedFor := func(claim ClaimID, plan BoundPlan) ClaimPhase {
		t.Helper()
		pending, err := NewPendingBeforeAssignment(claim, plan)
		if err != nil {
			t.Fatalf("NewPendingBeforeAssignment: %v", err)
		}
		assigned, err := AssignRun(pending, base.phase.run)
		if err != nil {
			t.Fatalf("AssignRun: %v", err)
		}
		return assigned
	}
	otherRetention := durableRetentionFact{
		state: durableRetentionTombstoned, unavailableAt: someClaimTime(base.updatedAt), reason: operationalRetentionReason,
	}
	if _, err := base.withPhaseAndOperation(current, operation, base.updatedAt, base.assignedAt, base.effects, base.retention); err != nil {
		t.Fatalf("control withPhaseAndOperation: %v", err)
	}
	rows := []struct {
		name      string
		phase     ClaimPhase
		retention durableRetentionFact
	}{
		{"claim mismatch", assignedFor(otherClaim, base.plan), base.retention},
		{"plan mismatch", assignedFor(base.claim, otherPlan), base.retention},
		{"witness mismatch", assignedFor(base.claim, otherWitnessPlan), base.retention},
		{"retention mismatch", current, otherRetention},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			next, err := base.withPhaseAndOperation(tc.phase, operation, base.updatedAt, base.assignedAt, base.effects, tc.retention)
			t.Logf("withPhaseAndOperation %s error: %v", tc.name, err)
			if !errors.Is(err, errInvalidDurableRecord) || next.revision != 0 || next.claim.Valid() || next.codecVersion != 0 {
				t.Fatalf("withPhaseAndOperation %s next=%+v err=%v", tc.name, next, err)
			}
		})
	}
}

func TestDurableServiceFixtureProgressReceiptRequiresAcceptedPhase(t *testing.T) {
	receipt := NewFixtureReceiptRef([32]byte{24})
	for _, tc := range []struct {
		name     string
		progress FixtureProgress
		present  bool
	}{
		{"accepted valid receipt", FixtureProgress{phase: FixtureAccepted, receipt: receipt}, true},
		{"accepted absent receipt", FixtureProgress{phase: FixtureAccepted}, false},
		{"assigned valid receipt", FixtureProgress{phase: FixtureAssigned, receipt: receipt}, false},
		{"not accepted valid receipt", FixtureProgress{phase: FixtureProvablyNotAccepted, receipt: receipt}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, present := tc.progress.Receipt()
			if present != tc.present || present && !got.Equal(receipt) {
				t.Fatalf("Receipt() = %v, %t, want present=%t", got, present, tc.present)
			}
		})
	}
}

func TestDurableServiceProgressCurrentNoMarkerRequiresActiveAt(t *testing.T) {
	f := progressFixture(t)
	f.assignAndIntent(FixturePendingBeforeAssignment)
	base := f.record()
	if !progressCurrentNoMarker(base) {
		t.Fatal("active no-marker record was refused")
	}
	expired := base.clone()
	expired.retention = durableRetentionFact{
		state: durableRetentionExpired, unavailableAt: someClaimTime(base.updatedAt), reason: "expired",
	}
	if progressCurrentNoMarker(expired) {
		t.Fatal("expired retention no-marker record was accepted")
	}
	elapsed := base.clone()
	elapsed.expiresAt = someClaimTime(base.updatedAt)
	if progressCurrentNoMarker(elapsed) {
		t.Fatal("expired clock no-marker record was accepted")
	}
}

func TestDurableServiceApplyFixtureProgressRefusesInvalidAccessWithoutWrite(t *testing.T) {
	f := progressFixture(t)
	f.establish(FixturePendingBeforeAssignment)
	before := f.record()
	state, progress, err := f.custody.ApplyFixtureProgress(
		context.Background(),
		nil,
		1,
		NewFixtureMutationRef([32]byte{0x65}),
		FixtureAssignRun{Run: f.run},
	)
	t.Logf("invalid access ApplyFixtureProgress error: %v", err)
	if !errors.Is(err, errClaimStoreUnavailable) || state != FixtureProgressRefused || progress.Revision() != 0 {
		t.Fatalf("invalid access outcome=%d revision=%d err=%v", state, progress.Revision(), err)
	}
	if !before.equal(f.record()) {
		t.Fatal("invalid access changed the stored record")
	}
}

func TestClaimTimeEqualityIgnoresStoredValueWhenAbsent(t *testing.T) {
	first := optionalClaimTime{value: time.Unix(100, 0), valid: false}
	second := optionalClaimTime{value: time.Unix(200, 0), valid: false}
	if !first.equal(second) || !second.equal(first) {
		t.Fatal("absent claim times with different stored values did not compare equal")
	}
	if !noClaimTime().equal(first) || !first.equal(noClaimTime()) {
		t.Fatal("absent claim times with zero and nonzero stored values did not compare equal")
	}
	present := someClaimTime(time.Unix(100, 0))
	if present.equal(first) || first.equal(present) || present.equal(someClaimTime(time.Unix(200, 0))) {
		t.Fatal("claim time equality ignored presence or time")
	}
	if !present.equal(someClaimTime(time.Unix(100, 0))) {
		t.Fatal("equal present claim times did not compare equal")
	}
}

func TestSQLiteCompareAndSwapClaimRefusesCorruptStoredRow(t *testing.T) {
	store, _, current, cmd := legacyCASFixture(t)
	if _, err := store.db.Exec(`DROP TRIGGER reliable_submit_claims_guard_update`); err != nil {
		t.Fatalf("drop update guard for corruption seed: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=ON`); err != nil {
		t.Fatalf("enable constraint bypass: %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET plan_binding=x'' WHERE caller_ref=? AND submit_key_ref=?`,
		opaqueRefBytes(current.claim.caller.ref), opaqueRefBytes(current.claim.submitKey.ref)); err != nil {
		t.Fatalf("corrupt stored row: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatalf("restore constraints: %v", err)
	}
	if _, err := store.loadClaim(context.Background(), loadClaimQuery{claim: current.claim}); !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("control: corrupt row load error = %v", err)
	}
	cmd.expectedRevision = current.revision + 1
	cmd.next.revision = cmd.expectedRevision + 1
	result, err := store.compareAndSwapClaim(context.Background(), cmd)
	t.Logf("corrupt CAS fallback error: %v", err)
	if !errors.Is(err, errClaimStoreCorrupt) || result.applied || result.found || result.record.claim.Valid() {
		t.Fatalf("corrupt CAS fallback result=%+v err=%v", result, err)
	}
	var bindingLength int
	if err := store.db.QueryRow(`SELECT length(plan_binding) FROM reliable_submit_claims`).Scan(&bindingLength); err != nil || bindingLength != 0 {
		t.Fatalf("corrupt stored row was changed: length=%d err=%v", bindingLength, err)
	}
	assertSQLiteClaimRowCount(t, store.db, 1)
}
