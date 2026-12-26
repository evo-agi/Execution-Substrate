package reliablesubmit

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

type durableFixture struct {
	caller      CallerRef
	submitKey   SubmitKeyRef
	claim       ClaimID
	binding     PlanBinding
	otherBind   PlanBinding
	witness     EffectivePlanWitness
	plan        BoundPlan
	run         RunRef
	otherRun    RunRef
	receipt     ReceiptRef
	mutation    durableMutationRef
	nextMut     durableMutationRef
	intent      durableFactRef
	staging     durableFactRef
	dispatch    durableFactRef
	observation durableFactRef
	reconcile   durableFactRef
	now         time.Time
	later       time.Time
}

func newDurableFixture(t *testing.T) durableFixture {
	t.Helper()
	caller := mustPrivateCallerRef(t, []byte("private-caller-reference"))
	submitKey := mustPrivateSubmitKeyRef(t, []byte("private-submit-key-reference"))
	claim := mustPrivateClaimID(t, caller, submitKey)
	binding := mustPrivatePlanBinding(t, []byte("private-plan-binding"))
	otherBind := mustPrivatePlanBinding(t, []byte("private-plan-binding-other"))
	witness := mustPrivateCompleteWitness(t)
	plan := mustPrivateBoundPlan(t, binding, witness)
	run := mustPrivateRunRef(t, []byte("private-run-reference"))
	otherRun := mustPrivateRunRef(t, []byte("private-run-reference-other"))
	receipt := mustPrivateReceiptRef(t, []byte("private-receipt-reference"))
	return durableFixture{
		caller:      caller,
		submitKey:   submitKey,
		claim:       claim,
		binding:     binding,
		otherBind:   otherBind,
		witness:     witness,
		plan:        plan,
		run:         run,
		otherRun:    otherRun,
		receipt:     receipt,
		mutation:    mustPrivateMutationRef(t, []byte("private-mutation-reference")),
		nextMut:     mustPrivateMutationRef(t, []byte("private-mutation-reference-next")),
		intent:      mustPrivateFactRef(t, []byte("private-effect-intent")),
		staging:     mustPrivateFactRef(t, []byte("private-staging-evidence")),
		dispatch:    mustPrivateFactRef(t, []byte("private-dispatch-attempt")),
		observation: mustPrivateFactRef(t, []byte("private-provider-observation")),
		reconcile:   mustPrivateFactRef(t, []byte("private-reconciliation")),
		now:         time.Unix(1730000000, 111).UTC(),
		later:       time.Unix(1730000010, 222).UTC(),
	}
}

func mustPrivateCallerRef(t *testing.T, value []byte) CallerRef {
	t.Helper()
	ref, err := NewCallerRef(value)
	if err != nil {
		t.Fatalf("NewCallerRef: %v", err)
	}
	return ref
}

func mustPrivateSubmitKeyRef(t *testing.T, value []byte) SubmitKeyRef {
	t.Helper()
	ref, err := NewSubmitKeyRef(value)
	if err != nil {
		t.Fatalf("NewSubmitKeyRef: %v", err)
	}
	return ref
}

func mustPrivateClaimID(t *testing.T, caller CallerRef, key SubmitKeyRef) ClaimID {
	t.Helper()
	claim, err := NewClaimID(caller, key)
	if err != nil {
		t.Fatalf("NewClaimID: %v", err)
	}
	return claim
}

func mustPrivatePlanBinding(t *testing.T, value []byte) PlanBinding {
	t.Helper()
	binding, err := NewPlanBinding(value)
	if err != nil {
		t.Fatalf("NewPlanBinding: %v", err)
	}
	return binding
}

func mustPrivateCompleteWitness(t *testing.T) EffectivePlanWitness {
	t.Helper()
	entries := make([]EffectivePlanCategoryCompleteness, 0, len(allEffectivePlanCategories))
	for _, category := range allEffectivePlanCategories {
		entry, err := ResolvedCategory(category)
		if err != nil {
			t.Fatalf("ResolvedCategory: %v", err)
		}
		entries = append(entries, entry)
	}
	witness, err := NewEffectivePlanWitness(entries...)
	if err != nil {
		t.Fatalf("NewEffectivePlanWitness: %v", err)
	}
	return witness
}

func mustPrivateBoundPlan(t *testing.T, binding PlanBinding, witness EffectivePlanWitness) BoundPlan {
	t.Helper()
	plan, err := NewBoundPlan(binding, witness)
	if err != nil {
		t.Fatalf("NewBoundPlan: %v", err)
	}
	return plan
}

func mustPrivateRunRef(t *testing.T, value []byte) RunRef {
	t.Helper()
	ref, err := NewRunRef(value)
	if err != nil {
		t.Fatalf("NewRunRef: %v", err)
	}
	return ref
}

func mustPrivateReceiptRef(t *testing.T, value []byte) ReceiptRef {
	t.Helper()
	ref, err := NewReceiptRef(value)
	if err != nil {
		t.Fatalf("NewReceiptRef: %v", err)
	}
	return ref
}

func mustPrivateMutationRef(t *testing.T, value []byte) durableMutationRef {
	t.Helper()
	ref, err := newDurableMutationRef(value)
	if err != nil {
		t.Fatalf("newDurableMutationRef: %v", err)
	}
	return ref
}

func mustPrivateFactRef(t *testing.T, value []byte) durableFactRef {
	t.Helper()
	ref, err := newDurableFactRef(value)
	if err != nil {
		t.Fatalf("newDurableFactRef: %v", err)
	}
	return ref
}

func mustPrivatePendingBefore(t *testing.T, f durableFixture) PendingBeforeAssignment {
	t.Helper()
	phase, err := NewPendingBeforeAssignment(f.claim, f.plan)
	if err != nil {
		t.Fatalf("NewPendingBeforeAssignment: %v", err)
	}
	return phase
}

func mustPrivateAssigned(t *testing.T, f durableFixture) EffectCapableAssigned {
	t.Helper()
	assigned, err := AssignRun(mustPrivatePendingBefore(t, f), f.run)
	if err != nil {
		t.Fatalf("AssignRun: %v", err)
	}
	return assigned
}

func mustPrivateRecord(t *testing.T, phase ClaimPhase, f durableFixture) durableClaimRecord {
	t.Helper()
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase:           phase,
		revision:        initialClaimRevision,
		createdAt:       f.now,
		updatedAt:       f.now,
		assignedAt:      assignedAtForPhase(phase, f.now),
		retention:       activeDurableRetention(),
		latestOperation: mustDurableOperationDescriptor(t, f.mutation),
	})
	if err != nil {
		t.Fatalf("newDurableClaimRecord: %v", err)
	}
	return record
}

func mustDurableOperationDescriptor(t *testing.T, mutation durableMutationRef) durableLatestOperationDescriptor {
	t.Helper()
	operation, err := deriveDurableOperationDescriptor(
		mutation,
		durableOperationEstablishClaim,
		0,
		operationPartUint16(durableOperationPartInitialPhase, uint16(durablePhasePendingBeforeAssignment)),
		operationPartOptionalClaimTime(durableOperationPartExpiresAt, noClaimTime()),
	)
	if err != nil {
		t.Fatalf("deriveDurableOperationDescriptor: %v", err)
	}
	return operation
}

func assignedAtForPhase(phase ClaimPhase, at time.Time) optionalClaimTime {
	if phase.HasAssignedRunRef() {
		return someClaimTime(at)
	}
	return noClaimTime()
}

func TestDurablePhaseSnapshotExhaustivelyMapsPersistableModelPhases(t *testing.T) {
	f := newDurableFixture(t)
	assigned := mustPrivateAssigned(t, f)
	pendingAfter, err := NewPendingAfterAssignment(assigned)
	if err != nil {
		t.Fatalf("NewPendingAfterAssignment: %v", err)
	}
	ambiguousBefore, err := NewAmbiguousBeforeAssignment(f.claim, f.plan)
	if err != nil {
		t.Fatalf("NewAmbiguousBeforeAssignment: %v", err)
	}
	ambiguousAfter, err := NewAmbiguousAfterAssignment(assigned)
	if err != nil {
		t.Fatalf("NewAmbiguousAfterAssignment: %v", err)
	}
	accepted, err := NewAccepted(assigned, f.receipt)
	if err != nil {
		t.Fatalf("NewAccepted: %v", err)
	}
	notAccepted, err := NewProvablyNotAcceptedAfterAssignment(assigned)
	if err != nil {
		t.Fatalf("NewProvablyNotAcceptedAfterAssignment: %v", err)
	}

	cases := []struct {
		name string
		in   ClaimPhase
		tag  durablePhaseTag
		kind Kind
	}{
		{name: "pending before", in: mustPrivatePendingBefore(t, f), tag: durablePhasePendingBeforeAssignment, kind: KindPendingBeforeAssignment},
		{name: "ambiguous before", in: ambiguousBefore, tag: durablePhaseAmbiguousBeforeAssignment, kind: KindAmbiguousBeforeAssignment},
		{name: "assigned", in: assigned, tag: durablePhaseEffectCapableAssigned, kind: KindEffectCapableAssigned},
		{name: "pending after", in: pendingAfter, tag: durablePhasePendingAfterAssignment, kind: KindPendingAfterAssignment},
		{name: "ambiguous after", in: ambiguousAfter, tag: durablePhaseAmbiguousAfterAssignment, kind: KindAmbiguousAfterAssignment},
		{name: "accepted", in: accepted, tag: durablePhaseAccepted, kind: KindAccepted},
		{name: "not accepted", in: notAccepted, tag: durablePhaseProvablyNotAcceptedAfterAssignment, kind: KindProvablyNotAcceptedAfterAssignment},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim, plan, snapshot, err := durablePhaseSnapshotFromPhase(tc.in)
			if err != nil {
				t.Fatalf("durablePhaseSnapshotFromPhase: %v", err)
			}
			if !claim.Equal(f.claim) || !plan.EqualBinding(f.binding) || snapshot.tag != tc.tag {
				t.Fatalf("unexpected snapshot: claim=%v plan=%v tag=%v", claim, plan, snapshot.tag)
			}
			hydrated, err := snapshot.hydrate(claim, plan)
			if err != nil {
				t.Fatalf("hydrate: %v", err)
			}
			if hydrated.Kind() != tc.kind {
				t.Fatalf("hydrated kind = %v, want %v", hydrated.Kind(), tc.kind)
			}
			if err := ValidatePlanBinding(hydrated, f.binding); err != nil {
				t.Fatalf("hydrated binding: %v", err)
			}
		})
	}
}

func TestDurablePhaseSnapshotRejectsDecisionViewsAsStoredPhases(t *testing.T) {
	f := newDurableFixture(t)
	accepted, err := NewAccepted(mustPrivateAssigned(t, f), f.receipt)
	if err != nil {
		t.Fatalf("NewAccepted: %v", err)
	}
	recovered, err := NewRecoveredAccepted(accepted)
	if err != nil {
		t.Fatalf("NewRecoveredAccepted: %v", err)
	}
	replay, err := NewExactReplay(accepted)
	if err != nil {
		t.Fatalf("NewExactReplay: %v", err)
	}
	conflict, err := NewConflict()
	if err != nil {
		t.Fatalf("NewConflict: %v", err)
	}
	unauthorized, err := NewUnauthorized()
	if err != nil {
		t.Fatalf("NewUnauthorized: %v", err)
	}
	expired, err := NewExpiredUnavailable()
	if err != nil {
		t.Fatalf("NewExpiredUnavailable: %v", err)
	}
	for name, decision := range map[string]any{
		"recovered":    recovered,
		"exact replay": replay,
		"conflict":     conflict,
		"unauthorized": unauthorized,
		"expired":      expired,
	} {
		if _, ok := decision.(ClaimPhase); ok {
			t.Fatalf("%s decision unexpectedly implements ClaimPhase", name)
		}
	}
}

func TestDurableClaimRecordCopiesRefsAndStoresUTCTime(t *testing.T) {
	f := newDurableFixture(t)
	callerInput := []byte("copy-caller")
	keyInput := []byte("copy-key")
	bindingInput := []byte("copy-binding")
	mutationInput := []byte("copy-mutation")
	caller := mustPrivateCallerRef(t, callerInput)
	key := mustPrivateSubmitKeyRef(t, keyInput)
	claim := mustPrivateClaimID(t, caller, key)
	binding := mustPrivatePlanBinding(t, bindingInput)
	plan := mustPrivateBoundPlan(t, binding, f.witness)
	mutation := mustPrivateMutationRef(t, mutationInput)
	phase, err := NewPendingBeforeAssignment(claim, plan)
	if err != nil {
		t.Fatalf("NewPendingBeforeAssignment: %v", err)
	}
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase:           phase,
		revision:        initialClaimRevision,
		createdAt:       time.Now(),
		updatedAt:       time.Now().Add(time.Second),
		retention:       activeDurableRetention(),
		latestOperation: mustDurableOperationDescriptor(t, mutation),
	})
	if err != nil {
		t.Fatalf("newDurableClaimRecord: %v", err)
	}
	callerInput[0] = 'x'
	keyInput[0] = 'x'
	bindingInput[0] = 'x'
	mutationInput[0] = 'x'
	hydrated, err := record.hydratePhase()
	if err != nil {
		t.Fatalf("hydratePhase: %v", err)
	}
	if err := ValidatePlanBinding(hydrated, mustPrivatePlanBinding(t, []byte("copy-binding"))); err != nil {
		t.Fatalf("record did not preserve copied binding: %v", err)
	}
	if !record.lastMutation.equal(mustPrivateMutationRef(t, []byte("copy-mutation"))) {
		t.Fatalf("record did not preserve copied mutation ref")
	}
	if record.createdAt.Location() != time.UTC || record.updatedAt.Location() != time.UTC {
		t.Fatalf("record timestamps are not normalized to UTC")
	}
}

func TestDurableClaimRecordCodecRequiresLatestOperationDescriptor(t *testing.T) {
	f := newDurableFixture(t)
	record := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
	if record.codecVersion != durableClaimCodecVersion || !record.latestOperation.complete() {
		t.Fatalf("new record did not use complete codec v2 descriptor: %+v", record)
	}

	legacy := record.clone()
	legacy.codecVersion = durableClaimCodecVersionLegacy
	var err error
	legacy.latestOperation, err = newLegacyDurableLatestOperationDescriptor(legacy.lastMutation)
	if err != nil {
		t.Fatalf("legacy descriptor: %v", err)
	}
	if err := legacy.validate(); err != nil {
		t.Fatalf("legacy unbound record rejected: %v", err)
	}

	codec2Missing := record.clone()
	codec2Missing.latestOperation = durableLatestOperationDescriptor{mutation: codec2Missing.lastMutation}
	if err := codec2Missing.validate(); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("codec v2 missing descriptor error = %v", err)
	}
	codec1Partial := legacy.clone()
	codec1Partial.latestOperation.kind = durableOperationAssignRun
	if err := codec1Partial.validate(); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("codec v1 partial descriptor error = %v", err)
	}
	mismatch := record.clone()
	mismatch.latestOperation.mutation = f.nextMut
	if err := mismatch.validate(); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("descriptor mutation mismatch error = %v", err)
	}

	otherDescriptor, err := deriveDurableOperationDescriptor(record.lastMutation, durableOperationAssignRun, initialClaimRevision, operationPartRunRef(f.run))
	if err != nil {
		t.Fatalf("derive alternate descriptor: %v", err)
	}
	other := record.clone()
	other.latestOperation = otherDescriptor
	if err := other.validate(); err != nil {
		t.Fatalf("alternate complete descriptor rejected: %v", err)
	}
	if record.equal(other) {
		t.Fatalf("record equality ignored latest-operation descriptor")
	}
}

func TestDurableRecordRejectsContradictoryEffectFacts(t *testing.T) {
	f := newDurableFixture(t)
	assigned := mustPrivateAssigned(t, f)
	effects := durableEffectFacts{
		staging: newDurableEffectRefTime(f.staging, f.now),
	}
	_, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase:           assigned,
		revision:        initialClaimRevision,
		createdAt:       f.now,
		updatedAt:       f.now,
		assignedAt:      someClaimTime(f.now),
		effects:         effects,
		retention:       activeDurableRetention(),
		latestOperation: mustDurableOperationDescriptor(t, f.mutation),
	})
	if !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("expected invalid durable record, got %v", err)
	}
}

func TestDurableRecordRejectsProviderAndReconciliationContradictions(t *testing.T) {
	f := newDurableFixture(t)
	assigned := mustPrivateAssigned(t, f)
	pendingAfter, err := NewPendingAfterAssignment(assigned)
	if err != nil {
		t.Fatalf("NewPendingAfterAssignment: %v", err)
	}
	ambiguousAfter, err := NewAmbiguousAfterAssignment(assigned)
	if err != nil {
		t.Fatalf("NewAmbiguousAfterAssignment: %v", err)
	}
	notAccepted, err := NewProvablyNotAcceptedAfterAssignment(assigned)
	if err != nil {
		t.Fatalf("NewProvablyNotAcceptedAfterAssignment: %v", err)
	}
	intentDispatch := durableEffectFacts{
		intent:   newDurableEffectRefTime(f.intent, f.now),
		dispatch: newDurableEffectRefTime(f.dispatch, f.now),
	}
	for _, tc := range []struct {
		name    string
		phase   ClaimPhase
		effects durableEffectFacts
		wantErr bool
	}{
		{
			name:  "provider pending requires pending phase",
			phase: assigned,
			effects: durableEffectFacts{
				intent:   intentDispatch.intent,
				dispatch: intentDispatch.dispatch,
				provider: durableProviderObservation{kind: durableProviderObservationPending, fact: newDurableEffectRefTime(f.observation, f.now)},
			},
			wantErr: true,
		},
		{
			name:  "provider pending matches pending phase",
			phase: pendingAfter,
			effects: durableEffectFacts{
				intent:   intentDispatch.intent,
				dispatch: intentDispatch.dispatch,
				provider: durableProviderObservation{kind: durableProviderObservationPending, fact: newDurableEffectRefTime(f.observation, f.now)},
			},
		},
		{
			name:  "provider ambiguous rejects pending phase",
			phase: pendingAfter,
			effects: durableEffectFacts{
				intent:   intentDispatch.intent,
				dispatch: intentDispatch.dispatch,
				provider: durableProviderObservation{kind: durableProviderObservationAmbiguous, fact: newDurableEffectRefTime(f.observation, f.now)},
			},
			wantErr: true,
		},
		{
			name:  "validated no dispatch requires no marker",
			phase: assigned,
			effects: durableEffectFacts{
				intent:         intentDispatch.intent,
				reconciliation: durableReconciliationFact{kind: durableReconciliationNoDispatch, fact: newDurableEffectRefTime(f.reconcile, f.now)},
			},
		},
		{
			name:  "validated no dispatch rejects dispatch marker",
			phase: assigned,
			effects: durableEffectFacts{
				intent:         intentDispatch.intent,
				dispatch:       intentDispatch.dispatch,
				reconciliation: durableReconciliationFact{kind: durableReconciliationNoDispatch, fact: newDurableEffectRefTime(f.reconcile, f.now)},
			},
			wantErr: true,
		},
		{
			name:  "reconciliation pending requires marker",
			phase: pendingAfter,
			effects: durableEffectFacts{
				intent:         intentDispatch.intent,
				reconciliation: durableReconciliationFact{kind: durableReconciliationPending, fact: newDurableEffectRefTime(f.reconcile, f.now)},
			},
			wantErr: true,
		},
		{
			name:  "reconciliation ambiguous matches ambiguous phase",
			phase: ambiguousAfter,
			effects: durableEffectFacts{
				intent:         intentDispatch.intent,
				dispatch:       intentDispatch.dispatch,
				reconciliation: durableReconciliationFact{kind: durableReconciliationAmbiguous, fact: newDurableEffectRefTime(f.reconcile, f.now)},
			},
		},
		{
			name:  "reconciliation not accepted proves not accepted phase",
			phase: notAccepted,
			effects: durableEffectFacts{
				intent:         intentDispatch.intent,
				dispatch:       intentDispatch.dispatch,
				reconciliation: durableReconciliationFact{kind: durableReconciliationNotAccepted, fact: newDurableEffectRefTime(f.reconcile, f.now)},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newDurableClaimRecord(newDurableClaimRecordInput{
				phase:           tc.phase,
				revision:        initialClaimRevision,
				createdAt:       f.now,
				updatedAt:       f.now,
				assignedAt:      assignedAtForPhase(tc.phase, f.now),
				effects:         tc.effects,
				retention:       activeDurableRetention(),
				latestOperation: mustDurableOperationDescriptor(t, f.mutation),
			})
			if tc.wantErr && !errors.Is(err, errInvalidDurableRecord) {
				t.Fatalf("expected invalid durable record, got %v", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("newDurableClaimRecord: %v", err)
			}
		})
	}
}

func TestDurableCodecRejectsInvalidTypedNilAndAliases(t *testing.T) {
	if _, _, _, err := durablePhaseSnapshotFromPhase(nil); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("nil phase error = %v", err)
	}
	var typedNil *typedNilClaimPhase
	var phase ClaimPhase = typedNil
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("typed nil phase panicked: %v", r)
			}
		}()
		if _, _, _, err := durablePhaseSnapshotFromPhase(phase); !errors.Is(err, errInvalidDurableRecord) {
			t.Fatalf("typed nil phase error = %v", err)
		}
	}()

	input := []byte("private-fact-alias")
	ref, err := bytesToOptionalFactRef(input)
	if err != nil {
		t.Fatalf("bytesToOptionalFactRef: %v", err)
	}
	input[0] = 'x'
	if !ref.equal(mustPrivateFactRef(t, []byte("private-fact-alias"))) {
		t.Fatalf("durable fact ref aliased caller bytes")
	}
	if _, err := bytesToOptionalFactRef(nil); err != nil {
		t.Fatalf("empty optional fact ref error = %v", err)
	}
	if ref, err := bytesToOptionalFactRef([]byte{}); err != nil || ref.valid() {
		t.Fatalf("empty non-nil optional fact ref = valid %t, err %v", ref.valid(), err)
	}
}

func requireDurableTrue(t *testing.T, ok bool, format string, args ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(format, args...)
	}
}

func requireDurableRefusal(t *testing.T, label string, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no refusal, want %v", label, want)
	}
	t.Logf("%s: %v", label, err)
	if !errors.Is(err, want) {
		t.Fatalf("%s: error = %v, want %v", label, err, want)
	}
}

func missingEqualFieldCoverage[V any](typ reflect.Type, rows map[string]V) string {
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.Anonymous && field.Type.Size() == 0 {
			continue
		}
		if _, ok := rows[field.Name]; !ok {
			return field.Name
		}
	}
	return ""
}

func requireEqualFieldCoverage[V any](t *testing.T, typ reflect.Type, rows map[string]V) {
	t.Helper()
	if name := missingEqualFieldCoverage(typ, rows); name != "" {
		t.Fatalf("%s equality table is missing a row for field %s", typ.Name(), name)
	}
}

type durableEmbeddedCoverageData struct {
	value int
}

type durableEmbeddedCoverageRecord struct {
	privateReplayRedacted
	durableEmbeddedCoverageData
	zero struct{}
	own  int
}

func TestDurableEqualFieldCoverageRequiresEmbeddedDataFields(t *testing.T) {
	typ := reflect.TypeOf(durableEmbeddedCoverageRecord{})
	rows := map[string]struct{}{"own": {}}
	if missing := missingEqualFieldCoverage(typ, rows); missing != "durableEmbeddedCoverageData" {
		t.Fatalf("missing embedded data field = %q", missing)
	}
	rows["durableEmbeddedCoverageData"] = struct{}{}
	if missing := missingEqualFieldCoverage(typ, rows); missing != "zero" {
		t.Fatalf("missing named zero-size field = %q", missing)
	}
	rows["zero"] = struct{}{}
	if missing := missingEqualFieldCoverage(typ, rows); missing != "" {
		t.Fatalf("complete coverage reported missing %q", missing)
	}
}

func requireEqualFieldRows[V any](t *testing.T, typ reflect.Type, equal func(V, V) bool, clone func(V) V, base V, rows map[string]func(*V)) {
	t.Helper()
	requireEqualFieldCoverage(t, typ, rows)
	unchanged := clone(base)
	requireDurableTrue(t, equal(base, unchanged) && equal(unchanged, base), "%s unchanged clone is not equal", typ.Name())
	for name, mutate := range rows {
		changed := clone(base)
		mutate(&changed)
		requireDurableTrue(t, !equal(base, changed) && !equal(changed, base), "%s.equal ignored change to %s", typ.Name(), name)
	}
}

func TestDurablePhaseSnapshotValidationAndHydrate(t *testing.T) {
	f := newDurableFixture(t)
	valid := []durablePhaseSnapshot{
		{tag: durablePhasePendingBeforeAssignment}, {tag: durablePhaseAmbiguousBeforeAssignment},
		{tag: durablePhaseEffectCapableAssigned, run: f.run}, {tag: durablePhasePendingAfterAssignment, run: f.run},
		{tag: durablePhaseAmbiguousAfterAssignment, run: f.run}, {tag: durablePhaseAccepted, run: f.run, receipt: f.receipt},
		{tag: durablePhaseProvablyNotAcceptedAfterAssignment, run: f.run},
	}
	for _, snapshot := range valid {
		hydrated, err := snapshot.hydrate(f.claim, f.plan)
		run, hasRun := hydrated.AssignedRunRef()
		receipt, hasReceipt := hydrated.ReceiptRef()
		requireDurableTrue(t, snapshot.valid() && err == nil && hasRun == snapshot.run.Valid() && (!hasRun || run.Equal(snapshot.run)) && hasReceipt == snapshot.receipt.Valid() && (!hasReceipt || receipt.Equal(snapshot.receipt)), "snapshot %+v rejected or lost data: %v", snapshot, err)
	}
	invalid := []durablePhaseSnapshot{
		{tag: durablePhasePendingBeforeAssignment, run: f.run}, {tag: durablePhasePendingBeforeAssignment, receipt: f.receipt},
		{tag: durablePhaseEffectCapableAssigned}, {tag: durablePhaseEffectCapableAssigned, run: f.run, receipt: f.receipt},
		{tag: durablePhaseAccepted, run: f.run}, {tag: durablePhaseAccepted, receipt: f.receipt}, {tag: durablePhaseAccepted}, {tag: durablePhaseTag(99)},
	}
	for _, snapshot := range invalid {
		_, err := snapshot.hydrate(f.claim, f.plan)
		requireDurableTrue(t, !snapshot.valid() && errors.Is(err, errInvalidDurableRecord), "invalid snapshot %+v valid=%t err=%v", snapshot, snapshot.valid(), err)
	}
	accepted := valid[5]
	_, claimErr := accepted.hydrate(ClaimID{}, f.plan)
	_, planErr := accepted.hydrate(f.claim, BoundPlan{})
	requireDurableTrue(t, errors.Is(claimErr, errInvalidDurableRecord) && errors.Is(planErr, errInvalidDurableRecord), "invalid claim/plan hydrate errors = %v, %v", claimErr, planErr)
}

func TestDurableEffectEvidenceValidation(t *testing.T) {
	f := newDurableFixture(t)
	full := newDurableEffectRefTime(f.intent, f.now)
	for _, tc := range []struct {
		name           string
		value          durableEffectRefTime
		present, valid bool
	}{
		{"zero", durableEffectRefTime{}, false, true}, {"ref only", durableEffectRefTime{ref: f.intent}, true, false},
		{"time only", durableEffectRefTime{at: someClaimTime(f.now)}, true, false}, {"full", full, true, true},
	} {
		requireDurableTrue(t, tc.value.present() == tc.present && tc.value.valid() == tc.valid, "effect ref time %s: present=%t valid=%t", tc.name, tc.value.present(), tc.value.valid())
	}
	providerFull := durableProviderObservation{kind: durableProviderObservationPending, fact: newDurableEffectRefTime(f.observation, f.now)}
	for _, tc := range []struct {
		name           string
		value          durableProviderObservation
		present, valid bool
	}{
		{"zero", durableProviderObservation{}, false, true}, {"kind only", durableProviderObservation{kind: durableProviderObservationPending}, true, false},
		{"invalid kind with fact", durableProviderObservation{fact: full}, true, false},
		{"valid kind one-sided fact", durableProviderObservation{kind: durableProviderObservationPending, fact: durableEffectRefTime{ref: f.observation}}, true, false},
		{"full", providerFull, true, true},
	} {
		requireDurableTrue(t, tc.value.present() == tc.present && tc.value.valid() == tc.valid, "provider observation %s: present=%t valid=%t", tc.name, tc.value.present(), tc.value.valid())
	}
	reconciliationFull := durableReconciliationFact{kind: durableReconciliationPending, fact: newDurableEffectRefTime(f.reconcile, f.now)}
	for _, tc := range []struct {
		name           string
		value          durableReconciliationFact
		present, valid bool
	}{
		{"zero", durableReconciliationFact{}, false, true}, {"kind only", durableReconciliationFact{kind: durableReconciliationPending}, true, false},
		{"invalid kind with fact", durableReconciliationFact{fact: full}, true, false},
		{"valid kind one-sided fact", durableReconciliationFact{kind: durableReconciliationPending, fact: durableEffectRefTime{ref: f.reconcile}}, true, false},
		{"full", reconciliationFull, true, true},
	} {
		requireDurableTrue(t, tc.value.present() == tc.present && tc.value.valid() == tc.valid, "reconciliation fact %s: present=%t valid=%t", tc.name, tc.value.present(), tc.value.valid())
	}
	for _, tc := range []struct {
		name  string
		value durableRetentionFact
		valid bool
	}{
		{"active", activeDurableRetention(), true}, {"active with reason", durableRetentionFact{state: durableRetentionActive, reason: "unexpected"}, false},
		{"active with time", durableRetentionFact{state: durableRetentionActive, unavailableAt: someClaimTime(f.now)}, false},
		{"expired", durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(f.now), reason: "expired"}, true},
		{"expired without time", durableRetentionFact{state: durableRetentionExpired, reason: "expired"}, false},
		{"expired without reason", durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(f.now)}, false},
		{"unknown state", durableRetentionFact{state: durableRetentionState(99)}, false},
	} {
		requireDurableTrue(t, tc.value.valid() == tc.valid, "retention fact %s valid=%t, want %t", tc.name, tc.value.valid(), tc.valid)
	}
}

func TestDurableEffectFactsValidationAndCompatibility(t *testing.T) {
	f := newDurableFixture(t)
	intent, dispatch := newDurableEffectRefTime(f.intent, f.now), newDurableEffectRefTime(f.dispatch, f.now)
	observation, reconcile := newDurableEffectRefTime(f.observation, f.now), newDurableEffectRefTime(f.reconcile, f.now)
	providerPending := durableProviderObservation{kind: durableProviderObservationPending, fact: observation}
	providerNotAccepted := durableProviderObservation{kind: durableProviderObservationNotAccepted, fact: observation}
	providerAccepted := durableProviderObservation{kind: durableProviderObservationAccepted, fact: observation}
	pendingReconciliation := durableReconciliationFact{kind: durableReconciliationPending, fact: reconcile}
	noDispatch := durableReconciliationFact{kind: durableReconciliationNoDispatch, fact: reconcile}
	for _, tc := range []struct {
		name     string
		effects  durableEffectFacts
		tag      durablePhaseTag
		progress bool
		want     bool
	}{
		{"intent on assigned phase", durableEffectFacts{intent: intent}, durablePhaseEffectCapableAssigned, false, true},
		{"effects on pre-assignment phase", durableEffectFacts{intent: intent}, durablePhasePendingBeforeAssignment, false, false},
		{"invalid intent", durableEffectFacts{intent: durableEffectRefTime{ref: f.intent}}, durablePhaseEffectCapableAssigned, false, false},
		{"invalid staging", durableEffectFacts{intent: intent, staging: durableEffectRefTime{ref: f.staging}}, durablePhaseEffectCapableAssigned, false, false},
		{"invalid dispatch", durableEffectFacts{intent: intent, dispatch: durableEffectRefTime{ref: f.dispatch}}, durablePhaseEffectCapableAssigned, false, false},
		{"invalid provider", durableEffectFacts{intent: intent, dispatch: dispatch, provider: durableProviderObservation{kind: durableProviderObservationPending, fact: durableEffectRefTime{ref: f.observation}}}, durablePhasePendingAfterAssignment, false, false},
		{"invalid reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationPending, fact: durableEffectRefTime{ref: f.reconcile}}}, durablePhasePendingAfterAssignment, false, false},
		{"staging without intent", durableEffectFacts{staging: newDurableEffectRefTime(f.staging, f.now)}, durablePhaseEffectCapableAssigned, false, false},
		{"dispatch without intent", durableEffectFacts{dispatch: dispatch}, durablePhaseEffectCapableAssigned, false, false},
		{"provider without dispatch", durableEffectFacts{intent: intent, provider: providerPending}, durablePhasePendingAfterAssignment, false, false},
		{"provider incompatible phase", durableEffectFacts{intent: intent, dispatch: dispatch, provider: providerPending}, durablePhaseAmbiguousAfterAssignment, false, false},
		{"accepted without accepted provider", durableEffectFacts{}, durablePhaseAccepted, false, false},
		{"reconciliation without intent", durableEffectFacts{reconciliation: noDispatch}, durablePhaseEffectCapableAssigned, false, false},
		{"no-dispatch reconciliation", durableEffectFacts{intent: intent, reconciliation: noDispatch}, durablePhaseEffectCapableAssigned, false, true},
		{
			"no-dispatch reconciliation wrong phase",
			durableEffectFacts{intent: intent, reconciliation: noDispatch},
			durablePhasePendingAfterAssignment, false, false,
		},
		{"no-dispatch reconciliation with marker", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: noDispatch}, durablePhaseEffectCapableAssigned, false, false},
		{"provider pending on pending-after", durableEffectFacts{intent: intent, dispatch: dispatch, provider: providerPending}, durablePhasePendingAfterAssignment, false, true},
		{"call uncertain on ambiguous-after", durableEffectFacts{intent: intent, dispatch: dispatch, provider: durableProviderObservation{kind: durableProviderObservationCallUncertain, fact: observation}}, durablePhaseAmbiguousAfterAssignment, false, true},
		{"accepted provider on accepted", durableEffectFacts{intent: intent, dispatch: dispatch, provider: durableProviderObservation{kind: durableProviderObservationAccepted, fact: observation}}, durablePhaseAccepted, false, true},
		{
			"accepted provider on pending-after",
			durableEffectFacts{intent: intent, dispatch: dispatch, provider: providerAccepted},
			durablePhasePendingAfterAssignment, false, false,
		},
		{"not-accepted provider on not-accepted", durableEffectFacts{intent: intent, dispatch: dispatch, provider: providerNotAccepted}, durablePhaseProvablyNotAcceptedAfterAssignment, false, true},
		{"not-accepted provider on pending-after", durableEffectFacts{intent: intent, dispatch: dispatch, provider: providerNotAccepted}, durablePhasePendingAfterAssignment, false, false},
		{"unknown provider kind", durableEffectFacts{intent: intent, dispatch: dispatch, provider: durableProviderObservation{kind: durableProviderObservationKind(99), fact: observation}}, durablePhasePendingAfterAssignment, false, false},
		{"not-accepted without evidence", durableEffectFacts{}, durablePhaseProvablyNotAcceptedAfterAssignment, false, false},
		{"pending reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: pendingReconciliation}, durablePhasePendingAfterAssignment, false, true},
		{
			"pending reconciliation wrong phase",
			durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: pendingReconciliation},
			durablePhaseAmbiguousAfterAssignment, false, false,
		},
		{"pending reconciliation missing dispatch", durableEffectFacts{intent: intent, reconciliation: pendingReconciliation}, durablePhasePendingAfterAssignment, false, false},
		{"ambiguous reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationAmbiguous, fact: reconcile}}, durablePhaseAmbiguousAfterAssignment, false, true},
		{
			"ambiguous reconciliation wrong phase",
			durableEffectFacts{intent: intent, dispatch: dispatch,
				reconciliation: durableReconciliationFact{kind: durableReconciliationAmbiguous, fact: reconcile}},
			durablePhasePendingAfterAssignment, false, false,
		},
		{"ambiguous reconciliation missing dispatch", durableEffectFacts{intent: intent, reconciliation: durableReconciliationFact{kind: durableReconciliationAmbiguous, fact: reconcile}}, durablePhaseAmbiguousAfterAssignment, false, false},
		{"inconsistent reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationInconsistent, fact: reconcile}}, durablePhaseAmbiguousAfterAssignment, false, true},
		{"accepted reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, provider: durableProviderObservation{kind: durableProviderObservationAccepted, fact: observation}, reconciliation: durableReconciliationFact{kind: durableReconciliationAccepted, fact: reconcile}}, durablePhaseAccepted, false, true},
		{
			"accepted reconciliation wrong phase",
			durableEffectFacts{intent: intent, dispatch: dispatch,
				reconciliation: durableReconciliationFact{kind: durableReconciliationAccepted, fact: reconcile}},
			durablePhasePendingAfterAssignment, false, false,
		},
		{"not-accepted reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationNotAccepted, fact: reconcile}}, durablePhaseProvablyNotAcceptedAfterAssignment, false, true},
		{
			"not-accepted reconciliation wrong phase",
			durableEffectFacts{intent: intent, dispatch: dispatch,
				reconciliation: durableReconciliationFact{kind: durableReconciliationNotAccepted, fact: reconcile}},
			durablePhasePendingAfterAssignment, false, false,
		},
		{"not-accepted reconciliation missing dispatch", durableEffectFacts{intent: intent, reconciliation: durableReconciliationFact{kind: durableReconciliationNotAccepted, fact: reconcile}}, durablePhaseProvablyNotAcceptedAfterAssignment, false, false},
		{"unknown reconciliation kind", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationKind(99), fact: reconcile}}, durablePhasePendingAfterAssignment, false, false},
		{"progress reconciliation before intent", durableEffectFacts{intent: newDurableEffectRefTime(f.intent, f.later), dispatch: dispatch, reconciliation: pendingReconciliation}, durablePhasePendingAfterAssignment, true, false},
		{
			"progress pending reconciliation before dispatch",
			durableEffectFacts{intent: intent, dispatch: newDurableEffectRefTime(f.dispatch, f.later), reconciliation: pendingReconciliation},
			durablePhasePendingAfterAssignment, true, false,
		},
		{"non-progress reconciliation before intent", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationPending, fact: newDurableEffectRefTime(f.reconcile, f.now.Add(-time.Second))}}, durablePhasePendingAfterAssignment, false, true},
		{"progress no-dispatch at dispatch time", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: noDispatch}, durablePhaseEffectCapableAssigned, true, true},
		{"progress no-dispatch after dispatch", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationNoDispatch, fact: newDurableEffectRefTime(f.reconcile, f.later)}}, durablePhaseEffectCapableAssigned, true, false},
		{"progress no-marker on pending-after", durableEffectFacts{intent: intent, reconciliation: noDispatch}, durablePhasePendingAfterAssignment, true, false},
		{"progress pending reconciliation missing dispatch", durableEffectFacts{intent: intent, reconciliation: pendingReconciliation}, durablePhasePendingAfterAssignment, true, false},
		{"progress unknown reconciliation", durableEffectFacts{intent: intent, dispatch: dispatch, reconciliation: durableReconciliationFact{kind: durableReconciliationKind(99), fact: reconcile}}, durablePhasePendingAfterAssignment, true, false},
		{"progress accepted reconciliation on not-accepted with not-accepted provider", durableEffectFacts{intent: intent, dispatch: dispatch, provider: providerNotAccepted, reconciliation: durableReconciliationFact{kind: durableReconciliationAccepted, fact: reconcile}}, durablePhaseProvablyNotAcceptedAfterAssignment, true, false},
	} {
		requireDurableTrue(t, tc.effects.validForCodecPhase(tc.tag, tc.progress) == tc.want, "%s valid=%t, want %t", tc.name, tc.effects.validForCodecPhase(tc.tag, tc.progress), tc.want)
	}

}

func TestDurableClaimRecordRejectsMalformedState(t *testing.T) {
	f := newDurableFixture(t)
	pending := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
	requireDurableTrue(t, pending.validate() == nil, "valid pending record: %v", pending.validate())
	for name, mutate := range map[string]func(*durableClaimRecord){
		"revision below initial": func(r *durableClaimRecord) { r.revision = initialClaimRevision - 1 },
		"zero createdAt":         func(r *durableClaimRecord) { r.createdAt = time.Time{} },
		"updated before created": func(r *durableClaimRecord) { r.updatedAt = r.createdAt.Add(-time.Second) },
		"malformed retention": func(r *durableClaimRecord) {
			r.retention = durableRetentionFact{state: durableRetentionActive, reason: "unexpected"}
		},
		"non-progress row id":       func(r *durableClaimRecord) { r.progressRowID = 1 },
		"non-synthetic replay":      func(r *durableClaimRecord) { r.replay = replayClaimDescriptor{scope: 1} },
		"pre-assignment assignedAt": func(r *durableClaimRecord) { r.assignedAt = someClaimTime(r.createdAt) },
	} {
		record := pending.clone()
		mutate(&record)
		requireDurableTrue(t, errors.Is(record.validate(), errInvalidDurableRecord), "%s validated: %v", name, record.validate())
	}
	assigned := mustPrivateRecord(t, mustPrivateAssigned(t, f), f)
	requireDurableTrue(t, assigned.validate() == nil, "valid assigned record: %v", assigned.validate())
	for name, mutate := range map[string]func(*durableClaimRecord){
		"assigned missing assignedAt": func(r *durableClaimRecord) { r.assignedAt = noClaimTime() },
		"assignedAt before created":   func(r *durableClaimRecord) { r.assignedAt = someClaimTime(r.createdAt.Add(-time.Second)) },
	} {
		record := assigned.clone()
		mutate(&record)
		requireDurableTrue(t, errors.Is(record.validate(), errInvalidDurableRecord), "%s validated: %v", name, record.validate())
	}
	unvalidated := pending.clone()
	unvalidated.revision = initialClaimRevision - 1
	_, err := unvalidated.hydratePhase()
	requireDurableTrue(t, errors.Is(err, errInvalidDurableRecord), "hydratePhase skipped validation: %v", err)
}

func syntheticProgressFixture(t *testing.T) (durableClaimRecord, durableFixture) {
	t.Helper()
	record, descriptor := syntheticReplayRecordFixture(t)
	descriptor.scope, descriptor.wrapperFormat, descriptor.payloadFormat = 2, 2, 2
	record.codecVersion, record.replay = durableClaimCodecVersionProgress, descriptor
	f := newDurableFixture(t)
	for i, dst := range []*durableFactRef{&f.intent, &f.staging, &f.dispatch, &f.observation, &f.reconcile} {
		*dst = mustPrivateFactRef(t, bytes.Repeat([]byte{byte(i + 1)}, 32))
	}
	return record, f
}

func TestDurableFixtureProgressValidationRules(t *testing.T) {
	base, f := syntheticProgressFixture(t)
	requireDurableTrue(t, base.validate() == nil, "valid fixture progress record: %v", base.validate())
	shortMutation := durableMutationRef{ref: opaqueRef{value: []byte("short")}}
	assignedPhase := func(r *durableClaimRecord, run RunRef) durablePhaseSnapshot {
		pending, err := NewPendingBeforeAssignment(r.claim, r.plan)
		requireDurableTrue(t, err == nil, "NewPendingBeforeAssignment: %v", err)
		assigned, err := AssignRun(pending, run)
		requireDurableTrue(t, err == nil, "AssignRun: %v", err)
		_, _, snapshot, err := durablePhaseSnapshotFromPhase(assigned)
		requireDurableTrue(t, err == nil, "durablePhaseSnapshotFromPhase: %v", err)
		return snapshot
	}
	run32 := func() RunRef { return mustPrivateRunRef(t, bytes.Repeat([]byte{7}, 32)) }
	later := func(r *durableClaimRecord) {
		r.revision, r.progressRowID, r.latestOperation.kind = initialClaimRevision+1, 1, durableOperationAssignRun
	}
	for name, mutate := range map[string]func(*durableClaimRecord){
		"replay scope": func(r *durableClaimRecord) { r.replay.scope = 1 }, "short caller": func(r *durableClaimRecord) { r.claim.caller.ref.value = []byte("short") },
		"short submit key": func(r *durableClaimRecord) { r.claim.submitKey.ref.value = []byte("short") }, "long binding": func(r *durableClaimRecord) { r.plan.binding.ref.value = bytes.Repeat([]byte{9}, 257) },
		"short mutation": func(r *durableClaimRecord) { r.lastMutation, r.latestOperation.mutation = shortMutation, shortMutation }, "expiresAt": func(r *durableClaimRecord) { r.expiresAt = someClaimTime(f.now) },
		"inactive retention": func(r *durableClaimRecord) {
			r.retention = durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(f.now), reason: "expired"}
		},
		"epoch createdAt":        func(r *durableClaimRecord) { r.createdAt, r.updatedAt = time.Unix(0, 0), time.Unix(0, 0) },
		"later with zero row id": func(r *durableClaimRecord) { later(r); r.progressRowID = 0 }, "later with establish": func(r *durableClaimRecord) { r.revision, r.progressRowID = initialClaimRevision+1, 1 },
		"initial updated time differs": func(r *durableClaimRecord) { r.updatedAt = r.createdAt.Add(time.Second) },
		"initial assigned phase": func(r *durableClaimRecord) {
			r.phase = assignedPhase(r, run32())
			r.assignedAt = someClaimTime(r.createdAt)
		},
		"later with short run ref": func(r *durableClaimRecord) {
			later(r)
			r.phase = assignedPhase(r, mustPrivateRunRef(t, []byte("short")))
			r.assignedAt = someClaimTime(r.createdAt)
		},
		"later timestamp before created": func(r *durableClaimRecord) {
			later(r)
			r.phase = assignedPhase(r, run32())
			r.assignedAt = someClaimTime(r.createdAt)
			r.effects = durableEffectFacts{intent: newDurableEffectRefTime(f.intent, r.createdAt.Add(-time.Second))}
		},
		"later timestamp after updated": func(r *durableClaimRecord) {
			later(r)
			r.phase = assignedPhase(r, run32())
			r.assignedAt = someClaimTime(r.createdAt)
			r.effects = durableEffectFacts{intent: newDurableEffectRefTime(f.intent, r.updatedAt.Add(time.Second))}
		},
		"updated time outside nano range": func(r *durableClaimRecord) { later(r); r.updatedAt = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC) },
		"provider before dispatch": func(r *durableClaimRecord) {
			later(r)
			pending, err := NewPendingBeforeAssignment(r.claim, r.plan)
			requireDurableTrue(t, err == nil, "NewPendingBeforeAssignment: %v", err)
			assigned, err := AssignRun(pending, run32())
			requireDurableTrue(t, err == nil, "AssignRun: %v", err)
			pendingAfter, err := NewPendingAfterAssignment(assigned)
			requireDurableTrue(t, err == nil, "NewPendingAfterAssignment: %v", err)
			var snapshot durablePhaseSnapshot
			_, _, snapshot, err = durablePhaseSnapshotFromPhase(pendingAfter)
			requireDurableTrue(t, err == nil, "durablePhaseSnapshotFromPhase: %v", err)
			r.phase = snapshot
			r.updatedAt, r.assignedAt = f.later, someClaimTime(r.createdAt)
			r.effects = durableEffectFacts{intent: newDurableEffectRefTime(f.intent, f.now), dispatch: newDurableEffectRefTime(f.dispatch, f.later), provider: durableProviderObservation{kind: durableProviderObservationPending, fact: newDurableEffectRefTime(f.observation, f.now)}}
		},
	} {
		record := base.clone()
		mutate(&record)
		requireDurableTrue(t, errors.Is(record.validate(), errInvalidDurableRecord), "%s validated: %v", name, record.validate())
	}
}

func TestDurableProgressOriginalActiveAtAndRecordEquality(t *testing.T) {
	base, f := syntheticProgressFixture(t)
	progress := base.clone()
	progress.revision, progress.progressRowID, progress.latestOperation.kind = initialClaimRevision+1, 9, durableOperationAssignRun
	requireDurableTrue(t, progress.validate() == nil, "valid later progress record: %v", progress.validate())
	otherWitness := base.plan.Witness()
	otherWitness.resolutions[int(EffectivePlanCategoryOutputIdentity)-1] = EffectivePlanExplicitlyInapplicable
	requireDurableTrue(t, progress.sameProgressOriginal(progress.clone()), "identical progress original did not match")
	for name, mutate := range map[string]func(*durableClaimRecord){
		"claim": func(r *durableClaimRecord) {
			r.claim = mustPrivateClaimID(t, mustPrivateCallerRef(t, []byte("other-caller")), progress.claim.submitKey)
		},
		"plan":      func(r *durableClaimRecord) { r.plan = mustPrivateBoundPlan(t, f.otherBind, f.witness) },
		"witness":   func(r *durableClaimRecord) { r.plan = mustPrivateBoundPlan(t, progress.plan.Binding(), otherWitness) },
		"createdAt": func(r *durableClaimRecord) { r.createdAt = progress.createdAt.Add(time.Second) },
		"replay":    func(r *durableClaimRecord) { altered := progress.replay; altered.intentMAC[0] ^= 1; r.replay = altered },
		"row id":    func(r *durableClaimRecord) { r.progressRowID++ }, "codec": func(r *durableClaimRecord) { r.codecVersion = durableClaimCodecVersionOperational },
	} {
		changed := progress.clone()
		mutate(&changed)
		requireDurableTrue(t, !progress.sameProgressOriginal(changed), "sameProgressOriginal ignored %s", name)
	}
	nonProgress := progress.clone()
	nonProgress.codecVersion = durableClaimCodecVersionOperational
	requireDurableTrue(t, !nonProgress.sameProgressOriginal(nonProgress.clone()), "sameProgressOriginal accepted non-progress codec")
	cloned := progress.clone()
	requireDurableTrue(t, progress.equal(cloned) && progress.sameProgressOriginal(cloned), "progress clone changed value")
	nonUTC := progress.clone()
	nonUTC.createdAt = nonUTC.createdAt.In(time.FixedZone("offset", 3600))
	requireDurableTrue(t, nonUTC.clone().createdAt.Location() == time.UTC, "clone did not normalize createdAt to UTC")
	active := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
	active.expiresAt = someClaimTime(f.now)
	requireDurableTrue(t, active.activeAt(f.now.Add(-time.Second)) && !active.activeAt(f.now) && !active.activeAt(f.now.Add(time.Second)), "activeAt expiry boundary inverted")
	active.expiresAt = noClaimTime()
	requireDurableTrue(t, active.activeAt(f.now), "active record without expiry became inactive")
	expired := active.clone()
	expired.retention = durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(f.now), reason: "expired"}
	requireDurableTrue(t, !expired.activeAt(f.now.Add(-time.Second)), "non-active retention treated as active")
}

func TestDurableOpaqueRefsRequireNonEmptyAndFailClosed(t *testing.T) {
	_, mutationErr := newDurableMutationRef(nil)
	requireDurableRefusal(t, "empty mutation ref", mutationErr, errInvalidMutationRef)
	_, factErr := newDurableFactRef(nil)
	requireDurableRefusal(t, "empty fact ref", factErr, errInvalidDurableFactRef)
	mutation, mutationByteErr := newDurableMutationRef([]byte{0})
	fact, factByteErr := newDurableFactRef([]byte{0})
	requireDurableTrue(t, mutationByteErr == nil && mutation.valid() && factByteErr == nil && fact.valid(), "single-byte effect refs: %v, %v", mutationByteErr, factByteErr)
	requireDurableTrue(t, !(durableMutationRef{}).valid() && !(durableFactRef{}).valid(), "zero effect reference reported valid")
	sameMutation, otherMutation := mustPrivateMutationRef(t, []byte("same")), mustPrivateMutationRef(t, []byte("other"))
	sameFact, otherFact := mustPrivateFactRef(t, []byte("same")), mustPrivateFactRef(t, []byte("other"))
	requireDurableTrue(t, sameMutation.equal(sameMutation.clone()) && !sameMutation.equal(otherMutation) && !(durableMutationRef{}).equal(durableMutationRef{}), "mutation reference equality inverted")
	requireDurableTrue(t, sameFact.equal(sameFact.clone()) && !sameFact.equal(otherFact) && !(durableFactRef{}).equal(durableFactRef{}), "fact reference equality inverted")
}

func TestDurableNewClaimRecordDefaultsRetentionActive(t *testing.T) {
	f := newDurableFixture(t)
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase: mustPrivatePendingBefore(t, f), revision: initialClaimRevision, createdAt: f.now, updatedAt: f.now,
		latestOperation: mustDurableOperationDescriptor(t, f.mutation),
	})
	requireDurableTrue(t, err == nil && record.retention.state == durableRetentionActive && record.retention.valid(), "new record default retention: %v %+v", err, record.retention)
}

func TestDurableNewClaimRecordRetainsExpiresAt(t *testing.T) {
	f := newDurableFixture(t)
	expires := someClaimTime(f.later)
	operation, err := deriveDurableOperationDescriptor(
		f.mutation,
		durableOperationEstablishClaim,
		0,
		operationPartUint16(durableOperationPartInitialPhase, uint16(durablePhasePendingBeforeAssignment)),
		operationPartOptionalClaimTime(durableOperationPartExpiresAt, expires),
	)
	requireDurableTrue(t, err == nil, "deriveDurableOperationDescriptor: %v", err)
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase: mustPrivatePendingBefore(t, f), revision: initialClaimRevision, createdAt: f.now, updatedAt: f.now,
		expiresAt: expires, latestOperation: operation,
	})
	requireDurableTrue(t, err == nil, "newDurableClaimRecord: %v", err)
	requireDurableTrue(t, record.expiresAt.valid && record.expiresAt.equal(expires), "record expiresAt=%+v, want %+v", record.expiresAt, expires)
}

func TestDurableOptionalRefEquality(t *testing.T) {
	run, otherRun := mustPrivateRunRef(t, []byte("run")), mustPrivateRunRef(t, []byte("run-other"))
	for _, tc := range []struct {
		name        string
		left, right RunRef
		want        bool
	}{
		{"run both empty", RunRef{}, RunRef{}, true},
		{"run left empty", RunRef{}, run, false},
		{"run right empty", run, RunRef{}, false},
		{"run different", run, otherRun, false},
		{"run same", run, mustPrivateRunRef(t, []byte("run")), true},
	} {
		got := optionalRunRefEqual(tc.left, tc.right)
		requireDurableTrue(t, got == tc.want, "optionalRunRefEqual %s = %t, want %t", tc.name, got, tc.want)
	}
	receipt, otherReceipt := mustPrivateReceiptRef(t, []byte("receipt")), mustPrivateReceiptRef(t, []byte("receipt-other"))
	for _, tc := range []struct {
		name        string
		left, right ReceiptRef
		want        bool
	}{
		{"receipt both empty", ReceiptRef{}, ReceiptRef{}, true},
		{"receipt left empty", ReceiptRef{}, receipt, false},
		{"receipt right empty", receipt, ReceiptRef{}, false},
		{"receipt different", receipt, otherReceipt, false},
		{"receipt same", receipt, mustPrivateReceiptRef(t, []byte("receipt")), true},
	} {
		got := optionalReceiptRefEqual(tc.left, tc.right)
		requireDurableTrue(t, got == tc.want, "optionalReceiptRefEqual %s = %t, want %t", tc.name, got, tc.want)
	}
}

func TestDurableClaimRecordEqualCoversEveryField(t *testing.T) {
	base, f := syntheticProgressFixture(t)
	full := base.clone()
	full.revision, full.progressRowID = initialClaimRevision+1, 9
	full.createdAt, full.updatedAt = f.now, f.later
	full.latestOperation.kind = durableOperationAcceptWithReceipt
	pending, err := NewPendingBeforeAssignment(full.claim, full.plan)
	requireDurableTrue(t, err == nil, "NewPendingBeforeAssignment: %v", err)
	assigned, err := AssignRun(pending, mustPrivateRunRef(t, bytes.Repeat([]byte{7}, 32)))
	requireDurableTrue(t, err == nil, "AssignRun: %v", err)
	accepted, err := NewAccepted(assigned, mustPrivateReceiptRef(t, bytes.Repeat([]byte{8}, 32)))
	requireDurableTrue(t, err == nil, "NewAccepted: %v", err)
	_, _, full.phase, err = durablePhaseSnapshotFromPhase(accepted)
	requireDurableTrue(t, err == nil, "durablePhaseSnapshotFromPhase: %v", err)
	full.assignedAt = someClaimTime(f.now)
	full.effects = durableEffectFacts{
		intent: newDurableEffectRefTime(f.intent, f.now), staging: newDurableEffectRefTime(f.staging, f.now),
		dispatch:       newDurableEffectRefTime(f.dispatch, f.now),
		provider:       durableProviderObservation{kind: durableProviderObservationAccepted, fact: newDurableEffectRefTime(f.observation, f.now)},
		reconciliation: durableReconciliationFact{kind: durableReconciliationAccepted, fact: newDurableEffectRefTime(f.reconcile, f.now)},
	}
	requireDurableTrue(t, full.validate() == nil, "full record invalid: %v", full.validate())
	unchanged := full.clone()
	requireDurableTrue(t, full.equal(unchanged) && unchanged.equal(full), "full record does not equal its clone")
	otherClaim := mustPrivateClaimID(t, mustPrivateCallerRef(t, bytes.Repeat([]byte{0x33}, 32)), mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{0x44}, 32)))
	otherReceipt := mustPrivateReceiptRef(t, bytes.Repeat([]byte{0x55}, 32))
	otherWitness := base.plan.Witness()
	otherWitness.resolutions[int(EffectivePlanCategoryOutputIdentity)-1] = EffectivePlanExplicitlyInapplicable
	rows := map[string]func(*durableClaimRecord){
		"progressRowID": func(r *durableClaimRecord) { r.progressRowID++ },
		"codecVersion":  func(r *durableClaimRecord) { r.codecVersion = durableClaimCodecVersionLegacy },
		"claim":         func(r *durableClaimRecord) { r.claim = otherClaim },
		"plan":          func(r *durableClaimRecord) { r.plan = mustPrivateBoundPlan(t, f.otherBind, base.plan.Witness()) },
		"plan witness":  func(r *durableClaimRecord) { r.plan = mustPrivateBoundPlan(t, base.plan.Binding(), otherWitness) },
		"phase":         func(r *durableClaimRecord) { r.phase.receipt = otherReceipt },
		"revision":      func(r *durableClaimRecord) { r.revision++ },
		"effects":       func(r *durableClaimRecord) { r.effects.intent = newDurableEffectRefTime(f.intent, f.later) },
		"createdAt":     func(r *durableClaimRecord) { r.createdAt = full.createdAt.Add(time.Second) },
		"updatedAt":     func(r *durableClaimRecord) { r.updatedAt = full.updatedAt.Add(time.Second) },
		"assignedAt":    func(r *durableClaimRecord) { r.assignedAt = someClaimTime(f.later) },
		"expiresAt":     func(r *durableClaimRecord) { r.expiresAt = someClaimTime(f.later) },
		"retention": func(r *durableClaimRecord) {
			r.retention = durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(f.now), reason: "expired"}
		},
		"lastMutation":    func(r *durableClaimRecord) { r.lastMutation = f.nextMut },
		"latestOperation": func(r *durableClaimRecord) { r.latestOperation.kind = durableOperationRecordProviderDispatchAttempt },
		"replay":          func(r *durableClaimRecord) { r.replay.size++ },
	}
	requireEqualFieldCoverage(t, reflect.TypeOf(durableClaimRecord{}), rows)
	for name, mutate := range rows {
		changed := full.clone()
		mutate(&changed)
		requireDurableTrue(t, !full.equal(changed) && !changed.equal(full), "durableClaimRecord.equal ignored change to %s", name)
	}
}

func TestDurableEffectFactsEqualCoversEveryField(t *testing.T) {
	f := newDurableFixture(t)
	base := durableEffectFacts{
		intent: newDurableEffectRefTime(f.intent, f.now), staging: newDurableEffectRefTime(f.staging, f.now),
		dispatch:       newDurableEffectRefTime(f.dispatch, f.now),
		provider:       durableProviderObservation{kind: durableProviderObservationPending, fact: newDurableEffectRefTime(f.observation, f.now)},
		reconciliation: durableReconciliationFact{kind: durableReconciliationPending, fact: newDurableEffectRefTime(f.reconcile, f.now)},
	}
	rows := map[string]func(*durableEffectFacts){
		"intent":         func(e *durableEffectFacts) { e.intent = newDurableEffectRefTime(f.intent, f.later) },
		"staging":        func(e *durableEffectFacts) { e.staging = newDurableEffectRefTime(f.staging, f.later) },
		"dispatch":       func(e *durableEffectFacts) { e.dispatch = newDurableEffectRefTime(f.dispatch, f.later) },
		"provider":       func(e *durableEffectFacts) { e.provider.fact = newDurableEffectRefTime(f.observation, f.later) },
		"reconciliation": func(e *durableEffectFacts) { e.reconciliation.fact = newDurableEffectRefTime(f.reconcile, f.later) },
	}
	requireEqualFieldRows(t, reflect.TypeOf(durableEffectFacts{}), func(a, b durableEffectFacts) bool { return a.equal(b) },
		func(v durableEffectFacts) durableEffectFacts { return v.clone() }, base, rows)
}

func TestDurableRetentionFactEqualCoversEveryField(t *testing.T) {
	f := newDurableFixture(t)
	base := durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(f.now), reason: "expired"}
	rows := map[string]func(*durableRetentionFact){
		"state":         func(r *durableRetentionFact) { r.state = durableRetentionTombstoned },
		"unavailableAt": func(r *durableRetentionFact) { r.unavailableAt = someClaimTime(f.later) },
		"reason":        func(r *durableRetentionFact) { r.reason = "tombstoned" },
	}
	requireEqualFieldRows(t, reflect.TypeOf(durableRetentionFact{}), func(a, b durableRetentionFact) bool { return a.equal(b) },
		func(v durableRetentionFact) durableRetentionFact { return v }, base, rows)
}

func TestDurablePhaseSnapshotEqualCoversEveryField(t *testing.T) {
	f := newDurableFixture(t)
	base := durablePhaseSnapshot{tag: durablePhaseAccepted, run: f.run, receipt: f.receipt}
	rows := map[string]func(*durablePhaseSnapshot){
		"tag":     func(s *durablePhaseSnapshot) { s.tag = durablePhaseProvablyNotAcceptedAfterAssignment },
		"run":     func(s *durablePhaseSnapshot) { s.run = f.otherRun },
		"receipt": func(s *durablePhaseSnapshot) { s.receipt = mustPrivateReceiptRef(t, []byte("receipt-other")) },
	}
	requireEqualFieldRows(t, reflect.TypeOf(durablePhaseSnapshot{}), func(a, b durablePhaseSnapshot) bool { return a.equal(b) },
		func(v durablePhaseSnapshot) durablePhaseSnapshot { return v.clone() }, base, rows)
}

func TestDurableProviderObservationEqualCoversEveryField(t *testing.T) {
	f := newDurableFixture(t)
	base := durableProviderObservation{kind: durableProviderObservationPending, fact: newDurableEffectRefTime(f.observation, f.now)}
	rows := map[string]func(*durableProviderObservation){
		"kind": func(o *durableProviderObservation) { o.kind = durableProviderObservationAmbiguous },
		"fact": func(o *durableProviderObservation) { o.fact = newDurableEffectRefTime(f.observation, f.later) },
	}
	requireEqualFieldRows(t, reflect.TypeOf(durableProviderObservation{}), func(a, b durableProviderObservation) bool { return a.equal(b) },
		func(v durableProviderObservation) durableProviderObservation { return v.clone() }, base, rows)
}

func TestDurableReconciliationFactEqualCoversEveryField(t *testing.T) {
	f := newDurableFixture(t)
	base := durableReconciliationFact{kind: durableReconciliationPending, fact: newDurableEffectRefTime(f.reconcile, f.now)}
	rows := map[string]func(*durableReconciliationFact){
		"kind": func(r *durableReconciliationFact) { r.kind = durableReconciliationAmbiguous },
		"fact": func(r *durableReconciliationFact) { r.fact = newDurableEffectRefTime(f.reconcile, f.later) },
	}
	requireEqualFieldRows(t, reflect.TypeOf(durableReconciliationFact{}), func(a, b durableReconciliationFact) bool { return a.equal(b) },
		func(v durableReconciliationFact) durableReconciliationFact { return v.clone() }, base, rows)
}

func TestDurableEffectRefTimeEqualCoversEveryField(t *testing.T) {
	f := newDurableFixture(t)
	base := newDurableEffectRefTime(f.intent, f.now)
	rows := map[string]func(*durableEffectRefTime){
		"ref": func(tm *durableEffectRefTime) { tm.ref = f.staging },
		"at":  func(tm *durableEffectRefTime) { tm.at = someClaimTime(f.later) },
	}
	requireEqualFieldRows(t, reflect.TypeOf(durableEffectRefTime{}), func(a, b durableEffectRefTime) bool { return a.equal(b) },
		func(v durableEffectRefTime) durableEffectRefTime { return v.clone() }, base, rows)
}

func TestDurableSyntheticCodecValidationRules(t *testing.T) {
	base, _ := syntheticReplayRecordFixture(t)
	requireDurableTrue(t, base.validate() == nil, "valid synthetic record: %v", base.validate())
	for name, mutate := range map[string]func(*durableClaimRecord){
		"invalid replay": func(r *durableClaimRecord) { r.replay = replayClaimDescriptor{} },
		"non-pending phase": func(r *durableClaimRecord) {
			r.phase = durablePhaseSnapshot{tag: durablePhaseAmbiguousBeforeAssignment}
		},
		"later revision": func(r *durableClaimRecord) { r.revision = initialClaimRevision + 1 },
		"expiresAt":      func(r *durableClaimRecord) { r.expiresAt = someClaimTime(r.createdAt) },
		"inactive retention": func(r *durableClaimRecord) {
			r.retention = durableRetentionFact{state: durableRetentionExpired, unavailableAt: someClaimTime(r.createdAt), reason: "expired"}
		},
		"short caller":     func(r *durableClaimRecord) { r.claim.caller.ref.value = []byte("short") },
		"short submit key": func(r *durableClaimRecord) { r.claim.submitKey.ref.value = []byte("short") },
		"long binding":     func(r *durableClaimRecord) { r.plan.binding.ref.value = bytes.Repeat([]byte{9}, 257) },
	} {
		record := base.clone()
		mutate(&record)
		requireDurableRefusal(t, name, record.validate(), errInvalidDurableRecord)
	}
}

type typedNilClaimPhase struct{}

func (*typedNilClaimPhase) reliableSubmitObservation() {}
func (*typedNilClaimPhase) reliableSubmitPhase()       {}
func (*typedNilClaimPhase) Kind() Kind                 { return KindInvalid }
func (*typedNilClaimPhase) Valid() bool                { return false }
func (*typedNilClaimPhase) ClaimID() (ClaimID, bool) {
	return ClaimID{}, false
}
func (*typedNilClaimPhase) BoundPlan() (BoundPlan, bool) {
	return BoundPlan{}, false
}
func (*typedNilClaimPhase) HasAssignedRunRef() bool {
	return false
}
func (*typedNilClaimPhase) AssignedRunRef() (RunRef, bool) {
	return RunRef{}, false
}
func (*typedNilClaimPhase) ReceiptRef() (ReceiptRef, bool) {
	return ReceiptRef{}, false
}
func (*typedNilClaimPhase) SameCallerRunRefDisclosure() RunRefDisclosurePolicy {
	return RunRefDisclosureForbidden
}
func (*typedNilClaimPhase) AcceptedSubmissionReferenceAvailable() bool {
	return false
}

// The two numbers are how a stored record keeps the categories of its plan,
// so a plan must come back from them as it was, and numbers that no plan
// gives must be refused.
func TestWitnessMasksGiveTheSameWitnessBack(t *testing.T) {
	const all = 1<<effectivePlanCategoryCount - 1
	bit := func(category EffectivePlanCategory) int64 { return 1 << (int(category) - 1) }
	output := bit(EffectivePlanCategoryOutputIdentity)
	handoff := bit(EffectivePlanCategoryAuthorityHandoffApplicability)

	for name, wantInapplicable := range map[string]int64{
		"every category resolved":               0,
		"output identity inapplicable":          output,
		"authority handoff inapplicable":        handoff,
		"both of these categories inapplicable": output | handoff,
	} {
		entries := make([]EffectivePlanCategoryCompleteness, 0, len(allEffectivePlanCategories))
		for _, category := range allEffectivePlanCategories {
			entry := EffectivePlanCategoryCompleteness{category: category, resolution: EffectivePlanResolved}
			switch {
			case wantInapplicable&bit(category) == 0:
			case category == EffectivePlanCategoryOutputIdentity:
				entry = OutputIdentityExplicitlyInapplicableForPermittedExecutionKind()
			default:
				entry.resolution = EffectivePlanExplicitlyInapplicable
			}
			entries = append(entries, entry)
		}
		witness, err := NewEffectivePlanWitness(entries...)
		requireDurableTrue(t, err == nil, "%s: make the witness: %v", name, err)

		resolved, inapplicable, err := witnessMasks(witness)
		requireDurableTrue(t, err == nil, "%s: witnessMasks: %v", name, err)
		requireDurableTrue(t, resolved == all&^wantInapplicable && inapplicable == wantInapplicable,
			"%s: witnessMasks gave %b and %b, want %b and %b", name, resolved, inapplicable, all&^wantInapplicable, wantInapplicable)

		back, err := witnessFromMasks(resolved, inapplicable)
		requireDurableTrue(t, err == nil, "%s: witnessFromMasks: %v", name, err)
		requireDurableTrue(t, back == witness, "%s: read back %+v, want %+v", name, back, witness)
	}

	refused := map[string][2]int64{
		"no category":                    {0, 0},
		"a category in both":             {all, handoff},
		"a category in neither":          {all &^ handoff, 0},
		"a category too many":            {all | 1<<effectivePlanCategoryCount, 0},
		"a negative resolved number":     {-1, 0},
		"a negative inapplicable number": {all &^ handoff, -1},
	}
	for _, category := range allEffectivePlanCategories {
		if category != EffectivePlanCategoryOutputIdentity && category != EffectivePlanCategoryAuthorityHandoffApplicability {
			refused[fmt.Sprintf("category %d inapplicable", category)] = [2]int64{all &^ bit(category), bit(category)}
		}
	}
	for name, masks := range refused {
		_, err := witnessFromMasks(masks[0], masks[1])
		requireDurableTrue(t, errors.Is(err, errInvalidDurableRecord), "%s: error %v, want %v", name, err, errInvalidDurableRecord)
	}
	_, _, err := witnessMasks(EffectivePlanWitness{})
	requireDurableTrue(t, errors.Is(err, errInvalidDurableRecord), "witness without categories: error %v, want %v", err, errInvalidDurableRecord)
}
