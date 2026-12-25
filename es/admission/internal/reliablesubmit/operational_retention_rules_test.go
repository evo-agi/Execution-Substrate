package reliablesubmit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testOperationalRetentionRulesStore struct {
	claimStore
	keyUsableCalls    int
	unverifiableCalls int
	candidateCalls    int
	loadCalls         int
	unverifiableErr   error
	afterCandidates   func()
}

func (s *testOperationalRetentionRulesStore) operationalExpiryKeysUsable(ctx context.Context,
	keys PrivateReplayKeys) (bool, error) {
	s.keyUsableCalls++
	return s.claimStore.operationalExpiryKeysUsable(ctx, keys)
}

func (s *testOperationalRetentionRulesStore) operationalExpiryUnverifiable(ctx context.Context, cutoff time.Time,
	filter operationalExpiryKeyFilter) (int, error) {
	s.unverifiableCalls++
	if s.unverifiableErr != nil {
		return 0, s.unverifiableErr
	}
	return s.claimStore.operationalExpiryUnverifiable(ctx, cutoff, filter)
}

func (s *testOperationalRetentionRulesStore) operationalExpiryCandidates(ctx context.Context, cutoff time.Time,
	after operationalExpiryPosition, filter operationalExpiryKeyFilter, limit int) ([]operationalExpiryRow, error) {
	s.candidateCalls++
	page, err := s.claimStore.operationalExpiryCandidates(ctx, cutoff, after, filter, limit)
	if err == nil && s.afterCandidates != nil {
		afterCandidates := s.afterCandidates
		s.afterCandidates = nil
		afterCandidates()
	}
	return page, err
}

func (s *testOperationalRetentionRulesStore) loadClaim(ctx context.Context,
	query loadClaimQuery) (durableClaimRecord, error) {
	s.loadCalls++
	return s.claimStore.loadClaim(ctx, query)
}

func testOperationalRetentionRulesTurn(t *testing.T, f *operationalStoreFixture,
	step func(claimWriter) operationalTurnResult) operationalTurnResult {
	t.Helper()
	return f.c.base.sqliteStore().runOperationalTurn(context.Background(), operationalTurnSpec{
		op:      0,
		qualify: func() error { return nil },
		step:    step,
	})
}

func testOperationalRetentionRulesLoad(t *testing.T, f *operationalStoreFixture,
	claim ClaimID) durableClaimRecord {
	t.Helper()
	record, err := f.c.base.store.loadClaim(context.Background(), loadClaimQuery{claim: claim})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func testOperationalRetentionRulesClaim(t *testing.T, f *operationalStoreFixture,
	callerByte, keyByte byte) durableClaimRecord {
	t.Helper()
	base := f.base
	base.claim = mustPrivateClaimID(t,
		mustPrivateCallerRef(t, bytes.Repeat([]byte{callerByte}, 32)),
		mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{keyByte}, 32)))
	return base
}

func TestOperationalRetentionRulesExpireReceiverAndLimit(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	var nilCustody *OperationalCustody
	count, skips, check := nilCustody.ExpireOperational(ctx, future, maxOperationalExpiryBatch, f.keys, f.expiryCheck())
	t.Logf("nil receiver refusal: disposition=%d reason=%d", check.Disposition(), check.Reason())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed {
		t.Fatalf("nil receiver expiry: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
	originalSelf := f.c.self
	f.c.self = nil
	count, skips, check = f.c.ExpireOperational(ctx, future, maxOperationalExpiryBatch, f.keys, f.expiryCheck())
	f.c.self = originalSelf
	t.Logf("forged receiver refusal: disposition=%d reason=%d", check.Disposition(), check.Reason())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalClosed {
		t.Fatalf("forged receiver expiry: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
	if f.row(f.base)["retention_state"] != int64(1) {
		t.Fatal("a refused expiry changed the claim")
	}
	count, skips, check = f.c.ExpireOperational(ctx, future, maxOperationalExpiryBatch, f.keys, f.expiryCheck())
	if count != 1 || skips.Total() != 0 || check.Disposition() != OperationalApplied {
		t.Fatalf("maximum batch expiry: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
	if f.row(f.base)["retention_state"] != int64(3) {
		t.Fatal("the claim at the maximum batch was not expired")
	}
}

func TestOperationalRetentionRulesExpireDoesNotReadStoreOnEndedContext(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	wrapper := &testOperationalRetentionRulesStore{claimStore: f.c.base.store}
	f.c.base.store = wrapper
	defer func() { f.c.base.store = wrapper.claimStore }()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	count, skips, check := f.c.ExpireOperational(canceled, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	t.Logf("ended context refusal: disposition=%d reason=%d", check.Disposition(), check.Reason())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalCanceled {
		t.Fatalf("ended context expiry: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
	if wrapper.keyUsableCalls != 0 || wrapper.unverifiableCalls != 0 ||
		wrapper.candidateCalls != 0 || wrapper.loadCalls != 0 {
		t.Fatalf("ended context expiry read the store: keys=%d unverifiable=%d candidates=%d loads=%d",
			wrapper.keyUsableCalls, wrapper.unverifiableCalls, wrapper.candidateCalls, wrapper.loadCalls)
	}
}

func TestOperationalRetentionRulesExpireUnverifiableQueryFailureRefuses(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	wrapper := &testOperationalRetentionRulesStore{
		claimStore:      f.c.base.store,
		unverifiableErr: errClaimStoreUnavailable,
	}
	f.c.base.store = wrapper
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	f.c.base.store = wrapper.claimStore
	t.Logf("unverifiable query refusal: disposition=%d reason=%d", check.Disposition(), check.Reason())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused ||
		check.Reason() != OperationalUnavailable {
		t.Fatalf("unverifiable query failure: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
	if f.row(f.base)["retention_state"] != int64(1) {
		t.Fatal("an unverifiable query failure expired the claim")
	}
}

func TestOperationalRetentionRulesExpireTurnRewrittenCandidateIsNoChange(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "accept")
	row := f.row(f.base)
	rowid := row["claim_rowid"].(int64)
	assigned := row["assigned_at_unix_ns"].(int64)
	rewritten := false
	verify := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
		match, check, err := f.expiryCheck()(view)
		return match, func(a *OperationalAccess, p OperationalProjection) bool {
			if !check(a, p) {
				return false
			}
			if !rewritten {
				rewritten = true
				forgeStoreClaimValues(t, f.c.base.sqliteStore().db, rowid,
					[]string{"assigned_at_unix_ns"}, []any{assigned - 1}, false)
			}
			return true
		}, err
	}
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, verify)
	if !rewritten || count != 0 || skips.Total() != 0 || check.Disposition() != OperationalNoChange {
		t.Fatalf("rewritten candidate expiry: rewritten=%t count=%d skips=%d disposition=%d reason=%d",
			rewritten, count, skips.Total(), check.Disposition(), check.Reason())
	}
	if f.row(f.base)["retention_state"] != int64(1) {
		t.Fatal("the rewritten candidate was expired")
	}
}

func TestOperationalRetentionRulesExpireTimeFollowsClockAndKeepsFutureWrite(t *testing.T) {
	ctx := context.Background()
	t.Run("NowWithinCall", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		before := time.Now()
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		after := time.Now()
		if count != 1 || check.Disposition() != OperationalApplied {
			t.Fatalf("expiry: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
		}
		row := f.row(f.base)
		updated := row["updated_at_unix_ns"].(int64)
		if updated < before.UnixNano() || updated > after.UnixNano() ||
			row["unavailable_at_unix_ns"] != updated {
			t.Fatalf("expiry time %d is outside [%d, %d]", updated, before.UnixNano(), after.UnixNano())
		}
	})
	t.Run("ClockBehindStoredWrite", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		future := time.Now().Add(24 * time.Hour)
		futureNS := future.UnixNano()
		rowid := f.row(f.base)["claim_rowid"].(int64)
		forgeStoreClaimValues(t, f.c.base.sqliteStore().db, rowid,
			[]string{"created_at_unix_ns", "updated_at_unix_ns"},
			[]any{futureNS, futureNS}, false)
		count, _, check := f.c.ExpireOperational(ctx, future.Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 1 || check.Disposition() != OperationalApplied {
			t.Fatalf("clock-behind expiry: count=%d disposition=%d reason=%d",
				count, check.Disposition(), check.Reason())
		}
		row := f.row(f.base)
		if row["updated_at_unix_ns"] != futureNS || row["unavailable_at_unix_ns"] != futureNS {
			t.Fatalf("expiry moved the stored time: updated=%v unavailable=%v want=%d",
				row["updated_at_unix_ns"], row["unavailable_at_unix_ns"], futureNS)
		}
	})
}

func TestOperationalRetentionRulesExpiryAuthenticatorRejectsInvalidRows(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	active := testOperationalRetentionRulesLoad(t, f, f.base.claim)
	expired, err := expiredOperationalRecord(active, time.Now(), f.keys)
	if err != nil || expired.validate() != nil || !operationalExpiryAuthentic(f.keys, expired) {
		t.Fatalf("control expired record: %v", err)
	}
	zeroRowID := expired.clone()
	zeroRowID.progressRowID = 0
	_, err = operationalExpiryAuthenticator(f.keys, zeroRowID)
	t.Logf("zero rowid refusal: %v", err)
	if err == nil {
		t.Fatal("expiry HMAC accepted rowid zero")
	}
	firstRevision := expired.clone()
	firstRevision.revision = 1
	_, err = operationalExpiryAuthenticator(f.keys, firstRevision)
	t.Logf("revision one refusal: %v", err)
	if err == nil {
		t.Fatal("expiry HMAC accepted revision one")
	}
	_, err = operationalExpiryAuthenticator(PrivateReplayKeys{}, expired)
	t.Logf("invalid key refusal: %v", err)
	if err == nil {
		t.Fatal("expiry HMAC accepted invalid keys")
	}
	otherMutation := expired.clone()
	mutation, err := randomOperationalMutation()
	if err != nil {
		t.Fatal(err)
	}
	for mutation.equal(otherMutation.lastMutation) {
		mutation, err = randomOperationalMutation()
		if err != nil {
			t.Fatal(err)
		}
	}
	otherMutation.lastMutation = mutation
	if operationalExpiryAuthentic(f.keys, otherMutation) {
		t.Fatal("expiry authenticity accepted a descriptor of another mutation")
	}
}

func TestOperationalRetentionRulesTerminalVerifierClosesViewAndAccess(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "accept")
	var keptView *OperationalOriginalView
	var keptAccess *OperationalAccess
	var keptProjection OperationalProjection
	verify := func(view *OperationalOriginalView) (OperationalOriginalMatch, func(*OperationalAccess, OperationalProjection) bool, error) {
		keptView = view
		match, check, err := f.expiryCheck()(view)
		return match, func(a *OperationalAccess, p OperationalProjection) bool {
			keptAccess = a
			keptProjection = p
			return check(a, p)
		}, err
	}
	count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, verify)
	if count != 1 || check.Disposition() != OperationalApplied {
		t.Fatalf("expiry: count=%d disposition=%d reason=%d", count, check.Disposition(), check.Reason())
	}
	if keptView == nil || keptAccess == nil {
		t.Fatal("the verifier was not called")
	}
	if _, err := keptView.Fields(); err == nil {
		t.Fatal("the original view stayed live after the verifier returned")
	}
	if keptAccess.VerifyOperationalReceipt(keptProjection, operationalTestProject, operationalTestLocator) {
		t.Fatal("the terminal access stayed live after the verifier returned")
	}
}

func TestOperationalRetentionRulesKeyUsabilityClassification(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	t.Run("CaseSensitiveKeyID", func(t *testing.T) {
		lower, err := NewPrivateReplayKeys("binding-231", f.keys.binding[:],
			f.keys.envelopeID, f.keys.envelope[:])
		if err != nil {
			t.Fatal(err)
		}
		usable, err := store.operationalExpiryKeysUsable(ctx, lower)
		t.Logf("case-sensitive key lookup: usable=%t err=%v", usable, err)
		if usable || err != nil {
			t.Fatalf("case-folded binding key id: usable=%t err=%v", usable, err)
		}
	})
	t.Run("EndedContext", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		usable, err := store.operationalExpiryKeysUsable(canceled, f.keys)
		t.Logf("ended context key lookup: usable=%t err=%v", usable, err)
		if usable || !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("ended context key usability: usable=%t err=%v", usable, err)
		}
	})
	t.Run("QueryErrorClassification", func(t *testing.T) {
		store.a1ReadBeginAttempt = func(context.Context, *sql.Conn) error {
			return errors.New("injected first lookup failure")
		}
		store.expiryKeysReadTest = func() error {
			return errors.New("database is locked")
		}
		defer func() {
			store.a1ReadBeginAttempt = nil
			store.expiryKeysReadTest = nil
		}()
		usable, err := store.operationalExpiryKeysUsable(ctx, f.keys)
		t.Logf("locked registry read: usable=%t err=%v", usable, err)
		if usable || !errors.Is(err, errClaimStoreBusy) {
			t.Fatalf("locked key registry read: usable=%t err=%v", usable, err)
		}
	})
}

func TestOperationalRetentionRulesKeyUsabilitySqlConditions(t *testing.T) {
	ctx := context.Background()
	keys := fixtureReplayKeys(t, 241)
	otherFingerprint := keys.bindingFP
	otherFingerprint[0] ^= 1
	type keyRow struct {
		id          string
		purpose     int
		fingerprint [32]byte
		state       int
	}
	insertKey := func(t *testing.T, db *sql.DB, row keyRow) {
		t.Helper()
		if _, err := db.Exec("INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)",
			row.id, row.purpose, row.fingerprint[:]); err != nil {
			t.Fatalf("insert key %s: %v", row.id, err)
		}
		if row.state == 1 {
			return
		}
		if _, err := db.Exec("UPDATE reliable_submit_key_registry SET state=? WHERE key_id=? COLLATE BINARY",
			row.state, row.id); err != nil {
			t.Fatalf("set key %s state %d: %v", row.id, row.state, err)
		}
	}
	validBinding := keyRow{id: keys.bindingID, purpose: 1, fingerprint: keys.bindingFP, state: 1}
	validEnvelope := keyRow{id: keys.envelopeID, purpose: 2, fingerprint: keys.envelopeFP, state: 1}
	cases := []struct {
		name            string
		binding         keyRow
		envelope        keyRow
		wantUnavailable bool
	}{
		{
			name:            "active keys are usable",
			binding:         validBinding,
			envelope:        validEnvelope,
			wantUnavailable: true,
		},
		{
			name:            "retired keys are usable",
			binding:         keyRow{id: keys.bindingID, purpose: 1, fingerprint: keys.bindingFP, state: 2},
			envelope:        keyRow{id: keys.envelopeID, purpose: 2, fingerprint: keys.envelopeFP, state: 2},
			wantUnavailable: true,
		},
		{
			name:            "binding key id differs",
			binding:         keyRow{id: "Other-" + keys.bindingID, purpose: 1, fingerprint: keys.bindingFP, state: 1},
			envelope:        validEnvelope,
			wantUnavailable: false,
		},
		{
			name:            "binding purpose differs",
			binding:         keyRow{id: keys.bindingID, purpose: 2, fingerprint: keys.bindingFP, state: 1},
			envelope:        validEnvelope,
			wantUnavailable: false,
		},
		{
			name:            "binding fingerprint differs",
			binding:         keyRow{id: keys.bindingID, purpose: 1, fingerprint: otherFingerprint, state: 1},
			envelope:        validEnvelope,
			wantUnavailable: false,
		},
		{
			name:            "binding state revoked",
			binding:         keyRow{id: keys.bindingID, purpose: 1, fingerprint: keys.bindingFP, state: 3},
			envelope:        validEnvelope,
			wantUnavailable: false,
		},
		{
			name:            "envelope key id differs",
			binding:         validBinding,
			envelope:        keyRow{id: "Other-" + keys.envelopeID, purpose: 2, fingerprint: keys.envelopeFP, state: 1},
			wantUnavailable: false,
		},
		{
			name:            "envelope purpose differs",
			binding:         validBinding,
			envelope:        keyRow{id: keys.envelopeID, purpose: 1, fingerprint: keys.envelopeFP, state: 1},
			wantUnavailable: false,
		},
		{
			name:            "envelope fingerprint differs",
			binding:         validBinding,
			envelope:        keyRow{id: keys.envelopeID, purpose: 2, fingerprint: otherFingerprint, state: 1},
			wantUnavailable: false,
		},
		{
			name:            "envelope state revoked",
			binding:         validBinding,
			envelope:        keyRow{id: keys.envelopeID, purpose: 2, fingerprint: keys.envelopeFP, state: 3},
			wantUnavailable: false,
		},
	}
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := sqliteTestPath(t, "state", fmt.Sprintf("expiry-keys-sql-%d.sqlite3", index))
			store := mustOpenSQLiteClaimStore(t, path)
			t.Cleanup(func() {
				if err := store.close(); err != nil {
					t.Error(err)
				}
			})
			insertKey(t, store.db, tc.binding)
			insertKey(t, store.db, tc.envelope)
			store.a1ReadBeginAttempt = func(context.Context, *sql.Conn) error {
				return errors.New("injected key read failure")
			}
			usable, err := store.operationalExpiryKeysUsable(ctx, keys)
			t.Logf("expiry key usability sql: usable=%t err=%v", usable, err)
			if usable {
				t.Fatalf("key usability accepted keys %+v and %+v", tc.binding, tc.envelope)
			}
			if tc.wantUnavailable {
				if !errors.Is(err, errClaimStoreUnavailable) {
					t.Fatalf("usable keys fallback error = %v, want %v", err, errClaimStoreUnavailable)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused keys fallback error = %v, want nil", err)
			}
		})
	}
}

func TestOperationalRetentionRulesCandidateKeyIDIsCaseSensitive(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	lowerID := strings.ToLower(f.keys.bindingID)
	keys, err := NewPrivateReplayKeys(lowerID, f.keys.binding[:], f.keys.envelopeID, f.keys.envelope[:])
	if err != nil {
		t.Fatal(err)
	}
	store := f.c.base.sqliteStore()
	cutoff := time.Now().Add(time.Hour)
	filter := operationalExpiryKeyFilter{usable: true, keys: keys}
	page, err := store.operationalExpiryCandidates(ctx, cutoff, operationalExpiryPosition{}, filter, 10)
	if err != nil || len(page) != 0 {
		t.Fatalf("case-folded candidate query: page=%+v err=%v", page, err)
	}
	count, err := store.operationalExpiryUnverifiable(ctx, cutoff, filter)
	if err != nil || count != 1 {
		t.Fatalf("case-folded unverifiable count: count=%d err=%v", count, err)
	}
}

func TestOperationalRetentionRulesExpiryCutoffAndCandidateTies(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	a := f.base
	b := testOperationalRetentionRulesClaim(t, f, 220, 221)
	for _, base := range []durableClaimRecord{a, b} {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	store := f.c.base.sqliteStore()
	t.Run("UnverifiableCutoffExclusive", func(t *testing.T) {
		updated := f.row(a)["updated_at_unix_ns"].(int64)
		count, err := store.operationalExpiryUnverifiable(ctx, time.Unix(0, updated),
			operationalExpiryKeyFilter{usable: false, keys: f.keys})
		if err != nil || count != 0 {
			t.Fatalf("count at the cutoff: count=%d err=%v", count, err)
		}
		count, err = store.operationalExpiryUnverifiable(ctx, time.Unix(0, updated+1),
			operationalExpiryKeyFilter{usable: false, keys: f.keys})
		if err != nil || count != 1 {
			t.Fatalf("count after the cutoff: count=%d err=%v", count, err)
		}
	})
	t.Run("CandidatePageTie", func(t *testing.T) {
		tie := time.Now().Add(time.Hour).UnixNano()
		for _, base := range []durableClaimRecord{a, b} {
			forgeStoreClaimValues(t, store.db, f.row(base)["claim_rowid"].(int64),
				[]string{"created_at_unix_ns", "updated_at_unix_ns"},
				[]any{tie, tie}, false)
		}
		rowA := f.row(a)["claim_rowid"].(int64)
		rowB := f.row(b)["claim_rowid"].(int64)
		if rowA > rowB {
			rowA, rowB = rowB, rowA
		}
		page, err := store.operationalExpiryCandidates(ctx, time.Unix(0, tie+1),
			operationalExpiryPosition{updatedAt: tie, rowid: rowA},
			operationalExpiryKeyFilter{usable: true, keys: f.keys}, 10)
		if err != nil || len(page) != 1 || page[0].position.rowid != rowB {
			t.Fatalf("tie page after first row: page=%+v err=%v want rowid %d", page, err, rowB)
		}
		page, err = store.operationalExpiryCandidates(ctx, time.Unix(0, tie+1),
			operationalExpiryPosition{}, operationalExpiryKeyFilter{usable: true, keys: f.keys}, 10)
		if err != nil || len(page) != 2 || page[0].position.rowid != rowA || page[1].position.rowid != rowB {
			t.Fatalf("tie page order: page=%+v err=%v want rowids %d then %d", page, err, rowA, rowB)
		}
	})
}

func TestOperationalRetentionRulesExpireRowRefusesUnstoredOrStaleChange(t *testing.T) {
	ctx := context.Background()
	t.Run("ReadbackMismatch", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		before := testOperationalRetentionRulesLoad(t, f, f.base.claim)
		next, err := expiredOperationalRecord(before, time.Now(), f.keys)
		if err != nil {
			t.Fatal(err)
		}
		next.createdAt = next.createdAt.Add(time.Second)
		var expireErr error
		result := testOperationalRetentionRulesTurn(t, f, func(writer claimWriter) operationalTurnResult {
			_, expireErr = writer.expireOperationalRow(ctx, before, next)
			if expireErr != nil {
				return operationalTurnResult{kind: OperationalRefused}
			}
			return operationalTurnResult{kind: OperationalApplied}
		})
		if expireErr == nil || !errors.Is(expireErr, errClaimStoreUnavailable) ||
			result.kind != OperationalRefused || f.row(f.base)["retention_state"] != int64(1) {
			t.Logf("unstored expiry refusal: %v", expireErr)
			t.Fatalf("unstored expiry row: result=%d err=%v state=%v",
				result.kind, expireErr, f.row(f.base)["retention_state"])
		}
	})
	t.Run("StaleRevisionEqualsStoredRow", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		before := testOperationalRetentionRulesLoad(t, f, f.base.claim)
		if count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck()); count != 1 ||
			check.Disposition() != OperationalApplied {
			t.Fatalf("control expiry: count=%d disposition=%d", count, check.Disposition())
		}
		next := testOperationalRetentionRulesLoad(t, f, f.base.claim)
		var expireErr error
		result := testOperationalRetentionRulesTurn(t, f, func(writer claimWriter) operationalTurnResult {
			_, expireErr = writer.expireOperationalRow(ctx, before, next)
			if expireErr != nil {
				return operationalTurnResult{kind: OperationalRefused}
			}
			return operationalTurnResult{kind: OperationalApplied}
		})
		if expireErr == nil || !errors.Is(expireErr, errClaimStoreUnavailable) ||
			result.kind != OperationalRefused {
			t.Logf("stale expiry refusal: %v", expireErr)
			t.Fatalf("stale expiry row: result=%d err=%v", result.kind, expireErr)
		}
	})
}

func TestOperationalRetentionRulesExpireCorruptCandidateRefuses(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	rowid := f.row(f.base)["claim_rowid"].(int64)
	forgeStoreClaimValues(t, f.c.base.sqliteStore().db, rowid,
		[]string{"caller_ref"}, []any{[]byte{}}, true)
	var beforeRevision, beforeUpdated int64
	beforeQuery := "SELECT revision, updated_at_unix_ns FROM reliable_submit_claims WHERE claim_rowid=?"
	if err := f.c.base.sqliteStore().db.QueryRow(beforeQuery, rowid).Scan(&beforeRevision, &beforeUpdated); err != nil {
		t.Fatal(err)
	}
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	t.Logf("corrupt candidate refusal: disposition=%d reason=%d", check.Disposition(), check.Reason())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused ||
		check.Reason() != OperationalIntegrity {
		t.Fatalf("corrupt candidate expiry: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
	var afterRevision, afterUpdated int64
	afterQuery := "SELECT revision, updated_at_unix_ns FROM reliable_submit_claims WHERE claim_rowid=?"
	if err := f.c.base.sqliteStore().db.QueryRow(afterQuery, rowid).Scan(&afterRevision, &afterUpdated); err != nil {
		t.Fatal(err)
	}
	if afterRevision != beforeRevision || afterUpdated != beforeUpdated {
		t.Fatal("a corrupt candidate changed the row")
	}
}

func TestOperationalRetentionRulesOpeningDoesNotCreateMissingStore(t *testing.T) {
	root := fixtureReplayRoot(t)
	custody, err := OpenProvisionedOperationalCustody(context.Background(), root)
	if custody != nil || err == nil {
		t.Fatalf("opening a missing store: custody=%t err=%v", custody != nil, err)
	}
	_, statErr := os.Stat(filepath.Join(root, "reliable-submit.sqlite3"))
	if !os.IsNotExist(statErr) {
		t.Fatalf("opening created a database file: %v", statErr)
	}
}

func TestOperationalRetentionRulesOpeningRefusesEndedContextAndBadStore(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	store, err := openProvisionedOperationalSQLite(canceled, f.path)
	if store != nil || err == nil {
		t.Fatalf("ended context opening: store=%t err=%v", store != nil, err)
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", sqliteClaimStoreDSN(f.path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", sqliteClaimStoreSchemaVersion+1))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = openProvisionedOperationalSQLite(ctx, f.path)
	t.Logf("outdated store refusal: %v", err)
	if store != nil || !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("outdated store opening: store=%t err=%v", store != nil, err)
	}
}

func TestOperationalRetentionRulesOpeningQualificationRefusesEndedContext(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	conn, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	counting := &operationalEndingContext{Context: ctx, live: 1 << 60}
	if err := qualifyOperationalOpening(counting, conn); err != nil {
		t.Fatalf("control opening qualification: %v", err)
	}
	total := counting.looks.Load()
	ending := &operationalEndingContext{Context: ctx, live: total - 1}
	err = qualifyOperationalOpening(ending, conn)
	t.Logf("ended context opening refusal: %v", err)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ended context opening qualification: err=%v", err)
	}
}

func TestOperationalRetentionRulesQualifyRefusesNilAndOversizedFiles(t *testing.T) {
	t.Run("NilReceiver", func(t *testing.T) {
		var nilCustody *OperationalCustody
		err := nilCustody.qualify()
		t.Logf("nil receiver qualify refusal: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("nil receiver qualify: err=%v", err)
		}
	})
	t.Run("OversizedFixtureFile", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if err := os.Truncate(f.path, 17<<20); err != nil {
			t.Fatal(err)
		}
		err := f.c.qualify()
		t.Logf("oversized file qualify refusal: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("oversized fixture file qualify: err=%v", err)
		}
	})
	t.Run("MissingAnchorConnection", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		anchor := f.c.open
		f.c.open = nil
		err := f.c.qualify()
		f.c.open = anchor
		t.Logf("missing anchor connection qualify refusal: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("missing anchor connection qualify: err=%v", err)
		}
	})
}

func TestOperationalRetentionRulesQualifyRefusesChangedParentAndReplacedPath(t *testing.T) {
	ctx := context.Background()
	t.Run("ChangedParentDirectory", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		if err := os.Chmod(f.root, 0o755); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.Chmod(f.root, 0o700); err != nil {
				t.Error(err)
			}
		}()
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity {
			t.Fatalf("changed parent expiry: count=%d disposition=%d reason=%d",
				count, check.Disposition(), check.Reason())
		}
		if f.row(f.base)["retention_state"] != int64(1) {
			t.Fatal("an insecure parent allowed expiry")
		}
	})
	t.Run("ReplacedDatabasePath", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		if err := os.Rename(f.path, f.path+".moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalIntegrity {
			t.Fatalf("replaced path expiry: count=%d disposition=%d reason=%d",
				count, check.Disposition(), check.Reason())
		}
		if f.row(f.base)["retention_state"] != int64(1) {
			t.Fatal("a replaced database path allowed expiry")
		}
	})
}

func TestOperationalRetentionRulesSlotRequiresExactCallerAndKey(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	sameKey := f.base
	sameKey.claim = mustPrivateClaimID(t,
		mustPrivateCallerRef(t, bytes.Repeat([]byte{222}, 32)), f.base.claim.submitKey)
	if f.establish(sameKey) != OperationalApplied {
		t.Fatal("same submit key under another caller was refused")
	}
	if got := f.count("SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5"); got != 2 {
		t.Fatalf("claims after same-key other-caller establishment = %d, want 2", got)
	}
	otherKey := f.base
	otherKey.claim = mustPrivateClaimID(t, f.base.claim.caller,
		mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{223}, 32)))
	if f.establish(otherKey) != OperationalApplied {
		t.Fatal("another submit key under the same caller was refused")
	}
	if got := f.count("SELECT count(*) FROM reliable_submit_claims WHERE codec_version=5"); got != 3 {
		t.Fatalf("claims after same-caller other-key establishment = %d, want 3", got)
	}
}

func testOperationalRetentionRulesRequireKeys(t *testing.T, f *operationalStoreFixture,
	keys PrivateReplayKeys, activeOnly bool) error {
	t.Helper()
	var keyErr error
	result := testOperationalRetentionRulesTurn(t, f, func(writer claimWriter) operationalTurnResult {
		keyErr = writer.requireOperationalKeys(context.Background(), keys, activeOnly)
		return operationalTurnResult{kind: OperationalNoChange}
	})
	if result.kind != OperationalNoChange {
		t.Fatalf("key check turn kind = %d", result.kind)
	}
	return keyErr
}

func TestOperationalRetentionRulesWriterRequiresBothKeys(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	other := fixtureReplayKeys(t, 246)
	missingEnvelope, err := NewPrivateReplayKeys(f.keys.bindingID, f.keys.binding[:],
		other.envelopeID, other.envelope[:])
	if err != nil {
		t.Fatal(err)
	}
	missingBinding, err := NewPrivateReplayKeys(other.bindingID, other.binding[:],
		f.keys.envelopeID, f.keys.envelope[:])
	if err != nil {
		t.Fatal(err)
	}
	rows := []testOperationalRetentionRulesKeyRow{
		{"invalid pair", PrivateReplayKeys{}},
		{"missing envelope", missingEnvelope},
		{"missing binding", missingBinding},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			err := testOperationalRetentionRulesRequireKeys(t, f, row.keys, false)
			t.Logf("writer key refusal: %v", err)
			if !errors.Is(err, errClaimStoreUnavailable) {
				t.Fatalf("writer key check: err=%v want unavailable", err)
			}
		})
	}
}

type testOperationalRetentionRulesKeyRow struct {
	name string
	keys PrivateReplayKeys
}

func TestOperationalRetentionRulesWriterReadsOwnUncommittedUpdate(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	var next durableClaimRecord
	var after durableClaimRecord
	var readErr error
	result := testOperationalRetentionRulesTurn(t, f, func(writer claimWriter) operationalTurnResult {
		before, err := writer.readClaim(context.Background(), f.base.claim)
		if err != nil {
			readErr = err
			return operationalTurnResult{kind: OperationalRefused}
		}
		next = conformanceOperationalAssigned(t, before, 4)
		if _, err := writer.updateOperationalRow(context.Background(), before, next); err != nil {
			readErr = err
			return operationalTurnResult{kind: OperationalRefused}
		}
		after, readErr = writer.readClaim(context.Background(), f.base.claim)
		if readErr != nil {
			return operationalTurnResult{kind: OperationalRefused}
		}
		return operationalTurnResult{kind: OperationalNoChange}
	})
	if result.kind != OperationalNoChange || readErr != nil || !after.equal(next) {
		t.Fatalf("writer read after update: kind=%d err=%v equal=%t", result.kind, readErr, after.equal(next))
	}
}

func TestOperationalRetentionRulesInsertRejectsInvalidRecordAsUnavailable(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	var insertErr error
	result := testOperationalRetentionRulesTurn(t, f, func(writer claimWriter) operationalTurnResult {
		_, insertErr = writer.insertOperationalClaim(context.Background(), durableClaimRecord{})
		return operationalTurnResult{kind: OperationalNoChange}
	})
	t.Logf("invalid insert refusal: %v", insertErr)
	if result.kind != OperationalNoChange || !errors.Is(insertErr, errClaimStoreUnavailable) {
		t.Fatalf("invalid insert: kind=%d err=%v", result.kind, insertErr)
	}
}

func TestOperationalRetentionRulesTurnRefusesClosedStoreAndStaleSchema(t *testing.T) {
	ctx := context.Background()
	t.Run("ClosedStore", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		store := f.c.base.sqliteStore()
		if err := store.close(); err != nil {
			t.Fatal(err)
		}
		ran := false
		result := store.runOperationalTurn(ctx, operationalTurnSpec{
			op:      0,
			qualify: func() error { return nil },
			step: func(claimWriter) operationalTurnResult {
				ran = true
				return operationalTurnResult{kind: OperationalNoChange}
			},
		})
		if result.kind != OperationalRefused || ran {
			t.Fatalf("closed store turn: kind=%d ran=%t", result.kind, ran)
		}
	})
	t.Run("NewerSchemaVersion", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if f.establish(f.base) != OperationalApplied {
			t.Fatal("establish")
		}
		db := f.c.base.sqliteStore().db
		if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version=%d", sqliteClaimStoreSchemaVersion+1)); err != nil {
			t.Fatal(err)
		}
		count, _, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 0 || check.Disposition() != OperationalRefused || check.Reason() != OperationalUnavailable ||
			f.row(f.base)["retention_state"] != int64(1) {
			t.Fatalf("stale schema expiry: count=%d disposition=%d reason=%d",
				count, check.Disposition(), check.Reason())
		}
		if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version=%d", sqliteClaimStoreSchemaVersion)); err != nil {
			t.Fatal(err)
		}
		count, _, check = f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
		if count != 1 || check.Disposition() != OperationalApplied {
			t.Fatalf("restored schema expiry: count=%d disposition=%d reason=%d",
				count, check.Disposition(), check.Reason())
		}
	})
}

func TestOperationalRetentionRulesTurnCanceledAfterStepReason(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	result := f.c.base.sqliteStore().runOperationalTurn(ctx, operationalTurnSpec{
		op:      OperationalAssign,
		qualify: func() error { return nil },
		step: func(claimWriter) operationalTurnResult {
			cancel()
			return operationalTurnResult{kind: OperationalNoChange}
		},
	})
	if result.kind != OperationalNoChange || result.check(ctx).Reason() != OperationalCanceled {
		t.Fatalf("canceled cleanup: kind=%d reason=%d", result.kind, result.check(ctx).Reason())
	}
}

func TestOperationalRetentionRulesTurnCommitLostAfterUnqualified(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	if err := f.c.ConfigureOperationalCommitFaultForProof(OperationalExpire, false, func() {
		if err := os.Chmod(f.path, 0o640); err != nil {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	if err := os.Chmod(f.path, 0o600); err != nil {
		t.Fatal(err)
	}
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalUnknown ||
		check.Reason() != OperationalUnavailable || f.row(f.base)["retention_state"] != int64(3) {
		t.Fatalf("commit lost after unqualification: count=%d skips=%d disposition=%d reason=%d state=%v",
			count, skips.Total(), check.Disposition(), check.Reason(), f.row(f.base)["retention_state"])
	}
}

func TestOperationalRetentionRulesExpireCommitThenReleaseContextEnded(t *testing.T) {
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	first := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if first.establish(first.base) != OperationalApplied {
		t.Fatal("establish")
	}
	counting := &operationalEndingContext{Context: ctx, live: 1 << 60}
	count, skips, check := first.c.ExpireOperational(counting, future, 8, first.keys, first.expiryCheck())
	if count != 1 || skips.Total() != 0 || check.Disposition() != OperationalApplied {
		t.Fatalf("control expiry: count=%d skips=%d disposition=%d",
			count, skips.Total(), check.Disposition())
	}
	total := counting.looks.Load()
	second := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if second.establish(second.base) != OperationalApplied {
		t.Fatal("establish")
	}
	ending := &operationalEndingContext{Context: ctx, live: total - 1}
	count, skips, check = second.c.ExpireOperational(ending, future, 8, second.keys, second.expiryCheck())
	if count != 1 || skips.Total() != 0 || check.Disposition() != OperationalAppliedReleaseFailed ||
		check.Reason() != OperationalCanceled || second.row(second.base)["retention_state"] != int64(3) {
		t.Fatalf("release-ended expiry: looks=%d count=%d skips=%d disposition=%d reason=%d state=%v",
			total, count, skips.Total(), check.Disposition(), check.Reason(),
			second.row(second.base)["retention_state"])
	}
}

func TestOperationalRetentionRulesBindingValidityAndBytes(t *testing.T) {
	binding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	invalid := binding
	invalid.valid = false
	if binding.equal(invalid) || invalid.equal(binding) {
		t.Fatal("binding equality ignored the validity flag")
	}
	var zero durableOperationInputBinding
	if zero.bytes() != nil {
		t.Fatalf("invalid binding bytes = %v, want nil", zero.bytes())
	}
	input := []byte{1, 2, 3}
	part := operationPartBytes(durableOperationPartRunRef, input)
	input[0] = 9
	if !bytes.Equal(part.value, []byte{1, 2, 3}) {
		t.Fatalf("operation part aliased caller input: %v", part.value)
	}
}

func TestOperationalRetentionRulesDescriptorShapeValidation(t *testing.T) {
	f := newDurableFixture(t)
	binding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := newCompleteDurableLatestOperationDescriptor(f.mutation, durableOperationAssignRun, binding)
	if err != nil || !descriptor.complete() || descriptor.legacyUnbound() {
		t.Fatalf("control descriptor: %v", err)
	}
	_, err = newCompleteDurableLatestOperationDescriptor(durableMutationRef{}, durableOperationAssignRun, binding)
	t.Logf("invalid mutation refusal: %v", err)
	if !errors.Is(err, errInvalidDurableLatestOperation) {
		t.Fatalf("complete descriptor with invalid mutation: err=%v", err)
	}
	_, err = newCompleteDurableLatestOperationDescriptor(f.mutation, durableOperationInvalid, binding)
	t.Logf("invalid kind refusal: %v", err)
	if !errors.Is(err, errInvalidDurableLatestOperation) {
		t.Fatalf("complete descriptor with invalid kind: err=%v", err)
	}
	_, err = newCompleteDurableLatestOperationDescriptor(f.mutation, durableOperationAssignRun,
		durableOperationInputBinding{})
	t.Logf("invalid binding refusal: %v", err)
	if !errors.Is(err, errInvalidDurableLatestOperation) {
		t.Fatalf("complete descriptor with invalid binding: err=%v", err)
	}
	_, err = newLegacyDurableLatestOperationDescriptor(durableMutationRef{})
	t.Logf("invalid legacy mutation refusal: %v", err)
	if !errors.Is(err, errInvalidDurableLatestOperation) {
		t.Fatalf("legacy descriptor with invalid mutation: err=%v", err)
	}
	boundLegacy := durableLatestOperationDescriptor{
		mutation: f.mutation,
		kind:     durableOperationInvalid,
		binding:  binding,
	}
	if boundLegacy.legacyUnbound() || boundLegacy.complete() {
		t.Fatal("a bound descriptor passed as legacy unbound")
	}
}

func TestOperationalRetentionRulesDescriptorFormattingStatus(t *testing.T) {
	f := newDurableFixture(t)
	binding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := newCompleteDurableLatestOperationDescriptor(f.mutation, durableOperationAssignRun, binding)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%#v", binding); got != "durableOperationInputBinding{opaque}" {
		t.Fatalf("valid binding format = %q", got)
	}
	if got := fmt.Sprintf("%#v", durableOperationInputBinding{}); got != "durableOperationInputBinding{invalid}" {
		t.Fatalf("invalid binding format = %q", got)
	}
	if got := fmt.Sprintf("%#v", descriptor); got != "durableLatestOperationDescriptor{opaque}" {
		t.Fatalf("valid descriptor format = %q", got)
	}
	if got := fmt.Sprintf("%#v", durableLatestOperationDescriptor{}); got != "durableLatestOperationDescriptor{invalid}" {
		t.Fatalf("invalid descriptor format = %q", got)
	}
}

func TestOperationalRetentionRulesDescriptorCodecKindMatrix(t *testing.T) {
	f := newDurableFixture(t)
	binding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	complete := func(kind durableOperationKind) durableLatestOperationDescriptor {
		return durableLatestOperationDescriptor{mutation: f.mutation, kind: kind, binding: binding}
	}
	rows := []struct {
		name  string
		codec uint16
		d     durableLatestOperationDescriptor
		want  bool
	}{
		{"synthetic establish", durableClaimCodecVersionSynthetic,
			complete(durableOperationEstablishClaim), true},
		{"synthetic assign", durableClaimCodecVersionSynthetic,
			complete(durableOperationAssignRun), false},
		{"synthetic incomplete", durableClaimCodecVersionSynthetic,
			durableLatestOperationDescriptor{mutation: f.mutation, kind: durableOperationEstablishClaim}, false},
		{"progress assign", durableClaimCodecVersionProgress,
			complete(durableOperationAssignRun), true},
		{"progress tombstone", durableClaimCodecVersionProgress,
			complete(durableOperationTombstoneOrExpire), false},
		{"progress incomplete", durableClaimCodecVersionProgress,
			durableLatestOperationDescriptor{mutation: f.mutation, kind: durableOperationAssignRun}, false},
		{"operational assign", durableClaimCodecVersionOperational,
			complete(durableOperationAssignRun), true},
		{"operational observation", durableClaimCodecVersionOperational,
			complete(durableOperationRecordProviderCallObservation), false},
		{"operational reconciliation", durableClaimCodecVersionOperational,
			complete(durableOperationRecordReconciliationEvidence), false},
		{"unknown codec", 99, complete(durableOperationAssignRun), false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := row.d.validForCodec(row.codec, f.mutation); got != row.want {
				t.Fatalf("validForCodec = %t, want %t", got, row.want)
			}
		})
	}
}

func TestOperationalRetentionRulesDescriptorEqualityAndReplayComparison(t *testing.T) {
	f := newDurableFixture(t)
	binding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	otherBinding, err := newDurableOperationInputBinding(bytes.Repeat([]byte{10}, 32))
	if err != nil {
		t.Fatal(err)
	}
	base := durableLatestOperationDescriptor{
		mutation: f.mutation,
		kind:     durableOperationAssignRun,
		binding:  binding,
	}
	if compareDurableLatestOperation(base, base.clone()) != durableOperationReplayExact {
		t.Fatal("control exact comparison failed")
	}
	otherMutation := base
	otherMutation.mutation = f.nextMut
	if base.equal(otherMutation) || compareDurableLatestOperation(base, otherMutation) !=
		durableOperationReplayDifferentMutation {
		t.Fatal("descriptor equality or comparison ignored mutation")
	}
	otherKind := base
	otherKind.kind = durableOperationEstablishClaim
	if base.equal(otherKind) || compareDurableLatestOperation(base, otherKind) !=
		durableOperationReplayConflict {
		t.Fatal("descriptor equality or comparison ignored kind")
	}
	otherBindingDescriptor := base
	otherBindingDescriptor.binding = otherBinding
	if base.equal(otherBindingDescriptor) || compareDurableLatestOperation(base, otherBindingDescriptor) !=
		durableOperationReplayConflict {
		t.Fatal("descriptor equality or comparison ignored binding")
	}
	partial := durableLatestOperationDescriptor{
		mutation: f.mutation,
		kind:     durableOperationAssignRun,
	}
	if compareDurableLatestOperation(base, partial) != durableOperationReplayConflict ||
		compareDurableLatestOperation(partial, base) != durableOperationReplayConflict {
		t.Fatal("partial descriptor comparison did not conflict")
	}
}

func TestOperationalRetentionRulesDescriptorDerivationErrors(t *testing.T) {
	f := newDurableFixture(t)
	rows := []struct {
		name        string
		mutation    durableMutationRef
		kind        durableOperationKind
		predecessor claimRevision
		want        error
	}{
		{"invalid mutation", durableMutationRef{}, durableOperationEstablishClaim, 0, errInvalidMutationRef},
		{"invalid kind", f.mutation, durableOperationInvalid, 0, errInvalidDurableOperationKind},
		{"establish predecessor", f.mutation, durableOperationEstablishClaim,
			initialClaimRevision, errInvalidDurableOperationInputBinding},
		{"assign zero predecessor", f.mutation, durableOperationAssignRun, 0,
			errInvalidDurableOperationInputBinding},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_, err := deriveDurableOperationDescriptor(row.mutation, row.kind, row.predecessor)
			t.Logf("derivation refusal: %v", err)
			if !errors.Is(err, row.want) {
				t.Fatalf("derive error = %v, want %v", err, row.want)
			}
		})
	}
	if _, err := deriveDurableOperationDescriptor(f.mutation, durableOperationEstablishClaim, 0); err != nil {
		t.Fatalf("control establish: %v", err)
	}
	if _, err := deriveDurableOperationDescriptor(f.mutation, durableOperationAssignRun, initialClaimRevision); err != nil {
		t.Fatalf("control assign: %v", err)
	}
}

func TestOperationalRetentionRulesDurableOperationPartEncodings(t *testing.T) {
	f := newDurableFixture(t)
	timePart := operationPartOptionalClaimTime(durableOperationPartExpiresAt, someClaimTime(time.Unix(0, 0x0102030405060708)))
	if len(timePart.value) != 9 || timePart.value[0] != 1 ||
		!bytes.Equal(timePart.value[1:], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("present optional time encoding = %v", timePart.value)
	}
	absentTime := operationPartOptionalClaimTime(durableOperationPartExpiresAt, noClaimTime())
	if !bytes.Equal(absentTime.value, []byte{0}) {
		t.Fatalf("absent optional time encoding = %v", absentTime.value)
	}
	if operationPartRunRef(f.run).tag != durableOperationPartRunRef {
		t.Fatal("run ref part used another tag")
	}
	if operationPartFactRef(f.intent).tag != durableOperationPartFactRef {
		t.Fatal("fact ref part used another tag")
	}
	if operationPartReceiptRef(f.receipt).tag != durableOperationPartReceiptRef {
		t.Fatal("receipt ref part used another tag")
	}
}

func TestOperationalRetentionRulesTerminalCheckNotCalledAfterContextEnds(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "accept")
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	checkCalls := 0
	verify := func(view *OperationalOriginalView) (OperationalOriginalMatch,
		func(*OperationalAccess, OperationalProjection) bool, error) {
		match, _, err := f.expiryCheck()(view)
		cancel()
		return match, func(*OperationalAccess, OperationalProjection) bool {
			checkCalls++
			return true
		}, err
	}
	count, skips, check := f.c.ExpireOperational(canceled, time.Now().Add(time.Hour), 8, f.keys, verify)
	t.Logf("ended verification refusal: disposition=%d reason=%d checks=%d",
		check.Disposition(), check.Reason(), checkCalls)
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalRefused ||
		check.Reason() != OperationalCanceled || checkCalls != 0 {
		t.Fatalf("ended verification: count=%d skips=%d disposition=%d reason=%d checks=%d",
			count, skips.Total(), check.Disposition(), check.Reason(), checkCalls)
	}
}

func TestOperationalRetentionRulesTerminalVerificationRejectsChangedKey(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "accept")
	other := fixtureReplayKeys(t, 247)
	db := f.c.base.sqliteStore().db
	if _, err := db.Exec(
		"INSERT INTO reliable_submit_key_registry VALUES (?,?,?,1)",
		other.bindingID, 1, other.bindingFP[:]); err != nil {
		t.Fatal(err)
	}
	rowid := f.row(f.base)["claim_rowid"].(int64)
	wrapper := &testOperationalRetentionRulesStore{claimStore: f.c.base.store}
	wrapper.afterCandidates = func() {
		forgeStoreClaimValues(t, db, rowid,
			[]string{"binding_key_id"}, []any{other.bindingID}, false)
	}
	f.c.base.store = wrapper
	count, skips, check := f.c.ExpireOperational(ctx, time.Now().Add(time.Hour), 8, f.keys, f.expiryCheck())
	f.c.base.store = wrapper.claimStore
	claims := skips.Claims()
	if count != 0 || check.Disposition() != OperationalNoChange || len(claims) != 1 ||
		claims[0].Rowid() != rowid || skips.Unverifiable() != 0 || f.row(f.base)["retention_state"] != int64(1) {
		t.Fatalf("changed key terminal claim: count=%d disposition=%d reason=%d skips=%+v",
			count, check.Disposition(), check.Reason(), claims)
	}
}

func TestOperationalRetentionRulesTurnDoesNotQualifyEndedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	qualifyCalls := 0
	stepRan := false
	result := f.c.base.sqliteStore().runOperationalTurn(ctx, operationalTurnSpec{
		op: 0,
		qualify: func() error {
			qualifyCalls++
			return nil
		},
		step: func(claimWriter) operationalTurnResult {
			stepRan = true
			return operationalTurnResult{kind: OperationalNoChange}
		},
	})
	t.Logf("ended context turn: kind=%d qualifyCalls=%d stepRan=%t",
		result.kind, qualifyCalls, stepRan)
	if result.kind != OperationalRefused || qualifyCalls != 0 || stepRan {
		t.Fatalf("ended context turn: kind=%d qualifyCalls=%d stepRan=%t",
			result.kind, qualifyCalls, stepRan)
	}
}

func TestOperationalRetentionRulesTurnDoesNotQualifyAfterContextEndsInReplyLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	qualifyCalls := 0
	result := f.c.base.sqliteStore().runOperationalTurn(ctx, operationalTurnSpec{
		op: OperationalAssign,
		qualify: func() error {
			qualifyCalls++
			return nil
		},
		step: func(claimWriter) operationalTurnResult {
			return operationalTurnResult{kind: OperationalApplied}
		},
		fault: operationalCommitFault{op: OperationalAssign, replyLost: func() { cancel() }},
	})
	if result.kind != OperationalUnknown || qualifyCalls != 2 {
		t.Fatalf("reply-lost turn with ended context: kind=%d qualifyCalls=%d",
			result.kind, qualifyCalls)
	}
}

func TestOperationalRetentionRulesExpiryCutoffExcludesUnreadableRowAtCutoff(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "")
	row := f.row(f.base)
	rowid := row["claim_rowid"].(int64)
	updated := row["updated_at_unix_ns"].(int64)
	forgeStoreClaimValue(t, f.c.base.sqliteStore().db, rowid,
		"run_ref", bytes.Repeat([]byte{0x5a}, 32), true)
	count, skips, check := f.c.ExpireOperational(ctx, time.Unix(0, updated), 8, f.keys, f.expiryCheck())
	if count != 0 || skips.Total() != 0 || check.Disposition() != OperationalNoChange ||
		f.row(f.base)["retention_state"] != int64(1) {
		t.Fatalf("unreadable row at cutoff: count=%d skips=%d disposition=%d reason=%d",
			count, skips.Total(), check.Disposition(), check.Reason())
	}
}

func TestOperationalRetentionRulesExpireRowRequiresPredecessorRevision(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 2, "")
	current := testOperationalRetentionRulesLoad(t, f, f.base.claim)
	next, err := expiredOperationalRecord(current, time.Now(), f.keys)
	if err != nil {
		t.Fatal(err)
	}
	stale := current.clone()
	stale.revision = 1
	var expireErr error
	testOperationalRetentionRulesTurn(t, f, func(writer claimWriter) operationalTurnResult {
		_, expireErr = writer.expireOperationalRow(ctx, stale, next)
		return operationalTurnResult{kind: OperationalNoChange}
	})
	t.Logf("stale predecessor expiry: %v", expireErr)
	if !errors.Is(expireErr, errClaimStoreUnavailable) {
		t.Fatalf("stale predecessor expiry: err=%v", expireErr)
	}
}

func TestOperationalRetentionRulesExpireRowVerifiesQueuedDisposal(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		wrongObject bool
		wrongQueued bool
	}{
		{"AnotherObject", true, false},
		{"AnotherQueuedTime", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
			if f.establish(f.base) != OperationalApplied {
				t.Fatal("establish")
			}
			before := testOperationalRetentionRulesLoad(t, f, f.base.claim)
			next, err := expiredOperationalRecord(before, time.Now(), f.keys)
			if err != nil {
				t.Fatal(err)
			}
			store := f.c.base.sqliteStore()
			conn, err := store.checkedConn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := beginImmediate(ctx, conn); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, err := conn.ExecContext(cleanup, "ROLLBACK"); err != nil {
					t.Error(err)
				}
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
			}()
			for _, statement := range []string{
				"DROP TRIGGER reliable_submit_claims_queue_custody_disposal",
				"DROP TRIGGER reliable_submit_custody_disposal_guard_insert",
			} {
				if _, err := conn.ExecContext(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			object := next.replay.ref
			if tc.wrongObject {
				object = "objects/v1/" + strings.Repeat("0", 64)
			}
			queued := next.updatedAt.UnixNano()
			if tc.wrongQueued {
				queued--
			}
			if _, err := conn.ExecContext(ctx,
				"INSERT INTO reliable_submit_custody_disposal(object_ref, claim_rowid, queued_at_unix_ns) VALUES (?,?,?)",
				object, before.progressRowID, queued); err != nil {
				t.Fatal(err)
			}
			writer := &sqliteClaimWriter{store: store, conn: conn}
			_, expireErr := writer.expireOperationalRow(ctx, before, next)
			t.Logf("disposal mismatch refusal: %v", expireErr)
			if !errors.Is(expireErr, errClaimStoreUnavailable) {
				t.Fatalf("disposal mismatch expiry: err=%v", expireErr)
			}
		})
	}
}

func TestOperationalRetentionRulesCandidateTieOrderUsesRowidTieBreaker(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	a := f.base
	b := testOperationalRetentionRulesClaim(t, f, 232, 233)
	for _, base := range []durableClaimRecord{a, b} {
		if f.establish(base) != OperationalApplied {
			t.Fatal("establish")
		}
	}
	store := f.c.base.sqliteStore()
	tie := time.Now().Add(time.Hour).UnixNano()
	for _, base := range []durableClaimRecord{a, b} {
		forgeStoreClaimValues(t, store.db, f.row(base)["claim_rowid"].(int64),
			[]string{"created_at_unix_ns", "updated_at_unix_ns"}, []any{tie, tie}, false)
	}
	rowA := f.row(a)["claim_rowid"].(int64)
	rowB := f.row(b)["claim_rowid"].(int64)
	if rowA > rowB {
		rowA, rowB = rowB, rowA
	}
	if _, err := store.db.ExecContext(ctx, "DROP INDEX reliable_submit_operational_active_age"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `CREATE INDEX retention_rules_tie_age
ON reliable_submit_claims(updated_at_unix_ns, claim_rowid DESC)
WHERE codec_version=5 AND retention_state=1`); err != nil {
		t.Fatal(err)
	}
	page, err := store.operationalExpiryCandidates(ctx, time.Unix(0, tie+1),
		operationalExpiryPosition{}, operationalExpiryKeyFilter{usable: true, keys: f.keys}, 10)
	if err != nil || len(page) != 2 || page[0].position.rowid != rowA || page[1].position.rowid != rowB {
		t.Fatalf("reversed tie index page: page=%+v err=%v want rowids %d then %d", page, err, rowA, rowB)
	}
}

func TestOperationalRetentionRulesFailedCommitDiscardsTurnConnection(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	store := f.c.base.sqliteStore()
	db := store.db
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(0)
	db.SetMaxIdleConns(2)
	for _, statement := range []string{
		"CREATE TEMP TABLE tmp_parent(id INTEGER PRIMARY KEY)",
		`CREATE TEMP TABLE tmp_child(
id INTEGER PRIMARY KEY,
parent_id INTEGER NOT NULL REFERENCES tmp_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
		`CREATE TEMP TRIGGER tmp_claims_fk AFTER UPDATE ON reliable_submit_claims
BEGIN INSERT INTO tmp_child(parent_id) VALUES (999); END`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	before := testOperationalRetentionRulesLoad(t, f, f.base.claim)
	next := conformanceOperationalAssigned(t, before, 5)
	var updateErr error
	result := store.runOperationalTurn(ctx, operationalTurnSpec{
		op:      OperationalAssign,
		qualify: func() error { return nil },
		step: func(writer claimWriter) operationalTurnResult {
			written, err := writer.updateOperationalRow(ctx, before, next)
			updateErr = err
			if err != nil {
				return operationalTurnResult{kind: OperationalRefused}
			}
			return operationalTurnResult{kind: OperationalApplied, record: written}
		},
	})
	if result.kind != OperationalUnknown || updateErr != nil {
		t.Fatalf("failed commit turn: kind=%d updateErr=%v", result.kind, updateErr)
	}
	loaded := testOperationalRetentionRulesLoad(t, f, f.base.claim)
	if !loaded.equal(before) {
		t.Fatal("a failed COMMIT changed the claim")
	}
	ran := false
	second := store.runOperationalTurn(ctx, operationalTurnSpec{
		op:      0,
		qualify: func() error { return nil },
		step: func(claimWriter) operationalTurnResult {
			ran = true
			return operationalTurnResult{kind: OperationalNoChange}
		},
	})
	if second.kind != OperationalNoChange || !ran {
		t.Fatalf("turn after failed commit: kind=%d ran=%t", second.kind, ran)
	}
}
