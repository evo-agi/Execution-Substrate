package reliablesubmit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func requireOperationalAdmissionRulesError(t *testing.T, label string, err error, want error) {
	t.Helper()
	t.Logf("%s error: %v", label, err)
	if !errors.Is(err, want) {
		t.Fatalf("%s: want refusal %v, got %v", label, want, err)
	}
}

func requireOperationalAdmissionRulesContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func requireOperationalAdmissionRulesOwnConnection(t *testing.T, f *operationalStoreFixture) uintptr {
	t.Helper()
	own, ok := f.c.open.(*sql.Conn)
	if !ok {
		t.Fatalf("custody anchor connection type = %T, want *sql.Conn", f.c.open)
	}
	return d1DriverConnIdentity(t, own)
}

func requireOperationalAdmissionRulesPooledIdentity(t *testing.T, store *sqliteClaimStore, label string) uintptr {
	t.Helper()
	ctx := requireOperationalAdmissionRulesContext(t)
	conn, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatalf("%s: waited for a pool connection: %v", label, err)
	}
	identity := d1DriverConnIdentity(t, conn)
	if err := conn.Close(); err != nil {
		t.Fatalf("%s: return the pool connection: %v", label, err)
	}
	return identity
}

func requireOperationalAdmissionRulesSnapshot(t *testing.T, f *operationalStoreFixture, label string) string {
	t.Helper()
	ctx := requireOperationalAdmissionRulesContext(t)
	db := f.c.base.sqliteStore().db
	var count int
	err := db.QueryRowContext(ctx, "SELECT count(*) FROM reliable_submit_operational_admission").Scan(&count)
	if err != nil {
		t.Fatalf("%s: waited for a connection to read the admission row: %v", label, err)
	}
	if count > 1 {
		t.Fatalf("%s: admission rows=%d", label, count)
	}
	if count == 0 {
		return "absent"
	}
	var singleton, epoch, generation, state, updated, sequence int64
	var installation, digest, trustDigest []byte
	err = db.QueryRowContext(ctx, `SELECT singleton, installation, epoch, generation, admission_digest, state, updated_at_unix_ns,
trust_sequence, trust_digest FROM reliable_submit_operational_admission`).Scan(&singleton, &installation, &epoch,
		&generation, &digest, &state, &updated, &sequence, &trustDigest)
	if err != nil {
		t.Fatalf("%s: waited for a connection to read the admission row: %v", label, err)
	}
	return fmt.Sprintf("singleton=%d installation=%x epoch=%d generation=%d digest=%x state=%d updated=%d sequence=%d trust=%x",
		singleton, installation, epoch, generation, digest, state, updated, sequence, trustDigest)
}

func TestOperationalAdmissionRulesTokenIdentityAndStorage(t *testing.T) {
	installation := [32]byte(bytes.Repeat([]byte{1}, 32))
	digest := [32]byte(bytes.Repeat([]byte{2}, 32))
	token := OperationalAdmissionToken{installation: installation, epoch: 3, generation: 9, digest: digest}
	if !token.Valid() {
		t.Fatal("a complete token was not valid")
	}
	for _, test := range []struct {
		name   string
		mutate func(*OperationalAdmissionToken)
	}{
		{"zero epoch", func(token *OperationalAdmissionToken) { token.epoch = 0 }},
		{"zero generation", func(token *OperationalAdmissionToken) { token.generation = 0 }},
	} {
		invalid := token
		test.mutate(&invalid)
		t.Logf("%s token valid=%t", test.name, invalid.Valid())
		if invalid.Valid() {
			t.Fatalf("%s token was valid", test.name)
		}
	}
	if !token.Names(installation, 3, digest) {
		t.Fatal("a token did not name its own installation, epoch and digest")
	}
	otherGeneration := token
	otherGeneration.generation = 12
	if !otherGeneration.Names(installation, 3, digest) {
		t.Fatal("the opaque generation changed what the token names")
	}
	otherInstallation := installation
	otherInstallation[0] ^= 1
	otherDigest := digest
	otherDigest[0] ^= 1
	for name, args := range map[string]struct {
		installation [32]byte
		epoch        uint64
		digest       [32]byte
	}{
		"another installation": {otherInstallation, 3, digest},
		"another epoch":        {installation, 4, digest},
		"another digest":       {installation, 3, otherDigest},
	} {
		if token.Names(args.installation, args.epoch, args.digest) {
			t.Fatalf("%s was named by the token", name)
		}
	}
	if (OperationalAdmissionToken{}).Names([32]byte{}, 0, [32]byte{}) {
		t.Fatal("the zero token named an empty identity")
	}
	if (OperationalAdmissionToken{installation: installation}).Names(installation, 0, [32]byte{}) {
		t.Fatal("a partial token named an identity")
	}
	topEpoch := token
	topEpoch.epoch = math.MaxInt64
	if !topEpoch.storable() {
		t.Fatal("epoch at the stored maximum was not storable")
	}
	overEpoch := topEpoch
	overEpoch.epoch = math.MaxInt64 + 1
	if overEpoch.storable() {
		t.Fatal("epoch above the stored maximum was storable")
	}
	topGeneration := token
	topGeneration.generation = math.MaxInt64
	if !topGeneration.storable() {
		t.Fatal("generation at the stored maximum was not storable")
	}
	overGeneration := topGeneration
	overGeneration.generation = math.MaxInt64 + 1
	if overGeneration.storable() {
		t.Fatal("generation above the stored maximum was storable")
	}
	if (OperationalAdmissionToken{}).storable() {
		t.Fatal("the zero token was storable")
	}
}

func TestOperationalAdmissionRulesEnabledRow(t *testing.T) {
	token := OperationalAdmissionToken{
		installation: [32]byte{1}, epoch: 2, generation: 3, digest: [32]byte{4},
	}
	cases := []struct {
		name string
		row  operationalAdmissionRow
		want OperationalAdmissionToken
	}{
		{"absent row with stale state", operationalAdmissionRow{state: operationalAdmissionEnabled, token: token}, OperationalAdmissionToken{}},
		{"withdrawn row", operationalAdmissionRow{present: true, state: operationalAdmissionWithdrawn, token: token}, OperationalAdmissionToken{}},
		{"enabled row", operationalAdmissionRow{present: true, state: operationalAdmissionEnabled, token: token}, token},
	}
	for _, tc := range cases {
		t.Run("OperationalAdmissionRules/"+tc.name, func(t *testing.T) {
			if got := tc.row.enabled(); got != tc.want {
				t.Fatalf("enabled token = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestOperationalAdmissionRulesAdmissionHint(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if status := f.establish(f.base); status != OperationalApplied {
		t.Fatalf("establish: disposition %d", status)
	}
	var stale *OperationalAccess
	status := f.borrow(f.c, f.base, func(a *OperationalAccess, _ OperationalProjection) {
		stale = a
		if hint, ok := a.AdmissionHint(ctx); !ok || hint != f.token {
			t.Fatalf("live hint: ok=%t token=%+v want=%+v", ok, hint, f.token)
		}
		var nilAccess *OperationalAccess
		if hint, ok := nilAccess.AdmissionHint(ctx); ok || hint.Valid() {
			t.Fatalf("nil receiver returned hint: ok=%t token=%+v", ok, hint)
		}
		savedAccessSelf := a.self
		a.self = nil
		hint, ok := a.AdmissionHint(ctx)
		a.self = savedAccessSelf
		if ok || hint.Valid() {
			t.Fatalf("unowned access returned hint: ok=%t token=%+v", ok, hint)
		}
		savedCustodySelf := f.c.self
		f.c.self = nil
		hint, ok = a.AdmissionHint(ctx)
		f.c.self = savedCustodySelf
		if ok || hint.Valid() {
			t.Fatalf("unqualified custody returned hint: ok=%t token=%+v", ok, hint)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		hint, ok = a.AdmissionHint(canceled)
		if ok || hint.Valid() {
			t.Fatalf("canceled context returned hint: ok=%t token=%+v", ok, hint)
		}
		store := f.c.base.sqliteStore()
		storeCounting := &operationalEndingContext{Context: context.Background(), live: math.MaxInt64}
		if storeHint, ok := store.operationalAdmissionHint(storeCounting); !ok || storeHint != f.token {
			t.Fatalf("counted store hint: ok=%t token=%+v want=%+v", ok, storeHint, f.token)
		}
		accessCounting := &operationalEndingContext{Context: context.Background(), live: math.MaxInt64}
		hint, ok = a.AdmissionHint(accessCounting)
		if !ok || hint != f.token {
			t.Fatalf("counted access hint: ok=%t token=%+v want=%+v", ok, hint, f.token)
		}
		storeLooks := storeCounting.looks.Load()
		accessLooks := accessCounting.looks.Load()
		if accessLooks != storeLooks+1 {
			t.Fatalf("access hint context looks = %d, store hint = %d; want one guard look more", accessLooks, storeLooks)
		}
	})
	if status != OperationalCurrent {
		t.Fatalf("borrow: disposition %d", status)
	}
	hint, ok := stale.AdmissionHint(ctx)
	if ok || hint.Valid() {
		t.Fatalf("expired access returned hint: ok=%t token=%+v", ok, hint)
	}
}

func TestOperationalAdmissionRulesReleaseProofSelfCheck(t *testing.T) {
	f := newUncommissionedOperationalStoreFixture(t, fixtureReplayRoot(t))
	wrong := &OperationalCustody{self: f.c, base: f.c.base}
	err := wrong.ConfigureOperationalReleaseProofForProof(func(OperationalOperation) {})
	requireOperationalAdmissionRulesError(t, "unowned custody release proof", err, errClaimStoreUnavailable)
}

type testOperationalAdmissionRulesRecordingStore struct {
	claimStore
	writes int
}

func (s *testOperationalAdmissionRulesRecordingStore) writeOperationalAdmission(ctx context.Context,
	turn operationalAdmissionTurn) (operationalAdmissionRow, error) {
	s.writes++
	return s.claimStore.writeOperationalAdmission(ctx, turn)
}

func TestOperationalAdmissionRulesWriteGuardsBeforeContextAndStore(t *testing.T) {
	ctx := context.Background()
	installation := operationalStoreFixtureInstallation
	epoch := operationalStoreFixtureEpoch
	digest := operationalStoreFixtureDigest
	floor := operationalStoreFixtureFloor
	t.Run("OperationalAdmissionRules/closed-custody-context", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if err := f.c.Close(); err != nil {
			t.Fatal(err)
		}
		counting := &operationalEndingContext{Context: context.Background(), live: math.MaxInt64}
		token, err := f.c.CommissionOperationalAdmission(counting, installation, epoch, digest, floor)
		requireOperationalAdmissionRulesError(t, "closed custody commission", err, errClaimStoreUnavailable)
		if token.Valid() {
			t.Fatalf("closed custody returned a token: %+v", token)
		}
		if looks := counting.looks.Load(); looks != 0 {
			t.Fatalf("closed custody consulted the context %d times", looks)
		}
	})
	t.Run("OperationalAdmissionRules/unqualified-custody-store", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		original := f.c.base.store
		recorder := &testOperationalAdmissionRulesRecordingStore{claimStore: original}
		f.c.base.store = recorder
		if err := os.Chmod(f.path, 0o640); err != nil {
			f.c.base.store = original
			t.Fatal(err)
		}
		defer func() {
			_ = os.Chmod(f.path, 0o600)
			f.c.base.store = original
		}()
		token, err := f.c.CommissionOperationalAdmission(ctx, installation, epoch, digest, floor)
		requireOperationalAdmissionRulesError(t, "unqualified custody commission", err, errClaimStoreUnavailable)
		if token.Valid() {
			t.Fatalf("unqualified custody returned a token: %+v", token)
		}
		if recorder.writes != 0 {
			t.Fatalf("unqualified custody reached the store %d times", recorder.writes)
		}
	})
}

func TestOperationalAdmissionRulesUnownedCustodyRefusesWithoutLock(t *testing.T) {
	ctx := context.Background()
	f := newUncommissionedOperationalStoreFixture(t, fixtureReplayRoot(t))
	wrong := &OperationalCustody{self: f.c, base: f.c.base}
	wrong.mu.Lock()
	entered := make(chan struct{})
	done := make(chan struct {
		token OperationalAdmissionToken
		err   error
	}, 1)
	go func() {
		close(entered)
		token, err := wrong.CommissionOperationalAdmission(ctx, operationalStoreFixtureInstallation,
			operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor)
		done <- struct {
			token OperationalAdmissionToken
			err   error
		}{token, err}
	}()
	<-entered
	select {
	case got := <-done:
		wrong.mu.Unlock()
		requireOperationalAdmissionRulesError(t, "unowned custody commission", got.err, errClaimStoreUnavailable)
		if got.token.Valid() {
			t.Fatalf("unowned custody returned a token: %+v", got.token)
		}
	case <-time.After(5 * time.Second):
		wrong.mu.Unlock()
		<-done
		t.Fatal("unowned custody waited for the custody lock before refusing")
	}
}

func TestOperationalAdmissionRulesAdvanceZeroGenerationStoredDigest(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	before := f.admissionSnapshot()
	token, err := f.c.AdvanceOperationalAdmission(ctx, operationalStoreFixtureInstallation,
		operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor, 0)
	requireOperationalAdmissionRulesError(t, "advance with expected generation zero", err, errOperationalAdmissionRefused)
	if token.Valid() {
		t.Fatalf("advance with expected generation zero returned a token: %+v", token)
	}
	if after := f.admissionSnapshot(); after != before {
		t.Fatalf("refused advance changed the row: before=%s after=%s", before, after)
	}
}

func TestOperationalAdmissionRulesStepsRefuseAbsentRowWithMatchingToken(t *testing.T) {
	ctx := context.Background()
	installation := operationalStoreFixtureInstallation
	epoch := operationalStoreFixtureEpoch
	floor := operationalStoreFixtureFloor
	next := OperationalAdmissionToken{
		installation: installation, epoch: epoch, generation: 2, digest: operationalStoreFixtureDigestB,
	}
	advanceRow := operationalAdmissionRow{
		present: false, token: next, floor: floor, state: operationalAdmissionEnabled, updatedAt: 5,
	}
	advance := operationalAdmissionAdvanceStep(ctx, installation, epoch,
		operationalStoreFixtureDigestB, floor, 1, next)
	row, wrote, err := advance(nil, advanceRow, 10)
	requireOperationalAdmissionRulesError(t, "advance absent row", err, errOperationalAdmissionRefused)
	if wrote || row.present {
		t.Fatalf("advance absent row result: wrote=%t present=%t", wrote, row.present)
	}
	current := OperationalAdmissionToken{
		installation: installation, epoch: epoch, generation: 1, digest: operationalStoreFixtureDigest,
	}
	withdrawRow := operationalAdmissionRow{
		present: false, token: current, state: operationalAdmissionWithdrawn, updatedAt: 5,
	}
	withdraw := operationalAdmissionWithdrawStep(ctx, current)
	row, wrote, err = withdraw(nil, withdrawRow, 10)
	requireOperationalAdmissionRulesError(t, "withdraw absent row", err, errOperationalAdmissionRefused)
	if wrote || row.present {
		t.Fatalf("withdraw absent row result: wrote=%t present=%t", wrote, row.present)
	}
}

func TestOperationalAdmissionRulesIdempotentWritesDoNotCommit(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	commits := 0
	f.c.admissionCommit = func(ctx context.Context, commit func() error) error {
		commits++
		return commit()
	}
	defer func() { f.c.admissionCommit = nil }()
	token, err := f.c.CommissionOperationalAdmission(ctx, operationalStoreFixtureInstallation,
		operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor)
	if err != nil || token != f.token || commits != 0 {
		t.Fatalf("adopting commission: error=%v token=%+v commits=%d", err, token, commits)
	}
	next, err := f.c.AdvanceOperationalAdmission(ctx, operationalStoreFixtureInstallation,
		operationalStoreFixtureEpoch, operationalStoreFixtureDigestB, operationalStoreFixtureFloor, 1)
	if err != nil || next.generation != 2 || commits != 1 {
		t.Fatalf("advance: error=%v token=%+v commits=%d", err, next, commits)
	}
	commits = 0
	again, err := f.c.AdvanceOperationalAdmission(ctx, operationalStoreFixtureInstallation,
		operationalStoreFixtureEpoch, operationalStoreFixtureDigestB, operationalStoreFixtureFloor, 1)
	if err != nil || again != next || commits != 0 {
		t.Fatalf("idempotent advance: error=%v token=%+v commits=%d", err, again, commits)
	}
	if err := f.c.WithdrawOperationalAdmission(ctx, next); err != nil || commits != 1 {
		t.Fatalf("withdraw: error=%v commits=%d", err, commits)
	}
	commits = 0
	if err := f.c.WithdrawOperationalAdmission(ctx, next); err != nil || commits != 0 {
		t.Fatalf("idempotent withdraw: error=%v commits=%d", err, commits)
	}
}

func TestOperationalAdmissionRulesCommitUnknownDiscardsConnection(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	store.db.SetMaxOpenConns(2)
	store.db.SetMaxIdleConns(1)
	ownIdentity := requireOperationalAdmissionRulesOwnConnection(t, f)
	previousIdentity := requireOperationalAdmissionRulesPooledIdentity(t, store, "prepare the pooled admission connection")
	f.c.admissionCommit = func(context.Context, func() error) error {
		return errors.New("modeled lost commit answer")
	}
	defer func() { f.c.admissionCommit = nil }()
	_, err := f.c.AdvanceOperationalAdmission(ctx, operationalStoreFixtureInstallation,
		operationalStoreFixtureEpoch, operationalStoreFixtureDigestB, operationalStoreFixtureFloor, 1)
	if ctx.Err() != nil {
		t.Fatalf("admission commit waited for a connection until the timeout: %v", err)
	}
	requireOperationalAdmissionRulesError(t, "admission commit answer lost", err, errClaimStoreCommitUnknown)
	stats := store.db.Stats()
	if stats.Idle != 0 || stats.OpenConnections != 1 {
		t.Fatalf("uncertain admission connection remained pooled: idle=%d open=%d", stats.Idle, stats.OpenConnections)
	}
	if after := requireOperationalAdmissionRulesOwnConnection(t, f); after != ownIdentity {
		t.Fatalf("custody anchor connection changed: got %d want %d", after, ownIdentity)
	}
	next, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatalf("next statement after uncertain admission commit waited for a connection: %v", err)
	}
	nextIdentity := d1DriverConnIdentity(t, next)
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if nextIdentity == previousIdentity {
		t.Fatal("uncertain admission connection was reused by the next statement")
	}
	if nextIdentity == ownIdentity {
		t.Fatal("next statement ran on the custody's own connection")
	}
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if remaining := store.db.Stats().OpenConnections; remaining != 0 {
		t.Fatalf("%d connections are still open after the custody closed", remaining)
	}
}

func TestOperationalAdmissionRulesReaderRefusesMalformedStoredRow(t *testing.T) {
	ctx := context.Background()
	installation := operationalStoreFixtureInstallation[:]
	digest := operationalStoreFixtureDigest[:]
	trust := operationalStoreFixtureFloor.Digest[:]
	cases := []struct {
		name         string
		installation []byte
		digest       []byte
		state        int64
		updated      int64
		sequence     int64
		trust        []byte
	}{
		{"short installation", installation[:31], digest, 1, 5, 1, trust},
		{"zero installation", make([]byte, 32), digest, 1, 5, 1, trust},
		{"short digest", installation, digest[:31], 1, 5, 1, trust},
		{"zero digest", installation, make([]byte, 32), 1, 5, 1, trust},
		{"invalid state", installation, digest, 3, 5, 1, trust},
		{"zero update time", installation, digest, 1, 0, 1, trust},
		{"zero trust sequence", installation, digest, 1, 5, 0, trust},
		{"zero trust digest", installation, digest, 1, 5, 1, make([]byte, 32)},
	}
	for _, tc := range cases {
		t.Run("OperationalAdmissionRules/"+tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
			fixtureSchemaVersion(t, path, 6)
			db, err := sql.Open("sqlite", sqliteClaimStoreDSN(path, sqliteDefaultBusyTimeoutMS))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for _, statement := range []string{
				"DROP TRIGGER reliable_submit_operational_admission_guard_insert",
				"DROP TRIGGER reliable_submit_operational_admission_guard_update",
				"PRAGMA ignore_check_constraints=ON",
			} {
				if _, err := conn.ExecContext(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			_, err = conn.ExecContext(ctx, `INSERT INTO reliable_submit_operational_admission
(singleton, installation, epoch, generation, admission_digest, state, updated_at_unix_ns, trust_sequence, trust_digest)
VALUES (1, ?, 1, 1, ?, ?, ?, ?, ?)`, tc.installation, tc.digest, tc.state, tc.updated, tc.sequence, tc.trust)
			if err != nil {
				t.Fatal(err)
			}
			row, err := selectOperationalAdmission(ctx, conn)
			requireOperationalAdmissionRulesError(t, tc.name, err, errClaimStoreCorrupt)
			if row.present {
				t.Fatalf("%s returned a present row", tc.name)
			}
		})
	}
}

func TestOperationalAdmissionRulesReaderMapsQueryError(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	row, err := selectOperationalAdmission(ctx, conn)
	requireOperationalAdmissionRulesError(t, "select on a closed connection", err, errClaimStoreInternal)
	if row.present {
		t.Fatal("closed connection returned a present row")
	}
}

func TestOperationalAdmissionRulesTurnReaderReturnsEnabledToken(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	conn, err := f.c.base.sqliteStore().checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	token, ok := operationalAdmissionForTurn(ctx, conn)
	if !ok || token != f.token {
		t.Fatalf("enabled turn read: ok=%t token=%+v want=%+v", ok, token, f.token)
	}
	if err := f.c.WithdrawOperationalAdmission(ctx, f.token); err != nil {
		t.Fatal(err)
	}
	token, ok = operationalAdmissionForTurn(ctx, conn)
	if !ok || token.Valid() {
		t.Fatalf("withdrawn turn read: ok=%t token=%+v", ok, token)
	}
}

func TestOperationalAdmissionRulesTurnReaderReportsCorruptRow(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	conn, err := f.c.base.sqliteStore().checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, statement := range []string{
		"DROP TRIGGER reliable_submit_operational_admission_guard_update",
		"PRAGMA ignore_check_constraints=ON",
		"UPDATE reliable_submit_operational_admission SET state=3 WHERE singleton=1",
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	token, ok := operationalAdmissionForTurn(ctx, conn)
	if ok || token.Valid() {
		t.Fatalf("corrupt row turn read: ok=%t token=%+v", ok, token)
	}
}

func TestOperationalAdmissionRulesHintRefusesAndDiscardsFailures(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if hint, ok := store.operationalAdmissionHint(canceled); ok || hint.Valid() {
		t.Fatalf("canceled hint: ok=%t token=%+v", ok, hint)
	}
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	if hint, ok := store.operationalAdmissionHint(ctx); ok || hint.Valid() {
		t.Fatalf("closed store hint: ok=%t token=%+v", ok, hint)
	}
	g := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	corruptStore := g.c.base.sqliteStore()
	corruptStore.db.SetMaxOpenConns(2)
	corruptStore.db.SetMaxIdleConns(1)
	gOwnIdentity := requireOperationalAdmissionRulesOwnConnection(t, g)
	previousIdentity := requireOperationalAdmissionRulesPooledIdentity(t, corruptStore, "prepare the pooled hint connection")
	rawDB, err := sql.Open("sqlite", sqliteClaimStoreDSN(g.path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	rawConn, err := rawDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"DROP TRIGGER reliable_submit_operational_admission_guard_update",
		"PRAGMA ignore_check_constraints=ON",
		"UPDATE reliable_submit_operational_admission SET state=3 WHERE singleton=1",
	} {
		if _, err := rawConn.ExecContext(ctx, statement); err != nil {
			_ = rawConn.Close()
			t.Fatal(err)
		}
	}
	if err := rawConn.Close(); err != nil {
		t.Fatal(err)
	}
	hint, ok := corruptStore.operationalAdmissionHint(ctx)
	if ctx.Err() != nil {
		t.Fatalf("corrupt admission hint waited for a connection until the timeout")
	}
	if ok || hint.Valid() {
		t.Fatalf("corrupt row hint: ok=%t token=%+v", ok, hint)
	}
	stats := corruptStore.db.Stats()
	if stats.Idle != 0 || stats.OpenConnections != 1 {
		t.Fatalf("uncertain hint connection remained pooled: idle=%d open=%d", stats.Idle, stats.OpenConnections)
	}
	if after := requireOperationalAdmissionRulesOwnConnection(t, g); after != gOwnIdentity {
		t.Fatalf("custody anchor connection changed: got %d want %d", after, gOwnIdentity)
	}
	next, err := corruptStore.checkedConn(ctx)
	if err != nil {
		t.Fatalf("next statement after corrupt admission hint waited for a connection: %v", err)
	}
	nextIdentity := d1DriverConnIdentity(t, next)
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if nextIdentity == previousIdentity {
		t.Fatal("uncertain hint connection was reused by the next statement")
	}
	if nextIdentity == gOwnIdentity {
		t.Fatal("next statement ran on the custody's own connection")
	}
	if err := g.c.Close(); err != nil {
		t.Fatal(err)
	}
	if remaining := corruptStore.db.Stats().OpenConnections; remaining != 0 {
		t.Fatalf("%d connections are still open after the custody closed", remaining)
	}
}

func TestOperationalAdmissionRulesHintContextLookDifference(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	directCtx := &operationalEndingContext{Context: context.Background(), live: math.MaxInt64}
	conn, err := store.checkedConn(directCtx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selectOperationalAdmission(directCtx, conn); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	directLooks := directCtx.looks.Load()
	counting := &operationalEndingContext{Context: context.Background(), live: math.MaxInt64}
	hint, ok := store.operationalAdmissionHint(counting)
	if !ok || hint != f.token {
		t.Fatalf("counted hint: ok=%t token=%+v want=%+v", ok, hint, f.token)
	}
	hintLooks := counting.looks.Load()
	if hintLooks != directLooks+2 {
		t.Fatalf("hint context looks = %d, direct read = %d; want two guard looks more", hintLooks, directLooks)
	}
}

func TestOperationalAdmissionRulesWithdrawalRequiresValidToken(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	before := f.admissionSnapshot()
	partial := f.token
	partial.digest = [32]byte{}
	err := f.c.WithdrawOperationalAdmission(ctx, partial)
	requireOperationalAdmissionRulesError(t, "partial withdrawal token", err, errOperationalAdmissionRefused)
	if after := f.admissionSnapshot(); after != before {
		t.Fatalf("refused withdrawal changed the row: before=%s after=%s", before, after)
	}
}

func TestOperationalAdmissionRulesStepWriterErrorPropagation(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	liveConn, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	row, err := selectOperationalAdmission(ctx, liveConn)
	if err != nil {
		_ = liveConn.Close()
		t.Fatal(err)
	}
	if err := liveConn.Close(); err != nil {
		t.Fatal(err)
	}
	closedConn, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := closedConn.Close(); err != nil {
		t.Fatal(err)
	}
	writer := &sqliteOperationalAdmissionWriter{store: store, conn: closedConn}
	next := OperationalAdmissionToken{
		installation: operationalStoreFixtureInstallation,
		epoch:        operationalStoreFixtureEpoch,
		generation:   2,
		digest:       operationalStoreFixtureDigestB,
	}
	advance := operationalAdmissionAdvanceStep(ctx, operationalStoreFixtureInstallation,
		operationalStoreFixtureEpoch, operationalStoreFixtureDigestB,
		operationalStoreFixtureFloor, 1, next)
	_, wrote, err := advance(writer, row, 10)
	requireOperationalAdmissionRulesError(t, "advance writer error", err, errClaimStoreInternal)
	if wrote {
		t.Fatal("failed advance writer reported a write")
	}
	withdraw := operationalAdmissionWithdrawStep(ctx, f.token)
	_, wrote, err = withdraw(writer, row, 10)
	requireOperationalAdmissionRulesError(t, "withdraw writer error", err, errClaimStoreInternal)
	if wrote {
		t.Fatal("failed withdraw writer reported a write")
	}
}

func TestOperationalAdmissionRulesSQLiteWriterRepeatedWithdraw(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	before := f.admissionSnapshot()
	_, err := f.c.operationalAdmissionWrite(ctx,
		func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
			if err := writer.withdrawOperationalAdmission(ctx, now); err != nil {
				t.Errorf("first writer withdrawal: %v", err)
				return operationalAdmissionRow{}, false, err
			}
			err := writer.withdrawOperationalAdmission(ctx, now)
			if err == nil {
				t.Error("second writer withdrawal of a withdrawn row succeeded")
			}
			return operationalAdmissionRow{}, false, err
		})
	requireOperationalAdmissionRulesError(t, "repeated writer withdrawal", err, errClaimStoreUnavailable)
	if after := f.admissionSnapshot(); after != before {
		t.Fatalf("failed repeated withdrawal changed the row: before=%s after=%s", before, after)
	}
}

func TestOperationalAdmissionRulesSQLiteInsertErrorIsMapped(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	before := f.admissionSnapshot()
	_, err := f.c.operationalAdmissionWrite(ctx,
		func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
			err := writer.insertOperationalAdmission(ctx, operationalStoreFixtureInstallation,
				operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor, now)
			return operationalAdmissionRow{}, false, err
		})
	t.Logf("duplicate insert error: %v", err)
	if !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("duplicate insert error was not the corrupt-store class: %v", err)
	}
	if after := f.admissionSnapshot(); after != before {
		t.Fatalf("failed duplicate insert changed the row: before=%s after=%s", before, after)
	}
}

func TestOperationalAdmissionRulesWriteConnectionErrorIsUnavailable(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	stepCalled := false
	_, err := store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step: func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
			stepCalled = true
			return operationalAdmissionRow{}, false, nil
		},
	})
	requireOperationalAdmissionRulesError(t, "closed store admission write", err, errClaimStoreUnavailable)
	if stepCalled {
		t.Fatal("closed store admission write reached the step")
	}
}

func TestOperationalAdmissionRulesWriteReadBackQueryErrorIsUnavailable(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	_, err := f.c.operationalAdmissionWrite(ctx,
		func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
			concrete, ok := writer.(*sqliteOperationalAdmissionWriter)
			if !ok {
				t.Fatalf("writer type = %T", writer)
			}
			if err := concrete.conn.Close(); err != nil {
				t.Fatalf("close writer connection: %v", err)
			}
			return operationalAdmissionRow{}, true, nil
		})
	requireOperationalAdmissionRulesError(t, "admission write readback query error", err, errClaimStoreUnavailable)
}

func TestOperationalAdmissionRulesWriteRefusesCorruptRow(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	store.db.SetMaxOpenConns(2)
	store.db.SetMaxIdleConns(1)
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatalf("wait for a connection to corrupt the admission row: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA ignore_check_constraints=ON"); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_, err = conn.ExecContext(ctx, `UPDATE reliable_submit_operational_admission
SET generation=generation+1, admission_digest=?, updated_at_unix_ns=updated_at_unix_ns+1, trust_sequence=?
WHERE singleton=1`, operationalStoreFixtureDigestB[:], MaxOperationalTrustSequence+1)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	before := requireOperationalAdmissionRulesSnapshot(t, f, "before refused withdrawal")
	err = f.c.WithdrawOperationalAdmission(ctx, f.token)
	if ctx.Err() != nil {
		t.Fatalf("withdrawal of corrupt admission row waited for a connection until the timeout: %v", err)
	}
	requireOperationalAdmissionRulesError(t, "withdrawal of corrupt admission row", err, errClaimStoreCorrupt)
	if after := requireOperationalAdmissionRulesSnapshot(t, f, "after refused withdrawal"); after != before {
		t.Fatalf("refused withdrawal changed corrupt row: before=%s after=%s", before, after)
	}
}

func TestOperationalAdmissionRulesWriteCleanupFailureIsUnavailable(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	stepErr := errors.New("modeled step failure before closed connection")
	_, err := f.c.operationalAdmissionWrite(ctx,
		func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
			concrete, ok := writer.(*sqliteOperationalAdmissionWriter)
			if !ok {
				t.Fatalf("writer type = %T", writer)
			}
			if err := concrete.conn.Close(); err != nil {
				t.Fatalf("close writer connection: %v", err)
			}
			return operationalAdmissionRow{}, false, stepErr
		})
	requireOperationalAdmissionRulesError(t, "write with failed cleanup", err, errClaimStoreUnavailable)
}

func TestOperationalAdmissionRulesWriteRollsBackOnStepError(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	store.db.SetMaxOpenConns(2)
	store.db.SetMaxIdleConns(1)
	before := requireOperationalAdmissionRulesSnapshot(t, f, "before failed admission write")
	stepErr := errors.New("modeled step failure after write")
	_, err := f.c.operationalAdmissionWrite(ctx,
		func(writer operationalAdmissionWriter, row operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
			if err := writer.withdrawOperationalAdmission(ctx, now); err != nil {
				t.Errorf("step withdrawal: %v", err)
			}
			return operationalAdmissionRow{}, false, stepErr
		})
	if ctx.Err() != nil {
		t.Fatalf("admission write after step error waited for a connection until the timeout: %v", err)
	}
	requireOperationalAdmissionRulesError(t, "write after step error", err, stepErr)
	if after := requireOperationalAdmissionRulesSnapshot(t, f, "after failed admission write"); after != before {
		t.Fatalf("failed step left a change: before=%s after=%s", before, after)
	}
}

func TestOperationalAdmissionRulesReplayDBFileChecks(t *testing.T) {
	writeOperationalAdmissionRulesFile := func(t *testing.T, path string, size int64) {
		t.Helper()
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if size != 0 {
			if err := os.Truncate(path, size); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("OperationalAdmissionRules/valid-empty-file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
		writeOperationalAdmissionRulesFile(t, path, 0)
		if err := checkReplayDBFiles(path); err != nil {
			t.Fatalf("empty file refused: %v", err)
		}
	})
	t.Run("OperationalAdmissionRules/size-boundary", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
		writeOperationalAdmissionRulesFile(t, path, 16<<20)
		if err := checkReplayDBFiles(path); err != nil {
			t.Fatalf("file at the 16 MiB boundary refused: %v", err)
		}
		if err := os.Truncate(path, (16<<20)+1); err != nil {
			t.Fatal(err)
		}
		err := checkReplayDBFiles(path)
		requireOperationalAdmissionRulesError(t, "file one byte over the limit", err, errClaimStoreUnavailable)
	})
	t.Run("OperationalAdmissionRules/combined-size-inside-limit", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "reliable-submit.sqlite3")
		writeOperationalAdmissionRulesFile(t, path, 8<<20)
		writeOperationalAdmissionRulesFile(t, path+"-wal", 8<<20)
		if err := checkReplayDBFiles(path); err != nil {
			t.Fatalf("files at the combined 16 MiB boundary refused: %v", err)
		}
		if err := os.Truncate(path+"-wal", (8<<20)+1); err != nil {
			t.Fatal(err)
		}
		err := checkReplayDBFiles(path)
		requireOperationalAdmissionRulesError(t, "combined files one byte over the limit", err, errClaimStoreUnavailable)
	})
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		t.Run("OperationalAdmissionRules/wrong-mode"+suffix, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
			writeOperationalAdmissionRulesFile(t, path, 0)
			target := path + suffix
			if suffix != "" {
				writeOperationalAdmissionRulesFile(t, target, 0)
			}
			if err := os.Chmod(target, 0o640); err != nil {
				t.Fatal(err)
			}
			err := checkReplayDBFiles(path)
			requireOperationalAdmissionRulesError(t, "wrong mode "+suffix, err, errClaimStoreUnavailable)
		})
	}
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"group-read", 0o640},
		{"group-write", 0o620},
		{"other-read", 0o604},
		{"other-write", 0o602},
		{"user-execute", 0o700},
		{"user-read-only", 0o400},
		{"user-write-only", 0o200},
		{"sticky", os.ModeSticky | 0o600},
	} {
		t.Run("OperationalAdmissionRules/"+tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
			writeOperationalAdmissionRulesFile(t, path, 0)
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			err := checkReplayDBFiles(path)
			requireOperationalAdmissionRulesError(t, "mode "+tc.name, err, errClaimStoreUnavailable)
		})
	}
	t.Run("OperationalAdmissionRules/file-group", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
		writeOperationalAdmissionRulesFile(t, path, 0)
		alternate := -1
		groups, err := os.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		for _, gid := range groups {
			if gid != os.Getgid() {
				alternate = gid
				break
			}
		}
		if alternate < 0 && os.Geteuid() == 0 {
			alternate = os.Getgid() + 1
		}
		if alternate < 0 {
			t.Skip("no alternate group available")
		}
		if err := os.Chown(path, -1, alternate); err != nil {
			t.Fatal(err)
		}
		err = checkReplayDBFiles(path)
		requireOperationalAdmissionRulesError(t, "file with another group", err, errClaimStoreUnavailable)
	})
	t.Run("OperationalAdmissionRules/non-regular-file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
		if err := unix.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("make fifo: %v", err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		err := checkReplayDBFiles(path)
		requireOperationalAdmissionRulesError(t, "fifo database file", err, errClaimStoreUnavailable)
	})
	t.Run("OperationalAdmissionRules/hardlinked-file", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "reliable-submit.sqlite3")
		writeOperationalAdmissionRulesFile(t, path, 0)
		if err := os.Link(path, filepath.Join(root, "linked.sqlite3")); err != nil {
			t.Fatalf("hardlink: %v", err)
		}
		err := checkReplayDBFiles(path)
		requireOperationalAdmissionRulesError(t, "hardlinked database file", err, errClaimStoreUnavailable)
	})
	t.Run("OperationalAdmissionRules/lstat-error", func(t *testing.T) {
		root := t.TempDir()
		blocker := filepath.Join(root, "file")
		writeOperationalAdmissionRulesFile(t, blocker, 0)
		path := filepath.Join(blocker, "reliable-submit.sqlite3")
		err := checkReplayDBFiles(path)
		requireOperationalAdmissionRulesError(t, "lstat error", err, errClaimStoreUnavailable)
	})
}

func TestOperationalAdmissionRulesOpenRefusesWrongModeDatabase(t *testing.T) {
	ctx := context.Background()
	root := fixtureReplayRoot(t)
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "reliable-submit.sqlite3")
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenPrivateReplayCustody(ctx, root)
	if reopened != nil {
		_ = reopened.Close()
	}
	requireOperationalAdmissionRulesError(t, "wrong-mode database open", err, errClaimStoreUnavailable)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("refused open repaired mode to %o", info.Mode().Perm())
	}
}

func TestOperationalAdmissionRulesFixtureBudgetChecksStorePath(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	sidecar := f.path + "-journal"
	if err := os.WriteFile(sidecar, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sidecar, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(sidecar, (16<<20)+1); err != nil {
		t.Fatal(err)
	}
	err := f.c.base.sqliteStore().checkFixtureBudget()
	requireOperationalAdmissionRulesError(t, "fixture budget", err, errClaimStoreUnavailable)
}

func TestOperationalAdmissionRulesCommitFaultInstallOnce(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	if err := store.injectClaimCommitFaultForTesting(PrivateReplayClaimCommitResponseLost); err != nil {
		t.Fatal(err)
	}
	err := store.injectClaimCommitFaultForTesting(PrivateReplayClaimConnectionClosedBeforeCommit)
	requireOperationalAdmissionRulesError(t, "second fault install", err, errClaimStoreUnsupported)
	if store.claimCommit == nil {
		t.Fatal("the first fault was removed")
	}
	store.claimCommit = nil
}

func TestOperationalAdmissionRulesAllocatorContextAndConnection(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	store.db.SetMaxOpenConns(2)
	store.db.SetMaxIdleConns(1)
	ownIdentity := requireOperationalAdmissionRulesOwnConnection(t, f)
	if err := store.runReplayObjectAllocation(ctx, func() error { return nil }); err != nil {
		if ctx.Err() != nil {
			t.Fatalf("allocation waited for a connection until the timeout: %v", err)
		}
		t.Fatalf("allocation: %v", err)
	}
	after := store.db.Stats()
	if after.Idle != 1 || after.InUse != 1 || after.OpenConnections != 2 {
		t.Fatalf("connection was not returned to the pool: %+v", after)
	}
	if afterIdentity := requireOperationalAdmissionRulesOwnConnection(t, f); afterIdentity != ownIdentity {
		t.Fatalf("custody anchor connection changed: got %d want %d", afterIdentity, ownIdentity)
	}
	found := false
	for live := int64(0); live < 100; live++ {
		begins, allocs, discards, releases := 0, 0, 0, 0
		store.allocatorTest = &replayAllocatorTestHooks{
			begin: func(context.Context, *sql.Conn) error {
				begins++
				return nil
			},
			rollback: func(context.Context, *sql.Conn) error {
				return nil
			},
			firstDiscard: func(*sql.Conn) error {
				discards++
				return nil
			},
			beforePoolReturn: func() {
				releases++
			},
		}
		ending := &operationalEndingContext{Context: context.Background(), live: live}
		err := store.runReplayObjectAllocation(ending, func() error {
			allocs++
			return nil
		})
		store.allocatorTest = nil
		stats := store.db.Stats()
		if stats.InUse != 1 || stats.Idle > 1 || stats.OpenConnections != 1+stats.Idle {
			t.Fatalf("ending context live=%d left its connection out of the pool: %+v", live, stats)
		}
		if err == nil {
			t.Fatalf("ending context live=%d succeeded: begins=%d allocs=%d discards=%d releases=%d",
				live, begins, allocs, discards, releases)
		}
		if releases == 1 {
			found = true
			requireOperationalAdmissionRulesError(t, "canceled allocation", err, errClaimStoreUnavailable)
			if begins != 0 || allocs != 0 || discards != 0 {
				t.Fatalf("canceled allocation work: begins=%d allocs=%d discards=%d", begins, allocs, discards)
			}
			break
		}
	}
	if !found {
		t.Fatal("no ending context reached the check before BEGIN")
	}
	var remaining time.Duration
	store.allocatorTest = &replayAllocatorTestHooks{
		begin: func(context.Context, *sql.Conn) error {
			return nil
		},
		rollback: func(ctx context.Context, _ *sql.Conn) error {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Fatal("rollback cleanup context had no deadline")
			}
			remaining = time.Until(deadline)
			return nil
		},
	}
	if err := store.runReplayObjectAllocation(ctx, func() error { return nil }); err != nil {
		if ctx.Err() != nil {
			t.Fatalf("allocation with cleanup deadline waited for a connection until the timeout: %v", err)
		}
		store.allocatorTest = nil
		t.Fatalf("allocation with cleanup deadline hook: %v", err)
	}
	store.allocatorTest = nil
	if remaining <= time.Second || remaining > 6*time.Second {
		t.Fatalf("rollback cleanup deadline was %v, want about five seconds", remaining)
	}
}

func TestOperationalAdmissionRulesAllocatorCanceledDuringOpenFails(t *testing.T) {
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := f.c.base.sqliteStore().runReplayObjectAllocation(ctx, func() error {
		cancel()
		return nil
	})
	requireOperationalAdmissionRulesError(t, "canceled allocation after open", err, errClaimStoreUnavailable)
}

func TestOperationalAdmissionRulesAllocatorEmptiesLeftoverJournal(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	store := f.c.base.sqliteStore()
	store.db.SetMaxOpenConns(2)
	store.db.SetMaxIdleConns(1)
	journal := f.path + "-journal"
	if err := os.WriteFile(journal, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.runReplayObjectAllocation(ctx, func() error { return nil }); err != nil {
		if ctx.Err() != nil {
			t.Fatalf("allocation waited for a connection until the timeout: %v", err)
		}
		t.Fatalf("allocation: %v", err)
	}
	info, err := os.Lstat(journal)
	if err != nil {
		t.Fatalf("leftover journal after allocation: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("allocation left %d bytes in the journal", info.Size())
	}
}

func TestOperationalAdmissionRulesWriteRefusesDanglingJournalLink(t *testing.T) {
	ctx := requireOperationalAdmissionRulesContext(t)
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	conn, err := f.c.base.sqliteStore().checkedConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	journal := f.path + "-journal"
	if err := os.Remove(journal); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing-target")
	if err := os.Symlink(missing, journal); err != nil {
		t.Fatal(err)
	}
	err = beginImmediate(ctx, conn)
	t.Logf("dangling journal link write error: %v", err)
	if !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("a write with a dangling link in the journal's place: %v", err)
	}
	if _, statErr := os.Lstat(missing); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the file behind the link was created or changed: %v", statErr)
	}
}

func TestOperationalAdmissionRulesClockConversions(t *testing.T) {
	zone := time.FixedZone("OperationalAdmissionRulesZone", 3*60*60)
	at := time.Date(2026, 12, 24, 11, 22, 33, 123456789, zone)
	normalized := normalizeClaimTime(at)
	if normalized.Location() != time.UTC || !normalized.Equal(at) || normalized != normalized.Round(0) {
		t.Fatalf("normalized time: location=%v equal=%t", normalized.Location(), normalized.Equal(at))
	}
	if normalized.Nanosecond() != 123456789 {
		t.Fatalf("normalized time lost nanoseconds: %d", normalized.Nanosecond())
	}
	fixed := fixedClaimClock{now: at}
	if got := fixed.Now(); got.Location() != time.UTC || !got.Equal(at) || got.Nanosecond() != at.Nanosecond() {
		t.Fatalf("fixed clock time: location=%v equal=%t nanosecond=%d", got.Location(), got.Equal(at), got.Nanosecond())
	}
	system := systemClaimClock{}.Now()
	if system.Location() != time.UTC || system != system.Round(0) {
		t.Fatalf("system clock time was not normalized: location=%v", system.Location())
	}
	now := time.Now()
	if system.Before(now.Add(-time.Minute)) || system.After(now.Add(time.Minute)) {
		t.Fatalf("system clock left the current time range: %v", system)
	}
	missing := noClaimTime()
	if missing.valid || !missing.value.IsZero() {
		t.Fatalf("no time = %+v", missing)
	}
	present := someClaimTime(at)
	if !present.valid || present.value.Location() != time.UTC || !present.value.Equal(at) {
		t.Fatalf("some time = %+v", present.value)
	}
	if present.unixNano() != at.UnixNano() {
		t.Fatalf("present unix nanoseconds = %d, want %d", present.unixNano(), at.UnixNano())
	}
	if missing.unixNano() != 0 {
		t.Fatalf("missing unix nanoseconds = %d", missing.unixNano())
	}
	negativeAt := time.Unix(0, -1234567890)
	negative := someClaimTime(negativeAt)
	if !negative.valid || negative.value.Location() != time.UTC || !negative.value.Equal(negativeAt) {
		t.Fatalf("negative time = %+v", negative)
	}
	if negative.unixNano() != negativeAt.UnixNano() {
		t.Fatalf("negative unix nanoseconds = %d, want %d", negative.unixNano(), negativeAt.UnixNano())
	}
	if !missing.equal(noClaimTime()) {
		t.Fatal("two missing times were not equal")
	}
	if missing.equal(present) || present.equal(missing) {
		t.Fatal("a missing and a present time were equal")
	}
	otherZone := at.In(time.FixedZone("OperationalAdmissionRulesOther", -5*60*60))
	if !present.equal(someClaimTime(otherZone)) {
		t.Fatal("the same instant in another location was not equal")
	}
	presentRaw := optionalClaimTime{value: at, valid: true}
	otherRaw := optionalClaimTime{value: otherZone, valid: true}
	if !presentRaw.equal(otherRaw) {
		t.Fatal("equal raw times in different locations were not equal")
	}
	if present.equal(someClaimTime(at.Add(time.Nanosecond))) {
		t.Fatal("different instants were equal")
	}
}
