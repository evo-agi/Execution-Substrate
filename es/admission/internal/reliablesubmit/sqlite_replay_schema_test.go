package reliablesubmit

import (
	"bytes"
	"context"
	"database/sql"
	"strings"
	"testing"
)

func TestSQLiteV3ReferenceAndKeyIDByteGrammar(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "v3-id-grammar.sqlite3"))
	defer store.close()

	validFingerprint := bytes.Repeat([]byte{0x31}, 32)
	if _, err := store.db.Exec("INSERT INTO reliable_submit_key_registry (key_id, purpose, material_fingerprint, state) VALUES (?, 2, ?, 1)",
		"Envelope-A.1", validFingerprint); err != nil {
		t.Fatalf("valid registry ID: %v", err)
	}
	for _, tc := range []struct {
		name string
		id   string
	}{
		{"empty", ""},
		{"initial punctuation", ".bad"},
		{"embedded NUL", "Envelope\x00-A"},
		{"non-ASCII", "Envéloppe"},
		{"space", "Envelope A"},
		{"overlong", string(bytes.Repeat([]byte{'a'}, 65))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.db.Exec("INSERT INTO reliable_submit_key_registry (key_id, purpose, material_fingerprint, state) VALUES (?, 2, ?, 1)",
				tc.id, bytes.Repeat([]byte{byte(len(tc.name))}, 32)); err == nil {
				t.Fatal("invalid registry ID accepted")
			}
		})
	}
	record, d := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, store, d)
	args, err := sqliteRecordArgs(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		index int
		value any
	}{
		{"short caller codec3", 0, []byte("c")},
		{"short key codec3", 1, []byte("k")},
		{"long binding codec3", 2, bytes.Repeat([]byte("b"), 257)},
		{"NUL envelope ref", 39, "objects/v1/" + strings.Repeat("a", 63) + "\x00"},
		{"upper envelope ref", 39, "objects/v1/" + strings.Repeat("A", 64)},
		{"nonhex envelope ref", 39, "objects/v1/" + strings.Repeat("g", 64)},
		{"wrong envelope ref prefix", 39, "objects/v1X" + strings.Repeat("a", 64)},
		{"envelope size below minimum", 40, int64(28)},
		{"envelope size above maximum", 40, int64(replaySealedLimit + 1)},
		{"short envelope sha", 41, []byte{1, 2}},
		{"wrong intent format", 33, int64(2)},
		{"short intent commitment", 34, []byte{1, 2}},
		{"short context commitment", 35, []byte{1, 2}},
		{"wrong envelope algorithm", 38, int64(2)},
		{"codec3 expiry set", 24, record.createdAt.UnixNano()},
		{"NUL binding ID", 42, "Binding\x00A"},
		{"NUL envelope ID", 44, "Envelope\x00A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := append([]any(nil), args...)
			mutated[tc.index] = tc.value
			if _, err := store.db.Exec(sqliteInsertReplayClaimSQL, mutated...); err == nil {
				t.Fatal("invalid complete codec3 row inserted")
			}
		})
	}
	var claims int
	if err := store.db.QueryRow(`SELECT count(*) FROM reliable_submit_claims`).Scan(&claims); err != nil || claims != 0 {
		t.Fatal("invalid rows left a claim")
	}
	witness := append([]any(nil), args...)
	witness[3], witness[4] = int64(16382), int64(1)
	if _, err := store.db.Exec(sqliteInsertReplayClaimSQL, witness...); err == nil {
		t.Fatal("reserved inapplicable witness bit accepted")
	}
}

func TestSQLiteV3ReplaceCannotResetClaimKeyOrCounter(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "v3-replace.sqlite3"))
	defer store.close()
	db := store.db
	keyID := "Envelope-A"
	fingerprint := bytes.Repeat([]byte{0x42}, 32)
	if _, err := db.Exec("INSERT INTO reliable_submit_key_registry (key_id, purpose, material_fingerprint, state) VALUES (?, 2, ?, 1)",
		keyID, fingerprint); err != nil {
		t.Fatalf("register key: %v", err)
	}
	if _, err := db.Exec("INSERT INTO reliable_submit_seal_use (envelope_key_id, granted_count) VALUES (?, 0)", keyID); err != nil {
		t.Fatalf("initialize counter: %v", err)
	}
	if _, err := db.Exec("UPDATE reliable_submit_seal_use SET granted_count=1 WHERE envelope_key_id=?", keyID); err != nil {
		t.Fatalf("positive counter increment: %v", err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO reliable_submit_seal_use (envelope_key_id, granted_count) VALUES (?, 0)", keyID); err == nil {
		t.Fatal("REPLACE reset counter")
	}
	if _, err := db.Exec("UPDATE OR REPLACE reliable_submit_seal_use SET granted_count=0 WHERE envelope_key_id=?", keyID); err == nil {
		t.Fatal("UPDATE OR REPLACE reset counter")
	}
	var count int64
	if err := db.QueryRow("SELECT granted_count FROM reliable_submit_seal_use WHERE envelope_key_id=?", keyID).Scan(&count); err != nil {
		t.Fatalf("read counter: %v", err)
	}
	if count != 1 {
		t.Fatalf("counter = %d, want 1", count)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO reliable_submit_key_registry (key_id, purpose, material_fingerprint, state) VALUES (?, 2, ?, 1)",
		keyID, bytes.Repeat([]byte{0x43}, 32)); err == nil {
		t.Fatal("REPLACE changed registered material")
	}
	if _, err := db.Exec("UPDATE OR REPLACE reliable_submit_key_registry SET material_fingerprint=? WHERE key_id=?",
		bytes.Repeat([]byte{0x43}, 32), keyID); err == nil {
		t.Fatal("UPDATE OR REPLACE changed registered material")
	}
	var actual []byte
	if err := db.QueryRow("SELECT material_fingerprint FROM reliable_submit_key_registry WHERE key_id=?", keyID).Scan(&actual); err != nil {
		t.Fatalf("read registry: %v", err)
	}
	if !bytes.Equal(actual, fingerprint) {
		t.Fatal("registry material changed")
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("checked connection: %v", err)
	}
	defer conn.Close()
	var recursive int
	if err := conn.QueryRowContext(context.Background(), "PRAGMA recursive_triggers").Scan(&recursive); err != nil {
		t.Fatalf("recursive_triggers: %v", err)
	}
	if recursive != 1 {
		t.Fatalf("recursive_triggers = %d, want 1", recursive)
	}
}

func TestSQLiteV3ManagedConnectionRequiresRecursiveTriggers(t *testing.T) {
	ctx := context.Background()
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "recursive.sqlite3"))
	defer store.close()
	raw, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `PRAGMA recursive_triggers=OFF`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	checked, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatalf("managed connection did not establish policy: %v", err)
	}
	var recursive int
	if err := checked.QueryRowContext(ctx, `PRAGMA recursive_triggers`).Scan(&recursive); err != nil || recursive != 1 {
		t.Fatalf("managed recursive policy=%d err=%v", recursive, err)
	}
	if err := checked.Close(); err != nil {
		t.Fatal(err)
	}
	// An active transaction prevents the complete connection policy from
	// being established; the gate must fail instead of using that handle.
	blocked, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocked.ExecContext(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if err := applyAndVerifySQLiteConnectionPragmas(ctx, blocked); err == nil {
		t.Fatal("policy accepted an unestablishable transaction")
	}
	if _, err := blocked.ExecContext(ctx, `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if err := blocked.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteV3KeyRegistryAndSealUseSQLGuards(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "key-guards.sqlite3"))
	defer store.close()
	db := store.db
	fp := func(fill byte) []byte { return bytes.Repeat([]byte{fill}, 32) }
	if _, err := db.Exec(`INSERT INTO reliable_submit_key_registry(key_id,purpose,material_fingerprint,state) VALUES
('Envelope-A',2,?,1),('Binding-A',1,?,1),('Envelope-B',2,?,1),('Envelope-Retired',2,?,1),('Envelope-Revoked',2,?,1)`,
		fp(0x51), fp(0x52), fp(0x53), fp(0x54), fp(0x55)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO reliable_submit_seal_use(envelope_key_id,granted_count) VALUES ('Envelope-A',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE reliable_submit_key_registry SET state=2 WHERE key_id='Envelope-Retired'`); err != nil {
		t.Fatal(err)
	}
	for _, state := range []int{2, 3} {
		if _, err := db.Exec(`UPDATE reliable_submit_key_registry SET state=? WHERE key_id='Envelope-Revoked'`, state); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(name, statement string, args ...any) {
		t.Helper()
		_, err := db.Exec(statement, args...)
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		if strings.Contains(strings.ToLower(err.Error()), "syntax error") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, statement := range []struct{ name, sql string }{
		{"seal-use initialization for a binding key", `INSERT INTO reliable_submit_seal_use(envelope_key_id,granted_count) VALUES ('Binding-A',0)`},
		{"seal-use nonzero initial count", `INSERT INTO reliable_submit_seal_use(envelope_key_id,granted_count) VALUES ('Envelope-B',1)`},
		{"seal-use initialization for a retired key", `INSERT INTO reliable_submit_seal_use(envelope_key_id,granted_count) VALUES ('Envelope-Retired',0)`},
		{"key ID update", `UPDATE reliable_submit_key_registry SET key_id='Other-Binding', state=2 WHERE key_id='Binding-A'`},
		{"key purpose update", `UPDATE reliable_submit_key_registry SET purpose=2, state=2 WHERE key_id='Binding-A'`},
		{"active key remains active", `UPDATE reliable_submit_key_registry SET state=1 WHERE key_id='Envelope-A'`},
		{"retired key becomes active", `UPDATE reliable_submit_key_registry SET state=1 WHERE key_id='Envelope-Retired'`},
		{"retired key remains retired", `UPDATE reliable_submit_key_registry SET state=2 WHERE key_id='Envelope-Retired'`},
		{"revoked key becomes active", `UPDATE reliable_submit_key_registry SET state=1 WHERE key_id='Envelope-Revoked'`},
		{"revoked key becomes retired", `UPDATE reliable_submit_key_registry SET state=2 WHERE key_id='Envelope-Revoked'`},
		{"seal-use key ID update", `UPDATE reliable_submit_seal_use SET envelope_key_id='Envelope-B', granted_count=granted_count+1 WHERE envelope_key_id='Envelope-A'`},
	} {
		refuse(statement.name, statement.sql)
	}
	refuse("retired key insert", `INSERT INTO reliable_submit_key_registry(key_id,purpose,material_fingerprint,state) VALUES ('Retired-Insert',2,?,2)`, fp(0x56))
	refuse("key fingerprint update", `UPDATE reliable_submit_key_registry SET material_fingerprint=?, state=2 WHERE key_id='Binding-A'`, fp(0x57))
	if _, err := db.Exec(`UPDATE reliable_submit_key_registry SET state=2 WHERE key_id='Envelope-A'`); err != nil {
		t.Fatal(err)
	}
	refuse("seal-use increment for a retired key", `UPDATE reliable_submit_seal_use SET granted_count=granted_count+1 WHERE envelope_key_id='Envelope-A'`)
	refuse("key deletion", `DELETE FROM reliable_submit_key_registry WHERE key_id='Binding-A'`)
	refuse("seal-use deletion", `DELETE FROM reliable_submit_seal_use WHERE envelope_key_id='Envelope-A'`)
}

func TestSQLiteReplayClaimInsertTriggerKeyGuards(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*sqliteClaimStore, durableClaimRecord, replayClaimDescriptor) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "key-trigger.sqlite3"))
		t.Cleanup(func() { _ = store.close() })
		record, descriptor := syntheticReplayRecordFixture(t)
		registerSyntheticRecordKeys(t, store, descriptor)
		return store, record, descriptor
	}
	for _, tc := range []struct{ name, kind string }{
		{"binding key purpose", "binding-purpose"},
		{"envelope key purpose", "envelope-purpose"},
		{"retired binding key", "retire-binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, record, descriptor := setup(t)
			args, err := sqliteRecordArgs(record)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.kind {
			case "binding-purpose":
				args[42], args[43] = descriptor.envelopeKeyID, append([]byte(nil), descriptor.envelopeKeyFP[:]...)
			case "envelope-purpose":
				args[44], args[45] = descriptor.bindingKeyID, append([]byte(nil), descriptor.bindingKeyFP[:]...)
			case "retire-binding":
				err = store.transitionReplayKeyState(ctx, descriptor.bindingKeyID, replayKeyStateRetired)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.Exec(sqliteInsertReplayClaimSQL, args...); err == nil {
				t.Fatal("claim insert accepted an unusable claim key")
			}
		})
	}
}

func TestSQLiteProgressClaimSQLShapeGuards(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "progress-shape.sqlite3"))
	defer store.close()
	record, descriptor := syntheticReplayRecordFixture(t)
	descriptor.scope, descriptor.wrapperFormat, descriptor.payloadFormat = 2, 2, 2
	registerSyntheticRecordKeys(t, store, descriptor)
	progress, err := newProgressInitialClaim(record.claim, record.plan, durablePhasePendingBeforeAssignment, descriptor, record.createdAt)
	if err != nil {
		t.Fatal(err)
	}
	args, err := sqliteRecordArgs(progress)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func([]any)
	}{
		{"codec4 expiry set", func(args []any) { args[24] = record.createdAt.UnixNano() }},
		{"codec4 short mutation ref", func(args []any) { args[28] = []byte("short") }},
		{"codec4 phase1 assigned time", func(args []any) { args[11] = record.createdAt.UnixNano() }},
	} {
		mutated := append([]any(nil), args...)
		tc.mutate(mutated)
		if _, err := store.db.Exec(sqliteInsertReplayClaimSQL, mutated...); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
}

var (
	guardMutationOne = "x'" + strings.Repeat("01", 32) + "'"
	guardMutationTwo = "x'" + strings.Repeat("02", 32) + "'"
	guardDigestOne   = "x'" + strings.Repeat("03", 32) + "'"
	guardDigestTwo   = "x'" + strings.Repeat("04", 32) + "'"
)

func guardExec(db *sql.DB, rowID int64, statement string) error {
	_, err := db.Exec(statement, rowID)
	return err
}

func guardRequireRule(t *testing.T, name string, err error, rule string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: invalid write accepted", name)
	}
	t.Logf("%s: %v", name, err)
	if !strings.Contains(err.Error(), rule) {
		t.Fatalf("%s: error does not name rule %q", name, rule)
	}
}

func guardRequireAccepted(t *testing.T, name string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: right value refused: %v", name, err)
	}
}

func newLegacyGuardStore(t *testing.T) (*sqliteClaimStore, int64) {
	t.Helper()
	path := sqliteTestPath(t, "legacy-guard.sqlite3")
	fixtureSchemaVersion(t, path, 1)
	store := mustOpenSQLiteClaimStore(t, path)
	t.Cleanup(func() { _ = store.close() })
	var rowID int64
	if err := store.db.QueryRow(`SELECT claim_rowid FROM reliable_submit_claims`).Scan(&rowID); err != nil {
		t.Fatal(err)
	}
	return store, rowID
}

func legacyGuardBase(fields string) string {
	return `UPDATE reliable_submit_claims
SET codec_version=2, revision=revision+1, last_mutation_ref=` + guardMutationOne + `,
    latest_operation_kind=1, latest_operation_input_digest=` + guardDigestOne + fields + `
WHERE claim_rowid=?`
}

func legacyGuardStep(fields string) string {
	return `UPDATE reliable_submit_claims
SET revision=revision+1, last_mutation_ref=` + guardMutationTwo + `,
    latest_operation_input_digest=` + guardDigestTwo + fields + `
WHERE claim_rowid=?`
}

func legacyGuardSameMutationStep(fields string) string {
	return `UPDATE reliable_submit_claims
SET revision=revision+1, last_mutation_ref=last_mutation_ref,
    latest_operation_input_digest=` + guardDigestTwo + fields + `
WHERE claim_rowid=?`
}

type legacyGuardRow struct {
	name, base, wrong, right, rule, wrongSQL string
}

func runLegacyGuardRows(t *testing.T, rows []legacyGuardRow) {
	t.Helper()
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			store, rowID := newLegacyGuardStore(t)
			if err := guardExec(store.db, rowID, legacyGuardBase(tc.base)); err != nil {
				t.Fatalf("base row refused: %v", err)
			}
			wrong := tc.wrongSQL
			if wrong == "" {
				wrong = legacyGuardStep(tc.wrong)
			}
			guardRequireRule(t, tc.name, guardExec(store.db, rowID, wrong), tc.rule)
			guardRequireAccepted(t, tc.name, guardExec(store.db, rowID, legacyGuardStep(tc.right)))
		})
	}
}

func TestMigration7ClaimPairGuards(t *testing.T) {
	const (
		providerBase  = ", phase_tag=4, run_ref=randomblob(32), assigned_at_unix_ns=created_at_unix_ns, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns, dispatch_ref=randomblob(32), dispatch_at_unix_ns=created_at_unix_ns"
		reconcileBase = ", phase_tag=3, run_ref=randomblob(32), assigned_at_unix_ns=created_at_unix_ns, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns"
	)
	runLegacyGuardRows(t, []legacyGuardRow{
		{"effect intent reference and time pair", "", ", effect_intent_at_unix_ns=created_at_unix_ns", ", effect_intent_ref=NULL, effect_intent_at_unix_ns=NULL", "CHECK constraint failed: (effect_intent_ref IS NULL) = (effect_intent_at_unix_ns IS NULL)", ""},
		{"staging reference and time pair", "", ", staging_at_unix_ns=created_at_unix_ns", ", staging_ref=NULL, staging_at_unix_ns=NULL", "CHECK constraint failed: (staging_ref IS NULL) = (staging_at_unix_ns IS NULL)", ""},
		{"dispatch reference and time pair", "", ", dispatch_at_unix_ns=created_at_unix_ns", ", dispatch_ref=NULL, dispatch_at_unix_ns=NULL", "CHECK constraint failed: (dispatch_ref IS NULL) = (dispatch_at_unix_ns IS NULL)", ""},
		{"provider observation reference and time pair", "", ", provider_observation_at_unix_ns=created_at_unix_ns", ", provider_observation_ref=NULL, provider_observation_at_unix_ns=NULL", "CHECK constraint failed: (provider_observation_ref IS NULL) = (provider_observation_at_unix_ns IS NULL)", ""},
		{"provider observation kind and reference pair", providerBase, ", provider_observation_kind=1, provider_observation_ref=NULL, provider_observation_at_unix_ns=NULL", ", provider_observation_kind=1, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=created_at_unix_ns", "CHECK constraint failed: (provider_observation_kind = 0) = (provider_observation_ref IS NULL)", ""},
		{"reconciliation reference and time pair", reconcileBase + ", reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", reconciliation_at_unix_ns=NULL", ", reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "CHECK constraint failed: (reconciliation_ref IS NULL) = (reconciliation_at_unix_ns IS NULL)", ""},
		{"reconciliation kind and reference pair", reconcileBase, ", reconciliation_kind=1, reconciliation_ref=NULL, reconciliation_at_unix_ns=NULL", ", reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "CHECK constraint failed: (reconciliation_kind = 0) = (reconciliation_ref IS NULL)", ""},
	})
}

func TestMigration7ClaimOrderGuards(t *testing.T) {
	const (
		providerBase   = ", phase_tag=4, run_ref=randomblob(32), assigned_at_unix_ns=created_at_unix_ns, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns"
		phaseThreeBase = ", phase_tag=3, run_ref=randomblob(32), assigned_at_unix_ns=created_at_unix_ns"
	)
	runLegacyGuardRows(t, []legacyGuardRow{
		{"effect intent requires run", "", ", effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns", ", effect_intent_ref=NULL, effect_intent_at_unix_ns=NULL", "CHECK constraint failed: effect_intent_ref IS NULL OR run_ref IS NOT NULL", ""},
		{"staging requires effect intent", "", ", staging_ref=randomblob(32), staging_at_unix_ns=created_at_unix_ns", ", staging_ref=NULL, staging_at_unix_ns=NULL", "CHECK constraint failed: staging_ref IS NULL OR effect_intent_ref IS NOT NULL", ""},
		{"dispatch requires effect intent", "", ", dispatch_ref=randomblob(32), dispatch_at_unix_ns=created_at_unix_ns", ", dispatch_ref=NULL, dispatch_at_unix_ns=NULL", "CHECK constraint failed: dispatch_ref IS NULL OR effect_intent_ref IS NOT NULL", ""},
		{"provider observation requires dispatch", providerBase, ", provider_observation_kind=1, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=created_at_unix_ns", ", provider_observation_kind=1, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=created_at_unix_ns, dispatch_ref=randomblob(32), dispatch_at_unix_ns=created_at_unix_ns", "CHECK constraint failed: provider_observation_ref IS NULL OR dispatch_ref IS NOT NULL", ""},
		{"reconciliation requires effect intent", phaseThreeBase, ", reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns, reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "run_ref IS NOT NULL AND effect_intent_ref IS NOT NULL", ""},
	})
}

func TestMigration7ClaimReconciliationKindPhaseGuards(t *testing.T) {
	const (
		phaseThree    = ", phase_tag=3, run_ref=randomblob(32), assigned_at_unix_ns=created_at_unix_ns, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns"
		dispatchThree = phaseThree + ", dispatch_ref=randomblob(32), dispatch_at_unix_ns=created_at_unix_ns"
		phaseFive     = ", phase_tag=5, run_ref=randomblob(32), assigned_at_unix_ns=created_at_unix_ns, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=created_at_unix_ns, dispatch_ref=randomblob(32), dispatch_at_unix_ns=created_at_unix_ns"
	)
	runLegacyGuardRows(t, []legacyGuardRow{
		{"reconciliation kind 1 phase", phaseThree, ", phase_tag=4, reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", phase_tag=3, reconciliation_kind=1, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "reconciliation_kind = 1 AND dispatch_ref IS NULL AND provider_observation_kind = 0 AND phase_tag = 3", ""},
		{"reconciliation kind 2 phase", dispatchThree, ", reconciliation_kind=2, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", phase_tag=4, reconciliation_kind=2, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "reconciliation_kind = 2 AND phase_tag = 4", ""},
		{"reconciliation kind 3 phase", dispatchThree, ", phase_tag=4, reconciliation_kind=3, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", phase_tag=5, reconciliation_kind=3, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "reconciliation_kind IN (3, 6) AND phase_tag = 5", ""},
		{"reconciliation kind 6 phase", dispatchThree, ", phase_tag=4, reconciliation_kind=6, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", phase_tag=5, reconciliation_kind=6, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "reconciliation_kind IN (3, 6) AND phase_tag = 5", ""},
		{"reconciliation kind 4 phase", phaseFive, ", reconciliation_kind=4, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", phase_tag=6, receipt_ref=randomblob(32), provider_observation_kind=3, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=created_at_unix_ns, reconciliation_kind=4, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "reconciliation_kind = 4 AND phase_tag = 6", ""},
		{"reconciliation kind 5 phase", phaseFive, ", phase_tag=6, receipt_ref=randomblob(32), provider_observation_kind=3, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=created_at_unix_ns, reconciliation_kind=5, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", ", phase_tag=7, reconciliation_kind=5, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=created_at_unix_ns", "reconciliation_kind = 5 AND phase_tag = 7", ""},
	})
}

type codec4GuardFixture struct {
	store      *sqliteClaimStore
	rowID      int64
	descriptor replayClaimDescriptor
}

func newCodec4GuardFixture(t *testing.T) *codec4GuardFixture {
	t.Helper()
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "codec4-guard.sqlite3"))
	t.Cleanup(func() { _ = store.close() })
	record, descriptor := syntheticReplayRecordFixture(t)
	descriptor.scope, descriptor.wrapperFormat, descriptor.payloadFormat = 2, 2, 2
	registerSyntheticRecordKeys(t, store, descriptor)
	progress, err := newProgressInitialClaim(record.claim, record.plan, durablePhasePendingBeforeAssignment, descriptor, record.createdAt)
	if err != nil {
		t.Fatal(err)
	}
	args, err := sqliteRecordArgs(progress)
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.db.Exec(sqliteInsertReplayClaimSQL, args...)
	if err != nil {
		t.Fatal(err)
	}
	rowID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return &codec4GuardFixture{store: store, rowID: rowID, descriptor: descriptor}
}

func (f *codec4GuardFixture) step(fields string) error {
	_, err := f.store.db.Exec(`UPDATE reliable_submit_claims
SET revision=revision+1, updated_at_unix_ns=updated_at_unix_ns+1,
    last_mutation_ref=randomblob(32), latest_operation_input_digest=randomblob(32), `+fields+`
WHERE claim_rowid=?`, f.rowID)
	return err
}

func (f *codec4GuardFixture) retire(which string) error {
	id := f.descriptor.bindingKeyID
	if which == "envelope" {
		id = f.descriptor.envelopeKeyID
	}
	return f.store.transitionReplayKeyState(context.Background(), id, replayKeyStateRevoked)
}

type codec4GuardRow struct {
	name      string
	base      []string
	retire    string
	wrong     string
	right     string
	rightBase []string
	rule      string
}

func runCodec4GuardRows(t *testing.T, rows []codec4GuardRow) {
	t.Helper()
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			wrongFixture := newCodec4GuardFixture(t)
			for _, fields := range tc.base {
				if err := wrongFixture.step(fields); err != nil {
					t.Fatalf("base row refused: %v", err)
				}
			}
			if tc.retire != "" {
				if err := wrongFixture.retire(tc.retire); err != nil {
					t.Fatal(err)
				}
			}
			guardRequireRule(t, tc.name, wrongFixture.step(tc.wrong), tc.rule)

			rightBase := tc.rightBase
			if rightBase == nil {
				rightBase = tc.base
			}
			rightFixture := newCodec4GuardFixture(t)
			for _, fields := range rightBase {
				if err := rightFixture.step(fields); err != nil {
					t.Fatalf("right base row refused: %v", err)
				}
			}
			guardRequireAccepted(t, tc.name, rightFixture.step(tc.right))
		})
	}
}

const (
	codec4Assign           = "phase_tag=3, run_ref=randomblob(32), assigned_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=2"
	codec4Intent           = "effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=3"
	codec4Marker           = "dispatch_ref=randomblob(32), dispatch_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=5"
	codec4Provider1Phase4  = "phase_tag=4, provider_observation_kind=1, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=6"
	codec4Reconcile2Phase4 = "reconciliation_kind=2, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=dispatch_at_unix_ns, latest_operation_kind=7"
	codec4Phase7Provider4  = "phase_tag=7, provider_observation_kind=4, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=9"
)

func TestMigration7Codec4UpdateGuards(t *testing.T) {
	signed := []string{codec4Assign, codec4Intent, codec4Marker}
	phase7 := append(append([]string(nil), signed...), codec4Phase7Provider4)
	reconcileKind2 := append(append([]string(nil), signed...), codec4Provider1Phase4, codec4Reconcile2Phase4)
	runCodec4GuardRows(t, []codec4GuardRow{
		{"binding key state", nil, "binding", codec4Assign, codec4Assign, nil, "binding key unavailable"},
		{"envelope key state", nil, "envelope", codec4Assign, codec4Assign, nil, "envelope key unavailable"},
		{"codec 4 operation 2 cannot replace run", []string{codec4Assign}, "", codec4Assign, codec4Assign, []string{}, "invalid progress fact update"},
		{"codec 4 operation 3 cannot replace intent", []string{codec4Assign, codec4Intent}, "", codec4Intent, codec4Intent, []string{codec4Assign}, "invalid progress fact update"},
		{"codec 4 operation 8 requires receipt", signed, "", "phase_tag=6, provider_observation_kind=3, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=8", "phase_tag=6, receipt_ref=randomblob(32), provider_observation_kind=3, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=8", nil, "invalid progress fact update"},
		{"codec 4 operation 9 requires provider kind 4", signed, "", "phase_tag=5, provider_observation_kind=2, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=9", "phase_tag=7, provider_observation_kind=4, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=9", nil, "invalid progress fact update"},
		{"codec 4 operation 9 cannot change reconciliation kind", reconcileKind2, "", "phase_tag=7, provider_observation_kind=4, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, reconciliation_kind=3, latest_operation_kind=9", "phase_tag=7, provider_observation_kind=4, provider_observation_ref=randomblob(32), provider_observation_at_unix_ns=updated_at_unix_ns+1, reconciliation_kind=2, latest_operation_kind=9", nil, "invalid progress column update"},
		{"codec 4 operation 3 cannot change run", []string{codec4Assign}, "", "run_ref=randomblob(32), effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=3", "run_ref=run_ref, effect_intent_ref=randomblob(32), effect_intent_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=3", nil, "invalid progress column update"},
		{"codec 4 terminal phase is immutable", phase7, "", "phase_tag=4, reconciliation_kind=2, reconciliation_ref=randomblob(32), reconciliation_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=7", "staging_ref=randomblob(32), staging_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=4", nil, "invalid progress revision or terminal state"},
	})
}

func TestMigration7LegacyUpdateGuards(t *testing.T) {
	runLegacyGuardRows(t, []legacyGuardRow{
		{"legacy caller reference is immutable", "", ", caller_ref=randomblob(32)", ", caller_ref=caller_ref", "immutable caller reference", ""},
		{"legacy mutation reference must change with revision", "", "", "", "mutation reference must change with revision", legacyGuardSameMutationStep("")},
	})
}

func TestMigration7Codec5Revision6ProviderTimeGuard(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if f.establish(f.base) != OperationalApplied {
		t.Fatal("establish")
	}
	f.driveOperational(f.base, 5, "")
	rowID := f.row(f.base)["claim_rowid"].(int64)
	step := func(fields string) string {
		return `UPDATE reliable_submit_claims
SET revision=revision+1, updated_at_unix_ns=updated_at_unix_ns+1,
    last_mutation_ref=randomblob(32), latest_operation_input_digest=randomblob(32), ` + fields + `
WHERE claim_rowid=?`
	}
	wrong := step(`phase_tag=6, latest_operation_kind=8, receipt_ref=randomblob(32),
provider_observation_kind=3, provider_observation_ref=randomblob(32),
provider_observation_at_unix_ns=dispatch_at_unix_ns`)
	right := step(`phase_tag=6, latest_operation_kind=8, receipt_ref=randomblob(32),
provider_observation_kind=3, provider_observation_ref=randomblob(32),
provider_observation_at_unix_ns=updated_at_unix_ns+1`)
	_, err := f.c.base.sqliteStore().db.ExecContext(ctx, wrong, rowID)
	guardRequireRule(t, "revision 6 provider time", err, "provider_observation_at_unix_ns IS updated_at_unix_ns")
	_, err = f.c.base.sqliteStore().db.ExecContext(ctx, right, rowID)
	guardRequireAccepted(t, "revision 6 provider time", err)
}

func TestMigration7RunReferenceIndexIsPartial(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "run-index.sqlite3"))
	defer store.close()
	base, descriptor := syntheticReplayRecordFixture(t)
	descriptor.scope, descriptor.wrapperFormat, descriptor.payloadFormat = 2, 2, 2
	registerSyntheticRecordKeys(t, store, descriptor)
	runRef := "x'" + strings.Repeat("7a", 32) + "'"
	var rowIDs []int64
	for i, ref := range []string{"objects/v1/" + strings.Repeat("a", 64), "objects/v1/" + strings.Repeat("b", 64)} {
		caller := mustPrivateCallerRef(t, bytes.Repeat([]byte{byte(0x11 + i)}, 32))
		submit := mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{byte(0x21 + i)}, 32))
		claim := mustPrivateClaimID(t, caller, submit)
		d := descriptor
		d.ref = ref
		row, err := newProgressInitialClaim(claim, base.plan, durablePhasePendingBeforeAssignment, d, base.createdAt)
		if err != nil {
			t.Fatal(err)
		}
		args, err := sqliteRecordArgs(row)
		if err != nil {
			t.Fatal(err)
		}
		result, err := store.db.Exec(sqliteInsertReplayClaimSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		rowID, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		rowIDs = append(rowIDs, rowID)
	}
	for i, rowID := range rowIDs {
		if _, err := store.db.Exec(`UPDATE reliable_submit_claims
SET revision=revision+1, updated_at_unix_ns=updated_at_unix_ns+1,
    last_mutation_ref=randomblob(32), latest_operation_input_digest=randomblob(32),
    phase_tag=3, run_ref=`+runRef+`, assigned_at_unix_ns=updated_at_unix_ns+1, latest_operation_kind=2
WHERE claim_rowid=?`, rowID); err != nil {
			t.Fatalf("codec 4 row %d sharing a run reference was refused: %v", i, err)
		}
	}
}
