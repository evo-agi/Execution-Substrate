package reliablesubmit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func sqliteStoreOf(store claimStore) *sqliteClaimStore {
	s, ok := store.(*sqliteClaimStore)
	if !ok {
		panic("test expected SQLite claim store")
	}
	return s
}

func (c *PrivateReplayCustody) sqliteStore() *sqliteClaimStore {
	return sqliteStoreOf(c.store)
}

func (c *PrivateReplayProgressCustody) sqliteStore() *sqliteClaimStore {
	return sqliteStoreOf(c.custody.store)
}

func mustOpenSQLiteClaimStore(t *testing.T, path string) *sqliteClaimStore {
	t.Helper()
	store, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
	if err != nil {
		t.Fatalf("openSQLiteClaimStore: %v", err)
	}
	return store
}

// Historical codec-2 establish/CAS conformance is exercised on an authentic
// schema-2 fixture. Reopen in the conformance handle migrates that exact row
// to schema 3, where new rows require complete synthetic codec 3.
func mustOpenLegacyV2ClaimStore(t *testing.T, path string) *sqliteClaimStore {
	t.Helper()
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", sqliteClaimStoreDSN(path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA application_id=1163088467`); err != nil {
		t.Fatal(err)
	}
	for _, migration := range sqliteClaimStoreMigrations[:2] {
		if _, err := db.ExecContext(ctx, migration.sql); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO reliable_submit_migrations(version,name,applied_at_unix_ns,source_sha256) VALUES (?,?,?,?)`, migration.version, migration.name, int64(1720000000000000000), sqliteMigrationSHA256(migration.sql)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `PRAGMA user_version=2`); err != nil {
		t.Fatal(err)
	}
	return &sqliteClaimStore{db: db, path: path, legacyV2Fixture: true}
}

func TestSQLiteClaimStoreConformance(t *testing.T) {
	runClaimStoreConformance(t, sqliteStoreConformanceFactory(t))
}

func sqliteStoreConformanceFactory(t *testing.T) claimStoreConformanceFactory {
	t.Helper()
	return claimStoreConformanceFactory{
		name: "sqlite",
		open: func(t *testing.T) claimStoreConformanceHandle {
			t.Helper()
			path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
			store := mustOpenLegacyV2ClaimStore(t, path)
			return sqliteClaimStoreConformanceHandle(t, path, store)
		},
		openCurrent: func(t *testing.T) claimStoreConformanceHandle {
			t.Helper()
			path := sqliteTestPath(t, "current", "reliable-submit.sqlite3")
			store := mustOpenSQLiteClaimStore(t, path)
			return sqliteClaimStoreConformanceHandle(t, path, store)
		},
	}
}

// sqliteStoreModelConformanceFactory builds one start state once with the
// store's own operations, closes it, and copies the closed file for each order.
func sqliteStoreModelConformanceFactory(t *testing.T, state claimStoreModelStartState) claimStoreConformanceFactory {
	t.Helper()
	templatePath := filepath.Join(t.TempDir(), "template.sqlite3")
	if err := os.MkdirAll(filepath.Dir(templatePath), 0o700); err != nil {
		t.Fatalf("template dir: %v", err)
	}
	fixture := newClaimStoreModelFixture(t)
	records := fixture.startRecords(t, state)
	legacyStore := mustOpenLegacyV2ClaimStore(t, templatePath)
	legacy := claimStoreConformanceHandle{
		store: legacyStore,
		close: func(t *testing.T) {
			t.Helper()
			if err := legacyStore.close(); err != nil {
				t.Fatalf("close template legacy store: %v", err)
			}
		},
		reopen: func(t *testing.T) claimStoreConformanceHandle {
			t.Helper()
			store := mustOpenSQLiteClaimStore(t, templatePath)
			return sqliteClaimStoreConformanceHandle(t, templatePath, store)
		},
	}
	current := applyClaimStoreModelStart(t, legacy, fixture, state, records)
	if err := current.store.close(); err != nil {
		t.Fatalf("close template store: %v", err)
	}
	openCopy := func(t *testing.T) claimStoreConformanceHandle {
		t.Helper()
		path := sqliteTestPath(t, "model", "reliable-submit.sqlite3")
		data, err := os.ReadFile(templatePath)
		if err != nil {
			t.Fatalf("read model template: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("model copy dir: %v", err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write model copy: %v", err)
		}
		store := mustOpenSQLiteClaimStore(t, path)
		return sqliteClaimStoreConformanceHandle(t, path, store)
	}
	return claimStoreConformanceFactory{
		name:        "sqlite-model",
		open:        openCopy,
		openCurrent: openCopy,
		modelSeeded: true,
		modelState:  state,
	}
}

func sqliteClaimStoreConformanceHandle(t *testing.T, path string, store *sqliteClaimStore) claimStoreConformanceHandle {
	t.Helper()
	return claimStoreConformanceHandle{
		store: store,
		close: func(t *testing.T) {
			t.Helper()
			if err := store.close(); err != nil {
				t.Fatalf("close claim store: %v", err)
			}
		},
		reopen: func(t *testing.T) claimStoreConformanceHandle {
			t.Helper()
			return sqliteClaimStoreConformanceHandle(t, path, mustOpenSQLiteClaimStore(t, path))
		},
	}
}

func TestSQLiteClaimStoreEstablishInsertTargetsCallerKeyConflictOnly(t *testing.T) {
	normalized := strings.Join(strings.Fields(sqliteInsertClaimSQL), " ")
	upper := strings.ToUpper(normalized)
	if strings.Contains(upper, "INSERT OR IGNORE") {
		t.Fatalf("establish insert must not use broad INSERT OR IGNORE")
	}
	if strings.Contains(upper, "REPLACE") {
		t.Fatalf("establish insert must not use replacement semantics")
	}
	if strings.Contains(normalized, "ON CONFLICT DO NOTHING") {
		t.Fatalf("establish insert must not use targetless DO NOTHING")
	}
	if strings.Count(normalized, "ON CONFLICT") != 1 {
		t.Fatalf("establish insert conflict handling is not singular")
	}
	if !strings.Contains(normalized, "ON CONFLICT(caller_ref, submit_key_ref) DO NOTHING") {
		t.Fatalf("establish insert must target only caller_ref and submit_key_ref")
	}
}

func TestSQLiteClaimStoreTargetedCallerKeyConflictLoadsExistingClaim(t *testing.T) {
	for _, codec := range []uint16{durableClaimCodecVersionLegacy, durableClaimCodecVersion} {
		t.Run(strconv.Itoa(int(codec)), func(t *testing.T) {
			path := sqliteTestPath(t, "reliable-submit.sqlite3")
			f := newDurableFixture(t)
			var expected durableClaimRecord
			if codec == durableClaimCodecVersionLegacy {
				// This row is inserted under schema 1, then migrated through 2 to 3.
				f.caller = mustPrivateCallerRef(t, []byte("c"))
				f.submitKey = mustPrivateSubmitKeyRef(t, []byte("k"))
				f.claim = mustPrivateClaimID(t, f.caller, f.submitKey)
				f.binding = mustPrivatePlanBinding(t, bytes.Repeat([]byte("b"), 257))
				f.plan = mustPrivateBoundPlan(t, f.binding, f.witness)
				fixtureSchemaVersion(t, path, 1)
			} else {
				legacy := mustOpenLegacyV2ClaimStore(t, path)
				service := mustDurableService(t, legacy, fixedClaimClock{now: f.now})
				created := mustServiceEstablish(t, service, f)
				if created.kind != durableClaimOutcomeEstablished || !created.hasRecord {
					t.Fatalf("schema-2 created outcome = %+v", created)
				}
				expected = created.record
				if err := legacy.close(); err != nil {
					t.Fatalf("close schema-2 fixture: %v", err)
				}
			}
			store := mustOpenSQLiteClaimStore(t, path)
			defer store.close()
			if codec == durableClaimCodecVersionLegacy {
				var err error
				expected, err = store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
				if err != nil {
					t.Fatalf("load migrated codec-1 row: %v", err)
				}
			}
			if expected.codecVersion != codec {
				t.Fatalf("migrated codec = %d, want %d", expected.codecVersion, codec)
			}
			service := mustDurableService(t, store, fixedClaimClock{now: f.now})
			existing, err := store.establishClaim(context.Background(), establishClaimCommand{record: expected})
			if err != nil {
				t.Fatalf("direct duplicate establish: %v", err)
			}
			if existing.created || !existing.record.equal(expected) {
				t.Fatalf("duplicate caller/key did not load the existing row")
			}
			assertSQLiteClaimUnchanged(t, store, expected)
			assertSQLiteClaimRowCount(t, store.db, 1)

			replayed, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
				claim: f.claim, plan: f.plan, mutation: f.nextMut,
			})
			if err != nil {
				t.Fatalf("service replay after duplicate: %v", err)
			}
			if replayed.kind != durableClaimOutcomeExactReplay || replayed.underlyingReplayKind != KindPendingBeforeAssignment {
				t.Fatalf("service replay outcome = %+v", replayed)
			}
			conflictPlan := mustPrivateBoundPlan(t, f.otherBind, f.witness)
			conflict, err := service.establishOrLoadClaim(context.Background(), establishClaimRequest{
				claim: f.claim, plan: conflictPlan,
				mutation: mustPrivateMutationRef(t, []byte("private-conflict-mutation")),
			})
			if err != nil {
				t.Fatalf("service conflict after duplicate: %v", err)
			}
			if conflict.kind != durableClaimOutcomeConflict || conflict.hasRecord {
				t.Fatalf("service conflict outcome = %+v", conflict)
			}
			assertSQLiteClaimUnchanged(t, store, expected)
			assertSQLiteClaimRowCount(t, store.db, 1)
		})
	}
}

func TestSQLiteClaimStoreV3LegacyEstablishAbsentAndCurrentWinnerFailClosed(t *testing.T) {
	t.Run("absent legacy key", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "absent.sqlite3"))
		defer store.close()
		f := newDurableFixture(t)
		candidate := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
		result, err := store.establishClaim(context.Background(), establishClaimCommand{record: candidate})
		if !errors.Is(err, errClaimStoreUnsupported) || result.created || result.record.claim.Valid() {
			t.Fatalf("absent legacy establish did not fail closed: %v", err)
		}
		assertSQLiteClaimRowCount(t, store.db, 0)
	})

	t.Run("current codec-3 winner", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "current.sqlite3"))
		defer store.close()
		current, descriptor := syntheticReplayRecordFixture(t)
		registerSyntheticRecordKeys(t, store, descriptor)
		created, err := store.establishClaim(context.Background(), establishClaimCommand{record: current})
		if err != nil || !created.created {
			t.Fatalf("establish current claim: %v", err)
		}
		legacyCandidate := current.clone()
		legacyCandidate.codecVersion = durableClaimCodecVersion
		legacyCandidate.replay = replayClaimDescriptor{}
		if err := legacyCandidate.validate(); err != nil {
			t.Fatalf("construct legacy candidate: %v", err)
		}
		result, err := store.establishClaim(context.Background(), establishClaimCommand{record: legacyCandidate})
		if !errors.Is(err, errClaimStoreUnsupported) || result.created || result.record.claim.Valid() {
			t.Fatalf("current winner was treated as historical: %v", err)
		}
		assertSQLiteClaimUnchanged(t, store, current)
		assertSQLiteClaimRowCount(t, store.db, 1)
	})
}

func TestSQLiteClaimStoreV3CorruptMigratedHistoricalRowFailsClosed(t *testing.T) {
	path := sqliteTestPath(t, "state", "corrupt-historical.sqlite3")
	legacy := mustOpenLegacyV2ClaimStore(t, path)
	f := newDurableFixture(t)
	service := mustDurableService(t, legacy, fixedClaimClock{now: f.now})
	created := mustServiceEstablish(t, service, f)
	if err := legacy.close(); err != nil {
		t.Fatalf("close schema-2 fixture: %v", err)
	}
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	// After migration, bypass only this temporary database's update guard and
	// CHECK to model a corrupted historical row on an already open handle.
	if _, err := store.db.Exec(`DROP TRIGGER reliable_submit_claims_guard_update`); err != nil {
		t.Fatalf("drop update guard for corruption seed: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=ON`); err != nil {
		t.Fatalf("enable constraint bypass: %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET plan_binding=x'' WHERE caller_ref=? AND submit_key_ref=?`,
		opaqueRefBytes(f.claim.caller.ref), opaqueRefBytes(f.claim.submitKey.ref)); err != nil {
		t.Fatalf("corrupt migrated row: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatalf("restore constraints: %v", err)
	}
	result, err := store.establishClaim(context.Background(), establishClaimCommand{record: created.record})
	if !errors.Is(err, errClaimStoreCorrupt) || result.created || result.record.claim.Valid() {
		t.Fatalf("corrupt historical row did not fail closed: %v", err)
	}
	assertSQLiteClaimRowCount(t, store.db, 1)
	var bindingLength int
	if err := store.db.QueryRow(`SELECT length(plan_binding) FROM reliable_submit_claims`).Scan(&bindingLength); err != nil || bindingLength != 0 {
		t.Fatalf("corrupt historical row was mutated: length=%d err=%v", bindingLength, err)
	}
}

func TestSQLiteClaimStoreEmptyDBMigratesToCurrentSchemaAndReopenIsIdempotent(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	assertSQLitePragmaInt(t, store.db, "application_id", sqliteClaimStoreApplicationID)
	assertSQLitePragmaInt(t, store.db, "user_version", sqliteClaimStoreSchemaVersion)
	var migrationCount int
	if err := store.db.QueryRow(`SELECT count(*) FROM reliable_submit_migrations`).Scan(&migrationCount); err != nil {
		t.Fatalf("query migrations: %v", err)
	}
	if migrationCount != sqliteClaimStoreSchemaVersion {
		t.Fatalf("migration count = %d, want %d", migrationCount, sqliteClaimStoreSchemaVersion)
	}
	if err := store.close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened := mustOpenSQLiteClaimStore(t, path)
	defer reopened.close()
	assertSQLitePragmaInt(t, reopened.db, "user_version", sqliteClaimStoreSchemaVersion)
}

func TestSQLiteClaimStoreMigratesValidV1RowsToLegacyUnboundV2(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit-v1.sqlite3")
	f := newDurableFixture(t)
	// Codec-1/2 keep the inherited nonempty opaque domains. These values are
	// deliberately outside codec-3's 32/32/1..256 storage bounds.
	f.caller = mustPrivateCallerRef(t, []byte("c"))
	f.submitKey = mustPrivateSubmitKeyRef(t, []byte("k"))
	f.claim = mustPrivateClaimID(t, f.caller, f.submitKey)
	f.binding = mustPrivatePlanBinding(t, bytes.Repeat([]byte("b"), 257))
	db := mustRawSQLiteDB(t, path)
	if _, err := db.Exec(`PRAGMA application_id = 1163088467`); err != nil {
		t.Fatalf("set application id: %v", err)
	}
	if _, err := db.Exec(sqliteClaimStoreMigrations[0].sql); err != nil {
		t.Fatalf("apply v1 migration: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO reliable_submit_migrations(version, name, applied_at_unix_ns, source_sha256) VALUES (?, ?, ?, ?)`,
		sqliteClaimStoreMigrations[0].version,
		sqliteClaimStoreMigrations[0].name,
		f.now.UnixNano(),
		sqliteMigrationSHA256(sqliteClaimStoreMigrations[0].sql),
	); err != nil {
		t.Fatalf("insert v1 migration metadata: %v", err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatalf("set user_version: %v", err)
	}
	result, err := db.Exec(`
INSERT INTO reliable_submit_claims (
  caller_ref,
  submit_key_ref,
  plan_binding,
  witness_resolved_mask,
  witness_inapplicable_mask,
  phase_tag,
  revision,
  created_at_unix_ns,
  updated_at_unix_ns,
  retention_state,
  unavailable_reason,
  last_mutation_ref,
  codec_version
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		opaqueRefBytes(f.claim.caller.ref),
		opaqueRefBytes(f.claim.submitKey.ref),
		opaqueRefBytes(f.binding.ref),
		int64(16383),
		int64(0),
		int64(durablePhasePendingBeforeAssignment),
		int64(initialClaimRevision),
		f.now.UnixNano(),
		f.now.UnixNano(),
		int64(durableRetentionActive),
		"",
		mutationRefBytes(f.mutation),
		int64(durableClaimCodecVersionLegacy),
	)
	if err != nil {
		t.Fatalf("insert v1 claim: %v", err)
	}
	v1RowID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("v1 rowid: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close v1 db: %v", err)
	}

	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	assertSQLitePragmaInt(t, store.db, "user_version", sqliteClaimStoreSchemaVersion)
	var migrationCount int
	if err := store.db.QueryRow(`SELECT count(*) FROM reliable_submit_migrations`).Scan(&migrationCount); err != nil {
		t.Fatalf("query migration count: %v", err)
	}
	if migrationCount != sqliteClaimStoreSchemaVersion {
		t.Fatalf("migration count = %d, want %d", migrationCount, sqliteClaimStoreSchemaVersion)
	}
	loaded, err := store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
	if err != nil {
		t.Fatalf("load migrated claim: %v", err)
	}
	if loaded.codecVersion != durableClaimCodecVersionLegacy || !loaded.latestOperation.legacyUnbound() {
		t.Fatalf("migrated row was not codec1 legacy/unbound: %+v", loaded)
	}
	var rowID int64
	if err := store.db.QueryRow(`SELECT claim_rowid FROM reliable_submit_claims WHERE caller_ref = ? AND submit_key_ref = ?`,
		opaqueRefBytes(f.claim.caller.ref), opaqueRefBytes(f.claim.submitKey.ref),
	).Scan(&rowID); err != nil {
		t.Fatalf("query migrated rowid: %v", err)
	}
	if rowID != v1RowID {
		t.Fatalf("rowid = %d, want %d", rowID, v1RowID)
	}
	service := mustDurableService(t, store, fixedClaimClock{now: f.now})
	unavailable, err := service.assignRun(context.Background(), assignRunRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: loaded.revision,
		run:              f.run,
		mutation:         f.mutation,
	})
	if err != nil {
		t.Fatalf("legacy same-mutation replay: %v", err)
	}
	if unavailable.kind != durableClaimOutcomeUnavailable {
		t.Fatalf("legacy same-mutation outcome = %+v", unavailable)
	}
	assigned, err := service.assignRun(context.Background(), assignRunRequest{
		claim:            f.claim,
		binding:          f.binding,
		expectedRevision: loaded.revision,
		run:              f.run,
		mutation:         f.nextMut,
	})
	if err != nil {
		t.Fatalf("legacy upgrade assignment: %v", err)
	}
	if assigned.record.codecVersion != durableClaimCodecVersion || !assigned.record.latestOperation.complete() {
		t.Fatalf("distinct mutation did not upgrade legacy row: %+v", assigned.record)
	}
	if err := store.close(); err != nil {
		t.Fatalf("close after migration: %v", err)
	}
	reopened := mustOpenSQLiteClaimStore(t, path)
	defer reopened.close()
	reloaded, err := reopened.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
	if err != nil {
		t.Fatalf("load after reopen: %v", err)
	}
	if !reloaded.equal(assigned.record) {
		t.Fatalf("reopened migrated row mismatch")
	}
}

func TestSQLiteClaimStoreRejectsForeignZeroVersionDatabaseWithoutClaiming(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup []string
	}{
		{name: "table", setup: []string{`CREATE TABLE foreign_claims(id INTEGER PRIMARY KEY)`}},
		{name: "view", setup: []string{`CREATE TABLE foreign_claims(id INTEGER PRIMARY KEY)`, `CREATE VIEW foreign_view AS SELECT id FROM foreign_claims`}},
		{name: "index", setup: []string{`CREATE TABLE foreign_claims(id INTEGER PRIMARY KEY, value TEXT)`, `CREATE INDEX foreign_index ON foreign_claims(value)`}},
		{name: "trigger", setup: []string{`CREATE TABLE foreign_claims(id INTEGER PRIMARY KEY, value TEXT)`, `CREATE TRIGGER foreign_trigger AFTER INSERT ON foreign_claims BEGIN UPDATE foreign_claims SET value = NEW.value WHERE id = NEW.id; END`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := sqliteTestPath(t, "state", "foreign-"+tc.name+".sqlite3")
			db := mustRawSQLiteDB(t, path)
			for _, stmt := range tc.setup {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("create foreign schema: %v", err)
				}
			}
			assertSQLitePragmaInt(t, db, "application_id", 0)
			assertSQLitePragmaInt(t, db, "user_version", 0)
			if err := db.Close(); err != nil {
				t.Fatalf("close foreign db: %v", err)
			}

			_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
			if !errors.Is(err, errClaimStoreUnsupported) {
				t.Fatalf("foreign zero-version db error = %v", err)
			}

			reopened := mustRawSQLiteDB(t, path)
			defer reopened.Close()
			assertSQLitePragmaInt(t, reopened, "application_id", 0)
			assertSQLitePragmaInt(t, reopened, "user_version", 0)
			var reliableObjects int
			if err := reopened.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE name LIKE 'reliable_submit_%'`).Scan(&reliableObjects); err != nil {
				t.Fatalf("query reliable objects: %v", err)
			}
			if reliableObjects != 0 {
				t.Fatalf("foreign database was claimed with %d reliable-submit objects", reliableObjects)
			}
		})
	}
}

func TestSQLiteClaimStoreRejectsWrongApplicationIDFutureVersionAndMigrationDrift(t *testing.T) {
	t.Run("wrong application id", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "wrong-app.sqlite3")
		db := mustRawSQLiteDB(t, path)
		if _, err := db.Exec(`PRAGMA application_id = 1234`); err != nil {
			t.Fatalf("set application id: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close raw db: %v", err)
		}
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("wrong app id error = %v", err)
		}
	})

	t.Run("future user version", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "future.sqlite3")
		db := mustRawSQLiteDB(t, path)
		if _, err := db.Exec(`PRAGMA application_id = 1163088467`); err != nil {
			t.Fatalf("set application id: %v", err)
		}
		if _, err := db.Exec(`PRAGMA user_version = 99`); err != nil {
			t.Fatalf("set user version: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close raw db: %v", err)
		}
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("future version error = %v", err)
		}
	})

	t.Run("migration drift", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "drift.sqlite3")
		store := mustOpenSQLiteClaimStore(t, path)
		if _, err := store.db.Exec(`UPDATE reliable_submit_migrations SET source_sha256 = '0000000000000000000000000000000000000000000000000000000000000000' WHERE version = 1`); err != nil {
			t.Fatalf("mutate migration metadata: %v", err)
		}
		if err := store.close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("migration drift error = %v", err)
		}
	})
}

func TestSQLiteClaimStoreTargetedConflictDoesNotSuppressInvalidCandidateConstraints(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenLegacyV2ClaimStore(t, path)
	defer store.close()
	f := newDurableFixture(t)
	service := mustDurableService(t, store, fixedClaimClock{now: f.now})
	created := mustServiceEstablish(t, service, f)
	if created.kind != durableClaimOutcomeEstablished || !created.hasRecord {
		t.Fatalf("created outcome = %+v", created)
	}

	tests := []struct {
		name   string
		mutate func([]any)
	}{
		{
			name: "check constraint",
			mutate: func(args []any) {
				args[sqliteClaimArgPlanBinding] = []byte{}
			},
		},
		{
			name: "not null constraint",
			mutate: func(args []any) {
				args[sqliteClaimArgPlanBinding] = nil
			},
		},
		{
			name: "phase run receipt compatibility",
			mutate: func(args []any) {
				args[sqliteClaimArgPhaseTag] = int64(durablePhaseAccepted)
			},
		},
		{
			name: "witness mask validity",
			mutate: func(args []any) {
				args[sqliteClaimArgWitnessInapplicableMask] = int64(1)
			},
		},
		{
			name: "codec version",
			mutate: func(args []any) {
				args[sqliteClaimArgCodecVersion] = int64(durableClaimCodecVersionOperational + 1)
			},
		},
		{
			name: "new codec1 row",
			mutate: func(args []any) {
				args[sqliteClaimArgLatestOperationKind] = nil
				args[sqliteClaimArgLatestOperationDigest] = nil
				args[sqliteClaimArgCodecVersion] = int64(durableClaimCodecVersionLegacy)
			},
		},
		{
			name: "missing operation kind",
			mutate: func(args []any) {
				args[sqliteClaimArgLatestOperationKind] = nil
			},
		},
		{
			name: "missing operation digest",
			mutate: func(args []any) {
				args[sqliteClaimArgLatestOperationDigest] = nil
			},
		},
		{
			name: "wrong operation digest length",
			mutate: func(args []any) {
				args[sqliteClaimArgLatestOperationDigest] = []byte("short")
			},
		},
		{
			name: "unsupported operation kind",
			mutate: func(args []any) {
				args[sqliteClaimArgLatestOperationKind] = int64(durableOperationTombstoneOrExpire + 1)
			},
		},
		{
			name: "revision",
			mutate: func(args []any) {
				args[sqliteClaimArgRevision] = int64(0)
			},
		},
		{
			name: "retention",
			mutate: func(args []any) {
				args[sqliteClaimArgRetentionState] = int64(durableRetentionExpired)
			},
		},
		{
			name: "effect ordering",
			mutate: func(args []any) {
				args[sqliteClaimArgProviderObservationKind] = int64(durableProviderObservationPending)
				args[sqliteClaimArgProviderObservationRef] = factRefBytes(f.observation)
				args[sqliteClaimArgProviderObservationAt] = f.now.UnixNano()
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assertSQLiteTargetedInsertConstraintFailure(t, store, created.record, tc.name, tc.mutate)
		})
	}
}

func TestSQLiteClaimStoreEstablishRejectsInvalidDurableCandidateBeforeSQL(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	record, descriptor := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, store, descriptor)
	created, err := store.establishClaim(context.Background(), establishClaimCommand{record: record})
	if err != nil || !created.created {
		t.Fatalf("establish valid codec-3 claim: %v", err)
	}

	invalid := created.record.clone()
	invalid.codecVersion = durableClaimCodecVersionOperational + 1
	result, err := store.establishClaim(context.Background(), establishClaimCommand{record: invalid})
	if !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("invalid durable candidate did not fail closed")
	}
	if result.created || result.record.claim.Valid() {
		t.Fatalf("invalid durable candidate returned an establish result")
	}
	assertSQLiteStoreErrorSanitized(t, "invalid durable candidate", err)
	assertSQLiteClaimUnchanged(t, store, created.record)
	assertSQLiteClaimRowCount(t, store.db, 1)
}

func TestSQLiteClaimStoreZeroRowConflictFailsClosedWhenExistingRowIsInvalid(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	original, descriptor := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, store, descriptor)
	seedDescriptor := descriptor
	seedDescriptor.ref = "objects/v1/" + strings.Repeat("b", 64)
	seed, err := newReplayDurableClaimRecord(original.claim, original.plan, seedDescriptor, original.createdAt)
	if err != nil {
		t.Fatalf("construct corruption seed: %v", err)
	}
	args, err := sqliteRecordArgs(seed)
	if err != nil {
		t.Fatalf("sqliteRecordArgs: %v", err)
	}
	args[sqliteClaimArgCodecVersion] = int64(durableClaimCodecVersionOperational + 1)
	// Only the corruption seed bypasses the current guard and codec CHECK.
	if _, err := store.db.Exec(`DROP TRIGGER reliable_submit_claims_guard_insert_v5`); err != nil {
		t.Fatalf("drop insert guard for corruption seed: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=ON`); err != nil {
		t.Fatalf("enable constraint bypass: %v", err)
	}
	if _, err := store.db.Exec(sqliteInsertReplayClaimSQL, args...); err != nil {
		t.Fatalf("seed invalid existing row: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatalf("disable constraint bypass: %v", err)
	}

	result, err := store.establishClaim(context.Background(), establishClaimCommand{record: original})
	if !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("invalid existing row did not fail closed")
	}
	if result.created || result.record.claim.Valid() {
		t.Fatalf("invalid existing row returned an establish result")
	}
	assertSQLiteStoreErrorSanitized(t, "invalid existing row", err)
	assertSQLiteClaimRowCount(t, store.db, 1)
}

func TestSQLiteNullableBlobScannerAndDescriptorHydration(t *testing.T) {
	mutation := mustPrivateMutationRef(t, []byte("private-sqlite-nullable-blob-mutation"))
	kind := sql.NullInt64{Int64: int64(durableOperationAssignRun), Valid: true}

	var nullBlob sqliteNullableBlob
	if err := nullBlob.Scan(nil); err != nil {
		t.Fatalf("scan NULL: %v", err)
	}
	if nullBlob.valid || nullBlob.bytes != nil {
		t.Fatalf("NULL blob scanned as present")
	}
	if _, err := sqliteLatestOperationDescriptor(durableClaimCodecVersionLegacy, mutation, sql.NullInt64{}, nullBlob); err != nil {
		t.Fatalf("codec1 NULL descriptor: %v", err)
	}
	if _, err := sqliteLatestOperationDescriptor(durableClaimCodecVersion, mutation, kind, nullBlob); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("codec2 NULL digest error = %v", err)
	}

	var emptyBlob sqliteNullableBlob
	if err := emptyBlob.Scan([]byte{}); err != nil {
		t.Fatalf("scan empty blob: %v", err)
	}
	if !emptyBlob.valid || len(emptyBlob.bytes) != 0 {
		t.Fatalf("empty blob scanned incorrectly: valid=%v len=%d", emptyBlob.valid, len(emptyBlob.bytes))
	}
	if _, err := sqliteLatestOperationDescriptor(durableClaimCodecVersionLegacy, mutation, sql.NullInt64{}, emptyBlob); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("codec1 empty digest error = %v", err)
	}
	if _, err := sqliteLatestOperationDescriptor(durableClaimCodecVersion, mutation, kind, emptyBlob); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("codec2 empty digest error = %v", err)
	}

	for _, size := range []int{31, 32, 33} {
		t.Run(strconv.Itoa(size)+" bytes", func(t *testing.T) {
			input := bytes.Repeat([]byte{byte(size)}, size)
			var blob sqliteNullableBlob
			if err := blob.Scan(input); err != nil {
				t.Fatalf("scan %d-byte blob: %v", size, err)
			}
			if !blob.valid || len(blob.bytes) != size {
				t.Fatalf("%d-byte blob scanned incorrectly: valid=%v len=%d", size, blob.valid, len(blob.bytes))
			}
			if size > 0 {
				input[0] ^= 0xff
				if blob.bytes[0] == input[0] {
					t.Fatalf("%d-byte blob aliased caller input", size)
				}
			}
			_, err := sqliteLatestOperationDescriptor(durableClaimCodecVersion, mutation, kind, blob)
			if size == durableOperationInputBindingLength {
				if err != nil {
					t.Fatalf("codec2 32-byte digest: %v", err)
				}
				return
			}
			if !errors.Is(err, errInvalidDurableRecord) {
				t.Fatalf("codec2 %d-byte digest error = %v", size, err)
			}
		})
	}

	var unsupported sqliteNullableBlob
	if err := unsupported.Scan("not-a-blob"); !errors.Is(err, errInvalidDurableRecord) {
		t.Fatalf("unsupported scan type error = %v", err)
	}
}

func TestSQLiteClaimStoreHydrationRejectsCodec1NonNullEmptyDigest(t *testing.T) {
	path := sqliteTestPath(t, "state", "codec1-empty-digest.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	f := newDurableFixture(t)
	original := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
	args, err := sqliteRecordArgs(original)
	if err != nil {
		t.Fatalf("sqliteRecordArgs: %v", err)
	}
	args[sqliteClaimArgLatestOperationKind] = nil
	args[sqliteClaimArgLatestOperationDigest] = []byte{}
	args[sqliteClaimArgCodecVersion] = int64(durableClaimCodecVersionLegacy)
	// The deliberately malformed codec-1 row cannot be created by schema 3.
	if _, err := store.db.Exec(`DROP TRIGGER reliable_submit_claims_guard_insert_v5`); err != nil {
		t.Fatalf("drop insert guard for malformed hydration seed: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=ON`); err != nil {
		t.Fatalf("enable constraint bypass: %v", err)
	}
	if _, err := store.db.Exec(sqliteInsertClaimSQL, args...); err != nil {
		t.Fatalf("seed codec1 empty digest row: %v", err)
	}
	if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatalf("disable constraint bypass: %v", err)
	}

	_, err = store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
	if !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("codec1 empty digest hydration error = %v", err)
	}
	assertSQLiteStoreErrorSanitized(t, "codec1 empty digest hydration", err)
}

func TestSQLiteClaimStoreDirectSQLConstraintsAndTriggers(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenLegacyV2ClaimStore(t, path)
	defer store.close()
	f := newDurableFixture(t)
	service := mustDurableService(t, store, fixedClaimClock{now: f.now})
	created := mustServiceEstablish(t, service, f)

	if _, err := store.db.Exec(`DELETE FROM reliable_submit_claims`); err == nil || !strings.Contains(err.Error(), "deletion is forbidden") {
		t.Fatalf("delete trigger error = %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET revision = revision + 2`); err == nil || !strings.Contains(err.Error(), "revision must increment") {
		t.Fatalf("revision trigger error = %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET latest_operation_kind = latest_operation_kind`); err == nil || !strings.Contains(err.Error(), "revision must increment") {
		t.Fatalf("descriptor-only trigger error = %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET revision = revision + 1`); err == nil || !strings.Contains(err.Error(), "mutation reference must change") {
		t.Fatalf("same-mutation revision trigger error = %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET revision = revision + 1, last_mutation_ref = ?, latest_operation_kind = NULL`,
		[]byte("private-sql-mutation-without-descriptor"),
	); err == nil || !strings.Contains(err.Error(), "latest operation kind is required") {
		t.Fatalf("revision without descriptor trigger error = %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET revision = revision + 1, last_mutation_ref = ?, codec_version = 1`,
		[]byte("private-sql-codec-regression"),
	); err == nil || !strings.Contains(err.Error(), "codec version can only advance") {
		t.Fatalf("codec regression trigger error = %v", err)
	}
	if _, err := store.db.Exec(`UPDATE reliable_submit_claims SET run_ref = ? WHERE caller_ref = ? AND submit_key_ref = ?`,
		[]byte("bad-run"),
		opaqueRefBytes(created.record.claim.caller.ref),
		opaqueRefBytes(created.record.claim.submitKey.ref),
	); err == nil {
		t.Fatalf("expected phase/run compatibility check failure")
	}

	pendingProvider := mustSQLiteRecordForEffects(t, f, mustPendingAfterAssignment(t, f), durableEffectFacts{
		intent:   newDurableEffectRefTime(f.intent, f.now),
		dispatch: newDurableEffectRefTime(f.dispatch, f.now),
		provider: durableProviderObservation{
			kind: durableProviderObservationPending,
			fact: newDurableEffectRefTime(f.observation, f.now),
		},
	})
	assertSQLiteInsertRejected(t, store.db, pendingProvider, "provider observation must progress phase", func(args []any) {
		setSQLiteClaimArgsIdentity(args, "provider-phase")
		args[sqliteClaimArgPhaseTag] = int64(durablePhaseEffectCapableAssigned)
	})

	noDispatchReconciliation := mustSQLiteRecordForEffects(t, f, mustPrivateAssigned(t, f), durableEffectFacts{
		intent: newDurableEffectRefTime(f.intent, f.now),
		reconciliation: durableReconciliationFact{
			kind: durableReconciliationNoDispatch,
			fact: newDurableEffectRefTime(f.reconcile, f.now),
		},
	})
	assertSQLiteInsertRejected(t, store.db, noDispatchReconciliation, "no-dispatch reconciliation rejects marker", func(args []any) {
		setSQLiteClaimArgsIdentity(args, "no-dispatch-marker")
		args[sqliteClaimArgDispatchRef] = factRefBytes(f.dispatch)
		args[sqliteClaimArgDispatchAt] = f.now.UnixNano()
	})

	pendingReconciliation := mustSQLiteRecordForEffects(t, f, mustPendingAfterAssignment(t, f), durableEffectFacts{
		intent:   newDurableEffectRefTime(f.intent, f.now),
		dispatch: newDurableEffectRefTime(f.dispatch, f.now),
		reconciliation: durableReconciliationFact{
			kind: durableReconciliationPending,
			fact: newDurableEffectRefTime(f.reconcile, f.now),
		},
	})
	assertSQLiteInsertRejected(t, store.db, pendingReconciliation, "pending reconciliation requires marker", func(args []any) {
		setSQLiteClaimArgsIdentity(args, "pending-reconcile-no-marker")
		args[sqliteClaimArgDispatchRef] = nil
		args[sqliteClaimArgDispatchAt] = nil
	})

	notAcceptedReconciliation := mustSQLiteRecordForEffects(t, f, mustNotAcceptedAfterAssignment(t, f), durableEffectFacts{
		intent:   newDurableEffectRefTime(f.intent, f.now),
		dispatch: newDurableEffectRefTime(f.dispatch, f.now),
		reconciliation: durableReconciliationFact{
			kind: durableReconciliationNotAccepted,
			fact: newDurableEffectRefTime(f.reconcile, f.now),
		},
	})
	args, err := sqliteRecordArgs(notAcceptedReconciliation)
	if err != nil {
		t.Fatalf("not accepted reconciliation args: %v", err)
	}
	setSQLiteClaimArgsIdentity(args, "not-accepted-reconcile")
	if _, err := store.db.Exec(sqliteInsertClaimSQL, args...); err != nil {
		t.Fatalf("valid not-accepted reconciliation insert: %v", err)
	}
}

const (
	sqliteClaimArgCallerRef               = 0
	sqliteClaimArgSubmitKeyRef            = 1
	sqliteClaimArgPlanBinding             = 2
	sqliteClaimArgWitnessInapplicableMask = 4
	sqliteClaimArgPhaseTag                = 5
	sqliteClaimArgRevision                = 8
	sqliteClaimArgDispatchRef             = 16
	sqliteClaimArgDispatchAt              = 17
	sqliteClaimArgProviderObservationKind = 18
	sqliteClaimArgProviderObservationRef  = 19
	sqliteClaimArgProviderObservationAt   = 20
	sqliteClaimArgRetentionState          = 25
	sqliteClaimArgLatestOperationKind     = 29
	sqliteClaimArgLatestOperationDigest   = 30
	sqliteClaimArgCodecVersion            = 31
)

func setSQLiteClaimArgsIdentity(args []any, suffix string) {
	args[sqliteClaimArgCallerRef] = []byte("private-sql-caller-" + suffix)
	args[sqliteClaimArgSubmitKeyRef] = []byte("private-sql-key-" + suffix)
}

func assertSQLiteInsertRejected(t *testing.T, db *sql.DB, record durableClaimRecord, label string, mutate func([]any)) {
	t.Helper()
	args, err := sqliteRecordArgs(record)
	if err != nil {
		t.Fatalf("%s sqliteRecordArgs: %v", label, err)
	}
	mutate(args)
	if _, err := db.Exec(sqliteInsertClaimSQL, args...); err == nil {
		t.Fatalf("expected %s insert to fail", label)
	}
}

func mustSQLiteRecordForEffects(t *testing.T, f durableFixture, phase ClaimPhase, effects durableEffectFacts) durableClaimRecord {
	t.Helper()
	record, err := newDurableClaimRecord(newDurableClaimRecordInput{
		phase:           phase,
		revision:        initialClaimRevision,
		createdAt:       f.now,
		updatedAt:       f.now,
		assignedAt:      assignedAtForPhase(phase, f.now),
		effects:         effects,
		retention:       activeDurableRetention(),
		latestOperation: mustDurableOperationDescriptor(t, f.mutation),
	})
	if err != nil {
		t.Fatalf("new durable record for sqlite effects: %v", err)
	}
	return record
}

func mustPendingAfterAssignment(t *testing.T, f durableFixture) PendingAfterAssignment {
	t.Helper()
	pending, err := NewPendingAfterAssignment(mustPrivateAssigned(t, f))
	if err != nil {
		t.Fatalf("NewPendingAfterAssignment: %v", err)
	}
	return pending
}

func mustNotAcceptedAfterAssignment(t *testing.T, f durableFixture) ProvablyNotAcceptedAfterAssignment {
	t.Helper()
	notAccepted, err := NewProvablyNotAcceptedAfterAssignment(mustPrivateAssigned(t, f))
	if err != nil {
		t.Fatalf("NewProvablyNotAcceptedAfterAssignment: %v", err)
	}
	return notAccepted
}

func assertSQLiteTargetedInsertConstraintFailure(t *testing.T, store *sqliteClaimStore, original durableClaimRecord, label string, mutate func([]any)) {
	t.Helper()
	args, err := sqliteRecordArgs(original)
	if err != nil {
		t.Fatalf("%s sqliteRecordArgs: %v", label, err)
	}
	mutate(args)
	result, err := store.db.Exec(sqliteInsertClaimSQL, args...)
	if err == nil {
		rows, _ := result.RowsAffected()
		t.Fatalf("%s insert reached conflict disposition with %d rows affected", label, rows)
	}
	mapped := mapSQLiteError(err)
	if !errors.Is(mapped, errClaimStoreCorrupt) {
		t.Fatalf("%s mapped error did not fail closed", label)
	}
	assertSQLiteStoreErrorSanitized(t, label, mapped)
	assertSQLiteClaimUnchanged(t, store, original)
	assertSQLiteClaimRowCount(t, store.db, 1)
}

func assertSQLiteClaimUnchanged(t *testing.T, store *sqliteClaimStore, want durableClaimRecord) {
	t.Helper()
	loaded, err := store.loadClaim(context.Background(), loadClaimQuery{claim: want.claim})
	if err != nil {
		t.Fatalf("load expected claim: %v", err)
	}
	if !loaded.equal(want) {
		t.Fatalf("stored claim changed")
	}
}

func assertSQLiteClaimRowCount(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var got int
	if err := db.QueryRow(`SELECT count(*) FROM reliable_submit_claims`).Scan(&got); err != nil {
		t.Fatalf("query claim row count: %v", err)
	}
	if got != want {
		t.Fatalf("claim row count = %d, want %d", got, want)
	}
}

func assertSQLiteStoreErrorSanitized(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s error is nil", label)
	}
	message := err.Error()
	for _, forbidden := range []string{
		"private-caller-reference",
		"private-submit-key-reference",
		"private-plan-binding",
		"private-plan-binding-other",
		"private-run-reference",
		"private-receipt-reference",
		"private-mutation-reference",
		"private-effect-intent",
		"private-staging-evidence",
		"private-dispatch-attempt",
		"private-provider-observation",
		"private-reconciliation",
		"caller_ref",
		"submit_key_ref",
		"reliable_submit_claims",
		"INSERT",
	} {
		if strings.Contains(message, forbidden) {
			t.Fatalf("%s error exposed forbidden diagnostic", label)
		}
	}
	lower := strings.ToLower(message)
	for _, forbidden := range []string{"sqlite", "constraint", "check failed", "not null"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("%s error exposed raw storage diagnostic", label)
		}
	}
}

func assertSQLitePragmaInt(t *testing.T, db *sql.DB, name string, want int) {
	t.Helper()
	var got int
	if err := db.QueryRow(`PRAGMA ` + name).Scan(&got); err != nil {
		t.Fatalf("PRAGMA %s: %v", name, err)
	}
	if got != want {
		t.Fatalf("PRAGMA %s = %d, want %d", name, got, want)
	}
}

func mustRawSQLiteDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir raw db parent: %v", err)
	}
	db, err := sql.Open("sqlite", sqliteClaimStoreDSN(path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	return db
}

func sqliteTestPath(t *testing.T, elem ...string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("canonicalize temp dir: %v", err)
	}
	parts := append([]string{root}, elem...)
	return filepath.Join(parts...)
}

// O2 exercises historical rows that were created under schema 2 and then
// migrated. The fault hooks change only this test's CAS response boundary;
// SQLite statements, pool ownership, and writer locks remain real.
func legacyCASFixture(t *testing.T) (*sqliteClaimStore, durableFixture, durableClaimRecord, compareAndSwapClaimCommand) {
	t.Helper()
	path := sqliteTestPath(t, "state", "legacy-cas.sqlite3")
	legacy := mustOpenLegacyV2ClaimStore(t, path)
	f := newDurableFixture(t)
	service := mustDurableService(t, legacy, fixedClaimClock{now: f.now})
	created := mustServiceEstablish(t, service, f)
	if created.kind != durableClaimOutcomeEstablished || !created.hasRecord {
		t.Fatalf("historical schema-2 establish outcome = %+v", created)
	}
	if err := legacy.close(); err != nil {
		t.Fatalf("close historical fixture: %v", err)
	}
	store := mustOpenSQLiteClaimStore(t, path)
	t.Cleanup(func() {
		if err := store.close(); err != nil {
			t.Errorf("close migrated store: %v", err)
		}
	})
	store.db.SetMaxOpenConns(1)
	store.db.SetMaxIdleConns(1)
	current, err := store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
	if err != nil || !current.equal(created.record) || current.codecVersion != durableClaimCodecVersion {
		t.Fatalf("migrated historical row mismatch: codec=%d error=%v", current.codecVersion, err)
	}
	return store, f, current, legacyCASAssignCommand(t, current, f)
}

func legacyCASAssignCommand(t *testing.T, current durableClaimRecord, f durableFixture) compareAndSwapClaimCommand {
	t.Helper()
	operation, err := deriveDurableOperationDescriptor(f.nextMut, durableOperationAssignRun,
		current.revision, operationPartRunRef(f.run))
	if err != nil {
		t.Fatalf("derive legacy CAS operation: %v", err)
	}
	phase, err := current.hydratePhase()
	if err != nil {
		t.Fatalf("hydrate legacy phase: %v", err)
	}
	pre, ok := phase.(PreAssignmentPhase)
	if !ok {
		t.Fatal("legacy fixture is not pre-assignment")
	}
	assigned, err := AssignRun(pre, f.run)
	if err != nil {
		t.Fatalf("assign legacy run: %v", err)
	}
	next, err := current.withPhaseAndOperation(assigned, operation, f.later,
		someClaimTime(f.later), current.effects, current.retention)
	if err != nil {
		t.Fatalf("construct legacy CAS successor: %v", err)
	}
	return compareAndSwapClaimCommand{claim: current.claim, expectedRevision: current.revision, next: next}
}

func assertLegacyCASIndependentWriter(t *testing.T, path string) {
	t.Helper()
	independentDB, independentConn := c1IndependentSQLiteConn(t, path)
	defer independentDB.Close()
	defer independentConn.Close()
	if _, err := independentConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("O2 independent writer lock retained: %v", err)
	}
	if _, err := independentConn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("O2 independent writer rollback: %v", err)
	}
}

func assertLegacyCASDiscarded(t *testing.T, store *sqliteClaimStore) {
	t.Helper()
	stats := store.db.Stats()
	if stats.Idle != 0 || stats.OpenConnections != 0 {
		t.Fatalf("O2 uncertain driver connection remained pooled: idle=%d open=%d", stats.Idle, stats.OpenConnections)
	}
}

func TestSQLiteLegacyCASConnectionCleanup(t *testing.T) {
	t.Run("codec2 ordinary CAS, replay, and missing row", func(t *testing.T) {
		store, f, current, cmd := legacyCASFixture(t)
		missing := f
		missing.caller = mustPrivateCallerRef(t, []byte("ordinary-missing-cas-caller"))
		missing.claim = mustPrivateClaimID(t, missing.caller, missing.submitKey)
		missing.plan = mustPrivateBoundPlan(t, missing.binding, missing.witness)
		absent := mustPrivateRecord(t, mustPrivatePendingBefore(t, missing), missing)
		miss, err := store.compareAndSwapClaim(context.Background(), legacyCASAssignCommand(t, absent, missing))
		if err != nil || miss.applied || miss.found {
			t.Fatalf("ordinary missing CAS: result=%+v error=%v", miss, err)
		}
		assertLegacyCASIndependentWriter(t, store.path)
		applied, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !applied.applied || !applied.found || !applied.record.equal(cmd.next) {
			t.Fatalf("ordinary applied CAS: result=%+v error=%v", applied, err)
		}
		winner, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || winner.applied || !winner.found || !winner.record.equal(applied.record) {
			t.Fatalf("ordinary stale winner CAS: result=%+v error=%v", winner, err)
		}
		service := mustDurableService(t, store, fixedClaimClock{now: f.later})
		replay, err := service.assignRun(context.Background(), assignRunRequest{
			claim: f.claim, binding: f.binding, expectedRevision: current.revision,
			run: f.run, mutation: f.nextMut,
		})
		if err != nil || replay.kind != durableClaimOutcomeAssigned || !replay.record.equal(applied.record) {
			t.Fatalf("ordinary exact replay: outcome=%+v error=%v", replay, err)
		}
		assertSQLiteClaimUnchanged(t, store, applied.record)
		assertSQLiteClaimRowCount(t, store.db, 1)
	})

	t.Run("codec2 cancel after real BEGIN", func(t *testing.T) {
		store, _, current, cmd := legacyCASFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		begun := false
		rollbackIndependent := false
		store.casAfterBegin = func(context.Context, *sql.Conn) error {
			begun = true
			cancel()
			return nil
		}
		store.casRollbackAttempt = func(ctx context.Context, conn *sql.Conn) error {
			rollbackIndependent = ctx.Err() == nil
			_, err := conn.ExecContext(ctx, "ROLLBACK")
			return err
		}
		result, err := store.compareAndSwapClaim(ctx, cmd)
		if !begun || !rollbackIndependent || err == nil || result.applied || result.found {
			t.Fatalf("cancel-after-BEGIN cleanup missed request-independent rollback: begun=%t independent=%t result=%+v error=%v", begun, rollbackIndependent, result, err)
		}
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, current)
		store.casAfterBegin, store.casRollbackAttempt = nil, nil
		later, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !later.applied || !later.found || !later.record.equal(cmd.next) {
			t.Fatalf("later same-store CAS failed: result=%+v error=%v", later, err)
		}
	})

	t.Run("codec2 cancel after real UPDATE before COMMIT", func(t *testing.T) {
		store, _, current, cmd := legacyCASFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		attempted := false
		store.casCommitAttempt = func(ctx context.Context, conn *sql.Conn) error {
			attempted = true
			cancel()
			return commit(ctx, conn)
		}
		result, err := store.compareAndSwapClaim(ctx, cmd)
		if !attempted || !errors.Is(err, errClaimStoreCommitUnknown) || result.applied || result.found {
			t.Fatalf("cancel-after-UPDATE did not reach uncertain COMMIT: attempted=%t result=%+v error=%v", attempted, result, err)
		}
		assertLegacyCASDiscarded(t, store)
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, current)
		store.casCommitAttempt = nil
		later, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !later.applied || !later.record.equal(cmd.next) {
			t.Fatalf("later same-store CAS failed: result=%+v error=%v", later, err)
		}
	})

	t.Run("codec2 rollback error discards live transaction", func(t *testing.T) {
		store, _, current, cmd := legacyCASFixture(t)
		store.casAfterBegin = func(context.Context, *sql.Conn) error { return errClaimStoreInternal }
		rollbackAttempted := false
		store.casRollbackAttempt = func(context.Context, *sql.Conn) error {
			rollbackAttempted = true
			return errors.New("synthetic rollback response failure before dispatch")
		}
		result, err := store.compareAndSwapClaim(context.Background(), cmd)
		if !rollbackAttempted || !errors.Is(err, errClaimStoreUnavailable) || result.applied || result.found {
			t.Fatalf("failed rollback did not override result: attempted=%t result=%+v error=%v", rollbackAttempted, result, err)
		}
		assertLegacyCASDiscarded(t, store)
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, current)
		store.casAfterBegin, store.casRollbackAttempt = nil, nil
		later, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !later.applied || !later.record.equal(cmd.next) {
			t.Fatalf("later same-store CAS failed: result=%+v error=%v", later, err)
		}
	})

	t.Run("codec2 real COMMIT lost response reloads exact winner", func(t *testing.T) {
		store, f, current, _ := legacyCASFixture(t)
		var disposed, noPooled bool
		store.casCommitAttempt = func(ctx context.Context, conn *sql.Conn) error {
			if err := commit(ctx, conn); err != nil {
				return err
			}
			return errClaimStoreCommitUnknown
		}
		store.casDiscardAttempt = func(conn *sql.Conn) error {
			disposed = true
			err := discardUncertainSQLiteConn(conn)
			stats := store.db.Stats()
			noPooled = stats.Idle == 0 && stats.OpenConnections == 0
			return err
		}
		rollbackAfterAttempt := false
		store.casRollbackAttempt = func(context.Context, *sql.Conn) error {
			rollbackAfterAttempt = true
			return errors.New("post-COMMIT rollback is forbidden")
		}
		service := mustDurableService(t, store, fixedClaimClock{now: f.later})
		outcome, err := service.assignRun(context.Background(), assignRunRequest{
			claim: f.claim, binding: f.binding, expectedRevision: current.revision,
			run: f.run, mutation: f.nextMut,
		})
		if err != nil || outcome.kind != durableClaimOutcomeAssigned || !outcome.hasRecord ||
			outcome.record.revision != current.revision+1 || !disposed || !noPooled || rollbackAfterAttempt {
			t.Fatalf("lost real COMMIT was not safely classified: kind=%d revision=%d disposed=%t noPooled=%t error=%v",
				outcome.kind, outcome.record.revision, disposed, noPooled, err)
		}
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, outcome.record)
		store.casCommitAttempt, store.casDiscardAttempt, store.casRollbackAttempt = nil, nil, nil
		replayed, err := service.assignRun(context.Background(), assignRunRequest{
			claim: f.claim, binding: f.binding, expectedRevision: current.revision,
			run: f.run, mutation: f.nextMut,
		})
		if err != nil || replayed.kind != durableClaimOutcomeAssigned || !replayed.record.equal(outcome.record) {
			t.Fatalf("exact operation replay changed durable winner: outcome=%+v error=%v", replayed, err)
		}
	})

	t.Run("codec2 COMMIT predispatch error discards", func(t *testing.T) {
		store, _, current, cmd := legacyCASFixture(t)
		attempted := false
		store.casCommitAttempt = func(context.Context, *sql.Conn) error {
			attempted = true
			return errClaimStoreCommitUnknown
		}
		result, err := store.compareAndSwapClaim(context.Background(), cmd)
		if !attempted || !errors.Is(err, errClaimStoreCommitUnknown) || result.applied || result.found {
			t.Fatalf("COMMIT predispatch uncertainty did not fail closed: attempted=%t result=%+v error=%v", attempted, result, err)
		}
		assertLegacyCASDiscarded(t, store)
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, current)
		store.casCommitAttempt = nil
		later, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !later.applied || !later.record.equal(cmd.next) {
			t.Fatalf("later same-store CAS failed: result=%+v error=%v", later, err)
		}
	})

	t.Run("codec2 CAS miss cleanup failure overrides nil", func(t *testing.T) {
		store, f, _, originalCmd := legacyCASFixture(t)
		other := f
		other.caller = mustPrivateCallerRef(t, []byte("missing-cas-caller"))
		other.claim = mustPrivateClaimID(t, other.caller, other.submitKey)
		other.plan = mustPrivateBoundPlan(t, other.binding, other.witness)
		absent := mustPrivateRecord(t, mustPrivatePendingBefore(t, other), other)
		cmd := legacyCASAssignCommand(t, absent, other)
		rollbackAttempted := false
		store.casRollbackAttempt = func(context.Context, *sql.Conn) error {
			rollbackAttempted = true
			return errors.New("synthetic rollback response failure before dispatch")
		}
		result, err := store.compareAndSwapClaim(context.Background(), cmd)
		if !rollbackAttempted || !errors.Is(err, errClaimStoreUnavailable) || result.applied || result.found {
			t.Fatalf("CAS-miss cleanup failure returned success: attempted=%t result=%+v error=%v", rollbackAttempted, result, err)
		}
		assertLegacyCASDiscarded(t, store)
		assertLegacyCASIndependentWriter(t, store.path)
		_, err = store.loadClaim(context.Background(), loadClaimQuery{claim: other.claim})
		if !errors.Is(err, errClaimStoreNotFound) {
			t.Fatalf("missing row unexpectedly appeared: %v", err)
		}
		store.casRollbackAttempt = nil
		later, err := store.compareAndSwapClaim(context.Background(), originalCmd)
		if err != nil || !later.applied || !later.record.equal(originalCmd.next) {
			t.Fatalf("later same-store CAS failed: result=%+v error=%v", later, err)
		}
	})

	t.Run("codec2 unconfirmed disposal result is unavailable", func(t *testing.T) {
		store, _, current, cmd := legacyCASFixture(t)
		store.casAfterBegin = func(context.Context, *sql.Conn) error { return errClaimStoreInternal }
		store.casRollbackAttempt = func(context.Context, *sql.Conn) error {
			return errors.New("synthetic rollback response failure before dispatch")
		}
		store.casDiscardAttempt = func(*sql.Conn) error {
			return errors.New("synthetic disposal response loss before Raw")
		}
		result, err := store.compareAndSwapClaim(context.Background(), cmd)
		if !errors.Is(err, errClaimStoreUnavailable) || result.applied || result.found {
			t.Fatalf("unconfirmed disposal authorized result: result=%+v error=%v", result, err)
		}
		// The CAS-local rescue performs real Raw/ErrBadConn disposal while the
		// synthetic first response remains an unavailable result.
		assertLegacyCASDiscarded(t, store)
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, current)
	})

	t.Run("codec2 stale winner second COMMIT branch", func(t *testing.T) {
		store, _, _, cmd := legacyCASFixture(t)
		winner, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !winner.applied || !winner.record.equal(cmd.next) {
			t.Fatalf("seed winner: result=%+v error=%v", winner, err)
		}
		store.casCommitAttempt = func(ctx context.Context, conn *sql.Conn) error {
			if err := commit(ctx, conn); err != nil {
				return err
			}
			return errClaimStoreCommitUnknown
		}
		rollbackAfterAttempt := false
		store.casRollbackAttempt = func(context.Context, *sql.Conn) error {
			rollbackAfterAttempt = true
			return errors.New("post-COMMIT rollback is forbidden")
		}
		result, err := store.compareAndSwapClaim(context.Background(), cmd)
		if !errors.Is(err, errClaimStoreCommitUnknown) || result.applied || result.found || rollbackAfterAttempt {
			t.Fatalf("second COMMIT branch did not report uncertainty without rollback: result=%+v rollback=%t error=%v", result, rollbackAfterAttempt, err)
		}
		assertLegacyCASDiscarded(t, store)
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, winner.record)
	})

	t.Run("codec1 migrated cleanup then upgrade", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "codec1.sqlite3")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("create codec-1 fixture parent: %v", err)
		}
		fixtureSchemaVersion(t, path, 1)
		store := mustOpenSQLiteClaimStore(t, path)
		t.Cleanup(func() { _ = store.close() })
		store.db.SetMaxOpenConns(1)
		store.db.SetMaxIdleConns(1)
		f := newDurableFixture(t)
		f.caller = mustPrivateCallerRef(t, []byte("c"))
		f.submitKey = mustPrivateSubmitKeyRef(t, []byte("k"))
		f.claim = mustPrivateClaimID(t, f.caller, f.submitKey)
		f.binding = mustPrivatePlanBinding(t, bytes.Repeat([]byte("b"), 257))
		f.plan = mustPrivateBoundPlan(t, f.binding, f.witness)
		current, err := store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
		if err != nil || current.codecVersion != durableClaimCodecVersionLegacy {
			t.Fatalf("migrated codec-1 row: codec=%d error=%v", current.codecVersion, err)
		}
		cmd := legacyCASAssignCommand(t, current, f)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		store.casAfterBegin = func(context.Context, *sql.Conn) error { cancel(); return nil }
		result, err := store.compareAndSwapClaim(ctx, cmd)
		if err == nil || result.applied || result.found {
			t.Fatalf("codec-1 cancel authorized CAS: result=%+v error=%v", result, err)
		}
		assertLegacyCASIndependentWriter(t, store.path)
		assertSQLiteClaimUnchanged(t, store, current)
		store.casAfterBegin = nil
		upgraded, err := store.compareAndSwapClaim(context.Background(), cmd)
		if err != nil || !upgraded.applied || !upgraded.record.equal(cmd.next) ||
			upgraded.record.codecVersion != durableClaimCodecVersion {
			t.Fatalf("codec-1 later upgrade failed: result=%+v error=%v", upgraded, err)
		}
		assertSQLiteClaimUnchanged(t, store, upgraded.record)
	})
}

func TestSQLiteReplayFixtureFileRules(t *testing.T) {
	write := func(t *testing.T, path string, size int64, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if err := f.Truncate(size); err != nil {
				f.Close()
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	fakePath := func(t *testing.T) string {
		t.Helper()
		return filepath.Join(t.TempDir(), "reliable-submit.sqlite3")
	}
	assertRefused := func(t *testing.T, path string) {
		t.Helper()
		err := checkReplayDBFiles(path)
		t.Logf("fixture file rule error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("fixture files accepted or misclassified: %v", err)
		}
	}
	t.Run("exact-cap-allowed", func(t *testing.T) {
		path := fakePath(t)
		write(t, path, 16<<20, 0o600)
		if err := checkReplayDBFiles(path); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("over-cap-refused", func(t *testing.T) {
		path := fakePath(t)
		write(t, path, 16<<20+1, 0o600)
		assertRefused(t, path)
	})
	t.Run("aggregate-over-cap-refused", func(t *testing.T) {
		path := fakePath(t)
		for _, name := range []string{"", "-wal", "-shm", "-journal"} {
			write(t, path+name, 6<<20, 0o600)
		}
		assertRefused(t, path)
	})
	t.Run("wrong-mode-refused", func(t *testing.T) {
		path := fakePath(t)
		write(t, path, 0, 0o640)
		assertRefused(t, path)
	})
	t.Run("journal-mode-refused", func(t *testing.T) {
		path := fakePath(t)
		write(t, path, 0, 0o600)
		write(t, path+"-journal", 0, 0o644)
		assertRefused(t, path)
	})
	t.Run("non-regular-sidecar-refused", func(t *testing.T) {
		path := fakePath(t)
		write(t, path, 0, 0o600)
		if err := unix.Mkfifo(path+"-wal", 0o600); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
		assertRefused(t, path)
	})
	t.Run("hardlink-refused", func(t *testing.T) {
		path := fakePath(t)
		write(t, path, 0, 0o600)
		if err := os.Link(path, path+"-wal"); err != nil {
			t.Skipf("hardlink unsupported: %v", err)
		}
		assertRefused(t, path)
	})
	t.Run("unreadable-sidecar-refused", func(t *testing.T) {
		dir := t.TempDir()
		blocked := filepath.Join(dir, "blocked")
		if err := os.Mkdir(blocked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blocked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(blocked, 0o700)
		assertRefused(t, filepath.Join(blocked, "reliable-submit.sqlite3"))
	})
}

func TestSQLiteFixtureBudgetEnforcedByStore(t *testing.T) {
	path := sqliteTestPath(t, "budget", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	if err := store.checkFixtureBudget(); err != nil {
		t.Fatalf("valid fixture budget: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)
	err := store.checkFixtureBudget()
	t.Logf("fixture budget error: %v", err)
	if !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("changed fixture mode accepted: %v", err)
	}
}

func TestSQLiteReplayOpenerRefusesWrongModeStateWithoutRepair(t *testing.T) {
	ctx := context.Background()
	root := fixtureReplayRoot(t)
	path := filepath.Join(root, "reliable-submit.sqlite3")
	store, err := openReplayClaimStore(ctx, root, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	custody, err := OpenPrivateReplayCustody(ctx, root)
	if custody != nil {
		_ = custody.Close()
		t.Fatal("wrong-mode state adopted")
	}
	t.Logf("wrong-mode open error: %v", err)
	if !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("wrong-mode state error = %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("wrong-mode state repaired to %o", info.Mode().Perm())
	}
}

func TestSQLiteClaimCommitFaultCannotBeReplaced(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "fault.sqlite3"))
	defer store.close()
	if err := store.injectClaimCommitFaultForTesting(PrivateReplayClaimCommitResponseLost); err != nil {
		t.Fatal(err)
	}
	err := store.injectClaimCommitFaultForTesting(PrivateReplayClaimConnectionClosedBeforeCommit)
	t.Logf("second fault injection error: %v", err)
	if !errors.Is(err, errClaimStoreUnsupported) {
		t.Fatalf("installed commit fault replaced: %v", err)
	}
}

func TestSQLiteExpiryKeyUsabilityCancellationIsUnavailable(t *testing.T) {
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "expiry-cancel.sqlite3"))
	defer store.close()
	keys := fixtureReplayKeys(t, 91)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	usable, err := store.operationalExpiryKeysUsable(ctx, keys)
	t.Logf("canceled expiry key check error: %v", err)
	if usable || !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("canceled expiry key check: usable=%t error=%v", usable, err)
	}
}

func TestOperationalAdmissionReaderRejectsMalformedRows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(fixtureReplayRoot(t), "reliable-submit.sqlite3")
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
	for _, stmt := range []string{
		"DROP TRIGGER reliable_submit_operational_admission_guard_insert",
		"DROP TRIGGER reliable_submit_operational_admission_guard_update",
		"DROP TRIGGER reliable_submit_operational_admission_no_delete",
		"PRAGMA ignore_check_constraints=ON",
	} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	inst, digest, floor := operationalStoreFixtureInstallation, operationalStoreFixtureDigest, operationalStoreFixtureFloor
	long := func(value [32]byte) []byte { return append(append([]byte{}, value[:]...), 0) }
	zero := make([]byte, 32)
	cases := []struct {
		name                         string
		installation, digest, trust  []byte
		epoch, generation, state, at int64
	}{
		{"installation too long", long(inst), digest[:], floor.Digest[:], 1, 1, 1, 5},
		{"digest too long", inst[:], long(digest), floor.Digest[:], 1, 1, 1, 5},
		{"zero updated", inst[:], digest[:], floor.Digest[:], 1, 1, 1, 0},
		{"unknown state", inst[:], digest[:], floor.Digest[:], 1, 1, 3, 5},
		{"trust digest too long", inst[:], digest[:], long(floor.Digest), 1, 1, 1, 5},
		{"zero installation", zero, digest[:], floor.Digest[:], 1, 1, 1, 5},
		{"zero digest", inst[:], zero, floor.Digest[:], 1, 1, 1, 5},
		{"zero epoch", inst[:], digest[:], floor.Digest[:], 0, 1, 1, 5},
		{"negative epoch", inst[:], digest[:], floor.Digest[:], -1, 1, 1, 5},
		{"zero generation", inst[:], digest[:], floor.Digest[:], 1, 0, 1, 5},
		{"negative generation", inst[:], digest[:], floor.Digest[:], 1, -1, 1, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := conn.ExecContext(ctx, `DELETE FROM reliable_submit_operational_admission`); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO reliable_submit_operational_admission
(singleton, installation, epoch, generation, admission_digest, state, updated_at_unix_ns, trust_sequence, trust_digest)
VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)`, tc.installation, tc.epoch, tc.generation, tc.digest, tc.state, tc.at, floor.Sequence, tc.trust); err != nil {
				t.Fatal(err)
			}
			got, err := selectOperationalAdmission(ctx, conn)
			t.Logf("malformed admission row error: %v", err)
			if !errors.Is(err, errClaimStoreCorrupt) || got.present {
				t.Fatalf("malformed admission row accepted: present=%t error=%v", got.present, err)
			}
		})
	}
}

func TestOperationalAdmissionReadErrorsFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("missing table", func(t *testing.T) {
		db := mustRawSQLiteDB(t, sqliteTestPath(t, "state", "no-admission.sqlite3"))
		defer db.Close()
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		row, err := selectOperationalAdmission(ctx, conn)
		t.Logf("missing admission table error: %v", err)
		if row.present || !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("missing admission table: present=%t error=%v", row.present, err)
		}
	})
	t.Run("writer turn and write refuse malformed row", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "corrupt-admission.sqlite3"))
		defer store.close()
		conn, err := store.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		inst, floor := operationalStoreFixtureInstallation, operationalStoreFixtureFloor
		if _, err := conn.ExecContext(ctx, `INSERT INTO reliable_submit_operational_admission
(singleton, installation, epoch, generation, admission_digest, state, updated_at_unix_ns, trust_sequence, trust_digest)
VALUES (1, ?, 1, 1, zeroblob(32), 1, 5, ?, ?)`, inst[:], floor.Sequence, floor.Digest[:]); err != nil {
			t.Fatal(err)
		}
		token, ok := operationalAdmissionForTurn(ctx, conn)
		t.Logf("malformed admission turn read: ok=%t token=%v", ok, token.Valid())
		if ok || token.Valid() {
			t.Fatalf("malformed admission row read for turn: ok=%t valid=%t", ok, token.Valid())
		}
		hint, ok := store.operationalAdmissionHint(ctx)
		t.Logf("malformed admission hint: ok=%t token=%v", ok, hint.Valid())
		if ok || hint.Valid() {
			t.Fatalf("malformed admission row read by hint: ok=%t valid=%t", ok, hint.Valid())
		}
		stepRan := false
		_, err = store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step: func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
				stepRan = true
				return operationalAdmissionRow{}, false, nil
			},
		})
		t.Logf("malformed admission write error: %v", err)
		if stepRan || !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("malformed admission write: stepRan=%t error=%v", stepRan, err)
		}
	})
	t.Run("hint observes context end after read", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		ended := &operationalEndingContext{Context: context.Background(), live: 1}
		hint, ok := f.c.base.sqliteStore().operationalAdmissionHint(ended)
		t.Logf("ended admission hint: ok=%t valid=%t", ok, hint.Valid())
		if ok || hint.Valid() {
			t.Fatalf("ended admission hint: ok=%t valid=%t", ok, hint.Valid())
		}
	})
}

func TestOperationalAdmissionWriterExactRowRules(t *testing.T) {
	ctx := context.Background()
	t.Run("stale advance", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		store := f.c.base.sqliteStore()
		before := f.admissionSnapshot()
		var writerErr error
		_, _ = store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step: func(writer operationalAdmissionWriter, row operationalAdmissionRow, _ int64) (operationalAdmissionRow, bool, error) {
				writerErr = writer.advanceOperationalAdmission(ctx, row.token.generation+1, operationalStoreFixtureDigestB,
					operationalStoreFixtureFloor, 123, row.token.generation+7)
				return operationalAdmissionRow{}, false, writerErr
			},
		})
		t.Logf("stale advance writer error: %v", writerErr)
		if !errors.Is(writerErr, errClaimStoreUnavailable) || f.admissionSnapshot() != before {
			t.Fatalf("stale advance: error=%v stored=%s want=%s", writerErr, f.admissionSnapshot(), before)
		}
	})
	t.Run("withdraw withdrawn row", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		if err := f.c.WithdrawOperationalAdmission(ctx, f.token); err != nil {
			t.Fatal(err)
		}
		store := f.c.base.sqliteStore()
		before := f.admissionSnapshot()
		var writerErr error
		_, _ = store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step: func(writer operationalAdmissionWriter, _ operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
				writerErr = writer.withdrawOperationalAdmission(ctx, now)
				return operationalAdmissionRow{}, false, writerErr
			},
		})
		t.Logf("withdraw withdrawn row error: %v", writerErr)
		if !errors.Is(writerErr, errClaimStoreUnavailable) || f.admissionSnapshot() != before {
			t.Fatalf("withdraw withdrawn row: error=%v stored=%s want=%s", writerErr, f.admissionSnapshot(), before)
		}
	})
	t.Run("duplicate insert", func(t *testing.T) {
		f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
		store := f.c.base.sqliteStore()
		before := f.admissionSnapshot()
		var writerErr error
		_, _ = store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
			qualify: func() error { return nil },
			step: func(writer operationalAdmissionWriter, _ operationalAdmissionRow, now int64) (operationalAdmissionRow, bool, error) {
				writerErr = writer.insertOperationalAdmission(ctx, operationalStoreFixtureInstallation,
					operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor, now)
				return operationalAdmissionRow{}, false, writerErr
			},
		})
		t.Logf("duplicate admission insert error: %v", writerErr)
		if !errors.Is(writerErr, errClaimStoreCorrupt) || f.admissionSnapshot() != before {
			t.Fatalf("duplicate insert: error=%v stored=%s want=%s", writerErr, f.admissionSnapshot(), before)
		}
	})
}

func TestOperationalAdmissionBusyBeginDoesNotRunStep(t *testing.T) {
	ctx := context.Background()
	path := sqliteTestPath(t, "state", "busy-admission.sqlite3")
	store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: path, busyTimeout: 25 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	locker := mustRawSQLiteDB(t, path)
	defer locker.Close()
	conn, err := locker.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(ctx, "ROLLBACK")
	stepRan := false
	_, err = store.writeOperationalAdmission(ctx, operationalAdmissionTurn{
		qualify: func() error { return nil },
		step: func(operationalAdmissionWriter, operationalAdmissionRow, int64) (operationalAdmissionRow, bool, error) {
			stepRan = true
			return operationalAdmissionRow{}, false, nil
		},
	})
	t.Logf("busy admission write error: %v", err)
	if stepRan || !errors.Is(err, errClaimStoreUnavailable) {
		t.Fatalf("busy admission write: stepRan=%t error=%v", stepRan, err)
	}
}

func TestOperationalTurnRules(t *testing.T) {
	ctx := context.Background()
	t.Run("missing state is not created", func(t *testing.T) {
		root := fixtureReplayRoot(t)
		custody, err := OpenProvisionedOperationalCustody(ctx, root)
		if custody != nil {
			_ = custody.Close()
			t.Fatal("missing operational state opened")
		}
		t.Logf("missing operational state error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("missing operational state error = %v", err)
		}
		if _, statErr := os.Lstat(filepath.Join(root, "reliable-submit.sqlite3")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("missing operational state was created: %v", statErr)
		}
	})
	t.Run("missing state refuses before opening SQLite", func(t *testing.T) {
		root := fixtureReplayRoot(t)
		path := filepath.Join(root, claimDatabaseName)
		ended, cancel := context.WithCancel(ctx)
		cancel()
		store, err := openProvisionedOperationalSQLite(ended, path)
		t.Logf("missing operational database error: %v", err)
		if store != nil {
			_ = store.close()
			t.Fatal("missing operational database opened")
		}
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("missing operational database error = %v", err)
		}
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("missing operational database was created: %v", statErr)
		}
	})
	t.Run("fixture budget gates custody qualification", func(t *testing.T) {
		f := newUncommissionedOperationalStoreFixture(t, fixtureReplayRoot(t))
		journal := f.path + "-journal"
		if err := os.WriteFile(journal, nil, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(journal, 0o640); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(journal)
		token, err := f.c.CommissionOperationalAdmission(ctx, operationalStoreFixtureInstallation,
			operationalStoreFixtureEpoch, operationalStoreFixtureDigest, operationalStoreFixtureFloor)
		t.Logf("wrong-mode commission error: %v", err)
		if token.Valid() || !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("wrong-mode custody admitted commission: valid=%t error=%v", token.Valid(), err)
		}
	})
	t.Run("canceled context does not qualify or run step", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "cancel-turn.sqlite3"))
		defer store.close()
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		qualifyCalls, stepRuns := 0, 0
		result := store.runOperationalTurn(canceled, operationalTurnSpec{
			qualify: func() error { qualifyCalls++; return nil },
			step: func(claimWriter) operationalTurnResult {
				stepRuns++
				return operationalTurnResult{kind: OperationalNoChange}
			},
		})
		if result.kind != OperationalRefused || qualifyCalls != 0 || stepRuns != 0 {
			t.Fatalf("canceled turn: kind=%d qualify=%d step=%d", result.kind, qualifyCalls, stepRuns)
		}
	})
	t.Run("non-applied result observes context end during rollback", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "nonapplied-cancel.sqlite3"))
		defer store.close()
		canceled, cancel := context.WithCancel(ctx)
		result := store.runOperationalTurn(canceled, operationalTurnSpec{
			op:      OperationalAssign,
			qualify: func() error { return nil },
			step: func(claimWriter) operationalTurnResult {
				cancel()
				return operationalTurnResult{kind: OperationalNoChange}
			},
		})
		if result.kind != OperationalNoChange || result.reason != OperationalCanceled {
			t.Fatalf("non-applied context end: kind=%d reason=%d", result.kind, result.reason)
		}
	})
	t.Run("invalid key pair is refused", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "turn-rules.sqlite3"))
		defer store.close()
		var keyErr error
		result := store.runOperationalTurn(ctx, operationalTurnSpec{
			qualify: func() error { return nil },
			step: func(writer claimWriter) operationalTurnResult {
				keyErr = writer.requireOperationalKeys(ctx, PrivateReplayKeys{}, false)
				return operationalTurnResult{kind: OperationalNoChange}
			},
		})
		t.Logf("turn key error: %v", keyErr)
		if result.kind != OperationalNoChange || !errors.Is(keyErr, errClaimStoreUnavailable) {
			t.Fatalf("turn key check: kind=%d keyErr=%v", result.kind, keyErr)
		}
	})
	t.Run("qualify fails at third call after known commit", func(t *testing.T) {
		store, _, current, _ := legacyCASFixture(t)
		qualifyCalls, stepCalls := 0, 0
		result := store.runOperationalTurn(ctx, operationalTurnSpec{
			op: OperationalAssign,
			qualify: func() error {
				qualifyCalls++
				if qualifyCalls == 3 {
					return errors.New("third qualification failed")
				}
				return nil
			},
			step: func(claimWriter) operationalTurnResult {
				stepCalls++
				return operationalTurnResult{kind: OperationalApplied, record: current}
			},
		})
		if result.kind != OperationalAppliedReleaseFailed || qualifyCalls != 3 || stepCalls != 1 {
			t.Fatalf("known commit third qualification: kind=%d qualifyCalls=%d stepCalls=%d",
				result.kind, qualifyCalls, stepCalls)
		}
	})
	t.Run("qualify fails at third call after lost commit answer", func(t *testing.T) {
		store, _, current, _ := legacyCASFixture(t)
		qualifyCalls, stepCalls := 0, 0
		result := store.runOperationalTurn(ctx, operationalTurnSpec{
			op: OperationalAssign,
			qualify: func() error {
				qualifyCalls++
				if qualifyCalls == 3 {
					return errors.New("third qualification failed")
				}
				return nil
			},
			step: func(claimWriter) operationalTurnResult {
				stepCalls++
				return operationalTurnResult{kind: OperationalApplied, record: current}
			},
			fault: operationalCommitFault{op: OperationalAssign},
		})
		if result.kind != OperationalUnknown || qualifyCalls != 3 || stepCalls != 1 {
			t.Fatalf("lost commit third qualification: kind=%d qualifyCalls=%d stepCalls=%d",
				result.kind, qualifyCalls, stepCalls)
		}
	})
	t.Run("lost commit answer with ended context is unknown", func(t *testing.T) {
		store, _, current, _ := legacyCASFixture(t)
		lost, cancel := context.WithCancel(ctx)
		defer cancel()
		qualifyCalls, stepCalls := 0, 0
		result := store.runOperationalTurn(lost, operationalTurnSpec{
			op: OperationalAssign,
			qualify: func() error {
				qualifyCalls++
				if qualifyCalls == 3 {
					return errors.New("third qualification failed")
				}
				return nil
			},
			step: func(claimWriter) operationalTurnResult {
				stepCalls++
				return operationalTurnResult{kind: OperationalApplied, record: current}
			},
			fault: operationalCommitFault{op: OperationalAssign, replyLost: func() { cancel() }},
		})
		if result.kind != OperationalUnknown || lost.Err() == nil || qualifyCalls != 2 || stepCalls != 1 {
			t.Fatalf("lost commit canceled context: kind=%d contextErr=%v qualifyCalls=%d stepCalls=%d",
				result.kind, lost.Err(), qualifyCalls, stepCalls)
		}
	})
}

func TestSQLiteClaimStoreCompareAndSwapValidation(t *testing.T) {
	store, _, _, cmd := legacyCASFixture(t)
	bad := cmd
	bad.next.codecVersion = 0
	result, err := store.compareAndSwapClaim(context.Background(), bad)
	t.Logf("invalid compare-and-swap error: %v", err)
	if !errors.Is(err, errClaimStoreCorrupt) || result.applied || result.found || result.record.claim.Valid() {
		t.Fatalf("invalid compare-and-swap: result=%+v error=%v", result, err)
	}
}

func TestSQLiteCurrentSchemaVerificationRules(t *testing.T) {
	ctx := context.Background()
	f := newDurableFixture(t)
	cases := []struct {
		name  string
		alter func(t *testing.T, store *sqliteClaimStore)
	}{
		{"migration ledger drift", func(t *testing.T, store *sqliteClaimStore) {
			if _, err := store.db.Exec(`UPDATE reliable_submit_migrations SET source_sha256=printf('%064d',0) WHERE version=1`); err != nil {
				t.Fatal(err)
			}
		}},
		{"schema shape drift", func(t *testing.T, store *sqliteClaimStore) {
			if _, err := store.db.Exec(`DROP TRIGGER reliable_submit_claims_no_delete`); err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.Exec(`CREATE TRIGGER reliable_submit_claims_no_delete BEFORE DELETE ON reliable_submit_claims BEGIN SELECT 1; END`); err != nil {
				t.Fatal(err)
			}
		}},
		{"future schema version", func(t *testing.T, store *sqliteClaimStore) {
			if _, err := store.db.Exec(`PRAGMA user_version=99`); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "current-schema.sqlite3"))
			defer store.close()
			tc.alter(t, store)
			_, err := store.loadClaimFresh(ctx, loadClaimQuery{claim: f.claim})
			t.Logf("fresh load over changed schema error: %v", err)
			if !errors.Is(err, errClaimStoreUnavailable) {
				t.Fatalf("fresh load over changed schema error = %v", err)
			}
			stepRan := false
			result := store.runOperationalTurn(ctx, operationalTurnSpec{
				qualify: func() error { return nil },
				step: func(claimWriter) operationalTurnResult {
					stepRan = true
					return operationalTurnResult{kind: OperationalNoChange}
				},
			})
			if result.kind != OperationalRefused || stepRan {
				t.Fatalf("turn over changed schema: kind=%d stepRan=%t", result.kind, stepRan)
			}
		})
	}
}

func TestSQLiteOpeningRejectsInconsistentMetadata(t *testing.T) {
	ctx := context.Background()
	options := func(path string) sqliteClaimStoreOptions { return sqliteClaimStoreOptions{path: path} }
	t.Run("application id with zero version", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "appid-zero-version.sqlite3")
		db := mustRawSQLiteDB(t, path)
		if _, err := db.Exec(`PRAGMA application_id=1163088467`); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		store, err := openSQLiteClaimStore(ctx, options(path))
		if store != nil {
			_ = store.close()
			t.Fatal("inconsistent application id opened")
		}
		t.Logf("inconsistent application id error: %v", err)
		if !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("inconsistent application id error = %v", err)
		}
	})
	t.Run("version without application id", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "version-no-appid.sqlite3")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		fixtureSchemaVersion(t, path, 1)
		db := mustRawSQLiteDB(t, path)
		if _, err := db.Exec(`PRAGMA application_id=0`); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		store, err := openSQLiteClaimStore(ctx, options(path))
		if store != nil {
			_ = store.close()
			t.Fatal("versioned database without application id opened")
		}
		t.Logf("missing application id error: %v", err)
		if !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("missing application id error = %v", err)
		}
	})
	for _, tc := range []struct {
		name   string
		change string
	}{
		{"ledger prefix", `DELETE FROM reliable_submit_migrations WHERE version=7`},
		{"ledger gap", `DELETE FROM reliable_submit_migrations WHERE version=3`},
		{"migration name", `UPDATE reliable_submit_migrations SET name='drifted' WHERE version=1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := sqliteTestPath(t, "state", "ledger-"+strings.ReplaceAll(tc.name, " ", "-")+".sqlite3")
			store := mustOpenSQLiteClaimStore(t, path)
			if err := store.close(); err != nil {
				t.Fatal(err)
			}
			db := mustRawSQLiteDB(t, path)
			if _, err := db.Exec(tc.change); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := openSQLiteClaimStore(ctx, options(path))
			if reopened != nil {
				_ = reopened.close()
				t.Fatal("drifted ledger opened")
			}
			t.Logf("drifted ledger error: %v", err)
			if !errors.Is(err, errClaimStoreUnsupported) {
				t.Fatalf("drifted ledger error = %v", err)
			}
		})
	}
}

func TestSQLiteOperationalOpeningAndAllocationRules(t *testing.T) {
	ctx := context.Background()
	t.Run("opening qualification observes context end", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "opening-cancel.sqlite3"))
		defer store.close()
		conn, err := store.checkedConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ended := &operationalEndingContext{Context: context.Background(), live: 0}
		err = qualifyOperationalOpening(ended, conn)
		t.Logf("canceled opening qualification error: %v", err)
		if err == nil {
			t.Fatal("opening qualification accepted an ended context")
		}
	})
	t.Run("allocation observes cancellation after rollback", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "allocation-cancel.sqlite3"))
		defer store.close()
		ctx, cancel := context.WithCancel(context.Background())
		called := false
		err := store.runReplayObjectAllocation(ctx, func() error {
			called = true
			cancel()
			return nil
		})
		t.Logf("allocation cancellation error: %v", err)
		if !called || !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("allocation cancellation: called=%t error=%v", called, err)
		}
	})
	t.Run("allocation closes its connection", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "allocation-close.sqlite3"))
		defer store.close()
		ending := &operationalEndingContext{Context: context.Background(), live: 0}
		called := false
		err := store.runReplayObjectAllocation(ending, func() error {
			called = true
			return nil
		})
		t.Logf("canceled allocation error: %v", err)
		if called || !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("canceled allocation: called=%t error=%v", called, err)
		}
		if err := store.runReplayObjectAllocation(ctx, func() error {
			return errors.New("modeled allocation failure")
		}); err == nil {
			t.Fatal("failed allocation reported success")
		}
		stats := store.db.Stats()
		if stats.OpenConnections != 1 || stats.Idle != 1 {
			t.Fatalf("allocation leaked connection: open=%d idle=%d", stats.OpenConnections, stats.Idle)
		}
	})
	t.Run("provisioned opener sets read-write mode", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "provisioned-mode.sqlite3")
		seeded := mustOpenSQLiteClaimStore(t, path)
		if err := seeded.close(); err != nil {
			t.Fatalf("close seeded store: %v", err)
		}
		store, err := openProvisionedOperationalSQLite(ctx, path)
		if err != nil {
			t.Fatalf("open provisioned store: %v", err)
		}
		defer store.close()
		parsed, err := url.Parse(store.dsn)
		if err != nil {
			t.Fatalf("parse provisioned store address: %v", err)
		}
		mode := parsed.Query().Get("mode")
		t.Logf("provisioned store mode: %q", mode)
		if mode != "rw" {
			t.Fatalf("provisioned store mode = %q, want %q", mode, "rw")
		}
	})
}

func TestSQLiteErrorClassification(t *testing.T) {
	if got := mapSQLiteError(nil); got != nil {
		t.Fatalf("mapSQLiteError(nil) = %v", got)
	}
	if got := mapSQLiteError(sql.ErrNoRows); !errors.Is(got, errClaimStoreNotFound) {
		t.Fatalf("mapSQLiteError(sql.ErrNoRows) = %v, want not found", got)
	}
	rows := []struct {
		name string
		text string
		want error
	}{
		{"busy", "database is locked", errClaimStoreBusy},
		{"corrupt", "file is not a database", errClaimStoreCorrupt},
		{"constraint", "CHECK constraint failed: value", errClaimStoreCorrupt},
		{"unavailable permission", "permission denied", errClaimStoreUnavailable},
		{"unavailable open", "unable to open database file", errClaimStoreUnavailable},
		{"unavailable io", "disk I/O error", errClaimStoreUnavailable},
		{"internal", "unexpected storage response", errClaimStoreInternal},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			got := mapSQLiteError(errors.New(row.text))
			t.Logf("mapSQLiteError(%q) = %v", row.text, got)
			if !errors.Is(got, row.want) {
				t.Fatalf("mapSQLiteError(%q) = %v, want %v", row.text, got, row.want)
			}
		})
	}
}

func TestPrivateReplayKeyConstructorRules(t *testing.T) {
	binding := bytes.Repeat([]byte{1}, 32)
	envelope := bytes.Repeat([]byte{2}, 32)
	tooLong := bytes.Repeat([]byte{3}, 33)
	cases := []struct {
		name          string
		bindingID     string
		bindingBytes  []byte
		envelopeID    string
		envelopeBytes []byte
	}{
		{"invalid binding id", "-bad", binding, "Envelope-1", envelope},
		{"invalid envelope id", "Binding-1", binding, "-bad", envelope},
		{"equal identifiers", "Same-1", binding, "Same-1", envelope},
		{"binding material too long", "Binding-1", tooLong, "Envelope-1", envelope},
		{"binding material too short", "Binding-1", binding[:31], "Envelope-1", envelope},
		{"envelope material too long", "Binding-1", binding, "Envelope-1", tooLong},
		{"envelope material too short", "Binding-1", binding, "Envelope-1", envelope[:31]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := NewPrivateReplayKeys(tc.bindingID, tc.bindingBytes, tc.envelopeID, tc.envelopeBytes)
			t.Logf("invalid key pair error: %v", err)
			if !errors.Is(err, errClaimStoreUnsupported) || keys.valid {
				t.Fatalf("invalid key pair accepted: valid=%t error=%v", keys.valid, err)
			}
		})
	}
}

func TestReplaySealPermitBindsClaimIdentity(t *testing.T) {
	ctx := context.Background()
	t.Run("wrong frozen digest", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "permit-digest.sqlite3"))
		defer store.close()
		keys := fixtureReplayKeys(t, 96)
		digest := [32]byte{9}
		permit, err := store.reserveReplaySealUse(ctx, keys, digest, false)
		if err != nil || permit == nil {
			t.Fatalf("reserve permit: %v", err)
		}
		wrong := digest
		wrong[0] ^= 1
		err = store.consumeReplaySealPermit(ctx, keys, wrong, permit)
		t.Logf("wrong digest permit error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("wrong digest permit error = %v", err)
		}
		err = store.consumeReplaySealPermit(ctx, keys, digest, permit)
		t.Logf("burned permit error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("wrong digest did not burn permit: %v", err)
		}
	})
	t.Run("closed store after permit", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "permit-closed.sqlite3"))
		keys := fixtureReplayKeys(t, 98)
		digest := [32]byte{11}
		permit, err := store.reserveReplaySealUse(ctx, keys, digest, false)
		if err != nil || permit == nil {
			t.Fatalf("reserve permit: %v", err)
		}
		if err := store.close(); err != nil {
			t.Fatal(err)
		}
		err = store.consumeReplaySealPermit(ctx, keys, digest, permit)
		t.Logf("closed store permit error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("closed store permit error = %v", err)
		}
	})
}

func TestReplayKeyStoreValidationAndCleanup(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid key pair reservation", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "invalid-reserve.sqlite3"))
		defer store.close()
		permit, err := store.reserveReplaySealUse(ctx, PrivateReplayKeys{}, [32]byte{12}, false)
		t.Logf("invalid key reserve error: %v", err)
		if permit != nil || !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("invalid key reserve: permit=%t error=%v", permit != nil, err)
		}
	})
	t.Run("closed store key read", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "closed-key-read.sqlite3"))
		keys := fixtureReplayKeys(t, 99)
		if _, err := store.reserveReplaySealUse(ctx, keys, [32]byte{13}, false); err != nil {
			t.Fatal(err)
		}
		if err := store.close(); err != nil {
			t.Fatal(err)
		}
		err := store.checkOriginalReplayKeys(ctx, keys, true)
		t.Logf("closed store key read error: %v", err)
		if !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("closed store key read error = %v", err)
		}
		usable, err := store.operationalExpiryKeysUsable(ctx, keys)
		t.Logf("closed store expiry key error: %v", err)
		if usable || !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("closed store expiry key: usable=%t error=%v", usable, err)
		}
	})
	t.Run("unknown key registry state", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "key-read-state.sqlite3"))
		defer store.close()
		keys := fixtureReplayKeys(t, 115)
		if _, err := store.reserveReplaySealUse(ctx, keys, [32]byte{15}, false); err != nil {
			t.Fatal(err)
		}
		conn, err := store.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for _, stmt := range []string{
			"DROP TRIGGER reliable_submit_key_registry_guard_update",
			"PRAGMA ignore_check_constraints=ON",
		} {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := conn.ExecContext(ctx, `UPDATE reliable_submit_key_registry SET state=0 WHERE key_id=?`, keys.envelopeID); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA ignore_check_constraints=OFF`); err != nil {
			t.Fatal(err)
		}
		err = store.checkOriginalReplayKeys(ctx, keys, false)
		t.Logf("unknown key state read error: %v", err)
		if !errors.Is(err, errClaimStoreUnavailable) {
			t.Fatalf("unknown key state read error = %v", err)
		}
	})
	t.Run("successful key read returns pooled connection", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "key-read-pool.sqlite3"))
		defer store.close()
		keys := fixtureReplayKeys(t, 100)
		if _, err := store.reserveReplaySealUse(ctx, keys, [32]byte{14}, false); err != nil {
			t.Fatal(err)
		}
		if err := store.checkOriginalReplayKeys(ctx, keys, false); err != nil {
			t.Fatal(err)
		}
		stats := store.db.Stats()
		if stats.OpenConnections != 1 || stats.Idle != 1 {
			t.Fatalf("key read leaked connection: open=%d idle=%d", stats.OpenConnections, stats.Idle)
		}
	})
}

func TestSQLiteSyntheticClaimCapacity(t *testing.T) {
	ctx := context.Background()
	store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "synthetic-capacity.sqlite3"))
	defer store.close()
	base, descriptor := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, store, descriptor)
	for i := 0; i < 5; i++ {
		caller := mustPrivateCallerRef(t, bytes.Repeat([]byte{byte(0x40 + i)}, 32))
		key := mustPrivateSubmitKeyRef(t, bytes.Repeat([]byte{byte(0x60 + i)}, 32))
		claim := mustPrivateClaimID(t, caller, key)
		d := descriptor
		var objectID [32]byte
		objectID[0] = byte(i + 1)
		d.ref = replayObjectRef(objectID)
		record, err := newReplayDurableClaimRecord(claim, base.plan, d, base.createdAt)
		if err != nil {
			t.Fatal(err)
		}
		result, err := store.establishClaim(ctx, establishClaimCommand{record: record})
		if i < 4 {
			if err != nil || !result.created {
				t.Fatalf("synthetic claim %d: created=%t error=%v", i, result.created, err)
			}
			continue
		}
		t.Logf("fifth synthetic claim error: %v", err)
		if !errors.Is(err, errClaimStoreUnsupported) || result.created {
			t.Fatalf("fifth synthetic claim: created=%t error=%v", result.created, err)
		}
	}
	assertSQLiteClaimRowCount(t, store.db, 4)
}

func TestSQLiteOperationalExpiryReadFailuresAreReported(t *testing.T) {
	ctx := context.Background()
	keys := fixtureReplayKeys(t, 92)
	filter := operationalExpiryKeyFilter{usable: true, keys: keys}
	t.Run("closed store", func(t *testing.T) {
		store := mustOpenSQLiteClaimStore(t, sqliteTestPath(t, "state", "expiry-closed.sqlite3"))
		if err := store.close(); err != nil {
			t.Fatal(err)
		}
		usable, err := store.operationalExpiryKeysUsable(ctx, keys)
		t.Logf("closed expiry key error: %v", err)
		if usable || !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("closed expiry key check: usable=%t error=%v", usable, err)
		}
		count, err := store.operationalExpiryUnverifiable(ctx, time.Now(), filter)
		t.Logf("closed expiry count error: %v", err)
		if count != 0 || !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("closed expiry count: count=%d error=%v", count, err)
		}
		page, err := store.operationalExpiryCandidates(ctx, time.Now(), operationalExpiryPosition{}, filter, 8)
		t.Logf("closed expiry candidates error: %v", err)
		if page != nil || !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("closed expiry candidates: page=%d error=%v", len(page), err)
		}
	})
	t.Run("unreadable claim table", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "expiry-missing-table.sqlite3")
		db := mustRawSQLiteDB(t, path)
		defer db.Close()
		store := &sqliteClaimStore{db: db, path: path}
		count, err := store.operationalExpiryUnverifiable(ctx, time.Now(), filter)
		t.Logf("unreadable expiry count error: %v", err)
		if count != 0 || !errors.Is(err, errClaimStoreInternal) {
			t.Fatalf("unreadable expiry count: count=%d error=%v", count, err)
		}
	})
}
