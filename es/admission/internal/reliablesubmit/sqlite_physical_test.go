package reliablesubmit

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSQLiteClaimStorePathAndPermissionPosture(t *testing.T) {
	t.Run("reject symlink parent", func(t *testing.T) {
		root := t.TempDir()
		realParent := filepath.Join(root, "real")
		if err := os.Mkdir(realParent, 0o700); err != nil {
			t.Fatalf("mkdir real parent: %v", err)
		}
		linkParent := filepath.Join(root, "link")
		if err := os.Symlink(realParent, linkParent); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: filepath.Join(linkParent, "reliable-submit.sqlite3")})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("symlink parent error = %v", err)
		}
	})

	t.Run("reject symlink db path", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target.sqlite3")
		link := filepath.Join(root, "link.sqlite3")
		if err := os.WriteFile(target, []byte("not used"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: link})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("symlink db error = %v", err)
		}
	})

	t.Run("reject hardlinked db path", func(t *testing.T) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatalf("canonicalize temp dir: %v", err)
		}
		path := filepath.Join(root, "state", "reliable-submit.sqlite3")
		store := mustOpenSQLiteClaimStore(t, path)
		if err := store.close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		link := filepath.Join(root, "linked.sqlite3")
		if err := os.Link(path, link); err != nil {
			t.Skipf("hardlink unsupported: %v", err)
		}
		_, err = openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("hardlink error = %v", err)
		}
	})

	t.Run("reject staging results overlap by supplied contract roots", func(t *testing.T) {
		root := t.TempDir()
		staging := filepath.Join(root, "stage")
		results := filepath.Join(root, "results")
		path := filepath.Join(staging, "reliable-submit.sqlite3")
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{
			path:            path,
			disallowedRoots: []string{staging, results},
		})
		if !errors.Is(err, errClaimStoreUnsupported) {
			t.Fatalf("overlap error = %v", err)
		}
	})

	t.Run("restrictive directory database and sidecar modes", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
		store := mustOpenSQLiteClaimStore(t, path)
		defer store.close()
		record, descriptor := syntheticReplayRecordFixture(t)
		registerSyntheticRecordKeys(t, store, descriptor)
		result, err := store.establishClaim(context.Background(), establishClaimCommand{record: record})
		if err != nil || !result.created {
			t.Fatalf("establish synthetic claim: %v", err)
		}
		checkModeExactly(t, filepath.Dir(path), 0o700)
		checkModeExactly(t, path, 0o600)
		checkExistingSidecarMode(t, path+"-journal", 0o600)
	})
}

func TestSQLiteClaimStoreMalformedAndInvalidCodecFailClosed(t *testing.T) {
	t.Run("not a database", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "not-a-db.sqlite3")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte("not sqlite"), 0o600); err != nil {
			t.Fatalf("write not sqlite: %v", err)
		}
		_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: path})
		if !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("not-a-database error = %v", err)
		}
	})

	t.Run("invalid codec row", func(t *testing.T) {
		path := sqliteTestPath(t, "state", "invalid-codec.sqlite3")
		store := mustOpenSQLiteClaimStore(t, path)
		defer store.close()
		f := newDurableFixture(t)
		record := mustPrivateRecord(t, mustPrivatePendingBefore(t, f), f)
		args, err := sqliteRecordArgs(record)
		if err != nil {
			t.Fatalf("sqliteRecordArgs: %v", err)
		}
		args[len(args)-1] = int64(durableClaimCodecVersionOperational + 1)
		// Only the deliberate corruption seed bypasses the current insert guard.
		if _, err := store.db.Exec(`DROP TRIGGER reliable_submit_claims_guard_insert_v5`); err != nil {
			t.Fatalf("drop insert guard for corruption seed: %v", err)
		}
		if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=ON`); err != nil {
			t.Fatalf("ignore constraints: %v", err)
		}
		if _, err := store.db.Exec(sqliteInsertClaimSQL, args...); err != nil {
			t.Fatalf("insert invalid codec row: %v", err)
		}
		if _, err := store.db.Exec(`PRAGMA ignore_check_constraints=OFF`); err != nil {
			t.Fatalf("restore constraints: %v", err)
		}
		_, err = store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
		if !errors.Is(err, errClaimStoreCorrupt) {
			t.Fatalf("invalid codec load error = %v", err)
		}
	})
}

func TestSQLiteClaimStoreIntegrityCheckRejectsIndexMissingRow(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if got := f.establish(f.base); got != OperationalApplied {
		t.Fatalf("establish operational claim: %d", got)
	}
	if err := f.c.Close(); err != nil {
		t.Fatalf("close custody: %v", err)
	}
	damageOperationalActiveIndex(t, f.path)
	check, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatalf("open damaged database: %v", err)
	}
	defer check.Close()
	var quick, integrity string
	if err := check.QueryRow("PRAGMA quick_check").Scan(&quick); err != nil {
		t.Fatalf("quick_check damaged database: %v", err)
	}
	if quick != "ok" {
		t.Fatalf("quick_check = %q, want ok", quick)
	}
	if err := check.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatalf("integrity_check damaged database: %v", err)
	}
	if integrity == "ok" {
		t.Fatal("integrity_check accepted an index missing its table row")
	}
	t.Logf("damaged index: quick_check = %q, integrity_check = %q", quick, integrity)
	var rows int
	if err := check.QueryRow("SELECT count(*) FROM reliable_submit_claims").Scan(&rows); err != nil {
		t.Fatalf("count claim table rows: %v", err)
	}
	if rows != 1 {
		t.Fatalf("claim table rows = %d, want 1", rows)
	}
	store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: f.path})
	t.Logf("openSQLiteClaimStore refused the damaged index: %v", err)
	if store != nil || !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("openSQLiteClaimStore on missing index row: store=%v err=%v", store, err)
	}
	custody, err := OpenProvisionedOperationalCustody(ctx, f.root)
	t.Logf("OpenProvisionedOperationalCustody refused the damaged index: %v", err)
	if custody != nil || !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("OpenProvisionedOperationalCustody on missing index row: custody=%v err=%v", custody, err)
	}
}

func damageOperationalActiveIndex(t *testing.T, path string) {
	t.Helper()
	damageSQLiteIndexLeaf(t, path, "reliable_submit_operational_active_age")
}

func damageSQLiteIndexLeaf(t *testing.T, path, indexName string) {
	t.Helper()
	reader, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open database reader: %v", err)
	}
	var pageSize, rootPage int64
	if err := reader.QueryRow("PRAGMA page_size").Scan(&pageSize); err != nil {
		_ = reader.Close()
		t.Fatalf("read page size: %v", err)
	}
	if err := reader.QueryRow(`SELECT rootpage FROM sqlite_schema
		WHERE type='index' AND name=?`, indexName).Scan(&rootPage); err != nil {
		_ = reader.Close()
		t.Fatalf("read index %s root page: %v", indexName, err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close database reader: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read database file: %v", err)
	}
	offset := int(rootPage-1) * int(pageSize)
	if offset < 0 || offset+8 > len(raw) {
		t.Fatalf("index %s root page %d at %d is outside a %d-byte database", indexName, rootPage, offset, len(raw))
	}
	cells := binary.BigEndian.Uint16(raw[offset+3 : offset+5])
	if raw[offset] != 0x0a || cells == 0 {
		t.Fatalf("index %s root page = %#x with %d cells, want a leaf with at least 1 cell",
			indexName, raw[offset], cells)
	}
	// Empty the index leaf while leaving the table pages alone.
	raw[offset+3], raw[offset+4] = 0, 0
	raw[offset+5], raw[offset+6] = byte(pageSize>>8), byte(pageSize)
	raw[offset+7] = 0
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write database with missing index row: %v", err)
	}
}

func assertSQLiteIndexMissesRows(t *testing.T, path, tableName, indexName string) {
	t.Helper()
	check, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open damaged database: %v", err)
	}
	var tableRows int
	tableErr := check.QueryRow(`SELECT count(*) FROM ` + tableName + ` NOT INDEXED`).Scan(&tableRows)
	var integrity string
	integrityErr := check.QueryRow("PRAGMA integrity_check").Scan(&integrity)
	closeErr := check.Close()
	if tableErr != nil {
		t.Fatalf("count table rows: %v", tableErr)
	}
	if integrityErr != nil {
		t.Fatalf("integrity_check damaged database: %v", integrityErr)
	}
	if closeErr != nil {
		t.Fatalf("close damaged database: %v", closeErr)
	}
	if tableRows == 0 {
		t.Fatalf("table %s has no rows for index %s to miss", tableName, indexName)
	}
	if integrity == "ok" || !strings.Contains(integrity, indexName) {
		t.Fatalf("integrity_check = %q, want a missing-row report for index %s", integrity, indexName)
	}
}

func TestOperationalSQLiteOpenReportsDamagedIndex(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if got := f.establish(f.base); got != OperationalApplied {
		t.Fatalf("establish operational claim: %d", got)
	}
	if err := f.c.Close(); err != nil {
		t.Fatalf("close custody: %v", err)
	}
	accepted, err := openProvisionedOperationalSQLite(ctx, f.path)
	if err != nil || accepted == nil {
		t.Fatalf("openProvisionedOperationalSQLite before damage: store=%v err=%v", accepted != nil, err)
	}
	if err := accepted.close(); err != nil {
		t.Fatalf("close accepted operational store: %v", err)
	}
	damageOperationalActiveIndex(t, f.path)
	store, err := openProvisionedOperationalSQLite(ctx, f.path)
	t.Logf("openProvisionedOperationalSQLite refused the damaged index: %v", err)
	if store != nil || !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("openProvisionedOperationalSQLite on missing index row: store=%v err=%v", store != nil, err)
	}
}

func TestOperationalSQLiteOpenIntegrityCheckCannotRun(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if err := f.c.Close(); err != nil {
		t.Fatalf("close custody: %v", err)
	}
	for _, tc := range []struct {
		name     string
		checkErr error
	}{
		{"context ended", mapSQLiteError(context.Canceled)},
		{"io error", mapSQLiteError(errors.New("disk I/O error"))},
		{"malformed query", mapSQLiteError(errors.New("database disk image is malformed"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(context.Context, *sql.Conn) error { return tc.checkErr }
			store, err := openProvisionedOperationalSQLiteWithIntegrityCheck(ctx, f.path, check, nil)
			t.Logf("openProvisionedOperationalSQLite with %s check: store=%v err=%v", tc.name, store != nil, err)
			if store != nil || !errors.Is(err, errClaimStoreUnavailable) || errors.Is(err, errClaimStoreCorrupt) {
				t.Fatalf("openProvisionedOperationalSQLite with %s check: store=%v err=%v", tc.name, store != nil, err)
			}
		})
	}
	store, err := openProvisionedOperationalSQLite(ctx, f.path)
	if err != nil || store == nil {
		t.Fatalf("openProvisionedOperationalSQLite for live connection: store=%v err=%v", store != nil, err)
	}
	defer store.close()
	conn, err := store.checkedConn(ctx)
	if err != nil {
		t.Fatalf("checkedConn: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	checkErr := sqliteIntegrityCheck(canceled, conn)
	_ = conn.Close()
	t.Logf("sqliteIntegrityCheck with ended context returned %v", checkErr)
	var refusal sqliteIntegrityRefusal
	if checkErr == nil || errors.As(checkErr, &refusal) || errors.Is(checkErr, errClaimStoreCorrupt) {
		t.Fatalf("sqliteIntegrityCheck with ended context = %v, want a non-refusal error", checkErr)
	}
}

func TestOperationalSQLiteOpenRefusalRequiresSuccessfulClose(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if err := f.c.Close(); err != nil {
		t.Fatalf("close custody: %v", err)
	}
	check := func(context.Context, *sql.Conn) error { return sqliteIntegrityRefusal{} }
	closeConn := func(conn *sql.Conn) error {
		if err := conn.Close(); err != nil {
			return err
		}
		return errors.New("close failed")
	}
	store, err := openProvisionedOperationalSQLiteWithIntegrityCheck(ctx, f.path, check, closeConn)
	t.Logf("openProvisionedOperationalSQLite with failed close: store=%v err=%v", store != nil, err)
	if store != nil || !errors.Is(err, errClaimStoreUnavailable) || errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("openProvisionedOperationalSQLite with failed close: store=%v err=%v", store != nil, err)
	}
}

func TestSQLiteMigrationRecoveryRefusesDamagedIndex(t *testing.T) {
	ctx := context.Background()
	f := newOperationalStoreFixture(t, fixtureReplayRoot(t))
	if got := f.establish(f.base); got != OperationalApplied {
		t.Fatalf("establish operational claim: %d", got)
	}
	if err := f.c.Close(); err != nil {
		t.Fatalf("close custody: %v", err)
	}
	damageOperationalActiveIndex(t, f.path)
	store := openNonmigratingSQLiteFixture(t, f.path)
	store.migrationOpeningVersion = sqliteClaimStoreSchemaVersion
	err := store.verifyMigrationRecovery(ctx)
	closeErr := store.close()
	t.Logf("verifyMigrationRecovery refused the damaged index: %v", err)
	if err == nil || !errors.Is(err, errClaimStoreUnavailable) || errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("verifyMigrationRecovery on missing index row: err=%v", err)
	}
	if closeErr != nil {
		t.Fatalf("close recovery store: %v", closeErr)
	}
}

func TestSQLiteMigrationRecoveryOlderSchemaRefusesDamagedIndex(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage bool
		want   error
	}{
		{"DamagedIndex", true, errClaimStoreUnavailable},
		{"IntactControl", false, errClaimStoreMigrationRecoveredOld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := fixtureMigrationPath(t, "recovery-older")
			seedProgressMigrationV3(t, path)
			if tc.damage {
				damageSQLiteIndexLeaf(t, path, "reliable_submit_claims_envelope_ref_unique")
				assertSQLiteIndexMissesRows(t, path, "reliable_submit_claims",
					"reliable_submit_claims_envelope_ref_unique")
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			store := openNonmigratingSQLiteFixture(t, path)
			store.migrationOpeningVersion = 3
			got := store.verifyMigrationRecovery(ctx)
			closeErr := store.close()
			t.Logf("verifyMigrationRecovery on schema 3 damage=%t returned %v", tc.damage, got)
			if closeErr != nil {
				t.Fatalf("close recovery store: %v", closeErr)
			}
			if !errors.Is(got, tc.want) {
				t.Fatalf("verifyMigrationRecovery = %v, want %v", got, tc.want)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("verifyMigrationRecovery changed the database file")
			}
		})
	}
}

func TestSQLiteOpeningOlderSchemaRefusesDamagedIndex(t *testing.T) {
	ctx := context.Background()
	path := fixtureMigrationPath(t, "opening-older")
	seedProgressMigrationV3(t, path)
	damageSQLiteIndexLeaf(t, path, "sqlite_autoindex_reliable_submit_claims_1")
	assertSQLiteIndexMissesRows(t, path, "reliable_submit_claims",
		"sqlite_autoindex_reliable_submit_claims_1")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openSQLiteClaimStore(ctx, sqliteClaimStoreOptions{path: path})
	t.Logf("openSQLiteClaimStore on schema 3 damaged index: store=%v err=%v", store != nil, err)
	if store != nil {
		if closeErr := store.close(); closeErr != nil {
			t.Fatalf("close opened store: %v", closeErr)
		}
		t.Fatal("openSQLiteClaimStore accepted an older schema with a damaged index")
	}
	if !errors.Is(err, errClaimStoreCorrupt) {
		t.Fatalf("openSQLiteClaimStore on damaged older index = %v, want %v", err, errClaimStoreCorrupt)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("openSQLiteClaimStore changed the damaged older database file")
	}
}

func TestSQLiteClaimStoreTwoHandlesBusyTimeoutAndHelperProcessContention(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	first := mustOpenSQLiteClaimStore(t, path)
	defer first.close()
	second, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{
		path:        path,
		busyTimeout: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("open second handle: %v", err)
	}
	defer second.close()
	record, descriptor := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, first, descriptor)
	created, err := first.establishClaim(context.Background(), establishClaimCommand{record: record})
	if err != nil || !created.created {
		t.Fatalf("establish visible synthetic claim: %v", err)
	}
	loaded, err := second.loadClaim(context.Background(), loadClaimQuery{claim: record.claim})
	if err != nil {
		t.Fatalf("second handle load: %v", err)
	}
	if !loaded.equal(created.record) {
		t.Fatalf("second handle loaded different record")
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestSQLiteClaimStoreLockHelperProcess", "--")
	cmd.Env = append(os.Environ(),
		"RELIABLE_SUBMIT_SQLITE_LOCK_HELPER=1",
		"RELIABLE_SUBMIT_SQLITE_LOCK_PATH="+path,
	)
	// The helper holds the write lock until this pipe closes. The lock cannot
	// end on its own, so the contended write below meets it however slowly
	// this process gets there.
	release, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("helper stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("helper stdout: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	helperReaped := false
	defer func() {
		if !helperReaped {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || scanner.Text() != "locked" {
		t.Fatalf("helper did not report lock; text=%q err=%v", scanner.Text(), scanner.Err())
	}
	otherCaller := mustPrivateCallerRef(t, bytes.Repeat([]byte{0x33}, 32))
	otherClaim := mustPrivateClaimID(t, otherCaller, record.claim.submitKey)
	otherDescriptor := descriptor
	otherDescriptor.ref = "objects/v1/" + strings.Repeat("b", 64)
	other, err := newReplayDurableClaimRecord(otherClaim, record.plan, otherDescriptor, record.createdAt)
	if err != nil {
		t.Fatalf("construct unrelated synthetic claim: %v", err)
	}
	_, err = second.establishClaim(context.Background(), establishClaimCommand{record: other})
	if !errors.Is(err, errClaimStoreBusy) {
		t.Fatalf("busy contention error = %v", err)
	}
	if err := release.Close(); err != nil {
		t.Fatalf("release helper lock: %v", err)
	}
	helperReaped = true
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper wait: %v", err)
	}
}

func TestSQLiteClaimStoreLockHelperProcess(t *testing.T) {
	if os.Getenv("RELIABLE_SUBMIT_SQLITE_LOCK_HELPER") != "1" {
		t.Skip("helper process only")
	}
	path := os.Getenv("RELIABLE_SUBMIT_SQLITE_LOCK_PATH")
	db, err := sql.Open("sqlite", sqliteClaimStoreDSN(path, sqliteDefaultBusyTimeoutMS))
	if err != nil {
		t.Fatalf("open helper db: %v", err)
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("helper conn: %v", err)
	}
	defer conn.Close()
	if err := beginImmediate(context.Background(), conn); err != nil {
		t.Fatalf("helper begin immediate: %v", err)
	}
	fmt.Println("locked")
	// Hold the lock until the parent closes its end of the pipe. It does so
	// after its contended write was refused, and also by exiting.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatalf("helper wait for release: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("helper rollback: %v", err)
	}
}

func TestSQLiteClaimStoreRollbackLeavesNoPartialMutation(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	record, descriptor := syntheticReplayRecordFixture(t)
	registerSyntheticRecordKeys(t, store, descriptor)
	args, err := sqliteRecordArgs(record)
	if err != nil {
		t.Fatalf("sqliteRecordArgs: %v", err)
	}
	conn, err := store.db.Conn(context.Background())
	if err != nil {
		t.Fatalf("conn: %v", err)
	}
	defer conn.Close()
	if err := beginImmediate(context.Background(), conn); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), sqliteInsertReplayClaimSQL, args...); err != nil {
		t.Fatalf("insert in tx: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	_, err = store.loadClaim(context.Background(), loadClaimQuery{claim: record.claim})
	if !errors.Is(err, errClaimStoreNotFound) {
		t.Fatalf("load after rollback error = %v", err)
	}
}

func TestSQLiteRollbackJournalObservation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("journal file observation is platform-specific")
	}
	path := sqliteTestPath(t, "rollback.sqlite3")
	db := mustRawSQLiteDB(t, path)
	defer db.Close()
	if _, err := db.Exec(`PRAGMA journal_mode=DELETE`); err != nil {
		t.Fatalf("set delete journal: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("conn: %v", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), `INSERT INTO t(value) VALUES ('held')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := os.Lstat(path + "-journal"); err != nil {
		_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		t.Fatalf("rollback journal not observed: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), `ROLLBACK`); err != nil {
		t.Fatalf("rollback: %v", err)
	}
}

func checkModeExactly(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", filepath.Base(path), err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", filepath.Base(path), got, want)
	}
}

func checkExistingSidecarMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected SQLite sidecar %s to exist", filepath.Base(path))
	}
	if err != nil {
		t.Fatalf("stat sidecar: %v", err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", filepath.Base(path), got, want)
	}
}

func TestSQLitePhysicalErrorsDoNotExposePrivateValues(t *testing.T) {
	path := sqliteTestPath(t, "state", "reliable-submit.sqlite3")
	store := mustOpenSQLiteClaimStore(t, path)
	defer store.close()
	f := newDurableFixture(t)
	_, err := store.loadClaim(context.Background(), loadClaimQuery{claim: f.claim})
	if err == nil {
		t.Fatalf("expected missing claim error")
	}
	for _, forbidden := range []string{"private-caller-reference", "private-submit-key-reference", path} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("error leaked private value %q: %v", forbidden, err)
		}
	}
}

func TestSQLiteFilesystemErrorsDoNotExposePrivatePaths(t *testing.T) {
	root := t.TempDir()
	sentinel := "private-path-sentinel"
	privatePath := filepath.Join(root, sentinel, "reliable-submit.sqlite3")

	_, err := openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{
		path:            privatePath,
		disallowedRoots: []string{filepath.Dir(privatePath)},
	})
	assertStoreErrorPrivatePathSafe(t, err, errClaimStoreUnsupported, root, sentinel, privatePath)

	parentFile := filepath.Join(root, sentinel+"-parent-file")
	if err := os.WriteFile(parentFile, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write parent file: %v", err)
	}
	fileChildPath := filepath.Join(parentFile, "reliable-submit.sqlite3")
	_, err = openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: fileChildPath})
	assertStoreErrorPrivatePathSafe(t, err, errClaimStoreUnavailable, root, sentinel, fileChildPath)

	realParent := filepath.Join(root, sentinel+"-real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatalf("mkdir real parent: %v", err)
	}
	linkParent := filepath.Join(root, sentinel+"-link")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	linkPath := filepath.Join(linkParent, "reliable-submit.sqlite3")
	_, err = openSQLiteClaimStore(context.Background(), sqliteClaimStoreOptions{path: linkPath})
	assertStoreErrorPrivatePathSafe(t, err, errClaimStoreUnsupported, root, sentinel, linkPath)

	blocked := filepath.Join(root, sentinel+"-blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatalf("mkdir blocked: %v", err)
	}
	if err := os.Chmod(blocked, 0); err != nil {
		t.Fatalf("chmod blocked: %v", err)
	}
	defer os.Chmod(blocked, 0o700)
	chmodPath := filepath.Join(blocked, "reliable-submit.sqlite3")
	err = chmodSQLiteStoreFiles(chmodPath)
	if err != nil {
		assertStoreErrorPrivatePathSafe(t, err, errClaimStoreUnavailable, root, sentinel, chmodPath)
	}
}

func assertStoreErrorPrivatePathSafe(t *testing.T, err error, want error, forbidden ...string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("store error = %v, want %v", err, want)
	}
	for _, rendered := range []string{err.Error(), fmt.Sprint(err), fmt.Sprintf("%+v", err)} {
		for _, private := range forbidden {
			if private != "" && strings.Contains(rendered, private) {
				t.Fatalf("store error leaked private path %q through %q", private, rendered)
			}
		}
	}
	for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(cause) {
		for _, private := range forbidden {
			if private != "" && strings.Contains(cause.Error(), private) {
				t.Fatalf("store error unwrap leaked private path %q through %q", private, cause.Error())
			}
		}
	}
}
