package controlstate

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// failDecisionRules picks queries a test connection fails at, once the
// store has been opened and verified.
type failDecisionRules struct {
	failQuery string
	scanQuery string
	enabled   bool
}

// failDecisionRulesDriver opens a record over a connection whose queries can
// fail at the steps a trim and a read take.
type failDecisionRulesDriver struct {
	path     string
	failures *failDecisionRules
}

func (d failDecisionRulesDriver) Connect(context.Context) (driver.Conn, error) {
	conn, err := d.Driver().Open(dsn(d.path))
	if err != nil {
		return nil, err
	}
	return &failDecisionRulesConn{Conn: conn, failures: d.failures}, nil
}

func (d failDecisionRulesDriver) Driver() driver.Driver { return &sqlite.Driver{} }

type badDecisionRulesValue struct{}

type failDecisionRulesConn struct {
	driver.Conn
	failures *failDecisionRules
}

func (c *failDecisionRulesConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *failDecisionRulesConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.failures != nil && c.failures.enabled {
		if query == c.failures.failQuery {
			return nil, errors.New("decision rules query failed")
		}
	}
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	if c.failures != nil && c.failures.enabled {
		if query == c.failures.scanQuery {
			return &failDecisionRulesRows{Rows: rows, scanErr: true}, nil
		}
	}
	return rows, nil
}

func (c *failDecisionRulesConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, options)
}

type failDecisionRulesRows struct {
	driver.Rows
	scanErr  bool
	nextDone bool
}

func (r *failDecisionRulesRows) Next(dest []driver.Value) error {
	if r.scanErr {
		if r.nextDone {
			return io.EOF
		}
		r.nextDone = true
		if len(dest) == 1 {
			dest[0] = badDecisionRulesValue{}
		} else {
			dest[0] = "not a number"
			dest[1] = []byte("{}")
		}
		return nil
	}
	return r.Rows.Next(dest)
}

func openDecisionRulesFailingStore(t *testing.T, failures *failDecisionRules) *sqliteStore {
	t.Helper()
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	path := filepath.Join(dir, FileName)
	identity, err := pathIdentityOf(path)
	if err != nil {
		t.Fatal(err)
	}
	driver := failDecisionRulesDriver{path: path, failures: failures}
	db := sql.OpenDB(driver)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store := &sqliteStore{dir: dir, db: db, conn: conn, identity: identity, maxDecisions: MaxDecisions, maxDecisionsPerCaller: MaxDecisionsPerCaller, now: time.Now}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.verify(ctx, schemaVersion, schema); err != nil {
		t.Fatal(err)
	}
	failures.enabled = true
	return store
}

// The entry's time is read from the host clock as each entry is made, in UTC
// to the millisecond.
func TestDecisionRulesEntryTimeIsHostClockUTCToMillisecond(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	zone := time.FixedZone("five behind", -5*3600)
	times := []time.Time{
		time.Date(2026, 12, 24, 10, 4, 5, 6_999_999, zone),
		time.Date(2026, 12, 24, 10, 4, 5, 7_000_001, zone),
	}
	calls := 0
	store.now = func() time.Time {
		at := times[calls]
		calls++
		return at
	}
	first := appendTo(t, store, refused("first"))
	second := appendTo(t, store, refused("second"))
	if calls != 2 {
		t.Fatalf("the clock was read %d times, want 2", calls)
	}
	for index, want := range []string{"2026-12-24T15:04:05.006Z", "2026-12-24T15:04:05.007Z"} {
		var entry decisionEntry
		if err := json.Unmarshal([]StoredDecision{first, second}[index].Entry, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Time != want {
			t.Fatalf("entry %d has time %q, want %q", index+1, entry.Time, want)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

// Every entry carries 128 new random bits, written as 32 lowercase
// hexadecimal digits.
func TestDecisionRulesEntrySaltUsesAllBitsForEachEntry(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	const entries = 4
	content := make([]byte, 16*entries)
	for i := range content {
		content[i] = byte(i + 1)
	}
	previous := cryptorand.Reader
	cryptorand.Reader = bytes.NewReader(content)
	defer func() { cryptorand.Reader = previous }()
	salts := make([]string, 0, entries)
	for index := range entries {
		stored := appendTo(t, store, refused("code"))
		var entry decisionEntry
		if err := json.Unmarshal(stored.Entry, &entry); err != nil {
			t.Fatal(err)
		}
		want := hex.EncodeToString(content[index*16 : (index+1)*16])
		if entry.Salt != want {
			t.Fatalf("entry %d has the salt %q, want the 32 hexadecimal digits %s", index+1, entry.Salt, want)
		}
		for _, earlier := range salts {
			if entry.Salt == earlier {
				t.Fatalf("two entries have the salt %q", entry.Salt)
			}
		}
		salts = append(salts, entry.Salt)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

// The oldest entry in the record names an epoch of at least one, even when
// the installation has been restored to a higher epoch.
func TestDecisionRulesFirstEntryEpochZeroIsRefused(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	first := appendTo(t, store, refused("before"))
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(first.Entry), `"epoch":1`, `"epoch":0`, 1)
	if changed == string(first.Entry) {
		t.Fatal("control: the entry has no epoch")
	}
	withoutTriggers(t, dir, `UPDATE es_decision SET entry = ? WHERE sequence = 1`, []byte(changed))
	opened, err := Open(ctx, dir)
	if err == nil {
		_ = opened.Close()
		t.Fatal("open accepted a first entry of epoch zero")
	}
	if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "names an epoch out of order") {
		t.Fatalf("open: %v, want ErrCorrupt saying the epoch is out of order", err)
	}
}

// A trim whose counting of removed entries fails removes nothing, and the
// error is reported.
func TestDecisionRulesTrimCountQueryFailureRemovesNothing(t *testing.T) {
	ctx := context.Background()
	store := openDecisionRulesFailingStore(t, &failDecisionRules{failQuery: oldDecisionsSQL})
	first := appendTo(t, store, of("spiffe://example.org/agent/a", refused("code")))
	appendTo(t, store, of("spiffe://example.org/agent/a", refused("code")))
	held, err := store.TrimDecisions(ctx, 1, first.Hash)
	if err == nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("trim with a failed count returned %+v, %v", held, err)
	}
	if held != (DecisionRange{}) {
		t.Fatalf("failed trim returned the range %+v", held)
	}
	if after, err := store.DecisionRange(ctx); err != nil || after.Count() != 2 {
		t.Fatalf("record after failed trim holds %+v (%v), want 2 entries", after, err)
	}
	if got := sequencesOf(decisionsOf(t, store, 0)); got != "1 2" {
		t.Fatalf("record after failed trim holds %q", got)
	}
}

// A trim whose reading of a removed entry fails removes nothing, and the
// error is reported.
func TestDecisionRulesTrimCountScanFailureRemovesNothing(t *testing.T) {
	ctx := context.Background()
	store := openDecisionRulesFailingStore(t, &failDecisionRules{scanQuery: oldDecisionsSQL})
	first := appendTo(t, store, of("spiffe://example.org/agent/a", refused("code")))
	appendTo(t, store, of("spiffe://example.org/agent/a", refused("code")))
	held, err := store.TrimDecisions(ctx, 1, first.Hash)
	if err == nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("trim with a failed scan returned %+v, %v", held, err)
	}
	if held != (DecisionRange{}) {
		t.Fatalf("failed trim returned the range %+v", held)
	}
	if after, err := store.DecisionRange(ctx); err != nil || after.Count() != 2 {
		t.Fatalf("record after failed trim holds %+v (%v), want 2 entries", after, err)
	}
	if got := sequencesOf(decisionsOf(t, store, 0)); got != "1 2" {
		t.Fatalf("record after failed trim holds %q", got)
	}
}

// A read reports a failure to scan an entry rather than passing it off as a
// damaged record or no record at all.
func TestDecisionRulesReadReportsRowsScanFailure(t *testing.T) {
	ctx := context.Background()
	store := openDecisionRulesFailingStore(t, &failDecisionRules{scanQuery: listDecisionsSQL})
	appendTo(t, store, refused("code"))
	err := store.Decisions(ctx, 0, func(StoredDecision) error { return nil })
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("read of a record whose rows fail to scan: %v, want ErrUnavailable", err)
	}
}
