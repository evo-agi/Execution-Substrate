package controlstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/controlstate/controlstatetest"
)

// Databases of an older format are those of an ES from before the owner's
// policy, which is still installed or can come back. So ES changes their
// format only in a write that stores something about that policy.

// formatThree makes a database of format 3, as ES made it before the owner's
// policy: the database of formatTwo with the admit of one run and its record.
func formatThree(t *testing.T) string {
	t.Helper()
	requireSchemaKept(t, 3, "472eecf34a7a922bb6cf6cc43d75b531ce4725acafb2b5adb40acb410ea2f3d3")
	dir := newFolder(t)
	controlstatetest.Write(t, filepath.Join(dir, FileName), 3)
	return dir
}

// runOfFormatThree is the run record that formatThree holds.
const runOfFormatThree = "run-0000000000000001"

// requireRunKept says whether the database holds the run of formatThree as an
// older ES stored it, or no run when it comes from an older format.
func requireRunKept(t *testing.T, store Database, format int64) {
	t.Helper()
	if format < runRecordFormat {
		if record, err := store.Run(context.Background(), runOfFormatThree); !errors.Is(err, ErrNoRunRecord) {
			t.Fatalf("a database from before the run records holds the run %+v (%v)", record, err)
		}
		return
	}
	admit := decisionsOf(t, store, 1)[0]
	requireSameRunRecord(t, runRecordOf(t, store, runOfFormatThree), RunRecord{
		RunOpening: runOpening(admitted(runOfFormatThree)),
		Decision:   RunDecision{Epoch: 3, Sequence: admit.Sequence, Hash: admit.Hash},
		OpenedAt:   time.Date(2027, 1, 1, 17, 0, 0, 0, time.UTC),
		Handoff:    HandoffConfirmed,
		HandoffAt:  time.Date(2027, 1, 1, 17, 0, 1, 0, time.UTC),
	})
}

func databaseBytes(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// formatIn reads the format as an older ES does, and as the Remote Alpha
// deployment does: from the header of the file.
func formatIn(t *testing.T, dir string) int64 {
	t.Helper()
	return int64(binary.BigEndian.Uint32(databaseBytes(t, dir)[60:]))
}

// olderFormats are databases of each older format, with the record it holds.
var olderFormats = []struct {
	format  int64
	make    func(t *testing.T) string
	entries string
}{
	{1, formatOne, ""},
	{2, formatTwo, "1"},
	{3, formatThree, "1 2"},
}

func TestOnlyTheOwnerPolicyChangesAnOlderFormat(t *testing.T) {
	ctx := context.Background()
	for _, older := range olderFormats {
		t.Run(fmt.Sprint("format ", older.format), func(t *testing.T) {
			dir := older.make(t)
			before := databaseBytes(t, dir)
			store := openAt(t, dir)
			requireFormatOneKept(t, store)
			requirePolicies(t, store, 0)
			if floor := policyFloorOf(t, store); floor != (Floor{Revision: 1, Epoch: 3}) {
				t.Fatalf("a database without a policy has the policy floor %+v", floor)
			}
			entries := decisionsOf(t, store, 0)
			held, err := store.DecisionRange(ctx)
			if got := sequencesOf(entries); err != nil || got != older.entries || held.Count() != int64(len(entries)) {
				t.Fatalf("the record has the entries %q and the range %+v (%v), want %q", got, held, err, older.entries)
			}
			requireRunKept(t, store, older.format)
			// ES writes no entry and no run before it has a policy, and an older
			// ES would take an entry of this one for damage.
			want := fmt.Sprintf("in format 4, and it has format %d", older.format)
			if _, _, err := store.AppendDecision(ctx, refused("early")); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), want) {
				t.Fatalf("append: %v", err)
			}
			early := admitted("run-0000000000000002")
			if _, _, err := store.AdmitRun(ctx, early, runOpening(early)); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), want) {
				t.Fatalf("admit a run: %v", err)
			}
			if err := store.SetHandoff(ctx, runOfFormatThree, HandoffConfirmed); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), want) {
				t.Fatalf("store a handoff: %v", err)
			}
			if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), want) {
				t.Fatalf("check the record: %v", err)
			}
			for _, through := range []int64{0, 1} {
				if _, err := store.TrimDecisions(ctx, through, [32]byte{}); !errors.Is(err, ErrNotInRecord) {
					t.Fatalf("trim up to entry %d: %v", through, err)
				}
			}
			// A revision that is not stored leaves the format too.
			second, digest := policyRevision(2)
			if err := store.AddOwnerPolicy(ctx, second, digest); err == nil || errors.Is(err, ErrCommitUnknown) {
				t.Fatalf("revision 2 before revision 1: %v", err)
			}
			requirePolicies(t, store, 0)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(databaseBytes(t, dir), before) {
				t.Fatal("the database changed without an owner policy")
			}

			store = openAt(t, dir)
			addPolicy(t, store, 1)
			// The same store goes on in the new format.
			requirePolicies(t, store, 1)
			requireRunKept(t, store, older.format)
			appendTo(t, store, refused("after"))
			later := admitted("run-0000000000000002")
			admitRunTo(t, store, later, runOpening(later))
			if err := store.SetHandoff(ctx, later.Run.ID, HandoffNeverTaken); err != nil {
				t.Fatalf("store a handoff after the first policy: %v", err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if format := formatIn(t, dir); format != schemaVersion {
				t.Fatalf("the first policy left format %d", format)
			}
			store = openAt(t, dir)
			requireFormatOneKept(t, store)
			requirePolicies(t, store, 1)
			if floor := policyFloorOf(t, store); floor != (Floor{Value: 1, Digest: digestOfRevision(1), DigestKnown: true, Revision: 2, Epoch: 3}) {
				t.Fatalf("the first policy left the floor %+v", floor)
			}
			// The record goes on from the entries it held, in the version ES
			// writes now.
			requireRunKept(t, store, older.format)
			if record := runRecordOf(t, store, later.Run.ID); record.Handoff != HandoffNeverTaken || record.Decision.Sequence != int64(len(entries)+2) {
				t.Fatalf("the first run after the policy has the record %+v", record)
			}
			after := decisionsOf(t, store, 0)
			if len(after) != len(entries)+2 {
				t.Fatalf("the record holds %+v", after)
			}
			for i, entry := range entries {
				if !bytes.Equal(after[i].Entry, entry.Entry) {
					t.Fatalf("entry %d changed to %s", i+1, after[i].Entry)
				}
			}
			next, previous := after[len(entries)], [32]byte{}
			if len(entries) > 0 {
				previous = entries[len(entries)-1].Hash
			}
			if !strings.Contains(string(next.Entry), fmt.Sprintf(`"version":"v2"},"sequence":%d,"previous":"%s"`, len(entries)+1, DigestText(previous))) {
				t.Fatalf("the record goes on with %s", next.Entry)
			}
		})
	}
}

func digestOfRevision(revision int64) [32]byte {
	_, digest := policyRevision(revision)
	return digest
}

// The owner can trim the record of an ES from before the owner policy.
func TestATrimKeepsAnOlderFormat(t *testing.T) {
	ctx := context.Background()
	trimFirst := func(t *testing.T, dir string, format int64) Database {
		store := openAt(t, dir)
		first := decisionsOf(t, store, 0)[0]
		if left, err := store.TrimDecisions(ctx, 1, first.Hash); err != nil || left != (DecisionRange{First: 2, Last: 2}) {
			t.Fatalf("trim: %+v %v", left, err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if got := formatIn(t, dir); got != format {
			t.Fatalf("a trim left format %d", got)
		}
		store = openAt(t, dir)
		if got := sequencesOf(decisionsOf(t, store, 0)); got != "2" {
			t.Fatalf("a trim left the entries %q", got)
		}
		return store
	}
	trimmed := trimFirst(t, formatThree(t), 3)
	if runs := trimmed.(*sqliteStore).runs; len(runs) != 1 {
		t.Fatalf("a trim left the runs %+v", runs)
	}

	dir := formatTwo(t)
	store := openAt(t, dir)
	first := decisionsOf(t, store, 0)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := encodeDecision(Installation{ID: [32]byte(bytes.Repeat([]byte{0x5a}, 32)), Epoch: 3}, 2, first[0].Hash, time.Now(), [16]byte{2}, refused("second"))
	if err != nil {
		t.Fatal(err)
	}
	second = bytes.Replace(second, []byte(`"version":"v2"`), []byte(`"version":"v1"`), 1)
	if err := rawExec(t, dir, fmt.Sprintf(`INSERT INTO es_decision (sequence, entry) VALUES (2, x'%x')`, second)); err != nil {
		t.Fatal(err)
	}
	trimFirst(t, dir, 2)
}

// A restore without a policy leaves the older ES a database it can start on.
// One that names a revision has to remember it, which takes the new format.
func TestARestoreChangesAnOlderFormatOnlyForAPolicy(t *testing.T) {
	ctx := context.Background()
	for _, older := range olderFormats {
		t.Run(fmt.Sprint("format ", older.format), func(t *testing.T) {
			dir := older.make(t)
			before, after, installation, err := Restore(ctx, dir, 50, 0, [32]byte{})
			if err != nil || before.OwnerPolicy != (Floor{Revision: 1, Epoch: 3}) || after.OwnerPolicy != (Floor{Revision: 1, Epoch: 4}) ||
				after.Trust != (Floor{Value: 50, Revision: 3, Epoch: 4}) || installation.Epoch != 4 {
				t.Fatalf("restore without a policy: %+v %+v %+v %v", before, after, installation, err)
			}
			if format := formatIn(t, dir); format != older.format {
				t.Fatalf("a restore without a policy left format %d", format)
			}
			digest := digestOfRevision(2)
			before, after, installation, err = Restore(ctx, dir, 50, 2, digest)
			if err != nil || before.OwnerPolicy != (Floor{Revision: 1, Epoch: 4}) ||
				after.OwnerPolicy != (Floor{Value: 2, Digest: digest, DigestKnown: true, Revision: 2, Epoch: 5}) ||
				after.Trust != (Floor{Value: 50, Revision: 4, Epoch: 5}) || installation.Epoch != 5 {
				t.Fatalf("restore with a policy: %+v %+v %+v %v", before, after, installation, err)
			}
			if format := formatIn(t, dir); format != schemaVersion {
				t.Fatalf("a restore with a policy left format %d", format)
			}
			store := openAt(t, dir)
			requirePolicies(t, store, 0)
			if got := sequencesOf(decisionsOf(t, store, 0)); got != older.entries {
				t.Fatalf("a restore left the entries %q", got)
			}
			requireRunKept(t, store, older.format)
		})
	}
}

// A first policy that the disk has no room for leaves the older format, and so
// does a restore that names one. Neither says that it is done: ES would then
// not know which revision the owner has reached.
func TestAPolicyWithNoRoomLeavesTheOlderFormat(t *testing.T) {
	ctx := context.Background()
	first, digest := policyRevision(1)
	for name, change := range map[string]func(store *sqliteStore) error{
		"first policy": func(store *sqliteStore) error { return store.AddOwnerPolicy(ctx, first, digest) },
		"restore": func(store *sqliteStore) error {
			return store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error { return restoreIn(ctx, tx, 50, 1, digest) })
		},
	} {
		for _, older := range olderFormats {
			t.Run(fmt.Sprint(name, ", format ", older.format), func(t *testing.T) {
				dir := older.make(t)
				before := databaseBytes(t, dir)
				store := openAt(t, dir).(*sqliteStore)
				// SQLite answers "database or disk is full" at the size the file has.
				if _, err := store.conn.ExecContext(ctx, "PRAGMA max_page_count = 1"); err != nil {
					t.Fatal(err)
				}
				if err := change(store); err == nil || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrCommitUnknown) {
					t.Fatalf("with no room: %v", err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(databaseBytes(t, dir), before) {
					t.Fatal("the database changed")
				}
			})
		}
	}
}

// A first policy that fails at any one of its statements leaves the older
// format, whole.
func TestAPolicyThatFailsAtAnyStatementLeavesTheOlderFormat(t *testing.T) {
	ctx := context.Background()
	first, digest := policyRevision(1)
	for _, older := range olderFormats {
		var steps []string
		for format := older.format; format < schemaVersion; format++ {
			steps = append(append(steps, upgradeOf(format)...), fmt.Sprintf("PRAGMA user_version = %d", format+1))
		}
		for i, step := range append(steps, addOwnerPolicySQL, raiseOwnerPolicySQL) {
			name, _, _ := strings.Cut(step, "\n")
			t.Run(fmt.Sprintf("format %d, statement %d: %s", older.format, i+1, name), func(t *testing.T) {
				dir := older.make(t)
				before := databaseBytes(t, dir)
				store, fail := failingStoreAt(t, dir)
				fail.statement, fail.statementErr = step, errors.New("the statement failed for the test")
				if err := store.AddOwnerPolicy(ctx, first, digest); err == nil || errors.Is(err, ErrCommitUnknown) || !strings.Contains(err.Error(), "failed for the test") {
					t.Fatalf("a policy whose statement fails: %v", err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(databaseBytes(t, dir), before) {
					t.Fatal("the database changed")
				}
			})
		}
	}
}

// ES killed at a random moment while it stores the first policy leaves the
// older format without a policy, or the new one with it, and nothing between.
func TestAFirstPolicyKilledAtAnyMomentIsStoredWholeOrNotAtAll(t *testing.T) {
	rng := rand.New(rand.NewSource(7002))
	seen := map[int64]int{}
	for round := range 20 {
		dir := formatOne(t)
		running := startChild(t, "policy", dir)
		time.Sleep(time.Duration(rng.Intn(6_000)) * time.Microsecond)
		stored, lines := running.kill(t)
		store := openAt(t, dir)
		requireFormatOneKept(t, store)
		format, err := loadFormat(context.Background(), store.(*sqliteStore).conn)
		if err != nil {
			t.Fatal(err)
		}
		seen[format]++
		switch {
		case format == 1 && stored < 1:
			requirePolicies(t, store, 0)
			addPolicy(t, store, 1)
		case format == schemaVersion:
			requirePolicies(t, store, 1)
		default:
			t.Fatalf("round %d: the child left format %d after %v", round, format, lines)
		}
		appendTo(t, store, refused("first"))
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("formats that a killed install left: %v", seen)
}
