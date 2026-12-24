package controlstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/ownerpolicy"
)

func policyRevision(revision int64) (OwnerPolicyRevision, [32]byte) {
	return OwnerPolicyRevision{
		Revision:   revision,
		Document:   fmt.Appendf(nil, "document %d", revision),
		Signatures: fmt.Appendf(nil, "signatures %d", revision),
	}, [32]byte{byte(revision)}
}

func addPolicy(t *testing.T, store OwnerPolicies, revision int64) {
	t.Helper()
	next, digest := policyRevision(revision)
	if err := store.AddOwnerPolicy(context.Background(), next, digest); err != nil {
		t.Fatalf("add revision %d: %v", revision, err)
	}
}

func requirePolicies(t *testing.T, store OwnerPolicies, newest int64) {
	t.Helper()
	next := int64(1)
	if err := store.OwnerPolicyRevisions(context.Background(), func(stored OwnerPolicyRevision) error {
		want, _ := policyRevision(next)
		if stored.Revision != want.Revision || !bytes.Equal(stored.Document, want.Document) || !bytes.Equal(stored.Signatures, want.Signatures) {
			t.Fatalf("stored revision %+v, want %+v", stored, want)
		}
		next++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if next-1 != newest {
		t.Fatalf("the database holds %d revisions, want %d", next-1, newest)
	}
}

func policyFloorOf(t *testing.T, store Database) Floor {
	t.Helper()
	floor, err := store.Floor(context.Background(), FloorOwnerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	return floor
}

// A database starts without a policy. Each revision is stored once, after the
// newest one, together with its floor, and stays across a reopen.
func TestOwnerPolicyRevisionsAreOnlyAddedInOrder(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 7)
	store := openAt(t, dir)
	requirePolicies(t, store, 0)
	if floor := policyFloorOf(t, store); floor != (Floor{Revision: 1, Epoch: 1}) {
		t.Fatalf("a new installation has the policy floor %+v", floor)
	}
	trust := floorOf(t, store)

	refusedAdd := func(revision int64) {
		t.Helper()
		before := policyFloorOf(t, store)
		next, digest := policyRevision(revision)
		if err := store.AddOwnerPolicy(ctx, next, digest); err == nil || errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("revision %d was accepted out of order (%v)", revision, err)
		}
		if after := policyFloorOf(t, store); after != before {
			t.Fatalf("a refused revision moved the floor from %+v to %+v", before, after)
		}
	}
	refusedAdd(0)
	refusedAdd(2)
	addPolicy(t, store, 1)
	refusedAdd(1)
	refusedAdd(3)
	addPolicy(t, store, 2)
	if floor := policyFloorOf(t, store); floor != (Floor{Value: 2, Digest: [32]byte{2}, DigestKnown: true, Revision: 3, Epoch: 1}) {
		t.Fatalf("after revision 2 the floor is %+v", floor)
	}
	if floor := floorOf(t, store); floor != trust {
		t.Fatalf("a revision of the policy moved the trust floor from %+v to %+v", trust, floor)
	}
	requirePolicies(t, store, 2)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	next, digest := policyRevision(3)
	if err := store.AddOwnerPolicy(ctx, next, digest); !errors.Is(err, ErrClosed) {
		t.Fatalf("a closed database: %v", err)
	}
	if err := store.OwnerPolicyRevisions(ctx, func(OwnerPolicyRevision) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("a closed database: %v", err)
	}
	store = openAt(t, dir)
	requirePolicies(t, store, 2)
	stop := errors.New("stop")
	if err := store.OwnerPolicyRevisions(ctx, func(OwnerPolicyRevision) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("the visitor's error: %v", err)
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.OwnerPolicyRevisions(ended, func(OwnerPolicyRevision) error { return nil }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a read whose context has ended: %v", err)
	}
	if err := store.AddOwnerPolicy(ended, next, digest); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a revision whose context has ended: %v", err)
	}
	requirePolicies(t, store, 2)
	addPolicy(t, store, 3)
}

// No statement changes, replaces or removes a stored revision.
func TestTheDatabaseKeepsEveryOwnerPolicyRevision(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	addPolicy(t, store, 1)
	addPolicy(t, store, 2)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]string{
		"a changed document":   `UPDATE es_owner_policy SET document = x'00' WHERE revision = 2`,
		"changed signatures":   `UPDATE es_owner_policy SET signatures = x'00' WHERE revision = 1`,
		"a replaced revision":  `INSERT OR REPLACE INTO es_owner_policy (revision, document, signatures) VALUES (2, x'00', x'00')`,
		"a removed revision":   `DELETE FROM es_owner_policy WHERE revision = 2`,
		"a revision too far":   `INSERT INTO es_owner_policy (revision, document, signatures) VALUES (4, x'00', x'00')`,
		"an empty document":    `INSERT INTO es_owner_policy (revision, document, signatures) VALUES (3, x'', x'00')`,
		"empty signatures":     `INSERT INTO es_owner_policy (revision, document, signatures) VALUES (3, x'00', x'')`,
		"a document over size": fmt.Sprintf(`INSERT INTO es_owner_policy (revision, document, signatures) VALUES (3, zeroblob(%d), x'00')`, ownerpolicy.MaxDocumentBytes+1),
		"signatures over size": fmt.Sprintf(`INSERT INTO es_owner_policy (revision, document, signatures) VALUES (3, x'00', zeroblob(%d))`, ownerpolicy.MaxSignaturesBytes+1),
		"a lower floor":        `UPDATE es_floor SET value = 1, revision = revision + 1 WHERE name = 'owner_policy_revision'`,
		"a removed floor":      `DELETE FROM es_floor WHERE name = 'owner_policy_revision'`,
	} {
		if err := rawExec(t, dir, statement); err == nil {
			t.Fatalf("the database accepted %s", name)
		}
	}
	// The largest document and signatures that ownerpolicy makes do fit.
	if err := rawExec(t, dir, fmt.Sprintf(`INSERT INTO es_owner_policy (revision, document, signatures) VALUES (3, zeroblob(%d), zeroblob(%d))`,
		ownerpolicy.MaxDocumentBytes, ownerpolicy.MaxSignaturesBytes)); err != nil {
		t.Fatal(err)
	}
}

// A missing revision, which only an edit of the file outside this package can
// leave, is damage.
func TestAMissingOwnerPolicyRevisionIsDamage(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	addPolicy(t, store, 1)
	addPolicy(t, store, 2)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	var whole string
	for _, object := range ownerPolicySchema {
		if object.name == "es_owner_policy_whole" {
			whole = object.sql
		}
	}
	if err := rawExec(t, dir, `DROP TRIGGER es_owner_policy_whole; DELETE FROM es_owner_policy WHERE revision = 1; `+whole); err != nil {
		t.Fatal(err)
	}
	store = openAt(t, dir)
	if err := store.OwnerPolicyRevisions(context.Background(), func(OwnerPolicyRevision) error { return nil }); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "revision 1 ") {
		t.Fatalf("a missing revision: %v", err)
	}
}

// A read of the revisions that breaks off is an error. It never looks like a
// policy with fewer revisions.
func TestAReadOfTheOwnerPolicyThatBreaksOffIsAnError(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	addPolicy(t, store, 1)
	addPolicy(t, store, 2)
	// SQLite cannot evaluate abs of the lowest integer.
	if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_owner_policy RENAME TO kept;
CREATE VIEW es_owner_policy AS SELECT revision, document, CASE revision WHEN 2 THEN abs(-9223372036854775807 - 1) ELSE signatures END AS signatures FROM kept`); err != nil {
		t.Fatal(err)
	}
	read := 0
	err := store.OwnerPolicyRevisions(ctx, func(OwnerPolicyRevision) error { read++; return nil })
	if read != 1 || err == nil {
		t.Fatalf("read %d revisions of two, the second one unreadable: %v", read, err)
	}
}

// Restore raises the policy floor to the revision proven outside the restored
// state, with its digest. The revisions are then added again up to it, and the
// floor stands still until they pass it.
func TestRestoreSetsTheOwnerPolicyFloor(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	addPolicy(t, store, 1)
	addPolicy(t, store, 2)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	first, _ := policyRevision(1)
	digestOfFirst := ownerpolicy.Digest(first.Document)
	held := Floor{Value: 2, Digest: [32]byte{2}, DigestKnown: true, Revision: 3, Epoch: 1}
	refusedRestore := func(floor int64, digest [32]byte, want string) {
		t.Helper()
		if _, _, _, err := Restore(ctx, dir, 9, floor, digest); err == nil || err.Error() != want {
			t.Fatalf("restore to %d with the digest %x: %v, want %s", floor, digest, err, want)
		}
		store := openAt(t, dir)
		defer store.Close()
		if floor := policyFloorOf(t, store); floor != held {
			t.Fatalf("a refused restore moved the policy floor from %+v to %+v", held, floor)
		}
		if floor := floorOf(t, store); floor.Value != 0 {
			t.Fatalf("a refused restore moved the trust floor to %+v", floor)
		}
	}
	const both = "the floor of the owner policy must be a revision with its digest, or neither"
	refusedRestore(-1, [32]byte{1}, both)
	refusedRestore(-1, [32]byte{}, both)
	refusedRestore(0, [32]byte{1}, both)
	refusedRestore(3, [32]byte{}, both)
	other := [32]byte{9}
	refusedRestore(1, other, "its revision 1 of the owner policy has the digest "+DigestText(digestOfFirst)+", not the given "+DigestText(other))
	refusedRestore(2, other, "its revision 2 of the owner policy has the digest "+DigestText([32]byte{2})+", not the given "+DigestText(other))
	for _, c := range []struct {
		floor  int64
		digest [32]byte
		want   Floor
	}{
		{0, [32]byte{}, Floor{Value: 2, Digest: [32]byte{2}, DigestKnown: true, Revision: 4, Epoch: 2}},
		{1, digestOfFirst, Floor{Value: 2, Digest: [32]byte{2}, DigestKnown: true, Revision: 5, Epoch: 3}},
		{2, [32]byte{2}, Floor{Value: 2, Digest: [32]byte{2}, DigestKnown: true, Revision: 6, Epoch: 4}},
		{4, [32]byte{4}, Floor{Value: 4, Digest: [32]byte{4}, DigestKnown: true, Revision: 7, Epoch: 5}},
		// The database does not have revision 3, so it cannot tell.
		{3, other, Floor{Value: 4, Digest: [32]byte{4}, DigestKnown: true, Revision: 8, Epoch: 6}},
	} {
		before, after, _, err := Restore(ctx, dir, 0, c.floor, c.digest)
		if err != nil || before.OwnerPolicy != held || after.OwnerPolicy != c.want {
			t.Fatalf("restore to %d: before %+v, after %+v (%v), want %+v and %+v", c.floor, before.OwnerPolicy, after.OwnerPolicy, err, held, c.want)
		}
		held = c.want
	}
	refusedRestore(4, other, "its revision 4 of the owner policy has the digest "+DigestText([32]byte{4})+", not the given "+DigestText(other))
	store = openAt(t, dir)
	addPolicy(t, store, 3)
	if floor := policyFloorOf(t, store); floor != held {
		t.Fatalf("a revision below the floor moved it to %+v", floor)
	}
	addPolicy(t, store, 4)
	if floor := policyFloorOf(t, store); floor != held {
		t.Fatalf("the revision at the restored floor moved it to %+v", floor)
	}
	addPolicy(t, store, 5)
	if floor := policyFloorOf(t, store); floor != (Floor{Value: 5, Digest: [32]byte{5}, DigestKnown: true, Revision: 9, Epoch: 6}) {
		t.Fatalf("the revision above the restored floor left it at %+v", floor)
	}
}

// A read of the stored revision that fails is an error. It never counts as a
// revision that the database does not have, which may have any digest.
func TestAnUnreadableRevisionIsNotAMissingOne(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	addPolicy(t, store, 1)
	if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_owner_policy RENAME TO kept`); err != nil {
		t.Fatal(err)
	}
	err := store.checkOwnerPolicyDigest(ctx, policyFloorOf(t, store), 0, [32]byte{1})
	if err == nil {
		t.Fatal("a revision that cannot be read counts as one that the database does not have")
	}
	if strings.Contains(err.Error(), "has the digest") {
		t.Fatalf("a revision that cannot be read counts as one with another digest: %v", err)
	}
}

// formatTwo makes a database of format 2, as ES made it before the owner's
// policy: the database of formatOne and a record that holds one admission
// decision, an entry of version v1.
func formatTwo(t *testing.T) string {
	t.Helper()
	requireSchemaKept(t, 2, "5efc5b065693cd6e06d14fd8afa44b95504e47d96b7d63671d508910243ea018")
	dir := formatOne(t)
	for _, object := range decisionSchema {
		if err := rawExec(t, dir, object.sql); err != nil {
			t.Fatal(err)
		}
	}
	entry, err := encodeDecision(Installation{ID: [32]byte([]byte(strings.Repeat("\x5a", 32))), Epoch: 3}, 1, [32]byte{}, time.Now(), [16]byte{1}, refused("before"))
	if err != nil {
		t.Fatal(err)
	}
	entry = bytes.Replace(entry, []byte(`"version":"v2"`), []byte(`"version":"v1"`), 1)
	if err := rawExec(t, dir, fmt.Sprintf(`INSERT INTO es_decision (sequence, entry) VALUES (1, x'%x'); PRAGMA user_version = 2`, entry)); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Open brings a database of format 2 to the current format, changes nothing it
// held, and leaves it without a policy, so ES does not start on it before the
// owner's first revision is installed.
func TestOpenUpgradesADatabaseOfFormatTwo(t *testing.T) {
	dir := formatTwo(t)
	store := openAt(t, dir)
	requireFormatOneKept(t, store)
	requirePolicies(t, store, 0)
	if floor := policyFloorOf(t, store); floor != (Floor{Revision: 1, Epoch: 3}) {
		t.Fatalf("the upgraded database has the policy floor %+v", floor)
	}
	appendTo(t, store, refused("after"))
	addPolicy(t, store, 1)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openAt(t, dir)
	requireFormatOneKept(t, store)
	requirePolicies(t, store, 1)
	// The record goes on from the entry it held, in the version ES writes now.
	entries := decisionsOf(t, store, 0)
	if len(entries) != 2 || !strings.Contains(string(entries[0].Entry), `"version":"v1"},"sequence":1,`) ||
		!strings.Contains(string(entries[1].Entry), `"version":"v2"},"sequence":2,"previous":"`+DigestText(entries[0].Hash)+`"`) {
		t.Fatalf("the upgraded record holds %+v", entries)
	}
}

// A database of format 2 that breaks format 2's rules is refused unchanged.
func TestADamagedDatabaseOfFormatTwoIsRefusedUnchanged(t *testing.T) {
	for name, statement := range map[string]string{
		"a dropped trigger of the floors": `DROP TRIGGER es_floor_kept`,
		"a dropped trigger of the record": `DROP TRIGGER es_decision_kept`,
		"the policy table":                ownerPolicySchema[0].sql,
	} {
		t.Run(name, func(t *testing.T) {
			dir := formatTwo(t)
			if err := rawExec(t, dir, statement); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Open(context.Background(), dir); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open: %v", err)
			}
			if after, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || !bytes.Equal(after, before) {
				t.Fatalf("a refused upgrade changed the database (%v)", err)
			}
		})
	}
}
