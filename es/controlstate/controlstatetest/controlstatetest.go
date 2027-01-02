// Package controlstatetest makes installation databases of an older format, as
// an ES from before the owner policy left them, for tests.
package controlstatetest

import (
	"database/sql"
	"os"
	"testing"

	_ "modernc.org/sqlite"
)

// InstallationID is the ID of each database, in hexadecimal digits.
const InstallationID = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

// Hosts hold databases of these formats, so the text of a format never changes.

// formatOne is from before the record of admission decisions: the installation
// at epoch 3 and the trust floor at 41.
const formatOne = `CREATE TABLE es_installation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    installation_id BLOB NOT NULL CHECK (length(installation_id) = 32 AND installation_id <> zeroblob(32)),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT;
CREATE TABLE es_floor (
    name TEXT PRIMARY KEY CHECK (name IN ('egs_trust_sequence')),
    value INTEGER NOT NULL CHECK (value >= 0),
    digest BLOB CHECK (digest IS NULL OR length(digest) = 32),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
) STRICT;
CREATE TRIGGER es_installation_kept BEFORE DELETE ON es_installation
BEGIN SELECT RAISE(ABORT, 'the installation is never deleted'); END;
CREATE TRIGGER es_installation_first BEFORE INSERT ON es_installation
WHEN EXISTS (SELECT 1 FROM es_installation)
BEGIN SELECT RAISE(ABORT, 'the installation is made once'); END;
CREATE TRIGGER es_installation_forward BEFORE UPDATE ON es_installation
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.installation_id IS NOT OLD.installation_id OR NEW.epoch < OLD.epoch
BEGIN SELECT RAISE(ABORT, 'the installation ID never changes and the epoch never goes down'); END;
CREATE TRIGGER es_floor_kept BEFORE DELETE ON es_floor
BEGIN SELECT RAISE(ABORT, 'a floor is never deleted'); END;
CREATE TRIGGER es_floor_first BEFORE INSERT ON es_floor
WHEN NEW.revision IS NOT 1 OR NEW.digest IS NOT NULL OR NEW.epoch IS NOT (SELECT epoch FROM es_installation)
    OR EXISTS (SELECT 1 FROM es_floor WHERE name = NEW.name)
BEGIN SELECT RAISE(ABORT, 'a floor is made once, at revision 1 with no digest in the current epoch'); END;
CREATE TRIGGER es_floor_forward BEFORE UPDATE ON es_floor
WHEN NEW.name IS NOT OLD.name OR NEW.value < OLD.value OR NEW.revision IS NOT OLD.revision + 1
    OR NEW.epoch IS NOT (SELECT epoch FROM es_installation)
    OR (NEW.value = OLD.value AND NEW.digest IS NOT NULL AND NEW.digest IS NOT OLD.digest)
BEGIN SELECT RAISE(ABORT, 'a floor only rises; at the same value it keeps its digest or loses it'); END;
INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, x'5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a', 3);
INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, NULL, 1, 3);
UPDATE es_floor SET value = 41, digest = x'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', revision = 2;
PRAGMA application_id = 1163088724;
PRAGMA user_version = 1;
`

// formatTwo is what an ES that kept the record had on top of formatOne, with
// one refusal in it, from before the restore that made epoch 2.
const formatTwo = `CREATE TABLE es_decision (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 1),
    entry BLOB NOT NULL CHECK (length(entry) BETWEEN 1 AND 65536)
) STRICT;
CREATE TRIGGER es_decision_kept BEFORE UPDATE ON es_decision
BEGIN SELECT RAISE(ABORT, 'an entry never changes'); END;
CREATE TRIGGER es_decision_next BEFORE INSERT ON es_decision
WHEN NEW.sequence IS NOT (SELECT coalesce(max(sequence), 0) + 1 FROM es_decision)
BEGIN SELECT RAISE(ABORT, 'an entry is only added after the newest one'); END;
CREATE TRIGGER es_decision_oldest BEFORE DELETE ON es_decision
WHEN OLD.sequence IS NOT (SELECT min(sequence) FROM es_decision) OR OLD.sequence IS (SELECT max(sequence) FROM es_decision)
BEGIN SELECT RAISE(ABORT, 'only the oldest entry is removed, and never the newest'); END;
INSERT INTO es_decision (sequence, entry) VALUES (1, CAST('{"schema":{"name":"execution-substrate.admission-decision","version":"v1"},"sequence":1,"previous":"sha256:0000000000000000000000000000000000000000000000000000000000000000","installation":{"id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","epoch":1},"time":"2026-12-23T09:00:00.000Z","salt":"01000000000000000000000000000000","operation":"prepare","outcome":"refuse","stage":"artifact","answer":{"status":403,"code":"before","message":"artifact is revoked"},"caller":"spiffe://example.org/agent/caller","request":{}}' AS BLOB));
PRAGMA user_version = 2;
`

// formatThree is what an ES that kept the run records had on top of formatTwo,
// with one admitted run that Nomad took.
const formatThree = `CREATE TABLE es_run (
    run_id TEXT PRIMARY KEY CHECK (length(run_id) BETWEEN 1 AND 128),
    submitter TEXT NOT NULL CHECK (length(submitter) > 0),
    runtime TEXT NOT NULL CHECK (length(runtime) > 0),
    reference TEXT NOT NULL CHECK (length(reference) > 0),
    decision_epoch INTEGER NOT NULL CHECK (decision_epoch >= 1),
    decision_sequence INTEGER NOT NULL CHECK (decision_sequence >= 1),
    decision_hash BLOB NOT NULL CHECK (length(decision_hash) = 32),
    opened_at INTEGER NOT NULL,
    handoff TEXT NOT NULL CHECK (handoff IN ('not_confirmed', 'confirmed', 'never_taken')),
    handoff_at INTEGER,
    CHECK ((handoff = 'not_confirmed' AND handoff_at IS NULL)
        OR (handoff <> 'not_confirmed' AND handoff_at IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER es_run_kept BEFORE DELETE ON es_run
BEGIN SELECT RAISE(ABORT, 'a run record is never deleted'); END;
CREATE TRIGGER es_run_first BEFORE INSERT ON es_run
WHEN EXISTS (SELECT 1 FROM es_run WHERE run_id = NEW.run_id)
    OR NEW.handoff IS NOT 'not_confirmed'
BEGIN SELECT RAISE(ABORT, 'a run has one record, made as not confirmed'); END;
CREATE TRIGGER es_run_forward BEFORE UPDATE ON es_run
WHEN OLD.handoff IS NOT 'not_confirmed'
    OR NEW.run_id IS NOT OLD.run_id OR NEW.submitter IS NOT OLD.submitter
    OR NEW.runtime IS NOT OLD.runtime OR NEW.reference IS NOT OLD.reference
    OR NEW.decision_epoch IS NOT OLD.decision_epoch
    OR NEW.decision_sequence IS NOT OLD.decision_sequence
    OR NEW.decision_hash IS NOT OLD.decision_hash OR NEW.opened_at IS NOT OLD.opened_at
BEGIN SELECT RAISE(ABORT, 'a run record changes only its handoff, and only while not confirmed'); END;
INSERT INTO es_decision (sequence, entry) VALUES (2, CAST('{"schema":{"name":"execution-substrate.admission-decision","version":"v1"},"sequence":2,"previous":"sha256:faa1c3abba34df809d8cd54dc014bd924b5ade718ed2624de570de2a2e809e9b","installation":{"id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","epoch":3},"time":"2027-01-01T17:00:00.000Z","salt":"02000000000000000000000000000000","operation":"submit","outcome":"admit","run":{"id":"run-0000000000000001"},"caller":"spiffe://example.org/agent/caller","request":{"digest":"sha256:1f58b9145b24d108d7ac38887338b3ea3229833b9c1e418250343f907bfd1047","trace_id":"0123456789abcdef0123456789abcdef"},"artifact":{"digest":"sha256:c7c5c1d70c5dec4416ab6158afd0b223ef40c29b1dc1f97ed9428b94d4cadb1c"}}' AS BLOB));
INSERT INTO es_run (run_id, submitter, runtime, reference, decision_epoch, decision_sequence, decision_hash, opened_at, handoff, handoff_at)
VALUES ('run-0000000000000001', 'spiffe://example.org/agent/caller', 'nomad', 'exec-run-0000000000000001', 3, 2, x'35be4f25ee4e90cf11d0e1a6046141d152b0dd5739c61c6950a5e470d5d611c3', 1798822800000, 'not_confirmed', NULL);
UPDATE es_run SET handoff = 'confirmed', handoff_at = 1798822801000;
PRAGMA user_version = 3;
`

// Write makes the installation database of format, 1 to 3, in the file at path,
// which does not exist yet.
func Write(t testing.TB, path string, format int64) {
	t.Helper()
	text := formatOne
	if format >= 2 {
		text += formatTwo
	}
	if format >= 3 {
		text += formatThree
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(text); err != nil {
		t.Fatalf("make an installation database of format %d: %v", format, err)
	}
}
