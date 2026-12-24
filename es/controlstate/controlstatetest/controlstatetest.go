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
// one refusal in it.
const formatTwo = `CREATE TABLE es_decision (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 1),
    entry BLOB NOT NULL CHECK (length(entry) BETWEEN 1 AND 32768)
) STRICT;
CREATE TRIGGER es_decision_kept BEFORE UPDATE ON es_decision
BEGIN SELECT RAISE(ABORT, 'an entry never changes'); END;
CREATE TRIGGER es_decision_next BEFORE INSERT ON es_decision
WHEN NEW.sequence IS NOT (SELECT coalesce(max(sequence), 0) + 1 FROM es_decision)
BEGIN SELECT RAISE(ABORT, 'an entry is only added after the newest one'); END;
CREATE TRIGGER es_decision_oldest BEFORE DELETE ON es_decision
WHEN OLD.sequence IS NOT (SELECT min(sequence) FROM es_decision) OR OLD.sequence IS (SELECT max(sequence) FROM es_decision)
BEGIN SELECT RAISE(ABORT, 'only the oldest entry is removed, and never the newest'); END;
INSERT INTO es_decision (sequence, entry) VALUES (1, CAST('{"schema":{"name":"execution-substrate.admission-decision","version":"v1"},"sequence":1,"previous":"sha256:0000000000000000000000000000000000000000000000000000000000000000","installation":{"id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","epoch":3},"time":"2026-12-23T09:00:00.000Z","salt":"01000000000000000000000000000000","operation":"prepare","outcome":"refuse","stage":"artifact","answer":{"status":403,"code":"before","message":"artifact is revoked"},"caller":"spiffe://example.org/agent/caller","request":{}}' AS BLOB));
PRAGMA user_version = 2;
`

// Write makes the installation database of format, 1 or 2, in the file at path,
// which does not exist yet.
func Write(t testing.TB, path string, format int64) {
	t.Helper()
	text := formatOne
	if format == 2 {
		text += formatTwo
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
