package controlstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// admitted is the admit of a :submit as run id.
func admitted(id string) Decision {
	return Decision{
		Operation: DecisionSubmit, Outcome: DecisionAdmit,
		Run:    &DecisionRun{ID: id},
		Caller: "spiffe://example.org/agent/caller",
		Request: DecisionRequest{
			Digest:  DigestText(sha256.Sum256([]byte("request"))),
			TraceID: "0123456789abcdef0123456789abcdef",
		},
		Artifact: &DecisionArtifact{Digest: DigestText(sha256.Sum256([]byte("artifact")))},
	}
}

// refused is a refusal of a :prepare with that code.
func refused(code string) Decision {
	return Decision{
		Operation: DecisionPrepare, Outcome: DecisionRefuse, Stage: "artifact",
		Answer: &DecisionAnswer{Status: 403, Code: code, Message: "artifact is revoked"},
		Caller: "spiffe://example.org/agent/caller",
	}
}

// stopped is what became of the admitted run id: ES did not start it, or Nomad
// did not confirm it.
func stopped(id, outcome string) Decision {
	decision := admitted(id)
	decision.Outcome, decision.Stage = outcome, "stage"
	decision.Answer = &DecisionAnswer{Status: 503, Code: "code", Message: "message"}
	return decision
}

// of is decision about a request of caller.
func of(caller string, decision Decision) Decision {
	decision.Caller = caller
	return decision
}

func appendTo(t *testing.T, record DecisionRecord, decision Decision) StoredDecision {
	t.Helper()
	stored, _, err := record.AppendDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return stored
}

func decisionsOf(t *testing.T, record DecisionRecord, after int64) []StoredDecision {
	t.Helper()
	var all []StoredDecision
	if err := record.Decisions(context.Background(), after, func(entry StoredDecision) error {
		all = append(all, entry)
		return nil
	}); err != nil {
		t.Fatalf("read the record: %v", err)
	}
	return all
}

// saltOf returns the salt of a stored entry: 32 lowercase hexadecimal digits
// right after its time.
func saltOf(t *testing.T, stored StoredDecision) string {
	t.Helper()
	found := regexp.MustCompile(`"time":"[0-9TZ:.-]{24}","salt":"([0-9a-f]{32})","operation":"`).FindSubmatch(stored.Entry)
	if found == nil {
		t.Fatalf("the entry has no salt: %s", stored.Entry)
	}
	return string(found[1])
}

func sequencesOf(entries []StoredDecision) string {
	var out []string
	for _, entry := range entries {
		out = append(out, fmt.Sprint(entry.Sequence))
	}
	return strings.Join(out, " ")
}

// recordConformance is the suite every backend of DecisionRecord passes. open
// gives a fresh, empty record, and reopen the same record again after it was
// closed.
type recordConformance struct {
	open func(t *testing.T) (record Database, reopen func(t *testing.T) Database)
}

func (c recordConformance) run(t *testing.T) {
	ctx := context.Background()

	t.Run("each entry names the one before it, across a reopen", func(t *testing.T) {
		record, reopen := c.open(t)
		installation, err := record.Installation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		first, room, err := record.AppendDecision(ctx, admitted("run-0000000000000001"))
		if err != nil || room != (DecisionRoom{Record: MaxDecisions - 1, Caller: MaxDecisionsPerCaller - 1}) {
			t.Fatalf("the first entry: %v, room %+v", err, room)
		}
		second := appendTo(t, record, refused("artifact_revoked"))
		if err := record.Close(); err != nil {
			t.Fatal(err)
		}
		record = reopen(t)
		stored, room, err := record.AppendDecision(ctx, refused("signer_revoked"))
		if err != nil || room != (DecisionRoom{Record: MaxDecisions - 3, Caller: MaxDecisionsPerCaller - 3}) {
			t.Fatalf("the third entry: %v, room %+v", err, room)
		}
		if held, err := record.DecisionRange(ctx); err != nil || held != (DecisionRange{First: 1, Last: 3}) || held.Count() != 3 {
			t.Fatalf("the record has the range %+v, %v", held, err)
		}
		entries := decisionsOf(t, record, 0)
		if len(entries) != 3 {
			t.Fatalf("the record holds %d entries", len(entries))
		}
		previous, salts := [32]byte{}, map[string]bool{}
		for i, want := range []StoredDecision{first, second, stored} {
			got := entries[i]
			if got.Sequence != int64(i+1) || got.Sequence != want.Sequence || got.Hash != want.Hash || string(got.Entry) != string(want.Entry) {
				t.Fatalf("entry %d reads back as %+v, stored as %+v", i+1, got, want)
			}
			if got.Hash != sha256.Sum256(got.Entry) {
				t.Fatalf("entry %d has the hash %x", i+1, got.Hash)
			}
			start := fmt.Sprintf(`{"schema":{"name":"execution-substrate.admission-decision","version":"v1"},"sequence":%d,"previous":"sha256:%x","installation":{"id":"%x","epoch":1},"time":"`,
				i+1, previous, installation.ID)
			if !strings.HasPrefix(string(got.Entry), start) {
				t.Fatalf("entry %d is %s, want it to start with %s", i+1, got.Entry, start)
			}
			previous = got.Hash
			salt := saltOf(t, got)
			if salts[salt] || strings.Trim(salt, "0") == "" {
				t.Fatalf("entry %d has the salt %q, which is not its own", i+1, salt)
			}
			salts[salt] = true
		}
		if got := sequencesOf(decisionsOf(t, record, 1)); got != "2 3" {
			t.Fatalf("the entries after 1 are %q", got)
		}
	})

	t.Run("an empty record has no range and no entries", func(t *testing.T) {
		record, _ := c.open(t)
		held, err := record.DecisionRange(ctx)
		if err != nil || held != (DecisionRange{}) || held.Count() != 0 || len(decisionsOf(t, record, 0)) != 0 {
			t.Fatalf("an empty record: %+v %v", held, err)
		}
	})

	t.Run("entries added at the same time form one chain", func(t *testing.T) {
		record, _ := c.open(t)
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 10 {
					if _, _, err := record.AppendDecision(ctx, refused(fmt.Sprintf("writer_%d", i))); err != nil {
						errs[i] = err
						return
					}
				}
			}()
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
		if got := len(decisionsOf(t, record, 0)); got != 80 {
			t.Fatalf("the record holds %d entries, want 80", got)
		}
	})

	t.Run("an entry that explains nothing or is too long is refused and not stored", func(t *testing.T) {
		record, _ := c.open(t)
		with := func(decision Decision, change func(*Decision)) Decision {
			change(&decision)
			return decision
		}
		admit, refusal := admitted("run-0000000000000001"), refused("artifact_revoked")
		for name, decision := range map[string]Decision{
			"no operation":               with(refusal, func(d *Decision) { d.Operation = "" }),
			"another operation":          with(refusal, func(d *Decision) { d.Operation = "cancel" }),
			"no outcome":                 with(admit, func(d *Decision) { d.Outcome = "" }),
			"another outcome":            with(refusal, func(d *Decision) { d.Outcome = "defer" }),
			"an admit with a stage":      with(admit, func(d *Decision) { d.Stage = "artifact" }),
			"an admit with an answer":    with(admit, func(d *Decision) { d.Answer = refusal.Answer }),
			"a submit's admit, no run":   with(admit, func(d *Decision) { d.Run = nil }),
			"a prepare's admit of a run": with(admit, func(d *Decision) { d.Operation = DecisionPrepare }),
			"a refusal with no stage":    with(refusal, func(d *Decision) { d.Stage = "" }),
			"a refusal with no answer":   with(refusal, func(d *Decision) { d.Answer = nil }),
			"an unknown with no run":     with(refusal, func(d *Decision) { d.Outcome = DecisionUnknown }),
			"an unknown with no stage":   with(admit, func(d *Decision) { d.Outcome, d.Answer = DecisionUnknown, refusal.Answer }),
			"an unknown with no answer":  with(admit, func(d *Decision) { d.Outcome, d.Stage = DecisionUnknown, "nomad_register" }),
			"too long":                   with(admit, func(d *Decision) { d.Caller = strings.Repeat("x", MaxDecisionBytes) }),
		} {
			_, _, err := record.AppendDecision(ctx, decision)
			if err == nil || errors.Is(err, ErrCommitUnknown) {
				t.Errorf("%s: %v", name, err)
			} else if name == "too long" {
				if !errors.Is(err, ErrDecisionTooLong) || errors.Is(err, ErrUnavailable) || !regexp.MustCompile(`^the entry is too long for the record of admission decisions: it has 6[0-9]{4} bytes, and the record takes at most 65536$`).MatchString(err.Error()) {
					t.Errorf("%s: %v", name, err)
				}
			}
		}
		if held, err := record.DecisionRange(ctx); err != nil || held.Count() != 0 {
			t.Fatalf("refused entries left %+v (%v)", held, err)
		}
		requireTakesEntries(t, record)
		unknown := with(admit, func(d *Decision) { d.Outcome, d.Stage, d.Answer = DecisionUnknown, "nomad_register", refusal.Answer })
		prepared := with(admit, func(d *Decision) { d.Operation, d.Run = DecisionPrepare, nil })
		refusedSubmit := with(refusal, func(d *Decision) { d.Operation = DecisionSubmit })
		refusedRun := with(refusedSubmit, func(d *Decision) { d.Run = admit.Run })
		for _, decision := range []Decision{admit, unknown, prepared, refusal, refusedSubmit, refusedRun} {
			appendTo(t, record, decision)
		}
		// The longest entry is stored: the bound is the length, not less.
		entry := len(appendTo(t, record, with(admit, func(d *Decision) { d.Caller = "x" })).Entry)
		longest := appendTo(t, record, with(admit, func(d *Decision) { d.Caller = strings.Repeat("x", 1+MaxDecisionBytes-entry) }))
		if len(longest.Entry) != MaxDecisionBytes {
			t.Fatalf("the longest entry is %d bytes, want %d", len(longest.Entry), MaxDecisionBytes)
		}
	})

	t.Run("a trim removes only the oldest entries it is given the hash of", func(t *testing.T) {
		record, reopen := c.open(t)
		var entries []StoredDecision
		for i := range 5 {
			entries = append(entries, appendTo(t, record, refused(fmt.Sprintf("code_%d", i))))
		}
		for name, trim := range map[string]struct {
			through int64
			hash    [32]byte
		}{
			"another entry's hash": {3, entries[1].Hash},
			"an entry never made":  {9, entries[2].Hash},
			"no entry":             {0, [32]byte{}},
			"the newest entry":     {5, entries[4].Hash},
		} {
			if _, err := record.TrimDecisions(ctx, trim.through, trim.hash); !errors.Is(err, ErrNotInRecord) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if got := sequencesOf(decisionsOf(t, record, 0)); got != "1 2 3 4 5" {
			t.Fatalf("refused trims left the entries %q", got)
		}
		held, err := record.TrimDecisions(ctx, 3, entries[2].Hash)
		if err != nil || held != (DecisionRange{First: 4, Last: 5}) || held.Count() != 2 {
			t.Fatalf("a trim through 3: %+v %v", held, err)
		}
		if err := record.Close(); err != nil {
			t.Fatal(err)
		}
		record = reopen(t)
		if next := appendTo(t, record, refused("after_the_trim")); next.Sequence != 6 {
			t.Fatalf("the entry after a trim is %d", next.Sequence)
		}
		left := decisionsOf(t, record, 0)
		if sequencesOf(left) != "4 5 6" || left[0].Hash != entries[3].Hash {
			t.Fatalf("after the trim the record holds %q", sequencesOf(left))
		}
	})

	t.Run("each caller has room of its own, across a reopen and a trim", func(t *testing.T) {
		record, reopen := c.open(t)
		const a, b = "spiffe://example.org/agent/a", "spiffe://example.org/agent/b"
		var entries []StoredDecision
		total := int64(0)
		add := func(caller string, used int64) {
			t.Helper()
			stored, room, err := record.AppendDecision(ctx, of(caller, refused("artifact_revoked")))
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, stored)
			total++
			if want := (DecisionRoom{Record: MaxDecisions - total, Caller: MaxDecisionsPerCaller - used}); room != want {
				t.Fatalf("after entry %d, of %q: room %+v, want %+v", stored.Sequence, caller, room, want)
			}
		}
		add(a, 1)
		add(a, 2)
		add(b, 1)
		add("", 1)
		add(a, 3)
		if err := record.Close(); err != nil {
			t.Fatal(err)
		}
		record = reopen(t)
		add(b, 2)
		add("", 2)
		add(a, 4)
		// Entries 1 to 3 are two of a and one of b.
		if _, err := record.TrimDecisions(ctx, 3, entries[2].Hash); err != nil {
			t.Fatal(err)
		}
		total -= 3
		add(a, 3)
		add(b, 2)
		add("", 3)
	})

	t.Run("a context that has ended stores, reads and removes nothing", func(t *testing.T) {
		record, _ := c.open(t)
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if _, _, err := record.AppendDecision(ended, refused("artifact_revoked")); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("append on an ended context: %v", err)
		}
		if err := record.CheckDecisionRecord(ended); !errors.Is(err, ErrUnavailable) {
			t.Errorf("check on an ended context: %v", err)
		}
		requireTakesEntries(t, record)
		first := appendTo(t, record, refused("artifact_revoked"))
		if first.Sequence != 1 {
			t.Fatalf("the next entry is %d", first.Sequence)
		}
		appendTo(t, record, refused("artifact_revoked"))
		if _, err := record.DecisionRange(ended); !errors.Is(err, ErrUnavailable) {
			t.Errorf("range on an ended context: %v", err)
		}
		if err := record.Decisions(ended, 0, func(StoredDecision) error { return errors.New("an entry was read") }); !errors.Is(err, ErrUnavailable) {
			t.Errorf("read on an ended context: %v", err)
		}
		if _, err := record.TrimDecisions(ended, 1, first.Hash); !errors.Is(err, ErrUnavailable) {
			t.Errorf("trim on an ended context: %v", err)
		}
		if got := sequencesOf(decisionsOf(t, record, 0)); got != "1 2" {
			t.Errorf("the record has the entries %q", got)
		}
	})

	t.Run("reading stops at the first error of its reader", func(t *testing.T) {
		record, _ := c.open(t)
		appendTo(t, record, refused("a"))
		appendTo(t, record, refused("b"))
		stop, calls := errors.New("enough"), 0
		if err := record.Decisions(ctx, 0, func(StoredDecision) error { calls++; return stop }); !errors.Is(err, stop) || calls != 1 {
			t.Fatalf("read %d entries and got %v", calls, err)
		}
		appendTo(t, record, refused("c"))
	})

	t.Run("a closed record answers nothing", func(t *testing.T) {
		record, _ := c.open(t)
		if err := record.Close(); err != nil {
			t.Fatal(err)
		}
		_, _, appendErr := record.AppendDecision(ctx, refused("artifact_revoked"))
		_, rangeErr := record.DecisionRange(ctx)
		readErr := record.Decisions(ctx, 0, func(StoredDecision) error { return nil })
		_, trimErr := record.TrimDecisions(ctx, 1, [32]byte{})
		checkErr := record.CheckDecisionRecord(ctx)
		for name, err := range map[string]error{"append": appendErr, "range": rangeErr, "read": readErr, "trim": trimErr, "check": checkErr} {
			if !errors.Is(err, ErrClosed) {
				t.Errorf("%s after close: %v", name, err)
			}
		}
	})
}

func TestSQLiteRecordPassesTheConformanceSuite(t *testing.T) {
	recordConformance{open: func(t *testing.T) (Database, func(t *testing.T) Database) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		return openAt(t, dir), func(t *testing.T) Database { return openAt(t, dir) }
	}}.run(t)
}

// The exact bytes of an entry are its format: whoever keeps a copy, or checks
// the chain with another program, reads these. The first entry here has every
// field and the second only the ones every entry has.
func TestAnEntryIsWrittenInTheDocumentedFormat(t *testing.T) {
	installation := Installation{ID: [32]byte{0xab, 31: 0xcd}, Epoch: 2}
	digest := func(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }
	at := time.Date(2026, 12, 24, 10, 4, 5, 6_999_999, time.FixedZone("five behind", -5*3600))
	salt := [16]byte{0xa0, 15: 0x0b}
	full, err := encodeDecision(installation, 7, [32]byte{0x01, 31: 0x02}, at, salt, Decision{
		Operation: DecisionSubmit, Outcome: DecisionRefuse, Stage: "trust_recheck",
		Answer:  &DecisionAnswer{Status: 403, Code: "artifact_revoked", Message: "artifact is revoked"},
		Run:     &DecisionRun{ID: "run-0123456789abcdef"},
		Caller:  "spiffe://example.org/agent/caller",
		Request: DecisionRequest{Digest: digest("1"), TraceID: "0123456789abcdef0123456789abcdef"},
		Artifact: &DecisionArtifact{Digest: digest("2"), EvidenceDigest: digest("3"), Type: "static-script",
			Publisher: "spiffe://example.org/publisher", SignerKeyID: "ags-key-1", NetworkAccess: true},
		Mounts: []DecisionMount{
			{DecisionArtifact: DecisionArtifact{Digest: digest("4"), EvidenceDigest: digest("5"), Type: "folder",
				Publisher: "spiffe://example.org/publisher", SignerKeyID: "ags-key-1", NetworkAccess: true}, TargetPath: "/execution/mounts/a"},
			{DecisionArtifact: DecisionArtifact{Digest: digest("a")}, TargetPath: "/execution/mounts/<b>"},
		},
		RuntimeProfile: "default-static-script/v1",
		Limits:         &DecisionLimits{CPUMHz: 500, MemoryMB: 256, TimeoutSeconds: 60},
		EgressLane:     "unrestricted",
		Trust:          &DecisionTrust{Sequence: 12, ListsDigest: digest("6")},
		Config:         &DecisionConfig{Digest: digest("7")},
		Release:        &DecisionRelease{Revision: strings.Repeat("8", 40), Executable: digest("9")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":{"name":"execution-substrate.admission-decision","version":"v1"},"sequence":7,` +
		`"previous":"sha256:01` + strings.Repeat("0", 60) + `02",` +
		`"installation":{"id":"ab` + strings.Repeat("0", 60) + `cd","epoch":2},"time":"2026-12-24T15:04:05.006Z",` +
		`"salt":"a0` + strings.Repeat("0", 28) + `0b",` +
		`"operation":"submit","outcome":"refuse","stage":"trust_recheck",` +
		`"answer":{"status":403,"code":"artifact_revoked","message":"artifact is revoked"},` +
		`"run":{"id":"run-0123456789abcdef"},"caller":"spiffe://example.org/agent/caller",` +
		`"request":{"digest":"` + digest("1") + `","trace_id":"0123456789abcdef0123456789abcdef"},` +
		`"artifact":{"digest":"` + digest("2") + `","evidence_digest":"` + digest("3") + `","type":"static-script",` +
		`"publisher":"spiffe://example.org/publisher","signer_key_id":"ags-key-1","network_access":true},` +
		`"mounts":[{"digest":"` + digest("4") + `","evidence_digest":"` + digest("5") + `","type":"folder",` +
		`"publisher":"spiffe://example.org/publisher","signer_key_id":"ags-key-1","network_access":true,"target_path":"/execution/mounts/a"},` +
		`{"digest":"` + digest("a") + `","target_path":"/execution/mounts/\u003cb\u003e"}],` +
		`"runtime_profile":"default-static-script/v1","limits":{"cpu_mhz":500,"memory_mb":256,"timeout_seconds":60},` +
		`"egress_lane":"unrestricted","trust":{"sequence":12,"lists_digest":"` + digest("6") + `"},` +
		`"config":{"digest":"` + digest("7") + `"},"release":{"revision":"` + strings.Repeat("8", 40) + `","executable":"` + digest("9") + `"}}`
	if string(full) != want {
		t.Fatalf("the entry is\n%s\nwant\n%s", full, want)
	}
	least, err := encodeDecision(installation, 1, [32]byte{}, at, salt, Decision{Operation: DecisionPrepare, Outcome: DecisionAdmit})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"schema":{"name":"execution-substrate.admission-decision","version":"v1"},"sequence":1,` +
		`"previous":"sha256:` + strings.Repeat("0", 64) + `",` +
		`"installation":{"id":"ab` + strings.Repeat("0", 60) + `cd","epoch":2},"time":"2026-12-24T15:04:05.006Z",` +
		`"salt":"a0` + strings.Repeat("0", 28) + `0b",` +
		`"operation":"prepare","outcome":"admit","request":{}}`
	if string(least) != want {
		t.Fatalf("the least entry is\n%s\nwant\n%s", least, want)
	}
}

func TestParseDigestReadsOnlyWhatDigestTextWrites(t *testing.T) {
	digest := sha256.Sum256([]byte("x"))
	text := DigestText(digest)
	if got, err := ParseDigest(text); err != nil || got != digest {
		t.Fatalf("ParseDigest(%s) = %x, %v", text, got, err)
	}
	for _, other := range []string{"", "sha256:", text[7:], "SHA256:" + text[7:], strings.ToUpper(text), text + "00", text[:len(text)-2], text + " ", "sha512:" + text[7:], text[:len(text)-1] + "g"} {
		if got, err := ParseDigest(other); err == nil || err.Error() != fmt.Sprintf("%q is not a digest written as sha256: and 64 lowercase hexadecimal digits", other) {
			t.Errorf("ParseDigest(%q) = %x, %v", other, got, err)
		}
	}
}

// The database itself refuses a statement that changes, replaces, skips or
// drops an entry, whoever runs it.
func TestTheDatabaseKeepsTheRecordAppendOnly(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	for i := range 4 {
		appendTo(t, store, refused(fmt.Sprintf("code_%d", i)))
	}
	before := decisionsOf(t, store, 0)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]string{
		"a changed entry":             `UPDATE es_decision SET entry = x'7b7d' WHERE sequence = 2`,
		"an entry under another row":  `UPDATE es_decision SET sequence = 9 WHERE sequence = 4`,
		"an entry made again":         `INSERT INTO es_decision (sequence, entry) VALUES (2, x'7b7d')`,
		"an entry put over another":   `INSERT OR REPLACE INTO es_decision (sequence, entry) VALUES (4, x'7b7d')`,
		"an entry with a gap":         `INSERT INTO es_decision (sequence, entry) VALUES (6, x'7b7d')`,
		"an entry before the first":   `INSERT INTO es_decision (sequence, entry) VALUES (0, x'7b7d')`,
		"an empty entry":              `INSERT INTO es_decision (sequence, entry) VALUES (5, x'')`,
		"an entry above the bound":    fmt.Sprintf(`INSERT INTO es_decision (sequence, entry) VALUES (5, zeroblob(%d))`, MaxDecisionBytes+1),
		"an entry that is text":       `INSERT INTO es_decision (sequence, entry) VALUES (5, '{}')`,
		"a removed entry in between":  `DELETE FROM es_decision WHERE sequence = 2`,
		"a removed newest entry":      `DELETE FROM es_decision WHERE sequence = 4`,
		"all entries removed at once": `DELETE FROM es_decision`,
	} {
		if err := rawExec(t, dir, statement); err == nil {
			t.Errorf("%s: the database accepted %s", name, statement)
		}
	}
	store = openAt(t, dir)
	if after := decisionsOf(t, store, 0); len(after) != 4 || after[3].Hash != before[3].Hash {
		t.Fatalf("refused statements left the entries %q", sequencesOf(after))
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// Control: statements that keep the rules are accepted, so each refusal
	// above is the rules'.
	for _, statement := range []string{
		`DELETE FROM es_decision WHERE sequence <= 2`,
		fmt.Sprintf(`INSERT INTO es_decision (sequence, entry) VALUES (5, zeroblob(%d))`, MaxDecisionBytes),
	} {
		if err := rawExec(t, dir, statement); err != nil {
			t.Fatalf("control: %s: %v", statement, err)
		}
	}
}

// withoutTriggers runs statement on the closed database with the record's
// triggers taken away and put back, as someone who can write the file can.
func withoutTriggers(t *testing.T, dir, statement string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, object := range decisionSchema {
		if object.kind == "trigger" {
			if _, err := db.Exec("DROP TRIGGER " + object.name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := db.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
	for _, object := range decisionSchema {
		if object.kind == "trigger" {
			if _, err := db.Exec(object.sql); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Open reads the whole record and refuses one whose chain does not hold,
// although the file, its schema and its rows are sound. Each case changes one
// thing; the controls show that the change, not the way it is made, is what
// Open refuses.
func TestOpenRefusesARecordWhoseChainIsBroken(t *testing.T) {
	ctx := context.Background()
	replaced := func(old, new string) func(string) string {
		return func(entry string) string {
			changed := strings.Replace(entry, old, new, 1)
			if changed == entry {
				panic("the entry has no " + old)
			}
			return changed
		}
	}
	for _, test := range []struct {
		name     string
		sequence int64
		change   func(string) string
		want     string
	}{
		{"control: an entry written as it is", 2, func(entry string) string { return entry }, ""},
		{"an entry changed in the middle", 2, replaced("code_1", "code_9"), "entry 3 of the record of admission decisions does not name the entry before it"},
		{"the first entry changed", 1, replaced("code_0", "code_9"), "entry 2 of the record of admission decisions does not name the entry before it"},
		{"a first entry that names one before it", 1, replaced("sha256:0", "sha256:1"), "entry 1 of the record of admission decisions names an entry before the first"},
		{"an entry that names a digest in capitals", 3, func(entry string) string { return strings.Replace(entry, "sha256:", "SHA256:", 1) }, "entry 3 of the record of admission decisions names no entry before it"},
		{"an entry with another sequence", 3, replaced(`"sequence":3`, `"sequence":4`), "entry 3 of the record of admission decisions does not begin as one"},
		{"an entry of another schema", 3, replaced(`"version":"v1"`, `"version":"v2"`), "entry 3 of the record of admission decisions does not begin as one"},
		{"an entry cut short", 3, func(entry string) string { return entry[:120] }, "entry 3 of the record of admission decisions does not begin as one"},
		{"an entry cut right after the digest it names", 3, func(entry string) string {
			return entry[:strings.Index(entry, "sha256:")+len("sha256:")+64]
		}, "entry 3 of the record of admission decisions is of another installation"},
		{"an entry cut right after its epoch", 3, func(entry string) string {
			return entry[:strings.Index(entry, `},"time":"`)]
		}, "entry 3 of the record of admission decisions names an epoch out of order"},
		{"an entry of another installation", 3, func(entry string) string {
			at := strings.Index(entry, `"id":"`) + len(`"id":"`)
			return entry[:at] + strings.Repeat("e", 64) + entry[at+64:]
		}, "entry 3 of the record of admission decisions is of another installation"},
		{"an entry of a later epoch", 3, replaced(`"epoch":2`, `"epoch":3`), "entry 3 of the record of admission decisions names an epoch out of order"},
		{"an entry of an epoch before the one before it", 3, replaced(`"epoch":2`, `"epoch":1`), "entry 3 of the record of admission decisions names an epoch out of order"},
		{"an entry with no epoch", 3, replaced(`"epoch":2`, `"epoch":x`), "entry 3 of the record of admission decisions names an epoch out of order"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			if _, _, _, err := Restore(ctx, dir, 0); err != nil {
				t.Fatal(err)
			}
			store := openAt(t, dir)
			for i := range 3 {
				appendTo(t, store, refused(fmt.Sprintf("code_%d", i)))
			}
			entry := string(decisionsOf(t, store, test.sequence-1)[0].Entry)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			withoutTriggers(t, dir, `UPDATE es_decision SET entry = ? WHERE sequence = ?`, []byte(test.change(entry)), test.sequence)
			_, err := Open(ctx, dir)
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrCorrupt) || !strings.HasPrefix(err.Error(), ErrCorrupt.Error()+": "+test.want) {
				t.Fatalf("open: %v, want ErrCorrupt saying %q", err, test.want)
			}
		})
	}
	t.Run("an entry taken out", func(t *testing.T) {
		dir := newFolder(t)
		initAt(t, dir, 0)
		store := openAt(t, dir)
		for i := range 4 {
			appendTo(t, store, refused(fmt.Sprintf("code_%d", i)))
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		withoutTriggers(t, dir, `DELETE FROM es_decision WHERE sequence = 3`)
		if _, err := Open(ctx, dir); !errors.Is(err, ErrCorrupt) || err.Error() != ErrCorrupt.Error()+": the record of admission decisions goes from entry 2 to entry 4" {
			t.Fatalf("open: %v", err)
		}
	})
}

// A restore keeps the record and raises the epoch that later entries carry.
func TestARestoreKeepsTheRecordAndLaterEntriesNameTheNewEpoch(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	appendTo(t, store, refused("before"))
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Restore(context.Background(), dir, 0); err != nil {
		t.Fatal(err)
	}
	store = openAt(t, dir)
	appendTo(t, store, refused("after"))
	entries := decisionsOf(t, store, 0)
	if len(entries) != 2 || !strings.Contains(string(entries[0].Entry), `"epoch":1},`) || !strings.Contains(string(entries[1].Entry), `"epoch":2},`) {
		t.Fatalf("the entries around a restore are %+v", entries)
	}
	// An epoch of two digits reads back as well.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for range 8 {
		if _, _, _, err := Restore(context.Background(), dir, 0); err != nil {
			t.Fatal(err)
		}
	}
	store = openAt(t, dir)
	appendTo(t, store, refused("tenth"))
	if entries := decisionsOf(t, store, 2); len(entries) != 1 || !strings.Contains(string(entries[0].Entry), `"epoch":10},`) {
		t.Fatalf("the entry of the tenth epoch is %+v", entries)
	}
}

// At its limit the record takes no entry and forgets none; a trim makes room.
func TestAFullRecordTakesNoEntryUntilItIsTrimmed(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if store.maxDecisions != MaxDecisions || MaxDecisions != 1_000_000 {
		t.Fatalf("the record takes %d entries", store.maxDecisions)
	}
	store.maxDecisions = 3
	first := appendTo(t, store, refused("code_1"))
	appendTo(t, store, refused("code_2"))
	appendTo(t, store, refused("code_3"))
	for range 2 {
		if _, _, err := store.AppendDecision(ctx, refused("code_4")); !errors.Is(err, ErrRecordFull) || err.Error() != "the record of admission decisions is full: it holds 3 entries" {
			t.Fatalf("an entry above the limit: %v", err)
		}
		if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrRecordFull) || err.Error() != "the record of admission decisions is full: it holds 3 entries" {
			t.Fatalf("a check of a full record: %v", err)
		}
	}
	if got := sequencesOf(decisionsOf(t, store, 0)); got != "1 2 3" {
		t.Fatalf("a full record holds %q", got)
	}
	if _, err := store.TrimDecisions(ctx, 1, first.Hash); err != nil {
		t.Fatal(err)
	}
	requireTakesEntries(t, store)
	if next := appendTo(t, store, refused("code_4")); next.Sequence != 4 {
		t.Fatalf("the entry after the trim is %d", next.Sequence)
	}
	if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrRecordFull) {
		t.Fatalf("a check of a record that no request has found full yet: %v", err)
	}
	if _, _, err := store.AppendDecision(ctx, refused("code_5")); !errors.Is(err, ErrRecordFull) {
		t.Fatalf("an entry above the limit after the trim: %v", err)
	}
}

// What became of a run whose admit took the last places is stored all the same,
// at the end of the chain, and counts. The record then takes no other entry
// until a trim has made room for one.
func TestAFullRecordTakesWhatBecameOfAnAdmittedRun(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	open := func() *sqliteStore {
		store := openAt(t, dir).(*sqliteStore)
		store.maxDecisions = 3
		return store
	}
	store := open()
	requireFull := func(entries string) {
		t.Helper()
		full := "the record of admission decisions is full: it holds " + entries + " entries"
		for _, decision := range []Decision{refused("code"), admitted("run-0000000000000009")} {
			if _, _, err := store.AppendDecision(ctx, decision); !errors.Is(err, ErrRecordFull) || err.Error() != full {
				t.Fatalf("a decision for a full record: %v", err)
			}
		}
		if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrRecordFull) || err.Error() != full {
			t.Fatalf("a check of a full record: %v", err)
		}
	}
	appendTo(t, store, refused("code"))
	appendTo(t, store, admitted("run-0000000000000001"))
	appendTo(t, store, admitted("run-0000000000000002"))
	requireFull("3")
	for i, outcome := range []string{DecisionRefuse, DecisionUnknown} {
		_, room, err := store.AppendDecision(ctx, stopped(fmt.Sprintf("run-000000000000000%d", i+1), outcome))
		if want := -1 - int64(i); err != nil || room.Record != want {
			t.Fatalf("what became of run %d: room %+v, %v, want %d", i+1, room, err, want)
		}
		requireFull(strconv.Itoa(4 + i))
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	requireFull("5")
	entries := decisionsOf(t, store, 0) // checks the chain
	if got := sequencesOf(entries); got != "1 2 3 4 5" {
		t.Fatalf("the record holds the entries %q", got)
	}
	if _, err := store.TrimDecisions(ctx, 2, entries[1].Hash); err != nil {
		t.Fatal(err)
	}
	requireFull("3")
	if _, err := store.TrimDecisions(ctx, 3, entries[2].Hash); err != nil {
		t.Fatal(err)
	}
	if next := appendTo(t, store, refused("code")); next.Sequence != 6 {
		t.Fatalf("the entry after the trim is %d", next.Sequence)
	}
}

// A caller that has used its room is refused, and the others are not, until a
// trim removes entries of that caller. What became of an admitted run is
// stored all the same, and counts.
func TestACallerWithoutRoomIsRefusedAndTheOthersAreNot(t *testing.T) {
	ctx := context.Background()
	const a, b = "spiffe://example.org/agent/a", "spiffe://example.org/agent/b"
	const noRoom = "the caller has no room left in the record of admission decisions: " + a + " has "
	dir := newFolder(t)
	initAt(t, dir, 0)
	open := func() *sqliteStore {
		store := openAt(t, dir).(*sqliteStore)
		if store.maxDecisionsPerCaller != MaxDecisionsPerCaller || MaxDecisionsPerCaller != 100_000 {
			t.Fatalf("the record takes %d entries of one caller", store.maxDecisionsPerCaller)
		}
		store.maxDecisionsPerCaller = 3
		return store
	}
	store := open()
	requireRefused := func(entries string) {
		t.Helper()
		for _, decision := range []Decision{refused("code"), admitted("run-0000000000000009")} {
			stored, room, err := store.AppendDecision(ctx, of(a, decision))
			if !errors.Is(err, ErrCallerRoomUsed) || errors.Is(err, ErrRecordFull) || err.Error() != noRoom+entries+" entries" || stored.Sequence != 0 || room != (DecisionRoom{}) {
				t.Fatalf("a decision for a caller without room: %+v, %+v, %v", stored, room, err)
			}
			requireTakesEntries(t, store)
		}
	}
	requireRoom := func(decision Decision, want int64) StoredDecision {
		t.Helper()
		stored, room, err := store.AppendDecision(ctx, decision)
		if err != nil || room.Caller != want {
			t.Fatalf("a decision for %s: room %+v, %v, want %d", decision.Caller, room, err, want)
		}
		return stored
	}

	requireRoom(of(a, refused("code")), 2)
	requireRoom(of(a, admitted("run-0000000000000001")), 1)
	third := requireRoom(of(a, admitted("run-0000000000000002")), 0)
	requireRefused("3")
	// ES could not stage one of the admitted runs, and Nomad did not confirm
	// the other.
	for i, outcome := range []string{DecisionRefuse, DecisionUnknown} {
		requireRoom(of(a, stopped(fmt.Sprintf("run-000000000000000%d", i+1), outcome)), -1-int64(i))
	}
	requireRefused("5")
	// The message of b's refusal looks like the caller field of an entry of a.
	disguised := of(b, refused("code"))
	disguised.Answer.Message = `","caller":"` + a + `","x":"`
	requireRoom(disguised, 2)
	requireRoom(of(b, refused("code")), 1)
	if got := sequencesOf(decisionsOf(t, store, 0)); got != "1 2 3 4 5 6 7" {
		t.Fatalf("the record holds the entries %q", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	requireRefused("5")
	if _, err := store.TrimDecisions(ctx, 3, [32]byte{}); !errors.Is(err, ErrNotInRecord) {
		t.Fatalf("a trim with a wrong hash: %v", err)
	}
	requireRefused("5")
	if _, err := store.TrimDecisions(ctx, 3, third.Hash); err != nil {
		t.Fatal(err)
	}
	requireRoom(of(a, refused("code")), 0)
	requireRefused("3")
	requireRoom(of(b, refused("code")), 0)
	if got := sequencesOf(decisionsOf(t, store, 0)); got != "4 5 6 7 8 9" {
		t.Fatalf("the record holds the entries %q", got)
	}
}

// An entry that was not stored takes no room of its caller, and a trim that
// removed nothing gives none back.
func TestOnlyStoredEntriesTakeTheRoomOfACaller(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	run := func(statement string) {
		t.Helper()
		if _, err := store.conn.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	requireUsed := func(want int64) {
		t.Helper()
		_, room, err := store.AppendDecision(ctx, refused("code"))
		if err != nil || room.Caller != MaxDecisionsPerCaller-want {
			t.Fatalf("room %+v, %v, want %d entries used", room, err, want)
		}
	}
	first := appendTo(t, store, refused("code"))
	run(`CREATE TEMP TRIGGER refused BEFORE INSERT ON main.es_decision BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if _, _, err := store.AppendDecision(ctx, refused("code")); err == nil {
		t.Fatal("the entry was stored")
	}
	run(`DROP TRIGGER refused`)
	requireUsed(2)
	run(`CREATE TEMP TRIGGER refused BEFORE DELETE ON main.es_decision BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if _, err := store.TrimDecisions(ctx, 1, first.Hash); err == nil {
		t.Fatal("the entry was removed")
	}
	run(`DROP TRIGGER refused`)
	requireUsed(3)
	if _, err := store.TrimDecisions(ctx, 1, first.Hash); err != nil {
		t.Fatal(err)
	}
	requireUsed(3)
}

// A trim gives each caller back the room of its removed entries, so it fails
// when it cannot read one of them, and removes nothing.
func TestATrimThatCannotReadAnOldEntryRemovesNothing(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	appendTo(t, store, refused("code"))
	appendTo(t, store, refused("code"))
	third := appendTo(t, store, refused("code"))
	appendTo(t, store, refused("code"))
	// SQLite cannot evaluate abs of the lowest integer.
	if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_decision RENAME TO kept;
CREATE VIEW es_decision AS SELECT sequence, CASE sequence WHEN 2 THEN abs(-9223372036854775807 - 1) ELSE entry END AS entry FROM kept;
CREATE TRIGGER removal INSTEAD OF DELETE ON es_decision BEGIN DELETE FROM kept WHERE sequence = OLD.sequence; END`); err != nil {
		t.Fatal(err)
	}
	if err := store.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		entriesOf, err := countOldDecisions(ctx, tx, 3)
		if err == nil {
			t.Errorf("the count is %v", entriesOf)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if held, err := store.TrimDecisions(ctx, 3, third.Hash); err == nil || held != (DecisionRange{}) {
		t.Fatalf("a trim over an entry that cannot be read: %+v, %v", held, err)
	}
	if held, err := store.DecisionRange(ctx); err != nil || held.Count() != 4 {
		t.Fatalf("the record has the range %+v, %v, want 4 entries", held, err)
	}
}

// Only a full record is passed over for what became of an admitted run: when ES
// cannot read what the entry follows, it stores nothing.
func TestWhatBecameOfARunIsNotStoredWithoutTheInstallation(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if _, err := store.conn.ExecContext(ctx, `ALTER TABLE es_installation RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if stored, _, err := store.AppendDecision(ctx, stopped("run-0000000000000001", DecisionRefuse)); err == nil {
		t.Fatalf("ES stored %s", stored.Entry)
	}
	if held, err := store.DecisionRange(ctx); err != nil || held.Count() != 0 {
		t.Fatalf("the record has the range %+v, %v, want no entry", held, err)
	}
}

// After a commit whose outcome is unknown the record takes no further entry
// until the database is opened again. Here SQLite's commit hook makes the
// commit fail.
func TestAfterAnUnknownCommitTheRecordTakesNoEntryUntilReopened(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	appendTo(t, store, refused("before"))
	failing := true
	if err := store.conn.Raw(func(driver any) error {
		driver.(sqlite.HookRegisterer).RegisterCommitHook(func() int32 {
			if failing {
				return 1
			}
			return 0
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("an append whose commit failed: %v", err)
	}
	failing = false
	for range 3 {
		if _, _, err := store.AppendDecision(ctx, refused("later")); !errors.Is(err, ErrCommitUnknown) || err.Error() != "the outcome of the write is unknown: of an earlier write, so the record takes no further entry until it is opened again" {
			t.Fatalf("an append after an unknown commit: %v", err)
		}
		if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrCommitUnknown) || err.Error() != "the outcome of the write is unknown: of an earlier write, so the record takes no further entry until it is opened again" {
			t.Fatalf("a check after an unknown commit: %v", err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openAt(t, dir)
	requireTakesEntries(t, reopened)
	if next := appendTo(t, reopened, refused("later")); next.Sequence != 2 {
		t.Fatalf("the entry after the reopen is %d", next.Sequence)
	}
}

// codeError is an error of SQLite by its result code.
type codeError int

func (e codeError) Error() string { return fmt.Sprintf("result code %d", int(e)) }
func (e codeError) Code() int     { return int(e) }

// failures are the errors that a failingStore gives in place of a step of a
// transaction, while they are set. It calls beforeStep, if set, before each
// BEGIN, query, statement and commit, and beforeCommit, if set, before each
// commit, which can wait there as for a slow disk.
type failures struct {
	begin, insert, commit error
	statement             string
	statementErr          error
	query                 string
	queryErr              error
	rowsErr               error // ends the rows of query after the first one
	rowsAffectedErr       error
	beforeCommit          func()
	beforeStep            func(step string)
}

func (f *failures) step(step string) {
	if f.beforeStep != nil {
		f.beforeStep(step)
	}
}

// failingStore opens the record in a fresh folder over a driver that fails as
// the failures say.
func failingStore(t *testing.T) (*sqliteStore, *failures) {
	t.Helper()
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	fail := &failures{}
	db := sql.OpenDB(failingDriver{filepath.Join(dir, FileName), fail})
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store := &sqliteStore{dir: dir, db: db, conn: conn, maxDecisions: MaxDecisions, maxDecisionsPerCaller: MaxDecisionsPerCaller, now: time.Now}
	t.Cleanup(func() { _ = store.Close() })
	path := filepath.Join(dir, FileName)
	if store.identity, err = pathIdentityOf(path); err != nil {
		t.Fatal(err)
	}
	if store.identity.journal, err = keepJournal(path, makeDatabaseFile); err != nil {
		t.Fatal(err)
	}
	if err := store.settle(ctx, path, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.verify(ctx, schemaVersion, schema); err != nil {
		t.Fatal(err)
	}
	identity, err := pathIdentityOf(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	store.identity = identity
	return store, fail
}

type failingDriver struct {
	path string
	fail *failures
}

func (d failingDriver) Connect(context.Context) (driver.Conn, error) {
	conn, err := d.Driver().Open(dsn(d.path))
	return failingConn{conn, d.fail}, err
}

func (d failingDriver) Driver() driver.Driver { return &sqlite.Driver{} }

type failingConn struct {
	driver.Conn
	fail *failures
}

func (c failingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.fail.step(query)
	if query == appendDecisionSQL && c.fail.insert != nil {
		return nil, c.fail.insert
	}
	if c.fail.statementErr != nil && query == c.fail.statement {
		return nil, c.fail.statementErr
	}
	result, err := c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	if c.fail.rowsAffectedErr != nil && query == setHandoffSQL {
		return failingResult{Result: result, err: c.fail.rowsAffectedErr}, nil
	}
	return result, nil
}

// failingResult answers RowsAffected with err while it is set.
type failingResult struct {
	driver.Result
	err error
}

func (r failingResult) RowsAffected() (int64, error) {
	if r.err != nil {
		return 0, r.err
	}
	return r.Result.RowsAffected()
}

func (c failingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.fail.step(query)
	if c.fail.queryErr != nil && query == c.fail.query {
		return nil, c.fail.queryErr
	}
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err == nil && c.fail.rowsErr != nil && query == c.fail.query {
		return &failingRows{Rows: rows, err: c.fail.rowsErr}, nil
	}
	return rows, err
}

// failingRows gives the first row and then err.
type failingRows struct {
	driver.Rows
	err  error
	read bool
}

func (r *failingRows) Next(values []driver.Value) error {
	if r.read {
		return r.err
	}
	r.read = true
	return r.Rows.Next(values)
}

func (c failingConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	c.fail.step("BEGIN")
	if c.fail.begin != nil {
		return nil, c.fail.begin
	}
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, options)
	return failingTx{tx, c.fail}, err
}

type failingTx struct {
	driver.Tx
	fail *failures
}

// Commit undoes the transaction when it is to fail.
func (t failingTx) Commit() error {
	t.fail.step("COMMIT")
	if t.fail.beforeCommit != nil {
		t.fail.beforeCommit()
	}
	if t.fail.commit == nil {
		return t.Tx.Commit()
	}
	return errors.Join(t.fail.commit, t.Tx.Rollback())
}

// A commit for which the disk had no room stored nothing, and the record takes
// the next entry as soon as there is room. After any other failed commit,
// above all a failed sync, nobody knows what the disk holds, and the record
// takes no entry until it is opened again.
func TestOnlyACommitWithoutRoomLetsTheRecordGoOn(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name   string
		fails  error
		goesOn bool
	}{
		{"the disk is full", codeError(sqlite3.SQLITE_FULL), true},
		{"a write failed, as with a used-up quota", codeError(sqlite3.SQLITE_IOERR_WRITE), true},
		{"a sync failed", codeError(sqlite3.SQLITE_IOERR_FSYNC), false},
		{"a sync of the folder failed", codeError(sqlite3.SQLITE_IOERR_DIR_FSYNC), false},
		{"the file could not be cut", codeError(sqlite3.SQLITE_IOERR_TRUNCATE), false},
		{"an input or output error of no kind", codeError(sqlite3.SQLITE_IOERR), false},
		{"another process holds the database", codeError(sqlite3.SQLITE_BUSY), false},
		{"an error with no code", errors.New("database or disk is full (13)"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, fail := failingStore(t)
			appendTo(t, store, refused("before"))
			fail.commit = test.fails
			for range 2 {
				_, _, err := store.AppendDecision(ctx, refused("lost"))
				if err == nil || errors.Is(err, ErrCommitUnknown) == test.goesOn || errors.Is(err, ErrUnavailable) != test.goesOn {
					t.Fatalf("an append whose commit failed: %v", err)
				}
			}
			fail.commit = nil
			if !test.goesOn {
				if _, _, err := store.AppendDecision(ctx, refused("later")); !errors.Is(err, ErrCommitUnknown) {
					t.Fatalf("an append after the failed commit: %v", err)
				}
				if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrCommitUnknown) {
					t.Fatalf("a check after the failed commit: %v", err)
				}
				return
			}
			requireTakesEntries(t, store)
			if next := appendTo(t, store, refused("later")); next.Sequence != 2 {
				t.Fatalf("the entry after the failed commit is %d", next.Sequence)
			}
			if got := store.entriesOf[refused("").Caller]; got != 2 {
				t.Fatalf("the caller has %d entries, want 2", got)
			}
		})
	}
}

// The disk can refuse a write before the commit too, that of a page to the
// journal. The record then takes entries again once there is room, before any
// request comes.
func TestAWriteRefusedBeforeTheCommitLetsTheRecordGoOn(t *testing.T) {
	for _, code := range []codeError{sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR_WRITE} {
		store, fail := failingStore(t)
		fail.insert = code
		if _, _, err := store.AppendDecision(context.Background(), refused("lost")); !errors.Is(err, errWriteRefused) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("an append with %v: %v", code, err)
		}
		fail.insert = nil
		requireTakesEntries(t, store)
	}
}

// SQLite undoes a refused write when the next transaction begins. For that it
// cuts the file, and btrfs with a used-up quota refuses the cut as well. The
// record still takes entries again once there is room, before any request
// comes. A commit of unknown outcome stops it all the same.
func TestAFailureAfterARefusedWriteDoesNotHideIt(t *testing.T) {
	ctx := context.Background()
	store, fail := failingStore(t)
	fail.commit = codeError(sqlite3.SQLITE_IOERR_WRITE)
	if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, errWriteRefused) {
		t.Fatalf("an append while the disk takes no write: %v", err)
	}
	fail.begin = codeError(sqlite3.SQLITE_IOERR_TRUNCATE)
	for range 2 {
		if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("an append while the disk takes no cut: %v", err)
		}
	}
	*fail = failures{}
	requireTakesEntries(t, store)
	appendTo(t, store, refused("later"))

	fail.commit = codeError(sqlite3.SQLITE_FULL)
	if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, errWriteRefused) {
		t.Fatalf("an append while the disk is full: %v", err)
	}
	fail.commit = codeError(sqlite3.SQLITE_IOERR_FSYNC)
	if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("an append whose sync fails: %v", err)
	}
	fail.commit = nil
	if err := store.CheckDecisionRecord(ctx); !errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("a check after a failed sync: %v", err)
	}
}

// Another failure than a refused write is not hidden by an earlier one that is
// over, and hides no later one.
func TestAFailureAfterTheRoomCameBackIsItsOwn(t *testing.T) {
	ctx := context.Background()
	store, fail := failingStore(t)
	fail.insert = codeError(sqlite3.SQLITE_FULL)
	if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, errWriteRefused) {
		t.Fatalf("an append while the disk is full: %v", err)
	}
	fail.insert = codeError(sqlite3.SQLITE_IOERR_READ)
	requireTakesEntries(t, store)
	_, _, failure := store.AppendDecision(ctx, refused("lost"))
	if err := store.CheckDecisionRecord(ctx); err == nil || failure == nil || err.Error() != failure.Error() {
		t.Fatalf("a check after a failed read: %v, want %v", err, failure)
	}
	fail.insert = codeError(sqlite3.SQLITE_FULL)
	if _, _, err := store.AppendDecision(ctx, refused("lost")); !errors.Is(err, errWriteRefused) {
		t.Fatalf("an append while the disk is full again: %v", err)
	}
	fail.insert = nil
	requireTakesEntries(t, store)
}

// Without a folder that takes a new file the try fails, and so does one whose
// folder no longer names the database, or with less room past the end of the
// database than the longest entry and what goes with it need.
func TestTheTryNeedsAFileAndTheRoomOfAnEntry(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	ctx := context.Background()
	store, _ := failingStore(t)
	size, err := fileSize(filepath.Join(store.dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	store.decisionFailure = errWriteRefused
	lift := limitFileSize(t, size+2*MaxDecisionBytes-1)
	err = store.CheckDecisionRecord(ctx)
	lift()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a check with one byte too little room: %v", err)
	}
	dir := store.dir
	if err := tryWrite(filepath.Join(dir, "missing"), 0, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a try without a folder: %v", err)
	}
	missingDir := t.TempDir()
	store.dir = missingDir
	err = store.CheckDecisionRecord(ctx)
	t.Logf("a check in a folder without the database: %v", err)
	want := replacementRefusal("something else", missingDir)
	if !errors.Is(err, ErrReplaced) || err.Error() != want {
		t.Fatalf("a check in a folder without the database: %v, want %q", err, want)
	}
	store.dir = dir
	limitFileSize(t, size+2*MaxDecisionBytes)
	requireTakesEntries(t, store)
}

// A raise of a floor keeps the older rule: whatever fails its commit leaves the
// outcome unknown, a refused write too.
func TestARefusedCommitOfARaiseIsOfUnknownOutcome(t *testing.T) {
	ctx := context.Background()
	store, fail := failingStore(t)
	floor, err := store.Floor(ctx, FloorTrustSequence)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []codeError{sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR_WRITE} {
		fail.commit = code
		if _, err := store.RaiseFloor(ctx, FloorTrustSequence, floor.Revision, floor.Value+1, [32]byte{1}); !errors.Is(err, ErrCommitUnknown) {
			t.Fatalf("a raise whose commit fails with %v: %v", code, err)
		}
	}
}

// A real write that the operating system refuses at a commit, here for a limit
// on the size of a file, which SQLite reports as it reports a used-up quota. The
// limit stops only the database from growing: a small file stays far below it.
// While it holds, the record takes no entry and CheckDecisionRecord says so.
// Once it is gone, both go on, on the open database, and nothing of the try
// stays in the folder.
func TestTheRecordGoesOnOnceTheDiskTakesWritesAgain(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	ctx := context.Background()
	for _, first := range []string{"check", "append"} {
		t.Run(first+" first", func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir)
			stored, size := StoredDecision{}, int64(0)
			for size < 4*MaxDecisionBytes {
				stored = appendTo(t, store, refused("before"))
				var err error
				if size, err = fileSize(filepath.Join(dir, FileName)); err != nil {
					t.Fatal(err)
				}
			}

			lift := limitFileSize(t, size)
			var refusal error
			for last := stored.Sequence + 100; refusal == nil && stored.Sequence < last; {
				var next StoredDecision
				if next, _, refusal = store.AppendDecision(ctx, refused("fills_the_page")); refusal == nil {
					stored = next
				}
			}
			_, _, again := store.AppendDecision(ctx, refused("later"))
			checks := []error{store.CheckDecisionRecord(ctx), store.CheckDecisionRecord(ctx)}
			lift()

			for _, err := range []error{refusal, again} {
				if !errors.Is(err, errWriteRefused) || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrCommitUnknown) {
					t.Fatalf("an append while the disk takes no write: %v", err)
				}
			}
			for _, err := range checks {
				if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrCommitUnknown) || !strings.Contains(err.Error(), "write "+filepath.Join(dir, FileName)+"-room-") {
					t.Fatalf("a check while the disk takes no write: %v", err)
				}
			}
			if first == "check" {
				requireTakesEntries(t, store)
			}
			next := appendTo(t, store, refused("later"))
			if next.Sequence != stored.Sequence+1 {
				t.Fatalf("the entry after %d is %d", stored.Sequence, next.Sequence)
			}
			requireTakesEntries(t, store)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if names, err := os.ReadDir(dir); err != nil || len(names) != 2 || names[0].Name() != FileName || names[1].Name() != FileName+"-journal" {
				t.Fatalf("the folder holds %v (%v)", names, err)
			}
			requireNothingToUndo(t, dir)
			if held := decisionsOf(t, openAt(t, dir), 0); int64(len(held)) != next.Sequence || held[len(held)-1].Hash != next.Hash {
				t.Fatalf("the record holds %d entries, want %d", len(held), next.Sequence)
			}
		})
	}
}

// After an entry that failed for another reason than the disk's room, only the
// next stored entry shows that the record takes entries again.
func TestAStoredEntryEndsAnEarlierFailure(t *testing.T) {
	ctx := context.Background()
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir).(*sqliteStore)
	if _, err := store.conn.ExecContext(ctx, `CREATE TRIGGER refused BEFORE INSERT ON es_decision BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	_, _, failure := store.AppendDecision(ctx, refused("lost"))
	if failure == nil {
		t.Fatal("an entry was stored against the trigger")
	}
	if _, err := store.conn.ExecContext(ctx, `DROP TRIGGER refused`); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckDecisionRecord(ctx); err == nil || err.Error() != failure.Error() {
		t.Fatalf("a check before the next entry: %v, want %v", err, failure)
	}
	appendTo(t, store, refused("later"))
	requireTakesEntries(t, store)
}

// ownProcessEnv names the test that a process started by inOwnProcess runs.
const ownProcessEnv = "CONTROLSTATE_TEST_OWN_PROCESS"

// inOwnProcess says whether this process runs only the test t. In any other
// process it runs t again in one of its own, fails t when that fails, and
// returns false: t then has nothing left to do.
func inOwnProcess(t *testing.T) bool {
	t.Helper()
	if os.Getenv(ownProcessEnv) == t.Name() {
		return true
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), ownProcessEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
		t.Fatalf("in a process of its own: %v\n%s", err, out)
	}
	return false
}

// limitFileSize lets this process write no file beyond size bytes until the
// returned function is called. Only a test inOwnProcess may call it: the limit
// also holds for the log of opened files that go test has a test process write,
// and a write of that log that fails fails the whole run.
func limitFileSize(t *testing.T, size int64) (lift func()) {
	t.Helper()
	if name, _, _ := strings.Cut(t.Name(), "/"); os.Getenv(ownProcessEnv) != name {
		t.Fatal("a limit on the size of a file outside a process of its own")
	}
	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	limited := before
	limited.Cur = uint64(size)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Fatal(err)
	}
	lift = sync.OnceFunc(func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(lift)
	return lift
}

// requireTakesEntries checks that the record says it takes entries.
func requireTakesEntries(t *testing.T, record DecisionRecord) {
	t.Helper()
	if err := record.CheckDecisionRecord(context.Background()); err != nil {
		t.Fatalf("the record takes no entry: %v", err)
	}
}

// ES killed at a random moment while it writes entries leaves every entry it
// reported stored, and at most the one it was writing, in a chain that holds.
// A write of an entry can change several pages, and what undoes one cut short is
// the -journal file: only the whole folder is the database then.
func TestAfterACrashTheRecordHoldsEveryEntryReportedStored(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(7001))
	for round := range 12 {
		dir := newFolder(t)
		initAt(t, dir, 0)
		running := startChild(t, "append", dir)
		time.Sleep(time.Duration(rng.Intn(40_000)) * time.Microsecond)
		last, lines := running.kill(t)
		last = max(last, 0)
		store, err := Open(ctx, dir)
		if err != nil {
			t.Fatalf("round %d: open after the crash: %v (child: %v)", round, err, lines)
		}
		held, err := store.DecisionRange(ctx)
		if err != nil || held.Last < last || held.Last > last+1 {
			t.Fatalf("round %d: the record holds %+v (%v) after the child reported entry %d stored", round, held, err, last)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Every stored entry is in es-state.sqlite3 itself, also while ES runs, and in
// no other file that a write log would keep.
func TestTheDatabaseFileAloneHoldsEveryStoredEntry(t *testing.T) {
	dir := newFolder(t)
	initAt(t, dir, 0)
	store := openAt(t, dir)
	for range 12 {
		stored := appendTo(t, store, refused("code"))
		alone := openAt(t, copyFileAlone(t, dir))
		held := decisionsOf(t, alone, stored.Sequence-1)
		if len(held) != 1 || held[0].Hash != stored.Hash {
			t.Fatalf("after entry %d was stored the file alone ends with %+v", stored.Sequence, held)
		}
		if err := alone.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// formatOne makes a database of format 1, as ES made it before the record of
// admission decisions: the installation at epoch 3 and the trust floor at 41.
func formatOne(t *testing.T) string {
	t.Helper()
	// Format 1 is what installed databases hold, so its definition is fixed.
	var text strings.Builder
	for _, object := range floorSchema {
		fmt.Fprintf(&text, "%s %s %s\n", object.kind, object.name, object.sql)
	}
	if got := sha256.Sum256([]byte(text.String())); hex.EncodeToString(got[:]) != formatOneSHA256 {
		t.Fatalf("the schema of format 1 changed (%x): databases that hold it would no longer open", got)
	}
	dir := newFolder(t)
	file, err := os.OpenFile(filepath.Join(dir, FileName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, object := range floorSchema {
		if err := rawExec(t, dir, object.sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := rawExec(t, dir, fmt.Sprintf(`INSERT INTO es_installation (singleton, installation_id, epoch) VALUES (1, x'%s', 3);
INSERT INTO es_floor (name, value, digest, revision, epoch) VALUES ('egs_trust_sequence', 0, NULL, 1, 3);
UPDATE es_floor SET value = 41, digest = x'%s', revision = 2;
PRAGMA application_id = %d; PRAGMA user_version = 1`, strings.Repeat("5a", 32), strings.Repeat("c3", 32), applicationID)); err != nil {
		t.Fatal(err)
	}
	return dir
}

const formatOneSHA256 = "7dc2f452f51e464ba6dd3dc380d6d07033b02cd7671bd619cf7fedd79e47e64d"

func requireFormatOneKept(t *testing.T, store Database) {
	t.Helper()
	installation, err := store.Installation(context.Background())
	if err != nil || installation.ID != [32]byte([]byte(strings.Repeat("\x5a", 32))) || installation.Epoch != 3 {
		t.Fatalf("the upgraded database holds %+v (%v)", installation, err)
	}
	if floor := floorOf(t, store); floor != (Floor{Value: 41, Digest: [32]byte([]byte(strings.Repeat("\xc3", 32))), DigestKnown: true, Revision: 2, Epoch: 3}) {
		t.Fatalf("the upgraded database holds the floor %+v", floor)
	}
}

// Open brings a database of format 1 to format 3 and changes nothing it held.
func TestOpenUpgradesADatabaseOfFormatOne(t *testing.T) {
	ctx := context.Background()
	dir := formatOne(t)
	store := openAt(t, dir).(*sqliteStore)
	requireFormatOneKept(t, store)
	if held, err := store.DecisionRange(ctx); err != nil || held != (DecisionRange{}) {
		t.Fatalf("the upgraded record: %+v %v", held, err)
	}
	appendTo(t, store, refused("first"))
	// An ES that reads format 1 only judges the database like this.
	if err := store.verify(ctx, 1, floorSchema); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "format 3") {
		t.Fatalf("an older ES would answer %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openAt(t, dir)
	requireFormatOneKept(t, reopened)
	if got := sequencesOf(decisionsOf(t, reopened, 0)); got != "1" {
		t.Fatalf("a second open left the entries %q", got)
	}
}

// Restore upgrades too: a copy to restore can be older than ES.
func TestRestoreUpgradesADatabaseOfFormatOne(t *testing.T) {
	dir := formatOne(t)
	_, after, installation, err := Restore(context.Background(), dir, 50)
	if err != nil || after != (Floor{Value: 50, Revision: 3, Epoch: 4}) || installation.Epoch != 4 {
		t.Fatalf("restore of format 1: %+v %+v %v", after, installation, err)
	}
	appendTo(t, openAt(t, dir), refused("first"))
}

// A database of format 1 that breaks format 1's rules is refused and stays
// as it was: an upgrade never repairs or hides damage.
func TestADamagedDatabaseOfFormatOneIsRefusedUnchanged(t *testing.T) {
	for name, statement := range map[string]string{
		"a dropped trigger":           `DROP TRIGGER es_floor_kept`,
		"an added table":              `CREATE TABLE extra (x INTEGER)`,
		"a table of the record":       decisionSchema[0].sql,
		"a floor of an earlier epoch": `DROP TRIGGER es_installation_kept; DROP TRIGGER es_floor_forward; UPDATE es_floor SET epoch = 9`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := formatOne(t)
			if err := rawExec(t, dir, statement); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			// Twice: a refused open lets go of the database.
			for range 2 {
				if _, err := Open(context.Background(), dir); !errors.Is(err, ErrCorrupt) {
					t.Fatalf("open: %v", err)
				}
			}
			if after, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || string(after) != string(before) {
				t.Fatalf("a refused upgrade changed the database (%v)", err)
			}
		})
	}
}

// An upgrade that finds no room leaves format 1 as it was, and says so.
func TestAnUpgradeWithNoRoomLeavesFormatOne(t *testing.T) {
	ctx := context.Background()
	dir := formatOne(t)
	path := filepath.Join(dir, FileName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// SQLite answers "database or disk is full" at this size.
	if _, err := store.conn.ExecContext(ctx, "PRAGMA max_page_count = 1"); err != nil {
		t.Fatal(err)
	}
	if err := store.upgrade(ctx); err == nil || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("an upgrade with no room: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatalf("an upgrade with no room changed the database (%v)", err)
	}
	requireFormatOneKept(t, openAt(t, dir))
}

// ES killed at a random moment of an upgrade leaves format 1 or format 3,
// each whole: the next open finishes.
func TestAnUpgradeKilledAtAnyMomentIsFinishedByTheNextOpen(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(7002))
	for round := range 20 {
		dir := formatOne(t)
		running := startChild(t, "upgrade", dir)
		time.Sleep(time.Duration(rng.Intn(6_000)) * time.Microsecond)
		_, lines := running.kill(t)
		store, err := Open(ctx, dir)
		if err != nil {
			t.Fatalf("round %d: open after an interrupted upgrade: %v (child: %v)", round, err, lines)
		}
		requireFormatOneKept(t, store)
		if stored := appendTo(t, store, refused("first")); stored.Sequence != 1 {
			t.Fatalf("round %d: the first entry is %d", round, stored.Sequence)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A record that ES cannot read or write takes no entry, and says so: an error
// that is passed over here would admit a request that nothing records, or
// report a trim that removed nothing. Each case breaks one step on the open
// database.
func TestARecordThatCannotBeReadOrWrittenTakesNoEntry(t *testing.T) {
	ctx := context.Background()
	const view = `ALTER TABLE es_decision RENAME TO kept; CREATE VIEW es_decision AS SELECT `
	for _, test := range []struct {
		name   string
		damage string
		// works names the calls that do not need the broken step.
		works string
	}{
		{"no installation", `ALTER TABLE es_installation RENAME TO gone`, "range trim"},
		{"no record", `ALTER TABLE es_decision RENAME TO gone`, ""},
		{"a newest entry that cannot be read", view + `sequence, CASE sequence WHEN 3 THEN abs(-9223372036854775807 - 1) ELSE entry END AS entry FROM kept`, "range"},
		{"a sequence that is not a number", view + `CASE sequence WHEN 3 THEN 'x' ELSE sequence END AS sequence, entry FROM kept`, ""},
		{"a sequence that is not a number once entries were removed", `CREATE TABLE removed (x INTEGER); ` +
			view + `CASE WHEN sequence = 3 AND EXISTS (SELECT 1 FROM removed) THEN 'x' ELSE sequence END AS sequence, entry FROM kept;
CREATE TRIGGER removal INSTEAD OF DELETE ON es_decision BEGIN INSERT INTO removed VALUES (1); END`, "read range"},
		{"an entry that cannot be added", `CREATE TRIGGER refused BEFORE INSERT ON es_decision BEGIN SELECT RAISE(ABORT, 'refused'); END`, "read range trim"},
		{"entries that cannot be removed", `CREATE TRIGGER refused BEFORE DELETE ON es_decision BEGIN SELECT RAISE(ABORT, 'refused'); END`, "append read range"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := newFolder(t)
			initAt(t, dir, 0)
			store := openAt(t, dir).(*sqliteStore)
			first := appendTo(t, store, refused("before"))
			appendTo(t, store, refused("before"))
			appendTo(t, store, refused("before"))
			if _, err := store.conn.ExecContext(ctx, test.damage); err != nil {
				t.Fatal(err)
			}
			stored, room, appendErr := store.AppendDecision(ctx, refused("later"))
			if appendErr != nil && (errors.Is(appendErr, ErrCommitUnknown) || stored.Sequence != 0 || room != (DecisionRoom{})) {
				t.Errorf("append: %+v, %+v, %v", stored, room, appendErr)
			}
			// ES says that it is ready only while the record takes entries.
			for range 2 {
				if checkErr := store.CheckDecisionRecord(ctx); (checkErr == nil) != (appendErr == nil) || checkErr != nil && !isOwnError(checkErr) {
					t.Errorf("check: %v after an append that got: %v", checkErr, appendErr)
				}
			}
			readErr := store.Decisions(ctx, 0, func(StoredDecision) error { return nil })
			held, rangeErr := store.DecisionRange(ctx)
			if rangeErr != nil && held != (DecisionRange{}) {
				t.Errorf("range: %+v, %v", held, rangeErr)
			}
			held, trimErr := store.TrimDecisions(ctx, 1, first.Hash)
			if trimErr != nil && (errors.Is(trimErr, ErrNotInRecord) || held != (DecisionRange{})) {
				t.Errorf("trim: %+v, %v", held, trimErr)
			}
			var works []string
			for _, call := range []struct {
				name string
				err  error
			}{{"append", appendErr}, {"read", readErr}, {"range", rangeErr}, {"trim", trimErr}} {
				if call.err == nil {
					works = append(works, call.name)
				}
			}
			if got := strings.Join(works, " "); got != test.works {
				t.Errorf("without an error: %q, want %q (append %v, read %v, range %v, trim %v)", got, test.works, appendErr, readErr, rangeErr, trimErr)
			}
		})
	}
}
