package runlog

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func tallyOf(output string) *Tally {
	tally := NewTally()
	_, _ = tally.Write([]byte(output))
	return tally
}

func TestCompleteTellsALossFromWhatDockerChanges(t *testing.T) {
	for _, test := range []struct {
		name     string
		printed  string
		log      string
		complete bool
	}{
		{"nothing", "", "", true},
		{"the same", "one\ntwo\n", "one\ntwo\n", true},
		{"the same, in other languages", "größer\n東京\n", "größer\n東京\n", true},
		{"a byte that is not UTF-8", "a\xffb\n", "a\ufffdb\n", true},
		{"a character split in two", "ab€cd\n", "ab\ufffd\ufffd\ufffdcd\n", true},
		{"bytes that end the output", "ab\xff\xfe", "ab\ufffd\ufffd", true},
		{"the start is missing", "one\ntwo\n", "two\n", false},
		{"the middle is missing", "one\ntwo\nthree\n", "one\nthree\n", false},
		{"the end is missing", "one\ntwo\n", "one\n", false},
		{"the last byte is missing", "one\n", "one", false},
		{"everything is missing", "one\n", "", false},
		{"two lines in the wrong order", "one\ntwo\n", "two\none\n", false},
		{"another line of the same length", "one\ntwo\n", "one\nsix\n", false},
		{"a line more", "one\n", "one\ntwo\n", false},
		{"something, though nothing was printed", "", "one\n", false},
		{"a character without an ASCII byte is missing", "one東two\n", "onetwo\n", false},
		// The limit that contracts.md names: ES cannot see this loss.
		{"such a character is missing, and Docker made up its length elsewhere", "one東\xff\xff\n", "one\ufffd\ufffd\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			record := NewRecord("run-1", "allocation-1", tallyOf(test.printed))
			if got := record.Complete(tallyOf(test.log)); got != test.complete {
				t.Fatalf("complete = %t, want %t", got, test.complete)
			}
		})
	}
}

// The supervisor and ES read the same output in other pieces.
func TestTallyDoesNotDependOnThePieces(t *testing.T) {
	const output = "one\n東京\xff two\x00\x7f\x80\nthree€"
	want := NewRecord("run-1", "allocation-1", tallyOf(output))
	if want.Bytes != int64(len(output)) || tallyOf(output).Bytes() != want.Bytes {
		t.Fatalf("%d bytes, want %d", want.Bytes, len(output))
	}
	if ascii := fmt.Sprintf("%x", sha256.Sum256([]byte("one\n two\x00\x7f\nthree"))); want.ASCIISHA256 != ascii {
		t.Fatalf("ASCII digest %s, want %s", want.ASCIISHA256, ascii)
	}
	for size := 1; size < len(output); size++ {
		tally := NewTally()
		for rest := output; rest != ""; {
			piece := rest[:min(size, len(rest))]
			rest = rest[len(piece):]
			if count, err := tally.Write([]byte(piece)); count != len(piece) || err != nil {
				t.Fatalf("write: %d, %v", count, err)
			}
		}
		if got := NewRecord("run-1", "allocation-1", tally); got != want {
			t.Fatalf("in pieces of %d: %+v, want %+v", size, got, want)
		}
	}
}

func TestRecordFormat(t *testing.T) {
	record := NewRecord("run-1", "allocation-1", tallyOf("one\n東\n"))
	content, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	// printf 'one\n\n' | sha256sum
	const want = `{"schema":{"name":"execution-substrate.stdout-record","version":"v1"},"run_id":"run-1","allocation_id":"allocation-1","bytes":8,"ascii_sha256":"e1fab8e3a85da76b442cce547fcdbc42f8f05f876486db2a0c48a3b2f20bf62d"}`
	if got := string(content); got != want {
		t.Fatalf("record %s, want %s", got, want)
	}
	parsed, err := ParseRecord(append(content, '\n'), "run-1", "allocation-1")
	if err != nil || !reflect.DeepEqual(parsed, record) {
		t.Fatalf("parsed %+v (%v), want %+v", parsed, err, record)
	}

	for _, test := range []struct {
		name          string
		old, new      string
		run, start    string
		wantErrorText string
	}{
		{name: "other name", old: "stdout-record", new: "stderr-record", wantErrorText: "schema"},
		{name: "other version", old: `"v1"`, new: `"v2"`, wantErrorText: "schema"},
		{name: "other run", old: `"run-1"`, new: `"run-2"`, wantErrorText: `the run "run-2", not "run-1"`},
		{name: "no run", old: `"run-1"`, new: `""`, run: "-", wantErrorText: "the run"},
		{name: "other start", old: `"allocation-1"`, new: `"allocation-2"`, wantErrorText: `the allocation "allocation-2", not "allocation-1"`},
		{name: "no start", old: `"allocation-1"`, new: `""`, start: "-", wantErrorText: "the allocation"},
		{name: "negative length", old: `"bytes":8`, new: `"bytes":-8`, wantErrorText: "negative"},
		{name: "a field too many", old: `"bytes":8`, new: `"bytes":8,"lines":2`, wantErrorText: "lines"},
		{name: "cut short", old: `"}`, new: ``, wantErrorText: "not valid JSON"},
		{name: "text after it", old: `"}`, new: `"}{}`, wantErrorText: "after its end"},
	} {
		t.Run(test.name, func(t *testing.T) {
			run, start := "run-1", "allocation-1"
			if test.run == "-" {
				run = ""
			}
			if test.start == "-" {
				start = ""
			}
			i := strings.LastIndex(want, test.old)
			if i < 0 {
				t.Fatalf("the record has no %q", test.old)
			}
			changed := want[:i] + test.new + want[i+len(test.old):]
			if got, err := ParseRecord([]byte(changed), run, start); err == nil || !strings.Contains(err.Error(), test.wantErrorText) || got != (Record{}) {
				t.Fatalf("parsed %s: %+v, %v, want an error with %q", changed, got, err, test.wantErrorText)
			}
		})
	}
}
