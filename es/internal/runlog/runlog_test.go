package runlog

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
)

func sumOf(log string) Sum {
	return Sum{Bytes: int64(len(log)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(log)))}
}

func TestDockerLogIsWhatDockerMakesOfTheOutput(t *testing.T) {
	const part = 16 << 10
	x := func(count int) string { return strings.Repeat("x", count) }
	const replaced = "\ufffd"
	for _, test := range []struct {
		name   string
		output string
		// passedOn is what Docker passes on before the container ends, and rest
		// what it passes on then.
		passedOn, rest string
	}{
		{"nothing", "", "", ""},
		{"lines", "one\n\ntwo\n", "one\n\ntwo\n", ""},
		{"an unfinished last line", "one\ntwo", "one\n", "two"},
		{"one unfinished line", "one", "", "one"},
		{"other languages", "größer\n東京", "größer\n", "東京"},
		{"control characters", "\x00\r\x1b[0m\x7f\u2028\n", "\x00\r\x1b[0m\x7f\u2028\n", ""},
		{
			"a carriage return in a long line whose part ends inside a character",
			x(part-12) + "\r" + x(10) + "東" + x(part) + "\n",
			x(part-12) + "\r" + x(10) + replaced + replaced + replaced + x(part) + "\n",
			"",
		},
		{"a carriage return at the end of an unfinished last line", "one\ntwo\r", "one\n", "two\r"},
		{"a byte that is not UTF-8", "a\xffb\n", "a" + replaced + "b\n", ""},
		{"each such byte by itself", "\xff\xfe\n\x80\x80\x80", replaced + replaced + "\n", replaced + replaced + replaced},
		{"the start of a character", "a\xe6\x9db\n\xe6\x9d", "a" + replaced + replaced + "b\n", replaced + replaced},
		{"half of a UTF-16 pair", "\xed\xa0\x80\n", replaced + replaced + replaced + "\n", ""},
		{"the character that Docker writes for such a byte", replaced + "\n", replaced + "\n", ""},
		{"less than a part", "one\n" + x(part-1), "one\n", x(part - 1)},
		{"a full part", "one\n" + x(part), "one\n" + x(part), ""},
		{"three parts and a rest", x(3*part) + "y", x(3 * part), "y"},
		{"a line break at the end of a part", x(part-1) + "\n" + x(part), x(part-1) + "\n" + x(part), ""},
		{"a line break after a full part", x(part) + "\n" + x(part-1), x(part) + "\n", x(part - 1)},
		{"a character that two parts share", x(part-1) + "東\n", x(part-1) + replaced + replaced + replaced + "\n", ""},
		{"a character that a part and the rest share", x(part-2) + "東", x(part-2) + replaced + replaced, replaced},
		{"a character at the end of a part", x(part-3) + "東東", x(part-3) + "東", "東"},
		{"a line break moves the parts", "\n" + x(part-3) + "東東\n", "\n" + x(part-3) + "東東\n", ""},
		{"longer bytes do not move the parts", "\xff" + x(part-4) + "東東\n", replaced + x(part-4) + "東東\n", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, size := range []int{1, 7, part - 1, part, part + 1, len(test.output) + 1} {
				log := NewDockerLog()
				writeInPieces(t, log, test.output, size)
				if got, want := log.Sum(), sumOf(test.passedOn); got != want {
					t.Errorf("printed in pieces of %d: %+v before the end, want %+v", size, got, want)
				}
				if got, want := log.End(), sumOf(test.passedOn+test.rest); got != want {
					t.Errorf("printed in pieces of %d: %+v at the end, want %+v", size, got, want)
				}
			}
		})
	}
}

// ES and the supervisor read a log as it is, in pieces of any length.
func TestTallyTakesALogAsItIs(t *testing.T) {
	log := strings.Repeat("x", 16<<10-1) + "東\xff\ufffd\nend"
	for _, size := range []int{1, 7, len(log)} {
		tally := NewTally()
		if got, want := tally.Sum(), sumOf(""); got != want {
			t.Fatalf("at the start: %+v, want %+v", got, want)
		}
		writeInPieces(t, tally, log, size)
		if got, want := tally.Sum(), sumOf(log); got != want {
			t.Fatalf("in pieces of %d: %+v, want %+v", size, got, want)
		}
	}
}

func writeInPieces(t *testing.T, to io.Writer, output string, size int) {
	t.Helper()
	for output != "" {
		piece := output[:min(size, len(output))]
		output = output[len(piece):]
		if count, err := to.Write([]byte(piece)); count != len(piece) || err != nil {
			t.Fatalf("write: %d, %v", count, err)
		}
	}
}

func TestRecordFormat(t *testing.T) {
	record := NewRecord("run-1", "allocation-1", sumOf("one\n東\n"))
	content, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	// printf 'one\n東\n' | sha256sum
	const want = `{"schema":{"name":"execution-substrate.stdout-record","version":"v1"},"run_id":"run-1","allocation_id":"allocation-1","log":{"bytes":8,"sha256":"069fd50f7e0dc47c0e048dd446a2e1a2f61f710370fdd34a7543643e985bbd94"}}`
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
		{name: "another field too many", old: `"log":`, new: `"lines":2,"log":`, wantErrorText: "lines"},
		{name: "cut short", old: `}`, new: ``, wantErrorText: "not valid JSON"},
		{name: "text after it", old: `}`, new: `}{}`, wantErrorText: "after its end"},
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
