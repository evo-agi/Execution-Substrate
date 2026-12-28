package observability

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"testing"
)

func TestLogTextIsShortPrintableASCII(t *testing.T) {
	for _, row := range []struct{ name, text, want string }{
		{"empty", "", ""},
		{"printable ASCII stays", " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~", " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~"},
		{"line breaks", "a\nb\rc\u2028d\u2029e\u0085f\vg\fh", `a\nb\rc\u2028d\u2029e\u0085f\vg\fh`},
		{"control characters", "\x00\t\x1b[2J\x1f\x7f\u009b2J", `\x00\t\x1b[2J\x1f\x7f\u009b2J`},
		{"text direction and other scripts", "\u202eabc\u2066 é \U0001f600", `\u202eabc\u2066 \u00e9 \U0001f600`},
		{"not UTF-8", "a\xff\xc3b", `a\ufffd\ufffdb`},
		{"as long as it may be", strings.Repeat("a", 4096), strings.Repeat("a", 4096)},
		{"one byte longer", strings.Repeat("a", 4096) + "b", strings.Repeat("a", 4096) + "..."},
		{"an escape is not cut in two", strings.Repeat("a", 4095) + "\n", strings.Repeat("a", 4095) + "..."},
	} {
		if got := LogText(row.text); got != row.want {
			t.Errorf("%s: LogText = %.200q (%d bytes), want %.200q (%d bytes)", row.name, got, len(got), row.want, len(row.want))
		}
	}
}

func TestLogTextErrorChangesOnlyTheText(t *testing.T) {
	inner := &os.PathError{Op: "open", Path: "a\nb", Err: io.ErrUnexpectedEOF}
	err := LogTextError(inner)
	if want := `open a\nb: unexpected EOF`; err.Error() != want {
		t.Errorf("text = %q, want %q", err, want)
	}
	var found *os.PathError
	if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.As(err, &found) || found != inner {
		t.Errorf("errors.Is and errors.As do not find what LogTextError wraps")
	}
}

// Two such texts in a JSON line, each byte written as six, leave the line
// whole in a journal that cuts lines after 48 KiB.
func TestAJSONLineWithTwoLogTextsStaysBelowTheJournalsLimit(t *testing.T) {
	line, err := json.Marshal([]string{LogText(strings.Repeat("<", 1<<20)), LogText(strings.Repeat("\u2028", 1<<20))})
	if err != nil {
		t.Fatal(err)
	}
	if len(line) >= 48<<10 {
		t.Fatalf("the line has %d bytes, want fewer than %d", len(line), 48<<10)
	}
}

func TestServerErrorLogKeepsTheLinesOfAPanicAndNoOther(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	previous := os.Stderr
	os.Stderr = writer
	errorLog := NewServerErrorLog("test-http: ")
	os.Stderr = previous
	if errorLog.Flags() != log.LstdFlags {
		t.Errorf("the error log has the flags %d, want the date and the time, %d", errorLog.Flags(), log.LstdFlags)
	}
	errorLog.SetFlags(0)
	errorLog.Printf("http: panic serving 127.0.0.1:1: x\x1b\n\ngoroutine 1 [running]:\nmain.main()\n")
	errorLog.Print("one line")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	logged, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if want := "test-http: http: panic serving 127.0.0.1:1: x\\x1b\n| \n| goroutine 1 [running]:\n| main.main()\ntest-http: one line\n"; string(logged) != want {
		t.Fatalf("logged %q, want %q", logged, want)
	}
}

func TestServerErrorLogReportsAFailedWrite(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	writer.Close()
	if n, err := (serverErrorWriter{writer}).Write([]byte("a line\n")); err == nil || n != 0 {
		t.Fatalf("Write to a closed file = %d, %v, want an error", n, err)
	}
}
