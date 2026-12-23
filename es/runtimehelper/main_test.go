package runtimehelper

import (
	"io"
	"os"
	"strings"
	"testing"
)

func runMainCaptured(t *testing.T, args []string) (int, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStderr := os.Stderr
	os.Stderr = writer
	code := Main(args)
	os.Stderr = originalStderr
	_ = writer.Close()
	stderr, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	return code, string(stderr)
}

func TestMainMapsSubcommandOutcomesToExitCodesAndStderr(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		wantCode   int
		wantStderr string
	}{
		{nil, 2, "usage: es-runtime-support"},
		{[]string{"unknown"}, 2, "unknown subcommand: unknown"},
		{[]string{"helper", "unexpected"}, 1, "does not accept positional arguments"},
		{[]string{"supervisor"}, 1, "--payload-archive is required"},
		{[]string{"exec-workload", "--unknown"}, 1, "flag provided but not defined"},
		{[]string{"exec-workload", "--work-dir", "/tmp"}, 1, "--entrypoint is required"},
		{[]string{"exec-workload", "--entrypoint", "/bin/true"}, 1, "--work-dir is required"},
	} {
		code, stderr := runMainCaptured(t, tc.args)
		if code != tc.wantCode || !strings.Contains(stderr, tc.wantStderr) {
			t.Fatalf("Main(%q) = %d stderr %q, want code %d containing %q", tc.args, code, stderr, tc.wantCode, tc.wantStderr)
		}
	}
}

func TestMainPassesOnlyArgumentsAfterSubcommand(t *testing.T) {
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		t.Skip("running as 0:0; cannot observe non-root start refusal")
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"helper", []string{"helper"}},
		{"supervisor", []string{"supervisor", "--payload-archive", "/payload.tar.gz", "--work-dir", "/work", "--result-dir", "/result", "--entrypoint", "/work/entrypoint"}},
	} {
		code, stderr := runMainCaptured(t, tc.args)
		t.Logf("refusal: %s", strings.TrimSpace(stderr))
		if code != 1 || !strings.Contains(stderr, "must start as 0:0") ||
			strings.Contains(stderr, "does not accept positional arguments") ||
			strings.Contains(stderr, "--payload-archive is required") {
			t.Fatalf("%s: Main(%q) = %d stderr %q", tc.name, tc.args, code, stderr)
		}
	}
}
