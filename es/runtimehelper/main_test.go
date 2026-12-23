package runtimehelper

import (
	"io"
	"os"
	"strings"
	"testing"
)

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
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		originalStderr := os.Stderr
		os.Stderr = writer
		code := Main(tc.args)
		os.Stderr = originalStderr
		_ = writer.Close()
		stderr, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		if code != tc.wantCode || !strings.Contains(string(stderr), tc.wantStderr) {
			t.Fatalf("Main(%q) = %d stderr %q, want code %d containing %q", tc.args, code, stderr, tc.wantCode, tc.wantStderr)
		}
	}
}
