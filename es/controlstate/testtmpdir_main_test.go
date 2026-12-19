package controlstate

import (
	"os"
	"testing"

	"execution-substrate/internal/testtmpdir"
)

// TestMain runs the tests of this package under a temporary directory whose
// path holds no symbolic link. See package testtmpdir. When childModeEnv is
// set, the test binary runs as a child process of a crash test instead
// (runChild).
func TestMain(m *testing.M) {
	if mode := os.Getenv(childModeEnv); mode != "" {
		os.Exit(runChild(mode, os.Getenv(childDirEnv)))
	}
	os.Exit(testtmpdir.Main(m))
}
