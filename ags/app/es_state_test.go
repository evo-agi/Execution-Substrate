package app_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"execution-substrate/es/controlstate"
)

// newESStateFolder makes a folder with a new installation database, its
// trust floor at 0, as `es state init -trust-floor 0` makes on a new host.
func newESStateFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), dir, 0); err != nil {
		t.Fatalf("make the installation database: %v", err)
	}
	return dir
}
