package app_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
)

// newESStateFolder makes a folder with a new installation database, its
// trust floor at 0, as `es state init -trust-floor 0` makes on a new host.
// ES's own packages are reached through es/app here (service_layout_test.go).
func newESStateFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := esapp.InitState(context.Background(), esconfig.Config{State: esconfig.StateConfig{Dir: dir}}, 0); err != nil {
		t.Fatalf("make the installation database: %v", err)
	}
	return dir
}
