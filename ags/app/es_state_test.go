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

// newESState is the state section of an ES config: a new installation
// database (newESStateFolder) and a runtime folder of ES's user beside it,
// with no access for group and others.
func newESState(t *testing.T) esconfig.StateConfig {
	t.Helper()
	dir := newESStateFolder(t)
	runtime := filepath.Join(filepath.Dir(dir), "es-runtime")
	if err := os.Mkdir(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	return esconfig.StateConfig{Dir: dir, RuntimeDir: runtime}
}
