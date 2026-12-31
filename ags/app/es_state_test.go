package app_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

// newESStateFolder makes a folder with a new installation database, its
// trust floor at 0, as `es state init -highest-egs-revision 0` makes on a new host, and
// an owner policy that permits everything. The database is reached through
// es/app here, and the policy through ES's test support for it
// (service_layout_test.go).
func newESStateFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "es-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := esapp.InitState(context.Background(), esconfig.Config{State: esconfig.StateConfig{Dir: dir}}, 0); err != nil {
		t.Fatalf("make the installation database: %v", err)
	}
	ownerpolicytest.Install(t, dir, ownerpolicytest.PermitEverything)
	return dir
}
