package admission

import (
	"os"
	"testing"
)

const (
	skipUnreadableFixtureBypassed = "skipping permission-denied fixture: current process can read chmod 000 path"
)

func requireChmod000ReadDenied(t *testing.T, path string) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat permission-denied fixture %s: %v", path, err)
	}
	originalMode := info.Mode().Perm()
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod permission-denied fixture %s: %v", path, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, originalMode)
	})

	if _, err := os.ReadDir(path); err == nil {
		t.Skip(skipUnreadableFixtureBypassed)
	} else if !os.IsPermission(err) {
		t.Fatalf("probe permission-denied fixture read %s: %v", path, err)
	}
}
