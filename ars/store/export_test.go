package store

import (
	"path/filepath"
	"testing"
)

// These give the tests of package store_test, which reach ARS's storage
// through the index as ARS does, the same control over syncs, the boot ID
// and restarts that this package's own tests have.
var (
	UseBootIDForTest  = useBootID
	RestartARSForTest = restartARS
)

// FailSyncsForTest makes the syncs that fail chooses fail, and every other
// sync run for real, for the rest of the test (recordSyncs).
func FailSyncsForTest(t *testing.T, fail func(name string, isDir bool) bool) {
	t.Helper()
	recordSyncs(t, filepath.Join(t.TempDir(), "unwatched"), fail)
}
