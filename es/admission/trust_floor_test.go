package admission

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/controlstate"
)

// newTestStateDir makes a folder with a new installation database, its
// trust floor at 0, for one Service.
func newTestStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), dir, 0); err != nil {
		t.Fatalf("make the test installation database: %v", err)
	}
	return dir
}

// holdAcceptedTrust gives a Service made by hand the state that startup
// leaves when it accepts trust under sequence: those lists, and a floor at
// that sequence naming them.
func holdAcceptedTrust(t *testing.T, s *Service, trust egscontract.RuntimeTrustPolicy, sequence int64) {
	t.Helper()
	lists, err := trustListsDigest(trust)
	if err != nil {
		t.Fatalf("encode the held trust lists: %v", err)
	}
	accepted := snapshotRuntimeTrustModel(trust)
	s.trustModel, s.trustModelSequence = &accepted, sequence
	s.trustSequence, s.trustLists, s.trustListsKnown = sequence, lists, true
}

// startFresh gives a Service made by hand the state of a process that has
// not read any trust yet, over a floor of 0 that names no lists.
func startFresh(s *Service) {
	s.trustModel, s.trustModelSequence = nil, 0
	s.trustSequence, s.trustLists, s.trustListsKnown, s.trustFloorRevision, s.trustFloorStale = 0, [32]byte{}, false, 0, false
}
