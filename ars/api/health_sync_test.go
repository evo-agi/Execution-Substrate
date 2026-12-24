package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"execution-substrate/ars/contract"
	"execution-substrate/ars/index"
	"execution-substrate/ars/store"
)

func healthOf(t *testing.T, server *Server) contract.HealthResponse {
	t.Helper()
	recorder := httptest.NewRecorder()
	server.handleHealth(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("health answered %d", recorder.Code)
	}
	var health contract.HealthResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	return health
}

// After a failed sync ARS refuses every upload and registration until the
// host has rebooted and ARS started again (ars/store/durable.go), so its
// health says that neither storage nor index is ready, and their readiness
// says stopped, so the operator sees why writes fail. After a sync that an
// earlier ARS process did not live to see end, it says interrupted instead:
// whether that sync failed is unknown. Storage that is gone still says
// missing. NewServer reads the store's own record of that failure.
func TestHealthIsUnhealthyAfterAFailedSync(t *testing.T) {
	root := t.TempDir()
	blobStore, err := store.NewFilesystemStore(root)
	if err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(indexPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifactIndex, err := index.Load(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer(blobStore, artifactIndex, nil, "", func() bool { return true })
	if reflect.ValueOf(server.syncFailure).Pointer() != reflect.ValueOf(store.SyncFailure).Pointer() {
		t.Fatal("NewServer does not read store.SyncFailure for its health")
	}

	server.syncFailure = func() error { return nil }
	healthy := healthOf(t, server)
	if healthy.Status != "healthy" || !healthy.Ready {
		t.Fatalf("health without a failed sync = %+v, want healthy", healthy)
	}

	refusals := map[string]error{
		"stopped":     store.EarlierSyncFailedError{Err: errors.New("synthetic sync failure")},
		"interrupted": store.EarlierSyncInterruptedError{Path: "/storage/sha256"},
	}
	for readiness, refusal := range refusals {
		server.syncFailure = func() error { return refusal }
		got := healthOf(t, server)
		want := contract.HealthResponse{
			Status:  "unhealthy",
			Ready:   false,
			Service: serviceName,
			AdditionalProperties: contract.HealthAdditionalProperties{
				Dependencies: contract.HealthDependencies{Storage: "unhealthy", Index: "unhealthy"},
				Readiness:    contract.HealthReadiness{Storage: readiness, Index: readiness, ServerStarted: "ready"},
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("health after %v = %+v, want %+v", refusal, got, want)
		}
	}

	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	for want, refusal := range refusals {
		server.syncFailure = func() error { return refusal }
		if readiness := healthOf(t, server).AdditionalProperties.Readiness; readiness.Storage != "missing" || readiness.Index != want {
			t.Fatalf("readiness with the storage root gone after %v = %+v, want storage missing, index %s", refusal, readiness, want)
		}
	}
}
