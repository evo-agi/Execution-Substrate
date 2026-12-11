package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"execution-substrate/ars/app"
	"execution-substrate/ars/config"
	"execution-substrate/ars/store"
)

// syncMarkerChild names the case a child test process runs. A process whose
// writes stopped stays stopped, so each case runs in a process of its own.
const syncMarkerChild = "ARS_SYNC_MARKER_CHILD"

// hostBootID returns the host's boot ID when it can be read in the kernel's
// form, as ARS reads it, or "".
func hostBootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(data))
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(id) {
		return ""
	}
	return id
}

// ARS leaves a marker with the host's boot ID when a sync fails. An ARS
// started in the same boot keeps its writes stopped: health unhealthy, an
// upload answered 500, and the index not written again, while it still
// serves reads. An ARS started after a reboot (another boot ID in the marker)
// removes the marker and writes again. On a host where ARS cannot read a boot
// ID it cannot see a reboot, so writes stay stopped there too.
func TestARSStartsWithItsWritesStoppedUntilTheHostRebooted(t *testing.T) {
	for _, child := range []string{"same-boot", "earlier-boot"} {
		t.Run(child, func(t *testing.T) {
			if os.Getenv(syncMarkerChild) == "" {
				command := exec.Command(os.Args[0], "-test.run=^TestARSStartsWithItsWritesStoppedUntilTheHostRebooted$/^"+child+"$", "-test.count=1", "-test.v")
				command.Dir = t.TempDir()
				command.Env = append(os.Environ(), syncMarkerChild+"="+child)
				output, err := command.CombinedOutput()
				if err != nil || !strings.Contains(string(output), "--- PASS: TestARSStartsWithItsWritesStoppedUntilTheHostRebooted/"+child) {
					t.Fatalf("child process for %s: %v\n%s", child, err, output)
				}
				return
			}
			if os.Getenv(syncMarkerChild) != child {
				t.Skip("another child's case")
			}
			runSyncMarkerChild(t, child)
		})
	}
}

func runSyncMarkerChild(t *testing.T, child string) {
	fixture := newTLSFixture(t)
	seeded := seedStorageFixture(t)
	bootID := hostBootID()
	markerBootID := bootID
	if child == "earlier-boot" {
		markerBootID = "00000000-0000-0000-0000-000000000000"
	}
	marker := filepath.Join(seeded.RootDir, ".ars-sync-failed")
	payload, err := json.Marshal(map[string]string{"boot_id": markerBootID, "error": "sync /storage/sha256: input/output error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	indexBefore, err := os.Stat(seeded.IndexPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(writeConfig(t, fixture, seeded.RootDir, seeded.IndexPath))
	if err != nil {
		t.Fatal(err)
	}
	service, err := app.New(cfg)
	if err != nil {
		t.Fatalf("build app: %v", err)
	}
	if _, err := service.Start(context.Background()); err != nil {
		t.Fatalf("start app: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = service.Shutdown(ctx)
	})

	reader := fixture.clientTLSConfig(t, "service/execution")
	var health struct {
		Status string `json:"status"`
		Ready  bool   `json:"ready"`
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := makeClient(reader).Get("https://" + service.Addr() + "/health")
		if err == nil {
			decodeErr := json.NewDecoder(response.Body).Decode(&health)
			response.Body.Close()
			if response.StatusCode == http.StatusOK && decodeErr == nil && service.Started() {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("ARS at %s did not answer its health check", service.Addr())
		}
		time.Sleep(50 * time.Millisecond)
	}

	content := []byte("an upload after a failed sync")
	upload := doRequestWithBody(t, service.Addr(), http.MethodPut, "/v1/blobs/"+store.DigestBytes(content), content, fixture.clientTLSConfig(t, "service/artifact-governance"))
	upload.Body.Close()
	read := doRequest(t, service.Addr(), http.MethodGet, "/v1/blobs/"+seeded.BlobDigest+":bytes", reader)
	read.Body.Close()
	if read.StatusCode != http.StatusOK {
		t.Fatalf("read of a stored blob answered %d, want 200 either way", read.StatusCode)
	}
	indexAfter, err := os.Stat(seeded.IndexPath)
	if err != nil {
		t.Fatal(err)
	}
	_, markerErr := os.Stat(marker)

	if child == "earlier-boot" && bootID != "" {
		if health.Status != "healthy" || !health.Ready || upload.StatusCode != http.StatusCreated {
			t.Fatalf("after a reboot: health %+v, upload %d, want healthy and 201", health, upload.StatusCode)
		}
		if !os.IsNotExist(markerErr) {
			t.Fatalf("after a reboot the marker is still there (%v), want it removed", markerErr)
		}
		if os.SameFile(indexBefore, indexAfter) {
			t.Fatal("after a reboot the index was not written again at startup")
		}
		return
	}
	if health.Status != "unhealthy" || health.Ready || upload.StatusCode != http.StatusInternalServerError {
		t.Fatalf("boot ID %q, marker boot ID %q: health %+v, upload %d, want unhealthy and 500", bootID, markerBootID, health, upload.StatusCode)
	}
	if markerErr != nil {
		t.Fatalf("the marker is gone (%v), want it kept until a reboot", markerErr)
	}
	if !os.SameFile(indexBefore, indexAfter) {
		t.Fatal("ARS wrote the index again although its writes are stopped")
	}
}
