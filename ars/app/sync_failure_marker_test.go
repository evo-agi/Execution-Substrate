package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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

// syncMarkerCase is one startup that a child process runs: what an earlier
// ARS process left (place puts it there; "" when the case needs no boot ID)
// and what this ARS must then do.
type syncMarkerCase struct {
	// place writes what the earlier process left, given the host's boot ID,
	// and returns the files that must still be there afterwards (kept) or be
	// gone (removed).
	place func(t *testing.T, layout syncMarkerLayout, bootID string) (kept, removed []string)
	// want is "stopped" (health unhealthy, upload 500, index not written
	// again, reads served), "writes" (healthy, upload 201, index written
	// again) or "refused" (app.New fails).
	want string
	// needs says what the case cannot run without: "boot ID", or "boot ID,
	// not root" for a directory that a root process could still write in.
	needs string
	// withheld says that the records name the seeded artifact as the
	// registration the failed process was writing, so a stopped ARS must not
	// serve it; every other ARS that starts serves it.
	withheld bool
	// interrupted says that what stops the ARS is the mark of a sync that
	// never ended, not a failed one: its health says so.
	interrupted bool
	// upgradeReads is what the service upgrade must say of the failure, when
	// it differs from the default for interrupted.
	upgradeReads string
}

// syncMarkerLayout is the box's: the index in the state root and the blobs
// in a child of it (remote_alpha_harden_ars_service.sh), so that the storage
// root and the index directory are two directories, and the runtime
// directory apart from both.
type syncMarkerLayout struct {
	seeded     seededStorage
	indexDir   string
	runtimeDir string
}

func writeMarkerIn(t *testing.T, dir, bootID string) string {
	t.Helper()
	path := filepath.Join(dir, ".ars-sync-failed")
	payload, err := json.Marshal(map[string]string{"boot_id": bootID, "error": "sync " + dir + ": input/output error"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeMarkIn writes the runtime record of an ARS that was killed while it
// synced the index directory for the seeded artifact's registration.
func writeMarkIn(t *testing.T, l syncMarkerLayout, bootID string) string {
	t.Helper()
	path := filepath.Join(l.runtimeDir, "ars-sync-state")
	payload, err := json.Marshal(map[string]string{"boot_id": bootID, "failed_registration": l.seeded.ArtifactDigest, "error": "", "sync_under_way": l.indexDir})
	if err != nil {
		t.Fatal(err)
	}
	record := []byte(strings.Repeat(" ", 4096))
	copy(record, payload)
	if err := os.WriteFile(path, record, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeRunMarkIn writes in dir, the storage root, the run mark of an ARS that
// was killed and whose runtime directory is gone.
func writeRunMarkIn(t *testing.T, dir, bootID string) string {
	t.Helper()
	path := filepath.Join(dir, ".ars-running")
	if err := os.WriteFile(path, []byte(`{"boot_id":"`+bootID+`","runtime_record":"/run/gone/ars-sync-state"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeRunMarkWithIDIn writes in dir, the storage root, the run mark of an ARS
// that did not end in order and wrote runID into recordPath.
func writeRunMarkWithIDIn(t *testing.T, dir, bootID, recordPath, runID string) string {
	t.Helper()
	path := filepath.Join(dir, ".ars-running")
	fields := map[string]string{"boot_id": bootID, "runtime_record": recordPath}
	if runID != "" {
		fields["id"] = runID
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeCleanRecordIn writes in runtimeDir the clean runtime record of an ARS
// that wrote runID into it.
func writeCleanRecordIn(t *testing.T, runtimeDir, bootID, runID string) string {
	t.Helper()
	path := filepath.Join(runtimeDir, "ars-sync-state")
	payload, err := json.Marshal(map[string]string{"id": runID, "boot_id": bootID})
	if err != nil {
		t.Fatal(err)
	}
	record := []byte(strings.Repeat(" ", 4096))
	copy(record, payload)
	if err := os.WriteFile(path, record, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const earlierBootID = "00000000-0000-0000-0000-000000000000"

var syncMarkerCases = map[string]syncMarkerCase{
	// A marker of this boot in the storage root.
	"same-boot": {needs: "boot ID", want: "stopped", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		return []string{writeMarkerIn(t, l.seeded.RootDir, bootID)}, nil
	}},
	// A marker of this boot only in the index directory.
	"index-directory": {needs: "boot ID", want: "stopped", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		return []string{writeMarkerIn(t, l.indexDir, bootID)}, nil
	}},
	// Only the runtime record holds this boot's failure, as when no marker
	// could be written.
	"runtime-record": {needs: "boot ID", want: "stopped", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		path := filepath.Join(l.runtimeDir, "ars-sync-state")
		payload, err := json.Marshal(map[string]string{"boot_id": bootID, "error": "sync /storage/sha256: input/output error"})
		if err != nil {
			t.Fatal(err)
		}
		record := []byte(strings.Repeat(" ", 4096))
		copy(record, payload)
		if err := os.WriteFile(path, record, 0o600); err != nil {
			t.Fatal(err)
		}
		return []string{path}, nil
	}},
	// Markers of an earlier boot in both directories: the host rebooted.
	"earlier-boot": {needs: "boot ID", want: "writes", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		return nil, []string{writeMarkerIn(t, l.seeded.RootDir, earlierBootID), writeMarkerIn(t, l.indexDir, earlierBootID)}
	}},
	// An earlier boot's marker that ARS cannot remove, beside one of this
	// boot: ARS does not start.
	"unremovable": {needs: "boot ID, not root", want: "refused", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		current := writeMarkerIn(t, l.indexDir, bootID)
		older := writeMarkerIn(t, l.seeded.RootDir, earlierBootID)
		if err := os.Chmod(l.seeded.RootDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(l.seeded.RootDir, 0o755) })
		return []string{current, older}, nil
	}},
	// This boot's runtime record names the seeded artifact as the
	// registration the failed process was writing: a stopped ARS does not
	// serve it.
	"failed-registration": {needs: "boot ID", want: "stopped", withheld: true, place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		path := filepath.Join(l.runtimeDir, "ars-sync-state")
		payload, err := json.Marshal(map[string]string{"boot_id": bootID, "error": "sync " + l.indexDir + ": input/output error", "failed_registration": l.seeded.ArtifactDigest})
		if err != nil {
			t.Fatal(err)
		}
		record := []byte(strings.Repeat(" ", 4096))
		copy(record, payload)
		if err := os.WriteFile(path, record, 0o600); err != nil {
			t.Fatal(err)
		}
		return []string{path}, nil
	}},
	// This boot's runtime record holds the mark of a sync under way: the
	// earlier process was killed in it, while it was writing the seeded
	// artifact's registration.
	"interrupted-sync": {needs: "boot ID", want: "stopped", withheld: true, interrupted: true, place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		return []string{writeMarkIn(t, l, bootID)}, nil
	}},
	// The same mark of an earlier boot: after the reboot ARS writes again.
	"interrupted-sync-earlier-boot": {needs: "boot ID", want: "writes", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		writeMarkIn(t, l, earlierBootID)
		return nil, nil
	}},
	// The earlier process was killed and its runtime record is gone, so
	// nobody knows whether it was in a sync.
	"lost-record": {needs: "boot ID", want: "stopped", interrupted: true, place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		return []string{writeRunMarkIn(t, l.seeded.RootDir, bootID)}, nil
	}},
	// The same before the reboot.
	"lost-record-earlier-boot": {needs: "boot ID", want: "writes", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		return []string{writeRunMarkIn(t, l.seeded.RootDir, earlierBootID)}, nil
	}},
	// The killed ARS's record was lost and another ARS, on another storage,
	// filled the runtime folder with a record of its own.
	"lost-record-another-id": {needs: "boot ID", want: "stopped", interrupted: true, upgradeReads: upgradeReadsAnotherRunID,
		place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
			const runA, runB = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
			record := writeCleanRecordIn(t, l.runtimeDir, bootID, runB)
			runMark := writeRunMarkWithIDIn(t, l.seeded.RootDir, bootID, filepath.Join(l.runtimeDir, "ars-sync-state"), runA)
			return []string{record, runMark}, nil
		}},
	// A record of an earlier version has none of the run ID the mark names.
	"lost-record-without-id": {needs: "boot ID", want: "stopped", interrupted: true, upgradeReads: upgradeReadsAnotherRunID,
		place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
			const runA = "0123456789abcdef0123456789abcdef"
			record := filepath.Join(l.runtimeDir, "ars-sync-state")
			if err := os.WriteFile(record, []byte(strings.Repeat(" ", 4096)), 0o600); err != nil {
				t.Fatal(err)
			}
			runMark := writeRunMarkWithIDIn(t, l.seeded.RootDir, bootID, record, runA)
			return []string{record, runMark}, nil
		}},
	// A mark and a record that carry the same run ID belong together.
	"run-mark-and-record-with-the-same-id": {needs: "boot ID", want: "writes", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		const runA = "0123456789abcdef0123456789abcdef"
		writeCleanRecordIn(t, l.runtimeDir, bootID, runA)
		writeRunMarkWithIDIn(t, l.seeded.RootDir, bootID, filepath.Join(l.runtimeDir, "ars-sync-state"), runA)
		return nil, nil
	}},
	// An earlier version's mark has no run ID: it goes by the earlier rule,
	// whatever the record holds.
	"earlier-mark-and-record-with-an-id": {needs: "boot ID", want: "writes", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		const runA = "0123456789abcdef0123456789abcdef"
		writeCleanRecordIn(t, l.runtimeDir, bootID, runA)
		writeRunMarkWithIDIn(t, l.seeded.RootDir, bootID, filepath.Join(l.runtimeDir, "ars-sync-state"), "")
		return nil, nil
	}},
	// An earlier boot's markers name it: after the reboot ARS writes again
	// and serves what the disk holds.
	"failed-registration-earlier-boot": {needs: "boot ID", want: "writes", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		var removed []string
		for _, dir := range []string{l.seeded.RootDir, l.indexDir} {
			path := filepath.Join(dir, ".ars-sync-failed")
			payload, err := json.Marshal(map[string]string{"boot_id": earlierBootID, "error": "sync " + l.indexDir + ": input/output error", "failed_registration": l.seeded.ArtifactDigest})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			removed = append(removed, path)
		}
		return nil, removed
	}},
	// A runtime directory that is missing: ARS does not start.
	"no-runtime-directory": {want: "refused", place: func(t *testing.T, l syncMarkerLayout, bootID string) ([]string, []string) {
		if err := os.Remove(l.runtimeDir); err != nil {
			t.Fatal(err)
		}
		return nil, nil
	}},
}

// ARS records a failed sync with the host's boot ID in its runtime record and
// in a marker in the storage root and in the index directory. An ARS started
// in the same boot with any one of them keeps its writes stopped: health
// unhealthy, an upload answered 500, and the index not written again, while
// it still serves reads, except a registration the records name as the one
// the failed process was writing. The mark of a sync that an earlier process
// never saw end does the same, and so does the run mark of one whose runtime
// record is gone. An ARS started after a reboot (another
// boot ID in the markers) removes them, writes again and serves what the
// disk holds. ARS does not start when it
// cannot remove an earlier boot's marker or open its runtime record. Each
// case runs in a process of its own, because a stop is process-wide.
func TestARSStartsWithItsWritesStoppedUntilTheHostRebooted(t *testing.T) {
	for name := range syncMarkerCases {
		t.Run(name, func(t *testing.T) {
			if os.Getenv(syncMarkerChild) == "" {
				command := exec.Command(os.Args[0], "-test.run=^TestARSStartsWithItsWritesStoppedUntilTheHostRebooted$/^"+name+"$", "-test.count=1", "-test.v")
				command.Dir = t.TempDir()
				command.Env = append(os.Environ(), syncMarkerChild+"="+name)
				output, err := command.CombinedOutput()
				if err != nil || !regexp.MustCompile(`--- (PASS|SKIP): TestARSStartsWithItsWritesStoppedUntilTheHostRebooted/`+regexp.QuoteMeta(name)+` `).Match(output) {
					t.Fatalf("child process for %s: %v\n%s", name, err, output)
				}
				if strings.Contains(string(output), "--- SKIP: TestARSStartsWithItsWritesStoppedUntilTheHostRebooted/"+name+" ") {
					t.Skipf("child process for %s skipped:\n%s", name, output)
				}
				return
			}
			if os.Getenv(syncMarkerChild) != name {
				t.Skip("another child's case")
			}
			runSyncMarkerChild(t, syncMarkerCases[name])
		})
	}
}

func runSyncMarkerChild(t *testing.T, c syncMarkerCase) {
	bootID := hostBootID()
	if strings.Contains(c.needs, "boot ID") && bootID == "" {
		t.Skip("this host has no boot ID that ARS can read")
	}
	if strings.Contains(c.needs, "not root") && os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory anyway")
	}
	fixture := newTLSFixture(t)
	seeded := seedStorageFixture(t)
	indexPath := filepath.Join(filepath.Dir(seeded.RootDir), "index.json")
	if err := os.Rename(seeded.IndexPath, indexPath); err != nil {
		t.Fatal(err)
	}
	seeded.IndexPath = indexPath
	upgradeRoot, runtimeDir := serviceUpgradeRuntimeDir(t)
	layout := syncMarkerLayout{seeded: seeded, indexDir: filepath.Dir(indexPath), runtimeDir: runtimeDir}
	kept, removed := c.place(t, layout, bootID)
	indexBefore, err := os.Stat(seeded.IndexPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(writeConfigWithRuntimeDir(t, fixture, seeded.RootDir, seeded.IndexPath, layout.runtimeDir))
	if err != nil {
		t.Fatal(err)
	}
	service, err := app.New(cfg)
	if c.want == "refused" {
		if err == nil {
			t.Fatalf("app.New succeeded; SyncFailure() = %v", store.SyncFailure())
		}
		requireFiles(t, kept, removed)
		return
	}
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
		More   struct {
			Readiness map[string]string `json:"readiness"`
		} `json:"additional_properties"`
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
	discovery := doRequest(t, service.Addr(), http.MethodGet, "/v1/artifacts/"+seeded.ArtifactDigest+"/discovery", reader)
	discovery.Body.Close()
	if wantDiscovery := map[bool]int{false: http.StatusOK, true: http.StatusNotFound}[c.withheld]; discovery.StatusCode != wantDiscovery {
		t.Fatalf("discovery of the seeded artifact answered %d, want %d", discovery.StatusCode, wantDiscovery)
	}
	indexAfter, err := os.Stat(seeded.IndexPath)
	if err != nil {
		t.Fatal(err)
	}
	requireFiles(t, kept, removed)
	upgradeReads := map[bool]string{false: upgradeReadsAFailedSync, true: upgradeReadsAnEndlessOne}[c.interrupted]
	if c.want == "writes" {
		upgradeReads = ""
	} else if c.upgradeReads != "" {
		upgradeReads = c.upgradeReads
	} else if c.interrupted && !slices.Contains(kept, filepath.Join(runtimeDir, "ars-sync-state")) {
		upgradeReads = upgradeReadsAnotherRecord
	}
	upgradeMisses := ""
	if _, err := os.Lstat(filepath.Join(seeded.RootDir, ".ars-running")); os.IsNotExist(err) {
		upgradeMisses = upgradeReadsNoRunMark
	}
	serviceUpgradeStorage(t, upgradeRoot, seeded.RootDir, layout.indexDir)
	requireServiceUpgradeReads(t, upgradeRoot, upgradeMisses, upgradeReads)

	if c.want == "writes" {
		if health.Status != "healthy" || !health.Ready || upload.StatusCode != http.StatusCreated {
			t.Fatalf("after a reboot: health %+v, upload %d, want healthy and 201", health, upload.StatusCode)
		}
		if os.SameFile(indexBefore, indexAfter) {
			t.Fatal("after a reboot the index was not written again at startup")
		}
		return
	}
	if health.Status != "unhealthy" || health.Ready || upload.StatusCode != http.StatusInternalServerError {
		t.Fatalf("boot ID %q: health %+v, upload %d, want unhealthy and 500", bootID, health, upload.StatusCode)
	}
	if want := map[bool]string{false: "stopped", true: "interrupted"}[c.interrupted]; health.More.Readiness["storage"] != want || health.More.Readiness["index"] != want {
		t.Fatalf("readiness = %v, want storage and index %s", health.More.Readiness, want)
	}
	if !os.SameFile(indexBefore, indexAfter) {
		t.Fatal("ARS wrote the index again although its writes are stopped")
	}
}

// requireFiles checks that every path in kept is still there and every path
// in removed is gone.
func requireFiles(t *testing.T, kept, removed []string) {
	t.Helper()
	for _, path := range kept {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s is gone (%v), want it kept", path, err)
		}
	}
	for _, path := range removed {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s is still there (%v), want it removed", path, err)
		}
	}
}
