package runtimehelper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/es/internal/ownershipnorm"
)

func TestPostWorkloadNormalizationPhaseEmitsMarkerAfterSuccessfulNormalization(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)

	runID := "run-0123456789abcdef"
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, runID)
	t.Setenv("VAULT_CACERT", filepath.Join(platformDir, "workload-vault-ca.pem"))
	t.Setenv("SSL_CERT_FILE", filepath.Join(platformDir, "workload-ca-bundle.pem"))
	markerPath := ownershipnorm.MarkerPath(platformDir)
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("expected marker to be absent before normalization, got %v", err)
	}

	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err != nil {
		t.Fatalf("post-workload normalization phase: %v", err)
	}

	markerInfo, err := os.Lstat(markerPath)
	if err != nil {
		t.Fatalf("stat emitted marker: %v", err)
	}
	markerUID, markerGID, err := fileOwnerIDs(markerInfo)
	if err != nil {
		t.Fatalf("marker ownership: %v", err)
	}
	if markerUID != os.Getuid() || markerGID != os.Getgid() {
		t.Fatalf("expected marker owner %d:%d, got %d:%d", os.Getuid(), os.Getgid(), markerUID, markerGID)
	}
	if markerInfo.Mode().Perm() != markerFileMode {
		t.Fatalf("expected marker mode %o, got %o", markerFileMode, markerInfo.Mode().Perm())
	}
	runDirInfo, err := os.Stat(filepath.Dir(cfg.workDir))
	if err != nil {
		t.Fatalf("stat run dir: %v", err)
	}
	if runDirInfo.Mode().Perm() != normalizedDirMode {
		t.Fatalf("expected run dir mode %o, got %o", normalizedDirMode, runDirInfo.Mode().Perm())
	}
	platformInfo, err := os.Stat(platformDir)
	if err != nil {
		t.Fatalf("stat platform dir: %v", err)
	}
	if platformInfo.Mode().Perm() != normalizedDirMode {
		t.Fatalf("expected platform dir mode %o, got %o", normalizedDirMode, platformInfo.Mode().Perm())
	}
	trustInfo, err := os.Stat(filepath.Join(platformDir, "workload-ca-bundle.pem"))
	if err != nil {
		t.Fatalf("stat workload trust bundle: %v", err)
	}
	if trustInfo.Mode().Perm() != normalizedFileMode {
		t.Fatalf("expected workload trust bundle mode %o, got %o", normalizedFileMode, trustInfo.Mode().Perm())
	}
	if err := ensureMarkerAuthorityBoundary(platformDir, markerPath, workloadUID, workloadGID); err != nil {
		t.Fatalf("expected emitted marker boundary to remain workload-safe: %v", err)
	}

	payload, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("read emitted marker: %v", err)
	}
	var marker ownershipnorm.Marker
	if err := json.Unmarshal(payload, &marker); err != nil {
		t.Fatalf("decode emitted marker: %v", err)
	}
	if err := ownershipnorm.Validate(marker, ownershipnorm.ValidationOptions{
		RunID:       runID,
		ExpectedUID: intPtrForTest(os.Getuid()),
		ExpectedGID: intPtrForTest(os.Getgid()),
	}); err != nil {
		t.Fatalf("expected emitted marker to validate, got %v", err)
	}
}

func TestPostWorkloadNormalizationPhaseUsesDeclaredPlatformStateOwner(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)

	runID := "run-0f0f0f0f0f0f0f0f"
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, runID)
	t.Setenv("VAULT_CACERT", filepath.Join(platformDir, "workload-vault-ca.pem"))
	t.Setenv("SSL_CERT_FILE", filepath.Join(platformDir, "workload-ca-bundle.pem"))
	t.Setenv(platformStateOwnerSchemaEnvKey, platformStateOwnerSchema)
	t.Setenv(platformStateOwnerUIDEnvKey, intToString(os.Getuid()))
	t.Setenv(platformStateOwnerGIDEnvKey, intToString(os.Getgid()))

	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err != nil {
		t.Fatalf("post-workload normalization phase: %v", err)
	}

	payload, err := os.ReadFile(ownershipnorm.MarkerPath(platformDir))
	if err != nil {
		t.Fatalf("read emitted marker: %v", err)
	}
	var marker ownershipnorm.Marker
	if err := json.Unmarshal(payload, &marker); err != nil {
		t.Fatalf("decode emitted marker: %v", err)
	}
	if marker.TargetUID == nil || *marker.TargetUID != os.Getuid() {
		t.Fatalf("expected marker target uid %d, got %+v", os.Getuid(), marker.TargetUID)
	}
	if marker.TargetGID == nil || *marker.TargetGID != os.Getgid() {
		t.Fatalf("expected marker target gid %d, got %+v", os.Getgid(), marker.TargetGID)
	}
}

func TestPostWorkloadNormalizationPhaseFailsWhenDeclaredPlatformStateOwnerIsMalformed(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)

	runID := "run-badbadbadbadbadb"
	cfg, _ := newPostWorkloadNormalizationFixture(t, runID)
	t.Setenv(platformStateOwnerSchemaEnvKey, platformStateOwnerSchema)
	t.Setenv(platformStateOwnerUIDEnvKey, "not-a-number")
	t.Setenv(platformStateOwnerGIDEnvKey, intToString(os.Getgid()))

	err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited)
	if err == nil || !strings.Contains(err.Error(), "runtime platform state owner uid is invalid") {
		t.Fatalf("expected malformed declared owner to fail closed, got %v", err)
	}
}

func TestPostWorkloadNormalizationPhaseFailsWhenMarkerCannotBeWritten(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)

	runID := "run-deadbeefdeadbeef"
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, runID)
	t.Setenv("VAULT_CACERT", filepath.Join(platformDir, "workload-vault-ca.pem"))
	t.Setenv("SSL_CERT_FILE", filepath.Join(platformDir, "workload-ca-bundle.pem"))
	markerPath := ownershipnorm.MarkerPath(platformDir)

	restore := writeMarkerFile
	writeMarkerFile = func(string, []byte, os.FileMode, int, int) error {
		return errors.New("disk full")
	}
	defer func() {
		writeMarkerFile = restore
	}()

	err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited)
	if err == nil || !strings.Contains(err.Error(), "write ownership-normalization marker") {
		t.Fatalf("expected marker write failure, got %v", err)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected marker to remain absent after write failure, got %v", statErr)
	}
}

// A marker that was only half written, or whose file did not get to disk, must
// not look like a hand-back: the marker gets its name last.
func TestPostWorkloadNormalizationPhaseNamesTheMarkerLast(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-deadbeefdeadbeef")
	markerPath := ownershipnorm.MarkerPath(platformDir)

	restore := writeMarkerFile
	defer func() { writeMarkerFile = restore }()
	writeMarkerFile = func(path string, data []byte, mode os.FileMode, _ int, _ int) error {
		if path == markerPath {
			t.Error("the marker is written under its own name")
		}
		if err := os.WriteFile(path, data[:len(data)/2], mode); err != nil {
			return err
		}
		return errors.New("disk full")
	}
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err == nil {
		t.Fatal("a half written marker was accepted")
	}
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("a half written marker is in place: %v", err)
	}

	// The next start of the run begins with this.
	if err := removeEarlierMarker(platformDir); err != nil {
		t.Fatal(err)
	}
	writeMarkerFile = restore
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadTimedOut); err != nil {
		t.Fatalf("hand back after a failed attempt: %v", err)
	}
	data, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	var marker ownershipnorm.Marker
	if err := json.Unmarshal(data, &marker); err != nil || marker.End() != ownershipnorm.WorkloadTimedOut {
		t.Fatalf("marker %s: %v, want the end timed_out", data, err)
	}
	if _, err := os.Lstat(markerPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("the marker's temporary file is left: %v", err)
	}
}

// The supervisor ends with 0 only once the marker is in place, and ES relies on
// that: a marker that did not get its name fails the hand-back.
func TestPostWorkloadNormalizationPhaseFailsWhenTheMarkerDoesNotGetItsName(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-deadbeefdeadbeef")

	restore := writeMarkerFile
	defer func() { writeMarkerFile = restore }()
	writeMarkerFile = func(path string, data []byte, mode os.FileMode, uid int, gid int) error {
		// No file can get the name of a folder.
		if err := os.Mkdir(ownershipnorm.MarkerPath(platformDir), 0o700); err != nil {
			return err
		}
		return restore(path, data, mode, uid, gid)
	}
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err == nil {
		t.Fatal("a marker without its name was accepted")
	}
}

// takenMarkerFixture is a finished run in whose platform folder put has taken
// the name that path gives. unchanged checks the text of the file that a link
// leads to; the hand-back gives the mode of its own files to a hard link too.
func takenMarkerFixture(t *testing.T, put func(string, string) error, path func(platformDir string) string) (cfg supervisorConfig, platformDir string, unchanged func()) {
	t.Helper()
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	cfg, platformDir = newPostWorkloadNormalizationFixture(t, "run-deadbeefdeadbeef")
	target := filepath.Join(filepath.Dir(platformDir), "target")
	if err := os.WriteFile(target, []byte("target\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := put(target, path(platformDir)); err != nil {
		t.Fatal(err)
	}
	return cfg, platformDir, func() {
		t.Helper()
		if data, err := os.ReadFile(target); err != nil || string(data) != "target\n" {
			t.Fatalf("the other file holds %q (%v)", data, err)
		}
	}
}

func requireMarkerFile(t *testing.T, platformDir string) {
	t.Helper()
	markerPath := ownershipnorm.MarkerPath(platformDir)
	info, err := os.Lstat(markerPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != markerFileMode {
		t.Fatalf("marker %v (%v), want a file of its own", info, err)
	}
	data, err := os.ReadFile(markerPath)
	var marker ownershipnorm.Marker
	if err != nil || json.Unmarshal(data, &marker) != nil || marker.End() != ownershipnorm.WorkloadExited {
		t.Fatalf("marker %s (%v), want the end exited", data, err)
	}
}

func TestTheMarkerIsANewFileWhateverHasItsTemporaryName(t *testing.T) {
	for kind, put := range otherFileKinds {
		t.Run(kind, func(t *testing.T) {
			cfg, platformDir, unchanged := takenMarkerFixture(t, put, temporaryMarkerPath)
			if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); !errors.Is(err, os.ErrExist) {
				t.Fatalf("hand back = %v, want an error that the name is taken", err)
			}
			unchanged()
			if _, err := os.Lstat(ownershipnorm.MarkerPath(platformDir)); !os.IsNotExist(err) {
				t.Fatalf("there is a marker: %v", err)
			}

			if err := removeEarlierMarker(platformDir); err != nil {
				t.Fatal(err)
			}
			if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err != nil {
				t.Fatal(err)
			}
			unchanged()
			requireMarkerFile(t, platformDir)
		})
	}
}

func TestTheMarkerIsANewFileWhateverHasItsName(t *testing.T) {
	for kind, put := range otherFileKinds {
		t.Run(kind, func(t *testing.T) {
			cfg, platformDir, unchanged := takenMarkerFixture(t, put, ownershipnorm.MarkerPath)
			if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err != nil {
				t.Fatal(err)
			}
			unchanged()
			requireMarkerFile(t, platformDir)
		})
		t.Run(kind+" from an earlier start", func(t *testing.T) {
			_, platformDir, unchanged := takenMarkerFixture(t, put, ownershipnorm.MarkerPath)
			if err := removeEarlierMarker(platformDir); err != nil {
				t.Fatal(err)
			}
			unchanged()
			if _, err := os.Lstat(ownershipnorm.MarkerPath(platformDir)); !os.IsNotExist(err) {
				t.Fatalf("it is still there: %v", err)
			}
		})
	}
}

// ES keeps a result only while the marker it belongs to stays in place, so a
// start of the run takes the earlier marker away before it touches the earlier
// result.
func TestTheEarlierMarkerGoesBeforeTheEarlierResult(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can empty every folder")
	}
	root := t.TempDir()
	platformDir := filepath.Join(root, "platform")
	resultDir := filepath.Join(root, "result")
	locked := filepath.Join(resultDir, "locked")
	for _, dir := range []string{platformDir, locked} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	marker := ownershipnorm.MarkerPath(platformDir)
	earlierResult := filepath.Join(locked, "file")
	for _, path := range []string{marker, earlierResult} {
		if err := os.WriteFile(path, []byte("earlier\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// The start stops where it would empty the result folder.
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	t.Setenv(platformStateOwnerSchemaEnvKey, platformStateOwnerSchema)
	t.Setenv(platformStateOwnerUIDEnvKey, strconv.Itoa(os.Geteuid()))
	t.Setenv(platformStateOwnerGIDEnvKey, strconv.Itoa(os.Getegid()))
	cfg := supervisorConfig{noIdentity: true, workDir: filepath.Join(root, "work"), resultDir: resultDir}
	if err := prepareRuntimeFilesystem(cfg, runtimePaths{}); err == nil || !strings.Contains(err.Error(), "prepare workload result dir") {
		t.Fatalf("the start ended with %v, not at the result folder", err)
	}
	if _, err := os.Lstat(earlierResult); err != nil {
		t.Fatalf("the earlier result: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("the earlier marker is still there (%v)", err)
	}
}

// The marker vouches for the result, so after a power loss it must not be there
// while a part of the result is missing: everything of the result is on disk
// before the marker has its name, and so is the marker's text.
func TestPostWorkloadNormalizationPhaseHasTheResultOnDiskBeforeTheMarker(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	restore := syncFile
	t.Cleanup(func() { syncFile = restore })
	setup := func() (cfg supervisorConfig, markerPath string, want map[string]bool) {
		cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-deadbeefdeadbeef")
		folder := filepath.Join(cfg.resultDir, "folder")
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "last"), []byte("last"), 0o600); err != nil {
			t.Fatal(err)
		}
		markerPath = ownershipnorm.MarkerPath(platformDir)
		return cfg, markerPath, map[string]bool{cfg.resultDir: true, folder: true, filepath.Join(folder, "last"): true, markerPath + ".tmp": true}
	}

	cfg, markerPath, want := setup()
	synced := map[string]bool{}
	syncFile = func(file *os.File) error {
		if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
			t.Errorf("the marker is in place before %s is on disk", file.Name())
		}
		synced[file.Name()] = true
		return restore(file)
	}
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err != nil {
		t.Fatal(err)
	}
	for path := range want {
		if !synced[path] {
			t.Errorf("%s was not written to disk", path)
		}
	}

	for failing := range want {
		cfg, markerPath, _ := setup()
		name := filepath.Base(failing)
		syncFile = func(file *os.File) error {
			if filepath.Base(file.Name()) == name {
				return errors.New("disk full")
			}
			return restore(file)
		}
		if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err == nil {
			t.Errorf("%s did not get to disk, and the hand-back went on", name)
		}
		if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
			t.Errorf("%s did not get to disk, and the marker is in place: %v", name, err)
		}
	}
}

// ES refuses a marker whose end it does not know, so the supervisor writes none:
// its own error is easier to find.
func TestPostWorkloadNormalizationPhaseWritesNoUnknownEnd(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	for _, end := range []ownershipnorm.WorkloadEnd{"", ownershipnorm.WorkloadEndNotRecorded} {
		cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-deadbeefdeadbeef")
		if err := postWorkloadNormalizationPhase(cfg, end); err == nil {
			t.Errorf("the end %q was accepted", end)
		}
		if _, err := os.Lstat(ownershipnorm.MarkerPath(platformDir)); !os.IsNotExist(err) {
			t.Errorf("a marker with the end %q is in place: %v", end, err)
		}
	}
}

// A program that is stopped leaves its sockets behind. They must not keep ES
// from the result, but in the result itself they are no file ES can keep.
func TestPostWorkloadNormalizationPhaseLeavesSocketsOnlyInTheWorkFolder(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	for _, test := range []struct {
		folder  string
		refused bool
	}{{"work", false}, {"result", true}, {"platform", true}} {
		cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-deadbeefdeadbeef")
		if err := syscall.Mkfifo(filepath.Join(filepath.Dir(platformDir), test.folder, "pipe"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited)
		_, markerErr := os.Lstat(ownershipnorm.MarkerPath(platformDir))
		if (err != nil) != test.refused || os.IsNotExist(markerErr) != test.refused {
			t.Errorf("a pipe in %s: %v, marker %v, want a refusal: %t", test.folder, err, markerErr, test.refused)
		}
	}
}

func TestCombineWorkloadAndNormalizationErrorMarksSuccessfulWorkloadAsFailed(t *testing.T) {
	err := combineWorkloadAndNormalizationError(nil, errors.New("marker validation failed"))
	if err == nil {
		t.Fatalf("expected normalization failure to produce an error")
	}
	var exitErr *exitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected normalization failure to surface as exitError, got %T %v", err, err)
	}
	if exitErr.code != 1 {
		t.Fatalf("expected normalization failure exit code 1, got %d", exitErr.code)
	}
	if !strings.Contains(err.Error(), "post-workload normalization failed") {
		t.Fatalf("expected normalization failure context, got %v", err)
	}
}

func TestPrepareActiveWorkloadVisibilityMakesRunRootTraversableAndTrustFilesReadable(t *testing.T) {
	runID := "run-1111222233334444"
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, runID)
	t.Setenv("VAULT_CACERT", filepath.Join(platformDir, "workload-vault-ca.pem"))
	t.Setenv("SSL_CERT_FILE", filepath.Join(platformDir, "workload-ca-bundle.pem"))

	if err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true); err != nil {
		t.Fatalf("prepare active workload visibility: %v", err)
	}

	runDirInfo, err := os.Stat(filepath.Dir(cfg.workDir))
	if err != nil {
		t.Fatalf("stat run dir: %v", err)
	}
	if runDirInfo.Mode().Perm() != activeRunTraversalDirMode {
		t.Fatalf("expected run dir mode %o, got %o", activeRunTraversalDirMode, runDirInfo.Mode().Perm())
	}

	platformInfo, err := os.Stat(platformDir)
	if err != nil {
		t.Fatalf("stat platform dir: %v", err)
	}
	if platformInfo.Mode().Perm() != activePlatformTraversalDirMode {
		t.Fatalf("expected platform dir mode %o, got %o", activePlatformTraversalDirMode, platformInfo.Mode().Perm())
	}

	trustInfo, err := os.Stat(filepath.Join(platformDir, "workload-ca-bundle.pem"))
	if err != nil {
		t.Fatalf("stat workload trust bundle: %v", err)
	}
	if trustInfo.Mode().Perm() != activeTrustFileMode {
		t.Fatalf("expected workload trust bundle mode %o, got %o", activeTrustFileMode, trustInfo.Mode().Perm())
	}

	runtimeSupportInfo, err := os.Stat(filepath.Join(platformDir, "es-runtime-support"))
	if err != nil {
		t.Fatalf("stat runtime support binary: %v", err)
	}
	if runtimeSupportInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected runtime support mode to stay 0755 in the fixture, got %o", runtimeSupportInfo.Mode().Perm())
	}
}

func TestPrepareActiveWorkloadVisibilityFailsWhenTrustPathEscapesPlatformDir(t *testing.T) {
	runID := "run-5555666677778888"
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, runID)
	t.Setenv("VAULT_CACERT", filepath.Join(filepath.Dir(platformDir), "not-under-platform.pem"))

	err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true)
	if err == nil || !strings.Contains(err.Error(), "VAULT_CACERT must remain under") {
		t.Fatalf("expected trust path escape to fail closed, got %v", err)
	}
}

func newPostWorkloadNormalizationFixture(t *testing.T, runID string) (supervisorConfig, string) {
	t.Helper()

	rootDir := t.TempDir()
	runDir := filepath.Join(rootDir, "run")
	platformDir := filepath.Join(runDir, "platform")
	workDir := filepath.Join(runDir, "work")
	resultDir := filepath.Join(runDir, "result")
	t.Setenv("EXEC_RUN_ID", runID)

	if err := os.MkdirAll(platformDir, 0o755); err != nil {
		t.Fatalf("mkdir platform dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir work dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(resultDir, "nested"), 0o755); err != nil {
		t.Fatalf("mkdir result dir: %v", err)
	}
	runtimeSupportPath := filepath.Join(platformDir, "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write platform binary: %v", err)
	}
	if err := os.Chmod(runtimeSupportPath, 0o755); err != nil {
		t.Fatalf("set exact mode on test-owned runtime support binary: %v", err)
	}
	if err := os.WriteFile(filepath.Join(platformDir, "workload-vault-ca.pem"), []byte("vault\n"), 0o644); err != nil {
		t.Fatalf("write workload vault ca file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(platformDir, "workload-ca-bundle.pem"), []byte("bundle\n"), 0o644); err != nil {
		t.Fatalf("write platform file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "entrypoint"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write work entrypoint: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "bin", "notes.txt"), []byte("notes\n"), 0o600); err != nil {
		t.Fatalf("write work file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(resultDir, "summary.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatalf("write result file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(resultDir, "nested", "runner"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatalf("write executable result file: %v", err)
	}

	return supervisorConfig{
		workDir:    workDir,
		resultDir:  resultDir,
		entrypoint: filepath.Join(workDir, "entrypoint"),
	}, platformDir
}

func skipIfCurrentIdentityMatchesWorkloadBoundary(t *testing.T) {
	t.Helper()
	if os.Getuid() == workloadUID || os.Getgid() == workloadGID {
		t.Skip("current test uid/gid matches workload uid/gid; cannot model workload-forgeability boundary safely")
	}
}

func intPtrForTest(value int) *int {
	return &value
}

func intToString(value int) string {
	return fmt.Sprintf("%d", value)
}
