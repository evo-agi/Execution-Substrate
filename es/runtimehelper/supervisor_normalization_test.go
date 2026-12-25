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
	if markerInfo.Mode().Perm() != 0o640 {
		t.Fatalf("expected marker mode 0640, got %o", markerInfo.Mode().Perm())
	}
	runDirInfo, err := os.Stat(filepath.Dir(cfg.workDir))
	if err != nil {
		t.Fatalf("stat run dir: %v", err)
	}
	if runDirInfo.Mode().Perm() != 0o750 {
		t.Fatalf("expected run dir mode 0750, got %o", runDirInfo.Mode().Perm())
	}
	platformInfo, err := os.Stat(platformDir)
	if err != nil {
		t.Fatalf("stat platform dir: %v", err)
	}
	if platformInfo.Mode().Perm() != 0o750 {
		t.Fatalf("expected platform dir mode 0750, got %o", platformInfo.Mode().Perm())
	}
	trustInfo, err := os.Stat(filepath.Join(platformDir, "workload-ca-bundle.pem"))
	if err != nil {
		t.Fatalf("stat workload trust bundle: %v", err)
	}
	if trustInfo.Mode().Perm() != 0o640 {
		t.Fatalf("expected workload trust bundle mode 0640, got %o", trustInfo.Mode().Perm())
	}
	for path, wantMode := range map[string]os.FileMode{
		filepath.Join(cfg.workDir, "bin", "notes.txt"):   0o640,
		filepath.Join(cfg.resultDir, "nested", "runner"): 0o750,
	} {
		requireMode(t, path, wantMode)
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
	if runDirInfo.Mode().Perm() != 0o711 {
		t.Fatalf("expected run dir mode 0711, got %o", runDirInfo.Mode().Perm())
	}

	platformInfo, err := os.Stat(platformDir)
	if err != nil {
		t.Fatalf("stat platform dir: %v", err)
	}
	if platformInfo.Mode().Perm() != 0o711 {
		t.Fatalf("expected platform dir mode 0711, got %o", platformInfo.Mode().Perm())
	}

	trustInfo, err := os.Stat(filepath.Join(platformDir, "workload-ca-bundle.pem"))
	if err != nil {
		t.Fatalf("stat workload trust bundle: %v", err)
	}
	if trustInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected workload trust bundle mode 0644, got %o", trustInfo.Mode().Perm())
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

func TestPrepareActiveWorkloadVisibilityRejectsSymlinkAndNonRegularTrustFiles(t *testing.T) {
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-trustbad00000000")
	linkPath := filepath.Join(platformDir, "linked-ca.pem")
	if err := os.Symlink(filepath.Join(platformDir, "workload-ca-bundle.pem"), linkPath); err != nil {
		t.Fatalf("create trust symlink: %v", err)
	}
	t.Setenv("VAULT_CACERT", linkPath)
	t.Setenv("SSL_CERT_FILE", "")
	requireErrorContaining(t, prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true), "symlinks are unsupported")

	dirPath := filepath.Join(platformDir, "trust-dir")
	if err := os.Mkdir(dirPath, 0o755); err != nil {
		t.Fatalf("create trust directory: %v", err)
	}
	t.Setenv("VAULT_CACERT", dirPath)
	requireErrorContaining(t, prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true), "not a regular file")
}

func TestWorkloadVisibleTrustPathsChoosesDistinctSortedPlatformChildren(t *testing.T) {
	platformDir := t.TempDir()
	a := filepath.Join(platformDir, "a.pem")
	z := filepath.Join(platformDir, "z.pem")
	for _, tc := range []struct {
		name       string
		dirSuffix  string
		vault, ssl string
		want       []string
		wantErr    string
	}{
		{"without any trust file", "", "", "", nil, ""},
		{"keeps both variables sorted", "", z, a, []string{a, z}, ""},
		{"deduplicates same file", "", a, a, []string{a}, ""},
		{"ignores platform directory itself", "", platformDir, a, []string{a}, ""},
		{"trims and cleans harmless traversal", "", " " + platformDir + string(filepath.Separator) + "nested" + string(filepath.Separator) + ".." + string(filepath.Separator) + "z.pem" + " ", a, []string{a, z}, ""},
		{"cleans platform directory before comparing", string(filepath.Separator), a, "", []string{a}, ""},
		{"refuses nested trust path", "", filepath.Join(platformDir, "sub", "ca.pem"), "", nil, "must remain under"},
		{"refuses outside trust path", "", filepath.Join(filepath.Dir(platformDir), "ca.pem"), "", nil, "must remain under"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VAULT_CACERT", tc.vault)
			t.Setenv("SSL_CERT_FILE", tc.ssl)
			got, err := workloadVisibleTrustPaths(platformDir + tc.dirSuffix)
			if tc.wantErr != "" {
				requireRefusal(t, err, tc.wantErr)
				return
			}
			if err != nil || strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
				t.Fatalf("expected trust paths %q, got %q err %v", tc.want, got, err)
			}
		})
	}
}

func TestPrepareActiveWorkloadVisibilityWithoutTrustFilesAndTrustFileModes(t *testing.T) {
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-notrust000000000")
	t.Setenv("VAULT_CACERT", "")
	t.Setenv("SSL_CERT_FILE", "")
	trustFile := filepath.Join(platformDir, "workload-ca-bundle.pem")
	if err := os.Chmod(platformDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trustFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true); err != nil {
		t.Fatalf("prepare active workload visibility without trust files: %v", err)
	}
	requireMode(t, filepath.Dir(cfg.workDir), 0o711)
	requireMode(t, platformDir, 0o700)
	requireMode(t, trustFile, 0o600)

	cfg, platformDir = newPostWorkloadNormalizationFixture(t, "run-trustmode0000000")
	trustFile = filepath.Join(platformDir, "workload-ca-bundle.pem")
	t.Setenv("VAULT_CACERT", filepath.Join(platformDir, "workload-vault-ca.pem"))
	t.Setenv("SSL_CERT_FILE", trustFile)
	if err := os.Chmod(trustFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareActiveWorkloadVisibility(cfg.workDir, platformDir, true); err != nil {
		t.Fatalf("prepare active workload visibility with trust files: %v", err)
	}
	requireMode(t, trustFile, 0o644)
	requireMode(t, filepath.Join(platformDir, "workload-vault-ca.pem"), 0o644)
}

func TestValidateStablePlatformDirChecksTypeOwnerAndWritability(t *testing.T) {
	dir := t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateStablePlatformDir(dir, uid, gid); err != nil {
		t.Fatalf("expected valid platform dir, got %v", err)
	}
	if err := validateStablePlatformDir(filepath.Join(dir, "missing"), uid, gid); err == nil {
		t.Fatal("expected missing platform dir refusal")
	}
	filePath := filepath.Join(dir, "file")
	if err := os.WriteFile(filePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	requireErrorContaining(t, validateStablePlatformDir(filePath, uid, gid), "not a directory")
	requireErrorContaining(t, validateStablePlatformDir(dir, uid+1, gid), "not owned")
	requireErrorContaining(t, validateStablePlatformDir(dir, uid, gid+1), "not owned")
	for _, mode := range []os.FileMode{0o770, 0o702} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		err := validateStablePlatformDir(dir, uid, gid)
		t.Logf("mode %#o refusal: %v", mode, err)
		requireErrorContaining(t, err, "group- or world-writable")
	}
}

func TestNormalizePostWorkloadTreeSkipsSymlinksAndRejectsUnsupportedEntries(t *testing.T) {
	root := t.TempDir()
	filePath := filepath.Join(root, "file")
	if err := os.WriteFile(filePath, []byte("data"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filePath, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if err := normalizePostWorkloadTree(root, uid, gid, refuseSpecialFiles); err != nil {
		t.Fatalf("normalize tree with symlink: %v", err)
	}
	requireMode(t, filePath, 0o640)
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireErrorContaining(t, normalizePostWorkloadTree(root, uid, gid, refuseSpecialFiles), "unsupported file mode")
}

func TestNormalizePostWorkloadTreeHonorsAllExecBitsAndRejectsNonDirectoryRoot(t *testing.T) {
	root := t.TempDir()
	filePath := filepath.Join(root, "group-exec")
	if err := os.WriteFile(filePath, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filePath, 0o010); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if err := normalizePostWorkloadTree(root, uid, gid, refuseSpecialFiles); err != nil {
		t.Fatalf("normalize tree with group-executable file: %v", err)
	}
	requireMode(t, filePath, 0o750)
	for _, tc := range []struct {
		mode os.FileMode
		want os.FileMode
	}{
		{0o010, 0o750},
		{0o001, 0o750},
		{0o100, 0o750},
		{0o044, 0o640},
	} {
		if got := normalizedRegularMode(tc.mode); got != tc.want {
			t.Fatalf("normalizedRegularMode(%o) = %o, want %o", tc.mode, got, tc.want)
		}
	}
	requireRefusal(t, normalizePostWorkloadTree(filePath, uid, gid, refuseSpecialFiles), "path is not a directory")
	t.Run("ownership refusal", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as 0:0; cannot observe non-root ownership refusal")
		}
		processRoot := t.TempDir()
		if err := os.WriteFile(filepath.Join(processRoot, "file"), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		requireRefusal(t, normalizePostWorkloadTree(processRoot, os.Getuid()+1, os.Getgid(), refuseSpecialFiles), "set ownership")
	})
}

func TestEnsureMarkerAuthorityBoundaryRejectsForgeablePlatformDirectory(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	platformDir := filepath.Join(t.TempDir(), "platform")
	if err := os.Mkdir(platformDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(platformDir, 0o770); err != nil {
		t.Fatal(err)
	}
	requireErrorContaining(t, ensureMarkerAuthorityBoundary(platformDir, "", workloadUID, workloadGID), "must not be group- or world-writable")
}

func TestEnsureMarkerAuthorityBoundaryRejectsNonRegularMarker(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	root := t.TempDir()
	platformDir := filepath.Join(root, "platform")
	if err := os.Mkdir(platformDir, 0o755); err != nil {
		t.Fatal(err)
	}
	markerPath := ownershipnorm.MarkerPath(platformDir)
	if err := os.Mkdir(markerPath, 0o755); err != nil {
		t.Fatal(err)
	}
	requireErrorContaining(t, ensureMarkerAuthorityBoundary(platformDir, markerPath, workloadUID, workloadGID), "not a regular file")
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(platformDir, "target"), markerPath); err != nil {
		t.Fatal(err)
	}
	requireErrorContaining(t, ensureMarkerAuthorityBoundary(platformDir, markerPath, workloadUID, workloadGID), "not a regular file")
}

func TestSanitizeWorkloadTreeRejectsSymlinkAndOwnershipFailure(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, sanitizeWorkloadTree(link), "workload tree must not contain symlinks")
	if os.Geteuid() == 0 {
		t.Skip("running as 0:0; cannot observe non-root ownership refusal")
	}
	filePath := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(filePath, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, sanitizeWorkloadTree(filePath), "sanitize workload ownership")
}

func TestEnsurePathIsNotWorkloadForgeableRejectsOwnedPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	requireRefusal(t, ensurePathIsNotWorkloadForgeable(path, info, uid, gid+1, true), "must not be workload-owned")
	requireRefusal(t, ensurePathIsNotWorkloadForgeable(path, info, uid+1, gid, false), "must not be workload-owned")
}

func requireRefusal(t *testing.T, err error, want string) {
	t.Helper()
	t.Logf("refusal: %v", err)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected refusal containing %q", want)
	}
}

func TestRuntimePlatformStateOwnerValidatesDeclaredOwner(t *testing.T) {
	for _, tc := range []struct {
		name             string
		schema, uid, gid string
		wantErr          string
		wantUID, wantGID int
	}{
		{"defaults when all unset", "", "", "", "", os.Geteuid(), os.Getegid()},
		{"accepts zero owner", "v1", "0", "0", "", 0, 0},
		{"accepts whitespace padded owner", " v1 ", " 123 ", " 456 ", "", 123, 456},
		{"refuses missing schema with owner set", "", "123", "456", `schema must be "v1"`, 0, 0},
		{"refuses missing schema with half pair", "", "123", "", `schema must be "v1"`, 0, 0},
		{"refuses wrong schema", "v2", "123", "456", `schema must be "v1"`, 0, 0},
		{"refuses missing uid and gid", "v1", "", "", "uid and gid are required together", 0, 0},
		{"refuses uid without gid", "v1", "123", "", "uid and gid are required together", 0, 0},
		{"refuses gid without uid", "v1", "", "456", "uid and gid are required together", 0, 0},
		{"refuses gid only without schema and uid", "", "", "456", `schema must be "v1"`, 0, 0},
		{"refuses negative uid", "v1", "-1", "456", "uid is invalid", 0, 0},
		{"refuses negative gid", "v1", "123", "-1", "gid is invalid", 0, 0},
		{"refuses nonnumeric uid", "v1", "not-a-number", "456", "uid is invalid", 0, 0},
		{"refuses nonnumeric gid", "v1", "123", "not-a-number", "gid is invalid", 0, 0},
		{"refuses too large uid", "v1", "999999999999999999999999999999", "456", "uid is invalid", 0, 0},
		{"refuses too large gid", "v1", "123", "999999999999999999999999999999", "gid is invalid", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EXEC_PLATFORM_STATE_OWNER_SCHEMA", tc.schema)
			t.Setenv("EXEC_PLATFORM_STATE_OWNER_UID", tc.uid)
			t.Setenv("EXEC_PLATFORM_STATE_OWNER_GID", tc.gid)
			uid, gid, err := runtimePlatformStateOwner()
			if tc.wantErr != "" {
				requireRefusal(t, err, tc.wantErr)
				if uid != 0 || gid != 0 {
					t.Fatalf("expected zero owner on refusal, got %d:%d", uid, gid)
				}
				return
			}
			if err != nil || uid != tc.wantUID || gid != tc.wantGID {
				t.Fatalf("expected owner %d:%d, got %d:%d err %v", tc.wantUID, tc.wantGID, uid, gid, err)
			}
		})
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
