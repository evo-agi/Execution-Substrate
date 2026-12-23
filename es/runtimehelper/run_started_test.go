package runtimehelper

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newPlatformDirForTest(t *testing.T) string {
	t.Helper()
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	platformDir := filepath.Join(t.TempDir(), "platform")
	if err := os.Mkdir(platformDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return platformDir
}

func TestClaimOnlyStartAllowsTheFirstStartAndRefusesEveryLaterOne(t *testing.T) {
	platformDir := newPlatformDirForTest(t)
	if err := claimOnlyStart(platformDir); err != nil {
		t.Fatalf("first start: %v", err)
	}
	entries, err := os.ReadDir(platformDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "run-started" {
		t.Fatalf("the platform folder after the first start: %v %v", entries, err)
	}
	info, err := os.Lstat(filepath.Join(platformDir, "run-started"))
	if err != nil || info.Mode() != 0o600 || info.Size() != 0 {
		t.Fatalf("the run-started file: %v %v", info, err)
	}
	for range 2 {
		assertStartRefusedAsSecond(t, claimOnlyStart(platformDir))
	}
}

func TestClaimOnlyStartRefusesWhateverHasTheNameOfItsFile(t *testing.T) {
	for name, occupy := range map[string]func(path string) error{
		"file with content": func(path string) error { return os.WriteFile(path, []byte("x"), 0o644) },
		"folder":            func(path string) error { return os.Mkdir(path, 0o755) },
		"link to a file":    func(path string) error { return os.Symlink(os.DevNull, path) },
		"link to nothing":   func(path string) error { return os.Symlink(path+"-elsewhere", path) },
	} {
		t.Run(name, func(t *testing.T) {
			platformDir := newPlatformDirForTest(t)
			path := filepath.Join(platformDir, "run-started")
			if err := occupy(path); err != nil {
				t.Fatal(err)
			}
			assertStartRefusedAsSecond(t, claimOnlyStart(platformDir))
			if _, err := os.Lstat(path + "-elsewhere"); !os.IsNotExist(err) {
				t.Fatalf("the refused start wrote through the link: %v", err)
			}
		})
	}
}

func assertStartRefusedAsSecond(t *testing.T, err error) {
	t.Helper()
	var exitErr *exitError
	if !errors.As(err, &exitErr) || exitErr.code != 125 {
		t.Fatalf("a later start: %v, want a refusal with exit code 125", err)
	}
	if want := "this run has already started once and ES never starts a run again: submit it as a new run"; exitErr.Error() != want {
		t.Fatalf("a later start says %q, want %q", exitErr.Error(), want)
	}
}

// Nobody can create a file in /proc, root included, so this failure to create
// the file comes from the system.
func TestClaimOnlyStartRefusesAStartWhoseFileItCannotCreate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	err := claimOnlyStart("/proc")
	var exitErr *exitError
	if err == nil || errors.As(err, &exitErr) || !strings.HasPrefix(err.Error(), "record the start of the run: open /proc/run-started: ") {
		t.Fatalf("a start whose file cannot be created: %v", err)
	}
}

func TestStartedRunIsSyncedByTheSystem(t *testing.T) {
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syncStartedRun(file); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("syncing a closed file: %v, want the system's own refusal", err)
	}
}

// A start that cannot record itself must not run the workload, and is not a
// second start either.
func TestClaimOnlyStartRefusesAStartItCannotRecord(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, platformDir string)
		want    string
	}{
		{"no platform folder", func(t *testing.T, platformDir string) {
			if err := os.Remove(platformDir); err != nil {
				t.Fatal(err)
			}
		}, "stat platform marker directory"},
		{"a platform folder that the workload can write", func(t *testing.T, platformDir string) {
			if err := os.Chmod(platformDir, 0o777); err != nil {
				t.Fatal(err)
			}
		}, "must not be group- or world-writable"},
		{"the file does not reach the disk", func(t *testing.T, platformDir string) {
			failSyncOf(t, filepath.Join(platformDir, "run-started"))
		}, "sync refused by the test"},
		{"its name does not reach the disk", func(t *testing.T, platformDir string) {
			failSyncOf(t, platformDir)
		}, "sync refused by the test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platformDir := newPlatformDirForTest(t)
			tc.prepare(t, platformDir)
			err := claimOnlyStart(platformDir)
			if err == nil || !strings.HasPrefix(err.Error(), "record the start of the run: ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("a start that is not recorded: %v, want %q", err, tc.want)
			}
			var exitErr *exitError
			if errors.As(err, &exitErr) {
				t.Fatalf("a start that is not recorded ended as a second start: %v", err)
			}
		})
	}
}

func failSyncOf(t *testing.T, path string) {
	t.Helper()
	original := syncStartedRun
	t.Cleanup(func() { syncStartedRun = original })
	syncStartedRun = func(file *os.File) error {
		if file.Name() == path {
			return errors.New("sync refused by the test")
		}
		return original(file)
	}
}
