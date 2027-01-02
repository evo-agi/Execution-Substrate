package runtimehelper

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/es/internal/ownershipnorm"
)

const allocationIDForTest = "8e2c0f3a-0000-4000-8000-000000000001"

func newRunForEndRecordTest(t *testing.T) (platformDir string, recordPath string) {
	t.Helper()
	platformDir = newPlatformDirForTest(t)
	t.Setenv("EXEC_RUN_ID", "run-0123456789abcdef")
	t.Setenv("NOMAD_ALLOC_ID", allocationIDForTest)
	return platformDir, filepath.Join(platformDir, "run-ended.json")
}

func runEndRecordForTest(exitCode string) string {
	return `{"schema":{"name":"execution-substrate.run-end","version":"v1"},"run_id":"run-0123456789abcdef","allocation_id":"` + allocationIDForTest + `","exit_code":` + exitCode + "}\n"
}

// recordEndForTest returns the exit code that the supervisor would end with and
// what the run's log then says.
func recordEndForTest(t *testing.T, platformDir string, outcome error) (exitCode int, printed string) {
	t.Helper()
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	original := os.Stderr
	os.Stderr = stderr
	defer func() { os.Stderr = original }()
	recorded := recordEnd(platformDir, outcome)
	if _, err := stderr.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(stderr)
	if err != nil {
		t.Fatal(err)
	}
	printed = string(content)
	if recorded.err != nil {
		printed += "ES reads no record: " + recorded.err.Error()
	}
	return recorded.code, printed
}

func TestTheRecordHasTheExitCodeThatTheSupervisorEndsWith(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome error
		want    string
		printed string
	}{
		{"the workload ended well", nil, "0", ""},
		{"the workload failed", newExitError(7, errors.New("exit status 7")), "7", "exit status 7\n"},
		{"the workload ended with the code of a refused start", newExitError(125, errors.New("exit status 125")), "125", "exit status 125\n"},
		{"the workload was killed", newExitError(137, errors.New("signal: killed")), "137", "signal: killed\n"},
		{"something else failed", errors.New("runtime identity helper exited"), "1", "runtime identity helper exited\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platformDir, path := newRunForEndRecordTest(t)
			exitCode, printed := recordEndForTest(t, platformDir, tc.outcome)
			if intToString(exitCode) != tc.want || printed != tc.printed {
				t.Fatalf("the supervisor ends with %d and printed %q; want %s and %q", exitCode, printed, tc.want, tc.printed)
			}
			if content, err := os.ReadFile(path); err != nil || string(content) != runEndRecordForTest(tc.want) {
				t.Fatalf("the record says %q, %v; want %q", content, err, runEndRecordForTest(tc.want))
			}
			entries, err := os.ReadDir(platformDir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("the platform folder has %v, %v; want the record alone", entries, err)
			}
			info, err := os.Lstat(path)
			if err != nil || info.Mode() != 0o640 {
				t.Fatalf("the record is %v, %v; want a file of mode 0640", info.Mode(), err)
			}
			if uid, gid, err := fileOwnerIDs(info); err != nil || uid != os.Getuid() || gid != os.Getgid() {
				t.Fatalf("the record belongs to %d:%d, %v", uid, gid, err)
			}
		})
	}
}

// ES takes a 0 of Nomad for no end, and 125 for a start that was refused, unless
// a record says more. So neither is what a supervisor without a record ends with.
func TestASupervisorThatCannotRecordTheEndSaysSo(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, platformDir string, recordPath string)
		want    string
	}{
		{"no run ID", func(t *testing.T, _ string, _ string) { t.Setenv("EXEC_RUN_ID", " ") }, "missing required environment variable: EXEC_RUN_ID"},
		{"no allocation ID", func(t *testing.T, _ string, _ string) { t.Setenv("NOMAD_ALLOC_ID", "") }, "missing required environment variable: NOMAD_ALLOC_ID"},
		{"no valid owner", func(t *testing.T, _ string, _ string) { t.Setenv(platformStateOwnerUIDEnvKey, "0") }, "runtime platform state owner schema must be"},
		{"a platform folder that the workload can write", func(t *testing.T, platformDir string, _ string) {
			if err := os.Chmod(platformDir, 0o777); err != nil {
				t.Fatal(err)
			}
		}, "must not be group- or world-writable"},
		{"a folder in the record's place", func(t *testing.T, _ string, recordPath string) {
			if err := os.Mkdir(recordPath, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "rename "},
		{"something in the place of the unfinished record", func(t *testing.T, _ string, recordPath string) {
			if err := os.Symlink(newProgramForTest(t), recordPath+".tmp"); err != nil {
				t.Fatal(err)
			}
		}, "file exists"},
		{"the record does not reach the disk", func(t *testing.T, _ string, recordPath string) { failSyncOf(t, recordPath+".tmp") }, "sync refused by the test"},
		{"its name does not reach the disk", func(t *testing.T, platformDir string, _ string) { failSyncOf(t, platformDir) }, "sync refused by the test"},
	} {
		for outcome, wantCode := range map[int]int{0: 1, 1: 1, 7: 7, 123: 123, 125: 1, 143: 143} {
			t.Run(tc.name+"/"+intToString(outcome), func(t *testing.T) {
				platformDir, recordPath := newRunForEndRecordTest(t)
				tc.prepare(t, platformDir, recordPath)
				var err error
				if outcome != 0 {
					err = newExitError(outcome, errors.New("how it ended"))
				}
				exitCode, printed := recordEndForTest(t, platformDir, err)
				if exitCode != wantCode {
					t.Errorf("the supervisor ends with %d, want %d", exitCode, wantCode)
				}
				if !strings.Contains(printed, "record the end of the run: ") || !strings.Contains(printed, tc.want) || strings.HasPrefix(printed, "how it ended\n") != (outcome != 0) {
					t.Errorf("the run's log says %q, want %q and how the workload ended", printed, tc.want)
				}
			})
		}
	}
}

// Whatever moment a power loss picks, ES must find no record or the whole one.
// What the supervisor has to say is in the run's log by then: the write can wait
// for a Docker that does not read, and the record says that nothing runs any
// more.
func TestTheRecordAppearsWholeAndIsOnTheDiskBeforeTheSupervisorEnds(t *testing.T) {
	platformDir, path := newRunForEndRecordTest(t)
	original := syncFile
	t.Cleanup(func() { syncFile = original })
	var synced []string
	syncFile = func(file *os.File) error {
		_, err := os.Lstat(path)
		if visible := err == nil; visible != (file.Name() == platformDir) {
			t.Errorf("while %s goes to disk the record is visible=%v", file.Name(), visible)
		}
		if printed, err := os.ReadFile(os.Stderr.Name()); err != nil || string(printed) != "exit status 7\n" {
			t.Errorf("while %s goes to disk the run's log says %q, %v", file.Name(), printed, err)
		}
		if file.Name() == path+".tmp" {
			if content, err := os.ReadFile(path + ".tmp"); err != nil || string(content) != runEndRecordForTest("7") {
				t.Errorf("the record goes to disk as %q, %v", content, err)
			}
		}
		synced = append(synced, file.Name())
		return original(file)
	}
	if exitCode, printed := recordEndForTest(t, platformDir, newExitError(7, errors.New("exit status 7"))); exitCode != 7 || printed != "exit status 7\n" {
		t.Fatalf("exit code %d, %q", exitCode, printed)
	}
	if want := []string{path + ".tmp", platformDir}; !reflect.DeepEqual(synced, want) {
		t.Fatalf("went to disk: %q, want %q", synced, want)
	}
}

// A file that has the name already is not the supervisor's: it writes neither to
// it nor through it.
func TestANewFileReplacesNothing(t *testing.T) {
	folder := t.TempDir()
	target := filepath.Join(folder, "target")
	for name, occupy := range map[string]func(path string) error{
		"file":            func(path string) error { return os.WriteFile(path, []byte("before"), 0o600) },
		"link to a file":  func(path string) error { return os.Symlink(target, path) },
		"link to nothing": func(path string) error { return os.Symlink(path+"-elsewhere", path) },
	} {
		if err := os.WriteFile(target, []byte("before"), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(folder, name)
		if err := occupy(path); err != nil {
			t.Fatal(err)
		}
		if err := writeNewFile(path, []byte("after"), 0o640, os.Getuid(), os.Getgid()); !errors.Is(err, fs.ErrExist) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
		for _, untouched := range []string{path, target} {
			if content, err := os.ReadFile(untouched); err == nil && string(content) != "before" {
				t.Errorf("%s: %s now says %q", name, untouched, content)
			}
		}
	}
}

func TestANewFileHasItsModeWhateverTheUmask(t *testing.T) {
	previous := syscall.Umask(0o077)
	defer syscall.Umask(previous)
	path := filepath.Join(t.TempDir(), "file")
	if err := writeNewFile(path, nil, 0o640, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode() != 0o640 {
		t.Fatalf("the file is %v, %v; want mode 0640", info, err)
	}
}

// The workload chooses what is in its result folder. A pipe there would hold the
// supervisor up for ever, and a link would lead it elsewhere.
func TestTheResultGoesToDiskWithoutItsPipesAndLinks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "folder", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file", "folder/file"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(root, "folder", "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/environ", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	synced := recordSyncs(t)
	if err := syncTree(root); err != nil {
		t.Fatal(err)
	}
	slices.Sort(*synced)
	want := []string{root}
	for _, name := range []string{"file", "folder", "folder/empty", "folder/file"} {
		want = append(want, filepath.Join(root, name))
	}
	if !reflect.DeepEqual(*synced, want) {
		t.Fatalf("went to disk: %q, want %q", *synced, want)
	}
	failSyncOf(t, filepath.Join(root, "folder", "file"))
	if err := syncTree(root); err == nil || !strings.Contains(err.Error(), "sync refused by the test") {
		t.Fatalf("a result file that does not reach the disk: %v", err)
	}
	if err := syncTree(filepath.Join(root, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a result folder that is not there: %v", err)
	}
}

func recordSyncs(t *testing.T) *[]string {
	t.Helper()
	original := syncFile
	t.Cleanup(func() { syncFile = original })
	synced := new([]string)
	syncFile = func(file *os.File) error {
		*synced = append(*synced, file.Name())
		return original(file)
	}
	return synced
}

// A record of a run that ended well must not outlive a part of the result on
// disk. The supervisor writes it after this phase, and only a phase that
// succeeded lets it say 0.
func TestTheResultIsOnTheDiskBeforeTheEndIsRecorded(t *testing.T) {
	skipIfCurrentIdentityMatchesWorkloadBoundary(t)
	cfg, platformDir := newPostWorkloadNormalizationFixture(t, "run-0123456789abcdef")
	runDir := filepath.Dir(platformDir)
	marker := filepath.Join(platformDir, "ownership-normalization.json")
	unnamedMarker := marker + ".tmp"
	synced := recordSyncs(t)
	countSync := syncFile
	syncFile = func(file *os.File) error {
		if file.Name() == unnamedMarker {
			info, err := file.Stat()
			if err != nil || info.Size() == 0 || info.Mode().Perm() != markerFileMode {
				t.Errorf("the marker goes to disk before it is finished: %v, %v", info, err)
			}
		} else if _, err := os.Lstat(unnamedMarker); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the marker is written before %s is on the disk: %v", file.Name(), err)
		}
		if _, err := os.Lstat(marker); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the marker has its name before %s is on the disk: %v", file.Name(), err)
		}
		return countSync(file)
	}
	if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		cfg.resultDir,
		filepath.Join(cfg.resultDir, "summary.txt"),
		filepath.Join(cfg.resultDir, "nested"),
		filepath.Join(cfg.resultDir, "nested", "runner"),
		runDir,
		unnamedMarker,
	} {
		if !slices.Contains(*synced, want) {
			t.Errorf("%s did not go to disk; %q did", want, *synced)
		}
	}
	for _, path := range []string{filepath.Join(cfg.resultDir, "summary.txt"), runDir, unnamedMarker} {
		if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		t.Run("without "+filepath.Base(path), func(t *testing.T) {
			failSyncOf(t, path)
			if err := postWorkloadNormalizationPhase(cfg, ownershipnorm.WorkloadExited); err == nil || !strings.Contains(err.Error(), "sync refused by the test") {
				t.Fatalf("%s does not reach the disk: %v", path, err)
			}
			if _, err := os.Lstat(marker); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the marker is there although %s did not reach the disk: %v", path, err)
			}
		})
	}
}
