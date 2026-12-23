package runtimehelper

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

// newProgramForTest is the supervisor's program as ES has just staged it.
func newProgramForTest(t *testing.T) string {
	t.Helper()
	program := filepath.Join(t.TempDir(), "es-runtime-support")
	if err := os.WriteFile(program, []byte("program"), 0o750); err != nil {
		t.Fatal(err)
	}
	return program
}

func TestClaimOnlyStartAllowsTheFirstStartAndRefusesEveryLaterOne(t *testing.T) {
	platformDir := newPlatformDirForTest(t)
	if err := claimOnlyStart(platformDir, newProgramForTest(t)); err != nil {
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
		assertStartRefusedAsSecond(t, claimOnlyStart(platformDir, newProgramForTest(t)))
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
			assertStartRefusedAsSecond(t, claimOnlyStart(platformDir, newProgramForTest(t)))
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
	if want := "this run has already had its one start and ES never starts a run again: submit it as a new run"; exitErr.Error() != want {
		t.Fatalf("a later start says %q, want %q", exitErr.Error(), want)
	}
}

// Nobody can create a file in /proc, root included, so this failure to create
// the file comes from the system.
func TestClaimOnlyStartRefusesAStartWhoseFileItCannotCreate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	err := claimOnlyStart("/proc", newProgramForTest(t))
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
			err := claimOnlyStart(platformDir, newProgramForTest(t))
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

// The time of the admission is that of the supervisor's own program, which ES
// writes for each run. The host's clock says when the run starts.
func TestClaimOnlyStartRefusesAFirstStartThatComesTooLate(t *testing.T) {
	admitted := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		after time.Duration
		want  string // "": the run starts
	}{
		{"at once", 0, ""},
		{"at the limit", time.Hour, ""},
		{"right after the limit", time.Hour + time.Second, "this run was admitted 1h0m1s ago and may start only within 1h0m0s: submit it as a new run"},
		{"days later", 72 * time.Hour, "this run was admitted 72h0m0s ago and may start only within 1h0m0s: submit it as a new run"},
		{"with a clock that is a minute behind", -time.Minute, ""},
		{"with a clock that is further behind", -time.Minute - time.Second, "the host's clock is 1m1s behind the time this run was admitted: set the clock and submit it as a new run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platformDir := newPlatformDirForTest(t)
			program := newProgramForTest(t)
			if err := os.Chtimes(program, time.Now(), admitted); err != nil {
				t.Fatal(err)
			}
			setStartTimeForTest(t, admitted.Add(tc.after))
			err := claimOnlyStart(platformDir, program)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("a start in time: %v", err)
				}
			} else {
				var exitErr *exitError
				if !errors.As(err, &exitErr) || exitErr.code != 123 || exitErr.Error() != tc.want {
					t.Fatalf("a start %s after the admission: %v, want exit code 123 and %q", tc.after, err, tc.want)
				}
			}
			// The refused start was the run's only one: a clock that is set back
			// does not bring the run to life.
			setStartTimeForTest(t, admitted)
			assertStartRefusedAsSecond(t, claimOnlyStart(platformDir, program))
		})
	}
}

func TestClaimOnlyStartReadsTheRealClock(t *testing.T) {
	platformDir := newPlatformDirForTest(t)
	program := newProgramForTest(t)
	past := time.Now().Add(-61 * time.Minute)
	if err := os.Chtimes(program, past, past); err != nil {
		t.Fatal(err)
	}
	var exitErr *exitError
	if err := claimOnlyStart(platformDir, program); !errors.As(err, &exitErr) || exitErr.code != 123 {
		t.Fatalf("a start 61 minutes after the admission: %v, want exit code 123", err)
	}
}

func TestClaimOnlyStartRefusesARunWhoseAdmissionTimeItCannotRead(t *testing.T) {
	err := claimOnlyStart(newPlatformDirForTest(t), filepath.Join(t.TempDir(), "absent"))
	var exitErr *exitError
	if err == nil || errors.As(err, &exitErr) || !strings.HasPrefix(err.Error(), "read when the run was admitted: ") {
		t.Fatalf("a run without its program: %v", err)
	}
}

func setStartTimeForTest(t *testing.T, now time.Time) {
	t.Helper()
	original := currentStartTime
	t.Cleanup(func() { currentStartTime = original })
	currentStartTime = func() time.Time { return now }
}

// After a sync that failed, the file is there although nothing ran. Every later
// start is refused all the same: nobody knows what is on the disk.
func TestAStartThatCouldNotBeSyncedWasTheRunsOnlyOne(t *testing.T) {
	platformDir := newPlatformDirForTest(t)
	program := newProgramForTest(t)
	original := syncStartedRun
	failSyncOf(t, platformDir)
	if err := claimOnlyStart(platformDir, program); err == nil {
		t.Fatal("a start that is not on the disk was allowed")
	}
	syncStartedRun = original
	assertStartRefusedAsSecond(t, claimOnlyStart(platformDir, program))
}

// Before the run has claimed its one start, the supervisor may read its
// arguments and its surroundings, and nothing else: a second start must find the
// run's folder and its processes as the first one left them. The test names what
// is allowed there, so a call that is new there fails it.
func TestTheSupervisorClaimsTheStartBeforeItTouchesTheRun(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "supervisor.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var supervisor *ast.FuncDecl
	for _, declaration := range file.Decls {
		if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name == "runSupervisor" {
			supervisor = function
		}
	}
	if supervisor == nil {
		t.Fatal("supervisor.go has no runSupervisor")
	}
	allowed := map[string]bool{
		"parseSupervisorArgs": true, "runtimePathsFromEnvironment": true,
		"os.Geteuid": true, "os.Getegid": true, "os.Executable": true,
		"fmt.Errorf": true, "filepath.Join": true, "filepath.Dir": true,
	}
	for _, statement := range supervisor.Body.List {
		claims := false
		ast.Inspect(statement, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch name := types.ExprString(call.Fun); {
			case name == "claimOnlyStart":
				claims = true
			case !allowed[name]:
				t.Errorf("runSupervisor calls %s before the run has claimed its one start", name)
			}
			return true
		})
		if !claims {
			continue
		}
		guard, ok := statement.(*ast.IfStmt)
		if !ok || guard.Else != nil || types.ExprString(guard.Cond) != "err != nil" || len(guard.Body.List) != 1 {
			t.Fatal("runSupervisor must do nothing but return when the start is refused")
		}
		returned, ok := guard.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(returned.Results) != 1 || types.ExprString(returned.Results[0]) != "err" {
			t.Fatal("runSupervisor must return the refusal of the start as it is")
		}
		return
	}
	t.Fatal("runSupervisor never claims the run's one start")
}
