package testutil

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestWriteExecutableStartsScriptsWhileOtherWorkersWrite writes and starts a
// small shell script 2,000 times from 8 workers at once. A plain os.WriteFile
// lets another worker fork while its file is open: the child inherits the
// open descriptor until its own exec, and starting the script in that time
// fails with ETXTBSY.
func TestWriteExecutableStartsScriptsWhileOtherWorkersWrite(t *testing.T) {
	const (
		workers         = 8
		startsPerWorker = 250
	)
	original := writeExecutableFile
	t.Cleanup(func() { writeExecutableFile = original })
	var hookCalls atomic.Int64
	// The hook checks the lock too, so a missing lock fails on a system that
	// does not report ETXTBSY.
	writeExecutableFile = func(path string, data []byte, mode os.FileMode) error {
		if syscall.ForkLock.TryLock() {
			syscall.ForkLock.Unlock()
			return errors.New("write ran without holding ForkLock for reading")
		}
		hookCalls.Add(1)
		return os.WriteFile(path, data, mode)
	}
	script := []byte("#!/bin/sh\nexit 0\n")
	for worker := 0; worker < workers; worker++ {
		t.Run(fmt.Sprintf("worker %d", worker), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "script")
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			for i := 0; i < startsPerWorker; i++ {
				WriteExecutable(t, path, script, 0o755)
				if hookCalls.Load() == 0 {
					t.Fatal("the write did not run through writeExecutableFile")
				}
				cmd := exec.CommandContext(ctx, path)
				cmd.Dir = filepath.Dir(path)
				if err := cmd.Run(); err != nil {
					t.Fatalf("start script %d: %v", i, err)
				}
			}
		})
	}
}

// TestWriteExecutableHoldsForkLock checks that both writers hold syscall.ForkLock
// for reading while the file is opened, written and closed, so a fork by
// another test cannot inherit the open file.
func TestWriteExecutableHoldsForkLock(t *testing.T) {
	original := writeExecutableFile
	t.Cleanup(func() { writeExecutableFile = original })
	const script = "#!/bin/sh\nexit 0\n"
	for _, tc := range []struct {
		name string
		run  func(*testing.T, string) error
	}{
		{"WriteExecutableOrError", func(_ *testing.T, path string) error {
			return WriteExecutableOrError(path, []byte(script), 0o755)
		}},
		{"WriteExecutable", func(t *testing.T, path string) error {
			WriteExecutable(t, path, []byte(script), 0o755)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hookCalled := false
			lockHeld := false
			writeExecutableFile = func(path string, data []byte, mode os.FileMode) error {
				hookCalled = true
				if syscall.ForkLock.TryLock() {
					syscall.ForkLock.Unlock()
					return errors.New("write ran without holding ForkLock for reading")
				}
				lockHeld = true
				return os.WriteFile(path, data, mode)
			}
			path := filepath.Join(t.TempDir(), "script")
			if err := tc.run(t, path); err != nil {
				t.Fatalf("write script: %v", err)
			}
			if !hookCalled {
				t.Fatal("the writer did not run through writeExecutableFile")
			}
			if !lockHeld {
				t.Fatal("the writer did not hold ForkLock for reading")
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != script {
				t.Fatalf("script holds %q, want %q", got, script)
			}
		})
	}
}
