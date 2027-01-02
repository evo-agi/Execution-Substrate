package runtimehelper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"execution-substrate/es/internal/runend"
	"execution-substrate/es/internal/runstart"
)

const runEndRecordMode = 0o640

// recordEnd reports the outcome of the run and then leaves ES the exit code
// that the supervisor ends with, on disk. Nomad's word is not enough for ES:
// Nomad and Docker also report exit code 0 for a container that they lost sight
// of. It returns that exit code, and nothing that is left to report: a write to
// stderr can wait for a Docker that does not read, and what runs in the
// container could then outlive the record for any time.
//
// Without the record, ES would not believe a 0, and would take
// runstart.StartedAgainExit for a start that was refused. The supervisor then
// ends with 1 instead.
func recordEnd(platformDir string, outcome error) *exitError {
	code := exitCodeOf(outcome)
	if outcome != nil {
		fmt.Fprintln(os.Stderr, outcome)
	}
	if err := writeRunEndRecord(platformDir, code); err != nil {
		if code == 0 || code == runstart.StartedAgainExit {
			code = 1
		}
		return newExitError(code, fmt.Errorf("record the end of the run: %w", err))
	}
	return newExitError(code, nil)
}

// writeRunEndRecord writes the record beside its final name and renames it, so
// that ES sees either none or the whole one.
func writeRunEndRecord(platformDir string, exitCode int) error {
	runID, err := requireEnv("EXEC_RUN_ID")
	if err != nil {
		return err
	}
	allocationID, err := requireEnv("NOMAD_ALLOC_ID")
	if err != nil {
		return err
	}
	ownerUID, ownerGID, err := runtimePlatformStateOwner()
	if err != nil {
		return err
	}
	if err := ensureMarkerAuthorityBoundary(platformDir, "", workloadUID, workloadGID); err != nil {
		return err
	}
	content, err := runend.Format(runID, runend.End{AllocationID: allocationID, ExitCode: exitCode})
	if err != nil {
		return err
	}
	path := filepath.Join(platformDir, runend.FileName)
	temporaryPath := path + ".tmp"
	if err := writeNewFile(temporaryPath, content, runEndRecordMode, ownerUID, ownerGID); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return syncPath(platformDir)
}

// writeNewFile creates a file with this content, mode and owner, and returns
// once it is on disk. It fails when anything has the file's name already.
func writeNewFile(path string, content []byte, mode os.FileMode, uid int, gid int) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Chown(uid, gid)
	}
	if err == nil {
		// The umask can have taken something from the mode.
		err = file.Chmod(mode)
	}
	if err == nil {
		err = syncFile(file)
	}
	return errors.Join(err, file.Close())
}

// syncTree writes the files and folders under root to disk. Without it, a power
// loss could leave the hand-back marker, or the record of the run's end, and only
// a part of the result.
func syncTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		return syncPath(path)
	})
}

func syncPath(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(syncFile(file), file.Close())
}
