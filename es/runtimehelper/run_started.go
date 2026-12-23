package runtimehelper

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// runStartedFileName is the empty file in the run's platform folder that says
// that the run has started.
const runStartedFileName = "run-started"

var syncStartedRun = (*os.File).Sync

// claimOnlyStart makes this start the only one the run ever has, or refuses it.
// ES trusts a run once, before it hands it to the runtime, but the runtime can
// start the run's container again without asking ES: Nomad does so after its
// host lost power, although the job allows no restart. The run-started file is
// on disk, through a power cut, before this function returns nil, and nothing
// of the run has been changed or started by then. When the file cannot be
// written, or something else already has its name, the run does not start.
func claimOnlyStart(platformDir string) error {
	if err := ensureMarkerAuthorityBoundary(platformDir, "", workloadUID, workloadGID); err != nil {
		return fmt.Errorf("record the start of the run: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(platformDir, runStartedFileName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return newExitError(runStartedAgainExit, errors.New("this run has already started once and ES never starts a run again: submit it as a new run"))
	}
	if err != nil {
		return fmt.Errorf("record the start of the run: %w", err)
	}
	defer file.Close()
	folder, err := os.Open(platformDir)
	if err != nil {
		return fmt.Errorf("record the start of the run: %w", err)
	}
	defer folder.Close()
	for _, written := range []*os.File{file, folder} {
		if err := syncStartedRun(written); err != nil {
			return fmt.Errorf("record the start of the run: %w", err)
		}
	}
	return nil
}
