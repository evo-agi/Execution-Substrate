package runtimehelper

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"execution-substrate/es/internal/runstart"
)

const (
	// firstStartLimit is how long after its admission a run can start. A
	// revocation in between is not seen, so the limit bounds how long that
	// matters.
	firstStartLimit = time.Hour
	// admissionAhead is how far the host's clock may be behind the time of
	// the admission, for a clock that was set back a little since.
	admissionAhead = time.Minute
)

var (
	syncStartedRun   = (*os.File).Sync
	currentStartTime = time.Now
)

// claimOnlyStart makes this start the only one the run ever has, or refuses it.
// ES trusts a run once, before it hands it to the runtime, but the runtime can
// start the run's container again without asking ES: Nomad does so after its
// host lost power, although the job allows no restart. The run-started file is
// on disk, through a power cut, before this function returns nil, and nothing
// of the run has been changed or started by then. When the file cannot be
// written, or something else already has its name, the run does not start.
//
// The first start can also come late: Nomad holds a job until a client can run
// it, for days if need be. ES writes programFile, the supervisor's own program,
// for each run right before the trust check that admits it, so its modification
// time is the time of the admission. A start more than firstStartLimit after it
// is refused too, and it was the run's only one.
func claimOnlyStart(platformDir string, programFile string) error {
	if err := ensureMarkerAuthorityBoundary(platformDir, "", workloadUID, workloadGID); err != nil {
		return fmt.Errorf("record the start of the run: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(platformDir, runstart.FileName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return newExitError(runstart.StartedAgainExit, errors.New("this run has already had its one start and ES never starts a run again: submit it as a new run"))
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

	program, err := os.Lstat(programFile)
	if err != nil {
		return fmt.Errorf("read when the run was admitted: %w", err)
	}
	switch age := currentStartTime().Sub(program.ModTime()); {
	case age > firstStartLimit:
		return newExitError(runStartedLateExit, fmt.Errorf("this run was admitted %s ago and may start only within %s: submit it as a new run", age.Round(time.Second), firstStartLimit))
	case age < -admissionAhead:
		return newExitError(runStartedLateExit, fmt.Errorf("the host's clock is %s behind the time this run was admitted: set the clock and submit it as a new run", (-age).Round(time.Second)))
	}
	return nil
}
