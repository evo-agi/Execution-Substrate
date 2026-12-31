// Package runstart names how the runtime supervisor records a run's one start
// and refuses a later one, for the supervisor, which does both, and for ES,
// which reads it back.
package runstart

const (
	// FileName is the empty file in a run's platform folder that says that the
	// run has had its one start.
	FileName = "run-started"
	// StartedAgainExit is the exit code of a start that the supervisor refused
	// because the run had already had its one start.
	StartedAgainExit = 125
)
