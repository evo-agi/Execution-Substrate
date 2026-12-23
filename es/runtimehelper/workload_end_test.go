package runtimehelper

import (
	"os/exec"
	"testing"

	"execution-substrate/es/internal/ownershipnorm"
)

// A workload that a signal ended did not finish by itself, whoever sent the
// signal. Any exit code of its own is an end by itself, also one that looks
// like a signal's.
func TestWorkloadEndedByItselfTellsAnExitFromASignal(t *testing.T) {
	for script, want := range map[string]ownershipnorm.WorkloadEnd{
		"exit 0":        ownershipnorm.WorkloadExited,
		"exit 7":        ownershipnorm.WorkloadExited,
		"exit 124":      ownershipnorm.WorkloadExited,
		"exit 137":      ownershipnorm.WorkloadExited,
		"kill -9 $$":    ownershipnorm.WorkloadKilled,
		"kill -TERM $$": ownershipnorm.WorkloadKilled,
	} {
		if got := workloadEndedByItself(exec.Command("/bin/sh", "-c", script).Run()); got != want {
			t.Errorf("%s: %q, want %q", script, got, want)
		}
	}
}
