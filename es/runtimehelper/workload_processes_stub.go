//go:build !linux

package runtimehelper

import (
	"fmt"
	"syscall"
)

type processStatus struct {
	ofWorkloadUser bool
	ended          bool
}

func signalWorkloadProcesses(sig syscall.Signal) error {
	return fmt.Errorf("signalling the workload's processes requires linux")
}

func workloadProcessesLeft() (bool, error) {
	return false, fmt.Errorf("finding the workload's processes requires linux")
}

func readProcessStatus(pid int) (processStatus, error) {
	return processStatus{}, fmt.Errorf("reading a process's status requires linux")
}
