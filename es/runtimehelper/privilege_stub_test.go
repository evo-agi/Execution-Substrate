//go:build !linux

package runtimehelper

import "testing"

func TestNonLinuxPrivilegeBoundariesFailClosed(t *testing.T) {
	_, dropErr := dropHelperSteadyStatePrivileges()
	requireErrorContaining(t, dropErr, "requires linux")
	_, boundaryErr := prepareWorkloadBoundary(workloadUID, workloadGID)
	requireErrorContaining(t, boundaryErr, "requires linux")
}
