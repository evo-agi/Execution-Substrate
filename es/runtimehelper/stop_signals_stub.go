//go:build !linux

package runtimehelper

// waitForSignalsUnderWay does nothing: no run is possible here.
func waitForSignalsUnderWay() error { return nil }
