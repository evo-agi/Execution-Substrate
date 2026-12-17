package app_test

import (
	"testing"

	"execution-substrate/internal/testports"
)

// Tests that start real services write each service's port into its
// configuration before the service starts. They take those ports from
// es/app's own part of the test port range, which package testports
// describes: below the kernel's ephemeral range, each handed out once per
// test process, and apart from the ports that the tests of other packages,
// running side by side in processes of their own, hand out.

func reserveTCPPort(t *testing.T) int {
	t.Helper()

	return testports.Reserve(t, testports.ESApp)
}

func reserveTCPPortValue() (int, error) {
	return testports.ReserveValue(testports.ESApp)
}
