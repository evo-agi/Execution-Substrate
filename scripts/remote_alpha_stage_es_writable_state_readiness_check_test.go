package scripts_test

import "testing"

func TestRemoteAlphaWritableStateReadinessStagingRouteIsRetired(t *testing.T) {
	t.Parallel()
	assertRetiredRemoteAlphaRoute(t, "scripts/remote_alpha_stage_es_writable_state_readiness_check.sh", []string{"--check-only"})
}
