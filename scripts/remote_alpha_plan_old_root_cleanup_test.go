package scripts_test

import "testing"

func TestRemoteAlphaOldRootPlanningRouteIsRetired(t *testing.T) {
	t.Parallel()
	assertRetiredRemoteAlphaRoute(t, "scripts/remote_alpha_plan_old_root_cleanup.sh", []string{"--help"})
}
