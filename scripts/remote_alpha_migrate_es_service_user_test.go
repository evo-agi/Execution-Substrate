package scripts_test

import "testing"

func TestRemoteAlphaESServiceUserMigrationRouteIsRetired(t *testing.T) {
	t.Parallel()
	assertRetiredRemoteAlphaRoute(t, "scripts/remote_alpha_migrate_es_service_user.sh", []string{"--check-only"})
}
