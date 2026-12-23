package app_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"execution-substrate/internal/testutil"
)

// The service upgrade (scripts/internal/remote_alpha_upgrade_service.py)
// moves no ARS, in either direction, while ARS's runtime record names a
// failed sync, and keeps a new ARS only with that record in place. This
// program prints what the upgrade's own code reads in /run/ars under a host
// root.
const serviceUpgradeReadsARS = `
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
upgrade = importlib.util.module_from_spec(spec)
sys.modules["upgrade"] = upgrade
spec.loader.exec_module(upgrade)
upgrade.choose_service("ars")
upgrade.set_host_root(sys.argv[2])
print(json.dumps({"folder": upgrade.runtime_dir_problems(running=True), "failed": upgrade.failed_sync_problems()}))
`

// serviceUpgradeRuntimeDir is /run/ars under a new host root, as systemd
// makes it.
func serviceUpgradeRuntimeDir(t *testing.T) (root, runtimeDir string) {
	t.Helper()
	root = t.TempDir()
	runtimeDir = filepath.Join(root, "run", "ars")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return root, runtimeDir
}

// requireServiceUpgradeReads requires the upgrade to find the runtime folder
// of the ARS that runs in order, and a failed sync in its record exactly
// when failed says so.
func requireServiceUpgradeReads(t *testing.T, root string, failed bool) {
	t.Helper()
	cmd := exec.Command("python3", "-I", "-c", serviceUpgradeReadsARS, testutil.Path("scripts/internal/remote_alpha_upgrade_service.py"), root)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var seen struct {
		Folder []string `json:"folder"`
		Failed []string `json:"failed"`
	}
	if err := json.Unmarshal(out, &seen); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(seen.Folder) != 0 || (len(seen.Failed) != 0) != failed {
		t.Fatalf("the upgrade reads %s, want no problem with the folder and a failed sync: %v", out, failed)
	}
}
