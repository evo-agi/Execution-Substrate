package scripts_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// spireEntryCreation matches a call of spire-server that registers a
// workload: the two words side by side in a shell command, or as two strings
// of a list in Python.
var spireEntryCreation = regexp.MustCompile(`\bentry\b['"]?[\s,\\]+['"]?create\b`)

// removedVaultLoginHelpers are the parts of the names of the scripts that set
// up and checked the one Vault login of all runs.
var removedVaultLoginHelpers = []string{
	"remote_alpha_vault_workload_auth_bootstrap",
	"remote_alpha_vault_workload_auth_check",
	"remote_alpha_runtime_identity_helper_summary",
}

// TestNoScriptRegistersAWorkload: no script creates a SPIRE entry, so none can
// give every process of root one identity again, as the setup for all runs
// did, and no script names one of the helpers that went with it.
func TestNoScriptRegistersAWorkload(t *testing.T) {
	t.Parallel()
	for _, call := range []string{"spire-server entry create -spiffeID x", `["entry", "create", "-spiffeID"]`, "'entry', 'create'", "entry \\\n  create"} {
		if !spireEntryCreation.MatchString(call) {
			t.Fatalf("the search does not find %q", call)
		}
	}
	scripts := 0
	err := filepath.WalkDir(filepath.Join(executionSubstrateRepoRoot, "scripts"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") {
			return err
		}
		scripts++
		text := mustRead(t, path)
		if call := spireEntryCreation.FindString(text); call != "" {
			t.Errorf("%s registers a workload with SPIRE (%q); an entry comes with a named identity, and selects a container's label", path, call)
		}
		for _, helper := range removedVaultLoginHelpers {
			if strings.Contains(text, helper) || strings.Contains(entry.Name(), helper) {
				t.Errorf("%s names the removed helper %s", path, helper)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scripts < 90 {
		t.Fatalf("looked at %d files below scripts, want all of them", scripts)
	}
}
