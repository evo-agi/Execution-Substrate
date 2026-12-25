package scripts_test

// Tests for the step with which the ARS, EGS and AGS hardening helpers and the
// Vault service-user migration remove the summary of an earlier run before
// they do anything else.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// earlierSummaryTools have the step, with the name of their summary's schema.
var earlierSummaryTools = map[string]string{
	"scripts/internal/remote_alpha_harden_ags_service.sh":         "ags-service-hardening-summary",
	"scripts/internal/remote_alpha_harden_ars_service.sh":         "ars-service-hardening-summary",
	"scripts/internal/remote_alpha_harden_egs_service.sh":         "egs-service-hardening-summary",
	"scripts/internal/remote_alpha_migrate_vault_service_user.sh": "vault-service-user-migration-summary",
}

func earlierSummaryFunction(t *testing.T, path string) string {
	t.Helper()
	const start, end = "\nremote_alpha_remove_earlier_summary() {\n", "\nREMOTE_ALPHA_EARLIER_SUMMARY_PY\n}\n"
	_, text, found := strings.Cut(mustRead(t, path), start)
	text, _, ends := strings.Cut(text, end)
	if !found || !ends {
		t.Fatalf("%s has no remote_alpha_remove_earlier_summary", path)
	}
	return start + text + end
}

func TestRemoteAlphaEarlierSummaryStepIsTheSameInEachTool(t *testing.T) {
	const first = "scripts/internal/remote_alpha_harden_ags_service.sh"
	want := earlierSummaryFunction(t, first)
	for path := range earlierSummaryTools {
		if earlierSummaryFunction(t, path) != want {
			t.Errorf("remote_alpha_remove_earlier_summary differs between %s and %s; they are staged to the host on their own, so change both", path, first)
		}
	}
}

func earlierSummaryRefusal(path string) string {
	return path + " is not a summary of this tool, so it stays and nothing was changed; give another --summary-path, or move that file away\n"
}

func TestRemoteAlphaEarlierSummaryIsTheOnlyFileRemoved(t *testing.T) {
	const schema = "execution-substrate.remote-alpha.ags-service-hardening-summary.v"
	function := earlierSummaryFunction(t, "scripts/internal/remote_alpha_harden_ags_service.sh")
	for _, tc := range []struct {
		name, content string
		make          func(path string) error
		// removed says that the file is gone afterwards, and unread that the
		// tool cannot tell what it is.
		removed, unread bool
	}{
		{name: "a summary", content: `{"schema_version": "` + schema + `1", "status": "pass"}`, removed: true},
		{name: "a summary of another version", content: `{"schema_version": "` + schema + `12"}`, removed: true},
		{name: "no file", make: func(string) error { return nil }, removed: true},
		{name: "another tool's summary", content: `{"schema_version": "execution-substrate.remote-alpha.ars-service-hardening-summary.v1"}`},
		{name: "a schema whose name goes on", content: `{"schema_version": "execution-substrate.remote-alpha.ags-service-hardening-summary-index.v1"}`},
		{name: "a schema whose name starts earlier", content: `{"schema_version": "copy-of-` + schema + `1"}`},
		{name: "a config", content: `{"listen_address": "127.0.0.1:1"}`},
		{name: "a schema that is not text", content: `{"schema_version": 1}`},
		{name: "a list", content: `["` + schema + `1"]`},
		{name: "very deep JSON", content: strings.Repeat("[", 100_000)},
		{name: "text", content: schema + "1\n"},
		{name: "bytes that are no text", content: "\xff\xfe"},
		{name: "an empty file"},
		{name: "a link to a summary", make: func(path string) error {
			return errors.Join(os.WriteFile(path+"-target", []byte(`{"schema_version": "`+schema+`1"}`), 0o600), os.Symlink(path+"-target", path))
		}},
		{name: "a folder", make: func(path string) error { return os.Mkdir(path, 0o755) }},
		{name: "a file below a file", make: func(path string) error { return os.WriteFile(filepath.Dir(path), nil, 0o600) }, unread: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "summary.json")
			if tc.unread {
				path = filepath.Join(root, "file", "summary.json")
			}
			if tc.make == nil {
				tc.make = func(path string) error { return os.WriteFile(path, []byte(tc.content), 0o600) }
			}
			if err := tc.make(path); err != nil {
				t.Fatal(err)
			}
			before := folderTree(t, root)
			cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\n"+function+`remote_alpha_remove_earlier_summary "$@"`, "bash", path, schema+"1")
			cmd.Dir = root
			output, err := cmd.CombinedOutput()
			if tc.removed {
				if _, statErr := os.Lstat(path); err != nil || len(output) != 0 || !os.IsNotExist(statErr) {
					t.Errorf("the step ended with %v and said %q, and the file is there: %v", err, output, statErr)
				}
				return
			}
			want := earlierSummaryRefusal(path)
			if tc.unread {
				want = "cannot read " + path + ": Not a directory; nothing was changed\n"
			}
			if err == nil || string(output) != want {
				t.Errorf("the step ended with %v and said %q, want a failure that says %q", err, output, want)
			}
			if after := folderTree(t, root); after != before {
				t.Errorf("the step changed files, from\n%sto\n%s", before, after)
			}
		})
	}
}

// --summary-path can name the service's config by mistake.
func TestRemoteAlphaSummaryPathOfAConfigStopsTheTool(t *testing.T) {
	const config = `{"listen_address": "127.0.0.1:1"}`
	for _, helper := range serviceDropinHelpers {
		t.Run(helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			path := filepath.Join(filepath.Dir(h.folder), "summary.json")
			if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			before := folderTree(t, filepath.Dir(h.folder))
			output, err := h.main(t)
			if want := earlierSummaryRefusal(path); err == nil || output != want {
				t.Errorf("the helper ended with %v and said %q, want a failure that says %q", err, output, want)
			}
			h.requireLog(t)
			if after := folderTree(t, filepath.Dir(h.folder)); after != before {
				t.Errorf("the helper changed files, from\n%sto\n%s", before, after)
			}
		})
	}
	for _, mode := range []string{"--check-only", "--apply"} {
		t.Run("vault "+mode, func(t *testing.T) {
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			output, err := f.run(t, fmt.Sprintf("%s --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
				mode, path, f.preflight, f.BackupRootDir, f.ESConfigPath, f.HealthEnvPath))
			if want := earlierSummaryRefusal(path); err == nil || !strings.HasSuffix(output, want) {
				t.Errorf("the migration ended with %v and said %q, want a failure that says %q", err, output, want)
			}
			if got := mustRead(t, path); got != config {
				t.Errorf("the config is %q now", got)
			}
			if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
				t.Errorf("systemctl was called with %q", calls)
			}
		})
	}
}
