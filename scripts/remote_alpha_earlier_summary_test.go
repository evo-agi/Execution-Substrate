package scripts_test

// Tests for the steps with which the ARS, EGS and AGS hardening helpers and the
// Vault service-user migration remove the summary of an earlier run before
// they do anything else, and save their own at the end. The ES config/TLS
// preparation has the first step too.

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// earlierSummaryTools have the steps, with the name of their summary's schema.
var earlierSummaryTools = map[string]string{
	"scripts/internal/remote_alpha_harden_ags_service.sh":         "ags-service-hardening-summary",
	"scripts/internal/remote_alpha_harden_ars_service.sh":         "ars-service-hardening-summary",
	"scripts/internal/remote_alpha_harden_egs_service.sh":         "egs-service-hardening-summary",
	"scripts/internal/remote_alpha_migrate_vault_service_user.sh": "vault-service-user-migration-summary",
}

// summarySteps are the functions of the two steps, with the word that ends each.
var summarySteps = map[string]string{
	"remote_alpha_remove_earlier_summary": "REMOTE_ALPHA_EARLIER_SUMMARY_PY",
	"remote_alpha_save_summary":           "REMOTE_ALPHA_SAVE_SUMMARY_PY",
}

func summaryStep(t *testing.T, path, name string) string {
	t.Helper()
	start, end := "\n"+name+"() {\n", "\n"+summarySteps[name]+"\n}\n"
	_, text, found := strings.Cut(mustRead(t, path), start)
	text, _, ends := strings.Cut(text, end)
	if !found || !ends {
		t.Fatalf("%s has no %s", path, name)
	}
	return start + text + end
}

func TestRemoteAlphaSummaryStepsAreTheSameInEachTool(t *testing.T) {
	const first = "scripts/internal/remote_alpha_harden_ags_service.sh"
	for name := range summarySteps {
		want := summaryStep(t, first, name)
		paths := slices.Collect(maps.Keys(earlierSummaryTools))
		if name == "remote_alpha_remove_earlier_summary" {
			paths = append(paths, "scripts/internal/remote_alpha_prepare_es_config_tls.sh")
		}
		for _, path := range paths {
			if summaryStep(t, path, name) != want {
				t.Errorf("%s differs between %s and %s; they are staged to the host on their own, so change both", name, path, first)
			}
		}
	}
}

func earlierSummaryRefusal(path string) string {
	return path + " is not a summary of this tool, so it stays and nothing was changed; give another --summary-path, or move that file away\n"
}

func TestRemoteAlphaEarlierSummaryIsTheOnlyFileRemoved(t *testing.T) {
	const (
		schema      = "execution-substrate.remote-alpha.ags-service-hardening-summary.v"
		vaultSchema = "execution-substrate.remote-alpha.vault-service-user-migration-summary.v"
	)
	function := summaryStep(t, "scripts/internal/remote_alpha_harden_ags_service.sh", "remote_alpha_remove_earlier_summary")
	for _, tc := range []struct {
		name, content string
		make          func(path string) error
		// own is the tool's schema, without one that of the AGS hardening.
		own string
		// removed says that the file is gone afterwards, and unread that the
		// tool cannot tell what it is.
		removed, unread bool
	}{
		{name: "a summary", content: `{"schema_version": "` + schema + `1", "status": "pass"}`, removed: true},
		{name: "a summary of another version", content: `{"schema_version": "` + schema + `12"}`, removed: true},
		{name: "no file", make: func(string) error { return nil }, removed: true},
		{name: "another tool's summary", content: `{"schema_version": "execution-substrate.remote-alpha.ars-service-hardening-summary.v1"}`},
		{name: "the summary of Vault's tool", content: `{"schema_version": "` + vaultSchema + `1"}`, own: vaultSchema, removed: true},
		{name: "the summary of another one of Vault's tools", content: `{"schema_version": "execution-substrate.remote-alpha.vault-workload-auth-summary.v1"}`, own: vaultSchema},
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
			if tc.own == "" {
				tc.own = schema
			}
			before := folderTree(t, root)
			cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\n"+function+`remote_alpha_remove_earlier_summary "$@"`, "bash", path, tc.own+"1")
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

func TestRemoteAlphaEarlierSummaryThatStaysStopsTheTool(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	path := filepath.Join(root, "summary.json")
	const schema = "execution-substrate.remote-alpha.ags-service-hardening-summary.v1"
	if err := os.WriteFile(path, []byte(`{"schema_version": "`+schema+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	serviceFilePython(t, bin, `import errno, os, sys
def refuse(path):
    raise OSError(errno.EROFS, os.strerror(errno.EROFS), path)
os.unlink = refuse
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
	cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\n"+summaryStep(t, "scripts/internal/remote_alpha_harden_ags_service.sh", "remote_alpha_remove_earlier_summary")+`remote_alpha_remove_earlier_summary "$@"`, "bash", path, schema)
	cmd.Dir = root
	cmd.Env = envWithPath(bin)
	output, err := cmd.CombinedOutput()
	want := "cannot remove " + path + ", the summary of an earlier run: Read-only file system; nothing was changed; give another --summary-path\n"
	if err == nil || string(output) != want {
		t.Errorf("the step ended with %v and said %q, want a failure that says %q", err, output, want)
	}
}

func saveSummaryRefusal(path, why string) string {
	return "cannot make " + path + " for the summary of this run: " + why + "; run this tool again with another --summary-path\n"
}

func TestRemoteAlphaSummaryIsSavedOnlyWhereNothingIs(t *testing.T) {
	function := summaryStep(t, "scripts/internal/remote_alpha_harden_ags_service.sh", "remote_alpha_save_summary")
	for _, tc := range []struct {
		name string
		make func(path string) error
		why  string
	}{
		{name: "nothing", make: func(string) error { return nil }},
		{name: "a file", make: func(path string) error { return os.WriteFile(path, []byte("[Service]\n"), 0o600) }, why: "File exists"},
		{name: "an empty file", make: func(path string) error { return os.WriteFile(path, nil, 0o600) }, why: "File exists"},
		{name: "a link to nothing", make: func(path string) error { return os.Symlink(path+"-target", path) }, why: "File exists"},
		{name: "a link to a file", make: func(path string) error {
			return errors.Join(os.WriteFile(path+"-target", nil, 0o600), os.Symlink(path+"-target", path))
		}, why: "File exists"},
		{name: "a folder", make: func(path string) error { return os.Mkdir(path, 0o755) }, why: "File exists"},
		{name: "no folder", make: func(path string) error { return os.Remove(filepath.Dir(path)) }, why: "No such file or directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source, path := filepath.Join(root, "source.json"), filepath.Join(root, "folder", "summary.json")
			if err := errors.Join(os.WriteFile(source, []byte("{}\n"), 0o600), os.Mkdir(filepath.Dir(path), 0o755), tc.make(path)); err != nil {
				t.Fatal(err)
			}
			before := folderTree(t, root)
			cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\numask 077\n"+function+`remote_alpha_save_summary "$@"`, "bash", source, path)
			cmd.Dir = root
			output, err := cmd.CombinedOutput()
			if tc.why == "" {
				if err != nil || len(output) != 0 {
					t.Fatalf("the step ended with %v and said %q", err, output)
				}
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := mustRead(t, path); got != "{}\n" || info.Mode() != 0o644 {
					t.Errorf("the summary is %q with mode %v, want {} with mode 0644", got, info.Mode())
				}
				return
			}
			if want := saveSummaryRefusal(path, tc.why); err == nil || string(output) != want {
				t.Errorf("the step ended with %v and said %q, want a failure that says %q", err, output, want)
			}
			if after := folderTree(t, root); after != before {
				t.Errorf("the step changed files, from\n%sto\n%s", before, after)
			}
		})
	}
}

// Whoever opens the file while others can write it can change the summary later.
func TestRemoteAlphaSummaryIsRootsAloneUntilItIsWhole(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	source, path := filepath.Join(root, "source.json"), filepath.Join(root, "summary.json")
	if err := os.WriteFile(source, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	serviceFilePython(t, bin, `import os, stat, sys
def fchmod(fd, mode, real=os.fchmod):
    print(f"{stat.S_IMODE(os.fstat(fd).st_mode):04o} {mode:04o}")
    real(fd, mode)
os.fchmod = fchmod
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
	cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\numask 000\n"+summaryStep(t, "scripts/internal/remote_alpha_harden_ags_service.sh", "remote_alpha_save_summary")+`remote_alpha_save_summary "$@"`, "bash", source, path)
	cmd.Dir = root
	cmd.Env = envWithPath(bin)
	if output, err := cmd.CombinedOutput(); err != nil || string(output) != "0600 0644\n" {
		t.Errorf("the step ended with %v and gave the summary the modes %q, want 0600 and then 0644", err, output)
	}
}

// The plan says what an apply may do, and the backup is what root puts back.
func TestRemoteAlphaVaultMigrationMakesNothingThatOthersCanWrite(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	root := t.TempDir()
	plan, summary, backups := filepath.Join(root, "plan", "plan.json"), filepath.Join(root, "summary", "summary.json"), filepath.Join(root, "backups")
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(f.fakeBin, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+f.mutations), fmt.Sprintf(
		"umask 000\nremote_alpha_migrate_vault_service_user_main --apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
		summary, plan, backups, f.ESConfigPath, f.HealthEnvPath))
	if err != nil {
		t.Fatalf("the migration failed: %v\n%s", err, output)
	}
	made := 0
	for _, folder := range []string{root, f.ServiceDropInDir} {
		if err := filepath.Walk(folder, func(path string, info os.FileInfo, err error) error {
			if err == nil && path != root {
				if made++; info.Mode().Perm()&0o022 != 0 {
					t.Errorf("others can write to %s, which has mode %v", path, info.Mode())
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{plan, summary, backups} {
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
	if made < 8 {
		t.Errorf("the migration made %d files and folders, which is too few for this test", made)
	}
}

// The drop-in is not there when a first run starts.
func TestRemoteAlphaSummaryPathOfTheDropinFailsAndKeepsIt(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		t.Run(helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			output, err := h.main(t, "REMOTE_ALPHA_SUMMARY_PATH="+h.dropin)
			if want := saveSummaryRefusal(h.dropin, "File exists"); err == nil || output != want {
				t.Errorf("the helper ended with %v and said %q, want a failure that says %q", err, output, want)
			}
			h.requireSystemctl(t, h.restarted()...)
			if got := mustRead(t, h.dropin); got != helper.dropin {
				t.Errorf("the drop-in is %q now, want %q", got, helper.dropin)
			}
			if got := mustRead(t, filepath.Join(filepath.Dir(h.folder), "stdout")); got != "" {
				t.Errorf("the helper names the summary %q, but it has none", got)
			}
		})
	}
	t.Run("vault", func(t *testing.T) {
		f := newVaultMigrationFixture(t)
		f.mustBeReady(t)
		path := f.ServiceDropInPath
		output, err := f.run(t, fmt.Sprintf("--apply --summary-path %q --preflight-path %q --backup-root-dir %q --es-config-path %q --healthcheck-env-path %q",
			path, f.preflight, f.BackupRootDir, f.ESConfigPath, f.HealthEnvPath))
		if want := saveSummaryRefusal(path, "File exists"); err == nil || output != want {
			t.Errorf("the migration ended with %v and said %q, want a failure that says %q", err, output, want)
		}
		if got, want := mustRead(t, path), "[Service]\nUser=vault\nGroup=vault\nUMask=0027\n"; got != want {
			t.Errorf("the drop-in is %q now, want %q", got, want)
		}
	})
}

// A disk that is full can cut the summary off.
func TestRemoteAlphaSummaryThatIsNotWholeIsNotSaved(t *testing.T) {
	for _, helper := range serviceDropinHelpers {
		t.Run(helper.service, func(t *testing.T) {
			h := newServiceDropinHost(t, helper)
			path := filepath.Join(filepath.Dir(h.folder), "summary.json")
			if output, err := h.main(t); err != nil || mustRead(t, path) != "the summary\n" {
				t.Fatalf("the helper ended with %v and saved %q:\n%s", err, mustRead(t, path), output)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			output, err := h.main(t, "SERVICE_DROPIN_TEST_FAIL_SUMMARY=yes")
			if err == nil {
				t.Errorf("the helper went on:\n%s", output)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Errorf("the summary is there: %v", err)
			}
		})
	}
}

// An apply first writes its plan, and then its summary.
func TestRemoteAlphaVaultMigrationKeepsItsPlanAndItsSummaryApart(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	path := filepath.Join(t.TempDir(), "summary.json")
	output, err := f.run(t, fmt.Sprintf("--apply --summary-path %[1]q --preflight-path %[1]q --backup-root-dir %[2]q --es-config-path %[3]q --healthcheck-env-path %[4]q",
		path, f.BackupRootDir, f.ESConfigPath, f.HealthEnvPath))
	if want := "--summary-path and --preflight-path both name " + path + "; give each a file of its own\n"; err == nil || output != want {
		t.Errorf("the migration ended with %v and said %q, want a failure that says %q", err, output, want)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the migration made %s: %v", path, err)
	}
	if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
		t.Errorf("systemctl was called with %q", calls)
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
