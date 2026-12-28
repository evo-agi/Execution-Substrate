package scripts_test

// Tests for the paths that the Vault service-user migration gets: one can lead
// to a place where the migration makes, needs or keeps something else. It has to
// say so while Vault is still as it was.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func vaultPathInTheWay(option, place, name, path string) string {
	return option + " " + place + " is in the way of " + name + " " + path + "; nothing was changed; give another " + option + "\n"
}

func vaultPlanStays(path string) string {
	return path + " is a plan and not the summary of an earlier apply, so it stays and nothing was changed; give another --summary-path\n"
}

// refusesRun runs the migration in folder and checks that it says want, does
// nothing to Vault, and leaves every file of the fixture and in the folders in
// kept as it was.
func (f vaultMigrationFixture) refusesRun(t *testing.T, folder, args, want string, env []string, kept ...string) {
	t.Helper()
	trees := func() string {
		var all strings.Builder
		for _, path := range append(kept, filepath.Dir(f.preflight)) {
			all.WriteString(folderTree(t, path))
		}
		return all.String()
	}
	before := trees()
	output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(f.fakeBin, append(env, "REMOTE_ALPHA_TEST_MUTATION_LOG_PATH="+f.mutations)...), fmt.Sprintf(
		"cd %q\nremote_alpha_migrate_vault_service_user_main %s --es-config-path %q --healthcheck-env-path %q", folder, args, f.ESConfigPath, f.HealthEnvPath))
	if err == nil || string(output) != want {
		t.Errorf("the migration ended with %v and said %q, want a failure that says %q", err, output, want)
	}
	if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
		t.Errorf("systemctl was called with %q", calls)
	}
	if after := trees(); after != before {
		t.Errorf("the migration changed files, from\n%sto\n%s", before, after)
	}
}

func (f vaultMigrationFixture) refusesPaths(t *testing.T, folder, summary, plan, backups, want string, kept ...string) {
	t.Helper()
	f.refusesRun(t, folder, vaultApplyArgs(summary, plan, backups), want, nil, kept...)
}

func vaultApplyArgs(summary, plan, backups string) string {
	return fmt.Sprintf("--apply --summary-path %q --preflight-path %q --backup-root-dir %q", summary, plan, backups)
}

// applies runs an apply that has to pass, and gives its summary.
func (f vaultMigrationFixture) applies(t *testing.T, summary, plan, backups string) map[string]any {
	t.Helper()
	output, err := f.run(t, fmt.Sprintf("%s --es-config-path %q --healthcheck-env-path %q", vaultApplyArgs(summary, plan, backups), f.ESConfigPath, f.HealthEnvPath))
	if err != nil {
		t.Fatalf("the migration failed: %v\n%s", err, output)
	}
	return readJSONFile(t, summary)
}

// An apply removes the summary of an earlier run, which a plan looks like, then
// makes a plan when there is none, and saves its summary last. Two paths can
// lead to one file however they are written.
func TestRemoteAlphaVaultMigrationKeepsItsPlanAndItsSummaryApart(t *testing.T) {
	link := func(target, name string) func(string) error {
		return func(folder string) error { return os.Symlink(target, filepath.Join(folder, name)) }
	}
	for _, tc := range []struct {
		name, summary, plan string
		make                func(folder string) error
		// linked says that a folder on the way is a link, which the migration
		// follows for no file that it makes.
		linked bool
		// there says that a plan has to be there: without one, the migration stops
		// at the path of the plan before it looks for the summary's place.
		there bool
	}{
		{name: "one text", summary: "%s/plan.json", plan: "%s/plan.json"},
		{name: "a doubled slash", summary: "%s//plan.json", plan: "%s/plan.json"},
		{name: "a dot", summary: "%s/./plan.json", plan: "%s/plan.json"},
		{name: "a relative path", summary: "plan.json", plan: "%s/plan.json"},
		{name: "a relative path of the plan", summary: "%s/plan.json", plan: "plan.json"},
		{name: "a slash at the end", summary: "%s/plan.json", plan: "%s/plan.json/"},
		{name: "two slashes at the end", summary: "%s/plan.json", plan: "%s/plan.json//"},
		{name: "a dot at the end", summary: "%s/plan.json", plan: "%s/plan.json/.", there: true},
		{name: "a folder that is not there", summary: "%s/plan.json", plan: "%s/missing/../plan.json", there: true},
		{name: "a path that is too long for the system", summary: "%s/plan.json", plan: "%s" + strings.Repeat("/.", 2100) + "/plan.json", there: true},
		{name: "a link to the summary's folder", summary: "%s/link/plan.json", plan: "%s/plan.json", linked: true, make: link(".", "link")},
		{name: "a link to the plan's folder", summary: "%s/plan.json", plan: "%s/link/plan.json", linked: true, make: link(".", "link")},
		{name: "a link to the plan", summary: "%s/plan.json", plan: "%s/latest.json", make: link("plan.json", "latest.json")},
		{name: "a link to the plan with a slash at the end", summary: "%s/plan.json", plan: "%s/latest.json/", make: link("plan.json", "latest.json")},
		{name: "a link at the summary's path", summary: "%s/latest.json", plan: "%s/plan.json", there: true, make: link("plan.json", "latest.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			folder := t.TempDir()
			if tc.make != nil {
				if err := tc.make(folder); err != nil {
					t.Fatal(err)
				}
			}
			summary, plan := strings.ReplaceAll(tc.summary, "%s", folder), strings.ReplaceAll(tc.plan, "%s", folder)
			// Without a plan, the migration would make one there.
			if tc.linked {
				link := filepath.Join(folder, "link")
				// Linux and macOS give different reasons.
				_, reason := os.OpenFile(link, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
				var errno syscall.Errno
				if !errors.As(reason, &errno) {
					t.Fatalf("opening the link as a folder ended with %v, want an error of the system", reason)
				}
				text := strings.ToUpper(errno.Error()[:1]) + errno.Error()[1:]
				f.refusesPaths(t, folder, summary, plan, f.BackupRootDir, "remote alpha output folder: "+link+" is not a directory or is a symbolic link ("+text+")\n", folder)
			} else if !tc.there {
				// The migration writes the plan's path without a slash at its end.
				f.refusesPaths(t, folder, summary, plan, f.BackupRootDir, vaultPathInTheWay("--summary-path", summary, "--preflight-path", strings.TrimRight(plan, "/")), folder)
			}
			reviewed := mustRead(t, f.preflight)
			if err := os.Rename(f.preflight, filepath.Join(folder, "plan.json")); err != nil {
				t.Fatal(err)
			}
			f.refusesPaths(t, folder, summary, plan, f.BackupRootDir, vaultPlanStays(summary), folder)
			if got := mustRead(t, filepath.Join(folder, "plan.json")); got != reviewed {
				t.Errorf("the plan is %q now, want %q", got, reviewed)
			}
		})
	}
	// A file can have two names without any link, and a plan can be another one
	// than --preflight-path names.
	for _, name := range []string{"another name of the plan's file", "another plan"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			folder := t.TempDir()
			summary, reviewed := filepath.Join(folder, "summary.json"), mustRead(t, f.preflight)
			err := os.Link(f.preflight, summary)
			if err == nil && name == "another plan" {
				err = os.Remove(f.preflight)
			}
			if err != nil {
				t.Fatal(err)
			}
			f.refusesPaths(t, folder, summary, f.preflight, f.BackupRootDir, vaultPlanStays(summary), folder)
			if got := mustRead(t, summary); got != reviewed {
				t.Errorf("the plan is %q now, want %q", got, reviewed)
			}
		})
	}
}

// The next apply makes a new summary, and the plan's path may end in a slash.
func TestRemoteAlphaVaultMigrationRemovesTheSummaryOfAnEarlierApply(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	reviewed := mustRead(t, f.preflight)
	for _, run := range []string{"first", "second"} {
		backup := nestedMap(t, f.applies(t, f.summary, f.preflight+"/", f.BackupRootDir), "backup")
		if got := mustRead(t, fmt.Sprint(backup["preflight_copy_path"])); got != reviewed {
			t.Errorf("the %s apply went by the plan %q, want %q", run, got, reviewed)
		}
	}
}

// Check-only's summary is the plan, and both paths have the same default.
func TestRemoteAlphaVaultMigrationCheckOnlyWritesItsPlanAsItsSummary(t *testing.T) {
	f := newVaultMigrationFixture(t)
	for _, run := range []string{"first", "second"} {
		output, err := f.run(t, fmt.Sprintf("--check-only --summary-path %[1]q --preflight-path %[1]q --es-config-path %[2]q --healthcheck-env-path %[3]q",
			f.preflight, f.ESConfigPath, f.HealthEnvPath))
		if err != nil || output != f.preflight+"\n" {
			t.Errorf("the %s check ended with %v and said %q, want the path of its plan", run, err, output)
		}
		if ready := nestedMap(t, readJSONFile(t, f.preflight), "plan")["apply_ready"]; ready != true {
			t.Errorf("the plan of the %s check has apply_ready %v, want true", run, ready)
		}
	}
}

// What the migration makes on its way to the summary is not there yet when a
// first run starts, so only the last step would find the summary's place taken.
func TestRemoteAlphaVaultMigrationRefusesASummaryPathThatItNeedsItself(t *testing.T) {
	inTheWay := func(f vaultMigrationFixture, summary string) string {
		return vaultPathInTheWay("--summary-path", summary, "the drop-in", f.ServiceDropInPath)
	}
	// The migration has made a folder there by then, for its plan or its backups.
	isMade := func(_ vaultMigrationFixture, summary string) string {
		return "cannot make a file at " + summary + ": File exists; nothing was changed; give another --summary-path\n"
	}
	for _, tc := range []struct {
		name string
		// paths gives the summary, the plan and the folder for the backups.
		paths func(f vaultMigrationFixture, folder string) (string, string, string)
		want  func(f vaultMigrationFixture, summary string) string
		// noStorage says that Vault's storage is not there yet.
		noStorage bool
	}{
		{name: "the drop-in", want: inTheWay, paths: func(f vaultMigrationFixture, _ string) (string, string, string) {
			return f.ServiceDropInPath, f.preflight, f.BackupRootDir
		}},
		{name: "the drop-in in other words", want: inTheWay, paths: func(f vaultMigrationFixture, _ string) (string, string, string) {
			return f.ServiceDropInDir + "/.//10-account.conf", f.preflight, f.BackupRootDir
		}},
		{name: "the drop-in's folder", want: inTheWay, paths: func(f vaultMigrationFixture, _ string) (string, string, string) {
			return f.ServiceDropInDir, f.preflight, f.BackupRootDir
		}},
		{name: "the backups' folder", want: isMade, paths: func(f vaultMigrationFixture, folder string) (string, string, string) {
			return folder + "/backups", f.preflight, folder + "/./backups"
		}},
		{name: "a folder above the backups", want: isMade, paths: func(f vaultMigrationFixture, folder string) (string, string, string) {
			return folder + "/all", f.preflight, folder + "/all/backups"
		}},
		{name: "a folder above the plan", want: isMade, paths: func(f vaultMigrationFixture, folder string) (string, string, string) {
			return folder + "/all", folder + "/all/plan.json", f.BackupRootDir
		}},
		{name: "Vault's storage", noStorage: true, paths: func(f vaultMigrationFixture, _ string) (string, string, string) {
			return f.StorageDir, f.preflight, f.BackupRootDir
		}, want: func(f vaultMigrationFixture, summary string) string {
			return vaultPathInTheWay("--summary-path", summary, "Vault's path", f.StorageDir)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			if tc.noStorage {
				if err := os.RemoveAll(f.StorageDir); err != nil {
					t.Fatal(err)
				}
			}
			f.mustBeReady(t)
			folder := t.TempDir()
			summary, plan, backups := tc.paths(f, folder)
			// The migration makes the summary's folder before it looks.
			if err := os.MkdirAll(filepath.Dir(summary), 0o755); err != nil {
				t.Fatal(err)
			}
			f.refusesPaths(t, folder, summary, plan, backups, tc.want(f, summary))
		})
	}
}

// A run that is refused, or that only checks, saves a summary too, and systemd
// would load it as Vault's drop-in.
func TestRemoteAlphaVaultMigrationNeverSavesASummaryAsTheDropin(t *testing.T) {
	const plan = `{"schema_version": "execution-substrate.remote-alpha.vault-service-user-migration-summary.v1", "mode": {"name": "check_only"}}`
	notReady := func(plan map[string]any) { plan["plan"].(map[string]any)["apply_ready"] = false }
	for _, tc := range []struct {
		name string
		// text is the plan, and edit changes the one that the migration made.
		text  string
		edit  func(plan map[string]any)
		env   []string
		check bool
		// elsewhere says that the plan has another drop-in than this run's options.
		elsewhere bool
	}{
		{name: "a plan that is not ready", edit: notReady},
		{name: "a plan that nobody can read", text: "no plan"},
		{name: "a plan without a drop-in", text: plan},
		{name: "a unit that is bound to Vault", env: []string{"REMOTE_ALPHA_TEST_VAULT_BOUND_BY=app.service"}},
		{name: "another drop-in in the plan", edit: func(map[string]any) {}, elsewhere: true},
		{name: "another drop-in in a plan that is not ready", edit: notReady, elsewhere: true},
		{name: "check-only", check: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			dropin := f.ServiceDropInPath
			if tc.elsewhere {
				dropin = filepath.Join(t.TempDir(), "elsewhere", "10-account.conf")
			}
			if tc.edit != nil {
				edited := readJSONFile(t, f.preflight)
				tc.edit(edited)
				edited["service"].(map[string]any)["service_dropin_path"] = dropin
				writeJSONFile(t, f.preflight, edited)
			}
			if tc.text != "" {
				if err := os.WriteFile(f.preflight, []byte(tc.text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Dir(dropin), 0o755); err != nil {
				t.Fatal(err)
			}
			args := vaultApplyArgs(dropin, f.preflight, f.BackupRootDir)
			if tc.check {
				args = fmt.Sprintf("--check-only --summary-path %q", dropin)
			}
			f.refusesRun(t, "/", args, vaultPathInTheWay("--summary-path", dropin, "the drop-in", dropin), tc.env, filepath.Dir(dropin))
		})
	}
}

// The folder new is not there yet, so nothing can tell where the path leads once
// the migration has made it.
func TestRemoteAlphaVaultMigrationRefusesADropinPathThatCanChange(t *testing.T) {
	for _, tc := range []struct{ name, args string }{
		{"an apply", "--apply --service-dropin-path %[1]q --summary-path %[2]q --preflight-path %[3]q --backup-root-dir %[4]q"},
		{"an apply with a new plan", "--apply --service-dropin-path %[1]q --summary-path %[2]q --preflight-path %[2]q.new --backup-root-dir %[4]q"},
		{"an apply with such a plan", "--apply --summary-path %[2]q --preflight-path %[3]q --backup-root-dir %[4]q"},
		{"check-only", "--check-only --service-dropin-path %[1]q --summary-path %[2]q"},
		{"check-only with such a folder", "--check-only --service-dropin-dir %[5]q --summary-path %[2]q"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			folder := t.TempDir()
			dropin := folder + "/new/../10-account.conf"
			if strings.Contains(tc.name, "such a plan") {
				plan := readJSONFile(t, f.preflight)
				plan["service"].(map[string]any)["service_dropin_path"] = dropin
				writeJSONFile(t, f.preflight, plan)
			}
			// One more path than a row names would show in its text.
			args := fmt.Sprintf(tc.args+"%.0[1]s%.0[2]s%.0[3]s%.0[4]s%.0[5]s", dropin, folder+"/10-account.conf", f.preflight, f.BackupRootDir, folder+"/new/..")
			f.refusesRun(t, "/", args, "the drop-in "+dropin+" must be an absolute path without '..'; nothing was changed; run check-only with another --service-dropin-path\n", nil, folder)
		})
	}
}

func TestRemoteAlphaVaultMigrationTakesADropinPathWithASlashAtTheEnd(t *testing.T) {
	f := newVaultMigrationFixture(t)
	output, err := f.run(t, fmt.Sprintf("%s --service-dropin-path %q --es-config-path %q --healthcheck-env-path %q",
		vaultApplyArgs(f.summary, f.preflight, f.BackupRootDir), f.ServiceDropInDir+"//10-account.conf/", f.ESConfigPath, f.HealthEnvPath))
	if err != nil {
		t.Fatalf("the migration failed: %v\n%s", err, output)
	}
	requireFolderHolds(t, f.ServiceDropInDir, "10-account.conf")
	if got := nestedMap(t, readJSONFile(t, f.summary), "service")["service_dropin_path"]; got != f.ServiceDropInPath {
		t.Errorf("the summary names the drop-in %v, want %s", got, f.ServiceDropInPath)
	}
}

// The drop-in would take the place of a plan there, and the backup would hold the
// plan as the drop-in from before.
func TestRemoteAlphaVaultMigrationRefusesAPlanInTheWayOfTheDropin(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(f vaultMigrationFixture) string
		// folder says that the path is the drop-in's folder.
		folder bool
	}{
		{name: "the drop-in", path: func(f vaultMigrationFixture) string { return f.ServiceDropInPath }},
		{name: "the drop-in in other words", path: func(f vaultMigrationFixture) string { return f.ServiceDropInDir + "/.//10-account.conf" }},
		{name: "the drop-in with a slash at the end", path: func(f vaultMigrationFixture) string { return f.ServiceDropInPath + "/" }},
		{name: "the drop-in's folder", folder: true, path: func(f vaultMigrationFixture) string { return f.ServiceDropInDir }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			ready, plan := mustRead(t, f.preflight), tc.path(f)
			// The migration makes the plan's folder before it looks.
			if err := os.MkdirAll(filepath.Dir(filepath.Clean(plan)), 0o755); err != nil {
				t.Fatal(err)
			}
			// pathlib writes the plan's path in its shortest form.
			want := vaultPathInTheWay("--preflight-path", filepath.Clean(plan), "the drop-in", f.ServiceDropInPath)
			f.refusesPaths(t, "/", f.summary, plan, f.BackupRootDir, want)
			if err := os.Rename(f.preflight, filepath.Clean(plan)); err != nil {
				t.Fatal(err)
			}
			if !tc.folder {
				f.refusesPaths(t, "/", f.summary, plan, f.BackupRootDir, want)
				return
			}
			// Nothing at all can make the drop-in then, so check-only says it too.
			f.refuses(t, ready, "unit_files", vaultDropinPlaceRefusal(f.ServiceDropInDir, "folder", f.ServiceDropInPath))
			if got := mustRead(t, plan); got != ready {
				t.Errorf("the plan is %q now, want %q", got, ready)
			}
		})
	}
	// A new plan would go wherever such a link leads.
	t.Run("a link to nothing", func(t *testing.T) {
		t.Parallel()
		f := newVaultMigrationFixture(t)
		f.mustBeReady(t)
		folder := t.TempDir()
		plan := filepath.Join(folder, "latest.json")
		if err := os.Symlink("plan.json", plan); err != nil {
			t.Fatal(err)
		}
		f.refusesPaths(t, folder, f.summary, plan, f.BackupRootDir, "cannot make a file at "+plan+": File exists; nothing was changed; give another --preflight-path\n", folder)
	})
	t.Run("Vault's storage", func(t *testing.T) {
		t.Parallel()
		f := newVaultMigrationFixture(t)
		if err := os.RemoveAll(f.StorageDir); err != nil {
			t.Fatal(err)
		}
		f.refusesPaths(t, "/", f.summary, f.StorageDir, f.BackupRootDir, vaultPathInTheWay("--preflight-path", f.StorageDir, "Vault's path", f.StorageDir))
	})
}

func vaultDropinPlaceRefusal(place, kind, dropin string) string {
	return place + " is no " + kind + ", so it is in the way of the drop-in " + dropin + "; move it away, and run this tool again without a path there"
}

// The migration makes the folders of its paths before it looks, so a path below
// the drop-in leaves a folder in the drop-in's place.
func TestRemoteAlphaVaultMigrationRefusesAFolderInThePlaceOfTheDropin(t *testing.T) {
	for _, tc := range []struct {
		name string
		// paths gives the summary, the plan and the folder for the backups.
		paths func(f vaultMigrationFixture) (string, string, string)
	}{
		{"a summary below the drop-in", func(f vaultMigrationFixture) (string, string, string) {
			return f.ServiceDropInPath + "/summary.json", f.preflight, f.BackupRootDir
		}},
		{"a plan below the drop-in", func(f vaultMigrationFixture) (string, string, string) {
			return f.summary, f.ServiceDropInPath + "/plan.json", f.BackupRootDir
		}},
		{"the backups at the drop-in", func(f vaultMigrationFixture) (string, string, string) {
			return f.summary, f.preflight, f.ServiceDropInPath
		}},
		{"the backups below the drop-in", func(f vaultMigrationFixture) (string, string, string) {
			return f.summary, f.preflight, f.ServiceDropInPath + "/backups"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			ready := mustRead(t, f.preflight)
			summary, plan, backups := tc.paths(f)
			output, err := f.run(t, fmt.Sprintf("%s --es-config-path %q --healthcheck-env-path %q", vaultApplyArgs(summary, plan, backups), f.ESConfigPath, f.HealthEnvPath))
			refusal := vaultDropinPlaceRefusal(f.ServiceDropInPath, "file", f.ServiceDropInPath)
			want := refusal + "; nothing was changed"
			if plan != f.preflight {
				want = "preflight checks were rerun and are not ready for apply; do what the blockers in " + plan + " say, then run check-only again"
				if blockers := fmt.Sprint(readJSONFile(t, plan)["blockers"]); !strings.Contains(blockers, refusal) {
					t.Errorf("the plan has the blockers %s, want one that says %q", blockers, refusal)
				}
			}
			saved := readJSONFile(t, summary)
			result := nestedMap(t, saved, "result")
			if err == nil || result["status"] != "preflight_blocked" || result["summary"] != want || saved["apply_performed"] != false {
				t.Errorf("the migration ended with %v and %v; want a refusal that says %q\n%s", err, result, want, output)
			}
			if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
				t.Errorf("systemctl was called with %q", calls)
			}
			// Nothing but the summary, the plan and the backups' empty folder.
			for path := range map[string]bool{backups: true, f.BackupRootDir: true} {
				if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 && path != filepath.Dir(summary) {
					t.Errorf("%s holds %v, %v; want nothing", path, entries, err)
				}
			}
			// After what it says, the migration passes.
			if err := os.RemoveAll(f.ServiceDropInPath); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(os.WriteFile(f.preflight, []byte(ready), 0o600), os.RemoveAll(f.summary)); err != nil {
				t.Fatal(err)
			}
			f.applies(t, f.summary, f.preflight, f.BackupRootDir)
		})
	}
}

// vaultPythonFirst puts code before the program that each python3 of the
// migration runs.
func (f vaultMigrationFixture) vaultPythonFirst(t *testing.T, code string) {
	t.Helper()
	serviceFilePython(t, f.fakeBin, "import errno, os, signal, sys\n"+code+`
sys.argv = sys.argv[1:]
exec(compile(sys.stdin.read(), "<program>", "exec"), {"__name__": "__main__"})
`)
}

// A signal that ends the migration leaves no file at the summary's path, which
// the next run would refuse as a file of somebody else's.
func TestRemoteAlphaVaultMigrationLeavesNoFileWhereItLooked(t *testing.T) {
	for _, name := range []string{"SIGHUP", "SIGINT", "SIGTERM"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			f.vaultPythonFirst(t, `
signal.signal(signal.SIGINT, signal.SIG_DFL)
def opened(path, *rest, real=os.open, **names):
    fd = real(path, *rest, **names)
    if path == os.environ["VAULT_TEST_SUMMARY"]:
        os.kill(os.getpid(), signal.`+name+`)
    return fd
os.open = opened
`)
			output, err := f.run(t, fmt.Sprintf("%s --es-config-path %q --healthcheck-env-path %q", vaultApplyArgs(f.summary, f.preflight, f.BackupRootDir), f.ESConfigPath, f.HealthEnvPath), "VAULT_TEST_SUMMARY="+f.summary)
			if want := "vault service-user migration helper did not produce a summary artifact\n"; err == nil || !strings.HasSuffix(output, want) {
				t.Errorf("the migration ended with %v and said %q, want a failure that says %q", err, output, want)
			}
			if _, err := os.Lstat(f.summary); !os.IsNotExist(err) {
				t.Errorf("there is a file at %s: %v", f.summary, err)
			}
			if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
				t.Errorf("systemctl was called with %q", calls)
			}
		})
	}
}

// Some folders take new files and give none back, such as one with chattr +a.
func TestRemoteAlphaVaultMigrationNamesAFileThatItCannotRemove(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	f.vaultPythonFirst(t, `
def unlinked(path, *rest, real=os.unlink, **names):
    if path == os.environ["VAULT_TEST_SUMMARY"]:
        raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
    return real(path, *rest, **names)
os.unlink = unlinked
`)
	output, err := f.run(t, fmt.Sprintf("%s --es-config-path %q --healthcheck-env-path %q", vaultApplyArgs(f.summary, f.preflight, f.BackupRootDir), f.ESConfigPath, f.HealthEnvPath), "VAULT_TEST_SUMMARY="+f.summary)
	if want := "this run made an empty file at " + f.summary + " and cannot remove it again: Operation not permitted; nothing was changed; give another --summary-path\n"; err == nil || output != want {
		t.Errorf("the migration ended with %v and said %q, want a failure that says %q", err, output, want)
	}
	if got := mustRead(t, f.summary); got != "" {
		t.Errorf("the file holds %q, want nothing", got)
	}
	if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
		t.Errorf("systemctl was called with %q", calls)
	}
}

// The scan of a finished summary takes -b.reviewed.json for a token of Vault's.
// With the path of the backups, only the scan at the end of an apply would see it.
func TestRemoteAlphaVaultMigrationRefusesAPathThatItsSummaryCannotHold(t *testing.T) {
	for _, tc := range []struct {
		name, option string
		paths        func(f vaultMigrationFixture, folder string) (string, string)
	}{
		{"the plan's name", "--preflight-path", func(f vaultMigrationFixture, folder string) (string, string) {
			return folder + "/vault-plan-b.reviewed.json", f.BackupRootDir
		}},
		{"the plan's folder", "--preflight-path", func(f vaultMigrationFixture, folder string) (string, string) {
			return folder + "/s.example-company.com/plan.json", f.BackupRootDir
		}},
		{"the backups' folder", "--backup-root-dir", func(f vaultMigrationFixture, folder string) (string, string) {
			return f.preflight, folder + "/s.example-company.com"
		}},
		{"a text that says too much", "--backup-root-dir", func(f vaultMigrationFixture, folder string) (string, string) {
			return f.preflight, folder + "/Governed Execution Proof"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			folder := t.TempDir()
			plan, backups := tc.paths(f, folder)
			want := "the path given with " + tc.option + " has a part that a summary must not hold, such as one that looks like a token; nothing was changed; give another " + tc.option + "\n"
			f.refusesPaths(t, folder, f.summary, plan, backups, want, folder)
			if tc.option == "--preflight-path" {
				f.refusesRun(t, folder, fmt.Sprintf("--check-only --summary-path %q --preflight-path %q", f.preflight, plan), want, nil, folder)
			}
		})
	}
}

// Other such texts show only after Vault has changed: here the address in Vault's
// config, which only the check after the restart names.
func TestRemoteAlphaVaultMigrationSavesItsSummaryWithoutWhatItMustNotHold(t *testing.T) {
	const host = "vault-b.internal.example.com"
	f := newVaultMigrationFixture(t)
	f.editVaultConfig(t, func(config map[string]any) { config["api_addr"] = "https://" + host + ":8200" })
	f.mustBeReady(t)
	summary, output, err := f.apply(t)
	if err == nil || output != f.summary+"\n" {
		t.Errorf("the migration ended with %v and said %q, want a failure, because nothing answers there, and the path of the summary", err, output)
	}
	const gap = "left out, because a summary must not hold it"
	checks := nestedMap(t, summary, "post_apply_checks")
	want := map[string]any{"status": "fail", "method": "https_sys_health", "url": gap, "summary": gap}
	if got := nestedMap(t, checks, "vault_health"); !reflect.DeepEqual(got, want) {
		t.Errorf("the check of Vault is %v, want %v", got, want)
	}
	if got := nestedMap(t, checks, "vault_process")["status"]; got != "pass" || summary["apply_performed"] != true {
		t.Errorf("the check of Vault's account says %v and the summary has apply_performed %v, want pass and true", got, summary["apply_performed"])
	}
	if text := mustRead(t, f.summary); strings.Contains(text, host) || strings.Count(text, gap) != 2 {
		t.Errorf("the summary has the address, or more or less than two gaps:\n%s", text)
	}
}

// A plan with a gap is no plan, so check-only saves none.
func TestRemoteAlphaVaultMigrationSavesNoPlanWithAGap(t *testing.T) {
	f := newVaultMigrationFixture(t)
	folder := t.TempDir()
	output, err := f.run(t, fmt.Sprintf("--check-only --summary-path %q --service-dropin-dir %q --es-config-path %q --healthcheck-env-path %q",
		f.preflight, folder+"/s.example-company.com", f.ESConfigPath, f.HealthEnvPath))
	if err == nil || !strings.HasPrefix(output, "summary contains secret-like material matching ") {
		t.Errorf("check-only ended with %v and said %q, want a refusal", err, output)
	}
	if _, err := os.Lstat(f.preflight); !os.IsNotExist(err) {
		t.Errorf("there is a plan: %v", err)
	}
}

// Only an apply's summary gets gaps, and only where it has to.
func TestRemoteAlphaVaultMigrationLeavesOutOnlyWhatASummaryMustNotHold(t *testing.T) {
	const gap = "left out, because a summary must not hold it"
	path := filepath.Join(t.TempDir(), "summary.json")
	write := func(summary map[string]any) {
		t.Helper()
		writeJSONFile(t, path, summary)
	}
	check := func(how string) (string, error) {
		t.Helper()
		output, err := runSourcedVaultServiceUserMigrationHelper(t, os.Environ(), fmt.Sprintf("remote_alpha_migrate_vault_service_user_validate_summary_file %q %s", path, how))
		return string(output), err
	}
	write(map[string]any{
		"kept": "vault", "number": 3, "nothing": nil, "yes": true,
		"list": []any{"kept", "hvs.secretmaterial123456", map[string]any{"deep": "root_token=abcdefgh1234", "kept": "b"}},
		"text": "This is a governed execution proof.",
	})
	before := mustRead(t, path)
	if output, err := check(""); err == nil || !strings.HasPrefix(output, "summary contains secret-like material matching ") || mustRead(t, path) != before {
		t.Errorf("the check ended with %v and said %q, want a refusal that changes nothing", err, output)
	}
	if output, err := check("leave_out"); err != nil || output != "" {
		t.Errorf("the check with gaps ended with %v and said %q", err, output)
	}
	want := map[string]any{
		"kept": "vault", "number": 3.0, "nothing": nil, "yes": true,
		"list": []any{"kept", gap, map[string]any{"deep": gap, "kept": "b"}},
		"text": gap,
	}
	if got := readJSONFile(t, path); !reflect.DeepEqual(got, want) {
		t.Errorf("the summary is %v, want %v", got, want)
	}
	write(map[string]any{"text": "This is a governed execution proof."})
	if output, err := check(""); err == nil || !strings.HasPrefix(output, "summary contains overclaim text matching ") {
		t.Errorf("the check of a claim ended with %v and said %q, want a refusal", err, output)
	}
	// A name in the summary is the tool's own, so one like this means a fault.
	write(map[string]any{"hvs.secretmaterial123456": "x"})
	if output, err := check("leave_out"); err == nil || !strings.HasPrefix(output, "summary contains secret-like material matching ") {
		t.Errorf("the check of a name ended with %v and said %q, want a refusal", err, output)
	}
}

// The backup has files of its own next to its copy of the plan.
func TestRemoteAlphaVaultMigrationBacksUpAPlanOfAnyName(t *testing.T) {
	for _, name := range []string{"dropin.before.conf", "pre-apply-service.json", "snapshot-manifest.json", "rollback-notes.txt"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVaultMigrationFixture(t)
			f.mustBeReady(t)
			reviewed, plan := mustRead(t, f.preflight), filepath.Join(t.TempDir(), name)
			if err := os.Rename(f.preflight, plan); err != nil {
				t.Fatal(err)
			}
			backup := nestedMap(t, f.applies(t, f.summary, plan, f.BackupRootDir), "backup")
			if got := mustRead(t, fmt.Sprint(backup["preflight_copy_path"])); got != reviewed {
				t.Errorf("the backup's plan is %q, want %q", got, reviewed)
			}
			requireFolderHolds(t, fmt.Sprint(backup["path"]), "preflight.json", "pre-apply-service.json", "snapshot-manifest.json", "rollback-notes.txt")
			var manifest map[string]any
			if err := json.Unmarshal([]byte(mustRead(t, fmt.Sprint(backup["snapshot_path"]))), &manifest); err != nil || manifest["paths"] == nil {
				t.Errorf("the backup's list of paths is %v, %v", manifest, err)
			}
		})
	}
}

// An error before the first change is no apply.
func TestRemoteAlphaVaultMigrationThatCannotMakeItsBackupHasNotApplied(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	f.vaultPythonFirst(t, `
def made(path, *rest, real=os.mkdir, **names):
    if "/vault-service-user-migration-" in os.fspath(path):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), os.fspath(path))
    return real(path, *rest, **names)
os.mkdir = made
`)
	summary, output, err := f.apply(t)
	result := nestedMap(t, summary, "result")
	if err == nil || result["status"] != "helper_error" || !strings.Contains(fmt.Sprint(result["summary"]), "No space left on device") || summary["apply_performed"] != false {
		t.Errorf("the migration ended with %v, %v and apply_performed %v; want a helper_error for the full disk and false\n%s", err, result, summary["apply_performed"], output)
	}
	if calls := vaultSystemctlCalls(t, f.mutations); len(calls) != 0 {
		t.Errorf("systemctl was called with %q", calls)
	}
}

// The command of the operator's own check runs last, and here its answer is no
// text.
func TestRemoteAlphaVaultMigrationThatFailsAfterItsChangeHasApplied(t *testing.T) {
	f := newVaultMigrationFixture(t)
	f.mustBeReady(t)
	output, err := f.run(t, fmt.Sprintf("%s --governed-smoke-profile example --governed-smoke-command %q --es-config-path %q --healthcheck-env-path %q",
		vaultApplyArgs(f.summary, f.preflight, f.BackupRootDir), `printf '\377'`, f.ESConfigPath, f.HealthEnvPath))
	summary := readJSONFile(t, f.summary)
	result := nestedMap(t, summary, "result")
	if err == nil || result["status"] != "helper_error" || summary["apply_performed"] != true {
		t.Errorf("the migration ended with %v, %v and apply_performed %v; want a helper_error and true\n%s", err, result, summary["apply_performed"], output)
	}
	if calls := vaultSystemctlCalls(t, f.mutations); !slices.Contains(calls, "restart vault.service") {
		t.Errorf("systemctl was called with %q, want a restart", calls)
	}
}

// Without root, check-only says only that, also on a host without systemd.
func TestRemoteAlphaVaultMigrationAsksSystemdNothingWithoutRoot(t *testing.T) {
	f := newVaultMigrationFixture(t)
	asked := filepath.Join(t.TempDir(), "asked")
	writeExecutable(t, f.fakeBin, "systemctl", fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %q\nexit 1\n", asked))
	writeExecutable(t, f.fakeBin, "sudo", "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n")
	summary := f.checkOnly(t, "REMOTE_ALPHA_TEST_CURRENT_EUID=1000")
	if summary["collection_status"] != "preflight_blocked" {
		t.Errorf("check-only has the status %v, want preflight_blocked", summary["collection_status"])
	}
	if _, err := os.Lstat(asked); !os.IsNotExist(err) {
		t.Errorf("check-only called systemctl with %q", mustRead(t, asked))
	}
}
