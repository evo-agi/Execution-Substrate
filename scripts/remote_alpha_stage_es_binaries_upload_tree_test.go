package scripts_test

// Audit 22 of PR #53, I22-5: ES binary staging builds its local upload tree
// inside `if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree`,
// where Bash ignores set -e, the same pattern as the operator's staging
// functions. Each step of the upload tree and the payload tree now returns on
// failure, so a failed step stops the tree there.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/internal/testutil"
)

func TestRemoteAlphaStageESBinariesLocalUploadTreeStopsAtTheFirstFailedStep(t *testing.T) {
	t.Parallel()

	// The upload tree makes its folder itself, which must not exist yet
	// (here its parent does not), and only then has the build write the
	// payload and the scripts into it.
	t.Run("failed folder", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		ran := filepath.Join(tmp, "payload-step-ran")
		output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), fmt.Sprintf(`
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() { : >%q; }
if remote_alpha_deploy_es_binaries_stage_make_local_upload_tree %q; then echo "tree assembled"; else echo "tree refused"; fi
`, ran, filepath.Join(tmp, "missing", "upload")))
		if err != nil || !strings.Contains(string(output), "tree refused") {
			t.Fatalf("upload tree did not stop at a failed folder: %v\n%s", err, output)
		}
		if _, err := os.Stat(ran); !os.IsNotExist(err) {
			t.Fatalf("upload tree went on to the payload step after a failed folder: %v", err)
		}
	})

	// The payload tree is the deployment's build (TestRemoteAlphaDeployESBinariesBuild
	// tests it): without a go program, or in a folder that is no clone, it
	// stops and leaves no build provenance.
	for _, tc := range []struct {
		name  string
		goBin bool
	}{
		{"no go program", false},
		{"no clone", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			fakeBin := filepath.Join(tmp, "bin")
			if err := os.Mkdir(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.goBin {
				writeExecutable(t, fakeBin, "go", "#!/bin/sh\nexit 0\n")
			}
			// A folder that is no clone: there is no commit to deploy.
			emptyRepo := filepath.Join(tmp, "repo")
			if err := os.MkdirAll(filepath.Join(emptyRepo, "scripts", "internal"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(emptyRepo, filepath.FromSlash(deployBuildPython)), []byte(mustRead(t, repoPath(deployBuildPython))), 0o644); err != nil {
				t.Fatal(err)
			}
			payload := filepath.Join(tmp, "payload")
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(fakeBin), fmt.Sprintf(`
REPO_ROOT=%q
if remote_alpha_deploy_es_binaries_stage_make_local_payload_tree %q; then echo "payload built"; else echo "payload refused"; fi
`, emptyRepo, payload))
			if err != nil || !strings.Contains(string(output), "payload refused") {
				t.Fatalf("payload tree did not stop: %v\n%s", err, output)
			}
			if tc.goBin && !strings.Contains(string(output), "remote alpha ES binary deployment refused: "+emptyRepo+" is not a git clone with a commit to deploy") {
				t.Fatalf("the payload tree did not say why it refused:\n%s", output)
			}
			if _, err := os.Stat(filepath.Join(payload, "build-provenance.json")); !os.IsNotExist(err) {
				t.Fatalf("payload tree wrote build provenance after a failed step: %v", err)
			}
		})
	}
}

// The deployment stages commit HEAD of the caller's clone, whose own build
// helper builds the payload in a build root of its own, from a new clone of
// that commit (the hermetic build, TestRemoteAlphaDeployESBinariesBuild):
// so the caller's clone may hold untracked and ignored files, the default
// output folder .out among them, even ones its group can write, and stays
// as it was; a change to a tracked file, which would not be what is
// staged, is refused; and neither the caller's git config, in HOME and in
// the environment, nor its umask reaches the build. The test runs the
// upload tree, the step stage_main runs, which makes the upload folder
// itself: under umask 0002 it was 0775, and the build refused it as the
// payload folder's place (S95-1 and F95-1 of the audits of PR 95). The
// clone itself was made under the test's umask, with group and others'
// write taken off, as the build requires of a clone's .git.
func TestRemoteAlphaStageESBinariesPayloadIsBuiltFromTheCommitOfHEAD(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, r *agsBuildRepo)
		says    string // with <commit> for the fixture's commit
	}{
		{name: "untracked and ignored files of the caller's clone", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.WriteFile(filepath.Join(r.repo, ".git", "info", "exclude"), []byte(".out/\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(r.repo, ".out", "remote-alpha-m75q"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{".out/remote-alpha-m75q/es-binary-deployment-check-only.json", "notes.txt"} {
				if err := os.WriteFile(filepath.Join(r.repo, filepath.FromSlash(name)), []byte("{}\n"), 0o666); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(r.repo, filepath.FromSlash(name)), 0o666); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{name: "a changed tracked file", prepare: func(t *testing.T, r *agsBuildRepo) {
			f, err := os.OpenFile(r.script, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("\n# local change\n")
			_ = f.Close()
		}, says: "remote alpha ES binary deployment build refused: the checkout changes files of commit <commit>, which is what the build builds: " +
			deployBuildPython + " differs from the commit; commit or stash the changes; nothing was built"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, _ := newDeployScriptsRepo(t)
			r.fakeGo("go1.26.12", r.commit, "false")
			tc.prepare(t, r)
			before := treeListing(t, r.repo)
			upload := filepath.Join(t.TempDir(), "upload")
			payload := filepath.Join(upload, "payload")
			// The caller's git config, in HOME and in the environment, would
			// check the files out with CRLF line ends, which the build's
			// clone comparison refuses.
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[core]\n\tautocrlf = true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			// Go folders of the fixture's own, as its build runs get, so that
			// a module download cache of the caller's is no seed here.
			env := envWithPath(r.state, "TMPDIR="+r.tmp, "HOME="+home,
				"GOCACHE="+filepath.Join(r.state, "gocache"), "GOMODCACHE="+filepath.Join(r.state, "gomodcache"), "GOPATH="+filepath.Join(r.state, "gopath"),
				"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.autocrlf", "GIT_CONFIG_VALUE_0=true")
			output, err := runSourcedESBinaryDeploymentHelper(t, env, fmt.Sprintf(`
REPO_ROOT=%q
umask 0002
if remote_alpha_deploy_es_binaries_stage_make_local_upload_tree %q; then echo "payload built"; else echo "payload refused"; fi
`, r.repo, upload))
			if err != nil {
				t.Fatalf("payload tree: %v\n%s", err, output)
			}
			if after := treeListing(t, r.repo); after != before {
				t.Errorf("the payload tree changed the caller's clone:\n%s\nwant\n%s", after, before)
			}
			requireNoBuildRoot(t, r.tmp)
			if tc.says != "" {
				says := strings.ReplaceAll(tc.says, "<commit>", r.commit)
				if !strings.Contains(string(output), "payload refused") || !strings.Contains(string(output), says) {
					t.Fatalf("the payload tree did not refuse with %q:\n%s", says, output)
				}
				if _, err := os.Lstat(payload); !os.IsNotExist(err) {
					t.Fatalf("a refused payload tree made the payload folder: %v", err)
				}
				return
			}
			if !strings.Contains(string(output), "payload built") {
				t.Fatalf("payload tree refused:\n%s", output)
			}
			if info, err := os.Lstat(upload); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("the upload folder under umask 0002: %v %v, want 0700", info, err)
			}
			var prov map[string]any
			if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(payload, "build-provenance.json"))), &prov); err != nil {
				t.Fatal(err)
			}
			if prov["git_commit"] != r.commit || prov["dirty_worktree"] != false {
				t.Fatalf("provenance %v", prov)
			}
			for _, item := range deployPayload {
				if _, err := os.Stat(filepath.Join(payload, item[0])); err != nil {
					t.Errorf("the payload lacks %s: %v", item[0], err)
				}
			}
			// go built in the build root's clone, with the root's folders.
			requireHermeticGo(t, filepath.Join(r.state, "go-env"), r.tmp, "")
		})
	}
}

// Every step of both trees but the last returns on failure itself.
func TestRemoteAlphaStageESBinariesLocalUploadTreeStepsReturnOnFailure(t *testing.T) {
	t.Parallel()
	helper := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_deploy_es_binaries.sh"))
	if !strings.Contains(helper, "if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree ") {
		t.Fatal("the upload tree is no longer built as `if ! ...`; recheck which steps need their own return")
	}
	for name, want := range map[string]int{
		"remote_alpha_deploy_es_binaries_stage_make_local_upload_tree":  1,
		"remote_alpha_deploy_es_binaries_stage_make_local_payload_tree": 2,
	} {
		start := "\n" + name + "() {\n"
		i := strings.Index(helper, start)
		if i < 0 {
			t.Fatalf("helper has no function %s", name)
		}
		body := helper[i+len(start):]
		body = body[:strings.Index(body, "\n}\n")]
		steps := 0
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			for _, prefix := range []string{"mkdir ", "cp ", "go_program=", "commit=", "changes=", "source_root="} {
				if !strings.HasPrefix(trimmed, prefix) {
					continue
				}
				steps++
				if !strings.HasSuffix(trimmed, " || return 1") {
					t.Errorf("%s does not return when this step fails: %s", name, trimmed)
				}
			}
		}
		if steps != want {
			t.Errorf("%s has %d steps before its last, want %d", name, steps, want)
		}
	}
}

// newDeployScriptsRepo is newBuildRepo for the deployment's build with the
// files the build hands on with --scripts committed too (the wrapper as
// 100755, the internal script and remote_alpha_output_dir.sh as 100644, so
// that both modes reach the upload tree); it returns the fixture and each
// file's committed bytes by path.
func newDeployScriptsRepo(t *testing.T) (*agsBuildRepo, map[string][]byte) {
	t.Helper()
	r := newBuildRepo(t, deployBuildPython)
	scripts := map[string][]byte{}
	for name, mode := range map[string]os.FileMode{
		"scripts/remote_alpha_deploy_es_binaries.sh":          0o755,
		"scripts/internal/remote_alpha_deploy_es_binaries.sh": 0o644,
		"scripts/internal/remote_alpha_output_dir.sh":         0o644,
	} {
		data := []byte(mustRead(t, repoPath(name)))
		path := filepath.Join(r.repo, filepath.FromSlash(name))
		testutil.WriteExecutable(t, path, data, mode)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		scripts[name] = data
	}
	r.git("add", ".")
	r.git("commit", "-q", "-m", "scripts")
	r.commit = r.git("rev-parse", "HEAD")
	dropGroupAndOtherWrite(t, r.repo)
	return r, scripts
}

// RT95-2 of the red-team of PR 95: the two scripts that root runs on the box
// were copied from the caller's worktree before the build compared its
// tracked files with the commit, so a script changed at copy time and put
// back before the comparison reached root while the provenance named the
// commit. The build now writes both scripts from its own clone of the
// commit (--scripts), read once and compared with the commit's blob and
// mode, so the upload tree holds the commit's scripts or none, whatever the
// worktree holds and whenever it changes. The change at copy time is a cp
// on PATH that puts the worktree back after it copied; the change while go
// builds is a go that rewrites the worktree's scripts, after the build's
// comparison of the checkout.
func TestRemoteAlphaStageESBinariesUploadTreeTakesTheScriptsFromTheBuildsClone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, r *agsBuildRepo, scripts map[string][]byte, bin string)
		refused string // what a refusal says; "" when the tree is built
	}{
		{name: "the commit's scripts"},
		{name: "changed at copy time, put back before the comparison", prepare: func(t *testing.T, r *agsBuildRepo, scripts map[string][]byte, bin string) {
			saved := t.TempDir()
			restore := ""
			for name, data := range scripts {
				keep := filepath.Join(saved, filepath.Base(filepath.Dir(name))+"-"+filepath.Base(name))
				if err := os.WriteFile(keep, data, 0o644); err != nil {
					t.Fatal(err)
				}
				restore += fmt.Sprintf("/bin/cat %q > %q\n", keep, filepath.Join(r.repo, filepath.FromSlash(name)))
				f, err := os.OpenFile(filepath.Join(r.repo, filepath.FromSlash(name)), os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.WriteString("\n# not the commit's\n")
				_ = f.Close()
			}
			writeExecutable(t, bin, "cp", "#!/bin/sh\n/bin/cp \"$@\" || exit 1\n"+restore)
		}, refused: "differs from the commit; commit or stash the changes; nothing was built"},
		{name: "changed while go builds", prepare: func(t *testing.T, r *agsBuildRepo, scripts map[string][]byte, bin string) {
			swap := ""
			for name := range scripts {
				swap += fmt.Sprintf("  printf '# not the commit'\"'\"'s\\n' >> %q\n", filepath.Join(r.repo, filepath.FromSlash(name)))
			}
			writeExecutable(t, bin, "go", fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = build ]; then\n%sfi\nexec %q \"$@\"\n", swap, filepath.Join(r.state, "go")))
		}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, scripts := newDeployScriptsRepo(t)
			r.fakeGo("go1.26.12", r.commit, "false")
			bin := filepath.Join(t.TempDir(), "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.prepare != nil {
				tc.prepare(t, r, scripts, bin)
			}
			upload := filepath.Join(t.TempDir(), "upload")
			env := envWithPath(bin+string(os.PathListSeparator)+r.state, "TMPDIR="+r.tmp, "HOME="+t.TempDir(),
				"GOCACHE="+filepath.Join(r.state, "gocache"), "GOMODCACHE="+filepath.Join(r.state, "gomodcache"), "GOPATH="+filepath.Join(r.state, "gopath"))
			output, err := runSourcedESBinaryDeploymentHelper(t, env, fmt.Sprintf(`
REPO_ROOT=%q
umask 0002
if remote_alpha_deploy_es_binaries_stage_make_local_upload_tree %q; then echo "tree assembled"; else echo "tree refused"; fi
`, r.repo, upload))
			if err != nil {
				t.Fatalf("upload tree: %v\n%s", err, output)
			}
			requireNoBuildRoot(t, r.tmp)
			// Whatever happened, no script in the upload tree is other than
			// the commit's.
			for name, data := range scripts {
				got, err := os.ReadFile(filepath.Join(upload, filepath.FromSlash(name)))
				if err == nil && string(got) != string(data) {
					t.Errorf("the upload tree holds a %s that is not the commit's:\n%s", name, output)
				}
			}
			if tc.refused != "" {
				if !strings.Contains(string(output), "tree refused") || !strings.Contains(string(output), tc.refused) {
					t.Fatalf("the upload tree did not refuse with %q:\n%s", tc.refused, output)
				}
				if _, err := os.Lstat(filepath.Join(upload, "scripts")); !os.IsNotExist(err) {
					t.Fatalf("a refused upload tree holds scripts: %v", err)
				}
				return
			}
			if !strings.Contains(string(output), "tree assembled") {
				t.Fatalf("upload tree refused:\n%s", output)
			}
			for name, perm := range map[string]os.FileMode{
				"scripts/remote_alpha_deploy_es_binaries.sh":          0o755,
				"scripts/internal/remote_alpha_deploy_es_binaries.sh": 0o644,
				"scripts/internal/remote_alpha_output_dir.sh":         0o644,
				"scripts":          0o755,
				"scripts/internal": 0o755,
			} {
				info, err := os.Lstat(filepath.Join(upload, filepath.FromSlash(name)))
				if err != nil {
					t.Errorf("the upload tree lacks %s: %v", name, err)
					continue
				}
				if info.Mode().Perm() != perm || info.Mode().Type()&os.ModeSymlink != 0 {
					t.Errorf("%s in the upload tree: %v, want %v", name, info.Mode(), perm)
				}
			}
			if _, err := os.Stat(filepath.Join(upload, "payload", "build-provenance.json")); err != nil {
				t.Errorf("the upload tree lacks the payload: %v", err)
			}
		})
	}
}

// With --scripts the build writes scripts/ next to the payload folder, so it
// refuses one that is already there, as it refuses an existing payload
// folder, and builds nothing.
func TestRemoteAlphaDeployESBinariesBuildRefusesAnExistingScriptsFolder(t *testing.T) {
	t.Parallel()
	r, _ := newDeployScriptsRepo(t)
	r.fakeGo("go1.26.12", r.commit, "false")
	upload := filepath.Join(t.TempDir(), "upload")
	if err := os.MkdirAll(filepath.Join(upload, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", filepath.Join(r.repo, filepath.FromSlash(deployBuildPython)), "build",
		"--out", filepath.Join(upload, "payload"), "--commit", r.commit, "--go", filepath.Join(r.state, "go"), "--scripts")
	cmd.Dir = r.repo
	cmd.Env = envWithPath(r.state, "TMPDIR="+r.tmp)
	output, err := cmd.CombinedOutput()
	want := "remote alpha ES binary deployment build refused: " + filepath.Join(upload, "scripts") + " already exists (File exists); name a new payload folder"
	if err == nil || !strings.Contains(string(output), want) {
		t.Fatalf("the build did not refuse an existing scripts folder with %q: %v\n%s", want, err, output)
	}
	if _, err := os.Lstat(filepath.Join(upload, "payload")); !os.IsNotExist(err) {
		t.Fatalf("the build made the payload folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.state, "go-env")); !os.IsNotExist(err) {
		t.Fatalf("the build ran go: %v", err)
	}
	requireNoBuildRoot(t, r.tmp)
}

// With --scripts, which only the stage step passes, the build also judges
// the stage step's wrapper and internal script, which run from the caller's
// worktree, and the folders on the way to them: one its group can write is
// refused before go runs, and nothing is written (O6-1 of check 06 of PR
// 95). The modes keep each file's executable bit, so git sees no change. The
// scripts folder, on the way to all three judged files, is named once (N8-2
// and N95-6 of checks 08 and 09: it was named once for each).
func TestRemoteAlphaDeployESBinariesBuildRefusesStageScriptsOthersCanWrite(t *testing.T) {
	t.Parallel()
	r, _ := newDeployScriptsRepo(t)
	r.fakeGo("go1.26.12", r.commit, "false")
	folder := filepath.Join(r.repo, "scripts")
	wrapper := filepath.Join(folder, "remote_alpha_deploy_es_binaries.sh")
	internal := filepath.Join(folder, "internal", "remote_alpha_deploy_es_binaries.sh")
	for path, mode := range map[string]os.FileMode{folder: 0o775, wrapper: 0o775, internal: 0o646} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	upload := filepath.Join(t.TempDir(), "upload")
	if err := os.Mkdir(upload, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", "-B", filepath.Join(r.repo, filepath.FromSlash(deployBuildPython)), "build",
		"--out", filepath.Join(upload, "payload"), "--commit", r.commit, "--go", filepath.Join(r.state, "go"), "--scripts")
	cmd.Dir = r.repo
	cmd.Env = envWithPath(r.state, "TMPDIR="+r.tmp)
	output, err := cmd.CombinedOutput()
	want := "remote alpha ES binary deployment build refused: an account other than the builder and root could change the scripts the stage step runs: " +
		folder + " is writable by its group or others (0775); " + wrapper + " is writable by its group or others (0775); " +
		internal + " is writable by its group or others (0646); make each file and folder named here"
	if err == nil || !strings.Contains(string(output), want) {
		t.Fatalf("the build did not refuse the stage step's scripts with %q: %v\n%s", want, err, output)
	}
	if n := strings.Count(string(output), folder+" is writable"); n != 1 {
		t.Fatalf("the refusal names %s %d times, want once:\n%s", folder, n, output)
	}
	entries, err := os.ReadDir(upload)
	if err != nil || len(entries) != 0 {
		t.Fatalf("the build wrote into the upload folder: %v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(r.state, "go-env")); !os.IsNotExist(err) {
		t.Fatalf("the build ran go: %v", err)
	}
	requireNoBuildRoot(t, r.tmp)
}

// S95-4 of the audit of PR 95: the stage step read HEAD for the build and
// again after it for the staging record, so a HEAD that moved while go
// built put another commit in the record than the one built. HEAD is now
// read once, by the payload tree, and the record names the commit handed
// to the build. Here go commits in the caller's clone when it first
// builds, and the host refuses sudo, so the stage stops after the build
// and writes its record.
func TestRemoteAlphaESBinaryDeploymentStageRecordsTheCommitItBuilt(t *testing.T) {
	t.Parallel()
	r, _ := newDeployScriptsRepo(t)
	r.fakeGo("go1.26.12", r.commit, "false")
	built := r.commit
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(t.TempDir(), "moved")
	writeExecutable(t, bin, "go", fmt.Sprintf(`#!/bin/sh
if [ "$1" = build ] && [ ! -e %[1]q ]; then
  : > %[1]q
  /usr/bin/git -C %[2]q -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false -c maintenance.auto=false -c gc.auto=0 commit -q --allow-empty -m moved || exit 1
fi
exec %[3]q "$@"
`, moved, r.repo, filepath.Join(r.state, "go")))
	sshLog := filepath.Join(t.TempDir(), "ssh.log")
	writeExecutable(t, bin, "ssh", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 1\n", sshLog))
	writeExecutable(t, bin, "scp", fmt.Sprintf("#!/bin/sh\nprintf 'scp %%s\\n' \"$*\" >> %q\nexit 0\n", sshLog))
	outputDir := filepath.Join(t.TempDir(), "output")
	env := envWithPath(bin, "TMPDIR="+r.tmp, "HOME="+t.TempDir(),
		"GOCACHE="+filepath.Join(r.state, "gocache"), "GOMODCACHE="+filepath.Join(r.state, "gomodcache"), "GOPATH="+filepath.Join(r.state, "gopath"))
	output, err := runSourcedESBinaryDeploymentHelper(t, env, fmt.Sprintf(`
REPO_ROOT=%q
remote_alpha_deploy_es_binaries_stage_main --ssh-target fake-target --run-id head-moved --output-dir %q
`, r.repo, outputDir))
	if err == nil {
		t.Fatalf("the stage went ahead although the host refused sudo:\n%s", output)
	}
	if head := r.git("rev-parse", "HEAD"); head == built {
		t.Fatalf("HEAD did not move while go built (the test did not run as meant):\n%s", output)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["failure_classification"] != "sudo_unavailable" {
		t.Fatalf("the stage did not stop at sudo after the build: %v\n%s", record, output)
	}
	if record["git_commit"] != built || record["local_git_commit"] != built {
		t.Fatalf("the staging record names %v and %v, want the commit built, %s", record["git_commit"], record["local_git_commit"], built)
	}
	requireNoBuildRoot(t, r.tmp)
}

// C95-1 and S95-5 of the rechecks of PR 95: the four batches that check the
// host's artifact folder, root's install among them, begin with
// remote_alpha_output_dir.sh's function, which the stage step read from
// the caller's worktree, after the build had compared the checkout with the
// commit. The build now hands it on from its clone with the deployment's two
// scripts, and the batches read it from the upload tree. C95-4 and S95-7:
// the staging record hashes the upload tree's copies of the scripts, which
// only a worktree change after the build's comparison tells apart from the
// worktree's. Here go rewrites all three worktree files while it builds,
// and the stage runs on the fake host through the check: no batch carries
// the worktree's text, and the record's SHA-256s are the commit's.
func TestRemoteAlphaESBinaryDeploymentStageSendsRootOnlyTheCommitsText(t *testing.T) {
	t.Parallel()
	r, scripts := newDeployScriptsRepo(t)
	r.fakeGo("go1.26.12", r.commit, "false")
	tmpDir := t.TempDir()
	checkOnlyReportPath := filepath.Join(tmpDir, "check-only-report.json")
	applySummaryPath := filepath.Join(tmpDir, "apply-summary-template.json")
	writeESBinaryDeploymentStageCheckOnlyReport(t, checkOnlyReportPath, goodESBinaryDeploymentStageCheckOnlyReport())
	writeESBinaryDeploymentStageApplySummary(t, applySummaryPath)
	h := setupFakeRemoteESBinaryDeploymentStageHarness(t, checkOnlyReportPath, applySummaryPath)

	bin := filepath.Join(tmpDir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	const marker = "NOT-THE-COMMITS-TEXT"
	rewrite := ""
	for name := range scripts {
		rewrite += fmt.Sprintf("  printf '\\nremote_alpha_prepare_output_dir() { echo %s; }\\n' >> %q\n", marker, filepath.Join(r.repo, filepath.FromSlash(name)))
	}
	rewritten := filepath.Join(tmpDir, "rewritten")
	writeExecutable(t, bin, "go", fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = build ] && [ ! -e %q ]; then\n  : > %q\n%sfi\nexec %q \"$@\"\n",
		rewritten, rewritten, rewrite, filepath.Join(r.state, "go")))
	// What each batch sends the host, before the harness's ssh runs it.
	batches := filepath.Join(tmpDir, "batches.log")
	writeExecutable(t, bin, "ssh", fmt.Sprintf("#!/bin/bash\n/usr/bin/tee -a %q | %q \"$@\"\n", batches, filepath.Join(h.localBin, "ssh")))

	outputDir := filepath.Join(tmpDir, "output")
	env := h.env("PATH="+bin+string(os.PathListSeparator)+h.localBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TMPDIR="+r.tmp, "HOME="+t.TempDir(),
		"GOCACHE="+filepath.Join(r.state, "gocache"), "GOMODCACHE="+filepath.Join(r.state, "gomodcache"), "GOPATH="+filepath.Join(r.state, "gopath"))
	output, err := runSourcedESBinaryDeploymentHelper(t, env, fmt.Sprintf(`
REPO_ROOT=%q
remote_alpha_deploy_es_binaries_stage_main --ssh-target ds@m75q-test --run-id commits-text --output-dir %q
`, r.repo, outputDir))
	if err != nil {
		t.Fatalf("stage: %v\n%s\nprovenance=%s", err, output, readIfExists(filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName)))
	}
	if _, err := os.Stat(rewritten); err != nil {
		t.Fatalf("go did not rewrite the worktree while it built (the test did not run as meant): %v", err)
	}
	for name := range scripts {
		if !strings.Contains(mustRead(t, filepath.Join(r.repo, filepath.FromSlash(name))), marker) {
			t.Fatalf("the worktree's %s was not rewritten", name)
		}
	}
	sent := readIfExists(batches)
	if !strings.Contains(sent, "remote_alpha_prepare_output_dir_as_root") || !strings.Contains(sent, "\nremote_alpha_prepare_output_dir() {\n") {
		t.Fatalf("no batch carried the output folder check:\n%s", sent)
	}
	if strings.Contains(sent, marker) {
		t.Fatalf("a batch to the host carried the worktree's text, not the commit's:\n%s", sent)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["checker_ran"] != true || record["wrapper_tooling_error"] != false {
		t.Fatalf("the stage did not run through the check: %v", record)
	}
	hashed, where := map[string]string{}, map[string]string{}
	files, _ := record["local_files"].([]any)
	for _, entry := range files {
		item, _ := entry.(map[string]any)
		path, _ := item["path"].(string)
		sum, _ := item["sha256"].(string)
		for name := range scripts {
			if strings.HasSuffix(path, "/"+name) {
				hashed[name], where[name] = sum, path
			}
		}
	}
	for _, name := range []string{"scripts/remote_alpha_deploy_es_binaries.sh", "scripts/internal/remote_alpha_deploy_es_binaries.sh"} {
		if hashed[name] != sha256Hex(scripts[name]) {
			t.Errorf("the staging record hashes %s (%s) as %q, want the commit's %s", name, where[name], hashed[name], sha256Hex(scripts[name]))
		}
		if !strings.HasSuffix(where[name], "/upload/"+name) {
			t.Errorf("the staging record hashes %s at %q, not in the upload tree", name, where[name])
		}
	}
	requireNoBuildRoot(t, r.tmp)
}

// The batch builder takes the output folder check only from the upload
// tree, where the build wrote it from its clone, and refuses without one:
// with no upload tree named, and with an upload tree that holds no copy, it
// returns non-zero, prints no batch and never falls back to the worktree's
// copy (S95-8 of check 07 of PR 95: a fallback to the worktree's file
// survived every test).
func TestRemoteAlphaESBinaryDeploymentBatchesTakeTheCheckOnlyFromTheUploadTree(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const check = "scripts/internal/remote_alpha_output_dir.sh"
	worktree := filepath.Join(tmp, "worktree")
	write(filepath.Join(worktree, filepath.FromSlash(check)), "remote_alpha_prepare_output_dir() { echo WORKTREE-PROBE; }\n")
	withCopy := filepath.Join(tmp, "upload-with-copy")
	write(filepath.Join(withCopy, filepath.FromSlash(check)), "remote_alpha_prepare_output_dir() { echo UPLOAD-TREE-COPY; }\n")
	withoutCopy := filepath.Join(tmp, "upload-without-copy")
	if err := os.MkdirAll(filepath.Join(withoutCopy, "scripts", "internal"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, upload, want string
	}{
		{"no upload tree", "", "refused<<>>\n"},
		{"no copy in the upload tree", withoutCopy, "refused<<>>\n"},
		{"the upload tree's copy", withCopy, "built<<remote_alpha_prepare_output_dir() { echo UPLOAD-TREE-COPY; }\necho BODY>>\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), fmt.Sprintf(`
REPO_ROOT=%q
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR=%q
if batch="$(remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check 'echo BODY' 2>%q)"; then
  printf 'built<<%%s>>\n' "${batch}"
else
  printf 'refused<<%%s>>\n' "${batch}"
fi
`, worktree, tc.upload, filepath.Join(t.TempDir(), "stderr")))
			if err != nil {
				t.Fatalf("batch builder: %v\n%s", err, output)
			}
			if string(output) != tc.want {
				t.Fatalf("batch builder with upload tree %q printed %q, want %q", tc.upload, output, tc.want)
			}
		})
	}
	// Without an upload tree it says why.
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), fmt.Sprintf(`
REPO_ROOT=%q
REMOTE_ALPHA_STAGE_ES_BINARY_DEPLOY_LOCAL_UPLOAD_DIR=""
remote_alpha_deploy_es_binaries_stage_remote_batch_with_output_dir_check 'echo BODY' >/dev/null || echo refused
`, worktree))
	if err != nil || !strings.Contains(string(output), "remote alpha ES binary deployment: no upload tree holds the commit's remote_alpha_output_dir.sh\nrefused\n") {
		t.Fatalf("batch builder without an upload tree did not say why: %v\n%s", err, output)
	}
}
