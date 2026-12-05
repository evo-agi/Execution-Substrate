package scripts_test

// Audit 22 of PR #53, I22-5: ES binary staging builds its local upload tree
// inside `if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree`,
// where Bash ignores set -e, the same pattern as the operator's staging
// functions. Each step of the upload tree and the payload tree now returns on
// failure, so a failed step stops the tree there.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAlphaStageESBinariesLocalUploadTreeStopsAtTheFirstFailedStep(t *testing.T) {
	t.Parallel()

	t.Run("failed copy", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		emptyRepo := filepath.Join(tmp, "repo") // holds no helper to copy
		if err := os.Mkdir(emptyRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		ran := filepath.Join(tmp, "payload-step-ran")
		output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(t.TempDir()), fmt.Sprintf(`
REPO_ROOT=%q
remote_alpha_deploy_es_binaries_stage_make_local_payload_tree() { : >%q; }
if remote_alpha_deploy_es_binaries_stage_make_local_upload_tree %q; then echo "tree assembled"; else echo "tree refused"; fi
`, emptyRepo, ran, filepath.Join(tmp, "upload")))
		if err != nil || !strings.Contains(string(output), "tree refused") {
			t.Fatalf("upload tree did not stop at a failed copy: %v\n%s", err, output)
		}
		if _, err := os.Stat(ran); !os.IsNotExist(err) {
			t.Fatalf("upload tree went on to the payload step after a failed copy: %v", err)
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

// The deployment stages commit HEAD of the caller's clone: it builds the
// payload in a fresh clone of that commit, with that clone's build helper,
// so the caller's clone may hold untracked and ignored files (the default
// output folder .out among them), and a change to a tracked file, which
// would not be what is staged, is refused. The fresh clone is removed.
func TestRemoteAlphaStageESBinariesPayloadIsBuiltFromAFreshCloneOfHEAD(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, repo string)
		says    string
	}{
		{name: "untracked and ignored files of the caller's clone", prepare: func(t *testing.T, repo string) {
			if err := os.WriteFile(filepath.Join(repo, ".git", "info", "exclude"), []byte(".out/\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(repo, ".out", "remote-alpha-m75q"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{".out/remote-alpha-m75q/es-binary-deployment-check-only.json", "notes.txt"} {
				if err := os.WriteFile(filepath.Join(repo, filepath.FromSlash(name)), []byte("{}\n"), 0o666); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{name: "a changed tracked file", prepare: func(t *testing.T, repo string) {
			f, err := os.OpenFile(filepath.Join(repo, filepath.FromSlash(deployBuildPython)), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("\n# local change\n")
			_ = f.Close()
		}, says: " M " + deployBuildPython},
		{name: "a change in the index", prepare: func(t *testing.T, repo string) {
			if err := os.WriteFile(filepath.Join(repo, "added.txt"), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("git", "-C", repo, "add", "added.txt")
			cmd.Dir = repo
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git add: %v %s", err, out)
			}
		}, says: "A  added.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, repo, _, goBin, head := deployBuildRepo(t)
			writeFakeGo(t, goBin, map[string]string{"FAKE_GOVERSION": "go1.26.5", "FAKE_REVISION": head, "FAKE_MODIFIED": "false"})
			tc.prepare(t, repo)
			before := treeListing(t, repo)
			tmpdir := t.TempDir()
			payload := filepath.Join(t.TempDir(), "payload")
			// The caller's git config, in HOME and in the environment, would
			// check the files out with CRLF line ends, which the build
			// refuses, and the caller's umask 002 would leave them writable
			// by the group, which it refuses too: neither reaches the clone.
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[core]\n\tautocrlf = true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := envWithPath(dir, "TMPDIR="+tmpdir, "GOCACHE="+filepath.Join(dir, "gocache"),
				"GOMODCACHE="+filepath.Join(dir, "gomodcache"), "GOPATH="+filepath.Join(dir, "gopath"), "HOME="+home,
				"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.autocrlf", "GIT_CONFIG_VALUE_0=true")
			output, err := runSourcedESBinaryDeploymentHelper(t, env, fmt.Sprintf(`
REPO_ROOT=%q
umask 0002
if remote_alpha_deploy_es_binaries_stage_make_local_payload_tree %q; then echo "payload built"; else echo "payload refused"; fi
`, repo, payload))
			if err != nil {
				t.Fatalf("payload tree: %v\n%s", err, output)
			}
			if after := treeListing(t, repo); after != before {
				t.Errorf("the payload tree changed the caller's clone:\n%s\nwant\n%s", after, before)
			}
			if entries, err := os.ReadDir(tmpdir); err != nil || len(entries) != 0 {
				t.Errorf("the payload tree left %v in the temporary folder (%v)", entries, err)
			}
			if tc.says != "" {
				if !strings.Contains(string(output), "payload refused") ||
					!strings.Contains(string(output), "remote alpha ES binary deployment refused: the clone changes tracked files of commit "+head) ||
					!strings.Contains(string(output), tc.says) {
					t.Fatalf("the payload tree did not refuse with %q:\n%s", tc.says, output)
				}
				if _, err := os.Lstat(payload); !os.IsNotExist(err) {
					t.Fatalf("a refused payload tree made the payload folder: %v", err)
				}
				return
			}
			if !strings.Contains(string(output), "payload built") {
				t.Fatalf("payload tree refused:\n%s", output)
			}
			var prov map[string]any
			if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(payload, "build-provenance.json"))), &prov); err != nil {
				t.Fatal(err)
			}
			if prov["git_commit"] != head || prov["dirty_worktree"] != false {
				t.Fatalf("provenance %v", prov)
			}
			for _, item := range deployPayload {
				if _, err := os.Stat(filepath.Join(payload, item[0])); err != nil {
					t.Errorf("the payload lacks %s: %v", item[0], err)
				}
			}
			// go built in the fresh clone, not in the caller's.
			pwd := ""
			for _, line := range strings.Split(mustRead(t, filepath.Join(dir, "go-env")), "\n") {
				if value, ok := strings.CutPrefix(line, "PWD="); ok {
					pwd = value
				}
			}
			if !strings.HasPrefix(pwd, tmpdir+string(os.PathSeparator)) || filepath.Base(pwd) != "clone" {
				t.Errorf("go ran in %q, want a fresh clone in %s", pwd, tmpdir)
			}
		})
	}
}

// treeListing lists every file under root with its mode and content, .git
// included, so a test can tell whether anything changed.
func treeListing(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		fmt.Fprintf(&b, "%s %v", rel, info.Mode())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " %s", sha256Hex(data))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Every step of both trees but the last returns on failure itself.
func TestRemoteAlphaStageESBinariesLocalUploadTreeStepsReturnOnFailure(t *testing.T) {
	t.Parallel()
	helper := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_deploy_es_binaries.sh"))
	if !strings.Contains(helper, "if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree ") {
		t.Fatal("the upload tree is no longer built as `if ! ...`; recheck which steps need their own return")
	}
	for name, want := range map[string]int{
		"remote_alpha_deploy_es_binaries_stage_make_local_upload_tree":  3,
		"remote_alpha_deploy_es_binaries_stage_make_local_payload_tree": 4,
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
