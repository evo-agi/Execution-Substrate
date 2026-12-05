package scripts_test

// Audit 22 of PR #53, I22-5: ES binary staging builds its local upload tree
// inside `if ! remote_alpha_deploy_es_binaries_stage_make_local_upload_tree`,
// where Bash ignores set -e, the same pattern as the operator's staging
// functions. Each step of the upload tree and the payload tree now returns on
// failure, so a failed step stops the tree there.

import (
	"fmt"
	"os"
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
	// tests it): without a go program, or when the build refuses, it stops
	// and leaves no build provenance.
	for _, tc := range []struct {
		name  string
		goBin bool
	}{
		{"no go program", false},
		{"the build refuses", true},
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
			// A folder that is no clone: no commit, so the build refuses.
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
			if tc.goBin && !strings.Contains(string(output), "remote alpha ES binary deployment build refused: the commit must be a full lower-case 40-character SHA-1") {
				t.Fatalf("the build did not say why it refused:\n%s", output)
			}
			if _, err := os.Stat(filepath.Join(payload, "build-provenance.json")); !os.IsNotExist(err) {
				t.Fatalf("payload tree wrote build provenance after a failed step: %v", err)
			}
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
		"remote_alpha_deploy_es_binaries_stage_make_local_upload_tree":  3,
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
			for _, prefix := range []string{"mkdir ", "cp ", "go_program=", "commit="} {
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
