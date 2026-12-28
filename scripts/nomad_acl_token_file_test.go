package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const nomadACLTokenFileSecret = "9d934051-6f7e-4a81-b2c3-d4e5f6a7b8c9"

const nomadACLTokenFileFolderDriver = `import importlib.util
import json
import os
import pathlib
import sys

module_path = sys.argv[1]
replace = sys.argv[2] == "true"
parent = pathlib.Path(sys.argv[3])
secret = sys.argv[4]
spec = importlib.util.spec_from_file_location("nomad_acl", module_path)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
target = parent / "es-token"
target.mkdir(mode=0o700)
marker = target / "keep"
marker.write_text("keep\n", encoding="utf-8")
os.chmod(marker, 0o600)
before = os.lstat(target)
try:
    mod.write_token_file(str(target), "ES token file", secret, os.geteuid(), os.getegid(), 0o400, replace)
except mod.Refusal as exc:
    print(str(exc), file=sys.stderr)
    refused = True
else:
    refused = False
after = os.lstat(target)
entries = sorted(os.listdir(parent))
dot_entries = sorted(name for name in entries if name.startswith("."))
same_folder = (
    (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid, before.st_nlink)
    == (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid, after.st_nlink)
)
result = {
    "refused": refused,
    "folder_same": same_folder,
    "inside": sorted(os.listdir(target)),
    "marker": marker.read_text(encoding="utf-8"),
    "entries": entries,
    "dot_entries": dot_entries,
}
print(json.dumps(result, sort_keys=True))
if not refused:
    raise SystemExit(1)
`

func TestNomadACLTokenFileWriteRefusalLeavesFolderAndNoTemporaryFile(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	module := repoPath("scripts/internal/nomad_acl.py")
	for _, test := range []struct {
		name            string
		replace         bool
		refusalIsExact  bool
		refusalPrefix   string
		refusalFullText func(target string) string
	}{
		{
			name:          "with replace",
			replace:       true,
			refusalPrefix: "could not write ES token file ",
		},
		{
			name:            "without replace",
			replace:         false,
			refusalIsExact:  true,
			refusalFullText: func(target string) string { return "ES token file " + target + " appeared while it was being written" },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			parent := t.TempDir()
			target := filepath.Join(parent, "es-token")
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			args := []string{"-I", "-", module, strconv.FormatBool(test.replace), parent, nomadACLTokenFileSecret}
			cmd := exec.CommandContext(ctx, python, args...)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
			cmd.Stdin = strings.NewReader(nomadACLTokenFileFolderDriver)
			var stdout bytes.Buffer
			var stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if ctx.Err() != nil {
				t.Fatalf("folder driver timed out: %v\nstdout=%s\nstderr=%s", ctx.Err(), stdout.String(), stderr.String())
			}
			if err != nil {
				t.Fatalf("folder driver failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
			}
			var got struct {
				Refused    bool     `json:"refused"`
				FolderSame bool     `json:"folder_same"`
				Inside     []string `json:"inside"`
				Marker     string   `json:"marker"`
				Entries    []string `json:"entries"`
				DotEntries []string `json:"dot_entries"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("decode folder driver output %q: %v", stdout.String(), err)
			}
			refusal := stderr.String()
			t.Logf("%s refusal: %s", test.name, strings.TrimSpace(refusal))
			if strings.Count(refusal, "\n") != 1 || !strings.HasSuffix(refusal, "\n") {
				t.Fatalf("%s wrote %d line(s) on stderr, want exactly one refusal line: %q", test.name, strings.Count(refusal, "\n"), refusal)
			}
			if test.refusalIsExact {
				want := test.refusalFullText(target) + "\n"
				if refusal != want {
					t.Fatalf("%s refusal was %q, want %q", test.name, refusal, want)
				}
			} else {
				want := test.refusalPrefix + target + ": "
				if !strings.HasPrefix(refusal, want) || len(strings.TrimSpace(strings.TrimPrefix(refusal, want))) == 0 {
					t.Fatalf("%s refusal was %q, want the refusal starting %q", test.name, refusal, want)
				}
			}
			if got.Refused != true {
				t.Fatalf("%s write was accepted with a folder in the token file's place", test.name)
			}
			if got.FolderSame != true {
				t.Fatalf("%s changed the folder in the token file's place", test.name)
			}
			if len(got.Inside) != 1 || got.Inside[0] != "keep" || got.Marker != "keep\n" {
				t.Fatalf("%s changed the folder's contents: inside=%v marker=%q", test.name, got.Inside, got.Marker)
			}
			if len(got.DotEntries) != 0 {
				t.Fatalf("%s left names beginning with a dot beside the token file: %v", test.name, got.DotEntries)
			}
			if len(got.Entries) != 1 || got.Entries[0] != "es-token" {
				t.Fatalf("%s left entries beside the token file: %v", test.name, got.Entries)
			}
		})
	}
}
