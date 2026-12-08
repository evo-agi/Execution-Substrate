package executionsubstrate_test

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var intentionalGeneratedArtifacts = map[string]string{
	".examples/control_plane_normal_shell_runtime/dist/control_plane_normal_shell_runtime.tar.gz": "non-authoritative fixture",
	".examples/execution_loop/artifacts/static-script-success.tar.gz":                             "non-authoritative fixture",
	".examples/runtime_identity_reference/dist/runtime_identity_reference.tar.gz":                 "non-authoritative fixture",
	".out/Dockerfile": "temporary compatibility edge; generated projection",
}

// repositoryFiles lists the files of this repository as slash-separated
// paths relative to its root, which is this package's directory, and reports
// whether the list is git's list of tracked files.
//
// When the root holds git metadata (a .git directory, or the .git file of a
// worktree or submodule), the list is `git ls-files`. If git cannot read
// that metadata, the test fails rather than guess at another list.
//
// When the root holds no .git, as in a tree exported with git archive or
// unpacked from a source archive, nothing records which files are tracked.
// The list is then every file in the tree except the byproducts that
// isGeneratedArtifactByproduct names and intentionalGeneratedArtifacts does
// not allow. .gitignore keeps those byproducts untracked, and local tools
// leave them in a source tree (.DS_Store, __pycache__, build/).
func repositoryFiles(t *testing.T) (files []string, tracked bool) {
	t.Helper()
	files, tracked, err := repositoryFilesIn(".")
	if err != nil {
		t.Fatal(err)
	}
	return files, tracked
}

// repositoryFilesIn is repositoryFiles for the tree at root.
func repositoryFilesIn(root string) ([]string, bool, error) {
	if _, err := os.Lstat(filepath.Join(root, ".git")); err == nil {
		cmd := exec.Command("git", "ls-files", "-z")
		cmd.Dir = root
		output, err := cmd.Output()
		if err != nil {
			return nil, true, fmt.Errorf("git ls-files inventory failed: %v; the repository root has .git, so the tests check its tracked files and git must be able to list them", err)
		}
		var files []string
		for _, trackedPath := range strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00") {
			if trackedPath != "" {
				files = append(files, trackedPath)
			}
		}
		return files, true, nil
	} else if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("check the repository root for git metadata: %v", err)
	}

	var files []string
	err := filepath.WalkDir(root, func(walkPath string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, walkPath)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if _, intentional := intentionalGeneratedArtifacts[relative]; !intentional && isGeneratedArtifactByproduct(relative) {
			return nil
		}
		files = append(files, relative)
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("list the files of the source tree %s, which has no .git: %v", root, err)
	}
	sort.Strings(files)
	return files, false, nil
}

func TestTrackedGeneratedArtifactHygiene(t *testing.T) {
	files, tracked := repositoryFiles(t)
	if !tracked {
		t.Skip("needs git metadata: this source tree has no .git, so files the repository tracks cannot be told apart from byproducts that local tools leave here and .gitignore keeps untracked; the check runs in every git checkout, CI included")
	}

	var unexpected []string
	for _, trackedPath := range files {
		if _, err := os.Lstat(trackedPath); os.IsNotExist(err) {
			continue
		} else if err != nil {
			t.Fatalf("stat tracked path %s: %v", trackedPath, err)
		}
		if _, ok := intentionalGeneratedArtifacts[trackedPath]; ok {
			continue
		}
		if isGeneratedArtifactByproduct(trackedPath) {
			unexpected = append(unexpected, trackedPath)
		}
	}

	if len(unexpected) > 0 {
		t.Fatalf("unexpected tracked generated artifacts; either remove them or document and allowlist them in .docs/system_overview/artifact_hygiene.md: %s", strings.Join(unexpected, ", "))
	}
}

func TestArtifactHygieneDocumentationClassifiesIntentionalFixtures(t *testing.T) {
	doc := compactText(mustRead(t, ".docs/system_overview/artifact_hygiene.md"))

	for trackedPath := range intentionalGeneratedArtifacts {
		if _, err := os.Lstat(trackedPath); err != nil {
			t.Fatalf("intentional generated artifact %s is missing: %v", trackedPath, err)
		}
	}

	assertContainsAll(t, "artifact hygiene doc", doc,
		"Generated Artifact Hygiene",
		"Generated or proof artifacts are evidence/projection/diagnostics only.",
		"not hidden runtime authority",
		".examples/execution_loop/artifacts/static-script-success.tar.gz",
		".examples/control_plane_normal_shell_runtime/dist/control_plane_normal_shell_runtime.tar.gz",
		".examples/runtime_identity_reference/dist/runtime_identity_reference.tar.gz",
		".out/Dockerfile",
		"non-authoritative fixture",
		"temporary compatibility edge; generated projection",
		"scripts/generate_control_plane_dockerfile.sh",
	)
}

func isGeneratedArtifactByproduct(trackedPath string) bool {
	base := path.Base(trackedPath)
	switch {
	case base == ".DS_Store":
		return true
	case strings.HasPrefix(base, "._"):
		return true
	case strings.HasSuffix(base, ".pyc") || strings.HasSuffix(base, ".pyo"):
		return true
	case strings.HasSuffix(base, ".tar.gz") || strings.HasSuffix(base, ".zip"):
		return true
	case strings.HasSuffix(base, ".egg-info"):
		return true
	case strings.HasPrefix(trackedPath, ".out/"):
		return true
	}

	for _, segment := range strings.Split(trackedPath, "/") {
		switch segment {
		case "__pycache__", "build", "dist":
			return true
		}
		if strings.HasSuffix(segment, ".egg-info") {
			return true
		}
	}

	return false
}

// TestRepositoryFilesUsesGitWhenTheRootHasGitMetadata pins how
// repositoryFiles lists the repository: git's tracked files when the root
// has .git, every file but the disallowed byproducts when it has none, and a
// failure, not a guess, when .git is there but git cannot read it.
func TestRepositoryFilesUsesGitWhenTheRootHasGitMetadata(t *testing.T) {
	names := []string{
		".DS_Store",
		".examples/runtime_identity_reference/dist/runtime_identity_reference.tar.gz",
		".out/Dockerfile",
		".out/build.log",
		"README.md",
		"build/copy.md",
		"docs/a.md",
		"pkg/__pycache__/m.pyc",
		"release.zip",
	}
	writeTree := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		for _, name := range names {
			file := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(name+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	git := func(t *testing.T, root string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
		}
	}

	t.Run("source tree without .git", func(t *testing.T) {
		got, tracked, err := repositoryFilesIn(writeTree(t))
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			".examples/runtime_identity_reference/dist/runtime_identity_reference.tar.gz",
			".out/Dockerfile",
			"README.md",
			"docs/a.md",
		}
		if tracked || strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("repositoryFilesIn() = %q, tracked %v; want %q, tracked false", got, tracked, want)
		}
	})

	t.Run("git checkout lists only tracked files", func(t *testing.T) {
		root := writeTree(t)
		git(t, root, "init", "-q")
		git(t, root, "add", "README.md", "build/copy.md", "docs/a.md")
		got, tracked, err := repositoryFilesIn(root)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"README.md", "build/copy.md", "docs/a.md"}
		if !tracked || strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("repositoryFilesIn() = %q, tracked %v; want %q, tracked true", got, tracked, want)
		}
	})

	t.Run("git metadata that git cannot read fails", func(t *testing.T) {
		root := writeTree(t)
		if err := os.WriteFile(filepath.Join(root, ".git"), []byte("not a gitdir\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got, _, err := repositoryFilesIn(root)
		if err == nil {
			t.Fatalf("repositoryFilesIn() = %q with an unreadable .git, want an error", got)
		}
	})
}

// versionedFolderName matches a name that carries a version: "v" and a
// digit, alone or joined to other words (v0, v1, evidencev1,
// claims-v1-registry, schema_V2); "ver" or "version" and a digit, maybe after
// one "-", "_" or "." (claims_ver2, schema-version-3); or a dotted number
// (2.0). Plain words stay legal (versions, evidence). David's rule
// (2026-12-08): no folder or code file name carries a version; only a data
// file name does, like
// es/admission/internal/reliablesubmit/testdata/replay_header_v1.hex.
var versionedFolderName = regexp.MustCompile(`(?i)v[0-9]|ver(sion)?[-_.]?[0-9]|[0-9]\.[0-9]`)

// versionedFolders returns, sorted, every folder in files whose name carries
// a version. Only folders count here; versionedCodeFiles checks file names.
func versionedFolders(files []string) []string {
	seen := map[string]bool{}
	var folders []string
	for _, file := range files {
		segments := strings.Split(file, "/")
		for i := range segments[:len(segments)-1] {
			folder := strings.Join(segments[:i+1], "/")
			if !seen[folder] && versionedFolderName.MatchString(segments[i]) {
				seen[folder] = true
				folders = append(folders, folder)
			}
		}
	}
	sort.Strings(folders)
	return folders
}

// checkFolderNames fails when a folder name in files carries a version, and
// when files is empty, because then it would pass without looking at
// anything.
func checkFolderNames(files []string) error {
	if len(files) == 0 {
		return fmt.Errorf("the repository file list is empty: the folder check would pass without looking at anything")
	}
	if folders := versionedFolders(files); len(folders) != 0 {
		return fmt.Errorf("folder name carries a version (%s): take it out of the folder name; only data files carry a version in their names", strings.Join(folders, ", "))
	}
	return nil
}

func TestNoFolderNameCarriesAVersion(t *testing.T) {
	files, _ := repositoryFiles(t)
	if err := checkFolderNames(files); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFolderNamesFailsOnEachProblem(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  string
	}{
		{"empty list", nil, "the repository file list is empty: the folder check would pass without looking at anything"},
		{"one versioned folder", []string{"a/v1/x.go", "b/c_v1.hex"}, "folder name carries a version (a/v1): take it out of the folder name; only data files carry a version in their names"},
		{"each folder named once", []string{"a/v1/x.go", "a/v1/y.go", "b/v2/z.go"}, "folder name carries a version (a/v1, b/v2): take it out of the folder name; only data files carry a version in their names"},
		{"versions only in file names", []string{"a/x_v1.go", "versions/y.go"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if err := checkFolderNames(tc.files); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkFolderNames(%q) = %q, want %q", tc.files, got, tc.want)
			}
		})
	}
}

// isCodeFile reports whether a file is code (Go, shell or Python) rather
// than data. Data files (fixtures, schemas, wire samples) may carry a version
// in their names; code files may not.
func isCodeFile(name string) bool {
	return strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".sh") || strings.HasSuffix(name, ".py")
}

// versionedCodeFiles returns, sorted, every code file in files whose own name
// carries a version (David 2026-12-08: no version in code file or folder
// names; only data files carry one).
func versionedCodeFiles(files []string) []string {
	var versioned []string
	for _, file := range files {
		name := path.Base(file)
		if isCodeFile(name) && versionedFolderName.MatchString(strings.TrimSuffix(name, path.Ext(name))) {
			versioned = append(versioned, file)
		}
	}
	sort.Strings(versioned)
	return versioned
}

// checkCodeFileNames fails when a code file name in files carries a version,
// and when files is empty, because then it would pass without looking at
// anything.
func checkCodeFileNames(files []string) error {
	if len(files) == 0 {
		return fmt.Errorf("the repository file list is empty: the code file name check would pass without looking at anything")
	}
	if versioned := versionedCodeFiles(files); len(versioned) != 0 {
		return fmt.Errorf("code file name carries a version (%s): take the version out of the file name; only data files carry one", strings.Join(versioned, ", "))
	}
	return nil
}

func TestNoCodeFileNameCarriesAVersion(t *testing.T) {
	files, _ := repositoryFiles(t)
	if err := checkCodeFileNames(files); err != nil {
		t.Fatal(err)
	}
}

func TestCheckCodeFileNamesFailsOnEachProblem(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  string
	}{
		{"empty list", nil, "the repository file list is empty: the code file name check would pass without looking at anything"},
		{"one versioned code file", []string{"a/x_v1.go", "a/y.go"}, "code file name carries a version (a/x_v1.go): take the version out of the file name; only data files carry one"},
		{"two versioned code files", []string{"b/run_v2.sh", "a/x_v1_test.go"}, "code file name carries a version (a/x_v1_test.go, b/run_v2.sh): take the version out of the file name; only data files carry one"},
		{"versions only in data files and folders", []string{"a/testdata/header_v1.hex", "a/v1/x.go"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if err := checkCodeFileNames(tc.files); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkCodeFileNames(%q) = %q, want %q", tc.files, got, tc.want)
			}
		})
	}
}

func TestVersionedCodeFilesFindsEveryShape(t *testing.T) {
	got := strings.Join(versionedCodeFiles([]string{
		"es/admission/claims_schema_v2_test.go",
		"internal/contracts/runtimeconfig/workload_zone_vault_v1.go",
		"scripts/run_V3.sh",
		"scripts/internal/tool_version2.py",
		"x/go1.26_probe.go",
		"es/admission/claims_schema_test.go",
		"es/admission/internal/reliablesubmit/testdata/replay_header_v1.hex",
		"scripts/internal/revocationcarryover/testdata/registry_index_v1.json",
		"internal/contracts/evidence/v1/claims.go",
		"x/versions.go",
		"x/v2",
	}), "\n")
	want := strings.Join([]string{
		"es/admission/claims_schema_v2_test.go",
		"internal/contracts/runtimeconfig/workload_zone_vault_v1.go",
		"scripts/internal/tool_version2.py",
		"scripts/run_V3.sh",
		"x/go1.26_probe.go",
	}, "\n")
	if got != want {
		t.Fatalf("versioned code files:\n%s\nwant:\n%s", got, want)
	}
}

func TestVersionedFoldersFindsEveryShape(t *testing.T) {
	files := []string{
		"internal/contracts/evidence/v1/claims.go",
		"internal/contracts/evidencev1/record.go",
		"scripts/internal/x/testdata/claims-v1-registry/blobs/a.json",
		".docs/schema_V2/notes.md",
		"es/admission/internal/reliablesubmit/testdata/replay_header_v1.hex",
		"internal/contracts/runtimeconfig/workload_zone_vault.go",
		"scripts/internal/revocationcarryover/testdata/registry_index_v1.json",
		"es/internal/ownershipnorm/levels.go",
		"v2/notes.md",
		"api/v0/x.go",
		"testdata/schema-version-3/a.json",
		"x/claims_ver2/a.json",
		"x/2.0/a.json",
		"x/versions/a.json",
		"x/ver_1/a.json",
		"x/Version.4/a.json",
		"x/version0/a.json",
		"x/0.1/a.json",
		"x/go1.26/a.json",
	}
	got := strings.Join(versionedFolders(files), "\n")
	want := strings.Join([]string{
		".docs/schema_V2",
		"api/v0",
		"internal/contracts/evidence/v1",
		"internal/contracts/evidencev1",
		"scripts/internal/x/testdata/claims-v1-registry",
		"testdata/schema-version-3",
		"v2",
		"x/0.1",
		"x/2.0",
		"x/Version.4",
		"x/claims_ver2",
		"x/go1.26",
		"x/ver_1",
		"x/version0",
	}, "\n")
	if got != want {
		t.Fatalf("versioned folders:\n%s\nwant:\n%s", got, want)
	}
}
