package executionsubstrate_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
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

// David's rule (2026-12-08): no folder name, file name, Go package name or
// import alias carries a version, and only a data file's name does, like
// es/admission/internal/reliablesubmit/testdata/replay_header_v1.hex. The
// folder, file and Go name checks share one matcher, carriesVersion, and the
// Go identifier check keys names with versionKey, which reads versions the
// same way.

// versionAnywhere matches the shapes of a version that count wherever they
// stand in a name: "v" and a digit, alone or joined to other words (v0, v1,
// evidencev1, claims-v1-registry, schema_V2); "version" and a digit, maybe
// after one "-", "_" or "." (schema-version-3, ipversion2); or a dotted
// number (2.0). Plain words stay legal (versions, evidence). Few words end
// in "version", so a number after one counts too (conversion2 is flagged;
// rename such a name).
var versionAnywhere = regexp.MustCompile(`(?i)v[0-9]|version[-_.]?[0-9]|[0-9]\.[0-9]`)

// verAndNumber matches the short form "ver" and a digit, maybe after one
// "-", "_" or "." (claims_ver2, schemaVer_3). It counts only where "ver"
// begins a word (verBeginsWord): many words end in "ver" (server, driver,
// observer, resolver, failover), and a number after one of them names a
// second thing, not a version (server_2, driver2).
var verAndNumber = regexp.MustCompile(`(?i)ver[-_.]?[0-9]`)

// verBeginsWord reports whether the letters "ver" at name[i] begin a word:
// at the start of the name; after a character that is not a letter
// (claims_ver2, and ipv6ver2, where the IP word ends in a digit); or written
// with a capital V after a lowercase letter (schemaVer2, schemaVER2) or
// before a lowercase e (IPVer2). In server2, driver_2, failOver2 and
// fooIPver2 the letters "ver" are lowercase after a letter, and in SERVER2
// they are capitals inside a run of capitals; there a word that ends in
// "ver" and a "ver" that begins one cannot be told apart, so the "ver" does
// not count, because words that end in "ver" are far more common in names.
func verBeginsWord(name string, i int) bool {
	if i == 0 || !isASCIILetter(name[i-1]) {
		return true
	}
	return name[i] == 'V' && (isASCIILower(name[i-1]) || (i+1 < len(name) && name[i+1] == 'e'))
}

// ipWordLetters matches the letters of IPv4 and IPv6 in any case. Two
// matches cannot overlap, because none holds a second "i".
var ipWordLetters = regexp.MustCompile(`(?i)ipv[46]`)

// ipWords returns the start and end in name of each IP word: IPv4 and IPv6,
// which the repository's firewall code and tests name, look like versions
// but are not. Only a word of its own counts (ipWordBegins). Only the four
// letters are an IP word: ip_v4 is not one, and a number after the word
// stays in the name (ipv6.2.0 carries 2.0).
func ipWords(name string) [][]int {
	var words [][]int
	for _, word := range ipWordLetters.FindAllStringIndex(name, -1) {
		if ipWordBegins(name, word[0]) {
			words = append(words, word)
		}
	}
	return words
}

// ipWordBegins reports whether the letters of an IP word at name[i] begin a
// word of their own: at the start of the name; after a character that is not
// a letter (firewall_ipv6, and the second word of ipv4ipv6, after the
// first word's 4); or written with a capital I after a lowercase letter
// (firewallIPv6). The character before is read in name itself, so one IP
// word right after another counts. In ownershipv4, zipv6 or ruleXIPv6 the
// letters "ip" end another word, so the v4 or v6 there is a version. This
// rule sets fewer words aside than verBeginsWord counts, because setting a
// word aside hides it from the guards: where the case leaves it open, the
// guards fail closed both ways.
func ipWordBegins(name string, i int) bool {
	if i == 0 || !isASCIILetter(name[i-1]) {
		return true
	}
	return name[i] == 'I' && isASCIILower(name[i-1])
}

// isASCIILetter reports whether c is an ASCII letter.
func isASCIILetter(c byte) bool {
	return isASCIILower(c) || ('A' <= c && c <= 'Z')
}

// isASCIILower reports whether c is an ASCII lowercase letter.
func isASCIILower(c byte) bool {
	return 'a' <= c && c <= 'z'
}

// carriesVersion reports whether name carries a version once its IP words
// are set aside. Each IP word is replaced by "/". No name holds "/", no
// match of versionAnywhere or verAndNumber holds one, and "/" is not a
// letter, so the replacement is a hard break: the text on its two sides is
// not joined into a new match, and a version beside the word still counts
// (ipv6_v2, v2_ipv6, ipv6ver2). A "ver" right after the "/" begins a word,
// as it does after the IP word's last digit.
func carriesVersion(name string) bool {
	var rest strings.Builder
	last := 0
	for _, word := range ipWords(name) {
		rest.WriteString(name[last:word[0]])
		rest.WriteByte('/')
		last = word[1]
	}
	rest.WriteString(name[last:])
	return hasVersion(rest.String())
}

// hasVersion reports whether name matches versionAnywhere, or matches
// verAndNumber where the "ver" begins a word. A match of verAndNumber that
// does not count hides no other: two cannot overlap, and versionAnywhere
// searches the whole name on its own.
func hasVersion(name string) bool {
	if versionAnywhere.MatchString(name) {
		return true
	}
	for _, match := range verAndNumber.FindAllStringIndex(name, -1) {
		if verBeginsWord(name, match[0]) {
			return true
		}
	}
	return false
}

// versionedFolders returns, sorted, every folder in files whose name carries
// a version. Only folders count here; versionedFileNames checks file names.
func versionedFolders(files []string) []string {
	seen := map[string]bool{}
	var folders []string
	for _, file := range files {
		segments := strings.Split(file, "/")
		for i := range segments[:len(segments)-1] {
			folder := strings.Join(segments[:i+1], "/")
			if !seen[folder] && carriesVersion(segments[i]) {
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

// dataExtensions are the extensions of the files that hold only data in
// this repository: wire samples (.hex), expected and captured output
// (.golden, .stdout) and certificates (.pem). A file with one of them may
// carry a version in its name anywhere. A JSON, YAML, TOML, HCL, nft or text
// file is a config, workflow or doc as often as a fixture or schema, so none
// of those is on the list: a JSON fixture or schema that carries a version
// lives under a testdata folder, as registry_index_v1.json and
// grammar_diagnostic_v2_schema.json do. The extension is the last one,
// matched exactly, so header.hex.v2 and HEADER_V1.HEX are not data.
var dataExtensions = map[string]bool{
	".golden": true,
	".hex":    true,
	".pem":    true,
	".stdout": true,
}

// isTestData reports whether a file lies under a testdata folder. Every file
// there is a fixture, which is data, whatever its extension.
func isTestData(file string) bool {
	for _, folder := range strings.Split(path.Dir(file), "/") {
		if folder == "testdata" {
			return true
		}
	}
	return false
}

// isDataFile reports whether file is a data file, whose name may carry a
// version: a file under a testdata folder, or a file whose extension is in
// dataExtensions. Every other file is not: code (Go, shell, Python, an
// extensionless script, a Dockerfile), a doc, a workflow and a config carry
// no version in their names (David 2026-12-08, 15:14Z and 19:15Z), and a file
// of a kind the list does not name is judged like them, so the check denies
// by default.
func isDataFile(file string) bool {
	return isTestData(file) || dataExtensions[path.Ext(path.Base(file))]
}

// versionedFileNames returns, sorted, every file in files that is not a data
// file and whose own name carries a version. The whole name is matched,
// extension included, so Dockerfile.v2 and design.v2.md count.
func versionedFileNames(files []string) []string {
	var versioned []string
	for _, file := range files {
		if !isDataFile(file) && carriesVersion(path.Base(file)) {
			versioned = append(versioned, file)
		}
	}
	sort.Strings(versioned)
	return versioned
}

// dataExtensionList is the sorted, comma-separated list of dataExtensions,
// for the file name check's message.
func dataExtensionList() string {
	var extensions []string
	for extension := range dataExtensions {
		extensions = append(extensions, extension)
	}
	sort.Strings(extensions)
	return strings.Join(extensions, ", ")
}

// checkFileNames fails when the name of a file in files that is not a data
// file carries a version, and when files is empty, because then it would
// pass without looking at anything.
func checkFileNames(files []string) error {
	if len(files) == 0 {
		return fmt.Errorf("the repository file list is empty: the file name check would pass without looking at anything")
	}
	if versioned := versionedFileNames(files); len(versioned) != 0 {
		return fmt.Errorf("file name carries a version (%s): take the version out of the file name; only a data file carries one, under a testdata folder or with the extension %s", strings.Join(versioned, ", "), dataExtensionList())
	}
	return nil
}

func TestNoFileNameButADataFileNameCarriesAVersion(t *testing.T) {
	files, _ := repositoryFiles(t)
	if err := checkFileNames(files); err != nil {
		t.Fatal(err)
	}
}

// TestAgentsRuleStatesWhatTheNameGuardsCheck keeps AGENTS.md's naming rule
// in step with the guards in this file: the rule's sentence on the guards
// names everything they check, the data-only extensions of dataExtensions
// and no other, and what they leave out.
func TestAgentsRuleStatesWhatTheNameGuardsCheck(t *testing.T) {
	var quoted []string
	for _, extension := range strings.Split(dataExtensionList(), ", ") {
		quoted = append(quoted, "`"+extension+"`")
	}
	want := "The guards in `artifact_hygiene_test.go` check folder names, Go package names, import aliases, package-level type and constant names, and the name of every file that is not a data file; for them a data file is one under a `testdata` folder or one with a data-only extension (" + strings.Join(quoted, ", ") + "), so a JSON fixture or schema that carries a version goes under `testdata`. Function and variable names are not checked."
	if rule := mustRead(t, "AGENTS.md"); !strings.Contains(rule, want) {
		t.Fatalf("AGENTS.md's naming rule does not say what the name guards check as %q: state their scope so, naming the extensions of dataExtensions", want)
	}
}

func TestCheckFileNamesFailsOnEachProblem(t *testing.T) {
	const advice = "take the version out of the file name; only a data file carries one, under a testdata folder or with the extension .golden, .hex, .pem, .stdout"
	for _, tc := range []struct {
		name  string
		files []string
		want  string
	}{
		{"empty list", nil, "the repository file list is empty: the file name check would pass without looking at anything"},
		{"one versioned code file", []string{"a/x_v1.go", "a/y.go"}, "file name carries a version (a/x_v1.go): " + advice},
		{"two versioned code files", []string{"b/run_v2.sh", "a/x_v1_test.go"}, "file name carries a version (a/x_v1_test.go, b/run_v2.sh): " + advice},
		{"a doc, a workflow and a config", []string{"c/es_v2.json", ".github/workflows/go_v2.yml", ".docs/design_v2.md"}, "file name carries a version (.docs/design_v2.md, .github/workflows/go_v2.yml, c/es_v2.json): " + advice},
		{"versions only in data files and folders", []string{"a/testdata/header_v1.hex", "a/testdata/config_v2.json", "b/header_v1.hex", "a/v1/x.go"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if err := checkFileNames(tc.files); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkFileNames(%q) = %q, want %q", tc.files, got, tc.want)
			}
		})
	}
}

func TestVersionedFileNamesFindsEveryShape(t *testing.T) {
	got := strings.Join(versionedFileNames([]string{
		"es/admission/claims_schema_v2_test.go",
		"internal/contracts/runtimeconfig/workload_zone_vault_v1.go",
		"scripts/run_V3.sh",
		"scripts/internal/tool_version2.py",
		"x/go1.26_probe.go",
		"top_v1_test.go",
		".examples/x/entrypoint_v2",
		"es/x/Dockerfile.v2",
		"x/v2",
		"es/admission/claims_schema_test.go",
		"es/admission/internal/reliablesubmit/testdata/replay_header_v1.hex",
		"scripts/internal/revocationcarryover/testdata/registry_index_v1.json",
		"x/testdata/probe_v1.go",
		"x/testdata/blob_v1",
		"x/testdata/inner/run_v2.sh",
		"x/notestdata/probe_v1.go",
		"x/testdata_v1.go",
		"x/TestData/probe_v1.go",
		"x/testdata_old/probe_v1.go",
		".examples/x/entrypoint.v2",
		"scripts/tool.2.0",
		"x/run.sh.v1",
		"scripts/firewall_ipv6_v2_test.go",
		"scripts/firewall_ipv6_test.go",
		"scripts/IPv4_rules.sh",
		"x/lib.so.1",
		"x/schema.v2.json",
		"es/x/Dockerfile_v2.dev",
		"x/ipv2_probe.go",
		"x/ownershipv4.go",
		"x/schema_v6.go",
		"x/v2_ipv6.go",
		"x/zip_v4.sh",
		"x/appv6.py",
		"x/claimsv2ipv6.go",
		"x/GZIPv4.sh",
		"x/firewallIPv6_test.go",
		"x/ipv6.2.0.go",
		"x/ip_v4.go",
		"x/schemaIPv2.go",
		"x/claims_v2_firewallIPv6.go",
		"x/firewallIPv6_v2.go",
		"x/firewallIPv6.2.0.go",
		"x/firewallIP_v4.go",
		"x/nat-ipv6addr.sh",
		"x/rules.ipv6.go",
		"x/nat64ipv6.go",
		"x/IPV6_rules.sh",
		"x/parseIpV4Header.go",
		"x/ipv4_ipv6_dual.go",
		"x/serverIPv62.go",
		"x/verIPv62.go",
		"x/versionIPv62.go",
		"x/natIPv6_ipv4.go",
		"x/firewallIPv6v2.go",
		"x/ipv64.2.go",
		"x/firewallIPv64.2.go",
		"x/ip4.2.go",
		"x/natIP4.2.go",
		"x/iv6_rules.sh",
		"x/natIv6.go",
		"x/ipversion_2.go",
		"x/getIPVersion2.go",
		"x/v2aIPv6.go",
		"x/1.2ipv6.go",
		"internal/contracts/evidence/v1/claims.go",
		"x/versions.go",
		".examples/x/entrypoint",
		"es/x/Dockerfile",
		"top_test.go",
		// "ver" counts only where it begins a word.
		"x/driver2.go",
		"x/server_2.go",
		"x/cover_3.sh",
		"x/failOver2.go",
		"x/SERVER_2.sh",
		"x/resolver.2.go",
		"x/fooIPver2.go",
		"x/schemaver2.go",
		"x/schemaVer2.go",
		"x/schemaVER2.go",
		"x/IPVer2.go",
		"x/ipv6ver2.go",
		"x/natIPv6Ver2.go",
		"x/SCHEMA_VER2.sh",
		"x/ver2.go",
		"x/claims.ver2.go",
		"x/server_2ver3.go",
		"x/server2.0.go",
		"x/driver_v2.go",
		"x/conversion2.go",
		"x/claims-ver-2.sh",
		"x/claims_ver.2.go",
		"x/run_2026-12-08.sh",
		"x/rule_pv6.go",
		"x/ruleAIPv6.go",
		// One IP word right after another.
		"x/ipv4ipv6_rules.sh",
		"x/natIPv6IPv4.go",
		"x/IPv6ipv4.go",
		"x/ipv4ipv6v2.go",
		"x/ipv4ipv6_v2.go",
		// Every file but a data file is checked.
		".github/workflows/go_v2.yml",
		".docs/system_overview/design_v2.md",
		"x/design.v2.md",
		".examples/config/es_v2.json",
		"x/nomad_v2.hcl",
		"x/ruleset_v2.nft",
		"x/agent.v2.toml",
		"x/notes_V3.txt",
		"x/build_v2.log",
		"x/runtime_v2.tar.gz",
		"x/header.hex.v2",
		"x/HEADER_V1.HEX",
		"x/replay_header_v1.hex",
		"x/expected_v2.golden",
		"x/x509_v1.stdout",
		"x/cert_v1.pem",
		"x/testdata/config_v2.json",
		"x/testdata/notes_v2.md",
		"go.mod",
		".gitignore",
	}), "\n")
	want := strings.Join([]string{
		".docs/system_overview/design_v2.md",
		".examples/config/es_v2.json",
		".examples/x/entrypoint.v2",
		".examples/x/entrypoint_v2",
		".github/workflows/go_v2.yml",
		"es/admission/claims_schema_v2_test.go",
		"es/x/Dockerfile.v2",
		"es/x/Dockerfile_v2.dev",
		"internal/contracts/runtimeconfig/workload_zone_vault_v1.go",
		"scripts/firewall_ipv6_v2_test.go",
		"scripts/internal/tool_version2.py",
		"scripts/run_V3.sh",
		"scripts/tool.2.0",
		"top_v1_test.go",
		"x/1.2ipv6.go",
		"x/GZIPv4.sh",
		"x/HEADER_V1.HEX",
		"x/IPVer2.go",
		"x/SCHEMA_VER2.sh",
		"x/TestData/probe_v1.go",
		"x/agent.v2.toml",
		"x/appv6.py",
		"x/build_v2.log",
		"x/claims-ver-2.sh",
		"x/claims.ver2.go",
		"x/claims_v2_firewallIPv6.go",
		"x/claims_ver.2.go",
		"x/claimsv2ipv6.go",
		"x/conversion2.go",
		"x/design.v2.md",
		"x/driver_v2.go",
		"x/firewallIP_v4.go",
		"x/firewallIPv6.2.0.go",
		"x/firewallIPv64.2.go",
		"x/firewallIPv6_v2.go",
		"x/firewallIPv6v2.go",
		"x/getIPVersion2.go",
		"x/go1.26_probe.go",
		"x/header.hex.v2",
		"x/ip4.2.go",
		"x/ip_v4.go",
		"x/ipv2_probe.go",
		"x/ipv4ipv6_v2.go",
		"x/ipv4ipv6v2.go",
		"x/ipv6.2.0.go",
		"x/ipv64.2.go",
		"x/ipv6ver2.go",
		"x/ipversion_2.go",
		"x/iv6_rules.sh",
		"x/natIP4.2.go",
		"x/natIPv6Ver2.go",
		"x/natIv6.go",
		"x/nomad_v2.hcl",
		"x/notes_V3.txt",
		"x/notestdata/probe_v1.go",
		"x/ownershipv4.go",
		"x/ruleAIPv6.go",
		"x/rule_pv6.go",
		"x/ruleset_v2.nft",
		"x/run.sh.v1",
		"x/runtime_v2.tar.gz",
		"x/schema.v2.json",
		"x/schemaIPv2.go",
		"x/schemaVER2.go",
		"x/schemaVer2.go",
		"x/schema_v6.go",
		"x/server2.0.go",
		"x/server_2ver3.go",
		"x/testdata_old/probe_v1.go",
		"x/testdata_v1.go",
		"x/v2",
		"x/v2_ipv6.go",
		"x/v2aIPv6.go",
		"x/ver2.go",
		"x/zip_v4.sh",
	}, "\n")
	if got != want {
		t.Fatalf("versioned file names:\n%s\nwant:\n%s", got, want)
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
		"x/ipv6/a.go",
		"x/IPv4/a.go",
		"x/ipv6v2/a.go",
		"x/zipv6/a.go",
		"x/driver2/a.go",
		"x/claimsVer2/a.go",
		"x/ipv4ipv6/a.go",
		"x/IPv6IPv4v2/a.go",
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
		"x/IPv6IPv4v2",
		"x/Version.4",
		"x/claimsVer2",
		"x/claims_ver2",
		"x/go1.26",
		"x/ipv6v2",
		"x/ver_1",
		"x/version0",
		"x/zipv6",
	}, "\n")
	if got != want {
		t.Fatalf("versioned folders:\n%s\nwant:\n%s", got, want)
	}
}

// versionedGoNames returns, sorted, "FILE: package NAME" for every Go file in
// files whose package clause carries a version and "FILE: import alias NAME"
// for every import alias that does. An import path may carry a version (a
// module's /v2 is Go's own rule); only the names this repository chooses are
// checked. Go files under testdata are fixtures, which are data, and are
// skipped. read returns a file's bytes. It fails when a Go file cannot be
// read or parsed, and when files holds no Go file to check.
func versionedGoNames(files []string, read func(string) ([]byte, error)) ([]string, error) {
	fset := token.NewFileSet()
	checked := 0
	var versioned []string
	for _, file := range files {
		if !strings.HasSuffix(file, ".go") || isTestData(file) {
			continue
		}
		source, err := read(file)
		if err != nil {
			return nil, fmt.Errorf("read %s for the Go package name check: %v", file, err)
		}
		syntax, err := parser.ParseFile(fset, file, source, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("parse %s for the Go package name check: %v", file, err)
		}
		checked++
		if carriesVersion(syntax.Name.Name) {
			versioned = append(versioned, file+": package "+syntax.Name.Name)
		}
		for _, spec := range syntax.Imports {
			if spec.Name != nil && carriesVersion(spec.Name.Name) {
				versioned = append(versioned, file+": import alias "+spec.Name.Name)
			}
		}
	}
	if checked == 0 {
		return nil, fmt.Errorf("the repository file list holds no Go file: the Go package name check would pass without looking at anything")
	}
	sort.Strings(versioned)
	return versioned, nil
}

// checkGoNames fails when a Go package name or import alias in files carries
// a version, and when versionedGoNames fails.
func checkGoNames(files []string, read func(string) ([]byte, error)) error {
	versioned, err := versionedGoNames(files, read)
	if err != nil {
		return err
	}
	if len(versioned) != 0 {
		return fmt.Errorf("Go package name or import alias carries a version (%s): take the version out of the name; only data files carry one", strings.Join(versioned, ", "))
	}
	return nil
}

func TestNoGoPackageNameOrImportAliasCarriesAVersion(t *testing.T) {
	files, _ := repositoryFiles(t)
	if err := checkGoNames(files, os.ReadFile); err != nil {
		t.Fatal(err)
	}
}

// goNameSources stands in for the repository's files in the Go name
// self-tests; reading any other file fails.
func goNameSources(sources map[string]string) func(string) ([]byte, error) {
	return func(file string) ([]byte, error) {
		source, ok := sources[file]
		if !ok {
			return nil, fmt.Errorf("no file %s", file)
		}
		return []byte(source), nil
	}
}

func TestVersionedGoNamesFindsEveryShape(t *testing.T) {
	sources := map[string]string{
		"internal/contracts/evidencev1/record.go": "package evidencev1\n",
		"es/x/aliases.go": "package x\n\nimport (\n\t_ \"embed\"\n\t. \"strings\"\n\t\"math/rand/v2\"\n\trand2 \"math/rand\"\n" +
			"\truntimeconfigv1 \"execution-substrate/internal/contracts/runtimeconfig\"\n)\n",
		"top.go":                "package schema_V2\n",
		"x/external_test.go":    "package x_test\n\nimport ev2 \"execution-substrate/x\"\n",
		"x/versions.go":         "package versions\n\nimport rand \"math/rand/v2\"\n",
		"x/evidence.go":         "package evidence\n\nimport runtimeconfig \"execution-substrate/internal/contracts/runtimeconfig\"\n",
		"x/testdata/fixture.go": "package fixturev1\n",
		"x/dotted.go":           "package x\n\nimport (\n\tver_3 \"execution-substrate/x\"\n\t\"fmt\"\n)\n",
		"x/ipv6.go":             "package ipv6\n\nimport ipv4 \"golang.org/x/net/ipv4\"\n",
		"x/ip.go":               "package ip\n\nimport ipv6v2 \"x\"\n",
		"x/gzip.go":             "package ownershipv6\n\nimport gzipv4 \"x\"\n",
		"x/TestData/f.go":       "package fixturev2\n",
		"x/testdata/inner/c.go": "package c\n\nimport schemav1 \"x\"\n",
		"x/dual.go":             "package ipv4ipv6\n\nimport driver2 \"x\"\n",
		"x/camel.go":            "package camel\n\nimport serverVer2 \"x\"\n",
	}
	files := []string{"x/notes_v1.json", "x/run_v2.sh"}
	for file := range sources {
		files = append(files, file)
	}
	got, err := versionedGoNames(files, goNameSources(sources))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"es/x/aliases.go: import alias runtimeconfigv1",
		"internal/contracts/evidencev1/record.go: package evidencev1",
		"top.go: package schema_V2",
		"x/TestData/f.go: package fixturev2",
		"x/camel.go: import alias serverVer2",
		"x/dotted.go: import alias ver_3",
		"x/external_test.go: import alias ev2",
		"x/gzip.go: import alias gzipv4",
		"x/gzip.go: package ownershipv6",
		"x/ip.go: import alias ipv6v2",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("versioned Go names:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestCheckGoNamesFailsOnEachProblem(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   []string
		sources map[string]string
		want    string
	}{
		{"empty list", nil, nil, "the repository file list holds no Go file: the Go package name check would pass without looking at anything"},
		{"no Go file", []string{"a/x.sh", "a/y.json"}, nil, "the repository file list holds no Go file: the Go package name check would pass without looking at anything"},
		{"only Go files under testdata", []string{"a/testdata/x.go"}, nil, "the repository file list holds no Go file: the Go package name check would pass without looking at anything"},
		{"unreadable Go file", []string{"a/x.go"}, nil, "read a/x.go for the Go package name check: no file a/x.go"},
		{"Go file that does not parse", []string{"a/x.go"}, map[string]string{"a/x.go": "packag x\n"}, "parse a/x.go for the Go package name check: a/x.go:1:1: expected 'package', found packag"},
		{"one versioned package", []string{"a/x.go", "a/y.go"}, map[string]string{"a/x.go": "package xv1\n", "a/y.go": "package y\n"}, "Go package name or import alias carries a version (a/x.go: package xv1): take the version out of the name; only data files carry one"},
		{"a package and an alias", []string{"b/y.go", "a/x.go"}, map[string]string{"a/x.go": "package x\n\nimport yv2 \"y\"\n", "b/y.go": "package yv2\n"}, "Go package name or import alias carries a version (a/x.go: import alias yv2, b/y.go: package yv2): take the version out of the name; only data files carry one"},
		{"no version in any name", []string{"a/x.go", "a/x_v1.json"}, map[string]string{"a/x.go": "package x\n\nimport \"math/rand/v2\"\n"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if err := checkGoNames(tc.files, goNameSources(tc.sources)); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkGoNames(%q) = %q, want %q", tc.files, got, tc.want)
			}
		})
	}
}

// versionNumber matches a version and its number in a Go identifier ("V1"
// in operatorV1Digest, "ver_3" in ver_3, "Version2" in configVersion2).
// Submatch 1 is the word and submatch 2 the number. A "ver" counts only
// where it begins a word, as in carriesVersion.
var versionNumber = regexp.MustCompile(`(?i)(v|ver|version)_?([0-9]+)`)

// versionKey is name with the number of each version blanked out: names that
// differ only in their version share a key (operatorV1Digest and
// operatorV2Digest give operatorV#Digest), and names that differ in anything
// else do not (driver2V1 and driver3V1 give driver2V# and driver3V#, because
// the "ver" in driver ends a word). An IP word (ipWords) stays as written: a
// NUL goes between its "v" and its number, so versionNumber cannot match that
// number. ruleIPv4V1 and ruleIPv6V1 stay two names, not two versions of one,
// and so do ruleIPv4V1 and ruleIpv4V1.
func versionKey(name string) string {
	var keepIP strings.Builder
	last := 0
	for _, word := range ipWords(name) {
		keepIP.WriteString(name[last : word[1]-1])
		keepIP.WriteByte(0)
		last = word[1] - 1
	}
	keepIP.WriteString(name[last:])
	marked := keepIP.String()

	var key strings.Builder
	last = 0
	for _, match := range versionNumber.FindAllStringSubmatchIndex(marked, -1) {
		if strings.EqualFold(marked[match[2]:match[3]], "ver") && !verBeginsWord(marked, match[2]) {
			continue
		}
		key.WriteString(marked[last:match[4]])
		key.WriteByte('#')
		last = match[5]
	}
	key.WriteString(marked[last:])
	return key.String()
}

// versionedGoIdentifiers returns, sorted, "FILE: type NAME" or
// "FILE: const NAME" for every package-level type or constant whose name
// carries a version when no other package-level type or constant of the same
// package has the same name with another version. The rule (David
// 2026-12-08): a type or constant name carries a version only where two
// versions of it coexist; otherwise the version belongs in the value or a
// field. A package is a folder and a package name, so an external test
// package (x_test) is its own. Function and variable names are not checked:
// many test names name a version that coexists with another (SQLite schemas
// v3 and v4) without a sibling name, which a name rule cannot tell apart.
// Go files under testdata are fixtures and are skipped. It fails when a Go
// file cannot be read or parsed, and when files holds no Go file.
func versionedGoIdentifiers(files []string, read func(string) ([]byte, error)) ([]string, error) {
	// A pair key is the package (its folder and its package name) and the
	// name's versionKey. Its parts are separate fields, so no two packages
	// share a key (folder k/a with package bc, and k/ab with package c).
	type pairKey struct{ folder, pkg, version string }
	type declared struct {
		file, kind, name string
		key              pairKey
	}
	fset := token.NewFileSet()
	checked := 0
	keys := map[pairKey]map[string]bool{}
	var names []declared
	for _, file := range files {
		if !strings.HasSuffix(file, ".go") || isTestData(file) {
			continue
		}
		source, err := read(file)
		if err != nil {
			return nil, fmt.Errorf("read %s for the Go identifier check: %v", file, err)
		}
		syntax, err := parser.ParseFile(fset, file, source, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s for the Go identifier check: %v", file, err)
		}
		checked++
		for _, decl := range syntax.Decls {
			general, ok := decl.(*ast.GenDecl)
			if !ok || (general.Tok != token.TYPE && general.Tok != token.CONST) {
				continue
			}
			for _, spec := range general.Specs {
				var idents []*ast.Ident
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					idents = []*ast.Ident{spec.Name}
				case *ast.ValueSpec:
					idents = spec.Names
				}
				for _, ident := range idents {
					if !carriesVersion(ident.Name) {
						continue
					}
					key := pairKey{path.Dir(file), syntax.Name.Name, versionKey(ident.Name)}
					if keys[key] == nil {
						keys[key] = map[string]bool{}
					}
					keys[key][ident.Name] = true
					names = append(names, declared{file, general.Tok.String(), ident.Name, key})
				}
			}
		}
	}
	if checked == 0 {
		return nil, fmt.Errorf("the repository file list holds no Go file: the Go identifier check would pass without looking at anything")
	}
	var alone []string
	for _, name := range names {
		if len(keys[name.key]) < 2 {
			alone = append(alone, name.file+": "+name.kind+" "+name.name)
		}
	}
	sort.Strings(alone)
	return alone, nil
}

// checkGoIdentifiers fails when a package-level type or constant name in
// files carries a version that no sibling name shares, and when
// versionedGoIdentifiers fails.
func checkGoIdentifiers(files []string, read func(string) ([]byte, error)) error {
	alone, err := versionedGoIdentifiers(files, read)
	if err != nil {
		return err
	}
	if len(alone) != 0 {
		return fmt.Errorf("type or constant name carries a version that no other version of it shares (%s): take the version out of the name and keep it in the value or a field; a name carries a version only where two versions coexist", strings.Join(alone, ", "))
	}
	return nil
}

func TestNoLoneVersionInATypeOrConstantName(t *testing.T) {
	files, _ := repositoryFiles(t)
	if err := checkGoIdentifiers(files, os.ReadFile); err != nil {
		t.Fatal(err)
	}
}

func TestVersionedGoIdentifiersFindsEveryShape(t *testing.T) {
	sources := map[string]string{
		"a/pair.go":          "package a\n\nconst operatorV1Digest = \"x\"\n\nconst operatorV2Digest = \"y\"\n",
		"a/type.go":          "package a\n\ntype AckV1 struct{}\n",
		"a/block.go":         "package a\n\nconst (\n\tplain            = 1\n\tschemaV1, schemaV2 = \"v1\", \"v2\"\n\tloneV3           = 3\n)\n",
		"a/words.go":         "package a\n\nconst schemaVer_3 = 3\n\nconst schemaVer_4 = 4\n\ntype ConfigVersion2 struct{}\n\ntype ConfigVersion3 struct{}\n\nconst limitV10 = 10\n\nconst limitV11 = 11\n",
		"a/sep.go":           "package a\n\nconst sepVer_1 = 1\n\nconst sepVer2 = 2\n",
		"a/migrate.go":       "package a\n\nconst migrateV1ToV2 = 1\n\nconst migrateV2ToV3 = 2\n",
		"a/ip.go":            "package a\n\nconst firewallIPv6 = 1\n\nconst ruleIPv6V2 = 2\n\nconst ruleIPv4V1 = 1\n\nconst ruleIPv6V1 = 1\n\nconst rulaIPv6V3 = 3\n",
		"a/other.go":         "package a\n\nfunc parseV1() {}\n\nvar cacheV1 = 1\n\nfunc g() {\n\tconst localV1 = 1\n\t_ = localV1\n}\n",
		"a/external_test.go": "package a_test\n\nconst operatorV3Digest = 3\n",
		"b/b.go":             "package b\n\nconst operatorV3Digest = 3\n\ntype (\n\tplainType struct{}\n\tHelloV1   struct{}\n)\n",
		"a/testdata/t.go":    "package t\n\ntype FixtureV1 struct{}\n",
		"top.go":             "package root\n\nconst topV1 = 1\n",
		"c/c.go":             "package b\n\ntype HelloV2 struct{}\n",
		"d/snap_linux.go":    "package d\n\ntype snapV1 struct{}\n",
		"d/snap_other.go":    "package d\n\ntype snapV1 struct{}\n",
		"e/start.go":         "package e\n\nconst ipv4V1 = 1\n\nconst ipv6V1 = 1\n\nconst ipv7V2 = 2\n",
		"f/sep.go":           "package f\n\nconst rule_ipv4_v1 = 1\n\nconst rule_ipv6_v1 = 1\n",
		"g/upper.go":         "package g\n\nconst rule_IPV4_V1 = 1\n\nconst rule_IPV6_V1 = 1\n",
		"h/camel.go":         "package h\n\nconst ruleIpv4V1 = 1\n\nconst ruleIpv6V1 = 1\n\nconst ruleIPv6V2 = 2\n\nconst ruleIpv7V2 = 2\n",
		"i/word.go":          "package i\n\nconst limitV1 = 1\n\nconst limitVersion2 = 2\n",
		"x/pkg/p.go":         "package pkg\n\nconst tokenV1 = 1\n",
		"y/pkg/p.go":         "package pkg\n\nconst tokenV2 = 2\n",
		"x/one/p.go":         "package pkg\n\nconst tokenV3 = 3\n",
		"j/j.go":             "package j\n\nconst _testTokenV1 = 1\n",
		"j/j_test.go":        "package j_test\n\nconst TokenV2 = 2\n",
		"k/a/x.go":           "package bc\n\nconst fooV1 = 1\n",
		"k/ab/x.go":          "package c\n\nconst fooV2 = 2\n",
		"l/driver.go":        "package l\n\nconst driver2V1 = 1\n\nconst driver3V1 = 1\n\nconst serverV1 = 1\n\nconst serverV2 = 2\n",
		"m/nat.go":           "package m\n\nconst natIPv4IPv6V1 = 1\n\nconst natIPv4IPv4V1 = 1\n",
	}
	files := []string{"a/notes_v1.json"}
	for file := range sources {
		files = append(files, file)
	}
	got, err := versionedGoIdentifiers(files, goNameSources(sources))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a/block.go: const loneV3",
		"a/external_test.go: const operatorV3Digest",
		"a/ip.go: const rulaIPv6V3",
		"a/ip.go: const ruleIPv4V1",
		"a/sep.go: const sepVer2",
		"a/sep.go: const sepVer_1",
		"a/type.go: type AckV1",
		"b/b.go: const operatorV3Digest",
		"b/b.go: type HelloV1",
		"c/c.go: type HelloV2",
		"d/snap_linux.go: type snapV1",
		"d/snap_other.go: type snapV1",
		"e/start.go: const ipv4V1",
		"e/start.go: const ipv6V1",
		"e/start.go: const ipv7V2",
		"f/sep.go: const rule_ipv4_v1",
		"f/sep.go: const rule_ipv6_v1",
		"g/upper.go: const rule_IPV4_V1",
		"g/upper.go: const rule_IPV6_V1",
		"h/camel.go: const ruleIPv6V2",
		"h/camel.go: const ruleIpv4V1",
		"h/camel.go: const ruleIpv6V1",
		"h/camel.go: const ruleIpv7V2",
		"i/word.go: const limitV1",
		"i/word.go: const limitVersion2",
		"j/j.go: const _testTokenV1",
		"j/j_test.go: const TokenV2",
		"k/a/x.go: const fooV1",
		"k/ab/x.go: const fooV2",
		"l/driver.go: const driver2V1",
		"l/driver.go: const driver3V1",
		"m/nat.go: const natIPv4IPv4V1",
		"m/nat.go: const natIPv4IPv6V1",
		"top.go: const topV1",
		"x/one/p.go: const tokenV3",
		"x/pkg/p.go: const tokenV1",
		"y/pkg/p.go: const tokenV2",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lone versioned Go identifiers:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestVersionKeyBlanksExactlyTheVersionNumbers checks versionKey name by
// name against the IP-word exemption and the "ver" word rule that the name
// guards use, branch by branch. In each want, "|" stands for the NUL that
// holds an IP word's number apart, so the key keeps it (ruleIPv4V1 and
// ruleIPv6V1 stay two names), and "#" is a version number the key blanks.
// Where the letters "ipv" and a digit are not an IP word (zipv4, ruleipv6,
// rule_ipv5), the digit is a version like any other. A shape that is not an
// IP word must not hide an IP word right after it (rule_ipv1ipv6), every IP
// word in a name is kept, one right after another too (nat_ipv4_to_ipv6V1,
// rule_ipv4ipv6), and a number after the word is not part of it
// (rule_ipv46V1). A number after a "ver" that ends another word is not a
// version (driver2V1).
func TestVersionKeyBlanksExactlyTheVersionNumbers(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		// At the start of the name, in any case.
		{"ipv4Rule", "ipv|4Rule"},
		{"IPv6Rule", "IPv|6Rule"},
		{"IPV4Rule", "IPV|4Rule"},
		{"Ipv6Rule", "Ipv|6Rule"},
		{"iPV4Rule", "iPV|4Rule"},
		// After a character that is not a letter.
		{"rule_ipv4", "rule_ipv|4"},
		{"rule_IPV6", "rule_IPV|6"},
		{"rule-ipv4", "rule-ipv|4"},
		{"rule.ipv6", "rule.ipv|6"},
		{"rule9ipv4", "rule9ipv|4"},
		{"rule_ipv4Name", "rule_ipv|4Name"},
		{"rule_ipv4V", "rule_ipv|4V"},
		// With a capital I after a lowercase letter, p and v in any case.
		{"ruleIPv4", "ruleIPv|4"},
		{"ruleIpv6", "ruleIpv|6"},
		{"ruleIPV4", "ruleIPV|4"},
		{"ruleIpV6", "ruleIpV|6"},
		{"ruleIPv4Name", "ruleIPv|4Name"},
		// Not an IP word: the 4 or 6 is a version.
		{"zipv4", "zipv#"},
		{"ruleipv6", "ruleipv#"},
		{"RULEIPV4", "RULEIPV#"},
		{"ruleXIPv6", "ruleXIPv#"},
		{"rule_ipv5", "rule_ipv#"},
		{"ruleIPv5", "ruleIPv#"},
		// A number after the word is not part of it.
		{"rule_ipv62", "rule_ipv|62"},
		{"ruleIPv62", "ruleIPv|62"},
		{"ruleIPv4.2", "ruleIPv|4.2"},
		{"rule_ipv46V1", "rule_ipv|46V#"},
		{"ruleIPv46V1", "ruleIPv|46V#"},
		// Every IP word in a name.
		{"nat_ipv4_to_ipv6V1", "nat_ipv|4_to_ipv|6V#"},
		{"natIPv4ToIPv6V1", "natIPv|4ToIPv|6V#"},
		// A shape that is not an IP word, right before one, does not hide it.
		{"rule_ipv1ipv6", "rule_ipv#ipv|6"},
		{"rule_ipvxIPv6", "rule_ipvxIPv|6"},
		{"rule_ip_v4ipv6", "rule_ip_v#ipv|6"},
		{"rule_ip4ipv6", "rule_ip4ipv|6"},
		{"rule_iv4ipv6", "rule_iv#ipv|6"},
		{"ruleIPv1IPv6", "ruleIPv#IPv|6"},
		{"ruleIPvxIPv6", "ruleIPvxIPv|6"},
		{"ruleIp_v4IPv6", "ruleIp_v#IPv|6"},
		{"ruleIP4IPv6", "ruleIP4IPv|6"},
		{"ruleIv4IPv6", "ruleIv#IPv|6"},
		// One IP word right after another: both are kept.
		{"rule_ipv4ipv6", "rule_ipv|4ipv|6"},
		{"ruleIPv4IPv6V1", "ruleIPv|4IPv|6V#"},
		{"ipv6IPv4", "ipv|6IPv|4"},
		{"ruleipv4ipv6", "ruleipv#ipv|6"},
		// A "ver" counts only where it begins a word, as in carriesVersion.
		{"driver2V1", "driver2V#"},
		{"server_2", "server_2"},
		{"failOver2", "failOver2"},
		{"SERVER_2", "SERVER_2"},
		{"schemaVer2", "schemaVer#"},
		{"schemaVER2", "schemaVER#"},
		{"IPVer2", "IPVer#"},
		{"ver_3", "ver_#"},
		{"rule_ver3", "rule_ver#"},
		{"ruleIPv6ver2", "ruleIPv|6ver#"},
		{"v1ver2", "v#ver#"},
		{"server2ver3", "server2ver#"},
		{"configVersion2", "configVersion#"},
		{"conversion2", "conversion#"},
	} {
		if got := strings.ReplaceAll(versionKey(tc.name), "\x00", "|"); got != tc.want {
			t.Errorf("versionKey(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestCheckGoIdentifiersFailsOnEachProblem(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   []string
		sources map[string]string
		want    string
	}{
		{"empty list", nil, nil, "the repository file list holds no Go file: the Go identifier check would pass without looking at anything"},
		{"no Go file", []string{"a/x.sh"}, nil, "the repository file list holds no Go file: the Go identifier check would pass without looking at anything"},
		{"only Go files under testdata", []string{"a/testdata/x.go"}, nil, "the repository file list holds no Go file: the Go identifier check would pass without looking at anything"},
		{"unreadable Go file", []string{"a/x.go"}, nil, "read a/x.go for the Go identifier check: no file a/x.go"},
		{"Go file that does not parse", []string{"a/x.go"}, map[string]string{"a/x.go": "package x\n\nconst\n"}, "parse a/x.go for the Go identifier check: a/x.go:3:7: expected 'IDENT', found 'EOF'"},
		{"one lone version", []string{"a/x.go"}, map[string]string{"a/x.go": "package x\n\ntype AckV1 struct{}\n"}, "type or constant name carries a version that no other version of it shares (a/x.go: type AckV1): take the version out of the name and keep it in the value or a field; a name carries a version only where two versions coexist"},
		{"a pair in two files of one package", []string{"a/x.go", "a/y.go"}, map[string]string{"a/x.go": "package x\n\nconst kV1 = 1\n", "a/y.go": "package x\n\nconst kV2 = 2\n"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if err := checkGoIdentifiers(tc.files, goNameSources(tc.sources)); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkGoIdentifiers(%q) = %q, want %q", tc.files, got, tc.want)
			}
		})
	}
}
