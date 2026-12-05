package scripts_test

// No script of the repository builds Go code outside the shared build block
// (O93-4 of the AGS upgrade's audits): the remote alpha builds run go build
// only through go_build in the build inputs block, which the AGS upgrade, the
// ES upgrade and the ES binary deployment's build carry word for word
// (TestAGSAndESUpgradesCheckTheBuildInputsAlike), with its fixed environment,
// git settings and checks. A script that runs go build, go run or go install
// anywhere else fails this test, unless goBuildExceptions names it with its
// reason. A script is any file of the repository but Go source whose name
// ends in .sh, .bash or .py, or whose first line starts with "#!".

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// goBuildExceptions are the scripts that may build Go code outside the
// shared build block, each with why.
var goBuildExceptions = map[string]string{
	"scripts/72_supported_local_setup.sh": "supported-local setup: builds es-runtime-support and runs repository helpers " +
		"for the developer's own local Docker setup; root on the box installs nothing it builds",
	"scripts/73_supported_local_proof.sh": "supported-local proof: builds a test binary for the developer's own local " +
		"Docker setup; root on the box installs nothing it builds",
	"scripts/generate_control_plane_dockerfile.sh": "prints the go build lines of a Dockerfile, which run inside the image " +
		"build, not on a host",
}

var (
	// go build, go run or go install as a shell command, in a shell script
	// or a heredoc in one: go, a path ending in /go, or a variable whose name
	// holds go, such as "${GO}" or "$go_program".
	goBuildShellCommand = regexp.MustCompile(`(?:^|[\s;&|(` + "`" + `"'/])(?:go|\$\{?[A-Za-z_]*(?:go|GO)[A-Za-z_]*\}?)["']?\s+(?:build|run|install)(?:\s|$)`)
	// go build, go run or go install as an argument list: [go, "build", ...],
	// ["go", "build", ...], ["/usr/local/go/bin/go", "build", ...],
	// [args.go, "build", ...], [go_program, "build", ...] or
	// [os.fspath(go), "build", ...].
	goBuildArgumentList = regexp.MustCompile(`(?:\b(?:[A-Za-z_][A-Za-z_0-9]*[._])?(?:go|GO)(?:_[A-Za-z_0-9]*)?\b\)?|["'](?:[^"'\s]*/)?go["'])\s*,\s*["'](?:build|run|install)["']`)
)

// goBuildLines returns the lines of text outside the build inputs block that
// build Go code, skipping comment lines. In Python, only argument lists
// count, since messages name go build too.
func goBuildLines(name, text string) (outside, inside []string) {
	start, end := sharedBuildBlocks[0][0], sharedBuildBlocks[0][1]
	inBlock := false
	for n, line := range strings.Split(text, "\n") {
		switch line + "\n" {
		case start:
			inBlock = true
			continue
		case end:
			inBlock = false
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if goBuildArgumentList.MatchString(line) || (!strings.HasSuffix(name, ".py") && goBuildShellCommand.MatchString(line)) {
			found := name + ":" + itoa(n+1) + ": " + strings.TrimSpace(line)
			if inBlock {
				inside = append(inside, found)
			} else {
				outside = append(outside, found)
			}
		}
	}
	return outside, inside
}

func itoa(n int) string {
	digits := ""
	for {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
		if n == 0 {
			return digits
		}
	}
}

func TestScriptsBuildGoOnlyInTheSharedBuildBlock(t *testing.T) {
	root := executionSubstrateRepoRoot
	scripts := 0
	excepted := map[string]bool{}
	var offenders []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if rel == ".git" || rel == ".out" {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || strings.HasSuffix(rel, ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		if !strings.HasSuffix(rel, ".sh") && !strings.HasSuffix(rel, ".bash") && !strings.HasSuffix(rel, ".py") && !strings.HasPrefix(text, "#!") {
			return nil
		}
		scripts++
		outside, inside := goBuildLines(rel, text)
		if strings.Contains(text, sharedBuildBlocks[0][0]) && len(inside) != 1 {
			t.Errorf("%s: the build inputs block runs go build %d times, want once (go_build): %q", rel, len(inside), inside)
		}
		if len(outside) == 0 {
			return nil
		}
		if _, ok := goBuildExceptions[rel]; ok {
			excepted[rel] = true
			return nil
		}
		offenders = append(offenders, outside...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scripts < 50 {
		t.Fatalf("found only %d scripts in %s; the walk would check nothing", scripts, root)
	}
	sort.Strings(offenders)
	for _, line := range offenders {
		t.Errorf("builds Go code outside the shared build block (run it through go_build of the build inputs block, or name the script in goBuildExceptions with its reason): %s", line)
	}
	for rel := range goBuildExceptions {
		if !excepted[rel] {
			t.Errorf("goBuildExceptions names %s, which builds no Go code (any more): delete its line", rel)
		}
	}
	// Each carrier of the shared blocks builds through go_build alone.
	for _, carrier := range sharedBuildBlockCarriers {
		outside, inside := goBuildLines(carrier, mustRead(t, repoPath(carrier)))
		if len(outside) != 0 || len(inside) != 1 {
			t.Errorf("%s runs go build %q outside the build inputs block and %q in it, want once in it", carrier, outside, inside)
		}
	}
}

// The patterns find what they are meant to find, and not the messages and
// comments that name go build.
func TestGoBuildGuardPatterns(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       bool
	}{
		{"x.sh", `  env GOTOOLCHAIN=local CGO_ENABLED=0 go build -o "${out}" ./cmd/es || return 1`, true},
		{"x.sh", `go run ./scripts/internal/signingkeygen`, true},
		{"x.sh", `$(go install example.com/tool@latest)`, true},
		{"x.sh", `        ["env", "GOTOOLCHAIN=local", "go", "build", "-o", out, "./cmd/es"],`, true},
		{"x.py", `    proc = run([args.go, "build", "-trimpath", "-o", out, package])`, true},
		{"x.py", `subprocess.run(["go", "install", "x"])`, true},
		{"x.py", `run([go_program, "build", "./cmd/es"])`, true},
		{"x.py", `run([os.fspath(go), "run", "./x"])`, true},
		{"x.py", `run(["/usr/local/go/bin/go", "build", "./cmd/es"])`, true},
		{"x.py", `run([GO, "build", "./cmd/es"])`, true},
		{"x.sh", `"${GO}" build ./cmd/es`, true},
		{"x.sh", `"$go_program" install ./x`, true},
		{"x.sh", `/usr/local/go/bin/go build ./cmd/es`, true},
		{"x.py", `run([cargo, "build"])`, false},
		{"x.py", `run(["cargo", "build"])`, false},
		{"x.py", `        raise Refusal(f"go build {package} failed: {err}")`, false},
		{"x.sh", `  # go build gets those folders by name`, false},
		{"x.sh", `echo "the go version is"`, false},
		{"x.sh", `cargo build --release`, false},
	} {
		outside, _ := goBuildLines(tc.name, tc.line)
		if got := len(outside) == 1; got != tc.want {
			t.Errorf("%s %q: found %v, want %v", tc.name, tc.line, got, tc.want)
		}
	}
}
