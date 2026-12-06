package scripts_test

// No script of the repository builds Go code outside the shared build block
// (O93-4 of the AGS upgrade's audits): the remote alpha builds run go build
// only through go_build in the build inputs block, which the AGS upgrade, the
// ES upgrade and the ES binary deployment's build carry word for word
// (TestAGSAndESUpgradesCheckTheBuildInputsAlike), with its fixed environment,
// git settings and checks. A script that runs go build, go run or go install
// anywhere else, in one of the shapes TestGoBuildGuardPatterns lists, fails
// this test, unless goBuildExceptions names it with its reason. A script is
// any file of the repository but Go source whose name ends in .sh, .bash or
// .py, or whose first line starts with "#!" (guardedScript).
//
// It is a text guard, and it does not see every way to run go (S95-2 and
// F95-2 of the audits of PR 95): it reads one line at a time (shell lines
// joined at a trailing backslash), so it misses a command or argument list
// assembled across lines or in variables, a go program held in a variable
// whose name does not hold go (such as "${TOOLCHAIN}", [toolchain,
// "build"] or f"{toolchain} build") or in an expression (f"{cfg['go']}
// build"), eval, and Python that runs a shell string some other way than
// the shapes goBuildPythonShell and goBuildShDashC describe (such as
// shell=1), on the same line. Review remains the check for those.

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
	// or a heredoc in one: go or a versioned go (go1.26.5), a path ending in
	// /go, a variable whose name holds go, such as "${GO}" or "$go_program",
	// or go found by $(command -v go), $(which go) or $(type -P go); with or
	// without go's -C <dir> before the command; the command ends the line or
	// is followed by a space, a quote, a backquote, ;, &, | or ) (O95-12 of
	// check 07 of PR 95: sh -c "env X=1 go build" was not seen).
	goBuildShellCommand = regexp.MustCompile(`(?:^|[\s;&|(` + "`" + `"'/])` +
		`(?:go(?:[0-9][0-9.]*)?|\$\{?[A-Za-z_]*(?:go|GO)[A-Za-z_]*\}?|\$\((?:command\s+-v|which|type\s+-[Pp])\s+go\))` +
		`["']?(?:\s+-C(?:\s+|=)\S+)?\s+(?:build|run|install)(?:[\s"';&|)` + "`" + `]|$)`)
	// The go program in an argument list: go, args.go, go_program, gobin,
	// GO, os.fspath(go), "go" or a quoted path ending in /go, which("go")
	// or shutil.which("go"), or a subscript ["go"].
	goBuildProgram = `(?:\b(?:[A-Za-z_][A-Za-z_0-9]*[._])?(?:go|GO)[A-Za-z_0-9]*\b\)?|["'](?:[^"'\s]*/)?go["']|which\(\s*["']go["']\s*\)|\[\s*["']go["']\s*\])`
	// go build, go run or go install as an argument list: [go, "build", ...],
	// ["go", "build", ...], [go, "-C", repo, "build", ...], [go, *flags,
	// "build", ...], or ["go"] + ["build", ...].
	goBuildArgumentList = regexp.MustCompile(goBuildProgram + `(?:\s*,\s*(?:["']-C["']\s*,\s*[^,\]]+|\*[A-Za-z_][\w.]*))*\s*,\s*["'](?:build|run|install)["']` +
		`|` + goBuildProgram + `\s*\]\s*\+\s*\[\s*["'](?:build|run|install)["']`)
	// In Python, a shell string that holds go build, go run or go install
	// anywhere (after a prefix such as env NAME=value or cd dir &&, too),
	// with go named (go, a versioned go, a path ending in /go), or a shell
	// variable $name or ${name} or an f-string field {name} whose name
	// holds go as in an argument list (goBuildProgram), with or without
	// go's -C <dir> before the command (C95-3 and N95-2 of the rechecks of
	// PR 95, L6-1 and N95-4 of its checks 06 and 07).
	goBuildInString = `["'][^"']*` +
		`(?:\bgo(?:[0-9][0-9.]*)?|\$\{?[A-Za-z_]*(?:go|GO)[A-Za-z_]*\}?|\{(?:[A-Za-z_][A-Za-z_0-9]*[._])?(?:go|GO)[A-Za-z_0-9]*\})` +
		`["']?(?:\s+-C(?:\s+|=)\S+)?\s+(?:build|run|install)\b`
	// A Python line that runs a shell string: os.system, os.popen,
	// subprocess's getoutput or getstatusoutput, asyncio's
	// create_subprocess_shell, shell=True or shlex.split.
	goBuildPythonShell = regexp.MustCompile(`(?:\bos\.(?:system|popen)|\b(?:getoutput|getstatusoutput|create_subprocess_shell)|\bshlex\.split)\s*\(|\bshell\s*=\s*True\b`)
	goBuildShellString = regexp.MustCompile(goBuildInString)
	// The command string of sh, bash, dash, zsh or ksh in an argument
	// list: the shell by name or by any path, or which("bash") and
	// shutil.which("bash"); then any options, with the argument of -o, +o,
	// -O, +O, --rcfile and --init-file, then -c or a flag group holding c
	// (-lc, -ec), an optional "--", and the string, with or without an f,
	// r or b prefix.
	goBuildShell       = `(?:["'](?:[^"'\s]*/)?(?:ba|da|z|k)?sh["']|\bwhich\(\s*["'](?:ba|da|z|k)?sh["']\s*\))`
	goBuildShellOption = `(?:\s*,\s*(?:["'][-+][oO]["']\s*,\s*["'][^"']*["']|["']--(?:rcfile|init-file)["']\s*,\s*["'][^"']*["']|["'][-+][^"']*["']))*`
	goBuildShDashC     = regexp.MustCompile(goBuildShell + goBuildShellOption + `\s*,\s*["']-[A-Za-z]*c[A-Za-z]*["'](?:\s*,\s*["']--["'])?\s*,\s*[rRfFbBuU]{0,2}` + goBuildInString)
)

// guardedScript says whether the guard reads the file rel with contents
// text: any file but Go source whose name ends in .sh, .bash or .py, or
// whose first line starts with "#!".
func guardedScript(rel, text string) bool {
	if strings.HasSuffix(rel, ".go") {
		return false
	}
	return strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".bash") || strings.HasSuffix(rel, ".py") || strings.HasPrefix(text, "#!")
}

// goBuildLine says whether one line of the script name builds Go code. In
// Python, shell commands count only as goBuildPythonShell and
// goBuildShDashC see them, since messages name go build too.
func goBuildLine(name, line string) bool {
	if goBuildArgumentList.MatchString(line) || goBuildShDashC.MatchString(line) {
		return true
	}
	if strings.HasSuffix(name, ".py") {
		return goBuildPythonShell.MatchString(line) && goBuildShellString.MatchString(line)
	}
	return goBuildShellCommand.MatchString(line)
}

// goBuildLines returns the lines of text outside the build inputs block that
// build Go code (goBuildLine), and those inside it, skipping comment lines;
// outside Python, a line that ends in a backslash is read together with the
// next, and named by its first line.
func goBuildLines(name, text string) (outside, inside []string) {
	start, end := sharedBuildBlocks[0][0], sharedBuildBlocks[0][1]
	inBlock := false
	lines := strings.Split(text, "\n")
	for n := 0; n < len(lines); n++ {
		line := lines[n]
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
		first := n
		for !strings.HasSuffix(name, ".py") && strings.HasSuffix(line, "\\") && n+1 < len(lines) {
			n++
			line = strings.TrimSuffix(line, "\\") + " " + lines[n]
		}
		if goBuildLine(name, line) {
			found := name + ":" + itoa(first+1) + ": " + strings.TrimSpace(line)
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
		if !guardedScript(rel, text) {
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
		// The shapes S95-2 and F95-2 of the audits of PR 95 found unseen.
		{"x.sh", `go -C "${repo}" build ./cmd/es`, true},
		{"x.sh", `go -C="${repo}" run ./x`, true},
		{"x.sh", `"$(command -v go)" build ./cmd/es`, true},
		{"x.sh", `$(which go) build ./cmd/es`, true},
		{"x.sh", `$(type -P go) install ./x`, true},
		{"x.sh", `go1.26.5 build ./cmd/es`, true},
		{"x.sh", "go \\\n  build ./cmd/es", true},
		{"x.sh", "env GOTOOLCHAIN=local \\\n  CGO_ENABLED=0 \\\n  go build ./cmd/es", true},
		{"x.py", `subprocess.run("go build -o out ./cmd/es", shell=True)`, true},
		{"x.py", `os.system("go build -o out ./cmd/es")`, true},
		{"x.py", `os.popen(f"go run {tool}")`, true},
		{"x.py", `run(shlex.split("go build ./cmd/es"))`, true},
		{"x.py", `subprocess.run(["sh", "-c", "cd x && go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["/bin/bash", "-c", f"go install {pkg}"])`, true},
		{"x.py", `run(["go", "-C", repo, "build", "./cmd/es"])`, true},
		{"x.py", `run([go, "-C", repo, "build", "./cmd/es"])`, true},
		{"x.py", `run(["go"] + ["build", "./cmd/es"])`, true},
		{"x.py", `run(["go", *flags, "build", "./cmd/es"])`, true},
		{"x.py", `run([gobin, "build", "./cmd/es"])`, true},
		{"x.py", `run([which("go"), "build", "./cmd/es"])`, true},
		{"x.py", `run([shutil.which("go"), "build", "./cmd/es"])`, true},
		{"x.py", `run([cfg["go"], "build", "./cmd/es"])`, true},
		// Python shell strings that do not start with go, and other -c
		// flags (C95-3 and N95-2 of the rechecks of PR 95).
		{"x.py", `os.system("env CGO_ENABLED=0 go build -o out ./cmd/es")`, true},
		{"x.py", `subprocess.run("env GOTOOLCHAIN=local go build ./cmd/es", shell=True)`, true},
		{"x.py", `subprocess.run("cd repo && go build ./cmd/es", shell=True)`, true},
		{"x.py", `os.popen("GOOS=linux go build ./cmd/es")`, true},
		{"x.py", `run(shlex.split("env CGO_ENABLED=0 go build ./cmd/es"))`, true},
		{"x.py", `os.system(f"cd {repo} && /usr/local/go/bin/go install ./x")`, true},
		{"x.py", `subprocess.run(["bash", "-lc", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["/bin/sh", "-ec", "exec go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["zsh", "-c", "go run ./x"])`, true},
		{"x.py", `subprocess.run(["dash", "-c", "env CGO_ENABLED=0 go install ./x"])`, true},
		// Options before -c, shells by any path, go through a variable in a
		// Python shell string, the other shell runners (L6-1 and N95-4 of
		// checks 06 and 07 of PR 95), and a shell command right before a
		// closing quote (O95-12).
		{"x.py", `subprocess.run(["bash", "-e", "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["bash", "-l", "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["bash", "--norc", "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["bash", "-o", "pipefail", "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["bash", "+O", "extglob", "--rcfile", "rc", "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["bash", "-c", "--", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["/usr/local/bin/bash", "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["/opt/homebrew/bin/zsh", "-c", "go run ./x"])`, true},
		{"x.py", `subprocess.run([shutil.which("bash"), "-c", "go build ./cmd/es"])`, true},
		{"x.py", `subprocess.run(["ksh", "-c", "go install ./x"])`, true},
		{"x.py", `subprocess.run(["sh", "-c", rf"go build {pkg}"])`, true},
		{"x.py", `subprocess.run(f"{go} build ./cmd/es", shell=True)`, true},
		{"x.py", `subprocess.run(["sh", "-c", f"{go} build ./cmd/es"])`, true},
		{"x.py", `os.system(f"{self.go_program} install ./x")`, true},
		{"x.py", `subprocess.run("$GO build ./cmd/es", shell=True)`, true},
		{"x.py", `subprocess.run('"${GO}" build ./cmd/es', shell=True)`, true},
		{"x.py", `os.system("go1.26.5 build ./x")`, true},
		{"x.py", `os.system("go -C x build ./x")`, true},
		{"x.py", `os.system ("go build ./cmd/es")`, true},
		{"x.py", `subprocess.getoutput("go build ./cmd/es")`, true},
		{"x.py", `status, out = getstatusoutput("go build ./cmd/es")`, true},
		{"x.py", `await asyncio.create_subprocess_shell("go build ./cmd/es")`, true},
		{"x.sh", `sh -c "env CGO_ENABLED=0 go build"`, true},
		{"x.sh", "out=`go build`", true},
		{"x.py", `os.system("go builder ./x")`, false},
		{"x.py", `subprocess.run(["bash", "-e", "-c", "cargo build"])`, false},
		{"x.py", `subprocess.run(["bash", "script.sh", "-c", "go build ./cmd/es"])`, false},
		{"x.py", `subprocess.run(f"{cargo} build", shell=True)`, false},
		{"x.py", `subprocess.run(["bash", "-c", f"{cargo} build"])`, false},
		{"x.sh", `echo "the go builder"`, false},
		{"x.py", `run([cargo, "build"])`, false},
		{"x.py", `run(["cargo", "build"])`, false},
		{"x.py", `        raise Refusal(f"go build {package} failed: {err}")`, false},
		{"x.sh", `  # go build gets those folders by name`, false},
		{"x.sh", `echo "the go version is"`, false},
		{"x.sh", `cargo build --release`, false},
		{"x.py", `    "build_commands": [f"go build -trimpath -o payload/{name} {package}" for name, package in PAYLOAD],`, false},
		{"x.py", `subprocess.run("cargo build", shell=True)`, false},
		{"x.py", `subprocess.run(["sh", "-c", "cargo build"])`, false},
		{"x.py", `run(["cargo"] + ["build"])`, false},
		{"x.py", `subprocess.run("env CGO_ENABLED=0 cargo build", shell=True)`, false},
		{"x.py", `os.system("go test ./scripts/")`, false},
		{"x.py", `os.system("echo the go version")`, false},
		{"x.py", `subprocess.run(["bash", "-lc", "cargo build"])`, false},
		{"x.sh", `echo "run go test -c, go generate or go vet"`, false},
		{"x.sh", `go test -c -o x ./scripts/`, false},
		{"x.sh", "echo done \\\n  build", false},
		// What the guard does not see (its doc comment names these limits).
		{"x.sh", `"${TOOLCHAIN}" build ./cmd/es`, false},
		{"x.py", `run([toolchain, "build", "./cmd/es"])`, false},
		{"x.py", `subprocess.run(f"{toolchain} build ./cmd/es", shell=True)`, false},
		{"x.py", `subprocess.run(f"{cfg['go']} build ./cmd/es", shell=True)`, false},
		{"x.py", `subprocess.run("go build ./cmd/es", shell=1)`, false},
	} {
		outside, _ := goBuildLines(tc.name, tc.line)
		if got := len(outside) == 1; got != tc.want {
			t.Errorf("%s %q: found %v, want %v", tc.name, tc.line, got, tc.want)
		}
	}
}

// guardedScript reads the files it is meant to read and no other (F95-2:
// with .py dropped from it, every test of the guard passed).
func TestGoBuildGuardScriptFiles(t *testing.T) {
	for _, tc := range []struct {
		rel, text string
		want      bool
	}{
		{"scripts/x.sh", "set -e\n", true},
		{"scripts/x.bash", "set -e\n", true},
		{"scripts/internal/x.py", "import os\n", true},
		{"scripts/tool", "#!/usr/bin/env bash\n", true},
		{"scripts/tool", "#!/usr/bin/python3 -I\n", true},
		{"scripts/x.go", "#!/bin/sh\n", false},
		{"scripts/x.go", "package scripts\n", false},
		{"README.md", "go build ./cmd/es\n", false},
		{"notes.txt", "go build ./cmd/es\n", false},
		{"Makefile", "build:\n\tgo build ./cmd/es\n", false},
	} {
		if got := guardedScript(tc.rel, tc.text); got != tc.want {
			t.Errorf("guardedScript(%q, %q) = %v, want %v", tc.rel, tc.text, got, tc.want)
		}
	}
}
