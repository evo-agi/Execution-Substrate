package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The AGS upgrade's build runs as the user who builds, on the box, and its
// wrapper guards the clone for every command. These tests run build against
// a throwaway git repository with a fake go, and start the wrapper of a
// copied clone.

// The fake go of the build tests is this test binary run again: a bash
// script at the path given to build as --go records the environment it was
// started with, then execs this binary with this variable set, and init
// answers as go would for the two commands build runs.
const agsUpgradeFakeGoEnv = "AGS_UPGRADE_FAKE_GO"

func init() {
	if os.Getenv(agsUpgradeFakeGoEnv) == "1" {
		os.Exit(agsUpgradeFakeGo(os.Args[1:]))
	}
}

// agsUpgradeFakeGo answers `go env GOVERSION` with FAKE_GOVERSION, and
// `go build ... -o <out> <package>` by writing a binary whose Go build info
// names FAKE_GOVERSION, the package, FAKE_REVISION and FAKE_MODIFIED, with
// the other build settings a real build writes. With build-fails in
// FAKE_GO_STATE the build fails; the build info also carries the lines of
// extra-build-info there. Each call is logged to go-calls there.
func agsUpgradeFakeGo(args []string) int {
	state := os.Getenv("FAKE_GO_STATE")
	if log, err := os.OpenFile(filepath.Join(state, "go-calls"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
		fmt.Fprintln(log, strings.Join(args, " "))
		log.Close()
	}
	switch {
	case len(args) == 2 && args[0] == "env" && args[1] == "GOVERSION":
		fmt.Println(os.Getenv("FAKE_GOVERSION"))
		return 0
	case len(args) >= 4 && args[0] == "build":
		if _, err := os.Stat(filepath.Join(state, "build-fails")); err == nil {
			fmt.Fprintln(os.Stderr, "cmd/ags/main.go:1:1: expected 'package', found 'EOF'")
			return 1
		}
		out, pkg := args[len(args)-2], args[len(args)-1]
		extra, _ := os.ReadFile(filepath.Join(state, "extra-build-info"))
		blob := goBinaryWithBuildInfo(os.Getenv("FAKE_GOVERSION"), "path\texecution-substrate/"+strings.TrimPrefix(pkg, "./")+"\n"+
			"mod\texecution-substrate\t(devel)\t\n"+
			"build\t-buildmode=exe\nbuild\t-compiler=gc\nbuild\t-trimpath=true\nbuild\tCGO_ENABLED=0\nbuild\tGOARCH=amd64\nbuild\tGOOS=linux\n"+
			"build\tGOAMD64=v1\n"+string(extra)+"build\tvcs=git\nbuild\tvcs.revision="+os.Getenv("FAKE_REVISION")+"\n"+
			"build\tvcs.time=2026-12-04T00:00:00Z\nbuild\tvcs.modified="+os.Getenv("FAKE_MODIFIED")+"\n")
		if err := os.WriteFile(out, blob, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(os.Stderr, "fake go: unexpected %v\n", args)
	return 2
}

type agsBuildRepo struct {
	t      *testing.T
	repo   string
	script string
	state  string
	commit string
}

// newAGSBuildRepo makes a throwaway git repository holding the upgrade
// script at its place in the tree and a .gitignore, with one commit.
func newAGSBuildRepo(t *testing.T) *agsBuildRepo {
	t.Helper()
	base := t.TempDir()
	r := &agsBuildRepo{t: t, repo: filepath.Join(base, "repo"), state: filepath.Join(base, "state")}
	r.script = filepath.Join(r.repo, "scripts", "internal", "remote_alpha_upgrade_ags.py")
	for _, dir := range []string{r.state, filepath.Join(r.repo, "scripts"), filepath.Join(r.repo, "scripts", "internal")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(r.repo, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{r.script: mustRead(t, repoPath(upgradeAGSPython)), filepath.Join(r.repo, ".gitignore"): "*.log\n"} {
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.git("init", "-q")
	r.git("add", ".")
	r.git("commit", "-q", "-m", "fixture")
	r.commit = r.git("rev-parse", "HEAD")
	return r
}

func (r *agsBuildRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = r.repo
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// fakeGo writes the fake go with the version and build info it reports.
func (r *agsBuildRepo) fakeGo(version, revision, modified string) string {
	r.t.Helper()
	self, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	path := filepath.Join(r.state, "go")
	script := fmt.Sprintf("#!/bin/bash\nenv > %q\nexport %s=1 FAKE_GO_STATE=%q FAKE_GOVERSION=%q FAKE_REVISION=%q FAKE_MODIFIED=%q\nexec %q \"$@\"\n",
		filepath.Join(r.state, "go-env"), agsUpgradeFakeGoEnv, r.state, version, revision, modified, self)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		r.t.Fatal(err)
	}
	return path
}

func (r *agsBuildRepo) build(goBin, out, commit string, env ...string) (string, string, int) {
	r.t.Helper()
	cmd := exec.Command("python3", "-I", "-B", r.script, "build", "--out", out, "--commit", commit, "--go", goBin)
	cmd.Dir = r.state
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func TestAGSUpgradeBuildMakesAPayloadFromACleanCheckout(t *testing.T) {
	r := newAGSBuildRepo(t)
	goBin := r.fakeGo("go1.26.5", r.commit, "false")
	out := filepath.Join(t.TempDir(), "payload")
	// The caller's settings do not shape the build.
	_, stderr, code := r.build(goBin, out, r.commit, "GOFLAGS=-mod=mod", "GOPROXY=http://proxy.invalid", "GOTOOLCHAIN=auto", "GOWORK=auto", "GOENV=/nonexistent/go-env",
		"CGO_ENABLED=1", "GOINSECURE=*", "GONOSUMDB=*", "LD_PRELOAD=/nonexistent.so")
	if code != 0 {
		t.Fatalf("build: exit %d\n%s", code, stderr)
	}
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, " ") != "ags agsconfigcheck provenance.json" {
		t.Fatalf("payload holds %v", names)
	}
	var prov map[string]any
	if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(out, "provenance.json"))), &prov); err != nil {
		t.Fatal(err)
	}
	if prov["schema"] != "execution-substrate.remote-alpha.ags-upgrade-payload.v1" || prov["commit"] != r.commit ||
		prov["go_version"] != "go1.26.5" || prov["vcs_modified"] != false || len(prov) != 6 {
		t.Fatalf("provenance %v", prov)
	}
	for name, pkg := range map[string]string{"ags": "cmd/ags", "agsconfigcheck": "scripts/internal/agsconfigcheck"} {
		blob, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if prov["sha256"].(map[string]any)[name] != sha256Hex(blob) {
			t.Errorf("%s: sha256 %v", name, prov["sha256"])
		}
		if !bytes.Contains(blob, []byte("path\texecution-substrate/"+pkg+"\n")) {
			t.Errorf("%s is not the build of %s", name, pkg)
		}
		if mode := fileMode(t, filepath.Join(out, name)); mode != 0o755 {
			t.Errorf("%s mode %v", name, mode)
		}
	}
	calls := mustRead(t, filepath.Join(r.state, "go-calls"))
	for _, want := range []string{"env GOVERSION\n", "build -trimpath -buildvcs=true -o " + filepath.Join(out, "ags") + " ./cmd/ags\n",
		"build -trimpath -buildvcs=true -o " + filepath.Join(out, "agsconfigcheck") + " ./scripts/internal/agsconfigcheck\n"} {
		if !strings.Contains(calls, want) {
			t.Errorf("go calls\n%s\nlack %q", calls, want)
		}
	}
	// go gets the fixed settings and only PATH, HOME, GOPATH, GOMODCACHE,
	// GOCACHE and TMPDIR of the caller's. GOWORK=off and GOENV=off keep a
	// go.work file above the clone and the caller's go env file out
	// (TestAGSUpgradeBuildIgnoresAGoWorkAndAGoEnvFile).
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(mustRead(t, filepath.Join(r.state, "go-env"))), "\n") {
		key, value, _ := strings.Cut(line, "=")
		got[key] = value
	}
	for key, want := range map[string]string{"GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64",
		"GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOENV": "off", "LC_ALL": "C"} {
		if got[key] != want {
			t.Errorf("go got %s=%q, want %q", key, got[key], want)
		}
	}
	allowed := map[string]bool{"PATH": true, "HOME": true, "GOPATH": true, "GOMODCACHE": true, "GOCACHE": true, "TMPDIR": true,
		"GOTOOLCHAIN": true, "CGO_ENABLED": true, "GOOS": true, "GOARCH": true, "GOFLAGS": true, "GOWORK": true, "GOENV": true, "LC_ALL": true,
		// bash sets these itself.
		"PWD": true, "SHLVL": true, "_": true, "OLDPWD": true}
	var extra []string
	for key := range got {
		if !allowed[key] {
			extra = append(extra, key)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("go got the caller's %v", extra)
	}
}

func TestAGSUpgradeBuildRefuses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(r *agsBuildRepo) (goBin, out, commit string)
		says    string
	}{
		{"another Go", func(r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.1", r.commit, "false"), "", r.commit
		}, "the build needs go1.26.5, found 'go1.26.1'"},
		{"the checkout is at another commit", func(r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.5", r.commit, "false"), "", strings.Repeat("b", 40)
		}, "the checkout is at " + "%s, not " + strings.Repeat("b", 40)},
		{"an untracked file", func(r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, "stray.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit
		}, "the checkout has uncommitted, untracked or ignored files"},
		{"an ignored file", func(r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, "build.log"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit
		}, "the checkout has uncommitted, untracked or ignored files"},
		{"a changed tracked file", func(r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, ".gitignore"), []byte("*.tmp\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit
		}, "the checkout has uncommitted, untracked or ignored files"},
		{"build info names another commit", func(r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.5", strings.Repeat("c", 40), "false"), "", r.commit
		}, "ags does not carry the commit as a clean build"},
		{"build info says modified", func(r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.5", r.commit, "true"), "", r.commit
		}, "ags does not carry the commit as a clean build"},
		{"build info carries a DefaultGODEBUG", func(r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.state, "extra-build-info"), []byte("build\tDefaultGODEBUG=tlsrsakex=1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit
		}, "ags does not carry exactly the Go build settings this upgrade's build writes: it carries DefaultGODEBUG=tlsrsakex=1"},
		{"the build fails", func(r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.state, "build-fails"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit
		}, "go build ./cmd/ags failed: cmd/ags/main.go:1:1"},
		// The helper's own check of the checkout, the second line behind the
		// wrapper's (mutant M27 of the audits of the AGS upgrade).
		{"the helper is writable by its group", func(r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(r.script, 0o664); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit
		}, "can change the code this upgrade runs: " + "%h is writable by its group or others (0664)"},
		{"a payload folder inside the checkout", func(r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.5", r.commit, "false"), filepath.Join(r.repo, "payload"), r.commit
		}, "the payload folder must be outside the checkout, which must stay clean"},
		{"a short commit", func(r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.5", r.commit, "false"), "", r.commit[:7]
		}, "the commit must be a full lower-case 40-character SHA-1"},
		{"a payload folder that exists", func(r *agsBuildRepo) (string, string, string) {
			out := filepath.Join(t.TempDir(), "payload")
			if err := os.Mkdir(out, 0o755); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.5", r.commit, "false"), out, r.commit
		}, "File exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newAGSBuildRepo(t)
			goBin, out, commit := tc.prepare(r)
			if out == "" {
				out = filepath.Join(t.TempDir(), "payload")
			}
			_, stderr, code := r.build(goBin, out, commit)
			says := strings.ReplaceAll(tc.says, "%h", r.script)
			if strings.Contains(says, "%s") {
				says = fmt.Sprintf(says, r.commit)
			}
			if code != 1 || !strings.Contains(stderr, says) {
				t.Fatalf("build: exit %d, stderr %q, want %q", code, stderr, says)
			}
			if _, err := os.Lstat(filepath.Join(out, "provenance.json")); err == nil {
				t.Fatalf("a refused build wrote provenance")
			}
			if status := r.git("status", "--porcelain", "--ignored"); tc.name != "an untracked file" && tc.name != "an ignored file" &&
				tc.name != "a changed tracked file" && status != "" {
				t.Fatalf("a refused build changed the checkout: %s", status)
			}
		})
	}
}

// The AGS upgrade's wrapper carries the rotation wrapper's clone check word
// for word, apart from the names: the same `..` refusal and the same
// embedded program. A repair of one must reach the other.
func TestAGSUpgradeWrapperGuardMatchesTheRotation(t *testing.T) {
	rotation := mustRead(t, repoPath(rotateSigningKeysWrapper))
	ags := mustRead(t, repoPath(upgradeAGSWrapper))
	parts := func(text string) (string, string) {
		dotdot := regexp.MustCompile(`(?s)\ncase "/\$\{BASH_SOURCE\[0\]\}/" in\n.*?\nesac\n`).FindString(text)
		program := regexp.MustCompile(`(?s)\nexec /usr/bin/python3 -I -B -c '\n.*?\n' "\$\{BASH_SOURCE\[0\]\}" "\$@"\n`).FindString(text)
		return dotdot, program
	}
	rename := strings.NewReplacer(
		"remote alpha signing key rotation refused: ", "remote alpha AGS upgrade refused: ",
		"remote_alpha_rotate_signing_keys.py", "remote_alpha_upgrade_ags.py",
	)
	rotDotDot, rotProgram := parts(rotation)
	agsDotDot, agsProgram := parts(ags)
	if rotDotDot == "" || rotProgram == "" || agsDotDot == "" || agsProgram == "" {
		t.Fatalf("a wrapper lacks its `..` refusal or its embedded program")
	}
	if rename.Replace(rotDotDot) != agsDotDot {
		t.Fatalf("the `..` refusals differ\n--- rotation (names as the AGS upgrade's)\n%s\n--- AGS upgrade\n%s", rename.Replace(rotDotDot), agsDotDot)
	}
	if rename.Replace(rotProgram) != agsProgram {
		t.Fatalf("the embedded programs differ\n--- rotation (names as the AGS upgrade's)\n%s\n--- AGS upgrade\n%s", rename.Replace(rotProgram), agsProgram)
	}
	if !strings.HasPrefix(strings.SplitN(ags, "\n", 2)[1], "# Move the Remote Alpha box's AGS") || !strings.Contains(ags, "\nset -euo pipefail\n") {
		t.Fatalf("the AGS upgrade's wrapper does not start as written")
	}
}

// agsClone is a copy of the AGS upgrade's wrapper and helper in a clone that
// only the user running the tests can change.
type agsClone struct {
	t       *testing.T
	base    string
	scripts string
	wrapper string
	helper  string
	host    string
	bin     string
}

func newAGSClone(t *testing.T) *agsClone {
	t.Helper()
	base := t.TempDir()
	c := &agsClone{t: t, base: base, scripts: filepath.Join(base, "clone", "scripts"), host: t.TempDir(), bin: t.TempDir()}
	c.wrapper = filepath.Join(c.scripts, "remote_alpha_upgrade_ags.sh")
	c.helper = filepath.Join(c.scripts, "internal", "remote_alpha_upgrade_ags.py")
	stub := filepath.Join(c.bin, "systemctl")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Dir(c.scripts), c.scripts, filepath.Join(c.scripts, "internal")} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for src, dst := range map[string]string{upgradeAGSWrapper: c.wrapper, upgradeAGSPython: c.helper} {
		mode := os.FileMode(0o644)
		if dst == c.wrapper {
			mode = 0o755
		}
		if err := os.WriteFile(dst, []byte(mustRead(t, repoPath(src))), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dst, mode); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func (c *agsClone) start(path string, args ...string) (string, string, int) {
	c.t.Helper()
	cmd := exec.Command(path, args...)
	cmd.Dir = c.t.TempDir()
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "AGS_UPGRADE_TEST_") {
			env = append(env, entry)
		}
	}
	cmd.Env = append(env, "AGS_UPGRADE_TEST_SYSTEMCTL="+filepath.Join(c.bin, "systemctl"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			c.t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func (c *agsClone) check(path string) (string, string, int) {
	c.t.Helper()
	return c.start(path, "--host-root", c.host, "check", "--payload", filepath.Join(c.base, "payload"), "--commit", agsUpgradeCommit)
}

const agsDecoyRan = "the AGS upgrade decoy ran"

func TestAGSUpgradeWrapperRefusesACloneOthersCanChange(t *testing.T) {
	passed := func(t *testing.T, label, stdout, stderr string) {
		t.Helper()
		if strings.Contains(stderr, "can change the code the wrapper would run") || !strings.Contains(stdout, `"schema": "`+agsUpgradeSchema+`"`) {
			t.Fatalf("%s: want the wrapper to let check through to its report, got\nstdout %s\nstderr %s", label, stdout, stderr)
		}
	}
	refused := func(t *testing.T, label, stdout, stderr string, code int, want string) {
		t.Helper()
		if code != 1 || stdout != "" || strings.Contains(stdout+stderr, agsDecoyRan) ||
			!strings.Contains(stderr, "remote alpha AGS upgrade refused: ") || !strings.Contains(stderr, want) {
			t.Fatalf("%s: want the wrapper's refusal naming %q, got exit %d\nstdout %s\nstderr %s", label, want, code, stdout, stderr)
		}
	}

	t.Run("a clone only the owner can change passes", func(t *testing.T) {
		c := newAGSClone(t)
		stdout, stderr, _ := c.check(c.wrapper)
		passed(t, "wrapper", stdout, stderr)
	})

	t.Run("a helper replaced through a writable internal folder never runs", func(t *testing.T) {
		c := newAGSClone(t)
		internal := filepath.Join(c.scripts, "internal")
		if err := os.Chmod(internal, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.helper, []byte("print('"+agsDecoyRan+"')\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"--host-root", c.host, "check", "--payload", "/nonexistent", "--commit", agsUpgradeCommit},
			{"build", "--out", filepath.Join(c.base, "payload"), "--commit", agsUpgradeCommit},
		} {
			stdout, stderr, code := c.start(c.wrapper, args...)
			refused(t, args[0], stdout, stderr, code, internal+" is writable by its group or others (0775)")
		}
	})

	t.Run("a symbolic link to the wrapper is refused", func(t *testing.T) {
		c := newAGSClone(t)
		link := filepath.Join(c.base, "ags.sh")
		if err := os.Symlink(c.wrapper, link); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := c.check(link)
		refused(t, "link", stdout, stderr, code, "start it by the path of the clone itself, not through a symbolic link: "+link+" is a symbolic link")
	})

	t.Run("a path with .. is refused", func(t *testing.T) {
		c := newAGSClone(t)
		path := c.scripts + "/internal/../remote_alpha_upgrade_ags.sh"
		stdout, stderr, code := c.check(path)
		refused(t, "dotdot", stdout, stderr, code, `start it by a path without ".." (`+path+`)`)
	})
}
