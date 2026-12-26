package scripts_test

import (
	"context"
	"crypto/sha1"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The builds of the service upgrade and the ES upgrade run go with GOWORK=off
// and GOENV=off. Without GOWORK=off, go also uses a go.work file in any
// folder above the clone, which another account can write in /tmp, and the
// godebug and replace lines there change the binaries while their build info
// still names a clean build of the commit (red-team 01 of the AGS upgrade,
// RT93-1). Without GOENV=off, go reads the caller's go env file, whose
// settings (GOAMD64, GOEXPERIMENT, GOPROXY and the like) change the binaries
// the same way. And go runs git status in the clone for the VCS stamp,
// where a core.fsmonitor setting, in the caller's git config or the
// clone's, runs a program as the builder (check 3 of the AGS upgrade,
// T93-1). These tests run each build with the real go, from a clone of a
// small module with a go.work above it, a go env file and a git config in
// the caller's home and a git config in the clone that each name such a
// program, and require binaries that carry nothing of the go.work and the
// go env file, and that no such program ran.

// goWorkGodebug is the setting the go.work above the clone asks for: Go's
// RSA key exchange for TLS, which Go turns off by default.
const goWorkGodebug = "tlsrsakex=1"

// goEnvAMD64 is the GOAMD64 level the caller's go env file asks for; the
// upgrades build for GOAMD64=v1, go's default.
const goEnvAMD64 = "v3"

type isolationClone struct {
	repo, script, commit, goBin, home, tmp string
	goFolders                              []string    // GOCACHE, GOMODCACHE and GOPATH, as environment entries
	monitored                              string      // what the core.fsmonitor programs write when git runs them
	index                                  os.FileInfo // the clone's .git/index before the build
}

// newIsolationClone makes a git clone of a module named execution-substrate
// whose packages are empty main programs, holding the upgrade script at its
// place in the tree, with one commit; writes a go.work above it that uses
// the clone and sets goWorkGodebug; and makes a home folder whose go env
// file sets goEnvAMD64. A build of a package in the clone with go's
// defaults, from that home, carries both settings. The builds use a new Go
// cache, module cache and GOPATH of the test's: the upgrades refuse Go
// folders another account could change, and the host's own cache can hold
// entries that a run under umask 000 left writable by others (the signing
// key rotation's tests make some). For the same reason they use a copy of
// the host's Go of the test's own: the CI runner keeps its Go in folders
// others can write (/opt/hostedtoolcache, 0777), which the upgrades refuse.
func newIsolationClone(t *testing.T, script string, packages []string) *isolationClone {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	if goBin, err = filepath.Abs(goBin); err != nil {
		t.Fatal(err)
	}
	goBin = privateGo(t, goBin)
	base := t.TempDir()
	c := &isolationClone{repo: filepath.Join(base, "repo"), goBin: goBin, home: filepath.Join(t.TempDir(), "home"), tmp: t.TempDir()}
	if err := os.Chmod(c.tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	goDir := t.TempDir()
	for _, folder := range []struct{ key, name string }{{"GOCACHE", "gocache"}, {"GOMODCACHE", "gomodcache"}, {"GOPATH", "gopath"}} {
		path := filepath.Join(goDir, folder.name)
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
		c.goFolders = append(c.goFolders, folder.key+"="+path)
	}
	if err := os.Chmod(goDir, 0o755); err != nil {
		t.Fatal(err)
	}
	c.script = filepath.Join(c.repo, script)
	files := map[string]string{"go.mod": "module execution-substrate\n\ngo 1.26.12\n", script: mustRead(t, repoPath(script))}
	for _, pkg := range packages {
		files[filepath.Join(pkg, "main.go")] = "package main\n\nfunc main() {}\n"
	}
	for name, data := range files {
		path := filepath.Join(c.repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The test process's umask must not decide a mode: the service upgrade
	// refuses a clone others can change.
	if err := filepath.WalkDir(c.repo, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if entry.IsDir() {
			mode = 0o755
		}
		return os.Chmod(path, mode)
	}); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", c.repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
		cmd.Dir = c.repo
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "fixture")
	c.commit = git("rev-parse", "HEAD")
	// A core.fsmonitor program, in the caller's git config and in the
	// clone's, that notes each run. A git status from the home runs the
	// first, and once the clone names its own, that one.
	c.monitored = filepath.Join(t.TempDir(), "fsmonitor-ran")
	monitor := filepath.Join(t.TempDir(), "fsmonitor")
	if err := os.WriteFile(monitor, []byte("#!/bin/sh\necho \"$1\" >> '"+c.monitored+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.home, ".gitconfig"), []byte("[core]\n\tfsmonitor = "+monitor+" home\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status := func() {
		cmd := exec.Command("git", "-C", c.repo, "status", "--porcelain")
		cmd.Dir = c.repo
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + c.home}
		if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
			t.Fatalf("git status from the home: %v %q", err, out)
		}
	}
	status()
	git("config", "core.fsmonitor", monitor+" clone")
	status()
	if got := mustRead(t, c.monitored); !strings.HasPrefix(got, "home\n") || !strings.HasSuffix(got, "clone\n") {
		t.Fatalf("git status from the home ran the core.fsmonitor programs as %q, want home, then clone", got)
	}
	if err := os.Remove(c.monitored); err != nil {
		t.Fatal(err)
	}
	work := "go 1.26.12\n\nuse ./repo\n\ngodebug " + goWorkGodebug + "\n"
	if err := os.WriteFile(filepath.Join(base, "go.work"), []byte(work), 0o644); err != nil {
		t.Fatal(err)
	}
	// Where go reads the go env file from that home: $HOME/.config/go/env on
	// Linux, $HOME/Library/Application Support/go/env on macOS.
	envCmd := exec.Command(goBin, "env", "GOENV")
	envCmd.Dir = t.TempDir()
	envCmd.Env = append(append(os.Environ(), c.goFolders...), "GOENV=", "GOROOT=", "HOME="+c.home, "XDG_CONFIG_HOME=")
	envOut, err := envCmd.Output()
	if err != nil {
		t.Fatalf("go env GOENV: %v", err)
	}
	goEnv := strings.TrimSpace(string(envOut))
	if rel, err := filepath.Rel(c.home, goEnv); err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("go reads the go env file %q from outside the home %s", goEnv, c.home)
	}
	if err := os.MkdirAll(filepath.Dir(goEnv), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goEnv, []byte("GOAMD64="+goEnvAMD64+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// The go.work, the go env file and the clone's core.fsmonitor are
	// armed: go with its defaults, in the clone and from the home, builds
	// with both settings and runs that program.
	// It uses a Go cache of its own, so that the upgrades' builds find only
	// what they add to theirs.
	out := filepath.Join(t.TempDir(), "plain")
	cmd := exec.Command(goBin, "build", "-o", out, "execution-substrate/"+packages[0])
	cmd.Dir = c.repo
	cmd.Env = append(append(os.Environ(), c.goFolders...), "GOWORK=", "GOENV=", "GOROOT=", "GOAMD64=", "GOFLAGS=", "GOTOOLCHAIN=local", "CGO_ENABLED=0",
		"GOOS=linux", "GOARCH=amd64", "HOME="+c.home, "XDG_CONFIG_HOME=", "GOCACHE="+filepath.Join(t.TempDir(), "plain-cache"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build in the clone: %v\n%s", err, output)
	}
	if got := buildSetting(t, out, "DefaultGODEBUG"); got != goWorkGodebug {
		t.Fatalf("a build in the clone carries DefaultGODEBUG %q, want %q from the go.work above it", got, goWorkGodebug)
	}
	if got := buildSetting(t, out, "GOAMD64"); got != goEnvAMD64 {
		t.Fatalf("a build from the home carries GOAMD64 %q, want %q from its go env file", got, goEnvAMD64)
	}
	// go's own git status ran the clone's core.fsmonitor program.
	if got, err := os.ReadFile(c.monitored); err != nil || !strings.Contains(string(got), "clone\n") {
		t.Fatalf("a build in the clone did not run its core.fsmonitor program: %q %v", got, err)
	}
	if err := os.Remove(c.monitored); err != nil {
		t.Fatal(err)
	}
	// git made .git under the test process's umask. Changing the modes
	// also leaves the index's record of the files out of date, so a git
	// status that may write would write it again.
	dropGroupAndOtherWrite(t, c.repo)
	if c.index, err = os.Lstat(filepath.Join(c.repo, ".git", "index")); err != nil {
		t.Fatal(err)
	}
	return c
}

// privateGo copies the GOROOT of the go at goBin, without its tests and test
// data, into a new folder of the test's that only this account can change,
// and returns the go program there, which takes that copy as its GOROOT.
func privateGo(t *testing.T, goBin string) string {
	t.Helper()
	cmd := exec.Command(goBin, "env", "GOROOT")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GOROOT=", "GOENV=off", "GOTOOLCHAIN=local", "GOFLAGS=")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go env GOROOT: %v", err)
	}
	from := strings.TrimSpace(string(out))
	to := filepath.Join(t.TempDir(), "goroot")
	if err := filepath.WalkDir(from, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		switch {
		case entry.IsDir() && entry.Name() == "testdata":
			return fs.SkipDir
		case entry.IsDir():
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			return os.Chmod(target, 0o755)
		case strings.HasSuffix(entry.Name(), "_test.go"):
			return nil
		case !entry.Type().IsRegular():
			return fmt.Errorf("%s is neither a folder nor a regular file", path)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if info.Mode()&0o100 != 0 {
			mode = 0o755
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		return os.Chmod(target, mode)
	}); err != nil {
		t.Fatalf("copy GOROOT: %v", err)
	}
	return filepath.Join(to, "bin", "go")
}

// buildSetting is a setting in a binary's Go build info, or "" when it has
// none.
func buildSetting(t *testing.T, path, key string) string {
	t.Helper()
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	for _, setting := range info.Settings {
		if setting.Key == key {
			return setting.Value
		}
	}
	return ""
}

// build runs the clone's upgrade script's build with the real go, from the
// home, into a new folder, and returns that folder.
func (c *isolationClone) build(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "payload")
	args := append([]string{"-I", "-B", c.script}, upgradeBuildCommand(c.script)...)
	cmd := exec.Command("python3", append(args, "--out", out, "--commit", c.commit, "--go", c.goBin)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(append(os.Environ(), c.goFolders...), "GOWORK=", "GOENV=", "GOAMD64=", "HOME="+c.home, "XDG_CONFIG_HOME=", "TMPDIR="+c.tmp)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	return out
}

func (c *isolationClone) requireUntouched(t *testing.T, out string, names []string) {
	t.Helper()
	if _, err := os.Lstat(c.monitored); err == nil {
		t.Errorf("a core.fsmonitor program ran during the build: %q", mustRead(t, c.monitored))
	}
	// No git of the build wrote the clone's index (GIT_OPTIONAL_LOCKS=0).
	if index, err := os.Lstat(filepath.Join(c.repo, ".git", "index")); err != nil || !os.SameFile(index, c.index) ||
		!index.ModTime().Equal(c.index.ModTime()) {
		t.Errorf("the build wrote the clone's .git/index (%v)", err)
	}
	for _, name := range names {
		path := filepath.Join(out, name)
		if mode := fileMode(t, path); mode != 0o755 {
			t.Errorf("%s has mode %v, want 0755", name, mode)
		}
		if got := buildSetting(t, path, "DefaultGODEBUG"); got != "" {
			t.Errorf("%s carries DefaultGODEBUG %q from the go.work above the clone", name, got)
		}
		if got := buildSetting(t, path, "GOAMD64"); got != "v1" {
			t.Errorf("%s carries GOAMD64 %q, want v1: the caller's go env file reached the build", name, got)
		}
	}
	// The build used none of the caller's Go folders (check 4 of the AGS
	// upgrade, U93-1): go got new ones in the build's root, which the build
	// removed.
	for _, entry := range c.goFolders {
		folder := entry[strings.Index(entry, "=")+1:]
		if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
			t.Errorf("the build used the caller's %s (%d entries, %v)", entry, len(entries), err)
		}
	}
	if entries, err := os.ReadDir(c.tmp); err != nil || len(entries) != 0 {
		t.Errorf("the build left %d entries in the temporary folder (%v)", len(entries), err)
	}
}

func TestAGSUpgradeBuildIgnoresAGoWorkAndAGoEnvFile(t *testing.T) {
	t.Parallel()

	c := newIsolationClone(t, upgradeServicePython, []string{"cmd/ags", "scripts/internal/agsconfigcheck"})
	c.requireUntouched(t, c.build(t), []string{"ags", "agsconfigcheck"})
}

func TestRemoteAlphaUpgradeESBuildIgnoresAGoWorkAndAGoEnvFile(t *testing.T) {
	t.Parallel()

	c := newIsolationClone(t, upgradeESPython, []string{"cmd/es", "cmd/es-runtime-support", "scripts/internal/esconfigcheck"})
	c.requireUntouched(t, c.build(t), []string{"es", "es-runtime-support", "esconfigcheck"})
}

func TestRemoteAlphaDeployESBinariesBuildIgnoresAGoWorkAndAGoEnvFile(t *testing.T) {
	t.Parallel()

	c := newIsolationClone(t, deployBuildPython, []string{"cmd/es", "cmd/es-runtime-support", "scripts/internal/esconfigcheck",
		"scripts/internal/agsconfigcheck", "scripts/internal/egsconfigcheck"})
	c.requireUntouched(t, c.build(t), []string{"es", "es-runtime-support", "esconfigcheck", "agsconfigcheck", "egsconfigcheck"})
}

// The service upgrade, the ES upgrade and the ES binary deployment's build check
// what go builds from, run go build and read the Go build info of what it
// built with the same code: each carries the two blocks between these lines
// word for word.
var sharedBuildBlocks = [][2]string{
	{"# --- build inputs ---\n", "# --- end of build inputs ---\n"},
	{"# --- go build info ---\n", "# --- end of go build info ---\n"},
}

// sharedBuildBlockCarriers are the files that carry the shared build blocks.
var sharedBuildBlockCarriers = []string{upgradeServicePython, upgradeESPython, deployBuildPython}

func TestAGSAndESUpgradesCheckTheBuildInputsAlike(t *testing.T) {
	t.Parallel()

	for _, markers := range sharedBuildBlocks {
		start, end := markers[0], markers[1]
		var blocks []string
		for _, path := range sharedBuildBlockCarriers {
			source := mustRead(t, repoPath(path))
			i, j := strings.Index(source, start), strings.Index(source, end)
			if i < 0 || j < i || strings.Count(source, start) != 1 || strings.Count(source, end) != 1 {
				t.Fatalf("%s does not hold the block %q once", path, strings.TrimSpace(start))
			}
			blocks = append(blocks, source[i:j+len(end)])
		}
		for k := 1; k < len(blocks); k++ {
			if blocks[k] != blocks[0] {
				t.Errorf("the blocks %q of %s and %s differ", strings.TrimSpace(start), sharedBuildBlockCarriers[0], sharedBuildBlockCarriers[k])
			}
		}
		// The block names the files that carry it, and no other (N93-1 of
		// check 5 of the AGS upgrade).
		named := regexp.MustCompile(`scripts/[A-Za-z0-9_./-]+\.[A-Za-z]+`).FindAllString(blocks[0], -1)
		sort.Strings(named)
		named = slices.Compact(named)
		carriers := slices.Sorted(slices.Values(sharedBuildBlockCarriers))
		if !slices.Equal(named, carriers) {
			t.Errorf("the block %q names %v as its carriers, want %v", strings.TrimSpace(start), named, carriers)
		}
	}
}

// The service upgrade, the ES upgrade and the ES binary deployment's build
// read a binary's Go version and build settings. Bad bytes in the version
// must get the same refusal as bad bytes in the settings, not a traceback.
func TestAGSAndESUpgradesGoBuildInfoRefusesANonUTF8Version(t *testing.T) {
	t.Parallel()

	blob := goBinaryWithBuildInfo(string([]byte{0xff})+"go1.26.12",
		"path\texecution-substrate/cmd/es\nmod\texecution-substrate\t(devel)\t\n")
	binaryPath := filepath.Join(t.TempDir(), "es")
	if err := os.WriteFile(binaryPath, blob, 0o755); err != nil {
		t.Fatal(err)
	}
	const probe = `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
try:
    version, main, settings = tool.go_build_info(open(sys.argv[2], "rb").read())
except tool.Refusal as exc:
    print(json.dumps({"refusal": str(exc)}))
except BaseException as exc:
    print(json.dumps({"error": type(exc).__name__ + ": " + str(exc)}))
else:
    print(json.dumps({"accepted": {"version": version, "main": main, "settings": settings}}))
`
	for _, program := range sharedBuildBlockCarriers {
		program := program
		t.Run(filepath.Base(program), func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("python3", "-I", "-B", "-c", probe, repoPath(program), binaryPath)
			cmd.Dir = t.TempDir()
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", program, err, output)
			}
			var got map[string]any
			if err := json.Unmarshal(output, &got); err != nil {
				t.Fatalf("%s printed %q: %v", program, output, err)
			}
			refusal, ok := got["refusal"].(string)
			if !ok || refusal != "the Go build info is not readable" {
				t.Fatalf("%s answered %v, want the refusal %q", program, got, "the Go build info is not readable")
			}
		})
	}
}

const blobProblemProbeTimeout = 60 * time.Second

const blobProblemProbe = `import errno, importlib.util, json, os, stat, sys
spec = importlib.util.spec_from_file_location("tool", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
real_open = os.open
opened = []
def tracked_open(*args, **kwargs):
    fd = real_open(*args, **kwargs)
    opened.append(fd)
    return fd
os.open = tracked_open
real_fdopen = os.fdopen
def tracked_fdopen(fd, *args, **kwargs):
    if stat.S_ISDIR(os.fstat(fd).st_mode):
        raise IsADirectoryError(errno.EISDIR, "Is a directory")
    return real_fdopen(fd, *args, **kwargs)
os.fdopen = tracked_fdopen
try:
    result = tool.blob_problem(sys.argv[2], sys.argv[3].encode("ascii"), sys.argv[4])
except BaseException as exc:
    result = "raised " + type(exc).__name__ + ": " + str(exc)
if result is None:
    result = ""
left_open = []
for fd in opened:
    try:
        os.fstat(fd)
    except OSError as exc:
        if exc.errno == errno.EBADF:
            continue
    left_open.append(fd)
print(json.dumps({"result": result, "left_open": left_open}))
`

func runBlobProblem(t *testing.T, program, path string, mode []byte, oid string) (string, []int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), blobProblemProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", blobProblemProbe, repoPath(program), path, string(mode), oid)
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("%s blob_problem on %s did not finish within %s\n%s", program, path, blobProblemProbeTimeout, output)
	}
	if err != nil {
		t.Fatalf("%s blob_problem on %s: %v\n%s", program, path, err, output)
	}
	var got struct {
		Result   string `json:"result"`
		LeftOpen []int  `json:"left_open"`
	}
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatalf("%s printed %q: %v", program, output, err)
	}
	return got.Result, got.LeftOpen
}

func gitBlobOID(content []byte) string {
	header := fmt.Sprintf("blob %d\x00", len(content))
	return fmt.Sprintf("%x", sha1.Sum(append([]byte(header), content...)))
}

func writeBlobFixture(t *testing.T, path string, content []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

type blobFixture struct {
	path, controlPath string
	mode, controlMode []byte
	oid               string
}

// blob_problem compares a file's kind, git mode, executable bit, no-follow
// open and nonblocking open with the commit's blob and object id. Each row
// gives it the one wrong property its check refuses, with the bytes and
// object id right, and a control with the right kind and mode that it accepts.
func TestScriptsBuildsBlobProblemChecksKindModeAndBits(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name  string
		setup func(t *testing.T, dir string) blobFixture
	}{
		{"link mode on a regular file", func(t *testing.T, dir string) blobFixture {
			data := []byte("target\n")
			path := filepath.Join(dir, "regular")
			writeBlobFixture(t, path, data, 0o644)
			return blobFixture{path: path, controlPath: path, mode: []byte("120000"), controlMode: []byte("100644"), oid: gitBlobOID(data)}
		}},
		{"folder with mode 100755", func(t *testing.T, dir string) blobFixture {
			folder := filepath.Join(dir, "folder")
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			control := filepath.Join(dir, "control")
			writeBlobFixture(t, control, nil, 0o755)
			return blobFixture{path: folder, controlPath: control, mode: []byte("100755"), controlMode: []byte("100755"), oid: gitBlobOID(nil)}
		}},
		{"empty pipe as mode 100644", func(t *testing.T, dir string) blobFixture {
			fifo := filepath.Join(dir, "fifo")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			control := filepath.Join(dir, "control")
			writeBlobFixture(t, control, nil, 0o644)
			return blobFixture{path: fifo, controlPath: control, mode: []byte("100644"), controlMode: []byte("100644"), oid: gitBlobOID(nil)}
		}},
		{"empty pipe as mode 100755", func(t *testing.T, dir string) blobFixture {
			fifo := filepath.Join(dir, "fifo")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(fifo, 0o700); err != nil {
				t.Fatal(err)
			}
			control := filepath.Join(dir, "control")
			writeBlobFixture(t, control, nil, 0o755)
			return blobFixture{path: fifo, controlPath: control, mode: []byte("100755"), controlMode: []byte("100755"), oid: gitBlobOID(nil)}
		}},
		{"link to a file with its bytes", func(t *testing.T, dir string) blobFixture {
			data := []byte("target\n")
			target := filepath.Join(dir, "target")
			writeBlobFixture(t, target, data, 0o644)
			link := filepath.Join(dir, "link")
			if err := os.Symlink("target", link); err != nil {
				t.Fatal(err)
			}
			return blobFixture{path: link, controlPath: target, mode: []byte("100644"), controlMode: []byte("100644"), oid: gitBlobOID(data)}
		}},
		{"plain file for executable mode", func(t *testing.T, dir string) blobFixture {
			data := []byte("payload\n")
			path := filepath.Join(dir, "plain")
			writeBlobFixture(t, path, data, 0o644)
			return blobFixture{path: path, controlPath: path, mode: []byte("100755"), controlMode: []byte("100644"), oid: gitBlobOID(data)}
		}},
		{"executable file for plain mode", func(t *testing.T, dir string) blobFixture {
			data := []byte("payload\n")
			path := filepath.Join(dir, "executable")
			writeBlobFixture(t, path, data, 0o755)
			return blobFixture{path: path, controlPath: path, mode: []byte("100644"), controlMode: []byte("100755"), oid: gitBlobOID(data)}
		}},
	}
	for _, program := range sharedBuildBlockCarriers {
		program := program
		for _, tc := range rows {
			tc := tc
			t.Run(filepath.Base(program)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				fixture := tc.setup(t, t.TempDir())
				result, leftOpen := runBlobProblem(t, program, fixture.path, fixture.mode, fixture.oid)
				if result != "differs from the commit" || len(leftOpen) != 0 {
					t.Fatalf("%s %s: answered %q leaving descriptors %v open, want %q and none open",
						program, tc.name, result, leftOpen, "differs from the commit")
				}
				control, controlOpen := runBlobProblem(t, program, fixture.controlPath, fixture.controlMode, fixture.oid)
				if control != "" || len(controlOpen) != 0 {
					t.Fatalf("%s %s control: answered %q leaving descriptors %v open, want no problem and none open",
						program, tc.name, control, controlOpen)
				}
			})
		}
	}
}

// blob_problem promises to open nothing but a regular file and to answer
// "differs from the commit" for anything else, also where the platform
// refuses to wrap a folder in a file object. No descriptor may stay open.
func TestScriptsBuildsBlobProblemRefusesNonRegularFilesAndLeavesNoDescriptor(t *testing.T) {
	t.Parallel()

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(dir, "folder")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("", "blob-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(socketDir); err != nil {
			t.Errorf("remove socket folder: %v", err)
		}
	})
	socket := filepath.Join(socketDir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, program := range sharedBuildBlockCarriers {
		program := program
		for _, entry := range []struct {
			name string
			path string
		}{
			{"folder", folder},
			{"named pipe", fifo},
			{"socket", socket},
			{"link", link},
		} {
			entry := entry
			t.Run(filepath.Base(program)+"/"+entry.name, func(t *testing.T) {
				t.Parallel()
				result, leftOpen := runBlobProblem(t, program, entry.path, []byte("100644"), strings.Repeat("0", 40))
				if result != "differs from the commit" || len(leftOpen) != 0 {
					t.Fatalf("%s %s answered %q leaving descriptors %v open, want %q and none open",
						program, entry.name, result, leftOpen, "differs from the commit")
				}
			})
		}
	}
}

// buildInputsProbe runs build_input_problems of the upgrade helper at
// argv[1] with BUILD_PATH set to argv[2], for the folders of the JSON object
// in argv[3], and prints the problems as JSON.
const buildInputsProbe = `
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("upgrade", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.BUILD_PATH = sys.argv[2]
a = json.loads(sys.argv[3])
print(json.dumps(m.build_input_problems(os.geteuid(), a["goroot"], a["tmpdir"], a["repo"], a["out"])))
`

// The build checks the folders of its PATH and the git there as it checks
// the Go folders (re-check of the AGS upgrade, D93-3). Making /usr/bin, /bin
// or git writable would change the host, so this test points the block's
// BUILD_PATH at folders of its own (check 3 of the AGS upgrade, S93D-2).
func TestAGSAndESUpgradesCheckThePathFoldersAndGit(t *testing.T) {
	t.Parallel()

	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			base := t.TempDir()
			folder := func(name string) string {
				path := filepath.Join(base, name)
				if err := os.MkdirAll(path, 0o755); err != nil {
					t.Fatal(err)
				}
				return path
			}
			chmod := func(path string, mode os.FileMode) {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			args := map[string]any{
				"goroot": folder("goroot"),
				"tmpdir": folder("tmp"), "repo": filepath.Dir(folder("repo/.git")), "out": filepath.Join(base, "payload"),
			}
			bin, other := folder("bin"), folder("other")
			git := filepath.Join(bin, "git")
			if err := os.WriteFile(git, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			chmod(git, 0o755)
			chmod(base, 0o755)
			raw, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			problems := func() []string {
				t.Helper()
				cmd := exec.Command("python3", "-I", "-B", "-c", buildInputsProbe, repoPath(script), bin+":"+other, string(raw))
				cmd.Dir = base
				output, err := cmd.Output()
				if err != nil {
					t.Fatalf("%v: %s", err, output)
				}
				var got []string
				if err := json.Unmarshal(output, &got); err != nil {
					t.Fatalf("%v: %s", err, output)
				}
				return got
			}
			requireOne := func(want string) {
				t.Helper()
				if got := problems(); len(got) != 1 || got[0] != want {
					t.Fatalf("problems %q, want only %q", got, want)
				}
			}
			if got := problems(); len(got) != 0 {
				t.Fatalf("folders only this account can change were refused: %q", got)
			}
			chmod(other, 0o775)
			requireOne("PATH: " + other + " is writable by its group or others (0775)")
			chmod(other, 0o757)
			requireOne("PATH: " + other + " is writable by its group or others (0757)")
			chmod(other, 0o755)
			chmod(git, 0o775)
			requireOne("git: " + git + " is writable by its group or others (0775)")
			chmod(git, 0o755)
			if err := os.Remove(git); err != nil {
				t.Fatal(err)
			}
			requireOne("PATH: there is no git in " + bin + ":" + other)
		})
	}
}
