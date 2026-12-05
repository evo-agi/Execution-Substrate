package scripts_test

import (
	"debug/buildinfo"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The builds of the AGS upgrade and the ES upgrade run go with GOWORK=off
// and GOENV=off. Without GOWORK=off, go also uses a go.work file in any
// folder above the clone, which another account can write in /tmp, and the
// godebug and replace lines there change the binaries while their build info
// still names a clean build of the commit (red-team 01 of the AGS upgrade,
// RT93-1). Without GOENV=off, go reads the caller's go env file, whose
// settings (GOAMD64, GOEXPERIMENT, GOPROXY and the like) change the binaries
// the same way. These tests run each build with the real go, from a clone of
// a small module with a go.work above it and a go env file in the caller's
// home, and require binaries that carry nothing of either.

// goWorkGodebug is the setting the go.work above the clone asks for: Go's
// RSA key exchange for TLS, which Go turns off by default.
const goWorkGodebug = "tlsrsakex=1"

// goEnvAMD64 is the GOAMD64 level the caller's go env file asks for; the
// upgrades build for GOAMD64=v1, go's default.
const goEnvAMD64 = "v3"

type isolationClone struct {
	repo, script, commit, goBin, home string
	goFolders                         []string // GOCACHE, GOMODCACHE and GOPATH, as environment entries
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
// key rotation's tests make some).
func newIsolationClone(t *testing.T, script string, packages []string) *isolationClone {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	if goBin, err = filepath.Abs(goBin); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	c := &isolationClone{repo: filepath.Join(base, "repo"), goBin: goBin, home: filepath.Join(t.TempDir(), "home")}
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
	files := map[string]string{"go.mod": "module execution-substrate\n\ngo 1.26.5\n", script: mustRead(t, repoPath(script))}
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
	// The test process's umask must not decide a mode: the AGS upgrade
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
		cmd := exec.Command("git", append([]string{"-C", c.repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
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
	work := "go 1.26.5\n\nuse ./repo\n\ngodebug " + goWorkGodebug + "\n"
	if err := os.WriteFile(filepath.Join(base, "go.work"), []byte(work), 0o644); err != nil {
		t.Fatal(err)
	}
	// Where go reads the go env file from that home: $HOME/.config/go/env on
	// Linux, $HOME/Library/Application Support/go/env on macOS.
	envCmd := exec.Command(goBin, "env", "GOENV")
	envCmd.Dir = t.TempDir()
	envCmd.Env = append(append(os.Environ(), c.goFolders...), "GOENV=", "HOME="+c.home, "XDG_CONFIG_HOME=")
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

	// The go.work and the go env file are armed: go with its defaults, in
	// the clone and from the home, builds with both settings.
	// It uses a Go cache of its own, so that the upgrades' builds find only
	// what they add to theirs.
	out := filepath.Join(t.TempDir(), "plain")
	cmd := exec.Command(goBin, "build", "-o", out, "execution-substrate/"+packages[0])
	cmd.Dir = c.repo
	cmd.Env = append(append(os.Environ(), c.goFolders...), "GOWORK=", "GOENV=", "GOAMD64=", "GOFLAGS=", "GOTOOLCHAIN=local", "CGO_ENABLED=0",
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
	return c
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
	cmd := exec.Command("python3", "-I", "-B", c.script, "build", "--out", out, "--commit", c.commit, "--go", c.goBin)
	cmd.Dir = t.TempDir()
	cmd.Env = append(append(os.Environ(), c.goFolders...), "GOWORK=", "GOENV=", "GOAMD64=", "HOME="+c.home, "XDG_CONFIG_HOME=")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	return out
}

func (c *isolationClone) requireUntouched(t *testing.T, out string, names []string) {
	t.Helper()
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
	// go ran with umask 077: what it added to the Go cache is the builder's
	// alone, so the next build does not refuse it.
	cache := strings.TrimPrefix(c.goFolders[0], "GOCACHE=")
	entries := 0
	if err := filepath.WalkDir(cache, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		entries++
		if path != cache && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("go left %s in the Go cache with mode %v", path, info.Mode().Perm())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if entries < 10 {
		t.Errorf("the Go cache holds %d entries: the build did not use it", entries)
	}
}

func TestAGSUpgradeBuildIgnoresAGoWorkAndAGoEnvFile(t *testing.T) {
	c := newIsolationClone(t, upgradeAGSPython, []string{"cmd/ags", "scripts/internal/agsconfigcheck"})
	c.requireUntouched(t, c.build(t), []string{"ags", "agsconfigcheck"})
}

func TestRemoteAlphaUpgradeESBuildIgnoresAGoWorkAndAGoEnvFile(t *testing.T) {
	c := newIsolationClone(t, upgradeESPython, []string{"cmd/es", "cmd/es-runtime-support", "scripts/internal/esconfigcheck"})
	c.requireUntouched(t, c.build(t), []string{"es", "es-runtime-support", "esconfigcheck"})
}

// The AGS upgrade and the ES upgrade check what go builds from with the same
// code: each carries the block between these two lines word for word.
func TestAGSAndESUpgradesCheckTheBuildInputsAlike(t *testing.T) {
	const start, end = "# --- build inputs ---\n", "# --- end of build inputs ---\n"
	var blocks []string
	for _, path := range []string{upgradeAGSPython, upgradeESPython} {
		source := mustRead(t, repoPath(path))
		i, j := strings.Index(source, start), strings.Index(source, end)
		if i < 0 || j < i || strings.Count(source, start) != 1 || strings.Count(source, end) != 1 {
			t.Fatalf("%s does not hold the build inputs block once", path)
		}
		blocks = append(blocks, source[i:j+len(end)])
	}
	if blocks[0] != blocks[1] {
		t.Fatalf("the build inputs blocks of %s and %s differ", upgradeAGSPython, upgradeESPython)
	}
}
