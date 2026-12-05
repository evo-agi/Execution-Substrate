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

// The builds of the AGS upgrade and the ES upgrade run go with GOWORK=off.
// Without it, go also uses a go.work file in any folder above the clone,
// which another account can write in /tmp, and the godebug and replace
// lines there change the binaries while their build info still names a
// clean build of the commit (red-team 01 of the AGS upgrade, RT93-1). These
// tests run each build with the real go, from a clone of a small module
// with a go.work above it, and require binaries that carry nothing of it.

// goWorkGodebug is the setting the go.work above the clone asks for: Go's
// RSA key exchange for TLS, which Go turns off by default.
const goWorkGodebug = "tlsrsakex=1"

type goWorkClone struct {
	repo, script, commit, goBin string
}

// newGoWorkClone makes a git clone of a module named execution-substrate
// whose packages are empty main programs, holding the upgrade script at
// its place in the tree, with one commit, and writes a go.work above it
// that uses the clone and sets goWorkGodebug. A build of a package in the
// clone with go's defaults carries that setting.
func newGoWorkClone(t *testing.T, script string, packages []string) *goWorkClone {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	if goBin, err = filepath.Abs(goBin); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	c := &goWorkClone{repo: filepath.Join(base, "repo"), goBin: goBin}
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

	// The go.work is armed: go with its defaults, in the clone, builds
	// with its setting.
	out := filepath.Join(t.TempDir(), "plain")
	cmd := exec.Command(goBin, "build", "-o", out, "execution-substrate/"+packages[0])
	cmd.Dir = c.repo
	cmd.Env = append(os.Environ(), "GOWORK=", "GOFLAGS=", "GOTOOLCHAIN=local", "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build in the clone: %v\n%s", err, output)
	}
	if got := defaultGODEBUG(t, out); got != goWorkGodebug {
		t.Fatalf("a build in the clone carries DefaultGODEBUG %q, want %q from the go.work above it", got, goWorkGodebug)
	}
	return c
}

// defaultGODEBUG is the DefaultGODEBUG setting in a binary's Go build info,
// or "" when it has none.
func defaultGODEBUG(t *testing.T, path string) string {
	t.Helper()
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	for _, setting := range info.Settings {
		if setting.Key == "DefaultGODEBUG" {
			return setting.Value
		}
	}
	return ""
}

// build runs the clone's upgrade script's build with the real go into a
// new folder, and returns that folder.
func (c *goWorkClone) build(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "payload")
	cmd := exec.Command("python3", "-I", "-B", c.script, "build", "--out", out, "--commit", c.commit, "--go", c.goBin)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "GOWORK=")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	return out
}

func TestAGSUpgradeBuildIgnoresAGoWorkAbove(t *testing.T) {
	c := newGoWorkClone(t, upgradeAGSPython, []string{"cmd/ags", "scripts/internal/agsconfigcheck"})
	out := c.build(t)
	for _, name := range []string{"ags", "agsconfigcheck"} {
		if got := defaultGODEBUG(t, filepath.Join(out, name)); got != "" {
			t.Errorf("%s carries DefaultGODEBUG %q from the go.work above the clone", name, got)
		}
	}
}

func TestRemoteAlphaUpgradeESBuildIgnoresAGoWorkAbove(t *testing.T) {
	c := newGoWorkClone(t, upgradeESPython, []string{"cmd/es", "cmd/es-runtime-support", "scripts/internal/esconfigcheck"})
	out := c.build(t)
	for _, name := range []string{"es", "es-runtime-support", "esconfigcheck"} {
		if got := defaultGODEBUG(t, filepath.Join(out, name)); got != "" {
			t.Errorf("%s carries DefaultGODEBUG %q from the go.work above the clone", name, got)
		}
	}
}
