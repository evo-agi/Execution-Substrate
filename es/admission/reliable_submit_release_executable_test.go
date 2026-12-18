package admission

import (
	"bufio"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

// fileSHA256 is the SHA-256 of the file at path, in lowercase hexadecimal.
func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// procSelfExe reports whether this host has /proc/self/exe, checked by the
// resource, not by the platform's name.
func procSelfExe() bool {
	_, err := os.Stat("/proc/self/exe")
	return err == nil
}

// The executable hash is the SHA-256 of the file this test process runs.
// Where there is no /proc/self/exe the reader fails, so a build there has no
// release.
func TestRunningExecutableSHA256IsTheFileThisProcessRuns(t *testing.T) {
	got, err := runningExecutableSHA256()
	if !procSelfExe() {
		if err == nil {
			t.Fatalf("read an executable hash %q without /proc/self/exe", got)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if want := fileSHA256(t, path); got != want {
		t.Fatalf("runningExecutableSHA256 = %s, want the SHA-256 of %s, %s", got, path, want)
	}
}

// sha256OfFile returns no hash for a file it cannot read as a whole: a
// directory opens and fails on its first read, and a missing file does not
// open. A partial read must not name a release (the SHA-256 of nothing is a
// well-formed hash).
func TestSHA256OfFileReturnsNoHashWhenTheFileCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	if got, err := sha256OfFile(dir); err == nil || got != "" {
		t.Fatalf("a directory gave the hash %q and the error %v", got, err)
	}
	if got, err := sha256OfFile(filepath.Join(dir, "missing")); err == nil || got != "" {
		t.Fatalf("a missing file gave the hash %q and the error %v", got, err)
	}
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := sha256OfFile(path); err != nil ||
		got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256OfFile of abc = %q, %v", got, err)
	}
}

// The helper process of TestRunningExecutableSHA256ReadsTheStartedFile: it
// waits for a line on its standard input, then prints its own executable
// hash. In any other run it does nothing (a skip would have to be listed for
// the CI gate on every runner).
func TestRunningExecutableSHA256Helper(t *testing.T) {
	if os.Getenv("ES_RUNNING_EXECUTABLE_HELPER") != "1" {
		return
	}
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	hash, err := runningExecutableSHA256()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("executable-sha256=" + hash + "\n")
}

// A process hashes the file it was started from, not the file at its path
// when it hashes: a copy of this test binary is started, another file is
// renamed over the copy's path, and only then does the process hash its
// executable (Duet's wave-4 report on release identity, Q5).
func TestRunningExecutableSHA256ReadsTheStartedFile(t *testing.T) {
	if !procSelfExe() {
		t.Skip("no /proc/self/exe: such a build has no release (TestRunningExecutableSHA256IsTheFileThisProcessRuns)")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	started := filepath.Join(dir, "es-copy")
	source, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := os.OpenFile(started, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(copied, source); err != nil {
		t.Fatal(err)
	}
	source.Close()
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	startedHash := fileSHA256(t, started)

	command := exec.Command(started, "-test.run=^TestRunningExecutableSHA256Helper$", "-test.count=1")
	command.Env = append(os.Environ(), "ES_RUNNING_EXECUTABLE_HELPER=1")
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("not the started executable\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, started); err != nil {
		t.Fatal(err)
	}
	if fileSHA256(t, started) == startedHash {
		t.Fatal("control: the file at the started path did not change")
	}
	if _, err := io.WriteString(stdin, "hash now\n"); err != nil {
		t.Fatal(err)
	}
	stdin.Close()
	if err := command.Wait(); err != nil {
		t.Fatalf("helper process: %v\n%s", err, output.String())
	}
	if !strings.Contains(output.String(), "executable-sha256="+startedHash+"\n") {
		t.Fatalf("the process did not hash the file it was started from (%s):\n%s", startedHash, output.String())
	}
}

// Go's build information does not tell apart builds that differ only in what
// git status does not show (an ignored, an excluded, an assume-unchanged or a
// skip-worktree file), in an -overlay, or in -ldflags under -trimpath; and it
// does not record -toolexec. Each such build of a small program from one
// clean commit has build information equal to the plain build's, and, but for
// the -toolexec build, whose tool changes nothing, an executable whose hash
// differs, so its release differs (Duet's wave-4 report on release identity,
// Q5; first run with Go 1.26.12 on 2026-12-17).
func TestReleaseTellsApartBuildsGoBuildInformationDoesNot(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("this test builds from a git checkout: %v", err)
	}
	goPath := filepath.Join(runtime.GOROOT(), "bin", "go")
	root := t.TempDir()
	src, out := filepath.Join(root, "src"), filepath.Join(root, "out")
	for _, dir := range []string{src, out, filepath.Join(root, "home")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "GOFLAGS=-buildvcs=true", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off",
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "HOME="+filepath.Join(root, "home"))
	run := func(name string, args ...string) {
		t.Helper()
		command := exec.Command(name, args...)
		command.Dir, command.Env = src, env
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
		}
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const mainSource = "package main\n\nvar v = \"a\"\n\nfunc main() { println(v) }\n"
	write(filepath.Join(src, "go.mod"), "module example.com/release\n\ngo 1.26\n")
	write(filepath.Join(src, "main.go"), mainSource)
	write(filepath.Join(src, ".gitignore"), "ignored.go\n")
	run(gitPath, "init", "-q", ".")
	run(gitPath, "add", ".")
	run(gitPath, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
		"-c", "maintenance.auto=false", "-c", "gc.auto=0", "commit", "-q", "-m", "base")
	build := func(name string, flags ...string) (string, string) {
		t.Helper()
		binary := filepath.Join(out, name)
		run(goPath, append(append([]string{"build", "-trimpath", "-o", binary}, flags...), ".")...)
		info, err := buildinfo.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		hash := fileSHA256(t, binary)
		release := operationalReleaseOf(func() (*debug.BuildInfo, bool) { return info, true },
			func() (string, error) { return hash, nil })
		if release == "" {
			t.Fatalf("%s: a build of a clean commit has no release:\n%s", name, info)
		}
		return info.String(), release
	}
	baseInfo, baseRelease := build("base")
	changeMain := func(text string) func() func() {
		return func() func() {
			write(filepath.Join(src, "main.go"), text)
			return func() { write(filepath.Join(src, "main.go"), mainSource) }
		}
	}
	for _, variant := range []struct {
		name    string
		prepare func() (undo func())
		flags   []string
		same    bool
	}{
		{name: "an ignored file", prepare: func() func() {
			write(filepath.Join(src, "ignored.go"), "package main\n\nfunc init() { v = \"b\" }\n")
			return func() { os.Remove(filepath.Join(src, "ignored.go")) }
		}},
		{name: "an excluded file", prepare: func() func() {
			exclude := filepath.Join(src, ".git", "info", "exclude")
			before, _ := os.ReadFile(exclude)
			write(exclude, string(before)+"excluded.go\n")
			write(filepath.Join(src, "excluded.go"), "package main\n\nfunc init() { v = \"c\" }\n")
			return func() { os.Remove(filepath.Join(src, "excluded.go")); write(exclude, string(before)) }
		}},
		{name: "an assume-unchanged change", prepare: func() func() {
			undo := changeMain(strings.Replace(mainSource, `"a"`, `"d"`, 1))()
			run(gitPath, "update-index", "--assume-unchanged", "main.go")
			return func() { run(gitPath, "update-index", "--no-assume-unchanged", "main.go"); undo() }
		}},
		{name: "a skip-worktree change", prepare: func() func() {
			undo := changeMain(strings.Replace(mainSource, `"a"`, `"e"`, 1))()
			run(gitPath, "update-index", "--skip-worktree", "main.go")
			return func() { run(gitPath, "update-index", "--no-skip-worktree", "main.go"); undo() }
		}},
		{name: "-ldflags -X under -trimpath", flags: []string{"-ldflags=-X=main.v=f"}},
		{name: "an -overlay", prepare: func() func() {
			replacement := filepath.Join(out, "overlay-main.go")
			write(replacement, strings.Replace(mainSource, `"a"`, `"g"`, 1))
			write(filepath.Join(out, "overlay.json"), `{"Replace":{"`+filepath.ToSlash(filepath.Join(src, "main.go"))+`":"`+filepath.ToSlash(replacement)+`"}}`)
			return func() {}
		}, flags: []string{"-overlay=" + filepath.Join(out, "overlay.json")}},
		{name: "a -toolexec that changes nothing", prepare: func() func() {
			write(filepath.Join(out, "toolexec.sh"), "#!/bin/sh\nexec \"$@\"\n")
			if err := os.Chmod(filepath.Join(out, "toolexec.sh"), 0o755); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, flags: []string{"-toolexec=" + filepath.Join(out, "toolexec.sh")}, same: true},
	} {
		undo := func() {}
		if variant.prepare != nil {
			undo = variant.prepare()
		}
		info, release := build(strings.NewReplacer(" ", "-", "/", "-").Replace(variant.name), variant.flags...)
		undo()
		if info != baseInfo {
			t.Errorf("%s: Go's build information tells it apart now:\n%s\nbase:\n%s\nThe release comment and the handoff document say it does not; update them.", variant.name, info, baseInfo)
		}
		if (release == baseRelease) != variant.same {
			t.Errorf("%s: release equal to the plain build's: %t, want %t", variant.name, release == baseRelease, variant.same)
		}
	}
}
