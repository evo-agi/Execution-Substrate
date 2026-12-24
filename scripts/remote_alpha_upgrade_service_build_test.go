package scripts_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// The service upgrade's build runs as the user who builds, on the box, and its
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

// agsUpgradeFakeGo answers `go env GOVERSION` with FAKE_GOVERSION, `go env
// -json <names>` with FAKE_GOROOT as GOROOT and the other names' values in
// its environment, or go's defaults on Linux for those it leaves empty (when
// it runs with GOENV=off), or with the contents of env-json in FAKE_GO_STATE
// when that file exists, and `go build ... -o <out> <package>` by writing a binary whose Go build info
// names FAKE_GOVERSION, the package, FAKE_REVISION and FAKE_MODIFIED, with
// the other build settings a real build writes. With build-fails in
// FAKE_GO_STATE the build fails, saying what that file holds or else a
// compile error; the build info also carries the lines of
// extra-build-info there; with build-changes there, the build overwrites
// the file it names; a line "<package> <main path>" of build-main there
// gives that package's binary another main package path, and a line
// "<package> <go version>" of build-goversion there another Go version in
// its build info (go env GOVERSION still says FAKE_GOVERSION). `go telemetry off` keeps the environment it ran with
// in go-env-telemetry there, or fails with telemetry-fails there. Each call
// is logged to go-calls there, its environment to go-env, its umask to
// go-umask and what its HOME holds to go-home.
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
	case len(args) > 2 && args[0] == "env" && args[1] == "-json":
		// The folders go names must be the ones the build uses, which a go
		// env file does not move.
		if os.Getenv("GOENV") != "off" {
			fmt.Fprintln(os.Stderr, "go env -json ran without GOENV=off")
			return 1
		}
		if fixed, err := os.ReadFile(filepath.Join(state, "env-json")); err == nil {
			fmt.Print(string(fixed))
			return 0
		}
		// go's defaults on Linux, for a name its environment leaves empty.
		defaults := map[string]string{"GOCACHE": filepath.Join(os.Getenv("HOME"), ".cache", "go-build"), "GOPATH": filepath.Join(os.Getenv("HOME"), "go")}
		values := map[string]string{}
		for _, name := range args[2:] {
			if values[name] = os.Getenv(name); values[name] == "" {
				values[name] = defaults[name]
			}
		}
		if values["GOMODCACHE"] == "" {
			gopath := os.Getenv("GOPATH")
			if gopath == "" {
				gopath = defaults["GOPATH"]
			}
			values["GOMODCACHE"] = filepath.Join(strings.Split(gopath, ":")[0], "pkg", "mod")
		}
		values["GOROOT"] = os.Getenv("FAKE_GOROOT")
		data, _ := json.Marshal(values)
		fmt.Println(string(data))
		return 0
	case len(args) == 2 && args[0] == "telemetry" && args[1] == "off":
		if _, err := os.Stat(filepath.Join(state, "telemetry-fails")); err == nil {
			fmt.Fprintln(os.Stderr, "go: failed to set the telemetry mode to off: read-only file system")
			return 1
		}
		env, err := os.ReadFile(filepath.Join(state, "go-env"))
		if err == nil {
			err = os.WriteFile(filepath.Join(state, "go-env-telemetry"), env, 0o600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	case len(args) >= 4 && args[0] == "build":
		if said, err := os.ReadFile(filepath.Join(state, "build-fails")); err == nil {
			if len(said) == 0 {
				said = []byte("cmd/ags/main.go:1:1: expected 'package', found 'EOF'\n")
			}
			os.Stderr.Write(said)
			return 1
		}
		if target, err := os.ReadFile(filepath.Join(state, "build-changes")); err == nil {
			if err := os.WriteFile(string(target), []byte("changed while go built\n"), 0o644); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		out, pkg := args[len(args)-2], args[len(args)-1]
		extra, _ := os.ReadFile(filepath.Join(state, "extra-build-info"))
		mainPath, goVersion := "execution-substrate/"+strings.TrimPrefix(pkg, "./"), os.Getenv("FAKE_GOVERSION")
		for file, value := range map[string]*string{"build-main": &mainPath, "build-goversion": &goVersion} {
			data, _ := os.ReadFile(filepath.Join(state, file))
			for _, line := range strings.Split(string(data), "\n") {
				if name, other, ok := strings.Cut(line, " "); ok && name == pkg {
					*value = other
				}
			}
		}
		blob := goBinaryWithBuildInfo(goVersion, "path\t"+mainPath+"\n"+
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
	tmp    string // the caller's TMPDIR, where the build makes its root
	commit string
	env    []string // the caller's environment beyond the test's, the Go folders and TMPDIR
	// The service that the service upgrade builds, when it is not AGS.
	service string
}

// newAGSBuildRepo makes a throwaway git repository holding the service upgrade
// script at its place in the tree and a .gitignore, with one commit, the
// fake go's GOROOT (goroot in the state folder), the caller's Go folders
// (gocache, gomodcache and gopath there, which the build does not use) and
// the caller's temporary folder, which only this account can change.
func newAGSBuildRepo(t *testing.T) *agsBuildRepo {
	return newBuildRepo(t, upgradeServicePython)
}

// newBuildRepo is newAGSBuildRepo for the upgrade script at script, a path
// of the repository.
func newBuildRepo(t *testing.T, script string) *agsBuildRepo {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &agsBuildRepo{t: t, repo: filepath.Join(base, "repo"), state: filepath.Join(base, "state"), tmp: filepath.Join(base, "tmp")}
	r.script = filepath.Join(r.repo, filepath.FromSlash(script))
	for _, dir := range []string{r.state, r.tmp, filepath.Join(r.repo, "scripts"), filepath.Join(r.repo, "scripts", "internal"),
		filepath.Join(r.state, "goroot"), filepath.Join(r.state, "gocache"), filepath.Join(r.state, "gomodcache"), filepath.Join(r.state, "gopath")} {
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
	for path, data := range map[string]string{r.script: mustRead(t, repoPath(script)), filepath.Join(r.repo, ".gitignore"): "*.log\n"} {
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
	dropGroupAndOtherWrite(t, r.repo)
	return r
}

// dropGroupAndOtherWrite takes the group's and others' write bits off
// everything under root, so that the test process's umask, under which git
// made .git, does not decide whether the build accepts the clone.
func dropGroupAndOtherWrite(t *testing.T, root string) {
	t.Helper()
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.Type()&fs.ModeSymlink != 0 {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return os.Chmod(path, info.Mode().Perm()&^0o022)
	}); err != nil {
		t.Fatal(err)
	}
}

func (r *agsBuildRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...)...)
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
	script := fmt.Sprintf("#!/bin/bash\nenv > %q\numask > %q\nls -A \"$HOME\" > %q 2>&1\nexport %s=1 FAKE_GO_STATE=%q FAKE_GOVERSION=%q FAKE_REVISION=%q FAKE_MODIFIED=%q FAKE_GOROOT=%q\nexec %q \"$@\"\n",
		filepath.Join(r.state, "go-env"), filepath.Join(r.state, "go-umask"), filepath.Join(r.state, "go-home"), agsUpgradeFakeGoEnv, r.state, version, revision, modified, filepath.Join(r.state, "goroot"), self)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		r.t.Fatal(err)
	}
	return path
}

// fakeGoEnvJSON makes the fake go answer `go env -json` with text.
func (r *agsBuildRepo) fakeGoEnvJSON(text string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.state, "env-json"), []byte(text), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// upgradeBuildCommand is the build command of the upgrade script at script:
// the service upgrade's names the service, AGS here; the ES upgrade's and the
// ES binary deployment's build only ES.
func upgradeBuildCommand(script string) []string {
	if filepath.Base(script) == filepath.Base(upgradeServicePython) {
		return []string{"build", "--service", "ags"}
	}
	return []string{"build"}
}

func (r *agsBuildRepo) build(goBin, out, commit string, env ...string) (string, string, int) {
	r.t.Helper()
	command := upgradeBuildCommand(r.script)
	if r.service != "" {
		command = []string{"build", "--service", r.service}
	}
	args := append([]string{"-I", "-B", r.script}, command...)
	cmd := exec.Command("python3", append(args, "--out", out, "--commit", commit, "--go", goBin)...)
	cmd.Dir = r.state
	cmd.Env = append(append(append(os.Environ(), "GOCACHE="+filepath.Join(r.state, "gocache"), "GOMODCACHE="+filepath.Join(r.state, "gomodcache"),
		"GOPATH="+filepath.Join(r.state, "gopath"), "TMPDIR="+r.tmp), r.env...), env...)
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
	t.Parallel()

	r := newAGSBuildRepo(t)
	goBin := r.fakeGo("go1.26.12", r.commit, "false")
	// A payload folder may go into a folder with the sticky bit, as /tmp.
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(shared, "payload")
	// Untracked and ignored files of the checkout do not matter: the build
	// builds the commit in a clone of its own (check 4 of the AGS upgrade,
	// U93-2).
	for name, data := range map[string]string{"stray.txt": "x", "build.log": "x", filepath.Join("scripts", "stray.go"): "package scripts\n"} {
		if err := os.WriteFile(filepath.Join(r.repo, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before := treeListing(t, r.repo)
	// The caller's settings do not shape the build, and git runs from
	// /usr/bin:/bin, not from the caller's PATH, whose git would fail. The
	// caller's git config does not reach git: its trace2 target would record
	// every git run.
	callerBin, gitRan := callerGit(t)
	home, traced := callerGitConfigHome(t, r.repo)
	_, stderr, code := r.build(goBin, out, r.commit, "GOFLAGS=-mod=mod", "GOPROXY=http://proxy.invalid", "GOTOOLCHAIN=auto", "GOWORK=auto", "GOENV=/nonexistent/go-env",
		"PATH="+callerBin+":/nonexistent:"+os.Getenv("PATH"), "CGO_ENABLED=1", "GOINSECURE=*", "GONOSUMDB=*", "LD_PRELOAD=/nonexistent.so", "HOME="+home)
	if code != 0 {
		t.Fatalf("build: exit %d\n%s", code, stderr)
	}
	if _, err := os.Lstat(gitRan); err == nil {
		t.Errorf("the build ran the git in the caller's PATH")
	}
	if _, err := os.Lstat(traced); err == nil {
		t.Errorf("the build's git read the caller's git config")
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
		prov["go_version"] != "go1.26.12" || prov["vcs_modified"] != false || len(prov) != 6 {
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
	// go gets the root's own folders and the fixed settings, and builds in
	// the root's clone, into the root.
	root := requireHermeticGo(t, filepath.Join(r.state, "go-env"), r.tmp, "")
	calls := mustRead(t, filepath.Join(r.state, "go-calls"))
	for _, want := range []string{"env GOVERSION\n", "env -json GOROOT GOMODCACHE\n", "build -trimpath -buildvcs=true -o " + filepath.Join(root, "out", "ags") + " ./cmd/ags\n",
		"build -trimpath -buildvcs=true -o " + filepath.Join(root, "out", "agsconfigcheck") + " ./scripts/internal/agsconfigcheck\n"} {
		if strings.Count(calls, want) != 1 {
			t.Errorf("go calls\n%s\nlack %q once", calls, want)
		}
	}
	if held := mustRead(t, filepath.Join(r.state, "go-home")); held != "" {
		t.Errorf("go's HOME held %q", held)
	}
	// The build did not change the checkout, not even its index.
	if after := treeListing(t, r.repo); after != before {
		t.Errorf("the build changed the checkout:\n%s\nwas\n%s", after, before)
	}
}

// ARS's and EGS's payloads hold their own two programs, built from their own
// packages, under a schema of their own.
func TestServiceUpgradeBuildMakesThePayloadOfTheServiceItNames(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"ars", "egs"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			r := newAGSBuildRepo(t)
			r.service = service
			out := filepath.Join(r.tmp, "payload")
			if _, stderr, code := r.build(r.fakeGo("go1.26.12", r.commit, "false"), out, r.commit); code != 0 {
				t.Fatalf("build: exit %d\n%s", code, stderr)
			}
			files := map[string]string{service: "cmd/" + service, service + "configcheck": "scripts/internal/" + service + "configcheck"}
			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != len(files)+1 {
				t.Fatalf("payload holds %v (%v)", entries, err)
			}
			sums := map[string]any{}
			for name, pkg := range files {
				blob := mustRead(t, filepath.Join(out, name))
				if !strings.Contains(blob, "path\texecution-substrate/"+pkg+"\n") {
					t.Errorf("%s is not the build of %s", name, pkg)
				}
				sums[name] = sha256Hex([]byte(blob))
			}
			var prov map[string]any
			if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(out, "provenance.json"))), &prov); err != nil {
				t.Fatal(err)
			}
			if prov["schema"] != "execution-substrate.remote-alpha."+service+"-upgrade-payload.v1" || !reflect.DeepEqual(prov["sha256"], sums) {
				t.Fatalf("provenance %v, want the SHA-256 values %v", prov, sums)
			}
		})
	}
}

// requireHermeticGo reads the environment the fake go recorded in goEnv at
// its last run (a go build) and requires the build's hermetic one (check 4
// of the AGS upgrade, U93-1 and U93-2): HOME, TMPDIR, GOCACHE, GOMODCACHE
// and GOPATH all new folders of one build root, a folder the build made in
// tmpdir and removed afterwards; go running in the root's clone; GOPROXY
// the caller's module download cache seed (when not "") as a file:// proxy,
// then https://proxy.golang.org; GOSUMDB off; the fixed settings and
// BUILD_GIT_ENV; and nothing else of the caller's; with umask 077. Before
// go builds, the build ran `go telemetry off` once, after the go env probes,
// with the same environment in the root's HOME folder (V93-3 of check 5 of
// the AGS upgrade), so that go build starts no telemetry process in the
// root. It returns the root.
func requireHermeticGo(t *testing.T, goEnv, tmpdir, seed string) string {
	t.Helper()
	readEnv := func(path string) map[string]string {
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(mustRead(t, path)), "\n") {
			key, value, _ := strings.Cut(line, "=")
			got[key] = value
		}
		return got
	}
	got := readEnv(goEnv)
	root := filepath.Dir(got["GOCACHE"])
	if filepath.Dir(root) != tmpdir || !strings.HasPrefix(filepath.Base(root), "remote-alpha-build-") {
		t.Errorf("go got GOCACHE=%q, want a folder of a new build root in %s", got["GOCACHE"], tmpdir)
	}
	proxy := "https://proxy.golang.org"
	if seed != "" {
		proxy = "file://" + seed + "," + proxy
	}
	want := map[string]string{"PATH": "/usr/bin:/bin", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOOS": "linux",
		"GOARCH": "amd64", "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOENV": "off", "GOSUMDB": "off", "LC_ALL": "C",
		"GOPROXY": proxy, "PWD": filepath.Join(root, "clone")}
	// bash names its working folder by the path getcwd gives, which has no
	// symbolic link: on macOS the temporary folders are under /var, a link
	// to /private/var.
	realRoot := root
	if realTmp, err := filepath.EvalSymlinks(tmpdir); err == nil && got["PWD"] == filepath.Join(realTmp, filepath.Base(root), "clone") {
		want["PWD"] = got["PWD"]
		realRoot = filepath.Join(realTmp, filepath.Base(root))
	}
	for _, name := range []string{"HOME", "TMPDIR", "GOCACHE", "GOMODCACHE", "GOPATH"} {
		want[name] = filepath.Join(root, map[string]string{"HOME": "home", "TMPDIR": "tmp", "GOCACHE": "gocache",
			"GOMODCACHE": "gomodcache", "GOPATH": "gopath"}[name])
	}
	for key, value := range buildGitEnv {
		want[key] = value
	}
	requireEnv := func(what string, got map[string]string) {
		t.Helper()
		for key, value := range want {
			if got[key] != value {
				t.Errorf("%s got %s=%q, want %q", what, key, got[key], value)
			}
		}
		var extra []string
		for key := range got {
			// bash sets these itself.
			if _, ok := want[key]; !ok && key != "SHLVL" && key != "_" && key != "OLDPWD" {
				extra = append(extra, key)
			}
		}
		sort.Strings(extra)
		if len(extra) > 0 {
			t.Errorf("%s got the caller's %v", what, extra)
		}
	}
	requireEnv("go build", got)
	if umask := strings.TrimSpace(mustRead(t, filepath.Join(filepath.Dir(goEnv), "go-umask"))); umask != "0077" {
		t.Errorf("go build ran with umask %s, want 0077", umask)
	}
	// go telemetry off ran once, after the go env probes and before go
	// built, with go build's environment, in the root's HOME folder.
	calls := strings.Split(strings.TrimSpace(mustRead(t, filepath.Join(filepath.Dir(goEnv), "go-calls"))), "\n")
	run := calls
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i] == "env GOVERSION" {
			run = calls[i:]
			break
		}
	}
	builds := 0
	for _, call := range run[min(3, len(run)):] {
		if strings.HasPrefix(call, "build ") {
			builds++
		}
	}
	if len(run) < 4 || run[1] != "env -json GOROOT GOMODCACHE" || run[2] != "telemetry off" || builds != len(run)-3 {
		t.Errorf("go calls of the last build %q, want the go env probes, telemetry off and then only go builds", run)
	}
	want["PWD"] = filepath.Join(realRoot, "home")
	requireEnv("go telemetry off", readEnv(filepath.Join(filepath.Dir(goEnv), "go-env-telemetry")))
	requireNoBuildRoot(t, tmpdir)
	return root
}

// treeListing lists every path under root with its mode, and the SHA-256
// of each regular file, so that two listings differ when anything there
// changed.
func treeListing(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		fmt.Fprintf(&b, "%s %v", rel, info.Mode())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " %s", sha256Hex(data))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// requireNoBuildRoot requires that no build root is left in tmpdir.
func requireNoBuildRoot(t *testing.T, tmpdir string) {
	t.Helper()
	entries, err := os.ReadDir(tmpdir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "remote-alpha-build-") {
			t.Errorf("the build left its root %s", filepath.Join(tmpdir, entry.Name()))
		}
	}
}

// callerGit makes a folder for the front of a caller's PATH holding a git
// that leaves a file and fails, and returns the folder and that file.
func callerGit(t *testing.T) (dir, ran string) {
	t.Helper()
	dir = t.TempDir()
	ran = filepath.Join(t.TempDir(), "git-ran")
	path := filepath.Join(dir, "git")
	if err := os.WriteFile(path, []byte(fmt.Sprintf("#!/bin/sh\n: > %q\nexit 1\n", ran)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, ran
}

// buildGitEnv is what the build adds to the environment of go and of every
// git it runs: no system or global git config and no system attributes, no
// replace objects, no optional locks or prompts, and core.fsmonitor, hooks
// and automatic maintenance off at the command scope. The tests pin each
// value here. A git of 2.47 or later would start automatic maintenance in
// the background after git fetch, which wrote in a build root that was
// being removed on macOS's runner; Linux runners' git is older, so only
// the pin holds that here. What only
// some have no case for: GIT_CONFIG_NOSYSTEM and GIT_ATTR_NOSYSTEM keep out
// /etc files, which a test would have to change on the host; no git the
// build runs (status, log, rev-parse, ls-tree) runs a hook, so
// core.hooksPath guards git runs that go makes for a module fetch, as
// GIT_TERMINAL_PROMPT does; and the S_ISREG test in clone_tree_problems
// sits behind the clone check, which refuses anything but folders and
// regular files first (check 3 of the AGS upgrade, T93-1).
var buildGitEnv = map[string]string{"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
	"GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "4",
	"GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false", "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
	"GIT_CONFIG_KEY_2": "maintenance.auto", "GIT_CONFIG_VALUE_2": "false", "GIT_CONFIG_KEY_3": "gc.auto", "GIT_CONFIG_VALUE_3": "0"}

// callerGitConfigHome makes a home folder for the caller whose git config
// sends git's trace2 events to a file, and shows that a git run from that
// home writes it. It returns the home and that file, which no git of the
// build may write.
func callerGitConfigHome(t *testing.T, repo string) (home, traced string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "home")
	traced = filepath.Join(t.TempDir(), "git-trace")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[trace2]\n\teventTarget = "+traced+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", repo, "rev-parse", "HEAD")
	cmd.Dir = repo
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_CONFIG_GLOBAL=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+home, "XDG_CONFIG_HOME=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git rev-parse from the caller's home: %v %s", err, out)
	}
	if _, err := os.Lstat(traced); err != nil {
		t.Fatalf("a git run from the caller's home did not read its git config: %v", err)
	}
	if err := os.Remove(traced); err != nil {
		t.Fatal(err)
	}
	return home, traced
}

// go build gets none of the caller's Go folders, not even ones another
// account could change, and no HOME of the caller's: only new folders of the
// build's root (check 4 of the AGS upgrade, U93-1; S94-2). The caller's
// module download cache is only a source of modules that go checks against
// the commit's go.sum. go env names it from the caller's HOME when the
// caller sets no Go folder.
func TestAGSAndESUpgradesGiveGoOnlyTheBuildRootsFolders(t *testing.T) {
	t.Parallel()

	for _, script := range []string{upgradeServicePython, upgradeESPython} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			t.Parallel()

			r := newBuildRepo(t, script)
			goBin := r.fakeGo("go1.26.12", r.commit, "false")
			home := filepath.Join(t.TempDir(), "home")
			seed := filepath.Join(home, "go", "pkg", "mod", "cache", "download")
			for _, dir := range []string{filepath.Join(home, ".cache", "go-build"), seed} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// Folders another account could change, which the earlier
			// build refused, do not matter now.
			for _, dir := range []string{filepath.Join(home, ".cache", "go-build"), filepath.Join(r.state, "gocache"), filepath.Join(r.state, "gomodcache")} {
				if err := os.Chmod(dir, 0o777); err != nil {
					t.Fatal(err)
				}
			}
			out := filepath.Join(t.TempDir(), "payload")
			if _, stderr, code := r.build(goBin, out, r.commit, "HOME="+home, "GOCACHE=", "GOMODCACHE=", "GOPATH="); code != 0 {
				t.Fatalf("build: exit %d\n%s", code, stderr)
			}
			requireHermeticGo(t, filepath.Join(r.state, "go-env"), r.tmp, seed)
			if _, stderr, code := r.build(goBin, filepath.Join(t.TempDir(), "payload"), r.commit); code != 0 {
				t.Fatalf("build with the caller's Go folders: exit %d\n%s", code, stderr)
			}
			requireHermeticGo(t, filepath.Join(r.state, "go-env"), r.tmp, "")
			for _, dir := range []string{filepath.Join(home, ".cache", "go-build"), filepath.Join(r.state, "gocache"), filepath.Join(r.state, "gomodcache"), filepath.Join(r.state, "gopath")} {
				if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
					t.Errorf("the build used the caller's %s (%d entries, %v)", dir, len(entries), err)
				}
			}
		})
	}
}

func TestAGSUpgradeBuildRefuses(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, r *agsBuildRepo) (goBin, out, commit string)
		says    string
	}{
		{"another Go", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.1", r.commit, "false"), "", r.commit
		}, "the build needs go1.26.12, found 'go1.26.1'"},
		{"the checkout is at another commit", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.12", r.commit, "false"), "", strings.Repeat("b", 40)
		}, "the checkout is at " + "%s, not " + strings.Repeat("b", 40)},
		// The build builds the commit, so a checkout whose tracked files
		// differ from it is refused: what is built is what the caller sees.
		// The files are compared with the commit by the build itself (check
		// 3 of the AGS upgrade, T93-1), so nothing that git status heeds can
		// hide a change.
		{"a changed tracked file", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, ".gitignore"), []byte("*.tmp\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the checkout changes files of commit %s, which is what the build builds: .gitignore differs from the commit; commit or stash the changes; nothing was built"},
		{"a changed file the index marks assume-unchanged", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.git("update-index", "--assume-unchanged", ".gitignore")
			if err := os.WriteFile(filepath.Join(r.repo, ".gitignore"), []byte("*.tmp\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if status := r.git("status", "--porcelain", "--ignored"); status != "" {
				t.Fatalf("git status shows %q", status)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "which is what the build builds: .gitignore differs from the commit; commit or stash the changes; nothing was built"},
		{"a file that a replace ref puts in the commit", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, ".gitignore"), []byte("*.tmp\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			r.git("add", ".gitignore")
			other := r.git("commit-tree", r.git("write-tree"), "-m", "another tree")
			r.git("replace", r.commit, other)
			if status := r.git("status", "--porcelain", "--ignored"); status != "" {
				t.Fatalf("git status shows %q", status)
			}
			dropGroupAndOtherWrite(t, r.repo)
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "which is what the build builds: .gitignore differs from the commit; commit or stash the changes; nothing was built"},
		{"a file whose executable bit differs", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(filepath.Join(r.repo, ".gitignore"), 0o755); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "which is what the build builds: .gitignore differs from the commit; commit or stash the changes; nothing was built"},
		{"a missing file", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Remove(filepath.Join(r.repo, ".gitignore")); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "which is what the build builds: .gitignore is missing; commit or stash the changes; nothing was built"},
		{"a tracked file that is now a named pipe", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Remove(filepath.Join(r.repo, ".gitignore")); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(r.repo, ".gitignore"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "which is what the build builds: .gitignore differs from the commit; commit or stash the changes; nothing was built"},
		{"a submodule in the commit", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.git("update-index", "--add", "--cacheinfo", "160000,"+r.commit+",sub")
			r.git("commit", "-q", "-m", "a submodule")
			commit := r.git("rev-parse", "HEAD")
			dropGroupAndOtherWrite(t, r.repo)
			return r.fakeGo("go1.26.12", commit, "false"), "", commit
		}, "the build's clone of the commit is not the commit: sub is a submodule, which build does not take; nothing was built"},
		// go builds in the build's own clone (check 4 of the AGS upgrade,
		// U93-2), which is compared with the commit again after go builds.
		{"the build's clone changes while go builds", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.state, "build-changes"), []byte(".gitignore"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the build's clone changed while go built: .gitignore differs from the commit"},
		// What git reads of the checkout: its .git, which only the builder
		// and root may be able to change, holding no link to another object
		// store and a config that includes no other file (check 4 of the AGS
		// upgrade, U93-2).
		{"a checkout git file its group can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(filepath.Join(r.repo, ".git", "config"), 0o664); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: the checkout: %r/.git/config is writable by its group or others (0664)"},
		{"a checkout .git others can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(filepath.Join(r.repo, ".git"), 0o757); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: the checkout: %r/.git is writable by its group or others (0757)"},
		{"a .git that is a file naming another folder", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			moved := filepath.Join(r.state, "gitdir")
			if err := os.Rename(filepath.Join(r.repo, ".git"), moved); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(r.repo, ".git"), []byte("gitdir: "+moved+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the checkout: %r/.git is not a folder"},
		{"alternates naming another repository's objects", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, ".git", "objects", "info", "alternates"), []byte(t.TempDir()+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the checkout: %r/.git/objects/info/alternates names a folder of another repository"},
		{"a common folder elsewhere", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.repo, ".git", "commondir"), []byte(t.TempDir()+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the checkout: %r/.git/commondir names a folder of another repository"},
		{"a checkout git config that includes another file", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.git("config", "include.path", filepath.Join(t.TempDir(), "other"))
			dropGroupAndOtherWrite(t, r.repo)
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: the checkout: %r/.git/config includes other files (include.path)"},
		{"a checkout git config that includes another file for a folder", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.git("config", "includeIf.gitdir:/.path", filepath.Join(t.TempDir(), "other"))
			dropGroupAndOtherWrite(t, r.repo)
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: the checkout: %r/.git/config includes other files (includeif.gitdir:/.path)"},
		{"a payload folder in a folder others can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			open := filepath.Join(r.state, "drop")
			if err := os.Mkdir(open, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(open, 0o777); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), filepath.Join(open, "payload"), r.commit
		}, "could change what go builds from: the payload folder: %t/drop is writable by its group or others (0777)"},
		{"build info names another commit", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.12", strings.Repeat("c", 40), "false"), "", r.commit
		}, "ags does not carry the commit as a clean build"},
		{"build info says modified", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.12", r.commit, "true"), "", r.commit
		}, "ags does not carry the commit as a clean build"},
		{"build info carries a DefaultGODEBUG", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.state, "extra-build-info"), []byte("build\tDefaultGODEBUG=tlsrsakex=1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "ags does not carry exactly the Go build settings the remote alpha build writes: it carries DefaultGODEBUG=tlsrsakex=1"},
		{"the build fails", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.state, "build-fails"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "go build ./cmd/ags failed: cmd/ags/main.go:1:1"},
		// The refusal tells go's cause, which follows a line for each module
		// go downloads, many with a new module cache (V93-1 of check 5 of
		// the AGS upgrade).
		{"the build fails after go downloads modules", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			var said strings.Builder
			for i := range 30 {
				fmt.Fprintf(&said, "go: downloading example.invalid/module%02d v1.0.0\n", i)
			}
			said.WriteString("verifying example.invalid/module07@v1.0.0: checksum mismatch\n")
			if err := os.WriteFile(filepath.Join(r.state, "build-fails"), []byte(said.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "go build ./cmd/ags failed: verifying example.invalid/module07@v1.0.0: checksum mismatch"},
		// Only the download lines go: a cause of go's own that starts with
		// "go: " stays (OW93-1 and S96-1 of check 6 of the AGS upgrade).
		{"the build fails with a go: line of go's own after downloads", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			said := "go: downloading example.invalid/a v1.0.0\ngo: downloading example.invalid/b v1.0.0\n" +
				"go: updates to go.mod needed; to update it:\n\tgo mod tidy\n"
			if err := os.WriteFile(filepath.Join(r.state, "build-fails"), []byte(said), 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "go build ./cmd/ags failed: go: updates to go.mod needed; to update it:\n\tgo mod tidy"},
		{"go telemetry off fails", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.WriteFile(filepath.Join(r.state, "telemetry-fails"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "go telemetry off failed: go: failed to set the telemetry mode to off"},
		// The checkout's tracked files are compared without following a
		// link: a link to a file with the commit's bytes is not the
		// commit's file (S95-4 of check 5 of the AGS upgrade).
		{"a tracked file that is a link to the same bytes", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			tracked := filepath.Join(r.repo, ".gitignore")
			same := filepath.Join(r.state, "same-bytes")
			if err := os.WriteFile(same, []byte(mustRead(t, tracked)), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(tracked); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(same, tracked); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, ".gitignore differs from the commit"},
		// The helper's own check of the checkout, the second line behind the
		// wrapper's (mutant M27 of the audits of the AGS upgrade).
		{"the helper is writable by its group", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(r.script, 0o664); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "can change the code this upgrade runs: " + "%h is writable by its group or others (0664)"},
		// What the build takes from outside its root (re-check of the AGS
		// upgrade, D93-3): another account must not be able to change it.
		// TestAGSUpgradeBuildRefusesGoFoldersOfAnotherAccountAsRoot gives
		// folders and links to another account. Making /usr/bin, /bin or git
		// writable would change the host, so
		// TestAGSAndESUpgradesCheckThePathFoldersAndGit tries those checks on
		// folders of the test's own.
		{"the go program is writable by its group", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			goBin := r.fakeGo("go1.26.12", r.commit, "false")
			if err := os.Chmod(goBin, 0o775); err != nil {
				t.Fatal(err)
			}
			return goBin, "", r.commit
		}, "could change what go builds from: the go program: %t/go is writable by its group or others (0775)"},
		// Writable by others alone, as `chmod o+w` leaves a folder or file
		// (check 3 of the AGS upgrade, T93-2 and S93D-2).
		{"a GOROOT only others can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(filepath.Join(r.state, "goroot"), 0o757); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: GOROOT: %t/goroot is writable by its group or others (0757)"},
		{"a GOROOT file only others can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			entry := filepath.Join(r.state, "goroot", "VERSION")
			if err := os.WriteFile(entry, []byte("go1.26.12\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(entry, 0o646); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "GOROOT: %t/goroot/VERSION is writable by its group or others (0646)"},
		// A go env that does not name GOROOT and GOMODCACHE as strings is
		// refused, not taken for one with nothing to check (S93D-2).
		{"go env names no folder", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.fakeGoEnvJSON("{}\n")
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: go env did not name GOROOT and GOMODCACHE"},
		{"go env prints null", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.fakeGoEnvJSON("null\n")
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: go env did not name GOROOT and GOMODCACHE"},
		{"go env names a folder by a number", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.fakeGoEnvJSON(`{"GOROOT": 1, "GOMODCACHE": "/m"}` + "\n")
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "could change what go builds from: go env did not name GOROOT and GOMODCACHE"},
		{"a symbolic link in GOROOT", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Symlink(t.TempDir(), filepath.Join(r.state, "goroot", "src")); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "GOROOT: %t/goroot/src is a symbolic link"},
		{"a named pipe in GOROOT", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := syscall.Mkfifo(filepath.Join(r.state, "goroot", "pipe"), 0o600); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "GOROOT: %t/goroot/pipe is neither a folder nor a regular file"},
		{"a go program named by a relative path", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.fakeGo("go1.26.12", r.commit, "false")
			return "go", "", r.commit
		}, "could change what go builds from: the go program: 'go' is not an absolute path"},
		{"a go program that is not a regular file", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			r.fakeGo("go1.26.12", r.commit, "false")
			return filepath.Join(r.state, "goroot"), "", r.commit
		}, "could change what go builds from: the go program: %t/goroot is not a regular file"},
		{"a link to the go program, in a folder others can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			goBin := r.fakeGo("go1.26.12", r.commit, "false")
			open := filepath.Join(r.state, "open")
			if err := os.Mkdir(open, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(goBin, filepath.Join(open, "go")); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(open, 0o777); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(open, "go"), "", r.commit
		}, "the go program: %t/open is writable by its group or others (0777)"},
		{"a temporary folder others can write", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			if err := os.Chmod(r.tmp, 0o777); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the temporary folder: %t/../tmp is writable by its group or others (0777)"},
		{"a temporary folder another account could make first", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			shared := filepath.Join(r.state, "shared")
			if err := os.Mkdir(shared, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
				t.Fatal(err)
			}
			r.env = append(r.env, "TMPDIR="+filepath.Join(shared, "tmp"))
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit
		}, "the temporary folder: %t/shared/tmp does not exist, and another account could make it first in %t/shared"},
		{"a payload folder inside the checkout", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.12", r.commit, "false"), filepath.Join(r.repo, "payload"), r.commit
		}, "the payload folder must be outside the checkout"},
		{"a short commit", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			return r.fakeGo("go1.26.12", r.commit, "false"), "", r.commit[:7]
		}, "the commit must be a full lower-case 40-character SHA-1"},
		{"a payload folder that exists", func(t *testing.T, r *agsBuildRepo) (string, string, string) {
			out := filepath.Join(t.TempDir(), "payload")
			if err := os.Mkdir(out, 0o755); err != nil {
				t.Fatal(err)
			}
			return r.fakeGo("go1.26.12", r.commit, "false"), out, r.commit
		}, "File exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newAGSBuildRepo(t)
			goBin, out, commit := tc.prepare(t, r)
			if out == "" {
				out = filepath.Join(t.TempDir(), "payload")
			}
			_, stderr, code := r.build(goBin, out, commit)
			says := strings.NewReplacer("%h", r.script, "%t/../tmp", r.tmp, "%t", r.state, "%r", r.repo).Replace(tc.says)
			if strings.Contains(says, "%s") {
				says = fmt.Sprintf(says, r.commit)
			}
			if code != 1 || !strings.Contains(stderr, says) {
				t.Fatalf("build: exit %d, stderr %q, want %q", code, stderr, says)
			}
			if _, err := os.Lstat(filepath.Join(out, "provenance.json")); err == nil {
				t.Fatalf("a refused build wrote provenance")
			}
			if tc.name != "a payload folder that exists" {
				if _, err := os.Lstat(out); err == nil {
					t.Fatalf("a refused build made the payload folder")
				}
			}
			requireNoBuildRoot(t, r.tmp)
			// A go program another account could change does not run.
			if _, err := os.Lstat(filepath.Join(r.state, "go-calls")); err == nil && strings.Contains(says, "the go program: ") {
				t.Fatalf("the build ran a go program it refused")
			}
			// The cases that change the checkout themselves, or break git there.
			changes := map[string]bool{"a changed tracked file": true, "a file whose executable bit differs": true, "a missing file": true,
				"a tracked file that is now a named pipe": true, "a common folder elsewhere": true, "a submodule in the commit": true,
				"a tracked file that is a link to the same bytes": true}
			if !changes[tc.name] {
				if status := r.git("status", "--porcelain", "--ignored"); status != "" {
					t.Fatalf("a refused build changed the checkout: %s", status)
				}
			}
		})
	}
}

// The service upgrade's wrapper carries the rotation wrapper's clone check word
// for word, apart from the names: the same `..` refusal and the same
// embedded program. A repair of one must reach the other.
func TestAGSUpgradeWrapperGuardMatchesTheRotation(t *testing.T) {
	t.Parallel()

	rotation := mustRead(t, repoPath(rotateSigningKeysWrapper))
	ags := mustRead(t, repoPath(upgradeServiceWrapper))
	parts := func(text string) (string, string) {
		dotdot := regexp.MustCompile(`(?s)\ncase "/\$\{BASH_SOURCE\[0\]\}/" in\n.*?\nesac\n`).FindString(text)
		program := regexp.MustCompile(`(?s)\nexec /usr/bin/python3 -I -B -c '\n.*?\n' "\$\{BASH_SOURCE\[0\]\}" "\$@"\n`).FindString(text)
		return dotdot, program
	}
	rename := strings.NewReplacer(
		"remote alpha signing key rotation refused: ", "remote alpha service upgrade refused: ",
		"remote_alpha_rotate_signing_keys.py", "remote_alpha_upgrade_service.py",
	)
	rotDotDot, rotProgram := parts(rotation)
	agsDotDot, agsProgram := parts(ags)
	if rotDotDot == "" || rotProgram == "" || agsDotDot == "" || agsProgram == "" {
		t.Fatalf("a wrapper lacks its `..` refusal or its embedded program")
	}
	if rename.Replace(rotDotDot) != agsDotDot {
		t.Fatalf("the `..` refusals differ\n--- rotation (names as the service upgrade's)\n%s\n--- service upgrade\n%s", rename.Replace(rotDotDot), agsDotDot)
	}
	if rename.Replace(rotProgram) != agsProgram {
		t.Fatalf("the embedded programs differ\n--- rotation (names as the service upgrade's)\n%s\n--- service upgrade\n%s", rename.Replace(rotProgram), agsProgram)
	}
	if !strings.HasPrefix(strings.SplitN(ags, "\n", 2)[1], "# Move the Remote Alpha box's ARS, AGS or EGS") || !strings.Contains(ags, "\nset -euo pipefail\n") {
		t.Fatalf("the service upgrade's wrapper does not start as written")
	}
}

// agsClone is a copy of the service upgrade's wrapper and helper in a clone that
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
	c.wrapper = filepath.Join(c.scripts, "remote_alpha_upgrade_service.sh")
	c.helper = filepath.Join(c.scripts, "internal", "remote_alpha_upgrade_service.py")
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
	for src, dst := range map[string]string{upgradeServiceWrapper: c.wrapper, upgradeServicePython: c.helper} {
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
		if !strings.HasPrefix(entry, "SERVICE_UPGRADE_TEST_") {
			env = append(env, entry)
		}
	}
	cmd.Env = append(env, "SERVICE_UPGRADE_TEST_SYSTEMCTL="+filepath.Join(c.bin, "systemctl"))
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
	return c.start(path, "--host-root", c.host, "check", "--service", "ags", "--payload", filepath.Join(c.base, "payload"), "--commit", agsUpgradeCommit)
}

const agsDecoyRan = "the service upgrade decoy ran"

func TestAGSUpgradeWrapperRefusesACloneOthersCanChange(t *testing.T) {
	t.Parallel()

	passed := func(t *testing.T, label, stdout, stderr string) {
		t.Helper()
		if strings.Contains(stderr, "can change the code the wrapper would run") || !strings.Contains(stdout, `"schema": "`+agsUpgradeSchema+`"`) {
			t.Fatalf("%s: want the wrapper to let check through to its report, got\nstdout %s\nstderr %s", label, stdout, stderr)
		}
	}
	refused := func(t *testing.T, label, stdout, stderr string, code int, want string) {
		t.Helper()
		if code != 1 || stdout != "" || strings.Contains(stdout+stderr, agsDecoyRan) ||
			!strings.Contains(stderr, "remote alpha service upgrade refused: ") || !strings.Contains(stderr, want) {
			t.Fatalf("%s: want the wrapper's refusal naming %q, got exit %d\nstdout %s\nstderr %s", label, want, code, stdout, stderr)
		}
	}

	t.Run("a clone only the owner can change passes", func(t *testing.T) {
		t.Parallel()

		c := newAGSClone(t)
		stdout, stderr, _ := c.check(c.wrapper)
		passed(t, "wrapper", stdout, stderr)
	})

	t.Run("a helper replaced through a writable internal folder never runs", func(t *testing.T) {
		t.Parallel()

		c := newAGSClone(t)
		internal := filepath.Join(c.scripts, "internal")
		if err := os.Chmod(internal, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.helper, []byte("print('"+agsDecoyRan+"')\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"--host-root", c.host, "check", "--service", "ags", "--payload", "/nonexistent", "--commit", agsUpgradeCommit},
			{"build", "--service", "ags", "--out", filepath.Join(c.base, "payload"), "--commit", agsUpgradeCommit},
		} {
			stdout, stderr, code := c.start(c.wrapper, args...)
			refused(t, args[0], stdout, stderr, code, internal+" is writable by its group or others (0775)")
		}
	})

	t.Run("a symbolic link to the wrapper is refused", func(t *testing.T) {
		t.Parallel()

		c := newAGSClone(t)
		link := filepath.Join(c.base, "ags.sh")
		if err := os.Symlink(c.wrapper, link); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := c.check(link)
		refused(t, "link", stdout, stderr, code, "start it by the path of the clone itself, not through a symbolic link: "+link+" is a symbolic link")
	})

	t.Run("a path with .. is refused", func(t *testing.T) {
		t.Parallel()

		c := newAGSClone(t)
		path := c.scripts + "/internal/../remote_alpha_upgrade_service.sh"
		stdout, stderr, code := c.check(path)
		refused(t, "dotdot", stdout, stderr, code, `start it by a path without ".." (`+path+`)`)
	})
}

// The build refuses a Go folder that another account owns, even one only
// its owner can write (re-check of the AGS upgrade, D93-3). Only root can
// give a folder to another account, so the test runs as root and skips
// itself otherwise; go.yml runs it as root.
func TestAGSUpgradeBuildRefusesGoFoldersOfAnotherAccountAsRoot(t *testing.T) {
	t.Parallel()

	if os.Geteuid() != 0 {
		t.Skip("needs root to give a folder to another account")
	}
	// A link another account owns is refused even when it leads to a folder
	// of the builder's: its owner can point it elsewhere after the check
	// (check 3 of the AGS upgrade, T93-2 and S93D-2).
	for _, link := range []string{"the temporary folder", "the go program"} {
		t.Run("a link of another account to "+link, func(t *testing.T) {
			t.Parallel()

			r := newAGSBuildRepo(t)
			goBin := r.fakeGo("go1.26.12", r.commit, "false")
			path, target := filepath.Join(r.state, "link"), r.tmp
			if link == "the go program" {
				target = goBin
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			if err := os.Lchown(path, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			if link == "the temporary folder" {
				r.env = append(r.env, "TMPDIR="+path)
			} else {
				goBin = path
			}
			out := filepath.Join(t.TempDir(), "payload")
			_, stderr, code := r.build(goBin, out, r.commit)
			want := link + ": " + path + " belongs to uid 65534"
			if code != 1 || !strings.Contains(stderr, "could change what go builds from: ") || !strings.Contains(stderr, want) {
				t.Fatalf("build: exit %d, stderr %q, want %q", code, stderr, want)
			}
			if _, err := os.Lstat(filepath.Join(r.state, "go-calls")); err == nil && link == "the go program" {
				t.Fatalf("the build ran a go program it refused")
			}
		})
	}
	for _, folder := range []string{"GOROOT", "the temporary folder", "the checkout's objects"} {
		t.Run(folder, func(t *testing.T) {
			t.Parallel()

			r := newAGSBuildRepo(t)
			goBin := r.fakeGo("go1.26.12", r.commit, "false")
			path := map[string]string{"GOROOT": filepath.Join(r.state, "goroot"), "the temporary folder": r.tmp,
				"the checkout's objects": filepath.Join(r.repo, ".git", "objects")}[folder]
			// 65534 (nobody) stands for another account.
			if err := os.Chown(path, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "payload")
			_, stderr, code := r.build(goBin, out, r.commit)
			want := path + " belongs to uid 65534"
			if code != 1 || !strings.Contains(stderr, "could change what go builds from: ") || !strings.Contains(stderr, want) {
				t.Fatalf("build: exit %d, stderr %q, want %q", code, stderr, want)
			}
			if _, err := os.Lstat(out); err == nil {
				t.Fatalf("a refused build made the payload folder")
			}
		})
	}
}
