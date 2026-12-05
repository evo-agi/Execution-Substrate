package scripts_test

// The ES binary deployment's build (scripts/internal/remote_alpha_deploy_es_binaries_build.py),
// which the stage step runs on the caller's workstation, builds with the
// build inputs block and the go build info block of the AGS and ES upgrades'
// builds (O93-4 of the AGS upgrade's audits): these tests run it with the
// fake go of the AGS upgrade's build tests in a throwaway clone.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const deployBuildPython = "scripts/internal/remote_alpha_deploy_es_binaries_build.py"

// deployPayload is what the deployment's payload holds, by file and package.
var deployPayload = [][2]string{
	{"es", "./cmd/es"}, {"es-runtime-support", "./cmd/es-runtime-support"},
	{"esconfigcheck", "./scripts/internal/esconfigcheck"}, {"agsconfigcheck", "./scripts/internal/agsconfigcheck"},
	{"egsconfigcheck", "./scripts/internal/egsconfigcheck"},
}

// deployBuildRepo makes a throwaway git repository holding the build helper
// at its place in the tree, with one commit, whose folder also holds the
// build's Go folders (only this account can change them) and the fake go.
func deployBuildRepo(t *testing.T) (dir, repo, script, goBin, commit string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	repo = filepath.Join(dir, "repo")
	script = filepath.Join(repo, filepath.FromSlash(deployBuildPython))
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte(mustRead(t, repoPath(deployBuildPython))), 0o644); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "fixture")
	commit = git("rev-parse", "HEAD")
	dropGroupAndOtherWrite(t, repo)
	for _, name := range []string{"goroot", "gocache", "gomodcache", "gopath"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir, repo, script, filepath.Join(dir, "go"), commit
}

func TestRemoteAlphaDeployESBinariesBuild(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(dir, repo string)
		env     map[string]string
		commit  func(head string) string
		goArg   func(goBin string) string
		out     func(dir, repo string) string
		says    string
	}{
		{name: "a clean build"},
		{name: "another Go", env: map[string]string{"FAKE_GOVERSION": "go1.26.1"}, says: "the build needs go1.26.5, found 'go1.26.1'"},
		{name: "the checkout is at another commit", commit: func(string) string { return strings.Repeat("b", 40) }, says: "the checkout is at "},
		{name: "a short commit", commit: func(head string) string { return head[:7] }, says: "the commit must be a full lower-case 40-character SHA-1"},
		{name: "an untracked file", prepare: func(dir, repo string) {
			if err := os.WriteFile(filepath.Join(repo, "stray.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "the checkout has uncommitted, untracked or ignored files: stray.txt is not in the commit; nothing was built"},
		{name: "an ignored file", prepare: func(dir, repo string) {
			if err := os.WriteFile(filepath.Join(repo, ".git", "info", "exclude"), []byte(".out/\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(repo, ".out"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, ".out", "summary.json"), []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "the checkout has uncommitted, untracked or ignored files: .out/summary.json is not in the commit"},
		{name: "a changed tracked file", prepare: func(dir, repo string) {
			f, err := os.OpenFile(filepath.Join(repo, filepath.FromSlash(deployBuildPython)), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("\n# local change\n")
			_ = f.Close()
		}, says: "differs from the commit"},
		{name: "the checkout changes while go builds", prepare: func(dir, repo string) {
			if err := os.WriteFile(filepath.Join(dir, "build-changes"), []byte(filepath.Join(repo, filepath.FromSlash(deployBuildPython))), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "the checkout changed while go built: " + deployBuildPython + " differs from the commit"},
		{name: "a Go cache others can write", prepare: func(dir, repo string) {
			if err := os.Chmod(filepath.Join(dir, "gocache"), 0o757); err != nil {
				t.Fatal(err)
			}
		}, says: "could change what go builds from: GOCACHE: <dir>/gocache is writable by its group or others (0757)"},
		{name: "a clone file its group can write", prepare: func(dir, repo string) {
			if err := os.Chmod(filepath.Join(repo, filepath.FromSlash(deployBuildPython)), 0o664); err != nil {
				t.Fatal(err)
			}
		}, says: "could change what go builds from: the clone: <repo>/" + deployBuildPython + " is writable by its group or others (0664)"},
		{name: "a go program named by a relative path", goArg: func(string) string { return "go" }, says: "the go program: 'go' is not an absolute path"},
		{name: "the build fails", prepare: func(dir, repo string) {
			if err := os.WriteFile(filepath.Join(dir, "build-fails"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "go build ./cmd/es failed: cmd/ags/main.go:1:1"},
		{name: "build info names another commit", env: map[string]string{"FAKE_REVISION": strings.Repeat("c", 40)}, says: "es does not carry the commit as a clean build of ./cmd/es"},
		{name: "build info says modified", env: map[string]string{"FAKE_MODIFIED": "true"}, says: "es does not carry the commit as a clean build of ./cmd/es"},
		{name: "build info carries a DefaultGODEBUG", prepare: func(dir, repo string) {
			if err := os.WriteFile(filepath.Join(dir, "extra-build-info"), []byte("build\tDefaultGODEBUG=tlsrsakex=1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "es does not carry exactly the Go build settings the remote alpha build writes: it carries DefaultGODEBUG=tlsrsakex=1"},
		{name: "a payload folder inside the checkout", out: func(dir, repo string) string { return filepath.Join(repo, ".out", "payload") },
			says: "the payload folder must be outside the checkout"},
		{name: "a payload folder in a folder others can write", out: func(dir, repo string) string {
			drop := filepath.Join(dir, "drop")
			if err := os.Mkdir(drop, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(drop, 0o777); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(drop, "payload")
		}, says: "could change what go builds from: the payload folder: <dir>/drop is writable by its group or others (0777)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, repo, script, goBin, head := deployBuildRepo(t)
			commit := head
			if tc.commit != nil {
				commit = tc.commit(head)
			}
			env := map[string]string{"FAKE_GOVERSION": "go1.26.5", "FAKE_REVISION": head, "FAKE_MODIFIED": "false"}
			for k, v := range tc.env {
				env[k] = v
			}
			if tc.prepare != nil {
				tc.prepare(dir, repo)
			}
			writeFakeGo(t, goBin, env)
			goArg := goBin
			if tc.goArg != nil {
				goArg = tc.goArg(goBin)
			}
			out := filepath.Join(t.TempDir(), "payload")
			if tc.out != nil {
				out = tc.out(dir, repo)
			}
			cmd := exec.Command("python3", "-I", "-B", script, "build", "--out", out, "--commit", commit, "--go", goArg)
			cmd.Dir = t.TempDir()
			// The caller's settings do not shape the build, git runs from
			// /usr/bin:/bin and not from the caller's PATH, and no git reads
			// the caller's git config.
			callerBin, gitRan := callerGit(t)
			home, traced := callerGitConfigHome(t, repo)
			cmd.Env = append(os.Environ(), "GOCACHE="+filepath.Join(dir, "gocache"), "GOMODCACHE="+filepath.Join(dir, "gomodcache"),
				"GOPATH="+filepath.Join(dir, "gopath"), "GOFLAGS=-mod=mod", "GOPROXY=http://proxy.invalid", "GOTOOLCHAIN=auto",
				"GOWORK=auto", "GOENV=/nonexistent/go-env", "CGO_ENABLED=1", "GODEBUG=tlsrsakex=1", "GOEXPERIMENT=boringcrypto",
				"LD_PRELOAD=/nonexistent.so", "PATH="+callerBin+":/nonexistent:"+os.Getenv("PATH"), "HOME="+home)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if _, statErr := os.Lstat(gitRan); statErr == nil {
				t.Errorf("the build ran the git in the caller's PATH")
			}
			if _, statErr := os.Lstat(traced); statErr == nil {
				t.Errorf("the build's git read the caller's git config")
			}
			if tc.says != "" {
				says := strings.NewReplacer("<dir>", dir, "<repo>", repo).Replace(tc.says)
				exitErr, ok := err.(*exec.ExitError)
				if !ok || exitErr.ExitCode() != 1 || !strings.Contains(stderr.String(), says) {
					t.Fatalf("build: %v, stderr %q, want %q", err, stderr.String(), says)
				}
				if _, statErr := os.Lstat(filepath.Join(out, "build-provenance.json")); statErr == nil {
					t.Fatalf("a refused build wrote provenance")
				}
				return
			}
			if err != nil {
				t.Fatalf("build: %v\n%s", err, stderr.String())
			}
			var prov map[string]any
			if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(out, "build-provenance.json"))), &prov); err != nil {
				t.Fatal(err)
			}
			if prov["git_commit"] != head || prov["go_version"] != "go1.26.5" || prov["dirty_worktree"] != false || prov["source_kind"] != "local_build" {
				t.Fatalf("provenance %v", prov)
			}
			sums := prov["sha256"].(map[string]any)
			calls := mustRead(t, filepath.Join(dir, "go-calls"))
			entries, err := os.ReadDir(out)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(deployPayload)+1 {
				t.Fatalf("the payload holds %d files, want %d", len(entries), len(deployPayload)+1)
			}
			for _, item := range deployPayload {
				name, pkg := item[0], item[1]
				blob := []byte(mustRead(t, filepath.Join(out, name)))
				if sums[name] != sha256Hex(blob) || !bytes.Contains(blob, []byte("path\texecution-substrate/"+pkg[2:]+"\n")) {
					t.Errorf("%s: sha256 %v, or not a build of %s", name, sums[name], pkg)
				}
				if mode := modeOf(t, filepath.Join(out, name)); mode != 0o755 {
					t.Errorf("%s has mode %04o, want 0755", name, mode)
				}
				if want := "build -trimpath -buildvcs=true -o " + filepath.Join(out, name) + " " + pkg + "\n"; strings.Count(calls, want) != 1 {
					t.Errorf("go calls %q lack %q once", calls, want)
				}
			}
			if strings.Count(calls, "build ") != len(deployPayload) {
				t.Errorf("go calls %q, want %d builds", calls, len(deployPayload))
			}
			// go gets the fixed settings and only HOME, GOPATH, GOMODCACHE,
			// GOCACHE and TMPDIR of the caller's, as the upgrades' builds.
			got := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(mustRead(t, filepath.Join(dir, "go-env"))), "\n") {
				key, value, _ := strings.Cut(line, "=")
				got[key] = value
			}
			for key, want := range map[string]string{"PATH": "/usr/bin:/bin", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOOS": "linux",
				"GOARCH": "amd64", "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOENV": "off", "LC_ALL": "C",
				"GOCACHE": filepath.Join(dir, "gocache"), "GOMODCACHE": filepath.Join(dir, "gomodcache"), "GOPATH": filepath.Join(dir, "gopath")} {
				if got[key] != want {
					t.Errorf("go got %s=%q, want %q", key, got[key], want)
				}
			}
			requireBuildGitEnv(t, got)
			if got["HOME"] == home || !filepath.IsAbs(got["HOME"]) {
				t.Errorf("go got HOME=%q, want an empty folder of the build's own", got["HOME"])
			}
			if _, err := os.Lstat(got["HOME"]); err == nil {
				t.Errorf("the build left go's HOME %s", got["HOME"])
			}
			allowed := map[string]bool{"PATH": true, "HOME": true, "GOPATH": true, "GOMODCACHE": true, "GOCACHE": true, "TMPDIR": true,
				"GOTOOLCHAIN": true, "CGO_ENABLED": true, "GOOS": true, "GOARCH": true, "GOFLAGS": true, "GOWORK": true, "GOENV": true, "LC_ALL": true,
				// bash and the fake go set these themselves.
				"PWD": true, "SHLVL": true, "_": true, "OLDPWD": true}
			for key := range buildGitEnv {
				allowed[key] = true
			}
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
		})
	}
}

// The deployment's build needs the Go the deployment's other steps name.
func TestRemoteAlphaDeployESBinariesBuildNeedsTheDeploymentsGo(t *testing.T) {
	shell := mustRead(t, repoPath("scripts/internal/remote_alpha_deploy_es_binaries.sh"))
	helper := mustRead(t, repoPath(deployBuildPython))
	want := regexp.MustCompile(`(?m)^remote_alpha_deploy_es_binaries_required_go_version="(go[0-9.]+)"$`).FindStringSubmatch(shell)
	got := regexp.MustCompile(`(?m)^SUPPORTED_GO_VERSION = "(go[0-9.]+)"$`).FindStringSubmatch(helper)
	if want == nil || got == nil || want[1] != got[1] {
		t.Fatalf("the deployment names %v and its build %v", want, got)
	}
}
