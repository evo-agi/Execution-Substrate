package scripts_test

// The ES binary deployment's build (scripts/internal/remote_alpha_deploy_es_binaries_build.py),
// which the stage step runs on the caller's workstation, is the hermetic
// build of the AGS and ES upgrades, with their build inputs block and go
// build info block (O93-4 of the AGS upgrade's audits): these tests run it
// with the fake go and the fixture of the service upgrade's build tests
// (newBuildRepo), for what the deployment adds (its five binaries, their
// build info, its provenance, a payload folder in the clone's output
// folder) and the block's refusals that reach it.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const deployBuildPython = "scripts/internal/remote_alpha_deploy_es_binaries_build.py"

// deployPayload is what the deployment's payload holds, by file and package.
var deployPayload = [][2]string{
	{"es", "./cmd/es"}, {"es-runtime-support", "./cmd/es-runtime-support"},
	{"esconfigcheck", "./scripts/internal/esconfigcheck"}, {"agsconfigcheck", "./scripts/internal/agsconfigcheck"},
	{"egsconfigcheck", "./scripts/internal/egsconfigcheck"},
}

func TestRemoteAlphaDeployESBinariesBuild(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		prepare  func(t *testing.T, r *agsBuildRepo)
		goVer    string // the fake go's version, go1.26.12 when ""
		revision string // the commit its build info names, the fixture's when ""
		modified string // its vcs.modified, false when ""
		commit   func(head string) string
		goArg    func(goBin string) string
		out      func(t *testing.T, r *agsBuildRepo) string
		says     string // with <base> for the folder that holds the fixture and <commit> for its commit
	}{
		{name: "a clean build"},
		// The default output folder is .out in the clone, which git ignores:
		// it and other untracked files never reach go.
		{name: "a payload folder in the clone's ignored output folder, with untracked files", prepare: func(t *testing.T, r *agsBuildRepo) {
			for name, data := range map[string]string{filepath.Join(".git", "info", "exclude"): ".out/\n", "notes.txt": "x"} {
				if err := os.WriteFile(filepath.Join(r.repo, name), []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(r.repo, ".out", "remote-alpha-m75q", "es-binary-deployment-stage"), 0o755); err != nil {
				t.Fatal(err)
			}
			dropGroupAndOtherWrite(t, r.repo)
		}, out: func(t *testing.T, r *agsBuildRepo) string {
			return filepath.Join(r.repo, ".out", "remote-alpha-m75q", "es-binary-deployment-stage", "payload")
		}},
		{name: "another Go", goVer: "go1.26.1", says: "the build needs go1.26.12, found 'go1.26.1'"},
		{name: "the checkout is at another commit", commit: func(string) string { return strings.Repeat("b", 40) },
			says: "the checkout is at <commit>, not " + strings.Repeat("b", 40)},
		{name: "a short commit", commit: func(head string) string { return head[:7] }, says: "the commit must be a full lower-case 40-character SHA-1"},
		{name: "a changed tracked file", prepare: func(t *testing.T, r *agsBuildRepo) {
			f, err := os.OpenFile(r.script, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("\n# local change\n")
			_ = f.Close()
		}, says: "the checkout changes files of commit <commit>, which is what the build builds: " + deployBuildPython + " differs from the commit; commit or stash the changes; nothing was built"},
		{name: "the build's clone changes while go builds", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.WriteFile(filepath.Join(r.state, "build-changes"), []byte(".gitignore"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "the build's clone changed while go built: .gitignore differs from the commit"},
		{name: "a checkout git file its group can write", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.Chmod(filepath.Join(r.repo, ".git", "HEAD"), 0o664); err != nil {
				t.Fatal(err)
			}
		}, says: "could change what go builds from: the checkout: <base>/repo/.git/HEAD is writable by its group or others (0664)"},
		{name: "a temporary folder others can write", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.Chmod(r.tmp, 0o777); err != nil {
				t.Fatal(err)
			}
		}, says: "could change what go builds from: the temporary folder: <base>/tmp is writable by its group or others (0777)"},
		{name: "a GOROOT others can write", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.Chmod(filepath.Join(r.state, "goroot"), 0o757); err != nil {
				t.Fatal(err)
			}
		}, says: "could change what go builds from: GOROOT: <base>/state/goroot is writable by its group or others (0757)"},
		{name: "a go program named by a relative path", goArg: func(string) string { return "go" }, says: "the go program: 'go' is not an absolute path"},
		{name: "the build fails", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.WriteFile(filepath.Join(r.state, "build-fails"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "go build ./cmd/es failed: cmd/ags/main.go:1:1"},
		{name: "build info names another commit", revision: strings.Repeat("c", 40), says: "es does not carry the commit as a clean build of ./cmd/es"},
		{name: "build info says modified", modified: "true", says: "es does not carry the commit as a clean build of ./cmd/es"},
		// Each part of the stamp on its own (F95-3 and S95-3 of the audits of
		// PR 95): one binary whose build info names another package, or
		// another Go than go env GOVERSION says.
		{name: "build info names another package", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.WriteFile(filepath.Join(r.state, "build-main"), []byte("./scripts/internal/egsconfigcheck execution-substrate/scripts/internal/agsconfigcheck\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "egsconfigcheck does not carry the commit as a clean build of ./scripts/internal/egsconfigcheck"},
		{name: "build info names another Go", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.WriteFile(filepath.Join(r.state, "build-goversion"), []byte("./cmd/es-runtime-support go1.26.1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "es-runtime-support does not carry the commit as a clean build of ./cmd/es-runtime-support"},
		{name: "build info carries a DefaultGODEBUG", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.WriteFile(filepath.Join(r.state, "extra-build-info"), []byte("build\tDefaultGODEBUG=tlsrsakex=1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, says: "es does not carry exactly the Go build settings the remote alpha build writes: it carries DefaultGODEBUG=tlsrsakex=1"},
		// The build helper runs from the caller's worktree, not from the
		// build's clone: it and the folders on the way to it must be the
		// builder's alone, as the checkout's .git is (O6-1 of check 06 of
		// PR 95). git keeps no group write bit, so the commit is unchanged.
		{name: "a build helper its group can write", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.Chmod(r.script, 0o664); err != nil {
				t.Fatal(err)
			}
		}, says: "could change the scripts the stage step runs: <base>/repo/" + deployBuildPython + " is writable by its group or others (0664)"},
		{name: "a scripts folder others can write", prepare: func(t *testing.T, r *agsBuildRepo) {
			if err := os.Chmod(filepath.Join(r.repo, "scripts"), 0o757); err != nil {
				t.Fatal(err)
			}
		}, says: "could change the scripts the stage step runs: <base>/repo/scripts is writable by its group or others (0757)"},
		{name: "a payload folder that exists", out: func(t *testing.T, r *agsBuildRepo) string { return t.TempDir() },
			says: "already exists (File exists); name a new one"},
		{name: "a payload folder in a folder others can write", out: func(t *testing.T, r *agsBuildRepo) string {
			drop := filepath.Join(filepath.Dir(r.repo), "drop")
			if err := os.Mkdir(drop, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(drop, 0o777); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(drop, "payload")
		}, says: "could change what go builds from: the payload folder: <base>/drop is writable by its group or others (0777)"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newBuildRepo(t, deployBuildPython)
			base := filepath.Dir(r.repo)
			or := func(value, fallback string) string {
				if value == "" {
					return fallback
				}
				return value
			}
			commit := r.commit
			if tc.commit != nil {
				commit = tc.commit(r.commit)
			}
			if tc.prepare != nil {
				tc.prepare(t, r)
			}
			goBin := r.fakeGo(or(tc.goVer, "go1.26.12"), or(tc.revision, r.commit), or(tc.modified, "false"))
			goArg := goBin
			if tc.goArg != nil {
				goArg = tc.goArg(goBin)
			}
			out := filepath.Join(t.TempDir(), "payload")
			if tc.out != nil {
				out = tc.out(t, r)
			}
			before := treeListing(t, r.repo)
			// The caller's settings do not shape the build, git runs from
			// /usr/bin:/bin and not from the caller's PATH, and no git reads
			// the caller's git config.
			callerBin, gitRan := callerGit(t)
			home, traced := callerGitConfigHome(t, r.repo)
			_, stderr, code := r.build(goArg, out, commit, "GOFLAGS=-mod=mod", "GOPROXY=http://proxy.invalid", "GOTOOLCHAIN=auto",
				"GOWORK=auto", "GOENV=/nonexistent/go-env", "CGO_ENABLED=1", "GODEBUG=tlsrsakex=1", "GOEXPERIMENT=boringcrypto",
				"LD_PRELOAD=/nonexistent.so", "PATH="+callerBin+":/nonexistent:"+os.Getenv("PATH"), "HOME="+home)
			if _, statErr := os.Lstat(gitRan); statErr == nil {
				t.Errorf("the build ran the git in the caller's PATH")
			}
			if _, statErr := os.Lstat(traced); statErr == nil {
				t.Errorf("the build's git read the caller's git config")
			}
			requireNoBuildRoot(t, r.tmp)
			if tc.says != "" {
				says := strings.NewReplacer("<base>", base, "<commit>", r.commit).Replace(tc.says)
				if code != 1 || !strings.Contains(stderr, says) {
					t.Fatalf("build: exit %d, stderr %q, want %q", code, stderr, says)
				}
				if tc.name != "a payload folder that exists" {
					if _, err := os.Lstat(out); err == nil {
						t.Fatalf("a refused build made the payload folder")
					}
				}
				if after := treeListing(t, r.repo); after != before {
					t.Errorf("the build changed the checkout:\n%s\nwas\n%s", after, before)
				}
				return
			}
			if code != 0 {
				t.Fatalf("build: exit %d\n%s", code, stderr)
			}
			var prov map[string]any
			if err := json.Unmarshal([]byte(mustRead(t, filepath.Join(out, "build-provenance.json"))), &prov); err != nil {
				t.Fatal(err)
			}
			if prov["git_commit"] != r.commit || prov["go_version"] != "go1.26.12" || prov["dirty_worktree"] != false || prov["source_kind"] != "local_build" {
				t.Fatalf("provenance %v", prov)
			}
			// The record's schema, its build commands, its empty status and
			// its time, as the contract names them (F95-3 and S95-3).
			wantCommands := []any{
				"go build -trimpath -buildvcs=true -o payload/es ./cmd/es",
				"go build -trimpath -buildvcs=true -o payload/es-runtime-support ./cmd/es-runtime-support",
				"go build -trimpath -buildvcs=true -o payload/esconfigcheck ./scripts/internal/esconfigcheck",
				"go build -trimpath -buildvcs=true -o payload/agsconfigcheck ./scripts/internal/agsconfigcheck",
				"go build -trimpath -buildvcs=true -o payload/egsconfigcheck ./scripts/internal/egsconfigcheck",
			}
			if prov["schema"] != "execution-substrate.remote-alpha.es-binary-deployment-payload.v2" ||
				fmt.Sprint(prov["build_commands"]) != fmt.Sprint(wantCommands) || fmt.Sprint(prov["git_status_short"]) != "[]" {
				t.Fatalf("provenance %v", prov)
			}
			builtAt, err := time.Parse("2006-01-02T15:04:05Z", fmt.Sprint(prov["built_at"]))
			if err != nil || time.Since(builtAt) < -time.Minute || time.Since(builtAt) > 10*time.Minute {
				t.Fatalf("provenance built_at %v: %v", prov["built_at"], err)
			}
			if len(prov) != 9 {
				t.Fatalf("provenance holds %d fields, want 9: %v", len(prov), prov)
			}
			sums := prov["sha256"].(map[string]any)
			entries, err := os.ReadDir(out)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(deployPayload)+1 {
				t.Fatalf("the payload holds %d files, want %d", len(entries), len(deployPayload)+1)
			}
			// go gets the root's own folders and the fixed settings, and builds
			// each package once, in the root's clone, into the root.
			root := requireHermeticGo(t, filepath.Join(r.state, "go-env"), r.tmp, "")
			calls := mustRead(t, filepath.Join(r.state, "go-calls"))
			for _, item := range deployPayload {
				name, pkg := item[0], item[1]
				blob := []byte(mustRead(t, filepath.Join(out, name)))
				if sums[name] != sha256Hex(blob) || !bytes.Contains(blob, []byte("path\texecution-substrate/"+pkg[2:]+"\n")) {
					t.Errorf("%s: sha256 %v, or not a build of %s", name, sums[name], pkg)
				}
				if mode := modeOf(t, filepath.Join(out, name)); mode != 0o755 {
					t.Errorf("%s has mode %04o, want 0755", name, mode)
				}
				if want := "build -trimpath -buildvcs=true -o " + filepath.Join(root, "out", name) + " " + pkg + "\n"; strings.Count(calls, want) != 1 {
					t.Errorf("go calls %q lack %q once", calls, want)
				}
			}
			if strings.Count(calls, "build ") != len(deployPayload) {
				t.Errorf("go calls %q, want %d builds", calls, len(deployPayload))
			}
			if held := mustRead(t, filepath.Join(r.state, "go-home")); held != "" {
				t.Errorf("go's HOME held %q", held)
			}
			// The build changes nothing in the checkout but the payload folder
			// it was asked for.
			after := treeListing(t, r.repo)
			if rel, err := filepath.Rel(r.repo, out); err == nil && !strings.HasPrefix(rel, "..") {
				var kept []string
				for _, line := range strings.Split(after, "\n") {
					if !strings.HasPrefix(line, filepath.ToSlash(rel)) {
						kept = append(kept, line)
					}
				}
				after = strings.Join(kept, "\n")
			}
			if after != before {
				t.Errorf("the build changed the checkout:\n%s\nwas\n%s", after, before)
			}
		})
	}
}

// The builds need the Go that go.mod names: the deployment's build is the
// only place the deployment names it (RT95-3 took the stage step's own
// version probe out), and the upgrades' builds name the same.
func TestScriptsBuildsNeedTheGoOfGoMod(t *testing.T) {
	t.Parallel()
	mod := regexp.MustCompile(`(?m)^go ([0-9.]+)$`).FindStringSubmatch(mustRead(t, repoPath("go.mod")))
	if mod == nil {
		t.Fatal("go.mod names no go version")
	}
	for _, carrier := range sharedBuildBlockCarriers {
		got := regexp.MustCompile(`(?m)^SUPPORTED_GO_VERSION = "(go[0-9.]+)"$`).FindStringSubmatch(mustRead(t, repoPath(carrier)))
		if got == nil || got[1] != "go"+mod[1] {
			t.Errorf("%s needs %v; go.mod names go %s", carrier, got, mod[1])
		}
	}
}

// RT95-3 of the red-team of PR 95: the stage step ran the caller's go
// (`go version`) before the build judged the go program, so a go that
// another account could change had already run as the caller when the
// build refused it. The stage step now only looks the program up; the
// build judges it before it runs it. Here go lies in a folder others can
// write and leaves a mark when it runs: the stage refuses, through the
// build's judgment, and the mark is never made. The clone holds the stage
// step's scripts, which the build judges too (O6-1 of check 06).
func TestRemoteAlphaESBinaryDeploymentStageRunsNoGoBeforeTheBuildJudgesIt(t *testing.T) {
	t.Parallel()
	r, _ := newDeployScriptsRepo(t)
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(t.TempDir(), "go-ran")
	writeExecutable(t, open, "go", fmt.Sprintf("#!/bin/sh\n: > %q\necho \"go version go1.26.12 linux/amd64\"\n", mark))
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	sshLog := filepath.Join(t.TempDir(), "ssh.log")
	for _, name := range []string{"ssh", "scp"} {
		writeExecutable(t, fakeBin, name, fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", sshLog))
	}
	outputDir := filepath.Join(t.TempDir(), "output")
	output, err := runSourcedESBinaryDeploymentHelper(t, envWithPath(open+string(os.PathListSeparator)+fakeBin, "TMPDIR="+r.tmp), fmt.Sprintf(`
REPO_ROOT=%q
remote_alpha_deploy_es_binaries_stage_main --ssh-target fake-target --run-id go-judged --output-dir %q
`, r.repo, outputDir))
	if err == nil {
		t.Fatalf("the stage went ahead with a go in a folder others can write:\n%s", output)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Fatalf("the stage ran the go program before the build judged it (%v):\n%s", err, output)
	}
	realOpen, err := filepath.EvalSymlinks(open)
	if err != nil {
		t.Fatal(err)
	}
	if want := "the go program: " + realOpen + " is writable by its group or others"; !strings.Contains(string(output), want) {
		t.Fatalf("the stage did not refuse through the build's judgment of go (%q):\n%s", want, output)
	}
	if log := readIfExists(sshLog); log != "<missing>" {
		t.Fatalf("the stage reached the host: %q", log)
	}
	record := readJSONFile(t, filepath.Join(outputDir, remoteAlphaESBinaryDeploymentStageHelperStagingRecordName))
	if record["failure_classification"] != "wrapper_tooling_error" || record["staging_occurred"] != false {
		t.Fatalf("staging record: %v", record)
	}
	requireNoBuildRoot(t, r.tmp)
}
