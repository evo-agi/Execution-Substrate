package scripts_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The build settings check that the service upgrade, the ES upgrade and the ES
// binary deployment carry word for word (build_settings_problem in their
// shared "go build info" block) reads what a binary's Go build info records,
// and nothing else. Under -trimpath, which every remote alpha build uses,
// go leaves -ldflags out of the build info, and it never records -overlay
// or -toolexec: a binary built with any of those changes what runs and
// still passes. The block's comment says so (backlog BUILD-COMMENT); this
// test holds it to that, real go builds, so that a go that starts to record
// them, or a check that starts to see them, shows up here.
func TestBuildSettingsCheckSeesOnlyWhatTheBuildInfoRecords(t *testing.T) {
	t.Parallel()
	// Each copy of the block says what the check does not see, and names
	// this test.
	for _, carrier := range sharedBuildBlockCarriers {
		text := mustRead(t, repoPath(carrier))
		end := strings.Index(text, "\nPAYLOAD_BUILD_SETTINGS = ")
		if end < 0 {
			t.Fatalf("%s: no PAYLOAD_BUILD_SETTINGS", carrier)
		}
		var comment []string
		lines := strings.Split(text[:end], "\n")
		for i := len(lines) - 1; i >= 0 && strings.HasPrefix(lines[i], "#"); i-- {
			comment = append([]string{strings.TrimSpace(strings.TrimPrefix(lines[i], "#"))}, comment...)
		}
		assertContainsAll(t, carrier+" PAYLOAD_BUILD_SETTINGS comment", strings.Join(comment, " "),
			"Only what the build info records is seen: under -trimpath go leaves -ldflags out of it, and it never records -overlay or -toolexec, so a binary made elsewhere with any of those passes (TestBuildSettingsCheckSeesOnlyWhatTheBuildInfoRecords shows it).",
			"The builds keep them out of their own binaries by running go with a fixed command line and environment.")
	}
	work := t.TempDir()
	module := filepath.Join(work, "module")
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	program := func(note string) string {
		return "package main\n\nvar note = \"" + note + "\"\n\nfunc main() { println(note) }\n"
	}
	write(filepath.Join(module, "go.mod"), "module example.test/limit\n\ngo 1.26\n", 0o644)
	write(filepath.Join(module, "main.go"), program("limit-original-note"), 0o644)
	write(filepath.Join(work, "overlaid.go"), program("limit-overlaid-note"), 0o644)
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(module, "main.go"): filepath.Join(work, "overlaid.go")}})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(work, "overlay.json"), string(overlay), 0o644)
	// A -toolexec program that runs each tool as it is. One could as well
	// rewrite what the compiler reads; go's build cache keys a tool by its
	// -V=full answer, so this one leaves the cache, and the bytes, as they
	// are, and the row shows only that go does not record the flag.
	write(filepath.Join(work, "toolexec.sh"), "#!/bin/sh\nexec \"$@\"\n", 0o755)
	run := func(dir string, env []string, name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	gitEnv := []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test"}
	run(module, gitEnv, "git", "init", "-q")
	run(module, gitEnv, "git", "add", "-A")
	run(module, gitEnv, "git", "commit", "-q", "-m", "limit")
	// The fixed environment of the remote alpha builds, as far as the build
	// info shows it.
	goEnv := append(gitEnv, "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "GOFLAGS=", "GOWORK=off", "GOENV=off",
		"GOTOOLCHAIN=local", "GOPROXY=off", "GOEXPERIMENT=", "GODEBUG=")
	build := func(name string, flags ...string) []byte {
		t.Helper()
		out := filepath.Join(work, name)
		run(module, goEnv, "go", append(append([]string{"build"}, flags...), "-o", out, ".")...)
		blob, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	base := []string{"-trimpath", "-buildvcs=true"}
	plain := build("plain", base...)
	for _, tc := range []struct {
		name  string
		flags []string
		// mark is a string the binary holds that the plain build does not:
		// what runs changed.
		mark string
		// problem is what build_settings_problem says, "" for none.
		problem string
	}{
		{"the remote alpha build itself", base, "", ""},
		{"-ldflags under -trimpath", append(append([]string{}, base...), "-ldflags=-X=main.note=limit-ldflags-note"), "limit-ldflags-note", ""},
		{"-overlay", append(append([]string{}, base...), "-overlay="+filepath.Join(work, "overlay.json")), "limit-overlaid-note", ""},
		{"-toolexec", append(append([]string{}, base...), "-toolexec="+filepath.Join(work, "toolexec.sh")), "", ""},
		// Without -trimpath the build info records -ldflags, and the check
		// refuses it: the check reads the build info, the limit is go's.
		{"-ldflags without -trimpath", []string{"-buildvcs=true", "-ldflags=-X=main.note=limit-ldflags-note"}, "limit-ldflags-note",
			"limit does not carry exactly the Go build settings the remote alpha build writes: it carries -ldflags=-X=main.note=limit-ldflags-note; it lacks -trimpath"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob := build("binary", tc.flags...)
			if tc.mark != "" && (bytes.Contains(plain, []byte(tc.mark)) || !bytes.Contains(blob, []byte(tc.mark))) {
				t.Fatalf("the build does not show the change %q, so the row proves nothing", tc.mark)
			}
			binary := filepath.Join(work, "binary")
			for _, carrier := range sharedBuildBlockCarriers {
				code := `import importlib.util, sys
spec = importlib.util.spec_from_file_location("carrier", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
with open(sys.argv[2], "rb") as handle:
    print(m.build_settings_problem(handle.read(), "limit") or "", end="")`
				cmd := exec.Command("python3", "-I", "-B", "-c", code, repoPath(carrier), binary)
				cmd.Dir = work
				got, err := cmd.Output()
				if err != nil {
					t.Fatalf("%s: %v", carrier, err)
				}
				if string(got) != tc.problem {
					t.Errorf("%s: build_settings_problem says %q, want %q", carrier, got, tc.problem)
				}
			}
		})
	}
}
