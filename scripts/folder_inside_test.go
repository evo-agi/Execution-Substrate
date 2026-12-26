package scripts_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The checks of the scripts judge a folder from inside, by its entry ".", as
// its user finds it. Here whoever goes into way/auto comes into the folder
// "open" or "sticky", or gets an error.
func TestScriptsJudgeAFolderFromInside(t *testing.T) {
	t.Parallel()

	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range []struct {
		name string
		mode uint32
	}{{".", 0o755}, {"way", 0o755}, {"way/auto", 0o755}, {"way/auto/deep", 0o755}, {"open", 0o777}, {"sticky", 0o1777}} {
		path := filepath.Join(base, folder.name)
		if err := errors.Join(os.MkdirAll(path, 0o755), syscall.Chmod(path, folder.mode)); err != nil {
			t.Fatal(err)
		}
	}

	const probe = `
import errno
base, inside, check = sys.argv[2:]
auto, me = base + "/way/auto", os.geteuid()
m.HOST_ROOT = base
real = os.stat
def go_in(name, *given, **named):
    if inside and os.fspath(name) == auto + "/.":
        if inside == "error":
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)
        name = os.path.join(base, inside)
    return real(name, *given, **named)
os.stat = go_in
def said(ask, *given):
    try:
        ask(*given)
    except (m.Refusal, OSError) as exc:
        return [str(exc)]
    return []
print(json.dumps("; ".join(eval(check)).replace(base, "")))
`
	const (
		writable = "/way/auto is writable by its group or others "
		missing  = "/way/auto/.: No such file or directory"
		payload  = "the payload directory must be a directory that root owns (root:root) and group and others cannot write"
	)
	type judged struct {
		name, check                   string
		asItIs, open, sticky, failing string
	}
	build := []judged{
		{"on the way", `m.build_path_problems(auto + "/deep", me)`, "", writable + "(0777)", "", missing},
		{"the path itself", `m.build_path_problems(auto, me)`, "", writable + "(0777)", writable + "(1777)", missing},
		{"the path itself, which may be sticky", `m.build_path_problems(auto, me, sticky_ok=True)`, "", writable + "(0777)", "", missing},
		{"in a walk", `m.build_path_problems(base + "/way", me, walk=True)`, "", writable + "(0777)", writable + "(1777)", "/way/auto: No such file or directory"},
		{"above what is not there yet", `m.build_path_problems(auto + "/new", me)`, "", writable + "(0777)",
			"/way/auto/new does not exist, and another account could make it first in /way/auto", missing},
	}
	chain := judged{"on the way of the host", `m.folder_chain_problems("/way/auto/deep")`, "",
		"the folder " + writable + "(0777)", "the folder " + writable + "(1777)", "/way/auto: No such file or directory"}
	open := fmt.Sprintf("someone other than root can change /way/auto (uid %d, gid %d, mode ", os.Geteuid(), fileGroup(t, base))
	for script, checks := range map[string][]judged{
		deployBuildPython:       build,
		upgradeServicePython:    append([]judged{chain}, build...),
		rotateSigningKeysPython: {chain},
		upgradeESPython: append([]judged{{"the payload", `said(m.load_payload, auto, "a" * 40)`,
			"[Errno 2] No such file or directory: '/way/auto/provenance.json'", payload, payload,
			"[Errno 2] No such file or directory: '/way/auto/.'"}}, build...),
		hostUpdatesTool: {{"a folder of the layout", `[m.entry_problem("/way/auto", "folder") or ""]`, "",
			open + "0777); make it root's alone, or set the host up again if you do not trust that someone",
			open + "1777); make it root's alone, or set the host up again if you do not trust that someone",
			"/way/auto cannot be entered; repair or end what mounts a file system there"}},
	} {
		for _, check := range checks {
			t.Run(filepath.Base(script)+", "+check.name, func(t *testing.T) {
				t.Parallel()

				for inside, want := range map[string]string{"": check.asItIs, "open": check.open, "sticky": check.sticky, "error": check.failing} {
					var got string
					upgradeProbe(t, script, probe, &got, nil, base, inside, check.check)
					if got != want {
						t.Errorf("inside %q: %q, want %q", inside, got, want)
					}
				}
			})
		}
	}
}

func fileGroup(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Gid
}

// The same for the folder in which the client helpers make their own.
func TestClientOutputFolderCheckJudgesAFolderFromInside(t *testing.T) {
	const python = `#!/bin/sh
PATH=${PATH#*:}
exec python3 -I -c '
import os, sys
code, real = sys.stdin.read(), os.stat
def go_in(path, *rest, **more):
    if os.fspath(path) == os.environ["AUTO"] + "/.":
        path = os.environ["INSIDE"]
    return real(path, *rest, **more)
os.stat = go_in
exec(compile(code, "check", "exec"))
' "$3"
`
	dir := clientPrivateTempDir(t)
	bin, auto, open := filepath.Join(dir, "bin"), filepath.Join(dir, "auto"), filepath.Join(dir, "open")
	if err := errors.Join(
		os.Mkdir(bin, 0o700), os.MkdirAll(filepath.Join(auto, "deep"), 0o700), os.Mkdir(open, 0o700), syscall.Chmod(open, 0o777),
		os.WriteFile(filepath.Join(bin, "python3"), []byte(python), 0o700),
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("AUTO", auto)
	for _, folder := range []string{auto, filepath.Join(auto, "deep")} {
		for inside, want := range map[string]string{
			auto:                         "",
			open:                         "message: the output folder " + folder + " is refused: " + auto + " can be changed by every account\n",
			filepath.Join(dir, "nobody"): "message: cannot check the output folder " + folder + "\n",
		} {
			t.Run(strings.TrimPrefix(folder, dir)+" shows "+filepath.Base(inside), func(t *testing.T) {
				t.Setenv("INSIDE", inside)
				output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", folder, "run")
				if want == "" {
					if err != nil || filepath.Dir(output) != folder {
						t.Errorf("made %q (%v), want a folder in %s", output, err, folder)
					}
				} else if err == nil || !strings.Contains(output, want) {
					t.Errorf("the check ended with %v, want %q:\n%s", err, want, output)
				}
			})
		}
	}
}
