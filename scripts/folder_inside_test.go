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

// insideProbe and insideAnswer are the parts of a probe for upgradeProbe that
// asks the check of the last argument about the tree of insideTree.
const (
	insideProbe = `
base, inside, check = sys.argv[2:]
auto, me = base + "/way/auto", os.geteuid()
m.HOST_ROOT = base
`
	insideAnswer = `
def said(ask, *given):
    try:
        ask(*given)
    except (getattr(m, "Refusal", OSError), getattr(m, "Failure", OSError), OSError) as exc:
        return [str(exc)]
    return []
print(json.dumps("; ".join(eval(check)).replace(base, "")))
`
)

func insideTree(t *testing.T) (base string) {
	t.Helper()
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
	return base
}

// The checks of the scripts judge a folder from inside, by its entry ".", as
// its user finds it. Here whoever goes into way/auto comes into the folder
// "open" or "sticky", or gets an error.
func TestScriptsJudgeAFolderFromInside(t *testing.T) {
	t.Parallel()

	base := insideTree(t)
	const probe = insideProbe + `
import errno
real = os.stat
def go_in(name, *given, **named):
    if inside and os.fspath(name) == auto + "/.":
        if inside == "error":
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)
        name = os.path.join(base, inside)
    return real(name, *given, **named)
os.stat = go_in
` + insideAnswer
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
	layout := judged{"a folder of the layout", `[m.entry_problem("/way/auto", "folder") or ""]`, "",
		open + "0777); make it root's alone, or set the host up again if you do not trust that someone",
		open + "1777); make it root's alone, or set the host up again if you do not trust that someone",
		"/way/auto cannot be entered; repair or end what mounts a file system there"}
	either := layout
	either.name, either.check = "a folder where the layout may have a file", `[m.entry_problem("/way/auto", "file", "folder") or ""]`
	const trusted, enters = "/way/auto must be a folder that belongs to root and that only root can change", "[Errno 2] No such file or directory: '/way/auto/.'"
	vault := []judged{
		{"on the way", `said(m.require_trusted_folder, m.Layout(uid=me), auto + "/deep")`, "", trusted, "", enters},
		{"the folder itself", `said(m.require_trusted_folder, m.Layout(uid=me), auto)`, "", trusted, trusted, enters},
		{"above what is not there yet", `said(m.require_trusted_place, m.Layout(uid=me), auto + "/new")`, "", trusted, trusted, enters},
	}
	for script, checks := range map[string][]judged{
		vaultSetupPython:        vault,
		deployBuildPython:       build,
		upgradeServicePython:    append([]judged{chain}, build...),
		rotateSigningKeysPython: {chain},
		upgradeESPython: append([]judged{{"the payload", `said(m.load_payload, auto, "a" * 40)`,
			"[Errno 2] No such file or directory: '/way/auto/provenance.json'", payload, payload,
			"[Errno 2] No such file or directory: '/way/auto/.'"}}, build...),
		hostUpdatesTool: {layout, either},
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

// They judge it by its name first: nobody else can replace a folder that passed
// so. Here way/auto fails, and after one of the looks at it, a link to a good
// folder has its name.
func TestScriptsJudgeAFolderBeforeTheyGoIn(t *testing.T) {
	t.Parallel()

	const probe = insideProbe + `
real, good, looks = os.lstat, base + "/good", []
mode, last = inside.split()
def replaced(name, *given, **named):
    st = real(name, *given, **named)
    if os.fspath(name) == auto:
        looks.append(name)
        if len(looks) == int(last):
            os.rename(auto, good)
            os.chmod(good, 0o755)
            os.symlink(good, auto)
    return st
os.lstat = replaced
os.chmod(auto, int(mode, 8))
` + insideAnswer
	const (
		build   = "/way/auto is writable by its group or others (%s)"
		chain   = "the folder " + build
		payload = "the payload directory must be a directory that root owns (root:root) and group and others cannot write"
		vault   = "/way/auto must be a folder that belongs to root and that only root can change"
	)
	type judged struct {
		name, check string
		mode        string // of way/auto
		look        int    // the one after which it is replaced
		want        string
	}
	builds := []judged{
		{"on the way", `m.build_path_problems(auto + "/deep", me)`, "0777", 1, fmt.Sprintf(build, "0777")},
		{"the path itself", `m.build_path_problems(auto, me)`, "1777", 2, fmt.Sprintf(build, "1777")},
		{"in a walk", `m.build_path_problems(base + "/way", me, walk=True)`, "0777", 1, fmt.Sprintf(build, "0777")},
	}
	chains := judged{"on the way of the host", `m.folder_chain_problems("/way/auto/deep")`, "0777", 1, fmt.Sprintf(chain, "0777")}
	for script, checks := range map[string][]judged{
		deployBuildPython:       builds,
		upgradeServicePython:    append([]judged{chains}, builds...),
		rotateSigningKeysPython: {chains},
		upgradeESPython:         append([]judged{{"the payload", `said(m.load_payload, auto, "a" * 40)`, "0777", 1, payload}}, builds...),
		vaultSetupPython: {
			{"on the way", `said(m.require_trusted_folder, m.Layout(uid=me), auto + "/deep")`, "0777", 1, vault},
			{"the folder itself", `said(m.require_trusted_folder, m.Layout(uid=me), auto)`, "1777", 1, vault},
		},
		hostUpdatesTool: {{"a folder of the layout", `[(m.entry_problem("/way/auto", "folder") or "").partition(" (")[0]]`, "0777", 1,
			"someone other than root can change /way/auto"}},
	} {
		for _, check := range checks {
			t.Run(filepath.Base(script)+", "+check.name, func(t *testing.T) {
				t.Parallel()

				var got string
				upgradeProbe(t, script, probe, &got, nil, insideTree(t), fmt.Sprint(check.mode, " ", check.look), check.check)
				if got != check.want {
					t.Errorf("%q, want %q", got, check.want)
				}
			})
		}
	}
}

// The Vault setup refuses a folder that others can change by its name, also when
// whoever goes in comes into one that only root can change.
func TestVaultSetupJudgesAFolderByItsNameToo(t *testing.T) {
	t.Parallel()

	const probe = insideProbe + `
real = os.stat
os.stat = lambda name, *given, **named: real(base + "/way" if name == auto + "/." else name, *given, **named)
os.chmod(auto, 0o777)
` + insideAnswer
	for _, folder := range []string{`auto`, `auto + "/deep"`} {
		var got string
		upgradeProbe(t, vaultSetupPython, probe, &got, nil, insideTree(t), "", `said(m.require_trusted_folder, m.Layout(uid=me), `+folder+`)`)
		if want := "/way/auto must be a folder that belongs to root and that only root can change"; got != want {
			t.Errorf("%s: %q, want %q", folder, got, want)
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
code, real, by_name = sys.stdin.read(), os.stat, os.lstat
auto, replaced, after = os.environ["AUTO"], os.environ.get("REPLACED"), os.environ.get("AFTER")
def go_in(path, *rest, **more):
    if os.fspath(path) == auto + "/." and not replaced:
        path = os.environ["INSIDE"]
    return real(path, *rest, **more)
steps = []
def reached(step):
    steps.append(step)
    if step == after and steps.count(step) == 1:
        os.rename(auto, replaced)
        os.chmod(replaced, 0o700)
        os.symlink(replaced, auto)
def look(path, *rest, **more):
    st = by_name(path, *rest, **more)
    if steps and os.fspath(path) == auto:
        reached("a look")
    return st
resolve = os.path.realpath
def path_of(path, *rest, **more):
    real_path = resolve(path, *rest, **more)
    reached("its path")
    return real_path
os.stat, os.lstat, os.path.realpath = go_in, look, path_of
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
	for after, problem := range map[string]string{"its path": "is not a folder", "a look": "can be changed by every account"} {
		t.Run("replaced after "+after, func(t *testing.T) {
			folder := filepath.Join(dir, strings.ReplaceAll(after, " ", "-"))
			if err := errors.Join(os.Mkdir(folder, 0o700), syscall.Chmod(folder, 0o777)); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AUTO", folder)
			t.Setenv("REPLACED", folder+"-good")
			t.Setenv("AFTER", after)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", folder, "run")
			if want := "message: the output folder " + folder + " is refused: " + folder + " " + problem + "\n"; err == nil || !strings.Contains(output, want) {
				t.Errorf("the check ended with %v, want %q:\n%s", err, want, output)
			}
		})
	}
}
