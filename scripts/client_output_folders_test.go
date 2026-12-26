package scripts_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// clientOutputFolder is a client helper that makes a folder for its output:
// how to run it, and what it says and writes there.
type clientOutputFolder struct {
	script string
	args   func(t *testing.T) []string
	// base is the setting that names the folder in which the helper makes its
	// own; with none, it makes it in TMPDIR and puts prefix before the name.
	base   string
	prefix string
	name   string
	line   string
	file   string
	// phase is the helper's own name for the step that makes the folder.
	phase string
	// help is what --help says about the folder, besides where it is made.
	help []string
}

var clientOutputFolders = []clientOutputFolder{
	{
		script: "scripts/60_execute_loop.sh",
		args: func(t *testing.T) []string {
			return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
		},
		base:   "WORKDIR_BASE",
		prefix: "execution-loop-",
		name:   "digest-run",
		line:   "workdir=",
		file:   "summary.json",
		phase:  "internal",
		help:   []string{"WORKDIR_BASE Base directory for per-run output workdirs; without it, a workdir is made as "},
	},
	{
		script: "scripts/70_diagnostics.sh",
		args:   func(*testing.T) []string { return []string{"--category", "input"} },
		base:   "DIAGNOSTICS_OUTPUT_DIR",
		prefix: "client-diagnostics-",
		name:   "input",
		line:   "bundle_dir=",
		file:   "summary.txt",
		phase:  "diagnostics",
		help: []string{
			"--output-dir <path> Base directory for created bundles; without it, and without DIAGNOSTICS_OUTPUT_DIR, a bundle is made as ",
			"A bundle is a new directory that only the caller can open.",
		},
	},
}

const (
	clientOutputFolderOtherAccount    = 4242
	clientOutputFolderOldNextStep     = "Run chmod go-w on the folder named last if it is yours, or name another output folder, then retry."
	clientOutputFolderSandboxNextStep = "The script cannot tell accounts apart in this sandbox, so run it outside the sandbox and retry."
)

// clientOutputFolderOwnerPython is a stand-in for python3 that can report one
// folder as another account and choose what the overflow user file says. It
// runs the helper's own code from stdin like the real interpreter does.
const clientOutputFolderOwnerPython = `#!/bin/sh
PATH=${PATH#*:}
shift 2
exec python3 -I -c '
import builtins
import io
import os
import sys

code = sys.stdin.read()
overflow_text = os.environ.get("OVERFLOWUID_TEXT")
owner_path = os.environ.get("OWNER_PATH", "")
owner_uid = int(os.environ.get("OWNER_UID", "-1"))
look = os.lstat
real_open = builtins.open

def fake_open(file, *args, **kwargs):
    if os.fspath(file) == "/proc/sys/kernel/overflowuid":
        if overflow_text == "missing":
            raise FileNotFoundError(2, "No such file or directory", file)
        if overflow_text == "unreadable":
            raise PermissionError(13, "Permission denied", file)
        if overflow_text == "directory":
            raise IsADirectoryError(21, "Is a directory", file)
        if overflow_text == "empty":
            return io.StringIO("")
        if overflow_text == "malformed":
            return io.StringIO("not-a-number\n")
        if overflow_text is not None:
            return io.StringIO(overflow_text)
    return real_open(file, *args, **kwargs)

def altered_look(path, *args, **kwargs):
    info = look(path, *args, **kwargs)
    if owner_path and os.fspath(path) == owner_path:
        values = list(info)
        values[4] = owner_uid
        return os.stat_result(values)
    return info

builtins.open = fake_open
os.lstat = altered_look
exec(compile(code, "check", "exec"))
' "$@"
`

func installClientOutputFolderOwnerPython(t *testing.T, bin string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(clientOutputFolderOwnerPython), 0o700); err != nil {
		t.Fatal(err)
	}
}

func clientOutputFolderEnv(extra ...string) []string {
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "SUDO_UID=") {
			env = append(env, entry)
		}
	}
	return append(env, extra...)
}

func requireClientOutputFolderRefusal(t *testing.T, output string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("wanted a refusal, got success:\n%s", output)
	}
	if output != want {
		t.Errorf("refusal (exit error %v) does not match:\ngot:\n%s\nwant:\n%s", err, output, want)
	}
}

func clientOutputFolderOverflowUID(t *testing.T) (int, bool) {
	t.Helper()
	text, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if os.IsNotExist(err) {
		return 0, false
	}
	if err != nil {
		t.Fatalf("read /proc/sys/kernel/overflowuid: %v", err)
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatalf("parse /proc/sys/kernel/overflowuid %q: %v", text, err)
	}
	return uid, true
}

// clientPrivateTempDir is the real path of a new temporary folder that a helper
// accepts for its output, whatever the caller's umask. The helpers print the
// real path of what they make, and macOS puts temporary folders behind a link.
func clientPrivateTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err == nil {
		err = os.Chmod(dir, 0o700)
	}
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// made returns the folder that a run says it made, after checking that it is
// a direct child of parent, is named as documented, is open to nobody but the
// caller, and holds the helper's summary.
func (tool clientOutputFolder) made(t *testing.T, run clientScriptRun, parent string, prefix string) string {
	t.Helper()
	if run.exitCode != 0 {
		t.Fatalf("exit code %d, want 0:\n%s", run.exitCode, run.output)
	}
	var folder string
	for _, line := range strings.Split(run.output, "\n") {
		if value, ok := strings.CutPrefix(line, tool.line); ok {
			folder = value
		}
	}
	name, ok := strings.CutPrefix(folder, strings.TrimSuffix(parent, "/")+"/")
	want := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix+tool.name) + `-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9]{6}$`)
	if !ok || !want.MatchString(name) {
		t.Fatalf("made %q, want a folder in %q whose name matches %s:\n%s", folder, parent, want, run.output)
	}
	info, err := os.Lstat(folder)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != os.ModeDir|0o700 {
		t.Errorf("%s has mode %v, want a folder with mode 0700", folder, info.Mode())
	}
	if summary, err := os.Lstat(filepath.Join(folder, tool.file)); err != nil || !summary.Mode().IsRegular() || summary.Size() == 0 {
		t.Errorf("no summary in %s: %v", folder, err)
	}
	return folder
}

// openUmaskBash returns a stand-in for bash that sets the umask to 0 first.
func openUmaskBash(t *testing.T, ws clientStubWorkspace) string {
	t.Helper()
	path := filepath.Join(ws.bin, "bash-with-open-umask")
	if err := os.WriteFile(path, []byte("#!/bin/sh\numask 0\nexec bash \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClientHelpersMakeAPrivateOutputFolderForEachRun(t *testing.T) {
	for _, tool := range clientOutputFolders {
		t.Run(filepath.Base(tool.script), func(t *testing.T) {
			for _, tc := range []struct {
				name string
				// extra gives the settings for a workspace, and the folder
				// in which the helper must make its own.
				extra  func(ws clientStubWorkspace) (map[string]string, string)
				args   func(ws clientStubWorkspace) []string
				prefix string
			}{
				{
					name: "in the temporary folder",
					extra: func(ws clientStubWorkspace) (map[string]string, string) {
						return nil, ws.dir
					},
					prefix: tool.prefix,
				},
				{
					name: "in a temporary folder with two slashes at the start and one at the end",
					extra: func(ws clientStubWorkspace) (map[string]string, string) {
						return map[string]string{"TMPDIR": "/" + ws.dir + "/"}, ws.dir
					},
					prefix: tool.prefix,
				},
				{
					name: "in a named folder, made when it is missing",
					extra: func(ws clientStubWorkspace) (map[string]string, string) {
						base := filepath.Join(ws.dir, "named", "base")
						return map[string]string{tool.base: base + "/"}, base
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ws := newClientStubWorkspace(t)
					extra, parent := tc.extra(ws)
					bash := openUmaskBash(t, ws)
					first := tool.made(t, ws.run(t, bash, tool.script, tool.args(t), extra), parent, tc.prefix)
					for dir := parent; dir != ws.dir; dir = filepath.Dir(dir) {
						if info, err := os.Lstat(dir); err != nil || info.Mode() != os.ModeDir|0o700 {
							t.Errorf("%s was made with mode %v (%v), want a folder with mode 0700", dir, info.Mode(), err)
						}
					}
					second := tool.made(t, ws.run(t, bash, tool.script, tool.args(t), extra), parent, tc.prefix)
					if first == second {
						t.Errorf("two runs both made %s", first)
					}
					// Nothing beside the two folders: no shared parent.
					var others []string
					entries, err := os.ReadDir(parent)
					if err != nil {
						t.Fatal(err)
					}
					for _, entry := range entries {
						if path := filepath.Join(parent, entry.Name()); entry.IsDir() && path != first && path != second && path != ws.bin {
							others = append(others, entry.Name())
						}
					}
					if len(others) != 0 {
						t.Errorf("%s also holds the folders %v", parent, others)
					}
				})
			}
		})
	}
}

func TestDiagnosticsOutputDirOptionNamesTheBundlesParent(t *testing.T) {
	ws := newClientStubWorkspace(t)
	tool := clientOutputFolders[1]
	parent := filepath.Join(ws.dir, "option")
	run := ws.run(t, "bash", tool.script, append(tool.args(t), "--output-dir", parent),
		map[string]string{tool.base: filepath.Join(ws.dir, "setting")})
	tool.made(t, run, parent, "")
	if _, err := os.Lstat(filepath.Join(ws.dir, "setting")); !os.IsNotExist(err) {
		t.Errorf("--output-dir did not take the place of %s: %v", tool.base, err)
	}
}

// A helper sends requests from its folder, so it makes none where another
// account could put a different folder in its place.
func TestClientHelpersRefuseAnOutputFolderThatOthersCanChange(t *testing.T) {
	const everyone, group = "can be changed by every account", "can be changed by its group"
	other := fmt.Sprintf("belongs to another account (uid %d)", clientOutputFolderOtherAccount)
	for _, tool := range clientOutputFolders {
		t.Run(filepath.Base(tool.script), func(t *testing.T) {
			for _, tc := range []struct {
				name string
				// mode is the mode of the folder "shared", and owner its
				// owner, when it is neither the caller nor, with ofRoot, root.
				mode   uint32
				owner  int
				ofRoot bool
				// base is the named folder, from the workspace on.
				base string
				// setting names the folder; the helper's own is the default.
				setting string
				// problem is what the refusal says about "shared"; with
				// none, the helper goes on.
				problem string
			}{
				{name: "one that every account can write", mode: 0o777, base: "shared", problem: everyone},
				{name: "one below it", mode: 0o777, base: "shared/mine", problem: everyone},
				{name: "one further below it", mode: 0o777, base: "shared/mine/new", problem: everyone},
				{name: "a link to one", mode: 0o777, base: "link", problem: everyone},
				{name: "the temporary folder", mode: 0o777, base: "shared", setting: "TMPDIR", problem: everyone},
				{name: "one of the caller's that is sticky", mode: 0o1777, base: "shared"},
				{name: "one that its group can write", mode: 0o770, base: "shared", problem: group},
				{name: "one below one that its group can write", mode: 0o775, base: "shared/mine", problem: group},
				{name: "a link to one below one that its group can write", mode: 0o2775, base: "link", problem: group},
				{name: "one that its group can write but not read", mode: 0o730, base: "shared", problem: group},
				{name: "one that every account can write but not read", mode: 0o703, base: "shared", problem: everyone},
				{name: "one of root's that its group can write", mode: 0o775, ofRoot: true, base: "shared/mine", problem: group},
				{name: "one that its group can write and that is sticky", mode: 0o1770, base: "shared"},
				{name: "one that its group and others can only read", mode: 0o755, base: "shared"},
				{name: "one of another account", mode: 0o755, owner: clientOutputFolderOtherAccount, base: "shared/mine", problem: other},
				{name: "a sticky one of another account", mode: 0o1777, owner: clientOutputFolderOtherAccount, base: "shared", problem: other},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ws := newClientStubWorkspace(t)
					shared, mine := filepath.Join(ws.dir, "shared"), filepath.Join(ws.dir, "shared", "mine")
					for _, dir := range []string{shared, mine} {
						if err := os.Mkdir(dir, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					// The folder has the caller's own group on every system.
					if err := errors.Join(os.Symlink(mine, filepath.Join(ws.dir, "link")), os.Chown(shared, -1, os.Getegid()), syscall.Chmod(shared, tc.mode)); err != nil {
						t.Fatal(err)
					}
					if tc.owner != 0 || tc.ofRoot {
						remoteAlphaOutputDirGive(t, shared, tc.owner, fmt.Sprintf("%04o", tc.mode))
					}
					setting := tc.setting
					if setting == "" {
						setting = tool.base
					}
					base := filepath.Join(ws.dir, tc.base)
					run := ws.run(t, "bash", tool.script, tool.args(t), map[string]string{setting: base})
					if tc.problem == "" {
						tool.made(t, run, base, "")
						return
					}
					if tc.base == "link" {
						base = mine
					}
					nextStep := clientOutputFolderOldNextStep
					if setting != "TMPDIR" {
						nextStep = "Run chmod go-w on the folder named last if it is yours, or name another output folder with " + tool.base + ", then retry."
					}
					want := tool.phase + ": failed\nfailure category: invalid input\nmessage: the output folder " + base +
						" is refused: " + shared + " " + tc.problem + "\nnext: " + nextStep + "\n"
					if run.exitCode != 1 || run.output != want || len(run.calls) != 0 {
						t.Errorf("exit code %d after requests %v, want no request and this refusal:\n%s\ngot:\n%s", run.exitCode, stubCallPaths(run.calls), want, run.output)
					}
					if tc.base == "shared/mine/new" {
						mine = base
					}
					requireEmptyDir(t, mine)
					if entries, err := os.ReadDir(shared); err != nil || len(entries) != 1 {
						t.Errorf("%s holds %v (%v), want nothing new", shared, entries, err)
					}
				})
			}
		})
	}
}

// When a folder below / belongs to the overflow user, or / itself is refused,
// the helper cannot tell accounts apart in a sandbox and says to run there
// instead of naming a chmod. A folder of another account keeps the old step,
// and a machine without /proc/sys/kernel/overflowuid treats every owner as
// another account.
func TestClientOutputFolderRefusalNamesASandboxWhenAccountsCannotBeToldApart(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rootFolder bool
		ownerUID   string
		overflow   string
		next       string
	}{
		{
			name:     "an overflow owner below the root",
			ownerUID: "4242",
			overflow: "4242\n",
			next:     clientOutputFolderSandboxNextStep,
		},
		{
			name:       "the root folder with another overflow user configured",
			rootFolder: true,
			ownerUID:   "4242",
			overflow:   "65534\n",
			next:       clientOutputFolderSandboxNextStep,
		},
		{
			name:       "the root folder without an overflow user file",
			rootFolder: true,
			ownerUID:   "65534",
			overflow:   "missing",
			next:       clientOutputFolderSandboxNextStep,
		},
		{
			name:     "another account below the root",
			ownerUID: "4242",
			overflow: "65534\n",
			next:     clientOutputFolderOldNextStep,
		},
		{
			name:     "another account below the root without an overflow user file",
			ownerUID: "65534",
			overflow: "missing",
			next:     clientOutputFolderOldNextStep,
		},
		{
			name:     "an overflow user file that cannot be read",
			ownerUID: "65534",
			overflow: "unreadable",
			next:     clientOutputFolderOldNextStep,
		},
		{
			name:     "an empty overflow user file",
			ownerUID: "65534",
			overflow: "empty",
			next:     clientOutputFolderOldNextStep,
		},
		{
			name:     "a malformed overflow user file",
			ownerUID: "65534",
			overflow: "malformed",
			next:     clientOutputFolderOldNextStep,
		},
		{
			name:     "an overflow user file that is a directory",
			ownerUID: "65534",
			overflow: "directory",
			next:     clientOutputFolderOldNextStep,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := clientPrivateTempDir(t)
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			installClientOutputFolderOwnerPython(t, bin)
			shared := filepath.Join(dir, "shared")
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			ownerPath := shared
			if tc.rootFolder {
				ownerPath = "/"
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("SUDO_UID", "")
			t.Setenv("OWNER_PATH", ownerPath)
			t.Setenv("OWNER_UID", tc.ownerUID)
			t.Setenv("OVERFLOWUID_TEXT", tc.overflow)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", shared, "run")
			want := "test: failed\nfailure category: invalid input\nmessage: the output folder " + shared +
				" is refused: " + ownerPath + " belongs to another account (uid " + tc.ownerUID + ")\nnext: " + tc.next
			requireClientOutputFolderRefusal(t, output, err, want)
			requireEmptyDir(t, shared)
		})
	}
}

// Both client helpers refuse their default and named output folders with the
// sandbox next step when the root folder belongs to another account, and send
// no request first.
func TestClientHelpersRefuseAnOutputFolderInASandbox(t *testing.T) {
	for _, tool := range clientOutputFolders {
		t.Run(filepath.Base(tool.script), func(t *testing.T) {
			for _, tc := range []struct {
				name string
				base bool
			}{
				{name: "the default output folder"},
				{name: "a named output folder", base: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ws := newClientStubWorkspace(t)
					installClientOutputFolderOwnerPython(t, ws.bin)
					parent := ws.dir
					extra := map[string]string{
						"OWNER_PATH":       "/",
						"OWNER_UID":        "4242",
						"OVERFLOWUID_TEXT": "65534\n",
					}
					if tc.base {
						parent = filepath.Join(ws.dir, "named")
						extra[tool.base] = parent
					}
					run := ws.run(t, "bash", tool.script, tool.args(t), extra)
					want := tool.phase + ": failed\nfailure category: invalid input\n" +
						"message: the output folder " + parent + " is refused: / belongs to another account (uid 4242)\n" +
						"next: " + clientOutputFolderSandboxNextStep + "\n"
					if run.exitCode != 1 || run.output != want || len(run.calls) != 0 {
						t.Errorf("exit code %d after requests %v, want no request and this refusal:\n%s\ngot:\n%s",
							run.exitCode, stubCallPaths(run.calls), want, run.output)
					}
				})
			}
		})
	}
}

// Another account can change its folder while the check runs. The stand-in
// python3 does that at two moments. After the check has resolved the path, it
// puts a link to a good folder in the place of "shared". When the check looks
// at "shared", it can put a third folder there, one that passes, but whose
// "mine" every account can change. Neither may be taken for the folder that the
// check resolved.
func TestClientOutputFolderCheckHoldsWhileAFolderIsReplaced(t *testing.T) {
	const python = `#!/bin/sh
PATH=${PATH#*:}
exec python3 -I -c '
import os, sys
code, folder, resolve, look = sys.stdin.read(), os.environ["FOLDER"], os.path.realpath, os.lstat
def put_then_look(path, *rest, **more):
    if os.fspath(path) == folder:
        os.unlink(folder)
        os.rename(folder + ".third", folder)
    return look(path, *rest, **more)
def resolve_then_put(path, *rest, **more):
    path = resolve(path, *rest, **more)
    os.rename(folder, folder + ".before")
    os.rename(folder + ".link", folder)
    if os.environ["THIRD"]:
        os.lstat = put_then_look
    return path
os.path.realpath = resolve_then_put
exec(compile(code, "check", "exec"))
' "$3"
`
	for _, tc := range []struct {
		name, third string
		// problem is what the refusal says, about a path in the workspace.
		problem func(dir string) string
	}{
		{name: "by a link", problem: func(dir string) string { return filepath.Join(dir, "shared") + " is not a folder" }},
		{name: "by a link and then by a folder", third: "yes", problem: func(dir string) string {
			return filepath.Join(dir, "shared", "mine") + " can be changed by every account"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := clientPrivateTempDir(t)
			shared, good, third := filepath.Join(dir, "shared"), filepath.Join(dir, "good"), filepath.Join(dir, "shared.third")
			for _, folder := range []string{filepath.Join(dir, "bin"), shared, filepath.Join(shared, "mine"), good, filepath.Join(good, "mine"), third, filepath.Join(third, "mine")} {
				if err := os.Mkdir(folder, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := errors.Join(
				syscall.Chmod(shared, 0o777),
				syscall.Chmod(filepath.Join(third, "mine"), 0o777),
				os.Symlink(good, filepath.Join(dir, "shared.link")),
				os.WriteFile(filepath.Join(dir, "bin", "python3"), []byte(python), 0o700),
			); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", filepath.Join(dir, "bin")+":"+os.Getenv("PATH"))
			t.Setenv("FOLDER", shared)
			t.Setenv("THIRD", tc.third)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", filepath.Join(shared, "mine"), "run")
			if want := " is refused: " + tc.problem(dir) + "\nnext: "; err == nil || !strings.Contains(output, want) {
				t.Errorf("the check ended with %v, want a refusal with %q:\n%s", err, want, output)
			}
		})
	}
}

// The check resolves the path once and then looks once at each folder on it,
// from / down. When a folder is gone at that moment, the helper stops.
func TestClientOutputFolderCheckLooksAtEachFolderOnceFromTheRootDown(t *testing.T) {
	const python = `#!/bin/sh
PATH=${PATH#*:}
exec python3 -I -c '
import os, sys
code, resolve, look = sys.stdin.read(), os.path.realpath, os.lstat
def write(line):
    with open(os.environ["LOOKS"], "a") as log:
        log.write(line + "\n")
def noted_look(path, *rest, **more):
    path = os.fspath(path)
    write("look at " + path)
    if path == os.environ["GONE"]:
        os.rename(path, path + ".gone")
    return look(path, *rest, **more)
def noted_resolve(path, *rest, **more):
    os.lstat = look
    path = resolve(path, *rest, **more)
    write("resolve")
    os.lstat = noted_look
    return path
os.path.realpath = noted_resolve
# Ubuntu reports a program that ends with an error, and resolves its path for that.
sys.excepthook = sys.__excepthook__
exec(compile(code, "check", "exec"))
' "$3"
`
	for _, gone := range []string{"nothing", "the folder", "the one above it"} {
		t.Run(gone+" is gone", func(t *testing.T) {
			dir := clientPrivateTempDir(t)
			bin, looks, folder := filepath.Join(dir, "bin"), filepath.Join(dir, "looks"), filepath.Join(dir, "upper", "folder")
			if err := errors.Join(
				os.Mkdir(bin, 0o700), os.Mkdir(filepath.Dir(folder), 0o700), os.Mkdir(folder, 0o700),
				os.WriteFile(filepath.Join(bin, "python3"), []byte(python), 0o700),
			); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("LOOKS", looks)
			last := folder
			if gone == "the one above it" {
				last = filepath.Dir(folder)
			}
			t.Setenv("GONE", last)
			if gone == "nothing" {
				t.Setenv("GONE", "")
			}
			var want []string
			for path := last; ; path = filepath.Dir(path) {
				want = append(want, "look at "+path)
				if path == "/" {
					break
				}
			}
			want = append(want, "resolve")
			slices.Reverse(want)
			output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", folder, "run")
			if got := strings.Split(strings.TrimSuffix(mustRead(t, looks), "\n"), "\n"); !slices.Equal(got, want) {
				t.Errorf("the check did %q, want %q", got, want)
			}
			if gone == "nothing" {
				if err != nil || filepath.Dir(output) != folder {
					t.Errorf("made %q (%v), want a folder in %s", output, err, folder)
				}
			} else if refusal := "message: cannot check the output folder " + folder + "\n"; err == nil || !strings.Contains(output, refusal) {
				t.Errorf("the check ended with %v, want %q:\n%s", err, refusal, output)
			}
		})
	}
}

// The env.sh of the supported-local setup names a WORKDIR_BASE that the check
// accepts, whatever the umask of the account that ran the setup. The setup runs
// here up to the first step after its folders are made.
func TestSupportedLocalSetupMakesAWorkdirBaseThatPassesTheCheck(t *testing.T) {
	const setup = `source "$1"
uname() { echo Linux; }
nothing() { :; }
for step in require_command stop_background_process stop_vault_dev_listener detect_docker_bridge_gateway \
  $(compgen -A function preflight_supported_local_setup_); do
  eval "${step}() { nothing; }"
done
provision_supported_local_execution_roots() {
  write_env_file "${PROOF_DIR}/env.sh"
  exit 0
}
umask "$2"
setup
`
	for umask, mode := range map[string]os.FileMode{"000": 0o755, "002": 0o755, "022": 0o755, "077": 0o700} {
		t.Run("umask "+umask, func(t *testing.T) {
			proof := filepath.Join(clientPrivateTempDir(t), "proof")
			command := exec.Command("/bin/bash", "-c", setup, "bash", repoPath("scripts/72_supported_local_setup.sh"), umask)
			command.Dir = repoPath(".")
			command.Env = append(os.Environ(), "SUPPORTED_LOCAL_PROOF_DIR="+proof)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("setup: %v\n%s", err, output)
			}
			command = exec.Command("/bin/bash", "-c", `source "$1" && printf %s "${WORKDIR_BASE}"`, "bash", filepath.Join(proof, "env.sh"))
			command.Dir = proof
			base, err := command.Output()
			if err != nil || !strings.HasPrefix(string(base), proof+"/") {
				t.Fatalf("env.sh names WORKDIR_BASE %q (%v), want a folder below %s", base, err, proof)
			}
			for _, folder := range []string{proof, string(base)} {
				if info, err := os.Stat(folder); err != nil {
					t.Fatalf("the setup did not make %s: %v", folder, err)
				} else if info.Mode() != os.ModeDir|mode {
					t.Errorf("%s has mode %v, want %v", folder, info.Mode(), os.ModeDir|mode)
				}
			}
			if output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", string(base), "run"); err != nil {
				t.Errorf("no output folder in %s: %v\n%s", base, err, output)
			}
		})
	}
}

// The folders of the user who ran sudo are as good as root's, and like root's
// not when their group can write them.
func TestClientOutputFolderMayBelongToTheUserWhoRanSudo(t *testing.T) {
	dir := clientPrivateTempDir(t)
	theirs := filepath.Join(dir, "theirs")
	if err := errors.Join(os.Mkdir(theirs, 0o700), os.Mkdir(filepath.Join(theirs, "mine"), 0o700)); err != nil {
		t.Fatal(err)
	}
	remoteAlphaOutputDirGive(t, theirs, remoteAlphaOutputDirOtherAccount, "0755")
	check := func(id, problem string) {
		t.Helper()
		t.Setenv("SUDO_UID", id)
		output, err := runClientFailuresFunction(t, "client_make_output_folder_or_die", "test", filepath.Join(theirs, "mine"), "run")
		if problem == "" {
			if err != nil || filepath.Dir(output) != filepath.Join(theirs, "mine") {
				t.Errorf("SUDO_UID %q: made %q (%v), want a folder in %s/mine", id, output, err, theirs)
			}
		} else if refusal := " is refused: " + theirs + " " + problem + "\n"; err == nil || !strings.Contains(output, refusal) {
			t.Errorf("SUDO_UID %q: ended with %v, want %q:\n%s", id, err, refusal, output)
		}
	}
	check("", "belongs to another account (uid 65534)")
	check("1234", "belongs to another account (uid 65534)")
	check("65534", "")
	remoteAlphaOutputDirPrivileged(t, "chmod", "0775", theirs)
	check("65534", "can be changed by its group")
}

// A link is followed once: the helper prints and uses the path behind it. A
// name may start with a dash or end with a newline, and an empty SUDO_UID
// names nobody.
func TestClientOutputFolderIsNamedByItsRealPath(t *testing.T) {
	dir := clientPrivateTempDir(t)
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "real"), 0o700), os.Symlink("real", filepath.Join(dir, "link"))); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_PARENT", dir)
	t.Setenv("SUDO_UID", "")
	for base, want := range map[string]string{"link": "real", "link/../below": "below", "-dash": "-dash", "newline\n": "newline\n", ".": "."} {
		t.Setenv("BASE", base)
		output, err := runClientFailuresFunction(t, "eval", `cd "$BASE_PARENT" && client_make_output_folder_or_die test "$BASE" run`)
		if err != nil || filepath.Dir(output) != filepath.Join(dir, want) {
			t.Errorf("in %q it made %q (%v), want a folder in %q", base, output, err, want)
		}
	}
}

// The stand-in date makes folders, each with a link in it, under names built
// from the time stamp and the process numbers of the helper. The helper must
// make another folder and leave those as they are.
func TestClientHelpersUseNoFolderThatIsThereAlready(t *testing.T) {
	const date = `#!/bin/sh
[ "$*" = "-u +%Y%m%dT%H%M%SZ" ] || exec /bin/date "$@"
umask 022
for id in "$PPID" "$(ps -o ppid= -p "$PPID" | tr -d ' ')"; do
  mkdir -p "$EARLIER_FOLDER-20260102T030405Z-$id"
  ln -s "$KEPT_FILE" "$EARLIER_FOLDER-20260102T030405Z-$id/$SUMMARY_NAME"
done
echo 20260102T030405Z
`
	for _, tool := range clientOutputFolders {
		t.Run(filepath.Base(tool.script), func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			if err := os.WriteFile(filepath.Join(ws.bin, "date"), []byte(date), 0o700); err != nil {
				t.Fatal(err)
			}
			base, kept := filepath.Join(ws.dir, "base"), filepath.Join(ws.dir, "kept")
			if err := os.WriteFile(kept, []byte("kept\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			run := ws.run(t, "bash", tool.script, tool.args(t), map[string]string{
				tool.base: base, "EARLIER_FOLDER": filepath.Join(base, tool.name), "KEPT_FILE": kept, "SUMMARY_NAME": tool.file,
			})
			if got := mustRead(t, kept); got != "kept\n" {
				t.Errorf("the run wrote %q through a link in a folder that was there already", got)
			}
			folder := tool.made(t, run, base, "")
			entries, err := os.ReadDir(base)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) < 2 {
				t.Fatalf("%s holds %v, want the stand-in's folders too", base, entries)
			}
			for _, entry := range entries {
				path := filepath.Join(base, entry.Name())
				if path == folder {
					continue
				}
				if files, err := os.ReadDir(path); err != nil || len(files) != 1 {
					t.Errorf("%s holds %v (err %v), want only the stand-in's link", path, files, err)
				}
			}
		})
	}
}

// With no TMPDIR either, a helper asks for a folder in /tmp. When it cannot
// make that folder it stops with the temporary-file cause and sends no request.
func TestClientHelpersStopWithoutAnOutputFolder(t *testing.T) {
	const mktemp = `#!/bin/sh
case "$*" in
  *20[0-9][0-9][01][0-9]*T*Z-XXXXXX) echo "stand-in mktemp: no folder for $*" >&2; exit 1 ;;
esac
PATH=${PATH#*:}
exec mktemp "$@"
`
	for _, tool := range clientOutputFolders {
		t.Run(filepath.Base(tool.script), func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(mktemp), 0o700); err != nil {
				t.Fatal(err)
			}
			run := ws.run(t, "bash", tool.script, tool.args(t), map[string]string{"TMPDIR": ""})
			advicePhase := tool.phase
			if tool.phase == "internal" {
				advicePhase = "setup"
			}
			want := temporaryFileFailureReportForAdvice(tool.phase, advicePhase, "/tmp")
			if run.exitCode != temporaryFileExitCode || run.output != want || len(run.calls) != 0 {
				t.Fatalf("exit code %d after requests %v, want exit %d, no request, and:\n%s\ngot:\n%s",
					run.exitCode, stubCallPaths(run.calls), temporaryFileExitCode, want, run.output)
			}
		})
	}
}

func TestClientOutputFolderDocs(t *testing.T) {
	assertContainsAll(t, "implementation.md on the helpers' output folders",
		compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md")),
		"- two of these helpers keep their output in a folder that each run makes new, with mode `0700`: `scripts/60_execute_loop.sh` makes `execution-loop-*` in `$TMPDIR` (or `/tmp`), and `scripts/70_diagnostics.sh` makes `client-diagnostics-*` in `$TMPDIR` (or `/tmp`).",
		"With `WORKDIR_BASE`, and with `--output-dir` or `DIAGNOSTICS_OUTPUT_DIR`, they make it in the folder named there, which they make with mode `0700` when it is missing.",
		"They refuse that folder, or `$TMPDIR`, before their first request when it or a folder above it belongs to an account other than the caller, root or the user who ran sudo, or can be written by its group or by others and is not sticky. With umask `002`, as on Ubuntu, a folder that the caller made is writable by its group: `chmod go-w` on it is enough. `scripts/72_supported_local_setup.sh` makes its proof folder, and in it the `WORKDIR_BASE` that its `env.sh` names, so that only their owner can write them; a folder above the proof folder keeps its mode.",
		"They print the new folder's real path as `workdir=` and `bundle_dir=`.",
	)
	for _, tool := range clientOutputFolders {
		ws := newClientStubWorkspace(t)
		help := compactText(ws.run(t, "bash", tool.script, []string{"--help"}, nil).output)
		assertContainsAll(t, tool.script+" --help", help, append(tool.help,
			tool.prefix+"* in $TMPDIR, or in /tmp. A base directory that another account can change, also as a member of its group, is refused")...)
	}
}

// An output folder that cannot be made names the setting that named it, so
// the caller changes that setting instead of TMPDIR; a folder from TMPDIR
// keeps the TMPDIR advice.
func TestClientHelpersNameTheSettingOfAnOutputFolderThatCannotBeMade(t *testing.T) {
	blockedName := "not-a-dir"
	makeBase := func(t *testing.T, ws clientStubWorkspace) string {
		t.Helper()
		blocked := filepath.Join(ws.dir, blockedName)
		if err := os.WriteFile(blocked, []byte("file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(blocked, "below")
	}
	adviceEnd := clientFailureAdviceEnd("input")
	for _, tc := range []struct {
		name    string
		script  string
		args    func(t *testing.T, ws clientStubWorkspace) []string
		env     func(t *testing.T, ws clientStubWorkspace, base string) map[string]string
		heading string
		next    func(base string) string
	}{
		{
			name:   "60 WORKDIR_BASE",
			script: "scripts/60_execute_loop.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{"WORKDIR_BASE": base, "AGS_URL": ""}
			},
			heading: "internal: failed",
			next: func(base string) string {
				return "No request was sent. Name another output folder with WORKDIR_BASE before retrying setup." + adviceEnd
			},
		},
		{
			name:   "70 DIAGNOSTICS_OUTPUT_DIR",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--category", "input"}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{"DIAGNOSTICS_OUTPUT_DIR": base}
			},
			heading: "diagnostics: failed",
			next: func(base string) string {
				return "No request was sent. Name another output folder with DIAGNOSTICS_OUTPUT_DIR before retrying diagnostics." + adviceEnd
			},
		},
		{
			name:   "70 --output-dir",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--category", "input", "--output-dir", "__BASE__"}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{"DIAGNOSTICS_OUTPUT_DIR": filepath.Join(ws.dir, "other")}
			},
			heading: "diagnostics: failed",
			next: func(base string) string {
				return "No request was sent. Name another output folder with --output-dir before retrying diagnostics." + adviceEnd
			},
		},
		{
			name:   "70 --output-dir for a run",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--run-id", "run-0123456789abcdef", "--output-dir", "__BASE__"}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{}
			},
			heading: "diagnostics: failed",
			next: func(base string) string {
				return "Name another output folder with --output-dir before retrying diagnostics." + adviceEnd
			},
		},
		{
			name:   "70 empty --output-dir",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--category", "input", "--output-dir", ""}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{
					"TMPDIR":                 base,
					"DIAGNOSTICS_OUTPUT_DIR": filepath.Join(ws.dir, "other"),
				}
			},
			heading: "diagnostics: failed",
			next: func(base string) string {
				return "No request was sent. Free space in the temporary folder named in the message, " +
					"or set TMPDIR to a writable folder with free space before retrying diagnostics." + adviceEnd
			},
		},
		{
			name:   "70 run from missing TMPDIR",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace) []string {
				return []string{"--run-id", "run-0123456789abcdef"}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{"TMPDIR": base}
			},
			heading: "diagnostics: failed",
			next: func(base string) string {
				return "Free space in the temporary folder named in the message, " +
					"or set TMPDIR to a writable folder with free space before retrying diagnostics." + adviceEnd
			},
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			base := makeBase(t, ws)
			args := tc.args(t, ws)
			for index, arg := range args {
				if arg == "__BASE__" {
					args[index] = base
				}
			}
			if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", append([]string{repoPath(tc.script)}, args...)...)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = ws.env(tc.env(t, ws, base))
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if err == nil || !errors.As(err, &exitErr) {
				t.Fatalf("run %s: %v\n%s", tc.script, err, output)
			}
			run := clientScriptRun{output: string(output), exitCode: exitErr.ExitCode(), calls: readStubCurlCalls(t, ws.log)}
			if run.exitCode != temporaryFileExitCode {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Fatalf("made requests %v:\n%s", stubCallPaths(run.calls), run.output)
			}
			want := tc.heading + "\nfailure category: " + temporaryFileCategory + "\n" +
				"message: cannot create a temporary file in " + base + "\n" +
				"next: " + tc.next(base) + "\n"
			if run.output != want {
				t.Fatalf("output\ngot:\n%s\nwant:\n%s", run.output, want)
			}
		})
	}
}

// The failure after the output folder's own mktemp -d keeps its setting and
// run-known advice, not only the mkdir failure before the check.
func TestClientOutputFolderMktempFailureKeepsSettingAndRunKnown(t *testing.T) {
	adviceEnd := clientFailureAdviceEnd("input")
	for _, tc := range []struct {
		name    string
		script  string
		args    func(t *testing.T, ws clientStubWorkspace, base string) []string
		env     func(t *testing.T, ws clientStubWorkspace, base string) map[string]string
		heading string
		next    string
	}{
		{
			name:   "60 WORKDIR_BASE",
			script: "scripts/60_execute_loop.sh",
			args: func(t *testing.T, ws clientStubWorkspace, base string) []string {
				return []string{"--artifact-digest", stubRunDigest, executeLoopSpec(t, t.TempDir(), false)}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{"WORKDIR_BASE": base, "AGS_URL": ""}
			},
			heading: "internal: failed",
			next:    "No request was sent. Name another output folder with WORKDIR_BASE before retrying setup." + adviceEnd,
		},
		{
			name:   "70 run with --output-dir",
			script: "scripts/70_diagnostics.sh",
			args: func(t *testing.T, ws clientStubWorkspace, base string) []string {
				return []string{"--run-id", "run-0123456789abcdef", "--output-dir", base}
			},
			env: func(t *testing.T, ws clientStubWorkspace, base string) map[string]string {
				return map[string]string{}
			},
			heading: "diagnostics: failed",
			next:    "Name another output folder with --output-dir before retrying diagnostics." + adviceEnd,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ws := newClientStubWorkspace(t)
			base := filepath.Join(ws.dir, "named-base")
			if err := os.Mkdir(base, 0o700); err != nil {
				t.Fatal(err)
			}
			realMktemp, err := exec.LookPath("mktemp")
			if err != nil {
				t.Fatal(err)
			}
			standIn := "#!/bin/sh\n" +
				"if [ \"${1:-}\" = \"-d\" ]; then\n" +
				"  printf 'stand-in mktemp: refused\\n' >&2\n" +
				"  exit 1\n" +
				"fi\n" +
				"exec \"" + realMktemp + "\" \"$@\"\n"
			if err := os.WriteFile(filepath.Join(ws.bin, "mktemp"), []byte(standIn), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ws.log, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", append([]string{repoPath(tc.script)}, tc.args(t, ws, base)...)...)
			cmd.Dir = executionSubstrateRepoRoot
			cmd.Env = ws.env(tc.env(t, ws, base))
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if err == nil || !errors.As(err, &exitErr) {
				t.Fatalf("run %s: %v\n%s", tc.script, err, output)
			}
			run := clientScriptRun{output: string(output), exitCode: exitErr.ExitCode(), calls: readStubCurlCalls(t, ws.log)}
			if run.exitCode != temporaryFileExitCode {
				t.Fatalf("exit code %d, want %d:\n%s", run.exitCode, temporaryFileExitCode, run.output)
			}
			if len(run.calls) != 0 {
				t.Fatalf("made requests %v:\n%s", stubCallPaths(run.calls), run.output)
			}
			want := tc.heading + "\nfailure category: " + temporaryFileCategory + "\n" +
				"message: cannot create a temporary file in " + base + "\n" +
				"next: " + tc.next + "\n"
			if run.output != want {
				t.Fatalf("output\ngot:\n%s\nwant:\n%s", run.output, want)
			}
		})
	}
}
