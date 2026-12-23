package scripts_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
	},
	{
		script: "scripts/70_diagnostics.sh",
		args:   func(*testing.T) []string { return []string{"--category", "input"} },
		base:   "DIAGNOSTICS_OUTPUT_DIR",
		prefix: "client-diagnostics-",
		name:   "input",
		line:   "bundle_dir=",
		file:   "summary.txt",
	},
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
					name: "in a temporary folder with a slash at the end",
					extra: func(ws clientStubWorkspace) (map[string]string, string) {
						return map[string]string{"TMPDIR": ws.dir + "/"}, ws.dir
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

// The stand-in date makes folders, each with a link in it, under names built
// from the time stamp and the process numbers of the helper. The helper must
// make another folder and leave those as they are.
func TestClientHelpersUseNoFolderThatIsThereAlready(t *testing.T) {
	const date = `#!/bin/sh
[ "$*" = "-u +%Y%m%dT%H%M%SZ" ] || exec /bin/date "$@"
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

// With no TMPDIR either, a helper asks for a folder in /tmp. It stops when it
// gets none.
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
			asked := regexp.MustCompile(`stand-in mktemp: no folder for -d /tmp/` + tool.prefix + tool.name + `-[0-9]{8}T[0-9]{6}Z-XXXXXX\n$`)
			if run.exitCode == 0 || !asked.MatchString(run.output) || len(run.calls) != 0 {
				t.Fatalf("exit code %d after requests %v, want a stop at the folder and no request:\n%s", run.exitCode, stubCallPaths(run.calls), run.output)
			}
		})
	}
}

func TestClientOutputFolderDocs(t *testing.T) {
	doc := compactText(mustRead(t, ".docs/execution_lifecycle/implementation.md"))
	for _, tool := range clientOutputFolders {
		want := "`" + tool.script + "` makes `" + tool.prefix + "*` in `$TMPDIR` (or `/tmp`)"
		if !strings.Contains(doc, want) {
			t.Errorf("implementation.md does not say %q", want)
		}
		ws := newClientStubWorkspace(t)
		if help := ws.run(t, "bash", tool.script, []string{"--help"}, nil); !strings.Contains(help.output, tool.prefix+"* in $TMPDIR, or in /tmp") || !strings.Contains(help.output, tool.base) {
			t.Errorf("%s --help does not say where the folder is made:\n%s", tool.script, help.output)
		}
	}
}
