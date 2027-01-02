package scripts_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"

	"execution-substrate/es/controlstate/controlstatetest"
)

const (
	putBackStateDir       = "var/lib/es-state"
	putBackStateESBinary  = "usr/local/lib/execution-substrate/bin/es"
	putBackStateEGSConfig = "etc/execution-substrate/egs.json"
)

// putBackStateHost is a host whose ES is stopped. Its database has the trust
// floor 9, EGS serves the revision 12, and copy is a copy of the database from
// before, with the floor 3.
type putBackStateHost struct {
	*upgradeHost
	copy string
	// config is a config of its own for `es state` commands of the test.
	config string
}

// buildES builds ES of this tree for the machine running the test.
func buildES(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "es")
	cmd := exec.Command("go", "build", "-o", out, "execution-substrate/cmd/es")
	cmd.Dir, cmd.Env = executionSubstrateRepoRoot, append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build es: %v\n%s", err, output)
	}
	return []byte(mustReadBinary(t, out))
}

func mustReadBinary(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func newPutBackStateHost(t *testing.T, es []byte) *putBackStateHost {
	t.Helper()
	doc := narrowESConfig(t)
	doc["state"] = map[string]any{"dir": "/" + putBackStateDir}
	h := &putBackStateHost{upgradeHost: dropProfileHost(t, jsonText(t, doc)), copy: filepath.Join(t.TempDir(), "es-state")}
	h.write(putBackStateEGSConfig, `{"publication": {"update_revision": 12}}`, 0o640)
	h.mkdir("usr/local/lib/execution-substrate/bin", 0o755)
	h.write(putBackStateESBinary, string(es), 0o755)
	h.mkdir("var/lib", 0o755)
	h.mkdir(putBackStateDir, 0o700)

	h.bin = t.TempDir()
	h.setES("inactive")
	fake := "#!/bin/sh\n[ \"$*\" = 'is-active es' ] || { echo \"unexpected: $*\" >&2; exit 2; }\ncat \"$FAKE_STATE/es-is\"\n"
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}

	doc["state"] = map[string]any{"dir": h.path(putBackStateDir)}
	h.config = narrowConfigCopy(t, jsonText(t, doc))
	h.es("init", "-highest-egs-revision", "3")
	if err := os.CopyFS(h.copy, os.DirFS(h.path(putBackStateDir))); err != nil {
		t.Fatal(err)
	}
	h.es("mark-restored", "-highest-egs-revision", "9", "-highest-policy-revision", "0")
	return h
}

// setES makes the fake systemctl say that es.service is in this state.
func (h *putBackStateHost) setES(state string) { h.mark("es-is", state+"\n") }

// putBackStateFloors are the floors that an ES with the owner policy is given
// where a test is about something else: this host never had a policy.
var putBackStateFloors = []string{"--highest-egs-revision", "12", "--highest-policy-revision", "0"}

// from is how the command is called with these floors and the copy in folder.
func from(folder string) []string { return append([]string{"--from", folder}, putBackStateFloors...) }

// es runs an `es state` command on the host's database.
func (h *putBackStateHost) es(command string, args ...string) {
	h.t.Helper()
	cmd := exec.Command(h.path(putBackStateESBinary), append([]string{"state", command, "-config", h.config}, args...)...)
	cmd.Dir = h.state
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("es state %s: %v\n%s", command, err, out)
	}
}

// python runs code against a database, as a program of its own.
func python(t *testing.T, code string, args ...string) string {
	t.Helper()
	cmd := exec.Command("python3", append([]string{"-I", "-c", code}, args...)...)
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// stateOf is the epoch and the trust floor in the database of folder.
func stateOf(t *testing.T, folder string) string {
	t.Helper()
	return python(t, `
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
floor, = db.execute("SELECT value FROM es_floor WHERE name = 'egs_trust_sequence'").fetchone()
epoch, = db.execute("SELECT epoch FROM es_installation").fetchone()
print(f"epoch {epoch}, floor {floor}")
`, filepath.Join(folder, esStateDatabaseName(t)))
}

// crashed leaves the database in folder as a crash in the middle of a write
// does: the file already has the floor 99, and the file beside it holds what
// takes that back.
func crashed(t *testing.T, folder string) {
	t.Helper()
	name := filepath.Join(folder, esStateDatabaseName(t))
	python(t, `
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("PRAGMA cache_size = 1")
db.execute("BEGIN IMMEDIATE")
for name, in db.execute("SELECT name FROM sqlite_schema WHERE type = 'trigger'").fetchall():
    db.execute(f"DROP TRIGGER {name}")
db.execute("UPDATE es_floor SET value = 99 WHERE name = 'egs_trust_sequence'")
db.execute("CREATE TABLE filler (data)")
for _ in range(200):
    db.execute("INSERT INTO filler VALUES (randomblob(4000))")
os._exit(0)
`, name)
	alone := filepath.Join(t.TempDir(), filepath.Base(name))
	if err := os.WriteFile(alone, []byte(mustReadBinary(t, name)), 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(name + "-journal"); err != nil || info.Size() == 0 {
		t.Fatalf("the crash left no journal: %v", err)
	}
	if got := python(t, `
import sqlite3, sys
try:
    print(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM es_floor WHERE name = 'egs_trust_sequence'").fetchone()[0])
except sqlite3.DatabaseError:
    print("damaged")
`, alone); got == "9" || got == "3" {
		t.Fatalf("without its journal the database still has the floor %s, so this crash shows nothing", got)
	}
}

func filesIn(t *testing.T, folder string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, entry := range entries {
		files[entry.Name()] = mustReadBinary(t, filepath.Join(folder, entry.Name()))
	}
	return files
}

type putBackStateReport struct {
	StateDir string `json:"state_dir"`
	Replaced string `json:"replaced"`
	ES       string `json:"es"`
}

func (h *putBackStateHost) putBack(args ...string) putBackStateReport {
	h.t.Helper()
	stdout, stderr, code := h.run(append([]string{"put-back-state"}, args...)...)
	if code != 0 || stderr != "" {
		h.t.Fatalf("put-back-state exited %d: %s", code, stderr)
	}
	var report putBackStateReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		h.t.Fatalf("put-back-state printed %q: %v", stdout, err)
	}
	return report
}

// An ES that starts on a copy of the database as it is accepts EGS's answers
// from the day of the copy. So the copy gets the folder's name only after the
// installed ES applied the restore rule to it.
func TestRemoteAlphaUpgradeESPutBackState(t *testing.T) {
	es := buildES(t)
	for _, c := range []struct {
		name string
		edit func(t *testing.T, h *putBackStateHost)
	}{
		{"as it is", func(*testing.T, *putBackStateHost) {}},
		{"after a failed start", func(_ *testing.T, h *putBackStateHost) { h.setES("failed") }},
		{"both in the middle of a write", func(t *testing.T, h *putBackStateHost) {
			crashed(t, h.copy)
			crashed(t, h.path(putBackStateDir))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newPutBackStateHost(t, es)
			c.edit(t, h)
			inUse, copied := filesIn(t, h.path(putBackStateDir)), filesIn(t, h.copy)
			config := mustRead(t, h.path(dropProfileESConfig))

			report := h.putBack(from(h.copy)...)
			if want := "epoch 1 to 2, trust floor sequence 12 (restored 3, given 12), policy floor revision 0 (restored 0, given 0); "; !strings.HasPrefix(report.ES, "es state mark-restored: installation ") ||
				!strings.Contains(report.ES, want) || !strings.Contains(report.ES, "restart EGS before you start ES") {
				t.Errorf("ES said %q, want %q and what to do with EGS", report.ES, want)
			}
			if !regexp.MustCompile(`^`+regexp.QuoteMeta(h.path(putBackStateDir))+`\.replaced-\d{8}T\d{6}Z$`).MatchString(report.Replaced) || report.StateDir != h.path(putBackStateDir) {
				t.Errorf("the report names %+v", report)
			}
			if got := filesIn(t, report.Replaced); !reflect.DeepEqual(got, inUse) {
				t.Error("the folder that was in use is not kept as it was")
			}
			if got := filesIn(t, h.copy); !reflect.DeepEqual(got, copied) {
				t.Error("the copy was changed")
			}
			if got := stateOf(t, h.path(putBackStateDir)); got != "epoch 2, floor 12" {
				t.Errorf("the database in place has %s", got)
			}
			if got := mustRead(t, h.path(dropProfileESConfig)); got != config {
				t.Error("es.json was changed")
			}
			if folder, file := modeOf(t, h.path(putBackStateDir)), modeOf(t, filepath.Join(h.path(putBackStateDir), esStateDatabaseName(t))); folder != 0o700 || file != 0o600 {
				t.Errorf("the folder is %04o and the database %04o, want 0700 and 0600", folder, file)
			}
			names, err := os.ReadDir(h.path("var/lib"))
			if err != nil || len(names) != 2 {
				t.Errorf("beside the two folders there is more: %v (%v)", names, err)
			}
			if left, err := os.ReadDir(h.path("var/backups")); err != nil || len(left) != 0 {
				t.Errorf("a copy of the database stayed behind: %v (%v)", left, err)
			}

			// The newer ES's database goes back the same way.
			again := h.putBack("--from", report.Replaced+"/", "--highest-egs-revision", "13", "--highest-policy-revision", "0")
			if got := stateOf(t, h.path(putBackStateDir)); got != "epoch 3, floor 13" {
				t.Errorf("after the way back to the newer ES: %s (%s)", got, again.ES)
			}
		})
	}
}

// Whatever stops the command leaves the database in use where it is.
func TestRemoteAlphaUpgradeESPutBackStateRefusals(t *testing.T) {
	es := buildES(t)
	database := esStateDatabaseName(t)
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Rename(path, path+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".real", path); err != nil {
			t.Fatal(err)
		}
	}
	setState := func(value any) func(*testing.T, *putBackStateHost) []string {
		return func(t *testing.T, h *putBackStateHost) []string {
			doc := narrowESConfig(t)
			if doc["state"] = value; value == nil {
				delete(doc, "state")
			}
			h.write(dropProfileESConfig, jsonText(t, doc), 0o640)
			return nil
		}
	}
	setEGS := func(config string) func(*testing.T, *putBackStateHost) []string {
		return func(_ *testing.T, h *putBackStateHost) []string {
			h.write(putBackStateEGSConfig, config, 0o640)
			return nil
		}
	}
	// installES puts a program in ES's place that runs script, with the real
	// ES as $real, the new database's folder as $new, and the two folders of
	// the test, which the command doesn't tell it.
	installES := func(script string) func(*testing.T, *putBackStateHost) []string {
		return func(t *testing.T, h *putBackStateHost) []string {
			real := filepath.Join(t.TempDir(), "es")
			if err := os.WriteFile(real, es, 0o755); err != nil {
				t.Fatal(err)
			}
			h.write(putBackStateESBinary, fmt.Sprintf("#!/bin/sh\nset -e\nreal='%s' FAKE_STATE='%s' FAKE_HOST_ROOT='%s'\nnew=\"$(dirname \"$4\")/state\"\n%s\n", real, h.state, h.root, script), 0o755)
			return nil
		}
	}
	const noState = "es.json does not set state.dir to a clean absolute path"
	const noRevision = "egs.json has no whole number in publication.update_revision"
	for _, c := range []struct {
		name string
		// edit may return other options for the command.
		edit func(t *testing.T, h *putBackStateHost) []string
		want string
	}{
		{"ES runs", func(_ *testing.T, h *putBackStateHost) []string { h.setES("active"); return nil }, "es.service is 'active': stop it first"},
		{"ES starts", func(_ *testing.T, h *putBackStateHost) []string { h.setES("activating"); return nil }, "es.service is 'activating': stop it first"},
		{"ES was started meanwhile", installES(`"$real" "$@"; echo active > "$FAKE_STATE/es-is"`), "es.service is 'active': stop it first"},
		{"no systemctl", func(t *testing.T, h *putBackStateHost) []string {
			h.bin = t.TempDir()
			if _, err := exec.LookPath("systemctl"); err != nil {
				return nil
			}
			h.env["PATH"] = h.bin // this machine has one of its own
			python, err := exec.LookPath("python3")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(python, filepath.Join(h.bin, "python3")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "'systemctl'"},
		{"a floor below the database's", func(_ *testing.T, h *putBackStateHost) []string {
			h.write(putBackStateEGSConfig, `{"publication": {"update_revision": 1}}`, 0o640)
			return []string{"--from", h.copy, "--highest-egs-revision", "8", "--highest-policy-revision", "0"}
		}, "--highest-egs-revision 8 is below 9, the trust floor of the database in /var/lib/es-state: give the highest publication.update_revision that EGS ever had on this host"},
		{"a floor below what EGS serves", func(_ *testing.T, h *putBackStateHost) []string {
			return []string{"--from", h.copy, "--highest-egs-revision", "11", "--highest-policy-revision", "0"}
		}, "--highest-egs-revision 11 is below 12, publication.update_revision in /etc/execution-substrate/egs.json"},
		{"a policy digest where there never was a policy", func(_ *testing.T, h *putBackStateHost) []string {
			return append(from(h.copy), "--policy-digest", "sha256:"+strings.Repeat("a", 64))
		}, "'es state mark-restored: -policy-digest is the digest of a revision, and -highest-policy-revision 0 says that there was none"},
		{"no egs.json", func(t *testing.T, h *putBackStateHost) []string { remove(t, h.path(putBackStateEGSConfig)); return nil }, "cannot read /etc/execution-substrate/egs.json ("},
		{"egs.json publishes nothing", setEGS(`{}`), noRevision},
		{"egs.json's revision is text", setEGS(`{"publication": {"update_revision": "12"}}`), noRevision},
		{"egs.json has its revision under a key that Go takes too", setEGS(`{"publication": {"update_revision": 12, "Update_revision": 20}}`), "cannot read /etc/execution-substrate/egs.json (it has the key 'Update_revision'"},
		{"egs.json's revision is true", setEGS(`{"publication": {"update_revision": true}}`), noRevision},
		{"no es.json", func(t *testing.T, h *putBackStateHost) []string { remove(t, h.path(dropProfileESConfig)); return nil }, "cannot read /etc/execution-substrate/es.json ("},
		{"es.json has state.dir under a key that Go takes too", func(t *testing.T, h *putBackStateHost) []string {
			setState(map[string]any{"dir": "/" + putBackStateDir, "Dir": "/var/lib/other"})(t, h)
			return nil
		}, "cannot read /etc/execution-substrate/es.json (it has the key 'Dir'"},
		{"es.json without state", setState(nil), noState},
		{"es.json without state.dir", setState(map[string]any{}), noState},
		{"a relative state.dir", setState(map[string]any{"dir": "var/lib/es-state"}), noState},
		{"no folder in use", func(t *testing.T, h *putBackStateHost) []string { remove(t, h.path(putBackStateDir)); return nil }, "No such file or directory"},
		{"no database in use", func(t *testing.T, h *putBackStateHost) []string {
			remove(t, filepath.Join(h.path(putBackStateDir), database))
			return nil
		}, "/var/lib/es-state has no " + database},
		{"the folder in use is a link", func(t *testing.T, h *putBackStateHost) []string { link(t, h.path(putBackStateDir)); return nil }, "/var/lib/es-state is not a folder"},
		{"a folder above state.dir that others can write", func(t *testing.T, h *putBackStateHost) []string {
			if err := os.Chmod(h.path("var"), 0o775); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "/var, above state.dir, must be a folder of root's that no one else can write"},
		{"a link above state.dir", func(t *testing.T, h *putBackStateHost) []string { link(t, h.path("var/lib")); return nil }, "/var/lib, above state.dir, must be a folder of root's"},
		{"a database in use whose floor is text", func(t *testing.T, h *putBackStateHost) []string {
			remove(t, filepath.Join(h.path(putBackStateDir), database))
			python(t, `
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE es_floor (name, value)")
    db.execute("INSERT INTO es_floor VALUES ('egs_trust_sequence', ?)", ("nine\x1b[2J\n",))
`, filepath.Join(h.path(putBackStateDir), database))
			return nil
		}, "cannot read the floors of the database in /var/lib/es-state (\"invalid literal"},
		{"a damaged database in use", func(t *testing.T, h *putBackStateHost) []string {
			h.write(putBackStateDir+"/"+database, strings.Repeat("x", 5000), 0o600)
			return nil
		}, "cannot read the floors of the database in /var/lib/es-state ('file is not a database')"},
		{"a database in use without a floor", func(t *testing.T, h *putBackStateHost) []string {
			remove(t, filepath.Join(h.path(putBackStateDir), database))
			python(t, `import sqlite3, sys; sqlite3.connect(sys.argv[1]).execute("CREATE TABLE es_floor (name, value)")`, filepath.Join(h.path(putBackStateDir), database))
			return nil
		}, "cannot read the floors of the database in /var/lib/es-state (\"'NoneType' object is not subscriptable\")"},
		{"a link beside the database in use", func(t *testing.T, h *putBackStateHost) []string {
			if err := os.Symlink(h.path(dropProfileESConfig), filepath.Join(h.path(putBackStateDir), database+"-journal")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "cannot put "},
		{"a pipe beside the database in use", func(t *testing.T, h *putBackStateHost) []string {
			if err := syscall.Mkfifo(filepath.Join(h.path(putBackStateDir), database+"-wal"), 0o600); err != nil {
				t.Fatal(err)
			}
			return nil
		}, database + "-wal is not a regular file"},
		{"the folder in use as the copy", func(_ *testing.T, h *putBackStateHost) []string {
			return from(h.path("var/lib") + "/../lib/es-state")
		}, "is state.dir itself"},
		{"no copy", func(t *testing.T, h *putBackStateHost) []string { remove(t, h.copy); return nil }, "No such file or directory"},
		{"the copy is a file", func(t *testing.T, h *putBackStateHost) []string {
			return from(filepath.Join(h.copy, database))
		}, database + " is not a folder"},
		{"the copy is a link", func(t *testing.T, h *putBackStateHost) []string { link(t, h.copy); return nil }, "es-state is not a folder"},
		{"the copy is a link with a slash behind it", func(t *testing.T, h *putBackStateHost) []string {
			link(t, h.copy)
			return from(h.copy + "/")
		}, "es-state is not a folder"},
		{"the copy is a link with more behind it", func(t *testing.T, h *putBackStateHost) []string {
			link(t, h.copy)
			return from(h.copy + "//.//")
		}, "es-state is not a folder"},
		{"no database in the copy", func(t *testing.T, h *putBackStateHost) []string {
			remove(t, filepath.Join(h.copy, database))
			return nil
		}, "has no " + database},
		{"a link in the copy", func(t *testing.T, h *putBackStateHost) []string {
			link(t, filepath.Join(h.copy, database))
			return nil
		}, "cannot put "},
		{"a folder in the database's place", func(t *testing.T, h *putBackStateHost) []string {
			remove(t, filepath.Join(h.copy, database))
			if err := os.Mkdir(filepath.Join(h.copy, database), 0o700); err != nil {
				t.Fatal(err)
			}
			return nil
		}, database + " is not a regular file"},
		{"a pipe in the database's place", func(t *testing.T, h *putBackStateHost) []string {
			remove(t, filepath.Join(h.copy, database))
			if err := syscall.Mkfifo(filepath.Join(h.copy, database), 0o600); err != nil {
				t.Fatal(err)
			}
			return nil
		}, database + " is not a regular file"},
		{"ES refuses the copy", func(t *testing.T, h *putBackStateHost) []string {
			if err := os.WriteFile(filepath.Join(h.copy, database), []byte(strings.Repeat("x", 5000)), 0o600); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "the installed ES did not apply the restore rule to a copy of "},
		// What ES starts ends with it, or this run would wait for it.
		{"a signal", installES(`kill -TERM "$PPID"; sleep 60 & wait`), "signal 15 ended the command"},
		{"a terminal that hangs up", installES(`kill -HUP "$PPID"; sleep 60 & wait`), "signal 1 ended the command"},
		{"Ctrl-C", installES(`kill -INT "$PPID"; sleep 60 & wait`), "signal 2 ended the command"},
		{"ES stops after the restore", installES(`"$real" "$@"; exit 7`), "the installed ES did not apply the restore rule to a copy of "},
		// At this moment the folder of state.dir is the one with the floor 9,
		// and the copy is under no name that es.json knows.
		{"ES looks around", installES(`[ "$1 $2 $3 $5 $6 $7 $8 $#" = 'state mark-restored -config -highest-egs-revision 12 -highest-policy-revision 0 8' ]; test -s "$new/` + database + `"; ` +
			`test -d "$FAKE_HOST_ROOT/` + putBackStateDir + `"; ls "$FAKE_HOST_ROOT/var/lib" >&2; exit 1`), `'es-state\nes-state.putting-back-`},
		// ES's messages can hold names out of the database, which ES's user can
		// write: here one that clears the screen and looks like a report.
		{"ES's message has a text for the terminal", installES(`printf '\033[2J\n{"state_dir": "x"}\033[8m \377' >&2; exit 1`),
			`: '\x1b[2J\n{"state_dir": "x"}\x1b[8m \\xff'; nothing was changed`},
		{"no ES", func(t *testing.T, h *putBackStateHost) []string { remove(t, h.path(putBackStateESBinary)); return nil }, "No such file or directory"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newPutBackStateHost(t, es)
			args := c.edit(t, h)
			if args == nil {
				args = from(h.copy)
			}
			before := h.snapshot()
			cmd := h.command(append([]string{"put-back-state"}, args...)...)
			var out, errs strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &errs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			late := time.AfterFunc(40*time.Second, func() {
				t.Error("the command still runs after 40 seconds")
				cmd.Process.Kill()
			})
			_ = cmd.Wait()
			late.Stop()
			stdout, stderr, code := out.String(), errs.String(), cmd.ProcessState.ExitCode()
			if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "remote alpha ES upgrade refused: ") || !strings.HasSuffix(stderr, "nothing was changed\n") {
				t.Errorf("exit %d, stdout %q, stderr %q, want a refusal that changed nothing", code, stdout, stderr)
			}
			if !strings.Contains(strings.ReplaceAll(stderr, h.root, ""), c.want) {
				t.Errorf("the refusal is %q, want %q in it", stderr, c.want)
			}
			if strings.ContainsFunc(strings.TrimSuffix(stderr, "\n"), unicode.IsControl) {
				t.Errorf("the refusal tells the terminal what to do: %q", stderr)
			}
			after := h.snapshot()
			for _, shared := range []string{"run", dropProfileLock} {
				delete(before, shared)
				delete(after, shared)
			}
			if !reflect.DeepEqual(after, before) {
				t.Errorf("the host changed: before %v, after %v", before, after)
			}
		})
	}

	for _, floor := range []string{"", "-1", "+12", "012", "1_2", "12.0", "twelve", "\u0661\u0662", "99999999999999999999"} {
		h := newPutBackStateHost(t, es)
		for option, other := range map[string]string{"--highest-egs-revision": "--highest-policy-revision=0", "--highest-policy-revision": "--highest-egs-revision=12"} {
			if _, stderr, code := h.run("put-back-state", "--from", h.copy, other, option+"="+floor); code != 2 || !strings.Contains(stderr, "is not a whole number from 0") {
				t.Errorf("%s %q: exit %d, %q", option, floor, code, stderr)
			}
		}
	}
	h := newPutBackStateHost(t, es)
	for _, digest := range []string{"", strings.Repeat("a", 64), "sha256:" + strings.Repeat("a", 63), "sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 65), "sha512:" + strings.Repeat("a", 64)} {
		if _, stderr, code := h.run("put-back-state", "--from", h.copy, "--highest-egs-revision=12", "--highest-policy-revision=1", "--policy-digest="+digest); code != 2 || !strings.Contains(stderr, "is not sha256: and 64 lower-case hexadecimal digits") {
			t.Errorf("--policy-digest %q: exit %d, %q", digest, code, stderr)
		}
	}
	if _, stderr, code := h.run("put-back-state", "--from", h.copy, "--highest-policy-revision=0"); code != 2 || !strings.Contains(stderr, "--highest-egs-revision") {
		t.Errorf("without --highest-egs-revision: exit %d, %q", code, stderr)
	}
}

// policyFloorOf is the floor of the owner policy in the database of folder.
func policyFloorOf(t *testing.T, folder string) string {
	t.Helper()
	return python(t, `
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
print(*(db.execute("SELECT value, lower(hex(digest)) FROM es_floor WHERE name = 'owner_policy_revision'").fetchone() or ["none"]))
`, filepath.Join(folder, esStateDatabaseName(t)))
}

// An ES that has the owner policy would decide by the older rules of a copy. So
// it is told the newest revision, and that is never one from before what the
// database in use has had.
func TestRemoteAlphaUpgradeESPutBackStateKeepsTheOwnerPolicy(t *testing.T) {
	es := buildES(t)
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const had = "revision 2 of the owner policy, which the database in /var/lib/es-state has had: give the "
	for _, c := range []struct {
		name    string
		options []string
		// floor is what the database in place has then, or refusal what the
		// command says.
		floor, refusal string
	}{
		{"the newest revision", []string{"--highest-policy-revision", "2", "--policy-digest", "sha256:" + a}, "2 " + a, ""},
		{"a later revision", []string{"--highest-policy-revision", "3", "--policy-digest", "sha256:" + b}, "3 " + b, ""},
		{"an older revision", []string{"--highest-policy-revision", "1", "--policy-digest", "sha256:" + a}, "", "--highest-policy-revision 1 is below " + had + "newest revision that this host ever had"},
		{"no policy", []string{"--highest-policy-revision", "0"}, "", "--highest-policy-revision 0 is below " + had + "newest"},
		{"another digest", []string{"--highest-policy-revision", "2", "--policy-digest", "sha256:" + b}, "",
			"--policy-digest sha256:" + b + " is not sha256:" + a + ", the digest of " + had + "digest from your record"},
		// Without a digest ES itself refuses, and without a revision it would
		// get the command that leaves the digest out.
		{"no digest", []string{"--highest-policy-revision", "2"}, "", "'es state mark-restored: -policy-digest is required: give the digest of revision 2 "},
		{"a digest alone", []string{"--policy-digest", "sha256:" + a}, "", "--policy-digest is the digest of a revision: give --highest-policy-revision too"},
		{"neither", nil, "", "; an ES that has the owner policy needs --highest-policy-revision and --policy-digest too; nothing was changed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newPutBackStateHost(t, es)
			h.es("mark-restored", "-highest-egs-revision", "9", "-highest-policy-revision", "2", "-policy-digest", "sha256:"+a)
			args := append([]string{"--from", h.copy, "--highest-egs-revision", "12"}, c.options...)
			if c.refusal == "" {
				h.putBack(args...)
				if got := policyFloorOf(t, h.path(putBackStateDir)); got != c.floor {
					t.Errorf("the database in place has the policy floor %q, want %q", got, c.floor)
				}
				return
			}
			before := h.snapshot()
			stdout, stderr, code := h.run(append([]string{"put-back-state"}, args...)...)
			if code != 1 || stdout != "" || !strings.Contains(strings.ReplaceAll(stderr, h.root, ""), c.refusal) || !strings.HasSuffix(stderr, "nothing was changed\n") {
				t.Errorf("exit %d, stdout %q, stderr %q, want the refusal %q", code, stdout, stderr, c.refusal)
			}
			after := h.snapshot()
			for _, shared := range []string{"run", dropProfileLock} {
				delete(before, shared)
				delete(after, shared)
			}
			assertRestored(t, before, after)
		})
	}
}

// An ES from before the owner policy has the command under another name, with
// the trust floor alone. Here a program that takes only that stands in for it,
// and this tree's ES does the work. The copy is of that ES's format, with the
// epoch 3 and the trust floor 41.
func TestRemoteAlphaUpgradeESPutBackStateForAnESFromBeforeTheOwnerPolicy(t *testing.T) {
	es := buildES(t)
	h := newPutBackStateHost(t, es)
	policy := []string{"-highest-policy-revision", "1", "-policy-digest", "sha256:" + strings.Repeat("a", 64)}
	h.es("mark-restored", append([]string{"-highest-egs-revision", "9"}, policy...)...)
	older := filepath.Join(h.copy, esStateDatabaseName(t))
	if err := os.Remove(older); err != nil {
		t.Fatal(err)
	}
	controlstatetest.Write(t, older, 3)
	newer := filepath.Join(t.TempDir(), "es")
	if err := os.WriteFile(newer, es, 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(putBackStateESBinary, `#!/bin/sh
[ "$1 $2 $3 $5 $#" = 'state restore -config -trust-floor 6' ] || { echo 'usage: es state init|restore -config <es.json> -trust-floor <n>' >&2; exit 2; }
exec '`+newer+`' state mark-restored -config "$4" -highest-egs-revision "$6" -highest-policy-revision 0
`, 0o755)

	withPolicy := []string{"--highest-egs-revision", "50", "-" + policy[0], policy[1], "-" + policy[2], policy[3]}
	if _, stderr, code := h.run(append([]string{"put-back-state", "--from", h.copy}, withPolicy...)...); code != 1 ||
		!strings.HasSuffix(stderr, `: 'usage: es state init|restore -config <es.json> -trust-floor <n>'; nothing was changed`+"\n") {
		t.Errorf("with the options for the owner policy: exit %d, %q", code, stderr)
	}
	report := h.putBack("--from", h.copy, "--highest-egs-revision", "50")
	if got, want := stateOf(t, h.path(putBackStateDir))+", policy "+policyFloorOf(t, h.path(putBackStateDir)), "epoch 4, floor 50, policy none"; got != want {
		t.Errorf("the database in place has %s, want %s", got, want)
	}

	// The newer ES comes back, and the policy that it had with it.
	h.write(putBackStateESBinary, string(es), 0o755)
	again := h.putBack(append([]string{"--from", report.Replaced}, withPolicy...)...)
	if got, want := stateOf(t, h.path(putBackStateDir))+", policy "+policyFloorOf(t, h.path(putBackStateDir)), "epoch 4, floor 50, policy 1 "+strings.Repeat("a", 64); got != want {
		t.Errorf("after the way back to the newer ES: %s, want %s (%s)", got, want, again.ES)
	}
}

// putBackStateDriver runs the tool with one of its parts replaced.
const putBackStateDriver = `
import ctypes, errno, importlib.util, os, signal, stat, struct, sys
tool, how = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("upgrade", tool)
up = importlib.util.module_from_spec(spec)
spec.loader.exec_module(up)
rename, renames = os.rename, []

def watched(source, target):
    renames.append(target)
    if how == "second rename fails" and len(renames) == 2 or how == "every later rename fails" and len(renames) > 1:
        raise OSError("no")
    rename(source, target)
    if how == "signals":
        for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            os.kill(os.getpid(), signum)
os.rename = watched
for_es = "with an account for ES"
if how.startswith(for_es) or how in ("as root", "no new keyring", "a kernel that refuses", "no such call", "the answer 0"):
    ids = os.getuid(), os.getgid()
    es_ids = (65533, 65534) if how == "as root" else (65534, 65534) if how.startswith(for_es) else ids
    up.test_mode, up.root_ids, up.user_ids = (lambda: False), (lambda: ids), (lambda name: es_ids if name == "es" else None)
if how == "as root":
    # The steps that give a folder or a file to ES's user, and the exchange.
    # No owner changes, so this runs as any user.
    opened = {}

    def log(*words):
        with open(os.path.join(os.environ["FAKE_STATE"], "steps"), "a") as steps:
            print(*words, file=steps)

    def chown(path, uid, gid, **options):
        log("chown", os.path.basename(path), *({ids[0]: "root", 65533: "es"}.get(uid, uid), {ids[1]: "root", 65534: "es"}.get(gid, gid)), options)

    def opening(path, *args, real=os.open, **options):
        fd = real(path, *args, **options)
        opened[fd] = os.path.basename(path)
        return fd

    def closing(fd, real=os.close):
        opened.pop(fd, None)
        real(fd)

    def sync(fd, real=os.fsync):
        if fd in opened:
            log("fsync", opened[fd])
        real(fd)

    def chmod(path, mode, real=os.chmod):
        log("chmod", os.path.basename(path), f"{mode:04o}")
        real(path, mode)

    def renaming(source, target, real=os.rename):
        log("rename", os.path.basename(source), os.path.basename(target))
        real(source, target)
    os.chown, os.open, os.close, os.fsync, os.chmod, os.rename = chown, opening, closing, sync, chmod, renaming
    up.ONLY_ES_USER = "import os, sys; os.execv(sys.argv[3], sys.argv[3:])"
if how == for_es + ", and setpriv changes nothing":
    os.chown = lambda *args, **options: None
for kind, options in {"inheritable": [], "ambient": ["--ambient-caps=+dac_override"]}.items():
    # Start again with a capability, and with no_setuid_fixup: a change of the user alone takes nothing away.
    if f"an {kind} capability" in how and "AGAIN" not in os.environ:
        os.environ["AGAIN"] = "yes"
        os.execvp("setpriv", ["setpriv", "--securebits=+no_setuid_fixup", "--inh-caps=+dac_override", *options, *sys.orig_argv])
if "the kernel only says yes to " in how:
    # A filter (seccomp) that answers 0 to one call, without making it.
    os.setgroups([0, 65534])
    call = {"x86_64": {"setgroups": 116, "setresuid": 117, "setresgid": 119, "capset": 126}, "aarch64": {"setgroups": 159, "setresuid": 147, "setresgid": 149, "capset": 91}}[os.uname().machine][how.split()[-1]]
    program = b"".join(struct.pack("HBBI", *line) for line in ((0x20, 0, 0, 0), (0x15, 0, 1, call), (0x06, 0, 0, 0x00050000), (0x06, 0, 0, 0x7FFF0000)))
    held = ctypes.create_string_buffer(program)
    PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 22, 2
    if ctypes.CDLL(None).prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, struct.pack("HP", 4, ctypes.addressof(held))) != 0:
        sys.exit("no filter")
if how == "no new keyring":
    up.IN_NEW_SESSION_KEYRING = up.IN_NEW_SESSION_KEYRING.replace("JOIN_SESSION_KEYRING = 1", "JOIN_SESSION_KEYRING = -1")
if how == "a kernel that refuses":
    # No name may start with a dot (EPERM).
    up.IN_NEW_SESSION_KEYRING = up.IN_NEW_SESSION_KEYRING.replace("KEYRING), None)", "KEYRING), b'.es')")
if how == "the answer 0":
    # KEYCTL_SET_REQKEY_KEYRING sets the default again and returns the old one, 0.
    up.IN_NEW_SESSION_KEYRING = up.IN_NEW_SESSION_KEYRING.replace("JOIN_SESSION_KEYRING = 1", "JOIN_SESSION_KEYRING = 14")
if how == "no such call":
    # The kernel answers so to each number that it doesn't know.
    up.IN_NEW_SESSION_KEYRING = up.IN_NEW_SESSION_KEYRING.replace(": 250", ": 99999").replace(": 219", ": 99999")
def no_keyrings():
    """Only Linux has keyrings. And the closed room in which a change is tried before its review answers "no such call"."""
    if sys.platform != "linux":
        return True
    number, get_id, of_this_session = {"x86_64": 250, "aarch64": 219}[os.uname().machine], 0, -3
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(*map(ctypes.c_long, (number, get_id, of_this_session, 0))) < 0 and ctypes.get_errno() == errno.ENOSYS
if no_keyrings():
    # macOS gives every Python a variable of its own.
    up.IN_NEW_SESSION_KEYRING = "import os, sys; os.environ.pop('__CF_USER_TEXT_ENCODING', None); os.execvp(sys.argv[1], sys.argv[1:])"
if how == "short time limits":
    run = up.run
    up.run = lambda args, timeout=120, **options: run(args, timeout=min(timeout, 1), **options)
if how == "folders too deep for rmtree":
    def give_up(path, ignore_errors=False):
        raise RecursionError
    up.shutil.rmtree = give_up
if how == "a signal at the end":
    def slow(path, real=up.shutil.rmtree, **options):
        os.kill(os.getpid(), signal.SIGTERM)
        real(path, **options)
    up.shutil.rmtree = slow
if how == "a signal while the floor is read":
    up.READ_FLOORS = f"""
import os, signal, time
with open({os.path.join(os.environ["FAKE_STATE"], "reader")!r}, "w") as out:
    out.write(str(os.getpid()))
os.kill(os.getppid(), signal.SIGTERM)
time.sleep(60)
"""
if how == "another answer about the floors":
    up.READ_FLOORS = "print('9 0 sha256:\\x1b[2J')"
if how == "the held folder":
    source = sys.argv[sys.argv.index("--from") + 1]

    def swapping(path, flags, *args, real=os.open, **options):
        fd = real(path, flags, *args, **options)
        if path == source and flags & os.O_DIRECTORY:
            rename(source, source + ".real")
            rename(source + ".other", source)
        return fd
    os.open = swapping
if how == "another account's parents":
    up.root_ids = lambda: (os.getuid() + 1, os.getgid())
if how == "a swap":
    mkdir, source = os.mkdir, sys.argv[sys.argv.index("--from") + 1]

    def swap(path, *mode):
        mkdir(path, *mode)
        if os.path.basename(path) == "state":
            rename(source, source + ".real")
            os.symlink(source + ".real", source)
    os.mkdir = swap
if how == "another account's folder":
    fstat = os.fstat

    def other(fd):
        st = fstat(fd)
        return os.stat_result([*st[:4], st.st_uid + stat.S_ISDIR(st.st_mode), *st[5:10]])
    os.fstat = other
code = up.main(sys.argv[3:])
if "sqlite3" in sys.modules:
    sys.exit("root's own process loaded SQLite")
sys.exit(code)
`

// drivePutBackState runs the command on h through the driver.
func drivePutBackState(t *testing.T, h *putBackStateHost, how string) (string, int) {
	t.Helper()
	python := "python3"
	if strings.HasPrefix(how, "with an account for ES") {
		python = "/usr/bin/python3" // the one that the wrapper runs, with its SQLite
	}
	cmd := exec.Command(python, append([]string{"-I", "-B", "-c", putBackStateDriver, repoPath(upgradeESPython), how,
		"--host-root", h.root, "put-back-state"}, from(h.copy)...)...)
	cmd.Dir, cmd.Env = h.state, h.environ()
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

func TestRemoteAlphaUpgradeESPutBackStateExchange(t *testing.T) {
	es := buildES(t)
	t.Run("the second rename fails", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		inUse := filesIn(t, h.path(putBackStateDir))
		if out, code := drivePutBackState(t, h, "second rename fails"); code != 1 || !strings.Contains(out, "nothing was changed") {
			t.Errorf("exit %d: %s", code, out)
		}
		if got := filesIn(t, h.path(putBackStateDir)); !reflect.DeepEqual(got, inUse) {
			t.Error("the database in use is not back")
		}
	})
	t.Run("the way back fails too", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		inUse := filesIn(t, h.path(putBackStateDir))
		out, code := drivePutBackState(t, h, "every later rename fails")
		named := regexp.MustCompile(`refused: /var/lib/es-state is missing now \(no\), and ES does not start without it: rename (\S+) to (\S+)\n$`).FindStringSubmatch(out)
		if code != 1 || named == nil || named[2] != h.path(putBackStateDir) || strings.Contains(out, "nothing was changed") {
			t.Fatalf("exit %d: %s", code, out)
		}
		if got := filesIn(t, named[1]); !reflect.DeepEqual(got, inUse) {
			t.Error("the folder that the refusal names is not the one that was in use")
		}
	})
	t.Run("ES never finishes", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		h.write(putBackStateESBinary, "#!/bin/sh\nexec sleep 60\n", 0o755)
		before := h.snapshot()
		if out, code := drivePutBackState(t, h, "short time limits"); code != 1 || !strings.HasSuffix(out, "/es state mark-restored did not finish within 1 s; nothing was changed\n") ||
			!strings.Contains(out, "refused: applying the restore rule: ") {
			t.Errorf("exit %d: %s", code, out)
		}
		assertRestored(t, before, h.snapshot())
	})
	t.Run("a signal while the floor is read", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		before := h.snapshot()
		if out, code := drivePutBackState(t, h, "a signal while the floor is read"); code != 1 || !strings.HasSuffix(out, "refused: signal 15 ended the command; nothing was changed\n") {
			t.Errorf("exit %d: %s", code, out)
		}
		assertRestored(t, before, h.snapshot())
		reader, err := strconv.Atoi(mustRead(t, filepath.Join(h.state, "reader")))
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(reader, 0); err != syscall.ESRCH {
			t.Errorf("the program that reads the floor still runs: %v", err)
		}
	})
	// ES's user can change what a program of that user says.
	t.Run("another answer about the floors", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		before := h.snapshot()
		if out, code := drivePutBackState(t, h, "another answer about the floors"); code != 1 ||
			!strings.HasSuffix(out, `refused: cannot read the floors of the database in /var/lib/es-state ('9 0 sha256:\x1b[2J\n'); nothing was changed`+"\n") {
			t.Errorf("exit %d: %q", code, out)
		}
		assertRestored(t, before, h.snapshot())
	})
	t.Run("a signal while a refusal cleans up", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		h.write(putBackStateESBinary, "#!/bin/sh\nexit 1\n", 0o755)
		before := h.snapshot()
		if out, code := drivePutBackState(t, h, "a signal at the end"); code != 1 || !strings.Contains(out, "the installed ES did not apply the restore rule") || !strings.HasSuffix(out, "nothing was changed\n") {
			t.Errorf("exit %d: %s", code, out)
		}
		assertRestored(t, before, h.snapshot())
	})
	// Its owner can put another folder in the copy's place once it is open.
	t.Run("another folder in the copy's place", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		if err := os.CopyFS(h.copy+".other", os.DirFS(h.path(putBackStateDir))); err != nil {
			t.Fatal(err)
		}
		if out, code := drivePutBackState(t, h, "the held folder"); code != 0 || !strings.Contains(out, "(restored 3, given 12)") {
			t.Errorf("exit %d: %s, want the database of the folder that was opened, with the floor 3", code, out)
		}
	})
	t.Run("signals between the renames", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		if out, code := drivePutBackState(t, h, "signals"); code != 0 {
			t.Errorf("exit %d: %s", code, out)
		}
		if got := stateOf(t, h.path(putBackStateDir)); got != "epoch 2, floor 12" {
			t.Errorf("the database in place has %s", got)
		}
	})
	// ES's user owns two of the folders that the command removes at the end.
	// Up to Python 3.12, rmtree gives up on about a thousand inside each other.
	t.Run("folders that can't be removed", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		inUse := filesIn(t, h.path(putBackStateDir))
		out, code := drivePutBackState(t, h, "folders too deep for rmtree")
		var report putBackStateReport
		if err := json.Unmarshal([]byte(out), &report); code != 0 || err != nil {
			t.Fatalf("exit %d: %s", code, out)
		}
		if got := filesIn(t, report.Replaced); !reflect.DeepEqual(got, inUse) {
			t.Error("the report names another folder than the one that was in use")
		}
		if got := stateOf(t, h.path(putBackStateDir)); got != "epoch 2, floor 12" {
			t.Errorf("the database in place has %s", got)
		}
	})
	t.Run("a parent of another account", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		how := "another account's parents"
		if os.Geteuid() == 0 {
			how = "as it is"
			if err := os.Chown(h.path("var/lib"), 1, 1); err != nil {
				t.Fatal(err)
			}
		}
		if out, code := drivePutBackState(t, h, how); code != 1 || !strings.Contains(out, "/var/lib, above state.dir, must be a folder of root's") {
			t.Errorf("exit %d: %s", code, out)
		}
	})
	// Its owner can put a link in the copy's place after the first look at it.
	t.Run("the copy becomes a link", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		before := h.snapshot()
		if out, code := drivePutBackState(t, h, "a swap"); code != 1 || !strings.Contains(out, "refused: cannot put ") || !strings.HasSuffix(out, "nothing was changed\n") {
			t.Errorf("exit %d: %s", code, out)
		}
		assertRestored(t, before, h.snapshot())
	})
	// ES's user can't put another account's file in its folder, except as a
	// hard link where the kernel lets it (fs.protected_hardlinks).
	t.Run("a file of another account", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		before := h.snapshot()
		if out, code := drivePutBackState(t, h, "another account's folder"); code != 1 || !strings.Contains(out, "/es-state.sqlite3 does not belong to the owner of its folder; nothing was changed") {
			t.Errorf("exit %d: %s", code, out)
		}
		assertRestored(t, before, h.snapshot())
	})
	// ES holds the database to its own user, and SQLite does what the files
	// beside a database say, so on a host both programs that open one run as es.
	// The fake setpriv stands in for the change of the account.
	t.Run("as ES's user", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		fake := "#!/bin/sh\ncd '" + h.state + "'\necho \"$*\" >> setpriv\n{ echo \"in $OLDPWD\"; env | grep -Ev '^(PWD|OLDPWD|SHLVL|_)=' | sort; } >> handed-over\n" +
			"while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n"
		if err := os.WriteFile(filepath.Join(h.bin, "setpriv"), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
		if out, code := drivePutBackState(t, h, "as root"); code != 0 {
			t.Fatalf("exit %d: %s", code, out)
		}
		const account = "--reuid=65533 --regid=65534 --init-groups --inh-caps=-all -- "
		const check = `\S*python\S* -I -c import os, sys; \S+ sys\.argv\[3:\]\) 65533 65534 `
		want := regexp.MustCompile(`(?s)^` + account + check + `\S*python\S* -I -c \nimport contextlib, sqlite3, sys\n.*/in-use/es-state\.sqlite3\n` +
			account + check + regexp.QuoteMeta(h.path(putBackStateESBinary)) + ` state mark-restored -config \S+ -highest-egs-revision 12 -highest-policy-revision 0\n$`)
		if got := mustRead(t, filepath.Join(h.state, "setpriv")); !want.MatchString(got) {
			t.Errorf("setpriv got %q, want %q", got, want)
		}
		// ES's user can look at both in its own programs.
		const handed = "in /\nLC_ALL=C.UTF-8\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
		if got := mustRead(t, filepath.Join(h.state, "handed-over")); got != handed+handed {
			t.Errorf("the two programs start with the folder and the environment\n%s\nwant twice\n%s", got, handed)
		}
		// Once ES's user has a folder, that user can put a link in it. What lies
		// around its two folders stays root's, and ES's group can read it.
		const in = "chown es-state.sqlite3 es es {'follow_symlinks': False}\nchown "
		want = regexp.MustCompile(`^chown (es-state\.putting-back-\S+) root es \{\}\nchmod \S+ 0750\n` + regexp.QuoteMeta(
			in+"in-use es es {'follow_symlinks': False}\n"+in+"state es es {'follow_symlinks': False}\n"+
				"fsync es.json\nchown es.json root es {}\nchmod es.json 0640\n") + `rename es-state (es-state\.replaced-\S+)\nrename state es-state\nfsync lib\n$`)
		if got := mustRead(t, filepath.Join(h.state, "steps")); !want.MatchString(got) {
			t.Errorf("the steps were\n%s\nwant\n%s", got, want)
		}
	})
}

// ES's user owns the folder in use and the one that the command keeps, so that
// user can put any file in them. None of it may reach a file that isn't that
// user's: here es.json, which is root's. The ES of this test only opens the
// database, because the step that runs the tests as root has no Go.
func TestRemoteAlphaUpgradeESPutBackStateActsOnNothingESsUserPlantsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can run a program as another account")
	}
	const esUser = 65534
	database := esStateDatabaseName(t)
	// journal is an unfinished write of several databases at once: its end names
	// a file that SQLite then opens and deletes.
	journal := func(t *testing.T, path, named string) {
		python(t, `
import struct, sys
magic = bytes.fromhex("d9d505f920a163d7")
name = sys.argv[2].encode()
with open(sys.argv[1], "xb") as out:
    out.write((magic + struct.pack(">IIIII", 0, 0, 2, 512, 4096)).ljust(512, b"\0"))
    out.write(struct.pack(">I", 1) + name + struct.pack(">II", len(name), sum(name)) + magic)
`, path, named)
	}
	// Newer releases of SQLite leave alone what a journal like this names.
	const done = `"es": "as 65534 65534 in / with LC_ALL PATH"`
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, beside, esJSON string)
		want  string
	}{
		{"nothing", func(*testing.T, string, string) {}, done},
		{"a folder that is root's", func(t *testing.T, beside, _ string) {
			if err := os.Chown(filepath.Dir(beside), 0, 0); err != nil {
				t.Fatal(err)
			}
		}, done},
		{"a journal that names es.json", func(t *testing.T, beside, esJSON string) { journal(t, beside+"-journal", esJSON) }, done + "|unable to open database file.*nothing was changed\n$"},
		{"a write-ahead log that is none", func(t *testing.T, beside, _ string) {
			if err := os.WriteFile(beside+"-wal", []byte(strings.Repeat("x", 9000)), 0o600); err != nil {
				t.Fatal(err)
			}
		}, done},
		{"a link to es.json", func(t *testing.T, beside, esJSON string) {
			if err := os.Symlink(esJSON, beside+"-journal"); err != nil {
				t.Fatal(err)
			}
		}, "cannot put .*nothing was changed\n$"},
		{"es.json under a second name", func(t *testing.T, beside, esJSON string) {
			if err := os.Link(esJSON, beside+"-journal"); err != nil {
				t.Fatal(err)
			}
		}, database + "-journal does not belong to the owner of its folder; nothing was changed\n$"},
	} {
		for _, where := range []string{"in use", "in the copy"} {
			t.Run(c.name+" "+where, func(t *testing.T) {
				h := &putBackStateHost{upgradeHost: dropProfileHost(t, `{"state": {"dir": "/`+putBackStateDir+`"}}`), copy: filepath.Join(t.TempDir(), "es-state")}
				h.write(putBackStateEGSConfig, `{"publication": {"update_revision": 12}}`, 0o640)
				h.write(putBackStateESBinary, `#!/usr/bin/python3 -I
import json, os, sqlite3, sys
db = sqlite3.connect(json.load(open(sys.argv[4]))["state"]["dir"] + "/`+database+`")
try:
    with db:
        db.execute("UPDATE es_floor SET value = ?", sys.argv[6:7])
except sqlite3.Error as exc:
    sys.exit(str(exc))
print("as", os.getuid(), os.getgid(), "in", os.getcwd(), "with", *sorted(os.environ))
`, 0o755)
				h.bin = t.TempDir()
				if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte("#!/bin/sh\necho inactive\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				// The test's own folders are closed to other accounts.
				if err := os.Chmod(filepath.Dir(h.root), 0o755); err != nil {
					t.Fatal(err)
				}
				h.mkdir("var/lib", 0o755)
				for folder, floor := range map[string]string{h.path(putBackStateDir): "9", h.copy: "3"} {
					if err := os.MkdirAll(folder, 0o700); err != nil {
						t.Fatal(err)
					}
					python(t, `
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE es_floor (name, value, digest)")
    db.execute("INSERT INTO es_floor VALUES ('egs_trust_sequence', ?, NULL)", (int(sys.argv[2]),))
`, filepath.Join(folder, database), floor)
					for _, path := range []string{filepath.Join(folder, database), folder} {
						if err := os.Chown(path, esUser, esUser); err != nil {
							t.Fatal(err)
						}
					}
				}
				planted := h.path(putBackStateDir)
				if where == "in the copy" {
					planted = h.copy
				}
				c.plant(t, filepath.Join(planted, database), h.path(dropProfileESConfig))
				if info, err := os.Lstat(filepath.Join(planted, database+"-journal")); err == nil && info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Nlink == 1 {
					if err := os.Chown(filepath.Join(planted, database+"-journal"), esUser, esUser); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Lchown(filepath.Join(planted, database+"-wal"), esUser, esUser); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}

				before := h.snapshot()
				out, code := drivePutBackState(t, h, "with an account for ES")
				after := h.snapshot()
				if code > 1 || !regexp.MustCompile(c.want).MatchString(out) {
					t.Errorf("exit %d: %s, want %q", code, out, c.want)
				}
				if code == 0 {
					inStateDir := func(name, _ string) bool { return strings.HasPrefix(name, putBackStateDir) }
					maps.DeleteFunc(before, inStateDir)
					maps.DeleteFunc(after, inStateDir)
				}
				assertRestored(t, before, after)
			})
		}
	}
}

// The helper that revokes a user writes es.json under the same lock, and only
// one way back runs at a time.
func TestRemoteAlphaUpgradeESPutBackStateHoldsTheUserIdentityLock(t *testing.T) {
	es := buildES(t)
	t.Run("held by another run", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		fd, err := syscall.Open(h.path(dropProfileLock), syscall.O_RDWR|syscall.O_CREAT, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		before := h.snapshot()
		if _, stderr, code := h.run(append([]string{"put-back-state"}, from(h.copy)...)...); code != 1 || !strings.Contains(stderr, "holds /"+dropProfileLock+"; nothing was changed") {
			t.Errorf("exit %d: %s", code, stderr)
		}
		assertRestored(t, before, h.snapshot())
	})
	t.Run("held from the first read to the exchange", func(t *testing.T) {
		h := newPutBackStateHost(t, es)
		out := filepath.Join(t.TempDir(), "span.json")
		cmd := exec.Command("python3", append([]string{"-I", "-c", lockSpanDriver, repoPath(upgradeESPython), h.path(dropProfileLock), out,
			"--host-root", h.root, "put-back-state"}, from(h.copy)...)...)
		cmd.Dir, cmd.Env = h.state, h.environ()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the driver failed: %v\n%s", err, output)
		}
		const config, look = `["put-back-state's read of a config", "held"], `, `["put-back-state's look at es.service", "held"], `
		want := `{"code": 0, "seen": [` + config + config + look + `["put-back-state's read of the floors", "held"], ` + look + `["the end of the run", "held"]]}`
		if got := mustRead(t, out); got != want {
			t.Fatalf("the driver saw\n%s\nwant\n%s", got, want)
		}
	})
}

// rollbackNotes are the rollback notes of the ES binary deployment, as its
// source has them.
func rollbackNotes(t *testing.T) []string {
	t.Helper()
	_, notes, found := strings.Cut(mustRead(t, "scripts/internal/remote_alpha_deploy_es_binaries.sh"), "\"rollback_notes\": [\n")
	notes, _, ended := strings.Cut(notes, "\n        ],\n")
	if !found || !ended {
		t.Fatal("the ES binary deployment has no list of rollback notes")
	}
	return strings.Split(notes, "\n")
}

// The note on the database names this command, by the name and the options that
// it has.
func TestRemoteAlphaESBinaryDeploymentRollbackNotesNamePutBackState(t *testing.T) {
	named := regexp.MustCompile(`sudo (scripts/remote_alpha_upgrade_es\.sh) (\S+) (--\S+) <the copy of the state\.dir folder [^>]*> (--\S+) <the highest publication\.update_revision [^>]*>\. ` +
		`For an ES that has the owner policy, add (--\S+) <the newest revision [^>]*> (--\S+) <the digest [^>]*>\.`).
		FindStringSubmatch(strings.Join(rollbackNotes(t), "\n"))
	if named == nil {
		t.Fatal("no rollback note names a command that puts a copy of the state.dir folder back")
	}
	h := newPutBackStateHost(t, buildES(t))
	digest := strings.Repeat("a", 64)
	cmd := exec.Command("bash", repoPath(named[1]), "--host-root", h.root, named[2], named[3], h.copy, named[4], "12", named[5], "1", named[6], "sha256:"+digest)
	cmd.Dir, cmd.Env = h.state, h.environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := stateOf(t, h.path(putBackStateDir)) + ", policy " + policyFloorOf(t, h.path(putBackStateDir)); got != "epoch 2, floor 12, policy 1 "+digest {
		t.Fatalf("the database in place has %s", got)
	}
}

// What the second note copies must still be what the newer ES ran with, so it
// stands before every note that changes the host. A note that another change
// adds to the list is held to this too.
func TestRemoteAlphaESBinaryDeploymentRollbackNotesCopyBeforeTheyChange(t *testing.T) {
	notes := rollbackNotes(t)
	first := slices.IndexFunc(notes, func(note string) bool { return strings.Contains(note, `"First keep a copy of `) })
	if first < 0 {
		t.Fatal("no rollback note starts with what to copy first")
	}
	for _, note := range notes[:first] {
		for _, step := range []string{"sudo ", "scripts/remote_alpha_", "Install ", "systemctl", "es.json back"} {
			if strings.Contains(note, step) {
				t.Errorf("before the note on what to copy first stands one that says %q: %s", step, note)
			}
		}
	}
}
