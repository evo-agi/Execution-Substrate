package app_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestESLauncherChecksStateDirOnTheHost pins RT2-1 (red-team 02 of ES #160):
// in a container ES sees only the folders bound into it, so
// scripts/05_start_es.sh applies ES's rule for state.dir to the host's
// folders before every start (.docs/system_overview/configuration.md,
// "state"). state.dir must be a folder, not a link, and every folder above
// it, up to /, a folder, not a link, of root or of the UID ES runs as, that
// group and others cannot write unless it has the sticky bit. Otherwise the
// launcher refuses before it removes or starts any container. The check runs
// for real here; docker and, where a case needs another UID, id are faked.
func TestESLauncherChecksStateDirOnTheHost(t *testing.T) {
	caller := strconv.Itoa(os.Getuid())
	root := os.Getuid() == 0
	for _, test := range []struct {
		name string
		// arrange changes the layout and returns the state.dir the config
		// names; fakeUID, when set, is the UID id gives the launcher.
		arrange func(t *testing.T, l esLauncherStateLayout) string
		fakeUID string
		// refusal, when set, is the text the refusal must hold, with
		// {parent}, {host} and {state} replaced by the layout's paths.
		refusal string
		// mount, when set, is the state folder's mount that docker run must
		// get, with the same replacements; by default {state}:{state}:rw.
		mount string
	}{
		{name: "a folder of ES's user under folders of root or that user starts ES"},
		// RT4-N2 (red-team 04 of ES #160): the launcher mounts state.dir
		// exactly as ES and the host check read it, so a name that ends in
		// white space is checked and mounted as the same folder; a line
		// break or another control character, which would end the mount's
		// line, and a colon, which docker run -v reads as a separator, are
		// refused.
		{name: "a state.dir that ends in a space is checked and mounted as it is", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			spaced := l.state + " "
			if err := os.Mkdir(spaced, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(l.state); err != nil {
				t.Fatal(err)
			}
			return spaced
		}, mount: "{state} :{state} :rw"},
		{name: "a state.dir with a line break is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return l.state + "\n"
		}, refusal: "ES start refused: state.dir in {proof}/es.json contains a control character, such as a line break or a tab: name the folder of ES's installation database by a path without one"},
		{name: "a state.dir with a tab is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return l.parent + "/es\tstate"
		}, refusal: "contains a control character, such as a line break or a tab: name the folder of ES's installation database by a path without one"},
		// Check 07 of ES #160: a C1 control character, here NEL (U+0085),
		// is a control character too.
		{name: "a state.dir with a C1 control character is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			nel := l.parent + "/es-\u0085state"
			if err := os.Mkdir(nel, 0o700); err != nil {
				t.Fatal(err)
			}
			return nel
		}, refusal: "ES start refused: state.dir in {proof}/es.json contains a control character, such as a line break or a tab: name the folder of ES's installation database by a path without one"},
		{name: "a state.dir with a colon is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			colon := filepath.Join(l.parent, "es:state")
			if err := os.Mkdir(colon, 0o700); err != nil {
				t.Fatal(err)
			}
			return colon
		}, refusal: "ES start refused: state.dir {parent}/es:state in {proof}/es.json contains a colon, which `docker run -v` reads as a separator: name the folder of ES's installation database by a path without one"},
		// RT5-N1 (red-team 05 of ES #160): ES reads an escaped lone
		// surrogate as U+FFFD, Python as a byte that is not UTF-8, so the
		// host check would check one folder and Docker mount another. The
		// folder named by the byte is made where the file system allows it
		// (not APFS), so that only the refusal stops the launcher there.
		{name: "a state.dir with an escaped lone surrogate is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			if runtime.GOOS == "linux" {
				if err := os.Mkdir(l.parent+"/es-surr\x80", 0o700); err != nil {
					t.Fatal(err)
				}
			}
			return l.parent + "/es-surr" + rawJSONLoneSurrogate
		}, refusal: "ES start refused: state.dir in {proof}/es.json holds U+FFFD or an escaped lone surrogate such as \\udc80: name the folder of ES's installation database by a path in valid UTF-8 without U+FFFD"},
		// Check 08 of ES #160: a lone high surrogate, which no byte stands
		// for, is refused by the same line.
		{name: "a state.dir with an escaped lone high surrogate is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return l.parent + "/es-surr" + rawJSONLoneHighSurrogate
		}, refusal: "ES start refused: state.dir in {proof}/es.json holds U+FFFD or an escaped lone surrogate such as \\udc80: name the folder of ES's installation database by a path in valid UTF-8 without U+FFFD"},
		{name: "a state.dir with U+FFFD is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			replaced := l.parent + "/es-\ufffd"
			if err := os.Mkdir(replaced, 0o700); err != nil {
				t.Fatal(err)
			}
			return replaced
		}, refusal: "ES start refused: state.dir in {proof}/es.json holds U+FFFD or an escaped lone surrogate such as \\udc80: name the folder of ES's installation database by a path in valid UTF-8 without U+FFFD"},
		{name: "a parent that anyone can write with the sticky bit starts ES", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			chmodStateFixture(t, l.parent, 0o777|os.ModeSticky)
			return l.state
		}},
		{name: "a parent that its group can write is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			chmodStateFixture(t, l.parent, 0o775)
			return l.state
		}, refusal: "ES start refused: {parent}, above state.dir {state} on this host, has mode 0775: remove its group and other write permission, or move state.dir"},
		{name: "a parent that others can write is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			chmodStateFixture(t, l.parent, 0o757)
			return l.state
		}, refusal: "ES start refused: {parent}, above state.dir {state} on this host, has mode 0757: remove its group and other write permission"},
		{name: "a folder higher up that its group can write is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			chmodStateFixture(t, l.host, 0o770)
			return l.state
		}, refusal: "ES start refused: {host}, above state.dir {state} on this host, has mode 0770"},
		{name: "a parent that is a link is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			link := filepath.Join(l.host, "link")
			if err := os.Symlink(l.parent, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "es-state")
		}, refusal: "ES start refused: {host}/link, above state.dir {host}/link/es-state on this host, is a symbolic link: name state.dir by a path with no link in it"},
		{name: "a state.dir that is a link is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			link := filepath.Join(l.parent, "es-state-link")
			if err := os.Symlink(l.state, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, refusal: "ES start refused: state.dir {parent}/es-state-link is a symbolic link on this host: name state.dir by a path with no link in it"},
		{name: "a state.dir that is a file is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			file := filepath.Join(l.parent, "es-state-file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return file
		}, refusal: "ES start refused: state.dir {parent}/es-state-file is not a folder on this host"},
		{name: "a missing state.dir is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return filepath.Join(l.parent, "missing")
		}, refusal: "ES start refused: state.dir {parent}/missing does not exist on this host: on a new host run `es state init` once before ES first starts"},
		{name: "a state.dir with a trailing slash is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return l.state + "/"
		}, refusal: "ES start refused: state.dir {state}/ in "},
		{name: "a state.dir with a doubled slash is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return l.parent + "//es-state"
		}, refusal: "must be an absolute path without a trailing slash, . or .."},
		{name: "a state.dir with a NUL character is refused", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			return l.state + "\x00"
		}, refusal: "contains a NUL character, which no path on this host can hold: name the folder of ES's installation database"},
		{name: "a config without state.dir is refused", arrange: func(*testing.T, esLauncherStateLayout) string {
			return ""
		}, refusal: "ES start refused: state.dir is not set in "},
		// The UID ES runs as decides: folders of the caller are refused for
		// an ES that runs as another user, and a folder of that user passes.
		{name: "folders of another user than ES's are refused", fakeUID: "4242", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			if root {
				chownStateFixture(t, l.parent, 4343)
			}
			return l.state
		}, refusal: map[bool]string{
			true:  "ES start refused: {parent}, above state.dir {state} on this host, belongs to user 4343: give it to root or to user 4242, the user ES runs as",
			false: "ES start refused: {parent}, above state.dir {state} on this host, belongs to user " + caller + ": give it to root or to user 4242, the user ES runs as",
		}[root]},
	} {
		t.Run(test.name, func(t *testing.T) {
			l, output, events, err := runESLauncherOverStateDir(t, test.arrange, test.fakeUID)
			replace := strings.NewReplacer("{parent}", l.parent, "{host}", l.host, "{state}", l.state, "{proof}", filepath.Join(l.workspace, "proof")).Replace
			if test.refusal == "" {
				if err != nil || events != "docker image\ndocker rm\ndocker container\ndocker container\ndocker run\n" {
					t.Fatalf("the launcher did not start ES: err=%v events=%q output=%q", err, events, output)
				}
				mount := "{state}:{state}:rw"
				if test.mount != "" {
					mount = test.mount
				}
				assertESLauncherMounted(t, l, replace(mount))
				return
			}
			want := replace(test.refusal)
			if err == nil || !strings.Contains(output, want) {
				t.Fatalf("the launcher: err=%v output=%q, want a refusal with %q", err, output, want)
			}
			if events != "docker image\n" {
				t.Fatalf("a refusing launcher went on to docker: events=%q", events)
			}
			var line string
			for _, candidate := range strings.Split(output, "\n") {
				if strings.HasPrefix(candidate, "ES start refused: ") {
					line = candidate
				}
			}
			if !strings.Contains(line, want) || !strings.Contains(line, `(.docs/system_overview/configuration.md, "state")`) {
				t.Fatalf("the refusal is not one line with %q and its guide: %q", want, output)
			}
		})
	}
}

// RT5-N1: a config that is not UTF-8 never reaches docker. The launcher's
// staging check, which runs first, refuses it, and the host check of
// state.dir refuses it on its own too, with one line.
func TestESLauncherRefusesAConfigThatIsNotUTF8(t *testing.T) {
	l, output, events, err := runESLauncherOverStateDir(t, func(t *testing.T, l esLauncherStateLayout) string {
		return l.parent + "/es-" + rawJSONInvalidByte
	}, "")
	if err == nil || events != "docker image\n" || !strings.Contains(output, "ES staging invariant failed: execution roots config is invalid") {
		t.Fatalf("the launcher: err=%v events=%q output=%q", err, events, output)
	}
	config := filepath.Join(l.workspace, "proof", "es.json")
	data, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	offset := strings.IndexByte(string(data), 0xff)
	if offset < 0 {
		t.Fatalf("es.json holds no byte 0xff: %q", data)
	}
	check := exec.Command("python3", "-I", "-X", "utf8", filepath.Join(executionPlatformRepoRoot(t), "scripts", "internal", "service_paths_host_check.py"), "es", config, strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getuid()))
	out, err := check.CombinedOutput()
	want := fmt.Sprintf("ES start refused: the ES config %s is not valid UTF-8 (byte %d: invalid start byte): write it in UTF-8 (.docs/system_overview/configuration.md, \"state\")\n", config, offset)
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || string(out) != want {
		t.Fatalf("the host check: err=%v output=%q, want exit 1 and %q", err, out, want)
	}
}

// RT6-N1 (red-team 06 of ES #160, C08-N3 of check 08): Python in isolated
// mode encodes a path in the locale's encoding, while ES reads es.json in
// UTF-8. The launcher runs its Python steps with -X utf8, so under a Latin-1
// locale the host check finds the folder that ES opens, and docker run
// mounts it by the same bytes. The locale is the system's where it has one,
// or one made here with localedef; with neither, the test skips itself.
func TestESLauncherReadsStateDirInUTF8UnderALatin1Locale(t *testing.T) {
	locale := latin1LocaleEnv(t)
	var stateDir string
	l, output, events, err := runESLauncherOverStateDir(t, func(t *testing.T, l esLauncherStateLayout) string {
		stateDir = l.parent + "/es-\u00e9"
		if err := os.Mkdir(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		return stateDir
	}, "", locale...)
	if err != nil || events != "docker image\ndocker rm\ndocker container\ndocker container\ndocker run\n" {
		t.Fatalf("the launcher did not start ES under %q: err=%v events=%q output=%q", locale, err, events, output)
	}
	assertESLauncherMounted(t, l, stateDir+":"+stateDir+":rw")
}

// assertESLauncherMounted checks that docker run got the mount, byte for
// byte.
func assertESLauncherMounted(t *testing.T, l esLauncherStateLayout, mount string) {
	t.Helper()
	run, err := os.ReadFile(filepath.Join(l.workspace, "events.run"))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(run), "\x00"), "\x00")
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-v" && args[i+1] == mount {
			return
		}
	}
	t.Fatalf("docker run did not get -v %q: %q", mount, args)
}

// latin1LocaleEnv returns the environment of a Latin-1 locale in which
// python3 -I prints in Latin-1: the system's own, or one that localedef
// makes in a temporary folder that LOCPATH names.
func latin1LocaleEnv(t *testing.T) []string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	latin1 := func(env []string) bool {
		probe := exec.Command(python, "-I", "-c", "import sys; print(sys.stdout.encoding)")
		probe.Env = auditControlledScriptEnv(t, env...)
		out, err := probe.Output()
		name := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(string(out))))
		return err == nil && (name == "iso88591" || name == "latin1")
	}
	for _, name := range []string{"en_US.ISO8859-1", "en_US.ISO-8859-1", "en_US.iso88591"} {
		if env := []string{"LC_ALL=" + name}; latin1(env) {
			return env
		}
	}
	var made []byte
	if localedef, err := exec.LookPath("localedef"); err == nil {
		folder := t.TempDir()
		build := exec.Command(localedef, "-i", "en_US", "-f", "ISO-8859-1", filepath.Join(folder, "en_US.ISO-8859-1"))
		build.Env = auditControlledScriptEnv(t)
		made, _ = build.CombinedOutput()
		if env := []string{"LC_ALL=en_US.ISO-8859-1", "LOCPATH=" + folder}; latin1(env) {
			return env
		}
	}
	t.Skipf("no Latin-1 locale on this host, and localedef made none: %s", made)
	return nil
}

// TestESLauncherStateDirCheckAcceptsFoldersOfESsUserAsRoot: a folder above
// state.dir of the UID ES runs as passes the launcher's host check also when
// that UID is not the caller's. Giving a folder to another user needs root.
func TestESLauncherStateDirCheckAcceptsFoldersOfESsUserAsRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("giving a folder to another user needs root")
	}
	_, output, events, err := runESLauncherOverStateDir(t, func(t *testing.T, l esLauncherStateLayout) string {
		chownStateFixture(t, l.parent, 4242)
		return l.state
	}, "4242")
	if err != nil || events != "docker image\ndocker rm\ndocker container\ndocker container\ndocker run\n" {
		t.Fatalf("the launcher did not start ES over a parent of its user 4242: err=%v events=%q output=%q", err, events, output)
	}
}

// A path that a case names may hold these markers, which
// runESLauncherOverStateDir writes into es.json as what json.Marshal cannot
// write: an escaped lone surrogate, low or high, and a byte that is not
// UTF-8.
const (
	rawJSONLoneSurrogate     = "{json-escape-udc80}"
	rawJSONLoneHighSurrogate = "{json-escape-ud800}"
	rawJSONInvalidByte       = "{json-byte-ff}"
)

// esLauncherStateLayout is the host layout of runESLauncherOverStateDir:
// host and parent are 0755 folders of the caller, and state, inside parent,
// a 0700 one.
type esLauncherStateLayout struct{ workspace, host, parent, state string }

// runESLauncherOverStateDir runs scripts/05_start_es.sh on the generic path
// over the layout, changed by arrange, with the real host check of state.dir
// and a fake docker that records its calls; a fakeUID makes id -u print it.
func runESLauncherOverStateDir(t *testing.T, arrange func(*testing.T, esLauncherStateLayout) string, fakeUID string, env ...string) (esLauncherStateLayout, string, string, error) {
	t.Helper()
	return runESLauncherWithExecutionPaths(t, arrange, fakeUID, nil, env...)
}

// runESLauncherWithExecutionPaths is runESLauncherOverStateDir with the
// given fields of execution in es.json, over the default staging and results
// roots; {proof} in a value is the folder that holds es.json.
func runESLauncherWithExecutionPaths(t *testing.T, arrange func(*testing.T, esLauncherStateLayout) string, fakeUID string, execution map[string]string, env ...string) (esLauncherStateLayout, string, string, error) {
	t.Helper()
	repo := executionPlatformRepoRoot(t)
	realID, err := exec.LookPath("id")
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := esLauncherStateLayout{workspace: workspace, host: filepath.Join(workspace, "host")}
	l.parent = filepath.Join(l.host, "parent")
	l.state = filepath.Join(l.parent, "es-state")
	for _, dir := range []string{l.host, l.parent, l.state} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	chmodStateFixture(t, l.host, 0o755)
	chmodStateFixture(t, l.parent, 0o755)
	stateDir := l.state
	if arrange != nil {
		stateDir = arrange(t, l)
	}
	proof := filepath.Join(workspace, "proof")
	if err := os.Mkdir(proof, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(proof, "es.json")
	paths := map[string]any{
		"staging_root_dir": filepath.Join(proof, "es-staging"),
		"results_root_dir": filepath.Join(proof, "es-results"),
	}
	for name, path := range execution {
		paths[name] = strings.ReplaceAll(path, "{proof}", proof)
	}
	cfg := map[string]any{"execution": paths}
	if stateDir != "" {
		cfg["state"] = map[string]any{"dir": stateDir}
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.NewReplacer(rawJSONLoneSurrogate, `\udc80`, rawJSONLoneHighSurrogate, `\ud800`, rawJSONInvalidByte, "\xff").Replace(string(data)))
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	dockerfile := filepath.Join(proof, "Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("synthetic fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(workspace, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"id": `#!/bin/sh
[ "$#" -eq 1 ] || exit 96
if [ -n "$LAUNCHER_FAKE_UID" ] && [ "$1" = -u ]; then printf '%s\n' "$LAUNCHER_FAKE_UID"; exit 0; fi
exec "$LAUNCHER_REAL_ID" "$1"
`,
		"docker": `#!/bin/sh
printf 'docker %s\n' "$1" >> "$LAUNCHER_EVENTS"
[ "$1" != run ] || printf '%s\0' "$@" > "$LAUNCHER_EVENTS.run"
case "$1 $2" in
  "image inspect"|"rm -f"|"run --rm") exit 0 ;;
  "container inspect") exit 1 ;;
  "container ls") exit 0 ;;
esac
exit 97
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	events := filepath.Join(workspace, "events")
	// The launcher makes the execution roots, which are missing here, and its
	// host check then accepts them, although the caller's umask leaves what
	// it makes writable by its group.
	command := exec.Command("/bin/bash", "-c", `umask 002; exec /bin/bash "$1"`, "bash", filepath.Join(repo, "scripts", "05_start_es.sh"))
	command.Env = auditControlledScriptEnv(t, append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"LAUNCHER_EVENTS=" + events, "LAUNCHER_REAL_ID=" + realID, "LAUNCHER_FAKE_UID=" + fakeUID,
		"ES_CONFIG=" + config,
		"BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
		"CONTROL_PLANE_IMAGE=execution-substrate/control-plane:supported-local",
		"CONTROL_PLANE_IMAGE_BUILD=never", "CONTROL_PLANE_TARGETARCH=amd64",
		"CONTROL_PLANE_DOCKERFILE=" + dockerfile,
	}, env...)...)
	output, err := command.CombinedOutput()
	eventBytes, _ := os.ReadFile(events)
	return l, string(output), string(eventBytes), err
}

func chmodStateFixture(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func chownStateFixture(t *testing.T, path string, uid int) {
	t.Helper()
	if err := os.Chown(path, uid, uid); err != nil {
		t.Fatal(err)
	}
}
