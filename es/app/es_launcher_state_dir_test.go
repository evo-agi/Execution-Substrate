package app_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestESLauncherChecksStateDirOnTheHost pins RT2-1 (red-team 02 of ES #160):
// in a container ES sees only the folders bound into it, so
// scripts/05_start_es.sh applies ES's rule for state.dir, and for
// state.runtime_dir, to the host's folders before every start
// (.docs/system_overview/configuration.md, "state"). Each must be a folder,
// not a link, and every folder above it, up to /, a folder, not a link, of
// root or of the UID ES runs as, that group and others cannot write unless
// it has the sticky bit. Otherwise the
// launcher refuses before it removes or starts any container. The check runs
// for real here; docker and, where a case needs another UID, id are faked.
func TestESLauncherChecksStateDirOnTheHost(t *testing.T) {
	caller := strconv.Itoa(os.Getuid())
	root := os.Getuid() == 0
	for _, test := range []struct {
		name string
		// arrange changes the layout and returns the state.dir the config
		// names, and arrangeRuntime its state.runtime_dir; fakeUID, when
		// set, is the UID id gives the launcher.
		arrange, arrangeRuntime func(t *testing.T, l esLauncherStateLayout) string
		fakeUID                 string
		// refusal, when set, is the text the refusal must hold, with
		// {parent}, {host}, {state}, {rparent} and {runtime} replaced by the
		// layout's paths.
		refusal string
	}{
		{name: "a folder of ES's user under folders of root or that user starts ES"},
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
		{name: "a config without state.dir is refused", arrange: func(*testing.T, esLauncherStateLayout) string {
			return ""
		}, refusal: "ES start refused: state.dir is not set in "},
		{name: "a runtime parent that anyone can write with the sticky bit starts ES", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			chmodStateFixture(t, l.runtimeParent, 0o777|os.ModeSticky)
			return l.runtime
		}},
		{name: "a runtime parent that its group can write is refused", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			chmodStateFixture(t, l.runtimeParent, 0o775)
			return l.runtime
		}, refusal: "ES start refused: {rparent}, above state.runtime_dir {runtime} on this host, has mode 0775: remove its group and other write permission, or move state.runtime_dir"},
		{name: "a runtime parent that is a link is refused", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			link := filepath.Join(l.host, "run-link")
			if err := os.Symlink(l.runtimeParent, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "es-runtime")
		}, refusal: "ES start refused: {host}/run-link, above state.runtime_dir {host}/run-link/es-runtime on this host, is a symbolic link: name state.runtime_dir by a path with no link in it"},
		{name: "a state.runtime_dir that is a link is refused", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			link := filepath.Join(l.runtimeParent, "es-runtime-link")
			if err := os.Symlink(l.runtime, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, refusal: "ES start refused: state.runtime_dir {rparent}/es-runtime-link is a symbolic link on this host: name state.runtime_dir by a path with no link in it"},
		{name: "a state.runtime_dir that is a file is refused", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			file := filepath.Join(l.runtimeParent, "es-runtime-file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return file
		}, refusal: "ES start refused: state.runtime_dir {rparent}/es-runtime-file is not a folder on this host"},
		{name: "a missing state.runtime_dir is refused", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			return filepath.Join(l.runtimeParent, "missing")
		}, refusal: "ES start refused: state.runtime_dir {rparent}/missing does not exist on this host: make it as the user ES runs as, with mode 0700, after every boot, before ES starts"},
		{name: "a state.runtime_dir with a trailing slash is refused", arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			return l.runtime + "/"
		}, refusal: "ES start refused: state.runtime_dir {runtime}/ in "},
		{name: "a config without state.runtime_dir is refused", arrangeRuntime: func(*testing.T, esLauncherStateLayout) string {
			return ""
		}, refusal: "ES start refused: state.runtime_dir is not set in "},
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
		{name: "runtime folders of another user than ES's are refused", fakeUID: "4242", arrange: func(t *testing.T, l esLauncherStateLayout) string {
			chownStateFixture(t, l.parent, 4242)
			return l.state
		}, arrangeRuntime: func(t *testing.T, l esLauncherStateLayout) string {
			if root {
				chownStateFixture(t, l.runtimeParent, 4343)
			}
			return l.runtime
		}, refusal: map[bool]string{
			true:  "ES start refused: {rparent}, above state.runtime_dir {runtime} on this host, belongs to user 4343: give it to root or to user 4242, the user ES runs as",
			false: "ES start refused: {parent}, above state.dir {state} on this host, belongs to user " + caller + ": give it to root or to user 4242",
		}[root]},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "runtime folders of another user than ES's are refused" && !root {
				// Giving state.dir's parent to user 4242 needs root, so the
				// check stops at state.dir, before the runtime folder.
				test.arrange = nil
			}
			l, output, events, err := runESLauncherOverStateDir(t, test.arrange, test.arrangeRuntime, test.fakeUID)
			if test.refusal == "" {
				if err != nil || events != "docker image\ndocker rm\ndocker run\n" {
					t.Fatalf("the launcher did not start ES: err=%v events=%q output=%q", err, events, output)
				}
				return
			}
			want := strings.NewReplacer("{parent}", l.parent, "{host}", l.host, "{state}", l.state, "{rparent}", l.runtimeParent, "{runtime}", l.runtime).Replace(test.refusal)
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
	}, func(t *testing.T, l esLauncherStateLayout) string {
		chownStateFixture(t, l.runtimeParent, 4242)
		return l.runtime
	}, "4242")
	if err != nil || events != "docker image\ndocker rm\ndocker run\n" {
		t.Fatalf("the launcher did not start ES over a parent of its user 4242: err=%v events=%q output=%q", err, events, output)
	}
}

// esLauncherStateLayout is the host layout of runESLauncherOverStateDir:
// host, parent and runtimeParent are 0755 folders of the caller, and state,
// inside parent, and runtime, inside runtimeParent, 0700 ones.
type esLauncherStateLayout struct{ workspace, host, parent, state, runtimeParent, runtime string }

// runESLauncherOverStateDir runs scripts/05_start_es.sh on the generic path
// over the layout, changed by arrange and arrangeRuntime, with the real host
// check of state.dir and state.runtime_dir and a fake docker that records
// its calls; a fakeUID makes id -u print it.
func runESLauncherOverStateDir(t *testing.T, arrange, arrangeRuntime func(*testing.T, esLauncherStateLayout) string, fakeUID string) (esLauncherStateLayout, string, string, error) {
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
	l.runtimeParent = filepath.Join(l.host, "run")
	l.runtime = filepath.Join(l.runtimeParent, "es-runtime")
	for _, dir := range []string{l.host, l.parent, l.state, l.runtimeParent, l.runtime} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	chmodStateFixture(t, l.host, 0o755)
	chmodStateFixture(t, l.parent, 0o755)
	chmodStateFixture(t, l.runtimeParent, 0o755)
	stateDir, runtimeDir := l.state, l.runtime
	if arrange != nil {
		stateDir = arrange(t, l)
	}
	if arrangeRuntime != nil {
		runtimeDir = arrangeRuntime(t, l)
	}
	proof := filepath.Join(workspace, "proof")
	if err := os.Mkdir(proof, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(proof, "es.json")
	cfg := map[string]any{"execution": map[string]any{
		"staging_root_dir": filepath.Join(proof, "es-staging"),
		"results_root_dir": filepath.Join(proof, "es-results"),
	}}
	state := map[string]any{}
	if stateDir != "" {
		state["dir"] = stateDir
	}
	if runtimeDir != "" {
		state["runtime_dir"] = runtimeDir
	}
	if len(state) > 0 {
		cfg["state"] = state
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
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
case "$1 $2" in
  "image inspect"|"rm -f"|"run --rm") exit 0 ;;
esac
exit 97
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	events := filepath.Join(workspace, "events")
	command := exec.Command("/bin/bash", filepath.Join(repo, "scripts", "05_start_es.sh"))
	command.Env = auditControlledScriptEnv(t,
		"PATH="+bin+string(os.PathListSeparator)+auditSafeScriptPath(t),
		"LAUNCHER_EVENTS="+events, "LAUNCHER_REAL_ID="+realID, "LAUNCHER_FAKE_UID="+fakeUID,
		"ES_CONFIG="+config,
		"BRINGUP_DIR="+filepath.Join(workspace, "bringup"),
		"CONTROL_PLANE_IMAGE=execution-substrate/control-plane:supported-local",
		"CONTROL_PLANE_IMAGE_BUILD=never", "CONTROL_PLANE_TARGETARCH=amd64",
		"CONTROL_PLANE_DOCKERFILE="+dockerfile,
	)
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
