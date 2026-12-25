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

// TestLaunchersCheckServicePathsOnTheHost: in a container a service sees
// only what is bound into it, so each launcher applies the parent-folder
// rule (.docs/system_overview/configuration.md, "Paths a service trusts") to
// the host's folders before it starts the service, and refuses with one
// line. The rule's cases are in internal/pathtrust, which holds the check
// itself against the services' own; here each launcher is shown to run it
// over the config, its files and its folders. docker is faked.
func TestLaunchersCheckServicePathsOnTheHost(t *testing.T) {
	for _, service := range []struct {
		name, script, label string
		// before is what the launcher asks docker before the check.
		before string
		// folders are the config's folders that hold state.
		folders []string
	}{
		{"ars", "02_start_ars.sh", "ARS", "docker image\ndocker stop\ndocker rm\n", []string{"storage.root_dir", "storage.runtime_dir"}},
		{"egs", "03_start_egs.sh", "EGS", "docker image\n", nil},
		{"ags", "04_start_ags.sh", "AGS", "docker image\n", nil},
		{"es", "05_start_es.sh", "ES", "docker image\n", []string{"state.dir", "execution.staging_root_dir", "execution.results_root_dir"}},
	} {
		fields := append([]string{"tls.key_file"}, service.folders...)
		if service.name == "ars" {
			fields = append(fields, "storage.index_file")
		}
		for _, loose := range append([]string{"", "the config file"}, fields...) {
			name := loose + " in a folder its group can write is refused"
			if loose == "" {
				name = "paths under folders only the caller can write start it"
			}
			t.Run(service.label+" "+name, func(t *testing.T) {
				workspace, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				host := filepath.Join(workspace, "host")
				if err := os.Mkdir(host, 0o755); err != nil {
					t.Fatal(err)
				}
				// Every path lies in a folder of its own.
				at := func(field string) (string, string) {
					folder := filepath.Join(host, strings.ReplaceAll(field, " ", "-"))
					if err := os.MkdirAll(folder, 0o755); err != nil {
						t.Fatal(err)
					}
					return folder, filepath.Join(folder, "it")
				}
				settings := map[string]map[string]string{}
				for _, field := range fields {
					_, path := at(field)
					if strings.HasSuffix(field, "_file") {
						err = os.WriteFile(path, []byte("{}\n"), 0o600)
					} else {
						err = os.Mkdir(path, 0o700)
					}
					if err != nil {
						t.Fatal(err)
					}
					group, key, _ := strings.Cut(field, ".")
					if settings[group] == nil {
						settings[group] = map[string]string{}
					}
					settings[group][key] = path
				}
				data, err := json.Marshal(settings)
				if err != nil {
					t.Fatal(err)
				}
				dockerfile := filepath.Join(workspace, "Dockerfile")
				if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				_, config := at("the config file")
				if err := os.WriteFile(config, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if loose != "" {
					folder, _ := at(loose)
					chmodStateFixture(t, folder, 0o775)
				}
				bin := filepath.Join(workspace, "bin")
				if err := os.Mkdir(bin, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
printf 'docker %s\n' "$1" >> "$LAUNCHER_EVENTS"
case "$1 $2" in
  "image inspect"|"rm -f"|"run --rm") exit 0 ;;
esac
exit 97
`), 0o700); err != nil {
					t.Fatal(err)
				}
				events, passed := filepath.Join(workspace, "events"), filepath.Join(workspace, "storage-check-passed")
				command := exec.Command("/bin/bash", filepath.Join(executionPlatformRepoRoot(t), "scripts", service.script))
				command.Dir = workspace
				command.Env = auditControlledScriptEnv(t,
					"PATH="+bin+string(os.PathListSeparator)+auditSafeScriptPath(t),
					"LAUNCHER_EVENTS="+events,
					service.label+"_CONFIG="+config,
					"ARS_STORAGE_CHECK_PASSED_FILE="+passed,
					"BRINGUP_DIR="+filepath.Join(workspace, "bringup"),
					"CONTROL_PLANE_IMAGE=execution-substrate/control-plane:fixture",
					"CONTROL_PLANE_IMAGE_BUILD=never", "CONTROL_PLANE_TARGETARCH=amd64",
					"CONTROL_PLANE_DOCKERFILE="+dockerfile,
				)
				output, err := command.CombinedOutput()
				called, readErr := os.ReadFile(events)
				if readErr != nil {
					t.Fatalf("no call of docker: %v; output=%q", readErr, output)
				}
				_, passedErr := os.Stat(passed)
				if loose == "" {
					want := service.before + "docker rm\ndocker run\n"
					if service.name == "ars" {
						// ARS's launcher stops and removes the old container
						// before its storage check, which checks the paths and then
						// runs a container of its own.
						want = service.before + "docker run\ndocker run\n"
					}
					if err != nil || string(called) != want {
						t.Fatalf("the launcher did not start %s: err=%v events=%q output=%q", service.label, err, called, output)
					}
					if (service.name == "ars") != (passedErr == nil) {
						t.Fatalf("the file that reports ARS's passed check: %v", passedErr)
					}
					return
				}
				folder, path := at(loose)
				named := loose + " " + path
				line := service.label + " start refused: " + folder + ", above " + named + " on this host, has mode 0775: remove its group and other write permission, or move " + loose + " ("
				if err == nil || !strings.Contains("\n"+string(output), "\n"+line) {
					t.Fatalf("the launcher: err=%v output=%q, want a line that begins with %q", err, output, line)
				}
				if string(called) != service.before {
					t.Fatalf("a refusing launcher went on: events=%q, want %q", called, service.before)
				}
				if passedErr == nil {
					t.Fatal("ARS's launcher reported a passed check and then refused")
				}
			})
		}
	}
}

// scripts/01_bringup.sh up holds ARS's paths to the same rule before it
// starts any service and before its storage check writes into them. Like ES's
// launcher, it reads the paths in UTF-8 whatever the host's locale.
func TestBringupChecksARSPathsBeforeItStartsAService(t *testing.T) {
	for _, test := range []struct {
		name    string
		index   os.FileMode
		latin1  bool
		refused string
	}{
		{name: "an index only its owner can write starts ARS", index: 0o600},
		{name: "a key with an accent in its name starts ARS under a Latin-1 locale", index: 0o600, latin1: true},
		{name: "an index its group can write is refused", index: 0o620, refused: " on this host has mode 0620: remove its group and other write permission (chmod go-w) ("},
	} {
		t.Run(test.name, func(t *testing.T) {
			var locale []string
			if test.latin1 {
				locale = latin1LocaleEnv(t)
			}
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			index, key, config := filepath.Join(workspace, "index.json"), filepath.Join(workspace, "k\u00e9y.pem"), filepath.Join(workspace, "ars.json")
			data, err := json.Marshal(map[string]any{
				"tls":     map[string]string{"key_file": key},
				"storage": map[string]string{"root_dir": filepath.Join(workspace, "storage"), "index_file": index, "runtime_dir": filepath.Join(workspace, "runtime")},
			})
			if err != nil {
				t.Fatal(err)
			}
			for path, content := range map[string][]byte{index: []byte("{}\n"), key: nil, config: data} {
				if err := os.WriteFile(path, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(index, test.index); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(workspace, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\necho \"docker $1\" >> \"$DOCKER_EVENTS\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			events := filepath.Join(workspace, "events")
			// Only the steps that need Docker or ES's config are left out.
			command := exec.Command("/bin/bash", "-c", `source "$1" --help >/dev/null
for step in require_bringup_common_env check_docker_ready ensure_control_plane_image probe_control_plane_host_loopback verify_es_staging_invariant; do
  eval "${step}() { :; }"
done
start_managed_service() { echo "start $1"; exit 0; }
cmd_up`, "bash", filepath.Join(executionPlatformRepoRoot(t), "scripts", "01_bringup.sh"))
			command.Dir = workspace
			command.Env = auditControlledScriptEnv(t, append([]string{
				"PATH=" + bin + string(os.PathListSeparator) + auditSafeScriptPath(t),
				"DOCKER_EVENTS=" + events,
				"ARS_CONFIG=" + config, "ES_CONFIG=" + config, "BRINGUP_DIR=" + filepath.Join(workspace, "bringup"),
				"CONTROL_PLANE_IMAGE=execution-substrate/control-plane:fixture",
			}, locale...)...)
			output, err := command.CombinedOutput()
			called, readErr := os.ReadFile(events)
			if test.refused == "" {
				if err != nil || string(output) != "start ars\n" || string(called) != "docker run\n" {
					t.Fatalf("err=%v output=%q docker=%q, want the storage check's container and then ARS", err, output, called)
				}
				return
			}
			line := "ARS start refused: storage.index_file " + index + test.refused
			if err == nil || !strings.HasPrefix(string(output), line) || strings.Count(string(output), "\n") != 1 {
				t.Fatalf("err=%v output=%q, want one line that begins with %q", err, output, line)
			}
			if !os.IsNotExist(readErr) {
				t.Fatalf("the refused storage check called docker: %q (%v)", called, readErr)
			}
		})
	}
}

// In supported-local ES runs as root in its container and reads its result
// key from a folder that only root can enter, so the launcher's user may not
// see the key. For a service that runs as root the check then runs as root,
// where sudo asks for no password; without that it refuses, because it
// cannot tell what lies in the folder.
func TestLaunchersCheckAHiddenPathAsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root sees every path")
	}
	if output, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
		t.Skipf("needs passwordless sudo to make a folder that only root can enter: %v: %s", err, strings.TrimSpace(string(output)))
	}
	workspace, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hidden := filepath.Join(workspace, "hidden")
	if err := os.Mkdir(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	key, link := filepath.Join(hidden, "key"), filepath.Join(hidden, "link")
	if err := os.WriteFile(key, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	runTestSudo(t, "chown", "0:0", hidden)
	t.Cleanup(func() { runTestSudo(t, "chown", strconv.Itoa(os.Getuid()), hidden) })
	refusing := filepath.Join(workspace, "bin")
	if err := os.Mkdir(refusing, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refusing, "sudo"), []byte("#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	me := strconv.Itoa(os.Geteuid())
	hiddenRefusal := "ES start refused: cannot check execution.retained_result_auth.key_file " + key + " on this host: user " + me + " cannot enter a folder above it: let that user in, or run the launcher as root ("
	for _, test := range []struct {
		name, key, uid, path string
		refusal              string
	}{
		{name: "seen through sudo", key: key, uid: "0", path: auditSafeScriptPath(t)},
		{name: "a link seen through sudo", key: link, uid: "0", path: auditSafeScriptPath(t), refusal: "ES start refused: execution.retained_result_auth.key_file " + link + " is a symbolic link on this host"},
		{name: "sudo asks for a password", key: key, uid: "0", path: refusing + string(os.PathListSeparator) + auditSafeScriptPath(t), refusal: hiddenRefusal},
		// A service that is not root could not read the key either.
		{name: "the service is not root", key: key, uid: me, path: auditSafeScriptPath(t), refusal: hiddenRefusal},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := filepath.Join(workspace, "es.json")
			// A state.dir of a service that runs as root lies below folders
			// of root alone; any such folder does here.
			data, err := json.Marshal(map[string]any{
				"state":     map[string]any{"dir": "/usr/share"},
				"execution": map[string]any{"retained_result_auth": map[string]any{"key_file": test.key}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(config, data, 0o600); err != nil {
				t.Fatal(err)
			}
			scripts := filepath.Join(executionPlatformRepoRoot(t), "scripts", "internal")
			command := exec.Command("/bin/bash", "-c", `set -euo pipefail; source "$1/bringup.sh"; source "$1/control_plane.sh"; verify_service_paths_on_host es "$2" "$3"`, "bash", scripts, config, test.uid)
			command.Dir = workspace
			command.Env = auditControlledScriptEnv(t, "PATH="+test.path)
			output, err := command.CombinedOutput()
			if test.refusal == "" {
				if err != nil || len(output) != 0 {
					t.Fatalf("err=%v output=%q", err, output)
				}
				return
			}
			if err == nil || !strings.HasPrefix(string(output), test.refusal) || strings.Count(string(output), "\n") != 1 {
				t.Fatalf("err=%v output=%q, want one line that begins with %q", err, output, test.refusal)
			}
		})
	}
}
