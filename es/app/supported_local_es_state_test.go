package app_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Supported-local setup names the installation database in es.json and
// creates it once, after the configs are written and checked and before
// the env file that starts the proof: ES does not start without it
// (.docs/system_overview/configuration.md, ES, "state"). The function runs
// here with stand-ins for go, install and the es tool it builds, which
// record their arguments.
func TestSupportedLocalSetupCreatesTheInstallationDatabase(t *testing.T) {
	repo := executionPlatformRepoRoot(t)
	script := filepath.Join(repo, "scripts", "72_supported_local_setup.sh")
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	setup := string(data)
	if !strings.Contains(setup, `    "state": {"dir": str(proof_dir / "es-state")},`) {
		t.Fatal("the renderer does not name state.dir in es.json")
	}
	rendered := strings.Index(setup, "  write_runtime_blob_and_configs \\\n    \"${PROOF_DIR}\"")
	checked := strings.Index(setup, `  if ! python3 -I "${ES_ROOTS_HELPER}" check "${PROOF_DIR}" "${PROOF_ID}" "${PROOF_DIR}/es.json"`)
	created := strings.Index(setup, "  create_supported_local_es_state \"${PROOF_DIR}\"\n")
	env := strings.Index(setup, "  write_env_file \"${PROOF_DIR}/env.sh\"\n")
	if rendered < 0 || checked < rendered || created < checked || env < created || strings.Count(setup, "create_supported_local_es_state \"") != 1 {
		t.Fatalf("setup does not create the installation database once, after the checked configs and before the env file: %d %d %d %d", rendered, checked, created, env)
	}
	version := regexp.MustCompile(`(?m)^GO_REQUIRED_VERSION="([^"]+)"$`).FindStringSubmatch(setup)
	if version == nil {
		t.Fatal("setup names no GO_REQUIRED_VERSION")
	}

	for _, test := range []struct {
		name, toolExit string
		wantExit       int
	}{
		{"the tool makes the database", "0", 0},
		{"the tool refuses", "1", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			bin := t.TempDir()
			proof := filepath.Join(t.TempDir(), "proof")
			if err := os.Mkdir(proof, 0o700); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(t.TempDir(), "calls")
			stub := func(name, body string) {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			stub("go", `case "$1" in
version) echo "go version `+version[1]+` linux/amd64" ;;
build) shift; out=""; while [[ $# -gt 0 ]]; do if [[ $1 == -o ]]; then out=$2; shift; fi; shift; done
  printf '#!/bin/bash\necho "es $*" >> "$CALLS"\nexit $TOOL_EXIT\n' > "$out"; chmod 0755 "$out"; echo "go build $PWD" >> "$CALLS" ;;
*) exit 2 ;;
esac
`)
			stub("install", `echo "install $*" >> "$CALLS"
mkdir -p "${@: -1}"
`)
			stub("sudo", `echo "sudo $*" >> "$CALLS"
shift; exec "$@"
`)
			command := exec.Command("/bin/bash", "-c", `source "$1"; create_supported_local_es_state "$2"`, "bash", script, proof)
			command.Dir = repo
			command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CALLS="+log, "TOOL_EXIT="+test.toolExit)
			output, err := command.CombinedOutput()
			exit := 0
			if err != nil {
				exitErr, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatal(err)
				}
				exit = exitErr.ExitCode()
			}
			if exit != test.wantExit {
				t.Fatalf("exit %d, want %d: %s", exit, test.wantExit, output)
			}
			calls, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			asRoot := ""
			if os.Geteuid() != 0 {
				asRoot = "sudo -n "
			}
			want := "go build " + repo + "\n"
			if asRoot != "" {
				want += asRoot + "install -d -m 0700 -o 0 -g 0 " + proof + "/es-state\n"
			}
			want += "install -d -m 0700 -o 0 -g 0 " + proof + "/es-state\n"
			if asRoot != "" {
				want += asRoot + proof + "/bin/es state init -config " + proof + "/es.json -trust-floor 0\n"
			}
			want += "es state init -config " + proof + "/es.json -trust-floor 0\n"
			if string(calls) != want {
				t.Fatalf("calls\n%s\nwant\n%s", calls, want)
			}
			if test.wantExit != 0 && !strings.Contains(string(output), "supported-local ES installation database could not be created") {
				t.Fatalf("a refused init says %q", output)
			}
		})
	}
}
