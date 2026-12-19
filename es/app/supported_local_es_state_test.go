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
// (.docs/system_overview/configuration.md, ES, "state"). Every folder above
// state.dir must belong to root or to ES's user, so the folder is not in
// the operator's proof folder: it is <SUPPORTED_LOCAL_ES_STATE_PARENT>/
// <proof-id>/es-state, /run/execution-substrate/supported-local by default,
// with ES's runtime folder <proof-id>/es-runtime beside it, and the proof
// wrapper names the same parent to setup and to both of its cleanups. The function runs here with stand-ins for go, sudo and the es
// tool it builds, and a mkdir that records its arguments before it runs the
// real one. Root makes the parents 0755 whatever the caller's umask, and the
// two folders new, 0700: a folder or a link already at either name, or a
// parent that is not a clean absolute path, stops setup before anything is
// made.
func TestSupportedLocalSetupCreatesTheInstallationDatabase(t *testing.T) {
	repo := executionPlatformRepoRoot(t)
	script := filepath.Join(repo, "scripts", "72_supported_local_setup.sh")
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	setup := string(data)
	const parentDefault = "/run/execution-substrate/supported-local"
	for _, pin := range []string{
		`ES_STATE_PARENT="${SUPPORTED_LOCAL_ES_STATE_PARENT:-` + parentDefault + `}"` + "\n",
		"    \"${SUPPORTED_LOCAL_NOMAD_SERVER_SPKI_SHA256}\" \\\n    \"${ES_STATE_PARENT}/${PROOF_ID}/es-state\"\nimport hashlib\n",
		"es_state_dir = sys.argv[34]\n",
		"es_runtime_dir = os.path.join(os.path.dirname(es_state_dir), \"es-runtime\")\n",
		`    "state": {"dir": es_state_dir, "runtime_dir": es_runtime_dir},` + "\n",
	} {
		if strings.Count(setup, pin) != 1 {
			t.Fatalf("setup does not hold %q once", pin)
		}
	}
	rendered := strings.Index(setup, "  write_runtime_blob_and_configs \\\n    \"${PROOF_DIR}\"")
	checked := strings.Index(setup, `  if ! python3 -I "${ES_ROOTS_HELPER}" check "${PROOF_DIR}" "${PROOF_ID}" "${PROOF_DIR}/es.json"`)
	created := strings.Index(setup, "  create_supported_local_es_state \"${PROOF_DIR}\" \"${ES_STATE_PARENT}/${PROOF_ID}/es-state\"\n")
	env := strings.Index(setup, "  write_env_file \"${PROOF_DIR}/env.sh\"\n")
	if rendered < 0 || checked < rendered || created < checked || env < created || strings.Count(setup, "create_supported_local_es_state \"") != 1 {
		t.Fatalf("setup does not create the installation database once, after the checked configs and before the env file: %d %d %d %d", rendered, checked, created, env)
	}
	cleanup, err := os.ReadFile(filepath.Join(repo, "scripts", "internal", "supported_local_proof_cleanup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := os.ReadFile(filepath.Join(repo, "scripts", "73_supported_local_proof.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for name, pins := range map[string]struct {
		text string
		want []string
	}{
		"the stale cleanup": {string(cleanup), []string{`ES_STATE_PARENT="${SUPPORTED_LOCAL_ES_STATE_PARENT:-` + parentDefault + `}"` + "\n"}},
		"the proof wrapper": {string(wrapper), []string{
			`SUPPORTED_LOCAL_GUEST_ES_STATE_PARENT="` + parentDefault + `"` + "\n",
			"    \"SUPPORTED_LOCAL_PROOF_ID=${SUPPORTED_LOCAL_PROOF_ID}\"\n    \"SUPPORTED_LOCAL_ES_STATE_PARENT=${SUPPORTED_LOCAL_GUEST_ES_STATE_PARENT}\"\n",
			"      \"SUPPORTED_LOCAL_PROOF_DIR=${SUPPORTED_LOCAL_GUEST_PROOF_DIR}\" \\\n      \"SUPPORTED_LOCAL_ES_STATE_PARENT=${SUPPORTED_LOCAL_GUEST_ES_STATE_PARENT}\" \\\n    bash -s -- cleanup-stale ",
			"      GUEST_ES_STATE_DIR=\"${SUPPORTED_LOCAL_GUEST_ES_STATE_PARENT}/${SUPPORTED_LOCAL_PROOF_ID}\" \\\n",
			"remove_path \"$GUEST_ES_STATE_DIR\"\nremove_path \"$GUEST_PROOF_DIR\"\n",
		}},
	} {
		for _, pin := range pins.want {
			if strings.Count(pins.text, pin) != 1 {
				t.Fatalf("%s does not hold %q once", name, pin)
			}
		}
	}
	version := regexp.MustCompile(`(?m)^GO_REQUIRED_VERSION="([^"]+)"$`).FindStringSubmatch(setup)
	if version == nil {
		t.Fatal("setup names no GO_REQUIRED_VERSION")
	}

	realMkdir, err := exec.LookPath("mkdir")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, toolExit string
		// left is what is already at the folder's name: "", "link" or
		// "folder". parent replaces the state parent when it is set, with
		// BASE standing for the test's own folder, so that a setup that
		// took a refused parent would make it there.
		left, parent string
		wantExit     int
		refusal      string
	}{
		{name: "the tool makes the database", toolExit: "0"},
		{name: "the tool refuses", toolExit: "1", wantExit: 1, refusal: "supported-local ES installation database could not be created"},
		{name: "a link is already at the folder's name", toolExit: "0", left: "link", wantExit: 1, refusal: "is left from an earlier proof with id proof-1: remove it as root, or choose another SUPPORTED_LOCAL_PROOF_ID"},
		{name: "a folder is left from an earlier proof", toolExit: "0", left: "folder", wantExit: 1, refusal: "is left from an earlier proof with id proof-1: remove it as root, or choose another SUPPORTED_LOCAL_PROOF_ID"},
		{name: "a runtime folder is left from an earlier proof", toolExit: "0", left: "runtime folder", wantExit: 1, refusal: "supported-local ES runtime folder BASE/run/supported-local/proof-1/es-runtime is left from an earlier proof with id proof-1: remove it as root, or choose another SUPPORTED_LOCAL_PROOF_ID"},
		{name: "a link is already at the runtime folder's name", toolExit: "0", left: "runtime link", wantExit: 1, refusal: "supported-local ES runtime folder BASE/run/supported-local/proof-1/es-runtime is left from an earlier proof"},
		{name: "a relative parent", toolExit: "0", parent: "relative/supported-local", wantExit: 1, refusal: "set SUPPORTED_LOCAL_ES_STATE_PARENT to an absolute folder with no //, . or .."},
		{name: "a parent with ..", toolExit: "0", parent: "BASE/run/../tmp", wantExit: 1, refusal: "set SUPPORTED_LOCAL_ES_STATE_PARENT to an absolute folder with no //, . or .."},
		{name: "a parent with .", toolExit: "0", parent: "BASE/run/./x", wantExit: 1, refusal: "set SUPPORTED_LOCAL_ES_STATE_PARENT to an absolute folder with no //, . or .."},
		{name: "a parent with a trailing slash", toolExit: "0", parent: "BASE/run/x/", wantExit: 1, refusal: "set SUPPORTED_LOCAL_ES_STATE_PARENT to an absolute folder with no //, . or .."},
	} {
		t.Run(test.name, func(t *testing.T) {
			bin := t.TempDir()
			proof := filepath.Join(t.TempDir(), "proof")
			if err := os.Mkdir(proof, 0o700); err != nil {
				t.Fatal(err)
			}
			base := t.TempDir()
			parent := filepath.Join(base, "run", "supported-local")
			if test.parent != "" {
				parent = strings.ReplaceAll(test.parent, "BASE", base)
			}
			state := parent + "/proof-1/es-state"
			runtime := parent + "/proof-1/es-runtime"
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
			stub("mkdir", `echo "mkdir $*" >> "$CALLS"
exec `+realMkdir+` "$@"
`)
			elsewhere := t.TempDir()
			before, err := os.Stat(elsewhere)
			if err != nil {
				t.Fatal(err)
			}
			switch test.left {
			case "link":
				if err := os.MkdirAll(filepath.Dir(state), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(elsewhere, state); err != nil {
					t.Fatal(err)
				}
			case "folder":
				if err := os.MkdirAll(state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(state, "es-state.sqlite3"), []byte("earlier proof\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "runtime folder":
				if err := os.MkdirAll(runtime, 0o700); err != nil {
					t.Fatal(err)
				}
			case "runtime link":
				if err := os.MkdirAll(filepath.Dir(runtime), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(elsewhere, runtime); err != nil {
					t.Fatal(err)
				}
			}
			stub("sudo", `echo "sudo $*" >> "$CALLS"
shift; exec "$@"
`)
			// umask 077 shows that root's parents are 0755 because setup
			// sets the mask, not because the caller's mask allowed it.
			command := exec.Command("/bin/bash", "-c", `umask 077; source "$1"; create_supported_local_es_state "$2" "$3"`, "bash", script, proof, state)
			command.Dir = base
			command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CALLS="+log, "TOOL_EXIT="+test.toolExit,
				"SUPPORTED_LOCAL_PROOF_ID=proof-1", "SUPPORTED_LOCAL_ES_STATE_PARENT="+parent)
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
			if test.refusal != "" && !strings.Contains(string(output), strings.ReplaceAll(test.refusal, "BASE", base)) {
				t.Fatalf("a refused setup says %q, want %q", output, test.refusal)
			}
			calls, err := os.ReadFile(log)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			asRoot := ""
			if os.Geteuid() != 0 {
				asRoot = "sudo -n "
			}
			want := ""
			if test.left == "" && test.parent == "" {
				want = "mkdir -p " + proof + "/bin\ngo build " + repo + "\n"
				if asRoot != "" {
					want += asRoot + "sh -c umask 022 && mkdir -p -- \"$1\" sh " + parent + "/proof-1\n"
				}
				want += "mkdir -p -- " + parent + "/proof-1\n"
				if asRoot != "" {
					want += asRoot + "mkdir -m 0700 -- " + state + "\n"
				}
				want += "mkdir -m 0700 -- " + state + "\n"
				if asRoot != "" {
					want += asRoot + "mkdir -m 0700 -- " + runtime + "\n"
				}
				want += "mkdir -m 0700 -- " + runtime + "\n"
				if asRoot != "" {
					want += asRoot + proof + "/bin/es state init -config " + proof + "/es.json -trust-floor 0\n"
				}
				want += "es state init -config " + proof + "/es.json -trust-floor 0\n"
			}
			if string(calls) != want {
				t.Fatalf("calls\n%s\nwant\n%s", calls, want)
			}
			switch {
			case test.left == "link":
				if info, err := os.Lstat(state); err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("the link at the folder's name was replaced: %v %v", info, err)
				}
				if info, err := os.Stat(elsewhere); err != nil || info.Mode() != before.Mode() {
					t.Fatalf("the link's target changed: %v %v", info, err)
				}
			case test.left == "folder":
				if left, err := os.ReadFile(filepath.Join(state, "es-state.sqlite3")); err != nil || string(left) != "earlier proof\n" {
					t.Fatalf("the earlier proof's database changed: %q %v", left, err)
				}
			case test.left == "runtime folder" || test.left == "runtime link":
				if _, err := os.Lstat(state); !os.IsNotExist(err) {
					t.Fatalf("a refused setup made the state folder: %v", err)
				}
				if info, err := os.Lstat(runtime); err != nil || (test.left == "runtime link") != (info.Mode()&os.ModeSymlink != 0) {
					t.Fatalf("what was at the runtime folder's name changed: %v %v", info, err)
				}
			case test.parent != "":
				for _, made := range []string{"relative", "run"} {
					if _, err := os.Lstat(filepath.Join(base, made)); !os.IsNotExist(err) {
						t.Fatalf("a refused parent was made: %s %v", made, err)
					}
				}
			default:
				for _, folder := range []string{state, runtime} {
					if info, err := os.Lstat(folder); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
						t.Fatalf("%s is not a new 0700 folder: %v %v", folder, info, err)
					}
				}
				for _, made := range []string{filepath.Join(base, "run"), parent, parent + "/proof-1"} {
					if info, err := os.Lstat(made); err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
						t.Fatalf("the parent %s is not a 0755 folder: %v %v", made, info, err)
					}
				}
			}
		})
	}
}
