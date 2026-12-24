package scripts_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The three service hardening tools call their steps as "step || return 1".
// Bash then ignores a failing command inside the step, unless the command has
// its own "|| return 1". These tests run each whole tool, let one command
// after the other fail, and compare what the tool did with the list below.

// hardeningToolSteps holds, in order, every command in the functions named in
// hardeningToolFunctions, and what main then does with systemd. DIR is the
// folder of the test's host.
var hardeningToolSteps = map[string][]string{
	"ags": {
		"apply_permissions: read config_path",
		"apply_permissions: read tls.cert_file",
		"apply_permissions: read tls.key_file",
		"apply_permissions: read tls.client_ca_file",
		"apply_permissions: read artifact_registry.client_cert_file",
		"apply_permissions: read artifact_registry.client_key_file",
		"apply_permissions: read artifact_registry.root_ca_file",
		"apply_permissions: dirname DIR/tls/ags-server-cert.pem",
		"apply_permissions: chown root:ags DIR/ags.json",
		"apply_permissions: chmod 0640 DIR/ags.json",
		"apply_permissions: chown root:ags DIR/tls",
		"apply_permissions: chmod 0710 DIR/tls",
		"apply_permissions: chown root:ags DIR/tls/ags-server-cert.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-server-cert.pem",
		"apply_permissions: chown root:ags DIR/tls/ags-server-key.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-server-key.pem",
		"apply_permissions: chown root:ags DIR/tls/runtime-ca.pem",
		"apply_permissions: chmod 0640 DIR/tls/runtime-ca.pem",
		"apply_permissions: chown root:ags DIR/tls/ags-client-cert.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-client-cert.pem",
		"apply_permissions: chown root:ags DIR/tls/ags-client-key.pem",
		"apply_permissions: chmod 0640 DIR/tls/ags-client-key.pem",
		"apply_permissions: chown root:ags DIR/tls/ars-ca.pem",
		"apply_permissions: chmod 0640 DIR/tls/ars-ca.pem",
		"write_dropin: mkdir -p DIR/ags.service.d",
		"write_dropin: cat",
		"write_dropin: chmod 0644 DIR/ags.service.d/10-account.conf",
		"main: systemctl daemon-reload",
		"main: systemctl enable ags.service",
		"main: systemctl restart ags.service",
	},
	"ars": {
		"prepare_tls_material: read tls.cert_file",
		"prepare_tls_material: read tls.key_file",
		"prepare_tls_material: read tls.client_ca_file",
		"prepare_tls_material: mkdir -p -- DIR/ars-tls",
		"prepare_tls_material: chown root:ars DIR/ars-tls",
		"prepare_tls_material: chmod 0710 DIR/ars-tls",
		"prepare_tls_material: write DIR/ars-tls/ars-server-cert.pem",
		"prepare_tls_material: write DIR/ars-tls/ars-server-key.pem",
		"prepare_tls_material: write DIR/ars-tls/runtime-ca.pem",
		"rewrite_config: python3",
		"rewrite_config: write DIR/ars.json",
		"apply_state_permissions: read storage.state_root_dir",
		"apply_state_permissions: read storage.root_dir",
		"apply_state_permissions: read storage.index_file",
		"apply_state_permissions: id -u ars",
		"apply_state_permissions: getent group ars",
		"apply_state_permissions: python3",
		"write_dropin: mkdir -p DIR/ars.service.d",
		"write_dropin: cat",
		"write_dropin: chmod 0644 DIR/ars.service.d/10-account.conf",
		"main: systemctl daemon-reload",
		"main: systemctl enable ars.service",
		"main: systemctl restart ars.service",
	},
	"egs": {
		"ensure_user: mktemp",
		"prepare_tls_material: read tls.cert_file",
		"prepare_tls_material: read tls.key_file",
		"prepare_tls_material: read tls.client_ca_file",
		"prepare_tls_material: mkdir -p -- DIR/egs-tls",
		"prepare_tls_material: chown root:egs DIR/egs-tls",
		"prepare_tls_material: chmod 0710 DIR/egs-tls",
		"prepare_tls_material: write DIR/egs-tls/egs-server-cert.pem",
		"prepare_tls_material: write DIR/egs-tls/egs-server-key.pem",
		"prepare_tls_material: write DIR/egs-tls/runtime-ca.pem",
		"rewrite_config: python3",
		"rewrite_config: write DIR/egs.json",
		"write_dropin: mkdir -p DIR/egs.service.d",
		"write_dropin: cat",
		"write_dropin: chmod 0644 DIR/egs.service.d/10-account.conf",
		"main: systemctl daemon-reload",
		"main: systemctl enable egs.service",
		"main: systemctl restart egs.service",
	},
}

// hardeningToolFunctions are the functions whose commands the tests watch.
// main is watched for systemctl only.
var hardeningToolFunctions = map[string][]string{
	"ags": {"apply_permissions", "write_dropin"},
	"ars": {"prepare_tls_material", "rewrite_config", "apply_state_permissions", "write_dropin"},
	"egs": {"ensure_user", "prepare_tls_material", "rewrite_config", "write_dropin"},
}

// hardeningToolStandIns are shell functions, so that they see which function
// of the tool calls them, and so that the commands the tool starts keep the
// real ones. A step that is to fail says so and returns 1. mkdir does its work
// first, and cat a part of it: the commands after them could still succeed.
const hardeningToolStandIns = `
hardening_test_step() {
  local caller="${1#remote_alpha_*_hardening_}"
  shift
  case " ${HARDENING_TEST_FUNCTIONS} " in
    *" ${caller} "*) ;;
    *) return 0 ;;
  esac
  printf '%s: %s\n' "${caller}" "$*" >>"${HARDENING_TEST_STEPS}"
  if [[ "${caller}: $*" == "${HARDENING_TEST_FAIL:-}" ]]; then
    echo "refused by the test: $*" >&2
    return 1
  fi
}
python3() {
  local caller="${FUNCNAME[1]}" step="python3"
  case "${caller}" in
    *_json_field) caller="${FUNCNAME[2]}"; step="read $4" ;;
    remote_alpha_write_service_file) caller="${FUNCNAME[2]}"; step="write $3" ;;
  esac
  # ensure_user takes a failed read for an account that is not narrow enough.
  if [[ "${caller}" != *_ensure_user ]]; then
    hardening_test_step "${caller}" "${step}" || return 1
  fi
  command python3 "$@"
}
chown() {
  hardening_test_step "${FUNCNAME[1]}" chown "$@" || return 1
  command python3 -I "${HARDENING_TEST_OWNERS}.py" "${HARDENING_TEST_OWNERS}" chown "$@"
}
chmod() {
  hardening_test_step "${FUNCNAME[1]}" chmod "$@" || return 1
  command chmod "$@"
}
mkdir() {
  command mkdir "$@" || return 1
  hardening_test_step "${FUNCNAME[1]}" mkdir "$@"
}
cat() {
  if ! hardening_test_step "${FUNCNAME[1]}" cat "$@"; then
    command head -n 2
    return 1
  fi
  command cat "$@"
}
dirname() {
  hardening_test_step "${FUNCNAME[1]}" dirname "$@" || return 1
  command dirname "$@"
}
mktemp() {
  hardening_test_step "${FUNCNAME[1]}" mktemp "$@" || return 1
  command mktemp "$@"
}
id() {
  # ensure_user asks id whether the account exists, so "no" is an answer there.
  if [[ "${FUNCNAME[1]}" == *_apply_state_permissions ]]; then
    hardening_test_step "${FUNCNAME[1]}" id "$@" || return 1
  fi
  command id "$@"
}
getent() {
  if [[ "${FUNCNAME[1]}" == *_apply_state_permissions ]]; then
    hardening_test_step "${FUNCNAME[1]}" getent "$@" || return 1
  fi
  command getent "$@"
}
stat() {
  command python3 -I "${HARDENING_TEST_OWNERS}.py" "${HARDENING_TEST_OWNERS}" stat "$@"
}
systemctl() {
  case "$1" in
    daemon-reload|enable|restart)
      printf 'main: systemctl %s\n' "$*" >>"${HARDENING_TEST_STEPS}"
      ;;
  esac
  if [[ "$1" == "restart" ]]; then
    eval "${HARDENING_TEST_AT_RESTART:-}"
  fi
  command systemctl "$@"
}
`

// hardeningToolOwners stands in for chown and stat: a test without root cannot
// give a file away. It keeps the owner of each file in a list and reads the
// mode from the file. Like the real commands, chown follows a link, and stat
// does so only with -L.
const hardeningToolOwners = `
import os
import stat
import sys

owners, command, *args = sys.argv[1:]


def entry(path, follow):
    if follow:
        return os.path.realpath(path)
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


if command == "chown":
    owner, path = args
    os.stat(path)
    with open(owners, "a", encoding="utf-8") as f:
        f.write(f"{owner} {entry(path, True)}\n")
else:
    follow = args[0] == "-L"
    option, layout, path = args[1:] if follow else args
    if (option, layout) != ("-c", "%U:%G %a %n"):
        sys.exit(f"unexpected stat arguments: {args}")
    mode = stat.S_IMODE(os.stat(path, follow_symlinks=follow).st_mode)
    owner = "nobody:nobody"
    with open(owners, encoding="utf-8") as f:
        for line in f:
            listed_owner, _, listed_path = line.rstrip("\n").partition(" ")
            if listed_path == entry(path, follow):
                owner = listed_owner
    print(f"{owner} {mode:o} {path}")
`

// hardeningToolFile is one entry of the summary's ownership_model.
type hardeningToolFile struct {
	entry, path, owner, mode string
}

type hardeningToolHost struct {
	service, dir, body     string
	dropIn, summary, steps string
	// files are the entries the ownership check covers, in its order.
	files []hardeningToolFile
	env   []string
}

func newHardeningToolHost(t *testing.T, service string) *hardeningToolHost {
	t.Helper()
	dir := t.TempDir()
	at := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	write := func(content string, mode os.FileMode, parts ...string) string {
		t.Helper()
		path := at(parts...)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}

	bin := at("bin")
	config := at(service + ".json")
	binary := write("binary", 0o755, "fake-"+service)
	unit := write(fmt.Sprintf("[Service]\nExecStart=%s -config %s\n", binary, config), 0o644, service+".service")
	serverCert := write("server certificate\n", 0o600, "tls", service+"-server-cert.pem")
	serverKey := write("server key\n", 0o600, "tls", service+"-server-key.pem")
	clientCA := write("client ca\n", 0o600, "tls", "runtime-ca.pem")
	healthcheck := write(fmt.Sprintf("CA_CERT=%s\nOPERATOR_CERT=%s\nOPERATOR_KEY=%s\n",
		clientCA,
		write("operator certificate\n", 0o600, "tls", "operator-client-cert.pem"),
		write("operator key\n", 0o600, "tls", "operator-client-key.pem"),
	), 0o600, "healthcheck.env")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	agsConfig, agsBinary := at("ags.json"), at("fake-ags")
	if service != "ags" {
		write(`{"http": {"bind_address": "10.0.0.10", "port": 8444}}`, 0o600, "ags.json")
	}
	serverTLS := fmt.Sprintf(`"tls": {"cert_file": %q, "key_file": %q, "client_ca_file": %q}`, serverCert, serverKey, clientCA)

	host := &hardeningToolHost{
		service: service,
		dir:     dir,
		dropIn:  at(service+".service.d", "10-account.conf"),
		summary: at("summary.json"),
		steps:   at("steps"),
	}
	dropInDir := filepath.Dir(host.dropIn)
	group := "root:" + service
	tlsDir := at(service + "-tls")
	host.files = []hardeningToolFile{
		{"config_file", config, group, "0640"},
		{"tls_directory", tlsDir, group, "0710"},
		{"tls_files", filepath.Join(tlsDir, service+"-server-cert.pem"), group, "0640"},
		{"tls_files", filepath.Join(tlsDir, service+"-server-key.pem"), group, "0640"},
		{"tls_files", filepath.Join(tlsDir, "runtime-ca.pem"), group, "0640"},
	}

	var slice string
	switch service {
	case "ags":
		clientCert := write("client certificate\n", 0o600, "tls", "ags-client-cert.pem")
		clientKey := write("client key\n", 0o600, "tls", "ags-client-key.pem")
		arsCA := write("ars ca\n", 0o600, "tls", "ars-ca.pem")
		write(fmt.Sprintf(`{"http": {"bind_address": "10.0.0.10", "port": 8444}, %s, "dependencies": {"artifact_registry": {
"base_url": "https://127.0.0.1:8442", "client_cert_file": %q, "client_key_file": %q, "root_ca_file": %q, "server_name": "server.artifact-registry.internal"}}}`,
			serverTLS, clientCert, clientKey, arsCA), 0o600, "ags.json")
		// AGS keeps its TLS files where they are.
		host.files = []hardeningToolFile{
			{"config_file", config, group, "0640"},
			{"tls_directory", at("tls"), group, "0710"},
			{"tls_files", serverCert, group, "0640"},
			{"tls_files", serverKey, group, "0640"},
			{"tls_files", clientCA, group, "0640"},
			{"tls_files", clientCert, group, "0640"},
			{"tls_files", clientKey, group, "0640"},
			{"tls_files", arsCA, group, "0640"},
		}
		setupFakeAGSHardeningCommands(t, bin, unit, config, binary)
		slice = agsHardeningExpectedSliceShell(binary, config, healthcheck, unit, dropInDir, host.dropIn)
	case "ars":
		blobs, index := at("state", "blobs"), write("{}\n", 0o600, "state", "index.json")
		if err := os.MkdirAll(blobs, 0o755); err != nil {
			t.Fatal(err)
		}
		write(fmt.Sprintf(`{"http": {"bind_address": "127.0.0.1", "port": 8442}, %s, "storage": {"root_dir": %q, "index_file": %q}}`,
			serverTLS, blobs, index), 0o600, "ars.json")
		host.files = append(host.files,
			hardeningToolFile{"state_root", at("state"), "ars:ars", "0750"},
			hardeningToolFile{"blob_root", blobs, "ars:ars", "0750"},
			hardeningToolFile{"index_file", index, "ars:ars", "0600"},
		)
		setupFakeARSHardeningCommands(t, bin, unit, config, binary, agsBinary, agsConfig, nil)
		slice = arsHardeningExpectedSliceShell(binary, config, healthcheck, unit, dropInDir, host.dropIn, at("tls"), tlsDir, agsConfig, blobs, index)
	case "egs":
		write(fmt.Sprintf(`{"http": {"bind_address": "127.0.0.1", "port": 8443}, %s,
"publication": {"update_revision": 1, "version": "v1"},
"runtime_trust": {"artifact_policy": {"revoked_artifacts": []}, "signer_policy": {"allowed_signers": ["ags-key-1"], "revoked_signers": []}},
"security": {"bootstrap_issuer_common_name": "Bootstrap Root CA Example"},
"signer": {"algorithm": "ed25519", "key_id": "egs-key-1",
"private_key_hex": "3333333333333333333333333333333333333333333333333333333333333333",
"public_key_hex": "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"}}`, serverTLS), 0o600, "egs.json")
		esConfig := write(`{"http": {"bind_address": "10.0.0.10", "port": 8445}}`, 0o600, "es.json")
		setupFakeEGSHardeningCommands(t, bin, unit, config, binary, agsBinary, agsConfig, at("fake-ars"), at("ars.json"),
			"egs", fmt.Sprintf("egs:x:%d:", os.Getgid()),
			[]string{fmt.Sprintf("egs:x:993:%d::/nonexistent:/usr/sbin/nologin", os.Getgid())}, nil)
		slice = egsHardeningExpectedSliceShell(binary, config, healthcheck, unit, dropInDir, host.dropIn, at("tls"), tlsDir, agsConfig, esConfig)
	default:
		t.Fatalf("no hardening tool for %q", service)
	}

	// ARS and EGS set these owners from Python, by number and through a
	// descriptor, so the list gets them here. All other owners come from the
	// chown stand-in.
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	var listed strings.Builder
	if service != "ags" {
		for _, file := range host.files {
			if file.entry != "tls_directory" {
				fmt.Fprintf(&listed, "%s %s\n", file.owner, realDir+strings.TrimPrefix(file.path, dir))
			}
		}
	}
	owners := write(listed.String(), 0o600, "owners")
	write(hardeningToolOwners, 0o600, "owners.py")

	host.body = slice + hardeningToolStandIns + "remote_alpha_" + service + "_hardening_main\n"
	host.env = envWithPath(bin,
		"REMOTE_ALPHA_SUMMARY_PATH="+host.summary,
		"REMOTE_ALPHA_TEST_PASSWORDLESS_SUDO_FOR_DS=false",
		"HARDENING_TEST_FUNCTIONS="+strings.Join(hardeningToolFunctions[service], " "),
		"HARDENING_TEST_STEPS="+host.steps,
		"HARDENING_TEST_OWNERS="+owners,
	)
	return host
}

func (host *hardeningToolHost) run(t *testing.T, extraEnv ...string) (string, error) {
	t.Helper()
	runners := map[string]func(*testing.T, []string, string) ([]byte, error){
		"ags": runSourcedAGSHardeningHelper,
		"ars": runSourcedARSHardeningHelper,
		"egs": runSourcedEGSHardeningHelper,
	}
	output, err := runners[host.service](t, append(slices.Clone(host.env), extraEnv...), host.body)
	return string(output), err
}

// stepsDone returns the steps of the run, in the words of hardeningToolSteps.
func (host *hardeningToolHost) stepsDone(t *testing.T) []string {
	t.Helper()
	done := strings.ReplaceAll(mustRead(t, host.steps), host.dir, "DIR")
	return strings.Split(strings.TrimSuffix(done, "\n"), "\n")
}

// requireStopped checks that the tool failed, did nothing after the given
// steps, and left no summary.
func (host *hardeningToolHost) requireStopped(t *testing.T, output string, err error, steps []string) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("the tool ended with %v, want exit status 1", err)
	}
	if done := host.stepsDone(t); !slices.Equal(done, steps) {
		t.Errorf("the tool did:\n%s\nwant it to stop after:\n%s", strings.Join(done, "\n"), strings.Join(steps, "\n"))
	}
	if _, statErr := os.Lstat(host.summary); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("a stopped tool left a summary: %v", statErr)
	}
	if t.Failed() {
		t.Logf("output:\n%s", output)
	}
}

// ownershipModel returns the files, folders and drop-in in the summary's
// ownership_model, one line each.
func (host *hardeningToolHost) ownershipModel(t *testing.T) []string {
	t.Helper()
	model := nestedMap(t, readJSONFile(t, host.summary), "ownership_model")
	var lines []string
	for _, entry := range []string{"config_file", "tls_directory", "tls_files", "state_root", "blob_root", "index_file"} {
		value, ok := model[entry]
		if !ok {
			continue
		}
		files, isList := value.([]any)
		if !isList {
			files = []any{value}
		}
		for _, file := range files {
			fields := jsonMap(t, file)
			lines = append(lines, fmt.Sprintf("%s %v owner=%v mode=%v", entry, fields["path"], fields["owner"], fields["mode"]))
		}
	}
	dropIn := nestedMap(t, model, "systemd_dropin")
	return append(lines, fmt.Sprintf("systemd_dropin %v user=%v group=%v umask=%v", dropIn["path"], dropIn["user"], dropIn["group"], dropIn["umask"]))
}

// wantOwnershipModel is the ownershipModel of the given files and of the
// drop-in that the tool writes.
func (host *hardeningToolHost) wantOwnershipModel(files []hardeningToolFile) []string {
	var lines []string
	for _, file := range files {
		lines = append(lines, fmt.Sprintf("%s %v owner=%v mode=%v", file.entry, file.path, file.owner, file.mode))
	}
	if host.service == "ags" {
		return append(lines, fmt.Sprintf("systemd_dropin %s user=ags group=ags umask=<nil>", host.dropIn))
	}
	return append(lines, fmt.Sprintf("systemd_dropin %s user=%s group=%s umask=0027", host.dropIn, host.service, host.service))
}

// requireOwnershipCheck checks the ownership result in the summary for files
// that now have these owners and modes.
func (host *hardeningToolHost) requireOwnershipCheck(t *testing.T, files []hardeningToolFile) {
	t.Helper()
	name := "ownership"
	if host.service == "ars" {
		name = "state_ownership"
	}
	check := nestedMap(t, nestedMap(t, readJSONFile(t, host.summary), "validation"), name)
	items, _ := check["items"].([]any)
	if len(items) != len(files) {
		t.Fatalf("validation.%s has %d items, want %d", name, len(items), len(files))
	}
	status := "pass"
	for index, value := range items {
		item, should, has := jsonMap(t, value), host.files[index], files[index]
		want := map[string]any{
			"path":           has.path,
			"expected_owner": should.owner,
			"expected_mode":  should.mode,
			"actual_owner":   has.owner,
			"actual_mode":    has.mode,
			"status":         "pass",
		}
		if has != should {
			want["status"], status = "fail", "fail"
		}
		if !maps.Equal(item, want) {
			t.Errorf("validation.%s item %d is %v, want %v", name, index, item, want)
		}
	}
	if check["status"] != status {
		t.Errorf("validation.%s.status = %v, want %s", name, check["status"], status)
	}
}

// forEachHardeningTool runs a test once for each of the three tools.
func forEachHardeningTool(t *testing.T, test func(t *testing.T, service string)) {
	t.Helper()
	for _, service := range []string{"ags", "ars", "egs"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			test(t, service)
		})
	}
}

func TestRemoteAlphaHardeningToolStepsAndSummary(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		output, err := host.run(t)
		if err != nil || output != host.summary+"\n" {
			t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
		}
		if done := host.stepsDone(t); !slices.Equal(done, hardeningToolSteps[service]) {
			t.Errorf("the tool did:\n%s\nwant:\n%s", strings.Join(done, "\n"), strings.Join(hardeningToolSteps[service], "\n"))
		}
		if got, want := host.ownershipModel(t), host.wantOwnershipModel(host.files); !slices.Equal(got, want) {
			t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		host.requireOwnershipCheck(t, host.files)
	})
}

func TestRemoteAlphaHardeningToolStopsAtAFailedStep(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		for index, step := range hardeningToolSteps[service] {
			function, command, _ := strings.Cut(step, ": ")
			if function == "main" {
				continue
			}
			t.Run(step, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				inHost := strings.NewReplacer("DIR", host.dir)
				output, err := host.run(t, "HARDENING_TEST_FAIL="+inHost.Replace(step))
				host.requireStopped(t, output, err, hardeningToolSteps[service][:index+1])
				want := []string{"refused by the test: " + inHost.Replace(command)}
				if function == "apply_permissions" {
					want = append(want, "cannot set the owner and mode of every AGS config and TLS file; ags.service was not restarted")
				}
				assertContainsAll(t, "output", output, want...)
			})
		}

		t.Run("the drop-in cannot be opened", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			if err := os.MkdirAll(host.dropIn, 0o755); err != nil {
				t.Fatal(err)
			}
			output, err := host.run(t)
			mkdir := slices.IndexFunc(hardeningToolSteps[service], func(step string) bool {
				return strings.HasPrefix(step, "write_dropin: mkdir")
			})
			host.requireStopped(t, output, err, hardeningToolSteps[service][:mkdir+1])
		})
	})
}

// TestRemoteAlphaHardeningSummaryShowsWhatTheFilesHave changes files while the
// tool restarts the service, which is after every step.
func TestRemoteAlphaHardeningSummaryShowsWhatTheFilesHave(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		// change edits the files it is given and returns the shell for that.
		check := func(name string, change func(files []hardeningToolFile) string) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				host := newHardeningToolHost(t, service)
				files := slices.Clone(host.files)
				output, err := host.run(t, "HARDENING_TEST_AT_RESTART="+change(files))
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 {
					t.Errorf("the tool ended with %v, want exit status 1; output:\n%s", err, output)
				}
				assertContainsAll(t, "output", output, "hardening finished with validation failures; see "+host.summary)
				if got, want := host.ownershipModel(t), host.wantOwnershipModel(files); !slices.Equal(got, want) {
					t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				host.requireOwnershipCheck(t, files)
			})
		}
		setOwner := func(file *hardeningToolFile, owner string) string {
			file.owner = owner
			return fmt.Sprintf("chown %s %q; ", owner, file.path)
		}
		setMode := func(file *hardeningToolFile, mode string) string {
			file.mode = mode
			return fmt.Sprintf("chmod %s %q; ", mode, file.path)
		}
		check("every file has its own other owner and mode", func(files []hardeningToolFile) string {
			var shell strings.Builder
			for index := range files {
				shell.WriteString(setOwner(&files[index], fmt.Sprintf("user%d:group%d", index, index)))
				shell.WriteString(setMode(&files[index], fmt.Sprintf("071%d", index)))
			}
			return shell.String()
		})
		check("only the config has another owner", func(files []hardeningToolFile) string {
			return setOwner(&files[0], "other:"+service)
		})
		check("only the TLS key has another mode", func(files []hardeningToolFile) string {
			return setMode(&files[3], "0644")
		})
		check("the last file is gone", func(files []hardeningToolFile) string {
			last := &files[len(files)-1]
			last.owner, last.mode = "", ""
			return fmt.Sprintf("rm %q", last.path)
		})

		t.Run("the drop-in has other settings", func(t *testing.T) {
			t.Parallel()
			host := newHardeningToolHost(t, service)
			dropIn, umask := `[Service]\nUser=user1\nGroup=group2\n`, "<nil>"
			if service != "ags" {
				dropIn, umask = dropIn+`UMask=0033\n`, "0033"
			}
			output, err := host.run(t, fmt.Sprintf("HARDENING_TEST_AT_RESTART=printf '%s' >%q", dropIn, host.dropIn))
			if err != nil {
				t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
			}
			model := host.ownershipModel(t)
			want := fmt.Sprintf("systemd_dropin %s user=user1 group=group2 umask=%s", host.dropIn, umask)
			if got := model[len(model)-1]; got != want {
				t.Errorf("the summary says %s, want %s", got, want)
			}
		})
	})
}

// TestRemoteAlphaAGSHardeningFollowsLinks uses a server certificate that is a
// link: chown, chmod and AGS itself use the file it leads to, so the summary
// shows that file's owner and mode.
func TestRemoteAlphaAGSHardeningFollowsLinks(t *testing.T) {
	t.Parallel()
	host := newHardeningToolHost(t, "ags")
	certificate := filepath.Join(host.dir, "tls", "ags-server-cert.pem")
	target := filepath.Join(host.dir, "issued-cert.pem")
	if err := os.Rename(certificate, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, certificate); err != nil {
		t.Fatal(err)
	}
	if output, err := host.run(t); err != nil {
		t.Fatalf("the tool ended with %v and printed:\n%s", err, output)
	}
	if got, want := host.ownershipModel(t), host.wantOwnershipModel(host.files); !slices.Equal(got, want) {
		t.Errorf("the summary says:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A stopped tool has to say why, so a setting that is missing gets a line.
func TestRemoteAlphaHardeningNamesAMissingSetting(t *testing.T) {
	t.Parallel()
	forEachHardeningTool(t, func(t *testing.T, service string) {
		host := newHardeningToolHost(t, service)
		settings := filepath.Join(host.dir, "settings.json")
		if err := os.WriteFile(settings, []byte(`{"tls": {}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		host.body = fmt.Sprintf("remote_alpha_%s_hardening_json_field %q tls.key_file\n", service, settings)
		output, err := host.run(t)
		want := fmt.Sprintf("remote alpha %s hardening: %s has no tls.key_file\n", strings.ToUpper(service), settings)
		if err == nil || output != want {
			t.Errorf("a missing setting ended with %v and printed %q, want a failure and %q", err, output, want)
		}
	})
}

// TestRemoteAlphaOwnershipProgramCopiesMatch keeps the program that compares
// owners and modes identical in the three tools. Each tool is staged alone, so
// each carries its own copy.
func TestRemoteAlphaOwnershipProgramCopiesMatch(t *testing.T) {
	t.Parallel()
	program := func(service, function string) string {
		script := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_harden_"+service+"_service.sh"))
		body := docSection(t, script, "\nremote_alpha_"+service+"_hardening_"+function+"() {\n", "\nPY\n}\n")
		_, source, found := strings.Cut(body, " <<'PY'\n")
		if !found || !strings.Contains(source, "actual_owner == expected_owner and actual_mode == expected_mode") {
			t.Fatalf("%s has no ownership program in %s", service, function)
		}
		return source
	}
	want := program("ags", "ownership_meta")
	if program("ars", "state_ownership_meta") != want || program("egs", "ownership_meta") != want {
		t.Fatal("the ownership programs of the AGS, ARS and EGS hardening tools differ; make the three the same")
	}
}
