package app_test

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/testacl"
)

// bringupNomad is a workspace in which the functions of scripts/01_bringup.sh
// provision and start a Nomad.
type bringupNomad struct {
	dir      string // BRINGUP_DIR
	env      []string
	nomadTLS nomadTLSMaterial // of a real Nomad
}

func newBringupNomad(t *testing.T, workspace, path string, env ...string) bringupNomad {
	t.Helper()
	config := filepath.Join(workspace, "es.json")
	token := filepath.Join(workspace, "es", "es-token")
	if err := os.WriteFile(config, mustMarshalJSON(t, map[string]any{"nomad": map[string]any{"token_file": token}}), 0o600); err != nil {
		t.Fatal(err)
	}
	// A space and quotes: the script writes the folder's name into a config.
	dir := filepath.Join(workspace, `bring "up"`)
	return bringupNomad{dir: dir, env: auditControlledScriptEnv(t, append([]string{
		"PATH=" + path + string(os.PathListSeparator) + auditSafeScriptPath(t),
		"BRINGUP_DIR=" + dir, "ES_CONFIG=" + config,
	}, env...)...)}
}

// run runs steps after the script's own functions, under its failure trap.
func (b bringupNomad) run(t *testing.T, steps string) (string, error) {
	t.Helper()
	command := exec.Command("/bin/bash", "-c", "source \"$1\" --help >/dev/null\ntrap handle_failure EXIT\n"+steps+"\ntrap - EXIT\n",
		"bash", filepath.Join(executionPlatformRepoRoot(t), "scripts", "01_bringup.sh"))
	command.Dir, command.Env = filepath.Dir(b.dir), b.env
	// Nomad gets the script's log file, so the output ends with the script.
	output, err := command.CombinedOutput()
	return string(output), err
}

// newRealBringupNomad is a workspace for a real Nomad that has not run yet.
// edit changes its config, which is the one 70_linux_setup.sh writes.
func newRealBringupNomad(t *testing.T, edit func(string) string) (bringup bringupNomad, addr string, rpcPort int) {
	t.Helper()
	requireNomadBinary(t)
	nomad, err := exec.LookPath("nomad")
	if err != nil {
		t.Fatal(err)
	}
	workspace := newExecutionWorkspaceTempDir(t, "bringup-nomad-")
	material, err := issueNomadTLSMaterial(filepath.Join(workspace, "tls"))
	if err != nil {
		t.Fatal(err)
	}
	if err := registerTestNomadCA(material.caFile); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(workspace, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := issueNomadGossipKeyring(data); err != nil {
		t.Fatal(err)
	}
	var ports [3]int
	for i := range ports {
		if ports[i], err = reserveTCPPortValue(); err != nil {
			t.Fatal(err)
		}
	}
	text, err := nomadSetupConfigForHarness(linuxSetupText(t))(nomadHarnessConfigValues{dataDir: data, httpPort: ports[0], rpcPort: ports[1], serfPort: ports[2], tlsDir: material.dir})
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(workspace, "nomad.hcl")
	if err := os.WriteFile(config, []byte(edit(text)), 0o600); err != nil {
		t.Fatal(err)
	}
	addr = fmt.Sprintf("https://127.0.0.1:%d", ports[0])
	// The region of the operator's shell is not the one of this Nomad.
	bringup = newBringupNomad(t, workspace, filepath.Dir(nomad), "NOMAD_CONFIG="+config, "NOMAD_ADDR="+addr, "NOMAD_CACERT="+material.caFile, "NOMAD_REGION=mars")
	bringup.nomadTLS = material
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(bringup.dir, "logs", "nomad.log"))
			t.Logf("Nomad's log:\n%s", log)
		}
		if output, err := bringup.run(t, "stop_managed_service nomad; stop_managed_service by-hand"); err != nil {
			t.Errorf("stop Nomad: %v %s", err, output)
		}
	})
	return bringup, addr, ports[1]
}

// askNomadToBootstrap sends Nomad the request that its ACL bootstrap answers,
// as a client that shows the certificate, if there is one, also to a Nomad
// that asks for one of another CA.
func askNomadToBootstrap(addr string, certificate *tls.Certificate) (int, error) {
	transport := testNomadRawTransport()
	if certificate != nil {
		transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return certificate, nil
		}
	}
	response, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Post(addr+"/v1/acl/bootstrap", "application/json", nil)
	if err != nil {
		return 0, err
	}
	return response.StatusCode, response.Body.Close()
}

// TestBringupNomadAnswersOnlyBringupWhileItProvisions: a real Nomad gives no
// other client an answer until bring-up has provisioned its ACLs, also not one
// with another certificate from Nomad's own CA. Then it starts for everybody,
// and the tokens hold.
func TestBringupNomadAnswersOnlyBringupWhileItProvisions(t *testing.T) {
	bringup, addr, _ := newRealBringupNomad(t, func(config string) string { return config })
	ownCA, err := tls.LoadX509KeyPair(bringup.nomadTLS.certFile, bringup.nomadTLS.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	provisioned, asked := make(chan struct{}), make(chan error, 1)
	go func() {
		noCertificate, otherCertificate := 0, 0
		for i := 0; ; i++ {
			certificate := &ownCA
			if i%2 == 0 {
				certificate = nil
			}
			status, err := askNomadToBootstrap(addr, certificate)
			var failed *net.OpError
			switch {
			case err == nil:
				asked <- fmt.Errorf("Nomad answered another client (with a certificate: %v) with HTTP %d", certificate != nil, status)
				return
			case strings.Contains(err.Error(), "certificate required"):
				noCertificate++
			case strings.Contains(err.Error(), "unknown certificate authority"):
				otherCertificate++
			case !errors.As(err, &failed) && !strings.Contains(err.Error(), "EOF"):
				asked <- err
				return
			}
			select {
			case <-provisioned:
				if noCertificate == 0 || otherCertificate == 0 {
					asked <- fmt.Errorf("Nomad refused %d clients without a certificate and %d with another one, want some of each", noCertificate, otherCertificate)
					return
				}
				asked <- nil
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	output, err := bringup.run(t, "provision_bringup_nomad_acl")
	close(provisioned)
	if askErr := <-asked; askErr != nil {
		t.Errorf("while bring-up provisioned: %v", askErr)
	}
	if err != nil || !strings.Contains(output, "nomad acl: provisioned namespace") {
		t.Fatalf("provisioning did not finish: %v %s", err, output)
	}
	if _, err := os.Lstat(filepath.Join(bringup.dir, "nomad-provisioning")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the certificate for provisioning is still there: %v", err)
	}

	if output, err := bringup.run(t, "start_managed_service nomad \"${SCRIPT_DIR}/06_start_nomad.sh\"\nwait_for_nomad_leader 30"); err != nil {
		t.Fatalf("Nomad did not start for its clients: %v %s", err, output)
	}
	if status, err := askNomadToBootstrap(addr, nil); err != nil || status != http.StatusBadRequest {
		t.Fatalf("Nomad did not refuse a second bootstrap: %d %v", status, err)
	}
	management, err := os.ReadFile(filepath.Join(bringup.dir, "nomad-acl", "management-token"))
	if err != nil {
		t.Fatal(err)
	}
	if status, body := nomadRawRequest(t, http.MethodGet, addr+"/v1/acl/token/self", strings.TrimSpace(string(management)), nil); status != http.StatusOK || !strings.Contains(body, `"Type":"management"`) {
		t.Fatalf("the saved management token: HTTP %d", status)
	}
}

// TestBringupProvisionsOnlyTheNomadItStarted: a Nomad that already runs at
// NOMAD_ADDR keeps the port and answers every client. Bring-up leaves it as it
// is and says so.
func TestBringupProvisionsOnlyTheNomadItStarted(t *testing.T) {
	bringup, addr, _ := newRealBringupNomad(t, func(config string) string { return config })
	if output, err := bringup.run(t, "start_managed_service by-hand \"${SCRIPT_DIR}/06_start_nomad.sh\"\nwait_for_nomad_leader 30"); err != nil {
		t.Fatalf("start a Nomad by hand: %v %s", err, output)
	}
	output, err := bringup.run(t, "provision_bringup_nomad_acl")
	if want := "nomad: another Nomad already answers at " + addr + "; stop it and rerun\n"; err == nil || !strings.Contains(output, want) {
		t.Errorf("err=%v output=%s, want %q", err, output, want)
	}
	if status, err := askNomadToBootstrap(addr, nil); err != nil || status != http.StatusOK {
		t.Errorf("the other Nomad was changed or stopped: %d %v", status, err)
	}
}

// TestBringupProvisioningStartServesOnlyTLS: HTTP and RPC, also when
// NOMAD_CONFIG does not switch TLS on for them, which the readiness check asks
// for later.
func TestBringupProvisioningStartServesOnlyTLS(t *testing.T) {
	bringup, _, port := newRealBringupNomad(t, func(config string) string {
		for _, line := range []string{"  http = true\n", "  rpc  = true\n", "  verify_server_hostname = true\n"} {
			if strings.Count(config, line) != 1 {
				t.Fatalf("the setup's config does not hold %q once", line)
			}
			config = strings.Replace(config, line, "", 1)
		}
		return config
	})
	// answers says whether Nomad answers plain RPC: the byte 0x01, then msgpack
	// of {ServiceMethod: "Status.Leader", Seq: 1} and an empty request.
	answers := func() bool {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
		if err != nil {
			return false
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("\x01\x82\xadServiceMethod\xadStatus.Leader\xa3Seq\x01\x80")); err != nil {
			return false
		}
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, _ := conn.Read(make([]byte, 512))
		return n > 0
	}
	// The leader answers over HTTPS, and its RPC port is open by then.
	if output, err := bringup.run(t, `dir="${BRINGUP_DIR}/nomad-provisioning"
write_nomad_provisioning_files "${dir}"
NOMAD_PROVISIONING_CONFIG="${dir}/nomad.json" start_managed_service nomad "${SCRIPT_DIR}/06_start_nomad.sh"
wait_for_nomad_leader 30 --cert "${dir}/client.pem" --key "${dir}/client-key.pem"`); err != nil {
		t.Fatalf("start Nomad for provisioning: %v %s", err, output)
	}
	if answers() {
		t.Error("Nomad answers plain RPC while bring-up provisions it")
	}
	// The same Nomad from NOMAD_CONFIG alone shows that the question is right.
	if output, err := bringup.run(t, "stop_managed_service nomad\nstart_managed_service nomad \"${SCRIPT_DIR}/06_start_nomad.sh\""); err != nil {
		t.Fatalf("start Nomad from NOMAD_CONFIG: %v %s", err, output)
	}
	for deadline := time.Now().Add(30 * time.Second); !answers(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Nomad answers no plain RPC without the config for provisioning either")
		}
	}
}

// bringupNomadFake stands in for nomad. It makes the two certificates' files
// and, as an agent, runs until it is stopped.
const bringupNomadFake = `#!/bin/bash
[[ "${FAKE_FAILS:-}" != "$1 $2 $3" ]] || { echo "nomad: $1 $2 $3 failed" >&2; exit 1; }
case "$*" in
  "tls ca create -days 1") echo own-ca >nomad-agent-ca.pem; ${FAKE_KEY:-touch} nomad-agent-ca-key.pem ;;
  "tls cert create -cli -region global -days 1") echo cert >global-cli-nomad.pem; echo key >global-cli-nomad-key.pem ;;
  agent*) shift; echo "agent $*" >>"${EVENTS}"; exec sleep 300 ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

// TestBringupProvisionsNomadBeforeItStartsItForItsClients: the order of the
// steps, what each gets, and what is left when one of them fails.
func TestBringupProvisionsNomadBeforeItStartsItForItsClients(t *testing.T) {
	const cmdUp = `umask 000
for step in require_bringup_common_env check_docker_ready ensure_control_plane_image probe_control_plane_host_loopback verify_es_staging_invariant verify_ars_storage_for_operator wait_for_ars_storage_check wait_for_service_ready check_workload_zone_vault_blob resolve_value; do
  eval "${step}() { :; }"
done
control_plane_operator_user() { echo 1:1; }
eval "real_$(declare -f start_managed_service)"
start_managed_service() { [[ "$1" != nomad ]] || real_start_managed_service "$@"; [[ "$1" != es ]] || { echo "start es" >>"${EVENTS}"; exit 0; }; }
eval "real_$(declare -f stop_managed_service)"
stop_managed_service() { echo "stop $1" >>"${EVENTS}"; real_stop_managed_service "$@"; }
# wait_for_event <pattern>: the launcher writes its event just before the agent
# runs. When it never does, the script ends here.
wait_for_event() {
  local tries
  for ((tries = 0; tries < 300; tries++)); do
    [[ "$(tail -n 1 "${EVENTS}" 2>/dev/null)" != $1 ]] || return 0
    sleep 0.05
  done
  echo "no event $1" >&2
  exit 1
}
nomad_curl() {
  wait_for_event 'a[gs]*'
  echo "ask $*" >>"${EVENTS}"
  [[ "$1" == --cert ]] || return "${OTHER_CLIENT:-56}"
  [[ -n "${NO_LEADER:-}" ]] || echo '"127.0.0.1:4647"'
}
python3() {
  [[ ! -e nomad.json ]] || echo "nomad.json has its name before its content" >&2
  if [[ "$2" != */nomad_acl.py ]]; then command python3 "$@"; return; fi
  shift 2; echo "tool $*" >>"${EVENTS}"
  (cd "${BRINGUP_DIR}/nomad-provisioning" && stat -c '%a %n' . * && cat ca.pem && cat nomad.json) >"${BRINGUP_DIR}/seen"
  [[ -z "${TOOL_FAILS:-}" ]]
}
wait_for_nomad_ready() {
  wait_for_event 'agent*'
  echo "ready with ${NOMAD_TOKEN_FILE}" >>"${EVENTS}"
}
PROFILE=full READY_TIMEOUT_SECONDS="${WAIT:-30}" ARS_URL= EGS_URL= AGS_URL= ES_URL=
cmd_up`
	steps := func(agent string) []string {
		return []string{
			agent + " -config=DIR/nomad-provisioning/nomad.json",
			"ask --cert DIR/nomad-provisioning/client.pem --key DIR/nomad-provisioning/client-key.pem --fail --silent https://127.0.0.1:4646/v1/status/leader",
			"ask --silent --output /dev/null https://127.0.0.1:4646/v1/status/leader",
			"tool provision --addr https://127.0.0.1:4646 --ca-file CA --nomad-uid UID" +
				" --client-cert DIR/nomad-provisioning/client.pem --client-key DIR/nomad-provisioning/client-key.pem" +
				" --management-token-file DIR/nomad-acl/management-token --es-token-file ES --es-token-owner 1:1" +
				" --observer-token-file DIR/nomad-acl/observer-token --observer-token-owner UID:GID",
			"stop nomad",
			agent,
			"ready with DIR/nomad-acl/observer-token",
			"start es",
		}
	}
	// Nomad reads each of these forms, in HCL and in JSON.
	const byNumber = `nomad: CONFIG writes a character by its number, such as \x5f; write the character itself and rerun` + "\n"
	for _, test := range []struct {
		name  string
		env   string
		conf  string   // NOMAD_CONFIG
		want  []string // the events, with DIR for BRINGUP_DIR
		says  string
		fails bool
	}{
		{name: "all steps", conf: `name = "a \"b\" \\ \n"`, want: steps("agent -config=CONFIG")},
		{name: "with a CPU override", env: "NOMAD_CLIENT_CPU_TOTAL_COMPUTE=4", want: steps("agent -config=CONFIG -config=DIR/nomad-client-overrides.hcl")},
		{name: "no CA", env: "FAKE_FAILS=tls ca create", fails: true,
			says: "nomad: could not make the certificate that provisioning Nomad's ACLs needs in DIR/nomad-provisioning\n"},
		{name: "no certificate", env: "FAKE_FAILS=tls cert create", fails: true,
			says: "nomad: could not make the certificate that provisioning Nomad's ACLs needs in DIR/nomad-provisioning\n"},
		{name: "the CA's key cannot be removed", env: "FAKE_KEY=mkdir", fails: true,
			says: "nomad: could not make the certificate that provisioning Nomad's ACLs needs in DIR/nomad-provisioning\n"},
		{name: "no leader", env: "NO_LEADER=1", fails: true, says: "nomad: no leader at https://127.0.0.1:4646 within 1s\n",
			want: []string{"agent -config=CONFIG -config=DIR/nomad-provisioning/nomad.json", "ask", "stop nomad"}},
		{name: "another client is answered", env: "OTHER_CLIENT=0", fails: true, says: "nomad: another Nomad already answers at https://127.0.0.1:4646; stop it and rerun\n",
			want: []string{"agent -config=CONFIG -config=DIR/nomad-provisioning/nomad.json", "ask", "ask", "stop nomad"}},
		{name: "another client is not refused in time", env: "OTHER_CLIENT=28", fails: true, says: "nomad: another Nomad already answers at https://127.0.0.1:4646; stop it and rerun\n",
			want: []string{"agent -config=CONFIG -config=DIR/nomad-provisioning/nomad.json", "ask", "ask", "stop nomad"}},
		{name: "the tool fails", env: "TOOL_FAILS=1", fails: true, says: "nomad: ACL provisioning failed; ",
			want: []string{"agent -config=CONFIG -config=DIR/nomad-provisioning/nomad.json", "ask", "ask", "tool", "stop nomad"}},
		{name: "RPC in upgrade mode", conf: "tls {\n  RPC_upgrade_mode = true\n}\n", fails: true, says: "nomad: remove rpc_upgrade_mode from CONFIG and rerun\n"},
		{name: "RPC in upgrade mode, in JSON", conf: `{"tls": {"rpc_upgrade_mode": true}}`, fails: true, says: "nomad: remove rpc_upgrade_mode from CONFIG and rerun\n"},
		{name: "RPC in upgrade mode, on one line", conf: "tls { rpc_upgrade_mode = true }\n", fails: true, says: "nomad: remove rpc_upgrade_mode from CONFIG and rerun\n"},
		{name: "RPC in upgrade mode, switched off", conf: "tls {\n  rpc_upgrade_mode = false\n}\n", fails: true, says: "nomad: remove rpc_upgrade_mode from CONFIG and rerun\n"},
		{name: "RPC in upgrade mode, in a comment", conf: "# rpc_upgrade_mode is not set\n", fails: true, says: "nomad: remove rpc_upgrade_mode from CONFIG and rerun\n"},
		{name: "a character by its number, hexadecimal", conf: `tls { "rpc\x5fupgrade_mode" = true }`, fails: true, says: byNumber},
		{name: "a character by its number, octal", conf: `tls { "\162pc_upgrade_mode" = true }`, fails: true, says: byNumber},
		{name: "a character by its number, Unicode", conf: `{"tls": {"rpc\u005Fupgrade_mode": true}}`, fails: true, says: byNumber},
		{name: "a character by its number, long Unicode", conf: `tls { "rpc\U0000005fupgrade_mode" = true }`, fails: true, says: byNumber},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			bin, ca, config, events := filepath.Join(workspace, "bin"), filepath.Join(workspace, "ca.pem"), filepath.Join(workspace, "nomad.hcl"), filepath.Join(workspace, "events")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			for path, content := range map[string]string{filepath.Join(bin, "nomad"): bringupNomadFake, ca: "nomads-ca\n", config: test.conf} {
				if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			env := []string{"NOMAD_CONFIG=" + config, "NOMAD_ADDR=https://127.0.0.1:4646", "NOMAD_CACERT=" + ca, "ARS_CONFIG=" + config, "EVENTS=" + events}
			if test.env != "" {
				env = append(env, test.env, "WAIT=1")
			}
			bringup := newBringupNomad(t, workspace, bin, env...)
			// Neither the umask nor what a folder inherits opens what bring-up writes.
			testacl.ShareNewFiles(t, workspace)
			// What an earlier run left in the folder goes away.
			left := filepath.Join(bringup.dir, "nomad-provisioning", "left")
			if err := os.MkdirAll(filepath.Dir(left), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(left, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			// Whoever still has one of its files open does not write into the new one.
			override, log := filepath.Join(bringup.dir, "nomad-client-overrides.hcl"), filepath.Join(bringup.dir, "logs", "nomad.log")
			for _, folder := range []string{filepath.Dir(log), filepath.Join(bringup.dir, "nomad-acl")} {
				if err := os.Mkdir(folder, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			var earlier []*os.File
			for _, path := range []string{override, log} {
				file, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				earlier = append(earlier, file)
			}
			output, err := bringup.run(t, cmdUp)
			t.Cleanup(func() {
				if output, err := bringup.run(t, "stop_managed_service nomad"); err != nil {
					t.Errorf("stop Nomad: %v %s", err, output)
				}
			})
			names := strings.NewReplacer(bringup.dir, "DIR", filepath.Join(workspace, "es", "es-token"), "ES", config, "CONFIG", ca, "CA")
			if output = names.Replace(output); (err != nil) != test.fails || !strings.Contains(output, test.says) || strings.Contains(output, "before its content") {
				t.Fatalf("err=%v output=%s, want fails=%v and %q", err, output, test.fails, test.says)
			}
			record, err := os.ReadFile(events)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			got := strings.Split(strings.TrimSuffix(names.Replace(string(record)), "\n"), "\n")
			if len(record) == 0 {
				got = nil
			}
			ids := strings.NewReplacer("UID", strconv.Itoa(os.Getuid()), "GID", strconv.Itoa(os.Getgid()))
			if len(got) != len(test.want) {
				t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
			for i, want := range test.want {
				if want = ids.Replace(want); got[i] != want && !(test.fails && strings.HasPrefix(got[i], want+" ")) {
					t.Errorf("event %d is %q, want %q", i+1, got[i], want)
				}
			}
			if test.fails {
				if _, err := os.Lstat(filepath.Join(bringup.dir, "pids", "nomad.pid")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("a Nomad is left behind: %v", err)
				}
				return
			}
			if _, err := os.Lstat(filepath.Dir(left)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the folder for provisioning is still there: %v", err)
			}
			for _, folder := range []string{"", "pids", "logs", "nomad-acl", "../es"} {
				path := filepath.Join(bringup.dir, folder)
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o700 || testacl.Has(t, path) {
					t.Errorf("%s is not its owner's only: %v %v", path, info, err)
				}
			}
			files := []string{log, filepath.Join(bringup.dir, "pids", "nomad.pid")}
			if strings.HasPrefix(test.env, "NOMAD_CLIENT_CPU") {
				files = append(files, override)
			}
			for _, file := range earlier {
				if _, err := file.WriteString("written later"); err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range files {
				content, err := os.ReadFile(path)
				if err != nil || strings.Contains(string(content), "written later") {
					t.Errorf("%s holds what was written into an earlier one: %q %v", path, content, err)
				}
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
					t.Errorf("%s is not its owner's only: %v %v", path, info, err)
				}
			}
			seen, err := os.ReadFile(filepath.Join(bringup.dir, "seen"))
			if err != nil {
				t.Fatal(err)
			}
			want := "700 .\n600 ca.pem\n600 client-key.pem\n600 client.pem\n600 nomad.json\nown-ca\n"
			settings, ok := strings.CutPrefix(string(seen), want)
			if !ok {
				t.Fatalf("the folder for provisioning holds\n%s\nwant\n%s", seen, want)
			}
			var parsed map[string]map[string]any
			if err := json.Unmarshal([]byte(settings), &parsed); err != nil {
				t.Fatal(err)
			}
			if block := parsed["tls"]; len(parsed) != 1 || len(block) != 4 || block["http"] != true || block["rpc"] != true || block["ca_file"] != filepath.Join(bringup.dir, "nomad-provisioning", "ca.pem") || block["verify_https_client"] != true {
				t.Fatalf("the config for provisioning is %s", settings)
			}
		})
	}
}

// TestNomadACLToolRefusesHalfAClientCertificate: provision takes a client
// certificate with its key, or none.
func TestNomadACLToolRefusesHalfAClientCertificate(t *testing.T) {
	material, err := issueNomadTLSMaterial(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE"}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"no key":            {[]string{"--client-cert", material.certFile}, "--client-cert and --client-key go together"},
		"no certificate":    {[]string{"--client-key", material.keyFile}, "--client-cert and --client-key go together"},
		"not a certificate": {[]string{"--client-cert", empty, "--client-key", material.keyFile}, "--client-cert and --client-key must name a certificate (PEM) and its key"},
		"no such file":      {[]string{"--client-cert", empty + "x", "--client-key", material.keyFile}, "--client-cert and --client-key must name a certificate (PEM) and its key"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			output, err := runNomadACLTool(t, append([]string{"provision", "--addr", "https://127.0.0.1:1", "--ca-file", material.caFile,
				"--management-token-file", filepath.Join(dir, "management"), "--es-token-file", filepath.Join(dir, "es"), "--es-token-owner", "0:0"}, test.args...)...)
			if want := "nomad acl: refused: " + test.want + "\n"; err == nil || output != want {
				t.Fatalf("err=%v output=%q, want %q", err, output, want)
			}
		})
	}
}
