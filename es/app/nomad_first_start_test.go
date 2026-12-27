package app_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A new Nomad answers only the setup script until the script has
// bootstrapped Nomad's ACLs: nomad.hcl asks each HTTPS client for a
// certificate of Nomad's CA until then. These tests run the script's own
// install_nomad_service_config and qualify_supported_substrate, one after the
// other as the script does, and pin that rule for a run that finishes and for
// one that stops or is cut off at any step.

// setupFirstStartHost is a host for the script's Nomad steps. Its stand-in
// Nomad treats HTTPS clients as nomad.hcl said when it last started; while it
// asks for a certificate, every request also tries a client without one.
type setupFirstStartHost struct {
	*setupNomadStandIn
	dir    string // Nomad's data directory; its config folder is "etc" in it
	aclDir string
}

func newSetupFirstStartHost(t *testing.T) *setupFirstStartHost {
	t.Helper()
	host := &setupFirstStartHost{setupNomadStandIn: startSetupNomadStandIn(t), dir: filepath.Join(t.TempDir(), "nomad"), aclDir: newNomadACLDir(t)}
	if err := os.CopyFS(filepath.Join(host.dir, "etc", "tls"), os.DirFS(host.material.dir)); err != nil {
		t.Fatal(err)
	}
	if err := registerTestNomadCA(host.material.caFile); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(host.material.caFile)
	if err != nil {
		t.Fatal(err)
	}
	serve := host.TLS.Clone()
	serve.GetConfigForClient = nil
	rootOnly := serve.Clone()
	rootOnly.ClientAuth, rootOnly.ClientCAs = tls.RequireAndVerifyClientCert, x509.NewCertPool()
	rootOnly.ClientCAs.AppendCertsFromPEM(ca)
	choose := func() (*tls.Config, error) {
		config, err := os.ReadFile(host.path("running.hcl"))
		switch {
		case err != nil:
			return nil, fmt.Errorf("Nomad does not run: %w", err)
		case strings.Contains(string(config), "\n  verify_https_client    = true\n"):
			return rootOnly, nil
		}
		return serve, nil
	}
	host.tlsConfig.Store(&choose)
	answersOthers := false
	host.received = func(r *http.Request) {
		step := "Nomad: " + r.Method + " " + r.URL.Path
		if len(r.TLS.PeerCertificates) > 0 {
			step += ", with a certificate"
		}
		host.writeStep(t, step)
		if host.secret == "" && !answersOthers && !host.refusesOthers() {
			answersOthers = true
			t.Errorf("Nomad's ACLs are not bootstrapped yet, and it answers a client without a certificate at %q", step)
		}
	}
	return host
}

func (h *setupFirstStartHost) path(name string) string { return filepath.Join(h.dir, name) }

func (h *setupFirstStartHost) writeStep(t *testing.T, step string) {
	file, err := os.OpenFile(h.path("steps"), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Error(err)
		return
	}
	_, err = file.WriteString(step + "\n")
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Error(err, closeErr)
	}
}

// refusesOthers: Nomad ends the connection of a client that shows no
// certificate, and says why.
func (h *setupFirstStartHost) refusesOthers() bool {
	connection, err := tls.Dial("tcp", h.Listener.Addr().String(), testNomadRawTransport().TLSClientConfig)
	if err != nil {
		return false
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	// TLS 1.3 tells the client only after its side of the handshake.
	_, _ = connection.Write([]byte("GET /v1/status/leader HTTP/1.0\r\n\r\n"))
	_, err = connection.Read(make([]byte, 1))
	return err != nil && strings.Contains(err.Error(), "certificate required")
}

// setup runs the script's Nomad steps. stop is shell text that runs before
// each command that the script gives sudo, with "$1" and on that command.
func (h *setupFirstStartHost) setup(t *testing.T, stop string, programs map[string]string) setupQualifyRun {
	t.Helper()
	if err := os.WriteFile(h.path("steps"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	all := map[string]string{
		// Nomad reads nomad.hcl only when it starts, and then makes its state.
		"systemctl": `dir="${steps%/*}"
case "$*" in
"enable --now nomad") [ ! -e "$dir/running.hcl" ] || exit 0 ;;
"restart nomad") ;;
*) exit 0 ;;
esac
cp "$dir/etc/nomad.hcl" "$dir/running.hcl" && mkdir -p "$dir/server/raft" && echo "Nomad: starts" >>"$steps"`,
		"install": "for folder; do :; done\nexec mkdir -p -m 0755 -- \"$folder\"",
	}
	maps.Copy(all, programs)
	call := "set -- '" + h.dir + "'\nsteps='" + h.path("steps") + "'\nprograms='" + t.TempDir() + "'\n" +
		linuxSetupServiceHarness(t) + "unset -f systemctl\n" + setupStandInPrograms(all) + `
sudo() {
  case "$1" in
  sh | bash | python3) echo "sudo $1" >>"${steps}" ;;
  curl | flock) echo "sudo ${*:1:5}" >>"${steps}" ;;
  *) echo "sudo $*" >>"${steps}" ;;
  esac
  ` + stop + `
  "$@"
}
docker_ready_for_operator() { echo "Docker's check" >>"${steps}"; [[ ! -e "$(dirname "${steps}")/no-docker" ]]; }
SUPPORTED_SUBSTRATE_READY=0
` + linuxSetupFunction(t, linuxSetupText(t), "qualify_supported_substrate") + `
install_nomad_service_config
echo "The setup qualifies Nomad" >>"${steps}"
if ! qualify_supported_substrate; then
  echo "first start: ${NOMAD_FIRST_START}"
  exit 1
fi
echo "ready=${SUPPORTED_SUBSTRATE_READY}"`
	var run setupQualifyRun
	run.output, run.err = runSetupNomadACLSnippet(t, h.URL, h.material.caFile, h.aclDir, 2, os.Geteuid(), call)
	data, err := os.ReadFile(h.path("steps"))
	if err != nil {
		t.Fatal(err)
	}
	steps := strings.NewReplacer(h.dir, "NOMAD", h.aclDir, "DIR").Replace(string(data))
	run.steps = strings.Split(strings.TrimSpace(steps), "\n")
	return run
}

// after is the run's steps from the first one that is step on.
func (run setupQualifyRun) after(step string) []string {
	return run.steps[slices.Index(run.steps, step)+1:]
}

// requireFinished: Nomad runs with the nomad.hcl of every later run, answers
// a client without a certificate, waits for no restart, and its ACLs stand
// with the saved secret, which requireFinished returns.
func (h *setupFirstStartHost) requireFinished(t *testing.T, run setupQualifyRun, how string) string {
	t.Helper()
	saved := requireQualifiedWithSavedToken(t, h.setupNomadStandIn, h.aclDir, run, how)
	want := renderedNomadConfig(t, h.dir, h.path("etc")) + "\n"
	requireRegularFile(t, h.path("etc/nomad.hcl"), want, 0o640)
	if running, err := os.ReadFile(h.path("running.hcl")); err != nil || string(running) != want {
		t.Fatalf("Nomad does not run with nomad.hcl: %v", err)
	}
	if _, err := os.Lstat(h.path("execution-substrate-restart-pending")); !os.IsNotExist(err) {
		t.Fatalf("a restart is still recorded: %v", err)
	}
	if status, body := nomadRawRequest(t, http.MethodGet, h.URL+"/v1/status/leader", "", nil); status != http.StatusOK {
		t.Fatalf("Nomad does not answer a client without a certificate: %d %s", status, body)
	}
	return saved
}

// TestLinuxSetupFinishesTheFirstStartOfANewNomad: a new Nomad's ACLs are
// bootstrapped before the script goes on to Docker, and Nomad restarts for
// other clients only after that. A later run finds nothing to restart. No
// command line shows the secret, because every account can read those.
func TestLinuxSetupFinishesTheFirstStartOfANewNomad(t *testing.T) {
	const asRoot = "sudo curl --cert NOMAD/etc/tls/server.pem --key NOMAD/etc/tls/server-key.pem\n"
	const rest = `
sudo systemctl is-active --quiet docker
Docker's check
Nomad: GET /v1/status/leader
Nomad: GET /v1/agent/self
Nomad: GET /v1/nodes
Nomad: GET /v1/node/n1`
	host := newSetupFirstStartHost(t)
	curl := map[string]string{"curl": `echo "$*" >>"$steps.curl"
exec "$real" "$@"`}
	run := host.setup(t, "", curl)
	saved := host.requireFinished(t, run, "bootstrapped")
	// A second run at the same time writes nomad.hcl before Nomad makes state.
	if state, config := slices.Index(run.steps, "sudo test -e NOMAD/server/raft"), slices.Index(run.steps, "sudo test -L NOMAD/etc/nomad.hcl"); state < 0 || config < state {
		t.Fatalf("the run did not look for Nomad's state before it read nomad.hcl (steps %d %d)", state, config)
	}
	if got, want := strings.Join(run.after("sudo systemctl enable --now nomad"), "\n"), `Nomad: starts
sudo systemctl restart nomad
Nomad: starts
sudo rm -f -- NOMAD/execution-substrate-restart-pending
sudo systemctl is-active --quiet nomad
`+asRoot+`Nomad: GET /v1/status/leader, with a certificate
`+asRoot+`Nomad: GET /v1/acl/token/self, with a certificate
`+asRoot+`Nomad: POST /v1/acl/bootstrap, with a certificate
sudo cat -- NOMAD/etc/nomad.hcl
sudo sh
sudo sh
sudo systemctl restart nomad
Nomad: starts
sudo rm -f -- NOMAD/execution-substrate-restart-pending
Nomad: GET /v1/status/leader`+rest; got != want {
		t.Fatalf("the first run took these steps:\n%s\nwant:\n%s", got, want)
	}

	run = host.setup(t, "", curl)
	if again := host.requireFinished(t, run, "enforced"); again != saved {
		t.Fatal("the rerun did not keep the saved secret")
	}
	if got, want := strings.Join(run.after("sudo systemctl enable --now nomad"), "\n"), `sudo test -e NOMAD/execution-substrate-restart-pending
sudo systemctl is-active --quiet nomad
Nomad: GET /v1/status/leader
Nomad: GET /v1/acl/token/self`+rest; got != want {
		t.Fatalf("a rerun took these steps:\n%s\nwant:\n%s", got, want)
	}

	lines, err := os.ReadFile(host.path("steps.curl"))
	if err != nil || strings.Count(string(lines), "/v1/acl/token/self\n") != 2 || strings.Contains(string(lines), saved) {
		t.Fatalf("curl's command lines do not ask twice about the secret, or show it: %v\n%s", err, lines)
	}
}

// requireRerunFinishes: a run that stopped left Nomad stopped, or for root
// only, or with its ACLs bootstrapped, says so if others may get no answer,
// and a rerun finishes.
func (h *setupFirstStartHost) requireRerunFinishes(t *testing.T, stopped setupQualifyRun, programs map[string]string) {
	t.Helper()
	how := "enforced"
	if h.bootstrappedWith() == "" {
		how = "bootstrapped"
	}
	if _, err := os.Stat(h.path("running.hcl")); err == nil {
		others := !h.refusesOthers()
		if others && how == "bootstrapped" {
			t.Fatal("the stopped run left Nomad to other clients before its ACLs were bootstrapped")
		}
		if !others && strings.Contains(stopped.output, "first start: 0") {
			t.Fatal("the stopped run does not know that Nomad answers only root")
		}
	}
	h.requireFinished(t, h.setup(t, "", programs), how)
}

// TestLinuxSetupFinishesAFirstStartThatAnyStepStopped: whichever command of
// the script fails, or is the last one before the script is killed.
func TestLinuxSetupFinishesAFirstStartThatAnyStepStopped(t *testing.T) {
	const stopAt = `if [[ "$(grep -c '^sudo ' "${steps}")" == "STEP" ]]; then
    HOW
  fi`
	whole := newSetupFirstStartHost(t).setup(t, "", nil)
	if whole.err != nil {
		t.Fatalf("the run did not finish: %v output=%s", whole.err, whole.output)
	}
	var commands []string
	for _, step := range whole.steps {
		if strings.HasPrefix(step, "sudo ") {
			commands = append(commands, step)
		}
	}
	first := slices.Index(commands, "sudo test -e NOMAD/server/raft")
	if first < 0 {
		t.Fatalf("the run did not look for Nomad's state: %q", commands)
	}
	for i, command := range commands[first:] {
		for how, does := range map[string]string{"fails": "return 1", "is the last": `"$@" || :; kill -KILL "$$"; exit 1`} {
			t.Run(fmt.Sprintf("%d %s %s", first+i+1, strings.Join(strings.Fields(command)[:2], " "), how), func(t *testing.T) {
				t.Parallel()
				host := newSetupFirstStartHost(t)
				run := host.setup(t, strings.NewReplacer("STEP", strconv.Itoa(first+i+1), "HOW", does).Replace(stopAt), nil)
				// A test that fails is an answer, and the script asks Nomad again
				// when it gets none for its leader or for what a token is.
				if run.err == nil && !strings.HasPrefix(command, "sudo test ") && !strings.HasPrefix(command, "sudo curl ") {
					t.Fatalf("the run went on after %q: %s", command, run.output)
				}
				host.requireRerunFinishes(t, run, nil)
			})
		}
	}
}

func TestLinuxSetupLeavesNomadForRootUntilItsACLsStand(t *testing.T) {
	t.Run("Nomad elects no leader", func(t *testing.T) {
		host := newSetupFirstStartHost(t)
		host.leaderless = true
		run := host.setup(t, "", nil)
		if run.err == nil || !strings.HasSuffix(run.output, "\nnomad: no leader within 2s, so this run stops here\nfirst start: 1\n") || !host.refusesOthers() {
			t.Fatalf("the run did not leave Nomad for root: %v output=%s", run.err, run.output)
		}
		host.leaderless = false
		host.requireRerunFinishes(t, run, nil)
	})
	t.Run("Nomad elects no leader after its restart", func(t *testing.T) {
		host := newSetupFirstStartHost(t)
		received := host.received
		host.received = func(r *http.Request) {
			received(r)
			host.leaderless = host.leaderless || r.URL.Path == "/v1/acl/bootstrap"
		}
		run := host.setup(t, "", nil)
		if run.err == nil || !strings.HasSuffix(run.output, "\nnomad: no leader within 2s, so this run stops here\nfirst start: 0\n") || host.refusesOthers() {
			t.Fatalf("the run went on without a leader: %v output=%s", run.err, run.output)
		}
		host.received, host.leaderless = received, false
		host.requireRerunFinishes(t, run, nil)
	})
	// The run that adds the operator to the docker group ends here.
	t.Run("Docker is not ready for the operator", func(t *testing.T) {
		host := newSetupFirstStartHost(t)
		if err := os.WriteFile(host.path("no-docker"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		run := host.setup(t, "", nil)
		if run.err == nil || run.steps[len(run.steps)-1] != "Docker's check" || host.bootstrappedWith() == "" || host.refusesOthers() {
			t.Fatalf("the run did not finish Nomad's first start before Docker's check: %v output=%s", run.err, run.output)
		}
		if err := os.Remove(host.path("no-docker")); err != nil {
			t.Fatal(err)
		}
		host.requireRerunFinishes(t, run, nil)
	})
}

// TestLinuxSetupTellsANewNomadFromOthers: only a Nomad that has state and
// already ran with ACLs, for all clients, keeps running for all of them.
func TestLinuxSetupTellsANewNomadFromOthers(t *testing.T) {
	const acls = "\nacl {\n  enabled = true\n}\n"
	for _, test := range []struct {
		name     string
		previous func(open, first string) string // nomad.hcl before the run; nil for none
		state    bool
		first    string
	}{
		{name: "nothing there", first: "1"},
		{name: "state without nomad.hcl", state: true, first: "1"},
		{name: "nomad.hcl without state", previous: func(open, _ string) string { return open }, first: "1"},
		{name: "a Nomad in use", previous: func(open, _ string) string { return open }, state: true, first: "0"},
		{name: "a Nomad in use whose nomad.hcl changes", previous: func(open, _ string) string { return open + "# a line of an older version\n" }, state: true, first: "0"},
		{name: "a first start that did not finish", previous: func(_, first string) string { return first }, state: true, first: "1"},
		{name: "a Nomad without ACLs", previous: func(open, _ string) string { return strings.Replace(open, acls, "\n", 1) }, state: true, first: "1"},
		{name: "a Nomad with ACLs off", previous: func(open, _ string) string {
			return strings.Replace(open, acls, strings.Replace(acls, "true", "false", 1), 1)
		}, state: true, first: "1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := t.TempDir()
			config := filepath.Join(data, "etc")
			open, first := renderedNomadConfig(t, data, config)+"\n", firstStartNomadConfig(t, data, config)+"\n"
			if !strings.Contains(open, acls) {
				t.Fatal("the nomad.hcl template does not turn ACLs on")
			}
			if test.state {
				if err := os.MkdirAll(filepath.Join(data, "server", "raft"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			previous := ""
			if test.previous != nil {
				previous = test.previous(open, first)
				if err := os.Mkdir(config, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(config, "nomad.hcl"), []byte(previous), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			stdout, stderr, err := runLinuxSetupServiceHarness(t, data, "install_nomad_service_config >&2\nprintf '%s %s' \"${NOMAD_FIRST_START}\" \"${NOMAD_CONFIG_CHANGED}\"\n")
			if err != nil {
				t.Fatalf("install_nomad_service_config: %v %s", err, stderr)
			}
			want := map[string]string{"0": open, "1": first}[test.first]
			requireRegularFile(t, filepath.Join(config, "nomad.hcl"), want, 0o640)
			changed := "1"
			if previous == want {
				changed = "0"
			}
			if stdout != test.first+" "+changed {
				t.Fatalf("NOMAD_FIRST_START and NOMAD_CONFIG_CHANGED are %q, want %q", stdout, test.first+" "+changed)
			}
		})
	}
}

// TestLinuxSetupSummaryNamesAnUnfinishedFirstStart: the closing text says why
// other clients may get no answer from Nomad.
func TestLinuxSetupSummaryNamesAnUnfinishedFirstStart(t *testing.T) {
	const says = "- This run did not finish Nomad's first start, so Nomad may answer only root: fix the error above, then rerun.\n"
	block := linuxSetupTopLevelIf(t, linuxSetupText(t), "did not finish Nomad's first start")
	for first, want := range map[string]string{"0": "", "1": says} {
		command := exec.Command("bash", "-c", "set -euo pipefail\n"+block, "bash")
		command.Env = []string{"PATH=" + os.Getenv("PATH"), "NOMAD_FIRST_START=" + first}
		if output, err := command.CombinedOutput(); err != nil || string(output) != want {
			t.Errorf("summary with NOMAD_FIRST_START=%s: %v %q", first, err, output)
		}
	}
}

// TestLinuxSetupFirstStartOfARealNomad: a real Nomad on the setup's own
// configuration keeps to the rule that the stand-in above keeps to.
func TestLinuxSetupFirstStartOfARealNomad(t *testing.T) {
	if _, err := exec.LookPath("nomad"); err != nil {
		t.Fatal(err)
	}
	dir := newExecutionWorkspaceTempDir(t, "nomad-first-start-")
	config := filepath.Join(dir, "etc")
	material, err := issueNomadTLSMaterial(filepath.Join(config, "tls"))
	if err != nil {
		t.Fatal(err)
	}
	if err := registerTestNomadCA(material.caFile); err != nil {
		t.Fatal(err)
	}
	if err := issueNomadGossipKeyring(dir); err != nil {
		t.Fatal(err)
	}
	var ports [3]int
	for i := range ports {
		if ports[i], err = reserveTCPPortValue(); err != nil {
			t.Fatal(err)
		}
	}
	text, err := nomadSetupConfigForHarness(linuxSetupText(t))(nomadHarnessConfigValues{dataDir: dir, httpPort: ports[0], rpcPort: ports[1], serfPort: ports[2], tlsDir: material.dir})
	if err != nil {
		t.Fatal(err)
	}
	const setting = "\n  verify_https_client    = "
	if err := os.WriteFile(filepath.Join(config, "nomad.hcl"), []byte(strings.Replace(text, setting+"false\n", setting+"true\n", 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if pid, err := os.ReadFile(filepath.Join(dir, "pid")); err == nil {
			_ = exec.Command("kill", "-KILL", strings.TrimSpace(string(pid))).Run()
		}
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			t.Logf("Nomad's log:\n%s", log)
		}
	})
	addr, aclDir := fmt.Sprintf("https://127.0.0.1:%d", ports[0]), newNomadACLDir(t)
	run := func(steps string) string {
		t.Helper()
		output, err := runSetupNomadACLSnippet(t, addr, material.caFile, aclDir, 30, os.Geteuid(), "set -- '"+dir+"'\n"+linuxSetupServiceHarness(t)+`
start_nomad() { nomad agent -config "${NOMAD_CONFIG_DIR}" >>"${NOMAD_DATA_DIR}/log" 2>&1 </dev/null & echo "$!" >"${NOMAD_DATA_DIR}/pid"; }
systemctl() {
  local pid
  [[ "$*" == "restart nomad" ]] && pid="$(<"${NOMAD_DATA_DIR}/pid")" && kill -TERM "${pid}" || return 1
  while kill -0 "${pid}" 2>/dev/null; do sleep 0.1; done
  start_nomad
}
`+steps)
		if err != nil {
			t.Fatalf("%v output=%s", err, output)
		}
		return output
	}
	// ask sends Nomad a bootstrap request, with a certificate or without one.
	ask := func(certificates ...tls.Certificate) (int, error) {
		transport := testNomadRawTransport()
		transport.TLSClientConfig.Certificates = certificates
		client := http.Client{Transport: transport, Timeout: 10 * time.Second}
		response, err := client.Post(addr+"/v1/acl/bootstrap", "application/json", nil)
		if err != nil {
			return 0, err
		}
		return response.StatusCode, response.Body.Close()
	}
	other, err := issueNomadTLSMaterial(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := tls.LoadX509KeyPair(other.certFile, other.keyFile)
	if err != nil {
		t.Fatal(err)
	}

	run("NOMAD_FIRST_START=1\nstart_nomad\nwait_for_nomad_leader")
	if status, err := ask(); err == nil || !strings.Contains(err.Error(), "certificate required") {
		t.Fatalf("Nomad's first start answered a client without a certificate: %d %v", status, err)
	}
	if status, err := ask(stranger); err == nil || !strings.Contains(err.Error(), "tls: ") {
		t.Fatalf("Nomad's first start answered a client with another CA's certificate: %d %v", status, err)
	}
	output := run("NOMAD_FIRST_START=1\nsave_nomad_management_token\nbootstrap_nomad_acl\nfinish_nomad_first_start")
	if !strings.Contains(output, "nomad acl: bootstrapped") {
		t.Fatalf("the bootstrap did not finish: %s", output)
	}
	if status, err := ask(); err != nil || status != http.StatusBadRequest {
		t.Fatalf("after its first start Nomad did not refuse a second bootstrap: %d %v", status, err)
	}
	requireRegularFile(t, filepath.Join(config, "nomad.hcl"), text, 0o640)
	if output = run("save_nomad_management_token\nbootstrap_nomad_acl"); !strings.Contains(output, "nomad acl: enforced") {
		t.Fatalf("Nomad did not keep the management token: %s", output)
	}
}
