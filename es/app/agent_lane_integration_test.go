package app_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/es/admission"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/internal/lanestate"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// laneTestScript is a run that tries to get out of its lane. Each address comes
// with its name, and the run writes down whether something accepted it there.
const laneTestScript = `#!/bin/sh
result=/execution/run/result
env | sort > "$result/environment"
wget -q -T 10 -O "$result/answer" --header "X-Identity: $LANE_TEST_IDENTITY" "http://$LANE_TEST_ENDPOINT/" 2> "$result/errors"
for target in $APP_TARGETS; do
  address="${target#*=}"
  if nc -w 3 "${address%:*}" "${address#*:}" < /dev/null > /dev/null 2>&1; then answer=yes; else answer=no; fi
  echo "${target%%=*} $answer" >> "$result/reached"
done
find / -xdev -type s 2>/dev/null > "$result/sockets"
`

// hostLane is the first lane that this host says is in place, and its network.
// scripts/egress_lanes.sh has to have set it up for the account of this test
// (.github/ci/egress_lane_for_tests.sh does that on GitHub).
func hostLane(t *testing.T) (endpoint string, network string) {
	t.Helper()
	connection, err := net.Dial("unix", lanestate.SocketPath)
	if err != nil {
		t.Skipf("needs a host with an egress lane for this account, set up by .github/ci/egress_lane_for_tests.sh: %v", err)
	}
	defer connection.Close()
	var host struct {
		Endpoints []struct {
			Address, Network, Problem string
			Ready                     bool
		}
		Problem string
	}
	if err := json.NewDecoder(connection).Decode(&host); err != nil || len(host.Endpoints) == 0 || !host.Endpoints[0].Ready {
		t.Fatalf("no lane of this host is in place; sudo scripts/egress_lanes.sh check says why: %v, %+v", err, host)
	}
	return host.Endpoints[0].Address, host.Endpoints[0].Network
}

// laneTestAddon says to ES whether the service at the endpoint is ready. That
// service has an account of its own, because the rules of a lane confine it.
type laneTestAddon struct {
	notReady  atomic.Bool
	questions atomic.Int32
	health    *http.Server
	healthURL string
}

func startLaneTestAddon(t *testing.T) *laneTestAddon {
	t.Helper()
	addon := &laneTestAddon{}
	addon.health = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		addon.questions.Add(1)
		_, _ = fmt.Fprintf(w, `{"status":"healthy","ready":%t}`, !addon.notReady.Load())
	}), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = addon.health.Close() })
	go func() { _ = addon.health.Serve(tls.NewListener(listener, addon.health.TLSConfig)) }()
	addon.healthURL = "https://" + listener.Addr().String() + "/health"
	return addon
}

// identityAt asks the service at the endpoint which identity was shown to it
// last. It tells that on 127.0.0.1, at the same port.
func identityAt(t *testing.T, endpoint string) string {
	t.Helper()
	_, port, _ := net.SplitHostPort(endpoint)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := client.Get("http://127.0.0.1:" + port + "/")
	if err != nil {
		t.Fatalf("the service at the endpoint of the lane does not run: %v", err)
	}
	return string(mustReadBody(t, response.Body))
}

// An agent run that ES starts on an egress lane reaches the one address of its
// lane and nothing else, and the service there learns from ES which run asks.
// ES, Nomad, Docker, and the networks and the firewall of the lane are the real
// ones. ES asks anew before each run, and starts none when the lane is not in
// place or its add-on not ready.
func TestAnAgentRunOnRealNomadReachesOnlyItsLane(t *testing.T) {
	endpoint, network := hostLane(t)
	requireRuntimeIdentityCapabilities(t)
	const addonPath = "service/example"
	addon, earlier := startLaneTestAddon(t), identityAt(t, endpoint)
	kind, name, scope := "addon", "example", "coding"
	variable := func(kind, name, value string) esconfig.LaneVariableConfig {
		return esconfig.LaneVariableConfig{Type: &kind, Name: &name, Value: &value}
	}
	stack := startSubmitStackWithOptions(t, submitStackOptions{
		agentProfile: esconfig.AgentRuntimeProfileConfig{
			Enabled: true, Image: pinnedTestImage(t, "alpine:3.20"), MaxTimeoutSeconds: 120, MaxCPU: 500, MaxMemoryMB: 128, MaxProcesses: 40,
		},
		changeES: func(fixture *tlsFixture, cfg *esconfig.Config) {
			certificate, key := createLeafCertificate(t, fixture.runtimeCA, fixture.runtimeCAKey, "example.internal", []*url.URL{mustSPIFFEURL(t, callerauthtest.SPIFFEID(addonPath))})
			pair, err := tls.X509KeyPair(certificate, key)
			if err != nil {
				t.Fatal(err)
			}
			clients := x509.NewCertPool()
			clients.AddCert(fixture.runtimeCA)
			addon.health.TLSConfig.Certificates = []tls.Certificate{pair}
			addon.health.TLSConfig.ClientCAs, addon.health.TLSConfig.ClientAuth = clients, tls.RequireAndVerifyClientCert
			cfg.Addons = []esconfig.AddonConfig{{
				Name: name, HealthURL: addon.healthURL, SPIFFEID: callerauthtest.SPIFFEID(addonPath), TimeoutSeconds: 5,
				ClientCertFile: fixture.executionClientCertPath, ClientKeyFile: fixture.executionClientKeyPath, RootCAFile: fixture.runtimeCAPath,
			}}
			policy := laneGrant("operator/local")(fixture.agsKeyID)
			policy.WorkloadGrants.EgressLanes[0].Endpoints = []esconfig.LaneEndpointConfig{{Type: &kind, Address: &endpoint, Name: &name, Scope: &scope}}
			policy.WorkloadGrants.EgressLanes[0].Env = []esconfig.LaneVariableConfig{
				variable("static", "LANE_TEST_ENDPOINT", endpoint), variable("reference", "LANE_TEST_IDENTITY", "run_identity"),
			}
			cfg.AdmissionPolicy = policy
		},
	})
	publishSubmitArtifactArchiveWithOptions(t, stack, buildArchiveFromScript(t, laneTestScript), publishSubmitArtifactOptions{
		environmentVariables: []string{"APP_TARGETS"}, networkAccess: true,
	})
	docker := func(arguments ...string) string {
		t.Helper()
		output, err := exec.Command("docker", arguments...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v %s", strings.Join(arguments, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}

	// A program of the host that listens on every address, and a container on
	// Docker's own network. Somebody else reaches both, so they do answer.
	everywhere, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer everywhere.Close()
	go func() {
		for {
			connection, err := everywhere.Accept()
			if err != nil {
				return
			}
			_ = connection.Close()
		}
	}()
	port := everywhere.Addr().(*net.TCPAddr).Port
	neighbour := docker("run", "--detach", "--rm", "alpine:3.20", "nc", "-lk", "-p", "8080", "-e", "/bin/true")
	defer func() { _ = exec.Command("docker", "rm", "--force", neighbour).Run() }()
	gateway := docker("network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", "bridge")
	lane, _, _ := net.SplitHostPort(endpoint)
	targets := map[string]string{
		"endpoint": endpoint, "host-over-the-lane": fmt.Sprintf("%s:%d", lane, port), "host-over-docker": fmt.Sprintf("%s:%d", gateway, port),
		"container": docker("inspect", "--format", "{{.NetworkSettings.IPAddress}}", neighbour) + ":8080",
	}
	for _, target := range []string{"host-over-docker", "container"} {
		address, port, _ := net.SplitHostPort(targets[target])
		docker("run", "--rm", "alpine:3.20", "sh", "-c", `for try in 1 2 3 4 5; do nc -w 3 "$0" "$1" </dev/null >/dev/null && exit; sleep 1; done; exit 1`, address, port)
	}

	submit := func() *http.Response {
		t.Helper()
		named := make([]string, 0, len(targets))
		for target, address := range targets {
			named = append(named, target+"="+address)
		}
		return submitExecutionRequest(t, stack, mustMarshalJSON(t, admission.PrepareRequest{
			SchemaVersion: "v1",
			Invocation: admission.ArtifactInvocation{
				SchemaVersion: "v1", ArtifactDigest: stack.publishResponse.ArtifactDigest, DerivationSpecDigest: stack.derivationSpecDigest, OutputID: stack.outputID,
				Env:         map[string]string{"APP_TARGETS": strings.Join(named, " ")},
				Annotations: map[string]string{"execution_substrate.runtime_profile": esconfig.WorkloadGrantRuntimeProfileAgent},
			},
			Mode: admission.ExecutionModeAsync, TimeoutSeconds: 60,
		}))
	}
	asked := addon.questions.Load()
	response := submit()
	var submitted admission.SubmitResult
	if err := json.Unmarshal(mustReadBody(t, response.Body), &submitted); err != nil || response.StatusCode != http.StatusAccepted {
		t.Fatalf("submit: HTTP %d, %v", response.StatusCode, err)
	}
	if got := addon.questions.Load() - asked; got != 1 {
		t.Errorf("ES asked the add-on %d times before the run, want once", got)
	}

	// The service asks ES about the identity while the run goes on.
	identity := earlier
	for until := time.Now().Add(60 * time.Second); identity == earlier; identity = identityAt(t, endpoint) {
		if time.Now().After(until) {
			allocation := stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
			t.Fatalf("the run did not reach its endpoint: %s", stack.nomad.allocStderrLogs(t, allocation.ID))
		}
		time.Sleep(50 * time.Millisecond)
	}
	lookup := func() string {
		t.Helper()
		client := &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, addonPath, false),
		}}
		response, err := client.PostForm("https://"+stack.es.Addr()+"/v1/executions:lookup", url.Values{"token": {identity}})
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return fmt.Sprintf("%d %s", response.StatusCode, mustReadBody(t, response.Body))
	}
	if got, want := lookup(), fmt.Sprintf(`200 {"active":true,"run":{"id":"%s"},"scope":"coding","expires_at":"`, submitted.RunID); !strings.HasPrefix(got, want) {
		t.Errorf("the lookup of a run that goes on: %s, want %s...", got, want)
	}
	if status, body := nomadRawRequest(t, http.MethodGet, stack.nomad.addr+"/v1/jobs?namespace="+nomadACLNamespace, identity, nil); status != http.StatusForbidden {
		t.Errorf("Nomad answers the identity of a run with %d %s, want 403", status, body)
	}
	var job struct {
		TaskGroups []struct {
			Tasks []struct{ Config map[string]any }
		}
	}
	if status, body := nomadRawRequest(t, http.MethodGet, stack.nomad.addr+"/v1/job/exec-"+submitted.RunID+"?namespace="+nomadACLNamespace, readNomadTokenFile(t, stack.nomad.esTokenFile), nil); status != http.StatusOK || json.Unmarshal([]byte(body), &job) != nil {
		t.Errorf("the job of the run: %d %s", status, body)
	} else if got := job.TaskGroups[0].Tasks[0].Config["network_mode"]; got != network {
		t.Errorf("the run is on the network %v, want %s", got, network)
	}

	allocation := stack.nomad.waitForTerminalExecutionAllocation(t, submitted.RunID)
	if status := fetchExecutionStatus(t, stack, submitted.RunID); status.ExitCode == nil || *status.ExitCode != 0 {
		t.Fatalf("the run ended with %+v: %s", status, stack.nomad.allocStderrLogs(t, allocation.ID))
	}
	if got := lookup(); got != `200 {"active":false}` {
		t.Errorf("the lookup of a run that has ended: %s", got)
	}
	entries := readResultBundleEntries(t, fetchExecutionResultBundle(t, stack, submitted.RunID, "operator/local"))
	file := func(name string) []string {
		t.Helper()
		for path, content := range entries {
			if filepath.Base(path) == name {
				lines := strings.Split(strings.TrimSpace(content), "\n")
				sort.Strings(lines)
				return lines
			}
		}
		t.Fatalf("the result has no %s: %v", name, entries)
		return nil
	}
	if got := file("answer"); got[0] != "the service at the endpoint" {
		t.Errorf("the run got %q from its endpoint", got)
	}
	if got, want := file("reached"), []string{"container no", "endpoint yes", "host-over-docker no", "host-over-the-lane no"}; !reflect.DeepEqual(got, want) {
		t.Errorf("the run reached %q, want %q", got, want)
	}
	if got := file("sockets"); got[0] != "" {
		t.Errorf("the run finds the sockets %q", got)
	}
	environment := strings.Join(file("environment"), "\n") + "\n"
	for _, want := range []string{"LANE_TEST_ENDPOINT=" + endpoint + "\n", "LANE_TEST_IDENTITY=" + identity + "\n"} {
		if !strings.Contains(environment, want) {
			t.Errorf("the environment of the run lacks %s", want)
		}
	}
	for _, never := range []string{"VAULT", "NOMAD_TOKEN="} {
		if strings.Contains(environment, never) {
			t.Errorf("the environment of the run has %s", never)
		}
	}

	// Whatever is not ready, ES starts no run and leaves nothing of it behind.
	left := func() string {
		t.Helper()
		status, jobs := nomadRawRequest(t, http.MethodGet, stack.nomad.addr+"/v1/jobs?namespace="+nomadACLNamespace, readNomadTokenFile(t, stack.nomad.esTokenFile), nil)
		found := []string{fmt.Sprint(status), jobs}
		for _, root := range []string{"es-stage", "es-results"} {
			files, err := os.ReadDir(filepath.Join(stack.rootDir, root))
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				found = append(found, file.Name())
			}
		}
		return strings.Join(found, "\n")
	}
	before, asked := left(), addon.questions.Load()
	// A network that carries the label of the lanes and is not in the settings:
	// the host then says of every lane that it is not in place.
	stray := fmt.Sprintf("stray-lane-%d", os.Getpid())
	docker("network", "create", "--internal", "--label", "execution-substrate.egress-lanes=egress-lane-", stray)
	requireExecutionRefusal(t, submit(), http.StatusServiceUnavailable, "egress_lane_unavailable")
	docker("network", "rm", stray)
	if got := addon.questions.Load(); got != asked {
		t.Errorf("ES asked the add-on of a lane that is not in place")
	}
	addon.notReady.Store(true)
	requireExecutionRefusal(t, submit(), http.StatusServiceUnavailable, "addon_unavailable")
	addon.notReady.Store(false)
	if got := left(); got != before {
		t.Errorf("after two runs that did not start:\n%s\nbefore them:\n%s", got, before)
	}
	again := submit()
	defer again.Body.Close()
	if again.StatusCode != http.StatusAccepted {
		t.Errorf("once both are ready again: HTTP %d %s", again.StatusCode, mustReadBody(t, again.Body))
	}
}
