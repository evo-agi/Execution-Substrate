package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	esconfig "execution-substrate/es/config"
	"execution-substrate/es/internal/addon"
	"execution-substrate/es/internal/lanestate"
)

const (
	testAddon      = "example"
	testAddonScope = "coding"
	testAddonLane  = "addon-lane"
	// testAddonEndpoint is where runs reach the add-on, which is not where ES
	// asks it whether it is ready.
	testAddonEndpoint = "10.77.0.2:8443"
)

// testAddonServer is an add-on that ES can ask whether it is ready.
type testAddonServer struct {
	settings esconfig.AddonConfig
	asked    atomic.Int32
	ready    atomic.Bool
}

func newTestAddonServer(t *testing.T) *testAddonServer {
	t.Helper()
	const spiffeID = "spiffe://execution.internal/service/example"
	pki := newTestNomadPKI(t)
	identity, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := pki.serverCert(t, testNomadServerCertOptions{uris: []*url.URL{identity}})
	certFile, keyFile := filepath.Join(t.TempDir(), "es.pem"), filepath.Join(t.TempDir(), "es-key.pem")
	key, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}, keyFile: {Type: "PRIVATE KEY", Bytes: key}} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	server := &testAddonServer{}
	server.ready.Store(true)
	listening := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.asked.Add(1)
		if !server.ready.Load() {
			http.Error(w, `{"status":"healthy","ready":false}`, http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"healthy","ready":true}`))
	}))
	listening.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	listening.StartTLS()
	t.Cleanup(listening.Close)
	server.settings = esconfig.AddonConfig{
		Name: testAddon, HealthURL: listening.URL + "/health", SPIFFEID: spiffeID,
		ClientCertFile: certFile, ClientKeyFile: keyFile, RootCAFile: pki.caFile, TimeoutSeconds: 5,
	}
	return server
}

// testAddonLaneConfig is a lane to testAddon that sets one variable itself and
// one to the run identity.
func testAddonLaneConfig() esconfig.EgressLaneConfig {
	text := func(value string) *string { return &value }
	return esconfig.EgressLaneConfig{
		Name: testAddonLane,
		Endpoints: []esconfig.LaneEndpointConfig{{
			Type: text("addon"), Address: text(testAddonEndpoint), Name: text(testAddon), Scope: text(testAddonScope),
		}},
		Env: []esconfig.LaneVariableConfig{
			{Type: text("static"), Name: text("API_BASE_URL"), Value: text("https://10.77.0.2:8443")},
			{Type: text("reference"), Name: text("API_KEY"), Value: text("run_identity")},
		},
	}
}

// useLanes gives the service these lanes, and its grants this one.
func useLanes(t *testing.T, service *Service, granted string, lanes []esconfig.EgressLaneConfig, addons ...esconfig.AddonConfig) {
	t.Helper()
	grants := *service.cfg.AdmissionPolicy.WorkloadGrants
	grants.EgressLanes = lanes
	grants.Rules = slices.Clone(grants.Rules)
	for i := range grants.Rules {
		grants.Rules[i].EgressLane = granted
	}
	policy := *service.cfg.AdmissionPolicy
	policy.WorkloadGrants = &grants
	service.cfg.AdmissionPolicy, service.cfg.Addons = &policy, addons
	if err := policy.Validate(addons); err != nil {
		t.Fatal(err)
	}
	read, err := service.cfg.EgressLanes()
	if err != nil {
		t.Fatal(err)
	}
	service.egressLanes, service.addonClients = read, map[string]*addon.Client{}
	for _, settings := range addons {
		client, err := addon.New(settings)
		if err != nil {
			t.Fatal(err)
		}
		service.addonClients[settings.Name] = client
	}
}

// laneStateFunc is a function that answers for the host.
type laneStateFunc func(context.Context, netip.AddrPort) (string, error)

func (f laneStateFunc) Network(ctx context.Context, endpoint netip.AddrPort) (string, error) {
	return f(ctx, endpoint)
}

// The whole Nomad job of a run on a lane is the literal job of a run on the same
// profile without one (agentJob), and what the lane says: its network, its
// variables, and for an add-on the two facts that the lookup reads and a run
// identity. A field that a lane adds, drops or changes fails the test, so a lane
// gives a run no right that is not written here.
func TestTheJobOfARunOnALaneIsTheJobWithoutOneAndWhatTheLaneSays(t *testing.T) {
	text := func(value string) *string { return &value }
	server := newTestAddonServer(t)
	static := testLaneConfig()
	static.Env = []esconfig.LaneVariableConfig{{Type: text("static"), Name: text("PROXY_URL"), Value: text("http://10.77.0.1:8080/$1 $x")}}
	for _, test := range []struct {
		name string
		lane esconfig.EgressLaneConfig
		want func(job, task map[string]any)
	}{
		{"a service", testLaneConfig(), func(_, task map[string]any) {
			task["Config"].(map[string]any)["network_mode"] = testLaneNetwork
		}},
		{"a service, with a variable", static, func(_, task map[string]any) {
			task["Config"].(map[string]any)["network_mode"] = testLaneNetwork
			task["Env"].(map[string]any)["PROXY_URL"] = "http://10.77.0.1:8080/$1 $x"
		}},
		{"an add-on", testAddonLaneConfig(), func(job, task map[string]any) {
			job["Meta"].(map[string]any)["execution_substrate.addon"] = "example"
			job["Meta"].(map[string]any)["execution_substrate.addon_scope"] = "coding"
			task["Config"].(map[string]any)["network_mode"] = testLaneNetwork
			task["Env"].(map[string]any)["API_BASE_URL"] = "https://10.77.0.2:8443"
			task["Env"].(map[string]any)["API_KEY"] = "${NOMAD_TOKEN_run}"
			task["Identities"] = []any{map[string]any{"Name": "run", "Audience": []any{"execution-substrate.run-lookup"}, "Env": true}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			run := newAgentRun(t, true)
			useLanes(t, run.service, test.lane.Name, []esconfig.EgressLaneConfig{test.lane}, server.settings)
			result, got := run.submit(t)
			limits := agentRunLimits{timeoutSeconds: 900, cpu: 1500, memoryMB: 2048, maxProcesses: 300}
			want := run.agentJob(t, result.RunID, limits)
			job := want.(map[string]any)["Job"].(map[string]any)
			task := job["TaskGroups"].([]any)[0].(map[string]any)["Tasks"].([]any)[0].(map[string]any)
			test.want(job, task)
			if err := planCompareCompleteGolden(got, want); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Before each start, and never before it, ES asks the host about the address of
// the run's own lane and then the add-on. A run that does not start leaves
// nothing behind, and its caller learns which of the two was not ready, not why.
func TestARunStartsOnlyOnALaneInPlaceWithAReadyAddon(t *testing.T) {
	run := newAgentRun(t, true)
	server := newTestAddonServer(t)
	useLanes(t, run.service, testAddonLane, []esconfig.EgressLaneConfig{testLaneConfig(), testAddonLaneConfig()}, server.settings)
	host := &testLaneState{}
	run.service.laneState = laneStateFunc(func(ctx context.Context, endpoint netip.AddrPort) (string, error) {
		if asked := int(server.asked.Load()); asked != len(run.submitted) && asked != len(run.submitted)+1 {
			t.Errorf("the add-on was asked %d times before the host, after %d starts", asked, len(run.submitted))
		}
		return host.Network(ctx, endpoint)
	})

	prepared, err := run.service.Prepare(testCallerContext(), run.request)
	if err != nil || !prepared.Success || len(host.askedFor()) != 0 || server.asked.Load() != 0 {
		t.Fatalf(":prepare = %+v, %+v; it asked the host %v and the add-on %d times", prepared, err, host.askedFor(), server.asked.Load())
	}

	refused := func(wantError Error, hostAsked, addonAsked int) {
		t.Helper()
		result, err := run.service.Submit(testCallerContext(), run.request)
		if err == nil || *err != wantError || result != (SubmitResult{}) {
			t.Fatalf("submit = %+v, %+v, want %+v", result, err, wantError)
		}
		if len(run.submitted) != 0 || len(host.askedFor()) != hostAsked || int(server.asked.Load()) != addonAsked {
			t.Fatalf("%d jobs; asked the host %v and the add-on %d times", len(run.submitted), host.askedFor(), server.asked.Load())
		}
		assertDirectoryEmpty(t, run.stagingRoot)
		assertDirectoryEmpty(t, run.service.cfg.Execution.ResultsRootDir)
	}
	laneDown := Error{Status: http.StatusServiceUnavailable, Code: "egress_lane_unavailable", Message: "egress lane addon-lane is not in place"}
	addonDown := Error{Status: http.StatusServiceUnavailable, Code: "addon_unavailable", Message: "add-on example is not ready"}
	host.err = errors.New("the table es_egress_lanes is missing on 10.77.0.2")
	refused(laneDown, 1, 0)
	server.ready.Store(false)
	refused(laneDown, 2, 0)
	host.err = nil
	refused(addonDown, 3, 1)

	server.ready.Store(true)
	for start := 1; start <= 2; start++ {
		if result, err := run.service.Submit(testCallerContext(), run.request); err != nil || !result.Submitted {
			t.Fatalf("submit = %+v, %+v", result, err)
		}
		if len(run.submitted) != start || len(host.askedFor()) != 3+start || int(server.asked.Load()) != 1+start {
			t.Fatalf("after %d starts: %d jobs; asked the host %v and the add-on %d times", start, len(run.submitted), host.askedFor(), server.asked.Load())
		}
	}
	for _, asked := range host.askedFor() {
		if asked != testAddonEndpoint {
			t.Errorf("ES asked the host about %s, the run's lane has %s", asked, testAddonEndpoint)
		}
	}
}

// A lane to a service of the owner has no add-on to ask, and a run without a lane
// has neither.
func TestARunWithoutAnAddonOrALaneIsNotHeldUpByThem(t *testing.T) {
	server := newTestAddonServer(t)
	server.ready.Store(false)

	run := newAgentRun(t, true)
	useLanes(t, run.service, testLane, []esconfig.EgressLaneConfig{testLaneConfig(), testAddonLaneConfig()}, server.settings)
	host := &testLaneState{}
	run.service.laneState = host
	run.submit(t)
	if got := host.askedFor(); !slices.Equal(got, []string{testLaneEndpoint}) || server.asked.Load() != 0 {
		t.Errorf("for a lane to a service ES asked the host %v and the add-on %d times", got, server.asked.Load())
	}

	run = newAgentRun(t, false)
	useLanes(t, run.service, testAddonLane, []esconfig.EgressLaneConfig{testAddonLaneConfig()}, server.settings)
	host = &testLaneState{err: errors.New("no lane is in place")}
	run.service.laneState = host
	run.submit(t)
	if got := host.askedFor(); len(got) != 0 || server.asked.Load() != 0 {
		t.Errorf("for a run without a lane ES asked the host %v and the add-on %d times", got, server.asked.Load())
	}
}

// What a lane says about a variable holds, so a request that names the variable
// itself is refused, also when the artifact declares it.
func TestARequestCannotSetAVariableOfItsLane(t *testing.T) {
	server := newTestAddonServer(t)
	for _, key := range []string{"API_BASE_URL", "API_KEY"} {
		for _, value := range []string{"https://elsewhere.example", ""} {
			fixture, payload := signedStaticScriptFixture(t)
			fixture = fixture.withEnvironmentVariables(t, []string{"API_BASE_URL", "API_KEY", "APP_MODE"}).withNetworkAccess(t)
			service, stagingRoot, resultsRoot := newAdmissionTestService(t, fixture)
			service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, fixture, payload))
			nomad := &nomadRegistrationLog{}
			service.nomadClient = newCountingNomadClient(t, nomad)
			request := fixture.prepareRequest()
			request.Invocation.Env[key] = value

			useLanes(t, service, testLane, []esconfig.EgressLaneConfig{testLaneConfig(), testAddonLaneConfig()}, server.settings)
			if _, err := service.Prepare(testCallerContext(), request); err != nil {
				t.Fatalf("control: on a lane that sets no %s: %+v", key, err)
			}
			useLanes(t, service, testAddonLane, []esconfig.EgressLaneConfig{testLaneConfig(), testAddonLaneConfig()}, server.settings)
			_, prepareErr := service.Prepare(testCallerContext(), request)
			_, submitErr := service.Submit(testCallerContext(), request)
			for operation, err := range map[string]*Error{"prepare": prepareErr, "submit": submitErr} {
				want := "environment key is set by the egress lane of this run: leave it out: " + key
				if err == nil || err.Status != http.StatusBadRequest || err.Code != codeInvalidRequest || err.Message != want {
					t.Errorf("%s with %s=%q = %+v, want 400 %q", operation, key, value, err, want)
				}
			}
			assertNoRunEffects(t, nomad, stagingRoot, resultsRoot)
		}
	}
}

// ES's settings let only rules for the agent profile name a lane, and only a
// lane that there is. Admission does not rely on that.
func TestALaneThatTheSettingsWouldRefuseStartsNoRun(t *testing.T) {
	for name, change := range map[string]func(*Service, *PrepareRequest){
		"a lane that there is not": func(service *Service, _ *PrepareRequest) { service.egressLanes = nil },
		"a run on the default profile": func(service *Service, request *PrepareRequest) {
			request.Invocation.Annotations = nil
			service.cfg.AdmissionPolicy.WorkloadGrants.Rules[0].RuntimeProfile = runtimeProfileDefaultStaticScript
		},
	} {
		t.Run(name, func(t *testing.T) {
			run := newAgentRun(t, true)
			if _, err := run.service.Prepare(testCallerContext(), run.request); err != nil {
				t.Fatalf("control: %+v", err)
			}
			change(run.service, &run.request)
			_, err := run.service.Submit(testCallerContext(), run.request)
			assertNetworkAccessNotGranted(t, err)
			if len(run.submitted) != 0 {
				t.Errorf("the run got the job %s", run.submitted)
			}
			assertDirectoryEmpty(t, run.stagingRoot)
		})
	}
}

// A Submit that ends while ES asks about the lane starts nothing, and says so.
func TestASubmitThatEndsDuringTheQuestionAboutItsLaneStartsNoRun(t *testing.T) {
	run := newAgentRun(t, true)
	ctx, cancel := context.WithCancel(testCallerContext())
	run.service.laneState = laneStateFunc(func(ctx context.Context, _ netip.AddrPort) (string, error) {
		cancel()
		<-ctx.Done()
		return "", ctx.Err()
	})
	_, err := run.service.Submit(ctx, run.request)
	want := "the request ended before ES sent the run to Nomad, so no run was started: submit again"
	if err == nil || err.Code != codeSubmissionFailed || err.Message != want || len(run.submitted) != 0 {
		t.Fatalf("submit = %+v with %d jobs, want %q", err, len(run.submitted), want)
	}
	assertDirectoryEmpty(t, run.stagingRoot)
}

// A run has a network only through attachTo, which gives it to a run with a lane.
func TestOnlyAttachToGivesARunANetwork(t *testing.T) {
	endpoint := netip.MustParseAddrPort(testLaneEndpoint)
	for _, test := range []struct {
		lane    resolvedLane
		network string
		want    string
	}{
		{resolvedLane{name: testLane, endpoint: endpoint}, testLaneNetwork, testLaneNetwork},
		{resolvedLane{name: testLane, endpoint: endpoint}, "", "none"},
		{resolvedLane{}, testLaneNetwork, "none"},
		{resolvedLane{endpoint: endpoint}, testLaneNetwork, "none"},
	} {
		plan := newResolvedExecutionPlan(resolvedPlanFacts{networkAccess: true, lane: test.lane, jobEnvelope: defaultResolvedJobEnvelope()})
		locator, err := resolveExecutionLocator("run-0123456789abcdef")
		if err != nil {
			t.Fatal(err)
		}
		run := newResolvedRunProjection(plan, hostMaterializationContext{}, grantCaller(testGrantCaller), locator)
		if run.networkMode != "none" {
			t.Errorf("lane %q: network %q before attachTo", test.lane.name, run.networkMode)
		}
		run.attachTo(test.network)
		if run.networkMode != test.want {
			t.Errorf("lane %q attached to %q: network %q, want %q", test.lane.name, test.network, run.networkMode, test.want)
		}
	}

	var written []string
	for _, file := range parseNonTestGoFiles(t, ".") {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.AssignStmt:
					for _, target := range node.Lhs {
						if selector, ok := target.(*ast.SelectorExpr); ok && selector.Sel.Name == "networkMode" {
							written = append(written, function.Name.Name+" sets it to "+types.ExprString(node.Rhs[0]))
						}
						if index, ok := target.(*ast.IndexExpr); ok && types.ExprString(index.Index) == `"network_mode"` {
							written = append(written, function.Name.Name+" writes network_mode: "+types.ExprString(node.Rhs[0]))
						}
					}
				case *ast.UnaryExpr:
					if selector, ok := node.X.(*ast.SelectorExpr); ok && node.Op == token.AND && selector.Sel.Name == "networkMode" {
						written = append(written, function.Name.Name+" takes its address")
					}
				case *ast.KeyValueExpr:
					key := strings.Trim(types.ExprString(node.Key), `"`)
					if key == "networkMode" || key == "network_mode" {
						written = append(written, function.Name.Name+" writes "+key+": "+types.ExprString(node.Value))
					}
				case *ast.BasicLit:
					if node.Value == `"network_mode"` {
						written = append(written, function.Name.Name+" names network_mode")
					}
				}
				return true
			})
		}
	}
	slices.Sort(written)
	want := []string{
		"attachTo sets it to network",
		"buildNomadJobSpec names network_mode",
		"buildNomadJobSpec writes network_mode: projection.networkMode",
		"newResolvedRunProjection writes networkMode: networkModeNone",
		"nomadJobProjection writes networkMode: run.networkMode",
	}
	if !slices.Equal(written, want) {
		t.Errorf("the network of a run is written in\n%s\nwant\n%s", strings.Join(written, "\n"), strings.Join(want, "\n"))
	}
}

// NewService reads the lanes and the add-ons from the settings, and asks the
// host itself about a lane.
func TestNewServiceHasTheOwnersLanes(t *testing.T) {
	server := newTestAddonServer(t)
	cfg := newExecutionRootStartupTestConfig(t, physicalTestTempDir(t), physicalTestTempDir(t))
	cfg.Authorization.AllowedSPIFFEPathPrefixes = []string{"operator/local"}
	cfg.Addons = []esconfig.AddonConfig{server.settings}
	grantNetworkTo(&cfg, "spiffe://execution.internal/operator/local", cfg.Verification.Provenance.KeyID, "static-script")
	cfg.AdmissionPolicy.WorkloadGrants.EgressLanes = append(cfg.AdmissionPolicy.WorkloadGrants.EgressLanes, testAddonLaneConfig())
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want, err := cfg.EgressLanes()
	if err != nil || len(want) != 2 {
		t.Fatalf("control: lanes %v, %v", want, err)
	}
	if !reflect.DeepEqual(service.egressLanes, want) {
		t.Errorf("lanes = %+v, want %+v", service.egressLanes, want)
	}
	if !reflect.DeepEqual(service.laneState, laneState(lanestate.New())) {
		t.Errorf("ES asks %#v about a lane, want the host", service.laneState)
	}
	if err := service.addonReady(context.Background(), testAddon); err != nil || server.asked.Load() != 1 {
		t.Errorf("the add-on was asked %d times: %v", server.asked.Load(), err)
	}

	cfg.Addons = nil
	if _, err := NewService(cfg); err == nil || !strings.Contains(err.Error(), "addons") {
		t.Errorf("NewService with a lane to an add-on that there is not = %v", err)
	}
}

// What Submit writes into a job is what the lookup reads from it: the add-on of
// the run's lane learns about the run with the scope of the lane, and no other
// add-on does.
func TestTheLookupReadsWhatSubmitWroteAboutTheLane(t *testing.T) {
	server := newTestAddonServer(t)
	run := newAgentRun(t, true)
	useLanes(t, run.service, testAddonLane, []esconfig.EgressLaneConfig{testAddonLaneConfig()}, server.settings)
	result, _ := run.submit(t)

	var submitted struct{ Job map[string]any }
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(run.submitted[0]), result.RunID, lookupRunID)), &submitted); err != nil {
		t.Fatal(err)
	}
	nomad := newLookupNomad()
	nomad.set(func() {
		for _, field := range []string{"Meta", "TaskGroups"} {
			nomad.job[field] = submitted.Job[field]
		}
	})
	service := lookupService(t, nomad, 5)
	for name, active := range map[string]bool{testAddon: true, "other": false} {
		found, err := service.LookupRun(context.Background(), name, lookupIdentity(t, nil), 0)
		if err != nil || found.Active != active {
			t.Fatalf("add-on %s: %+v, %+v, want active %v", name, found, err, active)
		}
		if active && (found.RunID != lookupRunID || found.Scope != testAddonScope || time.Until(found.ExpiresAt) > 1501*time.Second) {
			t.Errorf("add-on %s learns %+v, want scope %s and an end within the run's 1500 s", name, found, testAddonScope)
		}
	}
}
