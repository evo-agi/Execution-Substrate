package app_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission"
	"execution-substrate/es/api"
	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/internal/runidentity"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/callerauth/callerauthtest"
)

const lookupTestAddonPath = "service/model-access-governance"

// lookupTestJob is a run on a lane with an add-on, as ES hands it to Nomad: the
// name and the meta of a run, a time limit, and an identity for ES's lookup.
type lookupTestJob struct {
	runID, addon, namespace, jobID, audience string
	limit                                    time.Duration
	script                                   string
}

func (j lookupTestJob) spec() map[string]any {
	return map[string]any{"Job": map[string]any{
		"ID": j.jobID, "Name": j.jobID, "Namespace": j.namespace, "Type": "batch", "Datacenters": []string{"dc1"},
		"Meta": map[string]string{
			"run_id": j.runID, "execution_substrate.run_submitter": callerauthtest.SPIFFEID("operator/local"),
			"execution_substrate.addon": j.addon, "execution_substrate.addon_scope": "anthropic-coding",
		},
		"TaskGroups": []any{map[string]any{
			"Name": "execution", "Count": 1, "MaxRunDuration": int64(j.limit),
			"RestartPolicy":    map[string]any{"Attempts": 0, "Mode": "fail", "Interval": int64(time.Hour), "Delay": int64(time.Second)},
			"ReschedulePolicy": map[string]any{"Attempts": 0, "Unlimited": false},
			"Tasks": []any{map[string]any{
				"Name": "task", "Driver": "docker", "KillTimeout": int64(5 * time.Second),
				"Config": map[string]any{"image": "alpine:3.20", "command": "/bin/sh", "args": []string{"-c", j.script}},
				// Nomad gives its own identity, "default", to every task;
				// here the task may read it as well.
				"Identity":   map[string]any{"Name": "default", "Audience": []string{"nomadproject.io"}, "Env": true},
				"Identities": []any{map[string]any{"Name": "run", "Audience": []string{j.audience}, "Env": true}},
				"Resources":  map[string]any{"CPU": 50, "MemoryMB": 32},
			}},
		}},
	}}
}

// lookupTestRun is a job that runs, and the two identities that Nomad gave it.
type lookupTestRun struct {
	lookupTestJob
	allocationID string
	identity     string // for the audience of the job
	ownIdentity  string // Nomad's own, which every task has
}

func (n *nomadHarness) startLookupRun(t *testing.T, number int, edit func(*lookupTestJob)) lookupTestRun {
	t.Helper()
	runID := fmt.Sprintf("run-%016x", number)
	job := lookupTestJob{runID: runID, addon: "mags", namespace: nomadACLNamespace, jobID: "exec-" + runID, audience: runidentity.Audience, limit: 10 * time.Minute, script: "sleep 600"}
	if edit != nil {
		edit(&job)
	}
	job.script = `echo "identity=$NOMAD_TOKEN_run own=$NOMAD_TOKEN "; ` + job.script
	client := n.httpClient(5 * time.Second)
	response, err := client.Post(n.addr+"/v1/jobs?namespace="+job.namespace, "application/json", bytes.NewReader(mustMarshalJSON(t, job.spec())))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, _ := io.ReadAll(response.Body); response.StatusCode != http.StatusOK {
		t.Fatalf("Nomad refuses the job: %d %s", response.StatusCode, body)
	}
	read := func(path string, target any) string {
		response, err := client.Get(n.addr + path)
		if err != nil {
			return ""
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		if target != nil {
			_ = json.Unmarshal(body, target)
		}
		return string(body)
	}
	var allocations []struct {
		ID, ClientStatus string
		TaskStates       map[string]struct {
			Events []struct{ DisplayMessage string }
		}
	}
	for began := time.Now(); time.Since(began) < 40*time.Second; time.Sleep(100 * time.Millisecond) {
		read("/v1/job/"+job.jobID+"/allocations?namespace="+job.namespace, &allocations)
		if len(allocations) == 0 || allocations[0].ClientStatus != "running" {
			continue
		}
		run := lookupTestRun{lookupTestJob: job, allocationID: allocations[0].ID}
		line := read("/v1/client/fs/logs/"+run.allocationID+"?task=task&type=stdout&plain=true&namespace="+job.namespace, nil)
		if _, err := fmt.Sscanf(line, "identity=%s own=%s", &run.identity, &run.ownIdentity); err == nil {
			return run
		}
	}
	t.Fatalf("the run of job %s does not begin: %+v", job.jobID, allocations)
	return lookupTestRun{}
}

// lookupRunEnd is when Nomad stops the run for its time limit, in whole seconds.
func (n *nomadHarness) lookupRunEnd(t *testing.T, run lookupTestRun) time.Time {
	t.Helper()
	response, err := n.httpClient(5 * time.Second).Get(n.addr + "/v1/allocation/" + run.allocationID)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var allocation struct{ CreateTime int64 }
	if err := json.NewDecoder(response.Body).Decode(&allocation); err != nil || allocation.CreateTime == 0 {
		t.Fatalf("Nomad's record of the run: %v", err)
	}
	return time.Unix(0, allocation.CreateTime).Add(run.limit).Truncate(time.Second)
}

// lookupTestES is the part of ES that answers an add-on, served as ES serves
// it: over the authenticated listener, with the time limits of the config.
type lookupTestES struct {
	service *admission.Service
	server  *http.Server
	addr    string
	client  *http.Client
}

func startLookupTestES(t *testing.T, stack *submitStack, cfg esconfig.Config) *lookupTestES {
	t.Helper()
	cfg.State.Dir = newESStateFolder(t)
	service, err := admission.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	handler := api.NewServer(service, cfg.Security.BootstrapIssuerCommonName, cfg.Authorization.AllowedSPIFFEPathPrefixes, func() bool { return true }).
		WithAddons(service, api.Addon{Name: "mags", SPIFFEID: callerauthtest.SPIFFEID(lookupTestAddonPath)}, api.Addon{Name: "tools", SPIFFEID: callerauthtest.SPIFFEID("service/tool-box")})
	es := &lookupTestES{service: service, server: &http.Server{
		Handler: handler.Handler(), ConnContext: callerauth.ConnContext, ReadTimeout: cfg.ReadTimeout(), WriteTimeout: cfg.WriteTimeout(),
	}}
	es.server.RegisterOnShutdown(service.StopRunLookups)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	es.addr = inner.Addr().String()
	listener, err := callerauth.NewListener(inner, lookupTestServerTLS(t, cfg), es.server)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = es.server.Serve(listener) }()
	t.Cleanup(func() { _ = es.server.Close() })
	es.client = es.clientOf(t, stack, lookupTestAddonPath)
	return es
}

func lookupTestServerTLS(t *testing.T, cfg esconfig.Config) *tls.Config {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(cfg.TLS.ClientCAFile)
	clients := x509.NewCertPool()
	if err != nil || !clients.AppendCertsFromPEM(pem) {
		t.Fatalf("no CA for the callers in %s: %v", cfg.TLS.ClientCAFile, err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientCAs: clients, ClientAuth: tls.RequireAndVerifyClientCert}
}

func (es *lookupTestES) clientOf(t *testing.T, stack *submitStack, caller string) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, caller, false)}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 25 * time.Second}
}

// lookupTestAnswer is an answer of ES, and when it came.
type lookupTestAnswer struct {
	text  string
	at    time.Time
	after time.Duration
}

func (es *lookupTestES) ask(client *http.Client, identity string, wait string) lookupTestAnswer {
	form, began := url.Values{"token": {identity}}, time.Now()
	if wait != "" {
		form.Set("wait", wait)
	}
	response, err := client.PostForm("https://"+es.addr+"/v1/executions:lookup", form)
	if err != nil {
		return lookupTestAnswer{err.Error(), time.Now(), time.Since(began)}
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return lookupTestAnswer{fmt.Sprintf("%d %s", response.StatusCode, bytes.TrimSpace(body)), time.Now(), time.Since(began)}
}

const (
	lookupTestInactive    = `200 {"active":false}`
	lookupTestUnavailable = `"code":"execution_runtime_unavailable"}`
)

// TestAnAddonLearnsFromRealNomadWhetherARunMayGoOn runs ES's lookup against a
// real Nomad with Docker. Nomad signs the identities, and each end of a run
// happens as it does on a host.
func TestAnAddonLearnsFromRealNomadWhetherARunMayGoOn(t *testing.T) {
	var cfg esconfig.Config
	stack := startSubmitStackWithOptions(t, submitStackOptions{esConfig: &cfg})
	nomad, es := stack.nomad, startLookupTestES(t, stack, cfg)
	container := func(run lookupTestRun) string { return "task-" + run.allocationID }
	docker := func(t *testing.T, arguments ...string) string {
		t.Helper()
		output, err := exec.Command("docker", arguments...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v %s", strings.Join(arguments, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}
	stop := func(t *testing.T, run lookupTestRun) {
		t.Helper()
		request, err := http.NewRequest(http.MethodDelete, nomad.addr+"/v1/job/"+run.jobID+"?purge=false", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := nomad.httpClient(5 * time.Second).Do(request)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("stop the job: %v %v", response, err)
		}
		_ = response.Body.Close()
	}

	t.Run("who may use what", func(t *testing.T) {
		t.Parallel()
		run := nomad.startLookupRun(t, 1, nil)
		expires := nomad.lookupRunEnd(t, run).UTC().Format(time.RFC3339)
		active := fmt.Sprintf(`200 {"active":true,"run":{"id":"%s"},"scope":"anthropic-coding","expires_at":"%s"}`, run.runID, expires)
		if got := es.ask(es.client, run.identity, ""); got.text != active {
			t.Errorf("the run: %s, want %s", got.text, active)
		}
		if got := es.ask(es.client, run.identity, "2"); got.text != active || got.after < 2*time.Second || got.after > 7*time.Second {
			t.Errorf("the run, held back for 2 s: %s after %v, want %s", got.text, got.after, active)
		}
		otherAudience := nomad.startLookupRun(t, 2, func(j *lookupTestJob) { j.audience = "vault.io" })
		otherNamespace := nomad.startLookupRun(t, 3, func(j *lookupTestJob) { j.namespace = "default" })
		otherJob := nomad.startLookupRun(t, 4, func(j *lookupTestJob) { j.jobID = "backup" })
		otherAddon := nomad.startLookupRun(t, 5, func(j *lookupTestJob) { j.addon = "tools" })
		parts := strings.Split(run.identity, ".")
		for name, identity := range map[string]string{
			"Nomad's own identity of the run":  run.ownIdentity,
			"an identity for another audience": otherAudience.identity,
			"a job in another namespace":       otherNamespace.identity,
			"a job that is no run of ES":       otherJob.identity,
			"a run whose lane names another":   otherAddon.identity,
			"the claims of another run":        parts[0] + "." + strings.Split(otherAddon.identity, ".")[1] + "." + parts[2],
			// The last character of Nomad's signature has four bits to spare.
			"another spelling of the run's identity": run.identity[:len(run.identity)-1] + string(run.identity[len(run.identity)-1]+1),
			"text":                                   "made-up",
		} {
			if got := es.ask(es.client, identity, "15"); got.text != lookupTestInactive || got.after > 5*time.Second {
				t.Errorf("%s: %s after %v, want %s at once", name, got.text, got.after, lookupTestInactive)
			}
		}
		if got := es.ask(es.clientOf(t, stack, "service/tool-box"), otherAddon.identity, ""); !strings.HasPrefix(got.text, `200 {"active":true,`) {
			t.Errorf("the other add-on about its own run: %s", got.text)
		}
		if got := es.ask(es.clientOf(t, stack, "operator/local"), run.identity, ""); !strings.HasPrefix(got.text, "403 ") {
			t.Errorf("an operator asks: %s, want 403", got.text)
		}
	})

	// Each end of a run, while one question waits. The answer has to come
	// within 5 seconds of it, long before the wait is over.
	for number, tc := range []struct {
		name, script string
		limit        time.Duration
		end          func(t *testing.T, run lookupTestRun) (at time.Time)
		// stillRuns says that the container goes on after the answer.
		stillRuns bool
	}{
		{name: "ES cancels it", script: "sleep 600", end: func(t *testing.T, run lookupTestRun) time.Time {
			caller, err := callerauthtest.ConnectionCaller(callerauthtest.SPIFFEID("operator/local"))
			if err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			if _, err := es.service.Cancel(admission.WithAuthenticatedCaller(t.Context(), caller), run.runID); err != nil {
				t.Errorf("cancel: %v", err)
			}
			return at
		}, stillRuns: true},
		{name: "an operator stops the job in Nomad, and it takes no notice", script: `trap "" TERM; while :; do sleep 1; done`, end: func(t *testing.T, run lookupTestRun) time.Time {
			at := time.Now()
			stop(t, run)
			return at
		}, stillRuns: true},
		{name: "it crashes", script: "sleep 600", end: func(t *testing.T, run lookupTestRun) time.Time {
			docker(t, "kill", container(run))
			return time.Now()
		}},
		{name: "it is done", script: "sleep 8", end: func(t *testing.T, run lookupTestRun) time.Time {
			docker(t, "wait", container(run))
			return time.Now()
		}},
		{name: "its time is over, and it takes no notice", script: `trap "" TERM; while :; do sleep 1; done`, limit: 12 * time.Second, end: func(t *testing.T, run lookupTestRun) time.Time {
			at := nomad.lookupRunEnd(t, run)
			time.Sleep(time.Until(at))
			return at
		}, stillRuns: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := nomad.startLookupRun(t, 16+number, func(j *lookupTestJob) {
				j.script = tc.script
				if tc.limit > 0 {
					j.limit = tc.limit
				}
			})
			answer, began := make(chan lookupTestAnswer, 1), time.Now()
			go func() { answer <- es.ask(es.client, run.identity, "15") }()
			time.Sleep(time.Second)
			at := tc.end(t, run)
			got := <-answer
			if late := got.at.Sub(at); got.text != lookupTestInactive || late > 5*time.Second || got.at.Sub(began) < time.Second {
				t.Errorf("%s, %v after the end; want %s within 5 s, long before the wait is over", got.text, late, lookupTestInactive)
			} else {
				t.Logf("answered %v after the end", late.Round(time.Millisecond))
			}
			if running := docker(t, "ps", "-q", "--filter", "name="+container(run)) != ""; running != tc.stillRuns {
				t.Errorf("the container runs at the time of the answer: %v, want %v", running, tc.stillRuns)
			}
			if again := es.ask(es.client, run.identity, ""); again.text != lookupTestInactive {
				t.Errorf("asked again: %s, want %s", again.text, lookupTestInactive)
			}
		})
	}
}

// Whoever waits is told when ES can no longer tell, which is no word about the
// run: it goes on.
func TestAWaitingAddonIsToldWhenNomadOrESStops(t *testing.T) {
	var cfg esconfig.Config
	stack := startSubmitStackWithOptions(t, submitStackOptions{esConfig: &cfg})
	first := startLookupTestES(t, stack, cfg)
	run := stack.nomad.startLookupRun(t, 1, nil)
	waiting := func(es *lookupTestES) <-chan lookupTestAnswer {
		answer := make(chan lookupTestAnswer, 1)
		go func() { answer <- es.ask(es.client, run.identity, "15") }()
		time.Sleep(time.Second)
		return answer
	}
	expect := func(what string, got lookupTestAnswer, late time.Duration) {
		t.Helper()
		if !strings.HasPrefix(got.text, "503 ") || !strings.HasSuffix(got.text, lookupTestUnavailable) || late > 5*time.Second {
			t.Errorf("%s: %s after %v, want 503 within 5 s, long before the wait is over", what, got.text, late)
		} else {
			t.Logf("%s: answered after %v", what, late.Round(time.Millisecond))
		}
	}

	answer := waiting(first)
	at := time.Now()
	if err := first.server.Shutdown(t.Context()); err != nil {
		t.Errorf("ES stops: %v", err)
	}
	if took := time.Since(at); took > 8*time.Second {
		t.Errorf("ES took %v to stop while a question waited", took)
	}
	got := <-answer
	expect("ES stops", got, got.at.Sub(at))

	// The same for ES as its own program starts it. Nobody may ask it over HTTP
	// while it has no setting for add-ons.
	held := make(chan string, 1)
	go func() {
		answer, err := esapp.AdmissionService(stack.es).LookupRun(context.Background(), "mags", run.identity, 15*time.Second)
		held <- fmt.Sprint(answer.Active, " ", err)
	}()
	time.Sleep(time.Second)
	at = time.Now()
	if err := stack.es.Shutdown(t.Context()); err != nil {
		t.Errorf("ES's own program stops: %v", err)
	}
	stack.esRunning = false
	if text := <-held; !strings.Contains(text, "no longer says") || time.Since(at) > 5*time.Second {
		t.Errorf("ES's own program stops: %s after %v", text, time.Since(at))
	}

	second := startLookupTestES(t, stack, cfg)
	answer = waiting(second)
	at = time.Now()
	if err := stack.nomad.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	got = <-answer
	expect("Nomad dies", got, got.at.Sub(at))
	got = second.ask(second.client, run.identity, "15")
	expect("asked while Nomad is away", got, got.after)
	_ = exec.Command("docker", "rm", "-f", "task-"+run.allocationID).Run()
}
