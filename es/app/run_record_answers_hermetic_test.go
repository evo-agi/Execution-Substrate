package app_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// answersNomad stands in for a Nomad that knows several runs of ES. It keeps
// every request that it gets.
type answersNomad struct {
	mu       sync.Mutex
	state    string // "answers", "forgot every job", "answers 503", "breaks every connection", "answers about a job with nothing" or "cuts its answer about a job"
	register string // "accepts", "loses its answer" or "refuses with 503"
	jobs     map[string]answersNomadJob
	last     string // the job of the last registration, whatever became of it
	requests []string
}

type answersNomadJob struct {
	status, allocations string
	meta                map[string]string
}

const (
	answersRunningTask  = `[{"ID":"alloc-running","ClientStatus":"running","ModifyIndex":20,"TaskStates":{"task":{"State":"running","Events":[{"Type":"Started"}]}}}]`
	answersFinishedTask = `[{"ID":"alloc-success","ClientStatus":"complete","ModifyIndex":25,"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Started"},{"Type":"Terminated","ExitCode":0}]}}}]`
)

func (n *answersNomad) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.requests = append(n.requests, r.Method+" "+r.URL.Path)
	if r.Method == http.MethodPost && r.URL.Path == "/v1/jobs" {
		n.registerJob(w, r)
		return
	}
	switch n.state {
	case "answers 503":
		http.Error(w, "no cluster leader", http.StatusServiceUnavailable)
		return
	case "breaks every connection":
		panic(http.ErrAbortHandler)
	}
	jobID, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/job/"), "/")
	job, known := n.jobs[jobID]
	if n.state == "forgot every job" {
		known = false
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/client/fs/logs/alloc-success":
		_, _ = w.Write([]byte(hermeticRunLog))
	case !known:
		http.Error(w, "job not found", http.StatusNotFound)
	case r.Method == http.MethodGet && rest == "allocations":
		_, _ = w.Write([]byte(job.allocations))
	case r.Method == http.MethodGet && n.state == "answers about a job with nothing":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && n.state == "cuts its answer about a job":
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte(`{"ID":`))
		panic(http.ErrAbortHandler)
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"ID": jobID, "Status": job.status, "ModifyIndex": 10, "Meta": job.meta})
	default:
		http.Error(w, "this stand-in stops no job", http.StatusInternalServerError)
	}
}

func (n *answersNomad) registerJob(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Job struct {
			ID   string
			Meta map[string]string
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Job.ID == "" {
		http.Error(w, "no job", http.StatusBadRequest)
		return
	}
	n.last = body.Job.ID
	if n.register == "refuses with 503" {
		http.Error(w, "no cluster leader", http.StatusServiceUnavailable)
		return
	}
	n.jobs[body.Job.ID] = answersNomadJob{status: "running", allocations: answersRunningTask, meta: body.Job.Meta}
	if n.register == "loses its answer" {
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write([]byte(`{"EvalID":"eval-answers"}`))
}

func (n *answersNomad) set(state string, register string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.state, n.register = state, register
}

func (n *answersNomad) lastJob() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.last
}

func (n *answersNomad) finish(jobID string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.jobs[jobID] = answersNomadJob{status: "dead", allocations: answersFinishedTask, meta: n.jobs[jobID].meta}
}

func (n *answersNomad) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	taken := n.requests
	n.requests = nil
	return taken
}

// Over ES's real routes, with its real database: a caller that did not submit
// a run gets the answer that it gets for a run ID that names no run. That
// holds for every route, for a run that works, one whose result ES keeps and
// two whose handoff to Nomad ES could not confirm, and whatever state Nomad
// and the folder of the kept results are in. Status, headers and body are the
// same byte for byte, and so are the requests that ES sends Nomad, but for the
// run ID in them, which is never the one of the other caller's run.
func TestRunRecordHermeticAnotherCallerGetsTheAnswerForAnUnknownRun(t *testing.T) {
	nomad := &answersNomad{state: "answers", register: "accepts", jobs: map[string]answersNomadJob{}}
	stack := startResolvedPlanCustodyHermeticStack(t, nomad)

	submit := func(register string, wantStatus int) string {
		t.Helper()
		nomad.set("answers", register)
		response := submitExecutionRequest(t, stack, buildSubmitRequestBody(t, stack))
		body := mustReadBody(t, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != wantStatus {
			t.Fatalf("submit while Nomad %s: status=%d body=%s, want %d", register, response.StatusCode, body, wantStatus)
		}
		runID, named := strings.CutPrefix(nomad.lastJob(), "exec-")
		if !named {
			t.Fatalf("Nomad got the job %q, want the job of a run", nomad.lastJob())
		}
		return runID
	}
	runs := []struct{ name, id string }{
		{"a run that works", submit("accepts", http.StatusAccepted)},
		{"a run whose result ES keeps", submit("accepts", http.StatusAccepted)},
		{"a run that Nomad took without an answer", submit("loses its answer", http.StatusServiceUnavailable)},
		{"a run that Nomad refused with 503", submit("refuses with 503", http.StatusServiceUnavailable)},
	}
	working, kept := runs[0].id, runs[1].id
	nomad.finish("exec-" + kept)
	leaveHermeticResult(t, stack, kept)

	const (
		unknown = "run-0000000000000000"
		other   = "operator/local/other"
	)
	runIDInRequest := regexp.MustCompile(`run-[0-9a-f]{16}`)
	type answer struct {
		Status int
		Header http.Header
		Body   string
		Nomad  []string
	}
	ask := func(method string, runID string, suffix string, caller string) answer {
		t.Helper()
		nomad.take()
		response := doJSONRequest(t, stack.es.Addr(), method, "/v1/executions/"+runID+suffix,
			stack.fixture.clientTLSConfigForServer(t, stack.fixture.esServerName, caller, false), nil)
		defer response.Body.Close()
		got := answer{Status: response.StatusCode, Header: response.Header.Clone(), Body: strings.ReplaceAll(string(mustReadBody(t, response.Body)), runID, "<run>")}
		got.Header.Del("Date")
		for _, request := range nomad.take() {
			if caller == other && runID != unknown && strings.Contains(request, runID) {
				t.Errorf("for another caller ES asked Nomad about the run: %s", request)
			}
			got.Nomad = append(got.Nomad, runIDInRequest.ReplaceAllString(request, "<run>"))
		}
		return got
	}
	first := ask(http.MethodGet, kept, "/result", "operator/local")
	if first.Status != http.StatusOK {
		t.Fatalf("the submitter's result: %+v", first)
	}

	routes := []struct{ name, method, suffix string }{
		{"status", http.MethodGet, "/status"},
		{"logs", http.MethodGet, "/logs"},
		{"result", http.MethodGet, "/result"},
		{"cancel", http.MethodPost, ":cancel"},
	}
	resultsRoot := filepath.Join(stack.rootDir, "es-results")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	putAFileInItsPlace := func() {
		must(os.Rename(resultsRoot, resultsRoot+".away"))
		must(os.WriteFile(resultsRoot, nil, 0o600))
	}
	putItBack := func() {
		must(os.Remove(resultsRoot))
		must(os.Rename(resultsRoot+".away", resultsRoot))
	}
	// What another caller gets for each route. The first six steps change only
	// what Nomad says, the next one spoils the folder of the kept results, and
	// the last one ends Nomad.
	for _, world := range []struct {
		name  string
		enter func()
		leave func()
		want  map[string]int
	}{
		{"Nomad answers", func() {}, func() {}, map[string]int{"status": 404, "logs": 404, "result": 404, "cancel": 404}},
		{"Nomad forgot every job", func() { nomad.set("forgot every job", "") }, func() {}, map[string]int{"status": 404, "logs": 404, "result": 404, "cancel": 404}},
		{"Nomad answers 503", func() { nomad.set("answers 503", "") }, func() {}, map[string]int{"status": 503, "logs": 503, "result": 503, "cancel": 503}},
		{"Nomad breaks every connection", func() { nomad.set("breaks every connection", "") }, func() {}, map[string]int{"status": 503, "logs": 503, "result": 503, "cancel": 503}},
		{"Nomad answers about a job with nothing", func() { nomad.set("answers about a job with nothing", "") }, func() {}, map[string]int{"status": 404, "logs": 404, "result": 404, "cancel": 404}},
		{"Nomad cuts its answer about a job", func() { nomad.set("cuts its answer about a job", "") }, func() {}, map[string]int{"status": 404, "logs": 404, "result": 404, "cancel": 404}},
		{"a file stands where the kept results belong", func() { nomad.set("answers", ""); putAFileInItsPlace() }, putItBack,
			map[string]int{"status": 404, "logs": 404, "result": 409, "cancel": 404}},
		{"Nomad is down", func() { stack.nomadServer.Close() }, func() {}, map[string]int{"status": 503, "logs": 503, "result": 503, "cancel": 503}},
	} {
		t.Run(world.name, func(t *testing.T) {
			world.enter()
			defer world.leave()
			for _, route := range routes {
				want := ask(route.method, unknown, route.suffix, other)
				if want.Status != world.want[route.name] {
					t.Errorf("%s of an unknown run: %+v, want status %d", route.name, want, world.want[route.name])
				}
				for _, run := range runs {
					if got := ask(route.method, run.id, route.suffix, other); !reflect.DeepEqual(got, want) {
						t.Errorf("%s of %s, for another caller:\n got %+v\nwant %+v", route.name, run.name, got, want)
					}
				}
			}
			if world.name == "a file stands where the kept results belong" {
				return
			}
			// The submitter's kept result needs no Nomad, so the answers above are
			// not the same only because ES can answer nobody.
			if got := ask(http.MethodGet, kept, "/result", "operator/local"); got.Status != http.StatusOK || got.Body != first.Body || len(got.Nomad) != 0 {
				t.Errorf("the submitter's kept result: status %d, Nomad got %q", got.Status, got.Nomad)
			}
			if world.name != "Nomad answers" {
				return
			}
			if got := ask(http.MethodGet, working, "/status", "operator/local"); got.Status != http.StatusOK || !strings.Contains(got.Body, `"status":"running"`) || !slices.Contains(got.Nomad, "GET /v1/job/exec-<run>") {
				t.Errorf("the submitter's status of the run that works: %+v", got)
			}
		})
	}
}
