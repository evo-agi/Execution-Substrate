package admission

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/es/internal/runidentity"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	lookupRunID      = "run-0123456789abcdef"
	lookupAllocation = "7a1f3c52-6d0e-4b8a-9c57-2e1d0f4b6a93"
	otherLookupRuns  = "run-ffffffff" // with what the IDs of the others begin
)

var lookupKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

// lookupNomad stands in for a Nomad that holds one run of ES. Its answers have
// the fields that Nomad 2.1.1 answers with. A test changes them through set.
type lookupNomad struct {
	mu         sync.Mutex
	index      uint64
	changed    chan struct{}
	job        map[string]any
	allocation map[string]any
	// others is how many runs there are beside it, which all go on
	// (otherLookupRun).
	others int
	// fail holds the status that a path answers with instead, and hang the
	// paths that do not answer.
	fail map[string]int
	hang map[string]bool
	// asked counts the questions by path, and filters holds what the list was
	// asked with.
	asked   map[string]int
	queries []string
	// protocol is what the stand-in speaks: "h2" like Nomad, or "http/1.1".
	// open counts the connections to it, and mostOpen the most at a time.
	protocol       string
	open, mostOpen int
	// elsewhere is where its redirects lead.
	elsewhere string
}

func newLookupNomad() *lookupNomad {
	return &lookupNomad{
		protocol: "h2", index: 40, changed: make(chan struct{}), fail: map[string]int{}, hang: map[string]bool{}, asked: map[string]int{},
		job: map[string]any{
			"ID": "exec-" + lookupRunID, "Status": "running", "Stop": false, "ModifyIndex": 31,
			"Meta":       map[string]string{"run_id": lookupRunID, runSubmitterMetaKey: "spiffe://execution.internal/operator/local", "execution_substrate.addon": "mags", "execution_substrate.addon_scope": "anthropic-coding"},
			"TaskGroups": []map[string]any{{"Name": "execution", "MaxRunDuration": int64(time.Hour)}},
		},
		allocation: map[string]any{
			"ID": lookupAllocation, "JobID": "exec-" + lookupRunID, "DesiredStatus": "run", "ClientStatus": "running",
			"CreateIndex": 33, "CreateTime": time.Now().UnixNano(), "TaskStates": map[string]any{"task": map[string]any{"State": "running"}},
		},
	}
}

func (n *lookupNomad) set(edit func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.index++
	edit()
	close(n.changed)
	n.changed = make(chan struct{})
}

func (n *lookupNomad) connection(_ net.Conn, state http.ConnState) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch state {
	case http.StateNew:
		n.open++
		n.mostOpen = max(n.mostOpen, n.open)
	case http.StateClosed, http.StateHijacked:
		n.open--
	}
}

func (n *lookupNomad) count(path string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.asked[path]
}

func (n *lookupNomad) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	path, query := r.URL.Path, r.URL.Query()
	n.asked[path]++
	n.queries = append(n.queries, path+"?"+r.URL.RawQuery)
	if after, _ := strconv.ParseUint(query.Get("index"), 10, 64); after > 0 {
		limit, _ := time.ParseDuration(query.Get("wait"))
		for expired := time.After(limit); n.index <= after && n.fail[path] == 0; {
			changed := n.changed
			n.mu.Unlock()
			select {
			case <-changed:
				n.mu.Lock()
				continue
			case <-expired:
			case <-r.Context().Done():
			}
			n.mu.Lock()
			break
		}
	}
	if n.hang[path] {
		n.mu.Unlock()
		<-r.Context().Done()
		n.mu.Lock()
		return
	}
	if status := n.fail[path]; status != 0 {
		if n.elsewhere != "" {
			w.Header().Set("Location", n.elsewhere)
		}
		http.Error(w, "stand-in", status)
		return
	}
	w.Header().Set("X-Nomad-Index", strconv.FormatUint(n.index, 10))
	var answer any
	job, allocation := n.job, n.allocation
	if runID, _, _ := strings.Cut(strings.TrimPrefix(path, "/v1/job/exec-"), "/"); strings.HasPrefix(runID, otherLookupRuns) {
		path = strings.Replace(path, runID, lookupRunID, 1)
		job, allocation = maps.Clone(n.job), maps.Clone(n.allocation)
		job["Meta"] = map[string]string{"run_id": runID, "execution_substrate.addon": "mags", "execution_substrate.addon_scope": "anthropic-coding"}
		allocation["ID"], allocation["ClientStatus"] = "allocation-of-"+runID, "running"
	}
	switch path {
	case "/.well-known/jwks.json":
		answer = map[string]any{"keys": []any{jose.JSONWebKey{KeyID: "nomad", Algorithm: "RS256", Use: "sig", Key: &lookupKey().PublicKey}}}
	case "/v1/job/exec-" + lookupRunID:
		if answer = job; r.Method == http.MethodDelete {
			answer = map[string]any{"EvalID": "stop"}
		}
	case "/v1/job/exec-" + lookupRunID + "/allocations":
		answer = []any{map[string]any{"ID": "another", "DesiredStatus": "stop", "ClientStatus": "complete"}, allocation}
	case "/v1/allocations":
		// Nomad applies the filter to its own record, and leaves the states of
		// the tasks out of the answer.
		if query.Get("filter") != `DesiredStatus == "run" and (ClientStatus == "pending" or ClientStatus == "running") and ("task" not in TaskStates or TaskStates.task.State != "dead")` || query.Get("task_states") != "false" {
			http.Error(w, "stand-in: "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		listed := []any{}
		states, _ := n.allocation["TaskStates"].(map[string]any)
		task, _ := states["task"].(map[string]any)
		if n.allocation["DesiredStatus"] == "run" && (n.allocation["ClientStatus"] == "pending" || n.allocation["ClientStatus"] == "running") && task["State"] != "dead" {
			listed = append(listed, map[string]any{"ID": lookupAllocation})
		}
		for i := range n.others {
			_, allocation := otherLookupRun(i)
			listed = append(listed, map[string]any{"ID": allocation, "the rest of the record": strings.Repeat("x", 900)})
		}
		answer = listed
	default:
		http.Error(w, "stand-in: "+path, http.StatusNotFound)
		return
	}
	// ES stops reading an answer that is too long, and must not hold up the
	// stand-in with that.
	document, _ := json.Marshal(answer)
	n.mu.Unlock()
	_, _ = w.Write(document)
	n.mu.Lock()
}

// otherLookupRun names the run with this number beside the one of every test.
func otherLookupRun(number int) (runID, allocationID string) {
	runID = fmt.Sprintf("%s%08x", otherLookupRuns, number)
	return runID, "allocation-of-" + runID
}

// lookupService returns a Service whose Nomad is n, reached with ES's own TLS
// checks. timeoutSeconds is how long ES waits for an answer.
func lookupService(t *testing.T, n *lookupNomad, timeoutSeconds int) *Service {
	t.Helper()
	pki := newTestNomadPKI(t)
	certificate, pin := pki.serverCert(t, testNomadServerCertOptions{})
	server := httptest.NewUnstartedServer(nomadAccessControlTestHandler(t, n))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{n.protocol}}
	server.EnableHTTP2 = n.protocol == "h2"
	server.Config.ConnState = n.connection
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg := testNomadTLSConfigFor(server, pki, pin)
	cfg.TimeoutSeconds = timeoutSeconds
	client := newTLSTestNomadClient(t, cfg)
	lookups, err := newRunLookups(cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{cfg: minimalLifecycleConfig(t), nomadClient: client, lookups: lookups}
	t.Cleanup(service.StopRunLookups)
	return service
}

func lookupIdentity(t *testing.T, edit map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"aud": runidentity.Audience, "nomad_namespace": nomadSubmitNamespace, "nomad_job_id": "exec-" + lookupRunID,
		"nomad_allocation_id": lookupAllocation, "nomad_task": nomadTaskName,
	}
	maps.Copy(claims, edit)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: lookupKey()}, (&jose.SignerOptions{}).WithHeader("kid", "nomad"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestAnActiveRunGetsItsFactsAndEveryOtherOneIsNotActive(t *testing.T) {
	meta := func(key, value string) func(*lookupNomad) {
		return func(n *lookupNomad) { n.job["Meta"].(map[string]string)[key] = value }
	}
	allocation := func(field string, value any) func(*lookupNomad) {
		return func(n *lookupNomad) { n.allocation[field] = value }
	}
	job := func(field string, value any) func(*lookupNomad) {
		return func(n *lookupNomad) { n.job[field] = value }
	}
	started := func(ago, limit time.Duration) func(*lookupNomad) {
		return func(n *lookupNomad) {
			n.allocation["CreateTime"] = time.Now().Add(-ago).UnixNano()
			n.job["TaskGroups"] = []map[string]any{{"MaxRunDuration": int64(limit)}}
		}
	}
	for _, tc := range []struct {
		name     string
		change   func(*lookupNomad)
		addon    string
		identity map[string]any
		active   bool
	}{
		{name: "a run that runs", change: func(*lookupNomad) {}, active: true},
		{name: "a run that is about to start", change: allocation("ClientStatus", "pending"), active: true},
		{name: "no state of the task yet", change: allocation("TaskStates", nil), active: true},
		{name: "ten seconds before its end", change: started(time.Hour, time.Hour+10*time.Second), active: true},

		{name: "asked by another add-on", change: func(*lookupNomad) {}, addon: "other"},
		{name: "a lane without an add-on", change: func(n *lookupNomad) { delete(n.job["Meta"].(map[string]string), runAddonMetaKey) }},
		{name: "no scope", change: meta(runAddonScopeMetaKey, "")},
		{name: "a job that says it is another run", change: meta("run_id", "run-ffffffffffffffff")},
		{name: "a job that is no run of ES", change: func(*lookupNomad) {}, identity: map[string]any{"nomad_job_id": "backup"}},
		{name: "a run ID without the job's prefix", change: func(*lookupNomad) {}, identity: map[string]any{"nomad_job_id": lookupRunID}},
		{name: "a job name with a path in it", change: func(*lookupNomad) {}, identity: map[string]any{"nomad_job_id": "exec-" + lookupRunID + "/../exec-" + lookupRunID}},
		{name: "a run that Nomad does not know", change: func(*lookupNomad) {}, identity: map[string]any{"nomad_job_id": "exec-run-ffffffffffffffff"}},
		{name: "an allocation that the run does not have", change: func(*lookupNomad) {}, identity: map[string]any{"nomad_allocation_id": "b"}},
		{name: "another allocation of the run, which has ended", change: func(*lookupNomad) {}, identity: map[string]any{"nomad_allocation_id": "another"}},

		{name: "ES has asked Nomad to stop it", change: job("Stop", true)},
		{name: "its job is dead", change: job("Status", "dead")},
		{name: "Nomad stops it", change: allocation("DesiredStatus", "stop")},
		{name: "Nomad moved it", change: allocation("DesiredStatus", "evict")},
		{name: "it has ended", change: allocation("ClientStatus", "complete")},
		{name: "it has failed", change: allocation("ClientStatus", "failed")},
		{name: "Nomad lost its node", change: allocation("ClientStatus", "lost")},
		{name: "Nomad does not know how it is", change: allocation("ClientStatus", "unknown")},
		{name: "its task has ended", change: allocation("TaskStates", map[string]any{"task": map[string]any{"State": "dead"}})},
		{name: "its time is over", change: started(time.Hour, time.Hour)},
		{name: "it has no time limit", change: job("TaskGroups", []map[string]any{{"Name": "execution"}})},
		{name: "it has no time limit, and Nomad's clock is ahead", change: started(-time.Hour, 0)},
		{name: "a negative time limit", change: job("TaskGroups", []map[string]any{{"MaxRunDuration": -1}})},
		{name: "it says nothing about its limit", change: job("TaskGroups", nil)},
		{name: "a job of two groups", change: job("TaskGroups", []map[string]any{{"MaxRunDuration": int64(time.Hour)}, {"MaxRunDuration": int64(time.Minute)}})},
		{name: "Nomad does not say when it began", change: allocation("CreateTime", 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nomad := newLookupNomad()
			tc.change(nomad)
			addon := "mags"
			if tc.addon != "" {
				addon = tc.addon
			}
			// A question that may be held back gets every answer but "active"
			// at once.
			held := 15 * time.Second
			if tc.active {
				held = time.Second
			}
			for _, wait := range []time.Duration{0, held} {
				began, asked := time.Now(), nomad.count("/v1/job/exec-"+lookupRunID)
				got, err := lookupService(t, nomad, 2).LookupRun(t.Context(), addon, lookupIdentity(t, tc.identity), wait)
				if err != nil {
					t.Fatalf("with a wait of %v: %v", wait, err)
				}
				if took := time.Since(began); !tc.active && took > 5*time.Second || tc.active && took < wait {
					t.Errorf("with a wait of %v the answer came after %v", wait, took)
				}
				// Only an answer that was held back is asked for again.
				most := 1
				if tc.active && wait > 0 {
					most = 2
				}
				if asked = nomad.count("/v1/job/exec-"+lookupRunID) - asked; asked > most {
					t.Errorf("with a wait of %v ES asked Nomad %d times for the job, want at most %d", wait, asked, most)
				}
				if !tc.active {
					if got != (RunLookup{}) {
						t.Errorf("with a wait of %v: %+v, want a run that is not active", wait, got)
					}
					continue
				}
				began = time.Unix(0, nomad.allocation["CreateTime"].(int64))
				limit := time.Duration(nomad.job["TaskGroups"].([]map[string]any)[0]["MaxRunDuration"].(int64))
				want := RunLookup{Active: true, RunID: lookupRunID, Scope: "anthropic-coding", ExpiresAt: began.Add(limit).UTC().Truncate(time.Second)}
				if got != want {
					t.Errorf("with a wait of %v: %+v, want %+v", wait, got, want)
				}
			}
		})
	}
}

// heldAnswer is an answer to a question with a wait, and when it came.
type heldAnswer struct {
	run   RunLookup
	err   *Error
	after time.Duration
}

func hold(ctx context.Context, service *Service, identity string, wait time.Duration) <-chan heldAnswer {
	answer, began := make(chan heldAnswer, 1), time.Now()
	go func() {
		run, err := service.LookupRun(ctx, "mags", identity, wait)
		answer <- heldAnswer{run, err, time.Since(began)}
	}()
	return answer
}

func within(t *testing.T, what string, answer <-chan heldAnswer, limit time.Duration) heldAnswer {
	t.Helper()
	select {
	case got := <-answer:
		return got
	case <-time.After(limit):
		t.Fatalf("%s: no answer within %v", what, limit)
		return heldAnswer{}
	}
}

// waitForTheWatch waits until Nomad has the question that it holds back.
func waitForTheWatch(t *testing.T, nomad *lookupNomad) {
	t.Helper()
	for range 200 {
		if nomad.count("/v1/allocations") >= 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("ES does not watch Nomad")
}

func TestAHeldAnswerComesAsSoonAsTheRunMayNotGoOn(t *testing.T) {
	t.Parallel()
	end := func(field string, value any) func(*lookupNomad, *Service) {
		return func(n *lookupNomad, _ *Service) { n.set(func() { n.allocation[field] = value }) }
	}
	for _, tc := range []struct {
		name    string
		happens func(*lookupNomad, *Service)
		code    string
	}{
		{name: "Nomad stops it, and it still runs", happens: end("DesiredStatus", "stop")},
		{name: "it ends", happens: end("ClientStatus", "complete")},
		{name: "it fails", happens: end("ClientStatus", "failed")},
		{name: "Nomad loses its node", happens: end("ClientStatus", "lost")},
		{name: "its task ends before Nomad says so of the allocation", happens: end("TaskStates", map[string]any{"task": map[string]any{"State": "dead"}})},
		{name: "ES cancels it, and Nomad has yet to act on it", happens: func(n *lookupNomad, s *Service) {
			if _, err := s.Cancel(testCallerContext(), lookupRunID); err != nil {
				t.Errorf("cancel: %v", err)
			}
		}},
		{name: "Nomad answers with an error", happens: func(n *lookupNomad, _ *Service) {
			n.set(func() { n.fail["/v1/allocations"] = http.StatusInternalServerError })
		}, code: codeExecutionRuntimeUnavailable},
		{name: "Nomad no longer lets ES ask", happens: func(n *lookupNomad, _ *Service) {
			n.set(func() { n.fail["/v1/allocations"] = http.StatusForbidden })
		}, code: codeExecutionRuntimeUnavailable},
		{name: "more runs than ES reads", happens: func(n *lookupNomad, _ *Service) { n.set(func() { n.others = 5000 }) }, code: codeExecutionRuntimeUnavailable},
		{name: "ES is about to stop", happens: func(_ *lookupNomad, s *Service) { s.StopRunLookups() }, code: codeExecutionRuntimeUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nomad := newLookupNomad()
			nomad.job["Meta"].(map[string]string)[runSubmitterMetaKey] = testGrantCaller
			service := lookupService(t, nomad, 2)
			answer := hold(t.Context(), service, lookupIdentity(t, nil), 15*time.Second)
			waitForTheWatch(t, nomad)
			// Something that changes nothing for this run.
			nomad.set(func() {})
			time.Sleep(200 * time.Millisecond)
			select {
			case got := <-answer:
				t.Fatalf("the run goes on, but: %+v, %v", got.run, got.err)
			default:
			}
			happened := time.Now()
			tc.happens(nomad, service)
			got := within(t, tc.name, answer, 5*time.Second)
			if got.run != (RunLookup{}) || (got.err == nil) != (tc.code == "") || got.err != nil && (got.err.Code != tc.code || got.err.Status != http.StatusServiceUnavailable) {
				t.Errorf("%+v, %+v; want code %q and a run that is not active", got.run, got.err, tc.code)
			}
			t.Logf("answered %v after it", time.Since(happened).Round(time.Millisecond))
		})
	}
}

func TestAHeldAnswerEndsWithTheRunsOwnTime(t *testing.T) {
	t.Parallel()
	nomad := newLookupNomad()
	nomad.job["TaskGroups"] = []map[string]any{{"MaxRunDuration": int64(3 * time.Second)}}
	end := time.Unix(0, nomad.allocation["CreateTime"].(int64)).Add(3 * time.Second).Truncate(time.Second)
	got := within(t, "at its end", hold(t.Context(), lookupService(t, nomad, 2), lookupIdentity(t, nil), 15*time.Second), 12*time.Second)
	if late := time.Since(end); got.err != nil || got.run.Active || late < 0 || late > 5*time.Second {
		t.Errorf("%+v, %v, %v after the end of its time; want a run that is not active, at once", got.run, got.err, late)
	}
}

// The watch does not notice that Nomad has fallen silent, so the answer at the
// end of the wait comes from a new question.
func TestAHeldAnswerIsNoGuessWhenNomadFallsSilent(t *testing.T) {
	t.Parallel()
	nomad := newLookupNomad()
	answer := hold(t.Context(), lookupService(t, nomad, 2), lookupIdentity(t, nil), 2*time.Second)
	waitForTheWatch(t, nomad)
	nomad.mu.Lock()
	nomad.hang["/v1/job/exec-"+lookupRunID] = true
	nomad.mu.Unlock()
	got := within(t, "Nomad is silent", answer, 12*time.Second)
	if got.err == nil || got.err.Code != codeExecutionRuntimeUnavailable || got.run.Active || got.after < 4*time.Second || got.after > 8*time.Second {
		t.Errorf("%+v, %v after %v; want no answer after the wait of 2 s and the time limit of 2 s", got.run, got.err, got.after)
	}
}

func TestNoAnswerFromNomadIsNoAnswerAboutTheRun(t *testing.T) {
	t.Parallel()
	job, keys := "/v1/job/exec-"+lookupRunID, "/.well-known/jwks.json"
	for _, path := range []string{keys, job, job + "/allocations"} {
		for name, change := range map[string]func(*lookupNomad){
			"an error":     func(n *lookupNomad) { n.fail[path] = http.StatusInternalServerError },
			"a refusal":    func(n *lookupNomad) { n.fail[path] = http.StatusForbidden },
			"a redirect":   func(n *lookupNomad) { n.fail[path] = http.StatusTemporaryRedirect },
			"too many":     func(n *lookupNomad) { n.fail[path] = http.StatusTooManyRequests },
			"silence":      func(n *lookupNomad) { n.hang[path] = true },
			"no key there": func(n *lookupNomad) { n.fail[keys] = http.StatusNotFound },
		} {
			t.Run(path+" "+name, func(t *testing.T) {
				t.Parallel()
				nomad := newLookupNomad()
				change(nomad)
				for _, wait := range []time.Duration{0, 15 * time.Second} {
					got := within(t, name, hold(t.Context(), lookupService(t, nomad, 1), lookupIdentity(t, nil), wait), 10*time.Second)
					if got.err == nil || got.err.Status != http.StatusServiceUnavailable || got.err.Code != codeExecutionRuntimeUnavailable || got.run != (RunLookup{}) {
						t.Errorf("with a wait of %v: %+v, %+v; want 503 %s", wait, got.run, got.err, codeExecutionRuntimeUnavailable)
					}
				}
			})
		}
	}
	// ES that is not set up to run anything holds no runs.
	if _, err := new(Service).LookupRun(t.Context(), "mags", "x", 0); err == nil || err.Code != codeExecutionRuntimeUnavailable {
		t.Errorf("without a Nomad: %v", err)
	}
	new(Service).StopRunLookups()
}

// Without the number of its state, Nomad cannot be asked for what changes after
// it, and ES would ask again and again without a pause.
func TestAHeldAnswerNeedsTheNumberOfNomadsState(t *testing.T) {
	t.Parallel()
	nomad := newLookupNomad()
	nomad.index = 0
	got := within(t, "an answer without its number", hold(t.Context(), lookupService(t, nomad, 2), lookupIdentity(t, nil), 15*time.Second), 10*time.Second)
	if got.err == nil || got.err.Code != codeExecutionRuntimeUnavailable {
		t.Errorf("%+v, %v; want no answer", got.run, got.err)
	}
	if asked := nomad.count("/v1/allocations"); asked != 1 {
		t.Errorf("ES asked Nomad %d times which runs go on", asked)
	}
}

// A redirect could lead ES's Nomad token to anybody.
func TestALookupFollowsNoRedirect(t *testing.T) {
	t.Parallel()
	followed := make(chan string, 10)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { followed <- r.URL.Path }))
	t.Cleanup(elsewhere.Close)
	job := "/v1/job/exec-" + lookupRunID
	for _, path := range []string{"/.well-known/jwks.json", job, job + "/allocations"} {
		nomad := newLookupNomad()
		nomad.fail[path], nomad.elsewhere = http.StatusTemporaryRedirect, elsewhere.URL+"/followed"
		if got, err := lookupService(t, nomad, 2).LookupRun(t.Context(), "mags", lookupIdentity(t, nil), 0); err == nil || err.Code != codeExecutionRuntimeUnavailable {
			t.Errorf("%s: %+v, %v; want no answer", path, got, err)
		}
	}
	if len(followed) > 0 {
		t.Errorf("ES followed a redirect to %s", <-followed)
	}
}

// A made-up identity is refused before Nomad is asked about any run.
func TestAMadeUpIdentityAsksNothingAboutARun(t *testing.T) {
	nomad := newLookupNomad()
	service := lookupService(t, nomad, 2)
	good := lookupIdentity(t, nil)
	for _, value := range []string{"made-up", good[:len(good)-6] + "AAAAAA", lookupIdentity(t, map[string]any{"aud": "vault.io"}), lookupIdentity(t, map[string]any{"nomad_job_id": "backup"})} {
		if run, err := service.LookupRun(t.Context(), "mags", value, 15*time.Second); err != nil || run != (RunLookup{}) {
			t.Errorf("%+v, %v; want a run that is not active", run, err)
		}
	}
	for path, asked := range nomad.asked {
		if path != "/.well-known/jwks.json" {
			t.Errorf("%s was asked %d times", path, asked)
		}
	}
}

// However many questions wait, Nomad has one of them, and ES keeps its other
// connections to Nomad free: Nomad serves one address at most 100 at a time.
func TestManyQuestionsAreOneQuestionToNomadOnFewConnections(t *testing.T) {
	for _, protocol := range []string{"h2", "http/1.1"} {
		t.Run(protocol, func(t *testing.T) {
			nomad := newLookupNomad()
			nomad.protocol = protocol
			service := lookupService(t, nomad, 5)
			identity := lookupIdentity(t, nil)
			answers := make([]<-chan heldAnswer, 256)
			for i := range answers {
				answers[i] = hold(t.Context(), service, identity, 15*time.Second)
			}
			waitForTheWatch(t, nomad)
			for nomad.count("/v1/job/exec-"+lookupRunID+"/allocations") < len(answers) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(200 * time.Millisecond)
			if asked := nomad.count("/v1/allocations"); asked != 2 {
				t.Errorf("Nomad was asked %d times which runs go on, want 2", asked)
			}
			nomad.set(func() { nomad.allocation["ClientStatus"] = "complete" })
			for _, answer := range answers {
				if got := within(t, "the run has ended", answer, 5*time.Second); got.err != nil || got.run.Active {
					t.Fatalf("%+v, %v", got.run, got.err)
				}
			}
			nomad.mu.Lock()
			defer nomad.mu.Unlock()
			// A connection that ES has closed counts here until the stand-in
			// notices, and ES may have opened the next one by then.
			if nomad.mostOpen > 2*lookupConnections {
				t.Errorf("ES had %d connections to Nomad, want about %d at most", nomad.mostOpen, lookupConnections)
			}
			if keys := nomad.asked["/.well-known/jwks.json"]; keys > 3 {
				t.Errorf("ES asked for the keys %d times", keys)
			}
			for _, query := range nomad.queries {
				if strings.Contains(query, identity) || strings.Contains(query, url.QueryEscape(identity)) {
					t.Error("an address holds the identity")
				}
			}
			watched := slices.IndexFunc(nomad.queries, func(q string) bool { return strings.HasPrefix(q, "/v1/allocations?") && strings.Contains(q, "index=") })
			sent, _ := url.ParseQuery(strings.TrimPrefix(nomad.queries[watched], "/v1/allocations?"))
			want := url.Values{"namespace": {nomadSubmitNamespace}, "filter": {runningAllocations}, "task_states": {"false"}, "index": {"40"}, "wait": {"30s"}}
			if fmt.Sprint(sent) != fmt.Sprint(want) {
				t.Errorf("the watch asks with %v, want %v", sent, want)
			}
		})
	}
}

// An add-on can wait for 256 runs at the same time. Beside them others run that
// it does not ask about, and Nomad lists them all in one answer.
func TestAnAddonWaitsFor256RunsAtTheSameTime(t *testing.T) {
	t.Parallel()
	const waiting, wait = 256, 8 * time.Second
	nomad := newLookupNomad()
	nomad.others = 1000
	service := lookupService(t, nomad, 5)
	began := time.Now()
	answers := []<-chan heldAnswer{hold(t.Context(), service, lookupIdentity(t, nil), wait)}
	for i := range waiting - 1 {
		runID, allocation := otherLookupRun(i)
		answers = append(answers, hold(t.Context(), service, lookupIdentity(t, map[string]any{"nomad_job_id": "exec-" + runID, "nomad_allocation_id": allocation}), wait))
	}
	for read := 0; read < waiting; time.Sleep(50 * time.Millisecond) {
		read = 0
		nomad.mu.Lock()
		for path := range nomad.asked {
			if strings.HasPrefix(path, "/v1/job/") && strings.HasSuffix(path, "/allocations") {
				read++
			}
		}
		nomad.mu.Unlock()
		if time.Since(began) > wait/2 {
			t.Fatalf("only %d of %d runs were looked up", read, waiting)
		}
	}
	waitForTheWatch(t, nomad)
	time.Sleep(200 * time.Millisecond)
	for i, answer := range answers {
		if len(answer) > 0 {
			got := <-answer
			t.Fatalf("question %d does not wait: %+v, %v", i, got.run, got.err)
		}
	}
	ended := time.Now()
	nomad.set(func() { nomad.allocation["ClientStatus"] = "complete" })
	if got := within(t, "the run that has ended", answers[0], 5*time.Second); got.err != nil || got.run.Active {
		t.Errorf("%+v, %v", got.run, got.err)
	}
	t.Logf("answered %v after the end of the run, and the list had %d runs", time.Since(ended).Round(time.Millisecond), nomad.others)
	for i, answer := range answers[1:] {
		runID, _ := otherLookupRun(i)
		if got := within(t, runID, answer, 2*wait); got.err != nil || !got.run.Active || got.run.RunID != runID {
			t.Fatalf("%s goes on, but: %+v, %v", runID, got.run, got.err)
		}
	}
	if took := time.Since(began); took < wait {
		t.Errorf("the answers were held back for %v, want %v", took, wait)
	}
}

func TestACallerWhoLeavesEndsItsQuestion(t *testing.T) {
	nomad := newLookupNomad()
	service := lookupService(t, nomad, 2)
	ctx, leave := context.WithCancel(t.Context())
	answer := hold(ctx, service, lookupIdentity(t, nil), 15*time.Second)
	waitForTheWatch(t, nomad)
	leave()
	if got := within(t, "the caller left", answer, 5*time.Second); got.err == nil || got.run.Active {
		t.Errorf("%+v, %v; want no answer", got.run, got.err)
	}
}
